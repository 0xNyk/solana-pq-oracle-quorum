#![cfg_attr(any(target_os = "solana", target_arch = "bpf"), no_std)]

//! Solana Post-Quantum Oracle & Bridge Guardian Quorum Verifier (Pinocchio no_std SBPF v3).
//!
//! Supports:
//! - InitializeGuardianSet: stores up to 19 guardians' 32-byte PQ Merkle roots + threshold t.
//! - VerifyPriceUpdate (Pyth-style 3-of-5): atomic single-tx quorum verification with
//!   monotonic publish_time, duplicate-guardian rejection, and OTS key consumption.
//! - PostVaaSignatures + FinalizeVaa (Wormhole-style 13-of-19): chunked legacy (1 sig/tx <= 1,232 B)
//!   OR single-tx 12 KiB TxV2 accumulator with u32 guardian bitmap and permanent
//!   (emitter_chain, emitter_address, sequence) anti-replay receipt PDA.

use pinocchio::{
    cpi::{Seed, Signer},
    error::ProgramError,
    program_entrypoint,
    sysvars::{clock::Clock, rent::Rent, Sysvar},
    AccountView, Address, ProgramResult,
};
use pinocchio_system::instructions::CreateAccount;
use solana_pq_oracle_quorum_interface::{
    error::OracleQuorumError,
    instruction::{
        IX_FINALIZE_VAA, IX_INITIALIZE_GUARDIAN_SET, IX_POST_VAA_SIGNATURES,
        IX_VERIFY_PRICE_UPDATE, PRICE_PAYLOAD_LEN, VAA_HEADER_LEN,
    },
    state::{
        FinalizedVaaState, GuardianSetState, PendingVaaState, PriceFeedState, ACCOUNT_VERSION,
        FINALIZED_VAA_LEN, FINALIZED_VAA_SEED, GUARDIAN_SET_LEN, GUARDIAN_SET_SEED, MAX_GUARDIANS,
        OTS_KEY_COUNT, PENDING_VAA_LEN, PENDING_VAA_SEED, PRICE_FEED_LEN, PRICE_FEED_SEED,
    },
    wots::{
        compute_vaa_hash, derive_guardian_pub_seed, price_update_digest, vaa_hash_to_msg16,
        verify_wots_merkle, GUARDIAN_SIG_ITEM_BYTES, MERKLE_PROOF_BYTES, WOTS_SIG_BYTES,
    },
};

#[cfg(any(target_os = "solana", target_arch = "bpf"))]
pinocchio::no_allocator!();
#[cfg(any(target_os = "solana", target_arch = "bpf"))]
pinocchio::nostd_panic_handler!();

program_entrypoint!(process_instruction);

#[inline]
fn qerr(e: OracleQuorumError) -> ProgramError {
    ProgramError::Custom(e.into())
}

pub fn process_instruction(
    program_id: &Address,
    accounts: &mut [AccountView],
    instruction_data: &[u8],
) -> ProgramResult {
    let (&disc, rest) = instruction_data
        .split_first()
        .ok_or(qerr(OracleQuorumError::InvalidInstructionData))?;

    match disc {
        IX_INITIALIZE_GUARDIAN_SET => process_initialize_guardian_set(program_id, accounts, rest),
        IX_VERIFY_PRICE_UPDATE => process_verify_price_update(program_id, accounts, rest),
        IX_POST_VAA_SIGNATURES => process_post_vaa_signatures(program_id, accounts, rest),
        IX_FINALIZE_VAA => process_finalize_vaa(program_id, accounts, rest),
        _ => Err(qerr(OracleQuorumError::InvalidInstructionData)),
    }
}

fn load_guardian_set(
    program_id: &Address,
    acct: &AccountView,
    expected_set_index: Option<u32>,
) -> Result<GuardianSetState, ProgramError> {
    if !acct.owned_by(program_id) {
        return Err(qerr(OracleQuorumError::InvalidAccountOwner));
    }
    let data = acct.try_borrow()?;
    if data.len() != GUARDIAN_SET_LEN {
        return Err(qerr(OracleQuorumError::InvalidAccountData));
    }
    let state = GuardianSetState::unpack(&data).map_err(|_| qerr(OracleQuorumError::InvalidAccountData))?;
    if let Some(expected) = expected_set_index {
        if state.set_index != expected {
            return Err(qerr(OracleQuorumError::GuardianSetMismatch));
        }
    }
    let (expected_pda, _) = Address::find_program_address(
        &[GUARDIAN_SET_SEED, &state.set_index.to_le_bytes()],
        program_id,
    );
    if *acct.address() != expected_pda {
        return Err(qerr(OracleQuorumError::InvalidPda));
    }
    Ok(state)
}

fn save_guardian_set(acct: &mut AccountView, state: &GuardianSetState) -> ProgramResult {
    let mut data = acct.try_borrow_mut()?;
    state
        .pack(&mut data)
        .map_err(|_| qerr(OracleQuorumError::InvalidAccountData))
}

/// Accounts:
/// 0. [signer, writable] payer
/// 1. [writable] guardian_set_pda ([b"guardian_set", set_index_le])
/// 2. [] system_program
fn process_initialize_guardian_set(
    program_id: &Address,
    accounts: &mut [AccountView],
    data: &[u8],
) -> ProgramResult {
    if data.len() < 6 {
        return Err(qerr(OracleQuorumError::InvalidInstructionData));
    }
    let [payer, guardian_set_pda, _system_program, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if !payer.is_signer() {
        return Err(qerr(OracleQuorumError::UnauthorizedPayer));
    }
    if !payer.is_writable() || !guardian_set_pda.is_writable() {
        return Err(ProgramError::InvalidArgument);
    }

    let set_index = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
    let threshold = data[4];
    let guardian_count = data[5];

    if guardian_count == 0
        || (guardian_count as usize) > MAX_GUARDIANS
        || threshold == 0
        || threshold > guardian_count
    {
        return Err(qerr(OracleQuorumError::InvalidGuardianSetConfig));
    }
    let expected_len = 6 + (guardian_count as usize) * 32;
    if data.len() != expected_len {
        return Err(qerr(OracleQuorumError::InvalidInstructionData));
    }

    let set_index_bytes = set_index.to_le_bytes();
    let (expected_pda, bump) =
        Address::find_program_address(&[GUARDIAN_SET_SEED, &set_index_bytes], program_id);
    if *guardian_set_pda.address() != expected_pda {
        return Err(qerr(OracleQuorumError::InvalidPda));
    }
    if guardian_set_pda.owned_by(program_id) && guardian_set_pda.data_len() > 0 {
        return Err(qerr(OracleQuorumError::AccountAlreadyInitialized));
    }

    let mut guardian_roots = [[0u8; 32]; MAX_GUARDIANS];
    let mut i = 0usize;
    while i < guardian_count as usize {
        let off = 6 + i * 32;
        let mut root = [0u8; 32];
        root.copy_from_slice(&data[off..off + 32]);
        if root == [0u8; 32] {
            return Err(qerr(OracleQuorumError::ZeroGuardianRoot));
        }
        guardian_roots[i] = root;
        i += 1;
    }

    let rent = Rent::get()?;
    let lamports = rent.try_minimum_balance(GUARDIAN_SET_LEN)?;
    let bump_seed = [bump];
    let seeds = [
        Seed::from(GUARDIAN_SET_SEED),
        Seed::from(set_index_bytes.as_slice()),
        Seed::from(bump_seed.as_slice()),
    ];
    let signer = Signer::from(&seeds);

    CreateAccount {
        from: payer,
        to: guardian_set_pda,
        lamports,
        space: GUARDIAN_SET_LEN as u64,
        owner: program_id,
    }
    .invoke_signed(&[signer])?;

    let state = GuardianSetState {
        version: ACCOUNT_VERSION,
        bump,
        threshold,
        guardian_count,
        set_index,
        ots_used: [0u8; MAX_GUARDIANS],
        guardian_roots,
    };
    save_guardian_set(guardian_set_pda, &state)
}

/// Accounts:
/// 0. [signer, writable] payer
/// 1. [writable] guardian_set_pda
/// 2. [writable] price_feed_pda ([b"price_feed", feed_id])
/// 3. [] system_program
fn process_verify_price_update(
    program_id: &Address,
    accounts: &mut [AccountView],
    data: &[u8],
) -> ProgramResult {
    if data.len() < PRICE_PAYLOAD_LEN + 1 {
        return Err(qerr(OracleQuorumError::InvalidInstructionData));
    }
    let [payer, guardian_set_pda, price_feed_pda, _system_program, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if !payer.is_signer() {
        return Err(qerr(OracleQuorumError::UnauthorizedPayer));
    }
    if !payer.is_writable() || !guardian_set_pda.is_writable() || !price_feed_pda.is_writable() {
        return Err(ProgramError::InvalidArgument);
    }

    let mut feed_id = [0u8; 32];
    feed_id.copy_from_slice(&data[0..32]);
    let price = i64::from_le_bytes(data[32..40].try_into().unwrap());
    let conf = u64::from_le_bytes(data[40..48].try_into().unwrap());
    let expo = i32::from_le_bytes(data[48..52].try_into().unwrap());
    let publish_time = i64::from_le_bytes(data[52..60].try_into().unwrap());
    let publish_slot = u64::from_le_bytes(data[60..68].try_into().unwrap());
    let guardian_set_index = u32::from_le_bytes(data[68..72].try_into().unwrap());
    let sig_count = data[72] as usize;

    if sig_count == 0 {
        return Err(qerr(OracleQuorumError::EmptySignatureBatch));
    }
    let expected_len = PRICE_PAYLOAD_LEN + 1 + sig_count * GUARDIAN_SIG_ITEM_BYTES;
    if data.len() != expected_len {
        return Err(qerr(OracleQuorumError::InvalidInstructionData));
    }

    let mut guardian_set = load_guardian_set(program_id, guardian_set_pda, Some(guardian_set_index))?;
    if sig_count < guardian_set.threshold as usize {
        return Err(qerr(OracleQuorumError::ThresholdNotMet));
    }

    let (expected_feed_pda, feed_bump) =
        Address::find_program_address(&[PRICE_FEED_SEED, &feed_id], program_id);
    if *price_feed_pda.address() != expected_feed_pda {
        return Err(qerr(OracleQuorumError::InvalidPda));
    }

    let feed_already_exists = price_feed_pda.owned_by(program_id) && price_feed_pda.data_len() > 0;
    if feed_already_exists {
        let existing_data = price_feed_pda.try_borrow()?;
        let existing = PriceFeedState::unpack(&existing_data)
            .map_err(|_| qerr(OracleQuorumError::InvalidAccountData))?;
        if existing.feed_id != feed_id {
            return Err(qerr(OracleQuorumError::InvalidAccountData));
        }
        if publish_time <= existing.publish_time {
            return Err(qerr(OracleQuorumError::StalePublishTime));
        }
        if guardian_set_index < existing.last_guardian_set_index {
            return Err(qerr(OracleQuorumError::GuardianSetEpochRegression));
        }
    } else if price_feed_pda.data_len() > 0 {
        return Err(qerr(OracleQuorumError::InvalidAccountOwner));
    }

    let msg16 = price_update_digest(
        program_id.as_array(),
        guardian_set_pda.address().as_array(),
        guardian_set_index,
        &feed_id,
        price,
        conf,
        expo,
        publish_time,
        publish_slot,
    );

    let mut verified_bitmap: u32 = 0;
    let mut off = PRICE_PAYLOAD_LEN + 1;
    let mut i = 0usize;
    while i < sig_count {
        let guardian_index = data[off];
        let ots_index = data[off + 1];
        let sig_slice = &data[off + 2..off + 2 + WOTS_SIG_BYTES];
        let proof_slice =
            &data[off + 2 + WOTS_SIG_BYTES..off + 2 + WOTS_SIG_BYTES + MERKLE_PROOF_BYTES];

        if guardian_index >= guardian_set.guardian_count {
            return Err(qerr(OracleQuorumError::GuardianIndexOutOfRange));
        }
        if (ots_index as usize) >= OTS_KEY_COUNT {
            return Err(qerr(OracleQuorumError::OtsIndexOutOfRange));
        }

        let g_bit = 1u32 << guardian_index;
        if (verified_bitmap & g_bit) != 0 {
            return Err(qerr(OracleQuorumError::DuplicateGuardian));
        }
        let ots_bit = 1u8 << ots_index;
        if (guardian_set.ots_used[guardian_index as usize] & ots_bit) != 0 {
            return Err(qerr(OracleQuorumError::OtsKeyAlreadyUsed));
        }

        let pub_seed = derive_guardian_pub_seed(
            program_id.as_array(),
            guardian_set_pda.address().as_array(),
            guardian_set_index,
            guardian_index,
        );
        let ok = verify_wots_merkle(
            &pub_seed,
            &guardian_set.guardian_roots[guardian_index as usize],
            ots_index,
            &msg16,
            sig_slice,
            proof_slice,
        );
        if !ok {
            return Err(qerr(OracleQuorumError::InvalidPqSignature));
        }

        verified_bitmap |= g_bit;
        guardian_set.ots_used[guardian_index as usize] |= ots_bit;
        off += GUARDIAN_SIG_ITEM_BYTES;
        i += 1;
    }

    let verified_count = verified_bitmap.count_ones();
    if verified_count < guardian_set.threshold as u32 {
        return Err(qerr(OracleQuorumError::ThresholdNotMet));
    }

    save_guardian_set(guardian_set_pda, &guardian_set)?;

    if !feed_already_exists {
        let rent = Rent::get()?;
        let lamports = rent.try_minimum_balance(PRICE_FEED_LEN)?;
        let bump_seed = [feed_bump];
        let seeds = [
            Seed::from(PRICE_FEED_SEED),
            Seed::from(feed_id.as_slice()),
            Seed::from(bump_seed.as_slice()),
        ];
        let signer = Signer::from(&seeds);

        CreateAccount {
            from: payer,
            to: price_feed_pda,
            lamports,
            space: PRICE_FEED_LEN as u64,
            owner: program_id,
        }
        .invoke_signed(&[signer])?;
    }

    let feed_state = PriceFeedState {
        version: ACCOUNT_VERSION,
        bump: feed_bump,
        feed_id,
        price,
        conf,
        expo,
        last_guardian_set_index: guardian_set_index,
        publish_time,
        publish_slot,
        verified_bitmap,
        verified_count,
    };
    let mut dst = price_feed_pda.try_borrow_mut()?;
    feed_state
        .pack(&mut dst)
        .map_err(|_| qerr(OracleQuorumError::InvalidAccountData))
}

/// Accounts:
/// 0. [signer, writable] payer
/// 1. [writable] guardian_set_pda
/// 2. [writable] pending_vaa_pda ([b"vaa_pending", vaa_hash])
/// 3. [] system_program
fn process_post_vaa_signatures(
    program_id: &Address,
    accounts: &mut [AccountView],
    data: &[u8],
) -> ProgramResult {
    if data.len() < VAA_HEADER_LEN + 1 {
        return Err(qerr(OracleQuorumError::InvalidInstructionData));
    }
    let [payer, guardian_set_pda, pending_vaa_pda, _system_program, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if !payer.is_signer() {
        return Err(qerr(OracleQuorumError::UnauthorizedPayer));
    }
    if !payer.is_writable() || !guardian_set_pda.is_writable() || !pending_vaa_pda.is_writable() {
        return Err(ProgramError::InvalidArgument);
    }

    let emitter_chain = u16::from_le_bytes([data[0], data[1]]);
    let mut emitter_address = [0u8; 32];
    emitter_address.copy_from_slice(&data[2..34]);
    let sequence = u64::from_le_bytes(data[34..42].try_into().unwrap());
    let guardian_set_index = u32::from_le_bytes(data[42..46].try_into().unwrap());
    let mut payload_hash = [0u8; 32];
    payload_hash.copy_from_slice(&data[46..78]);
    let sig_count = data[78] as usize;

    if sig_count == 0 {
        return Err(qerr(OracleQuorumError::EmptySignatureBatch));
    }
    let expected_len = VAA_HEADER_LEN + 1 + sig_count * GUARDIAN_SIG_ITEM_BYTES;
    if data.len() != expected_len {
        return Err(qerr(OracleQuorumError::InvalidInstructionData));
    }

    let mut guardian_set = load_guardian_set(program_id, guardian_set_pda, Some(guardian_set_index))?;

    let vaa_hash = compute_vaa_hash(
        program_id.as_array(),
        guardian_set_pda.address().as_array(),
        guardian_set_index,
        emitter_chain,
        &emitter_address,
        sequence,
        &payload_hash,
    );

    let (expected_pending_pda, pending_bump) =
        Address::find_program_address(&[PENDING_VAA_SEED, &vaa_hash], program_id);
    if *pending_vaa_pda.address() != expected_pending_pda {
        return Err(qerr(OracleQuorumError::InvalidPda));
    }

    let pending_exists = pending_vaa_pda.owned_by(program_id) && pending_vaa_pda.data_len() > 0;
    let mut pending = if pending_exists {
        let existing_data = pending_vaa_pda.try_borrow()?;
        let p = PendingVaaState::unpack(&existing_data)
            .map_err(|_| qerr(OracleQuorumError::InvalidAccountData))?;
        if p.finalized {
            return Err(qerr(OracleQuorumError::VaaAlreadyFinalized));
        }
        if p.vaa_hash != vaa_hash {
            return Err(qerr(OracleQuorumError::VaaHashMismatch));
        }
        if p.guardian_set_index != guardian_set_index {
            return Err(qerr(OracleQuorumError::GuardianSetMismatch));
        }
        p
    } else {
        if pending_vaa_pda.data_len() > 0 {
            return Err(qerr(OracleQuorumError::InvalidAccountOwner));
        }
        PendingVaaState {
            version: ACCOUNT_VERSION,
            bump: pending_bump,
            finalized: false,
            verified_count: 0,
            guardian_set_index,
            verified_bitmap: 0,
            vaa_hash,
            emitter_chain,
            emitter_address,
            sequence,
            payload_hash,
        }
    };

    let msg16 = vaa_hash_to_msg16(&vaa_hash);
    let mut off = VAA_HEADER_LEN + 1;
    let mut i = 0usize;
    while i < sig_count {
        let guardian_index = data[off];
        let ots_index = data[off + 1];
        let sig_slice = &data[off + 2..off + 2 + WOTS_SIG_BYTES];
        let proof_slice =
            &data[off + 2 + WOTS_SIG_BYTES..off + 2 + WOTS_SIG_BYTES + MERKLE_PROOF_BYTES];

        if guardian_index >= guardian_set.guardian_count {
            return Err(qerr(OracleQuorumError::GuardianIndexOutOfRange));
        }
        if (ots_index as usize) >= OTS_KEY_COUNT {
            return Err(qerr(OracleQuorumError::OtsIndexOutOfRange));
        }

        let g_bit = 1u32 << guardian_index;
        if (pending.verified_bitmap & g_bit) != 0 {
            return Err(qerr(OracleQuorumError::DuplicateGuardian));
        }
        let ots_bit = 1u8 << ots_index;
        if (guardian_set.ots_used[guardian_index as usize] & ots_bit) != 0 {
            return Err(qerr(OracleQuorumError::OtsKeyAlreadyUsed));
        }

        let pub_seed = derive_guardian_pub_seed(
            program_id.as_array(),
            guardian_set_pda.address().as_array(),
            guardian_set_index,
            guardian_index,
        );
        let ok = verify_wots_merkle(
            &pub_seed,
            &guardian_set.guardian_roots[guardian_index as usize],
            ots_index,
            &msg16,
            sig_slice,
            proof_slice,
        );
        if !ok {
            return Err(qerr(OracleQuorumError::InvalidPqSignature));
        }

        pending.verified_bitmap |= g_bit;
        pending.verified_count = pending.verified_bitmap.count_ones() as u8;
        guardian_set.ots_used[guardian_index as usize] |= ots_bit;
        off += GUARDIAN_SIG_ITEM_BYTES;
        i += 1;
    }

    save_guardian_set(guardian_set_pda, &guardian_set)?;

    if !pending_exists {
        let rent = Rent::get()?;
        let lamports = rent.try_minimum_balance(PENDING_VAA_LEN)?;
        let bump_seed = [pending_bump];
        let seeds = [
            Seed::from(PENDING_VAA_SEED),
            Seed::from(vaa_hash.as_slice()),
            Seed::from(bump_seed.as_slice()),
        ];
        let signer = Signer::from(&seeds);

        CreateAccount {
            from: payer,
            to: pending_vaa_pda,
            lamports,
            space: PENDING_VAA_LEN as u64,
            owner: program_id,
        }
        .invoke_signed(&[signer])?;
    }

    let mut dst = pending_vaa_pda.try_borrow_mut()?;
    pending
        .pack(&mut dst)
        .map_err(|_| qerr(OracleQuorumError::InvalidAccountData))
}

/// Accounts:
/// 0. [signer, writable] payer
/// 1. [] guardian_set_pda
/// 2. [writable] pending_vaa_pda
/// 3. [writable] finalized_vaa_pda ([b"vaa_final", emitter_chain_le, emitter_address, sequence_le])
/// 4. [] system_program
fn process_finalize_vaa(
    program_id: &Address,
    accounts: &mut [AccountView],
    data: &[u8],
) -> ProgramResult {
    if data.len() != 32 {
        return Err(qerr(OracleQuorumError::InvalidInstructionData));
    }
    let [payer, guardian_set_pda, pending_vaa_pda, finalized_vaa_pda, _system_program, ..] =
        accounts
    else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if !payer.is_signer() {
        return Err(qerr(OracleQuorumError::UnauthorizedPayer));
    }
    if !payer.is_writable() || !pending_vaa_pda.is_writable() || !finalized_vaa_pda.is_writable() {
        return Err(ProgramError::InvalidArgument);
    }

    let mut vaa_hash = [0u8; 32];
    vaa_hash.copy_from_slice(data);

    let guardian_set = load_guardian_set(program_id, guardian_set_pda, None)?;

    if !pending_vaa_pda.owned_by(program_id) {
        return Err(qerr(OracleQuorumError::InvalidAccountOwner));
    }
    let (expected_pending_pda, _) =
        Address::find_program_address(&[PENDING_VAA_SEED, &vaa_hash], program_id);
    if *pending_vaa_pda.address() != expected_pending_pda {
        return Err(qerr(OracleQuorumError::InvalidPda));
    }

    let mut pending = {
        let pdata = pending_vaa_pda.try_borrow()?;
        PendingVaaState::unpack(&pdata)
            .map_err(|_| qerr(OracleQuorumError::InvalidAccountData))?
    };

    if pending.finalized {
        return Err(qerr(OracleQuorumError::VaaAlreadyFinalized));
    }
    if pending.vaa_hash != vaa_hash {
        return Err(qerr(OracleQuorumError::VaaHashMismatch));
    }
    if pending.guardian_set_index != guardian_set.set_index {
        return Err(qerr(OracleQuorumError::GuardianSetMismatch));
    }
    if pending.verified_bitmap.count_ones() < guardian_set.threshold as u32 {
        return Err(qerr(OracleQuorumError::ThresholdNotMet));
    }

    let chain_bytes = pending.emitter_chain.to_le_bytes();
    let seq_bytes = pending.sequence.to_le_bytes();
    let (expected_final_pda, final_bump) = Address::find_program_address(
        &[
            FINALIZED_VAA_SEED,
            &chain_bytes,
            &pending.emitter_address,
            &seq_bytes,
        ],
        program_id,
    );
    if *finalized_vaa_pda.address() != expected_final_pda {
        return Err(qerr(OracleQuorumError::InvalidPda));
    }
    if finalized_vaa_pda.owned_by(program_id) && finalized_vaa_pda.data_len() > 0 {
        return Err(qerr(OracleQuorumError::VaaAlreadyFinalized));
    }
    if finalized_vaa_pda.data_len() > 0 {
        return Err(qerr(OracleQuorumError::InvalidAccountOwner));
    }

    let rent = Rent::get()?;
    let lamports = rent.try_minimum_balance(FINALIZED_VAA_LEN)?;
    let bump_seed = [final_bump];
    let seeds = [
        Seed::from(FINALIZED_VAA_SEED),
        Seed::from(chain_bytes.as_slice()),
        Seed::from(pending.emitter_address.as_slice()),
        Seed::from(seq_bytes.as_slice()),
        Seed::from(bump_seed.as_slice()),
    ];
    let signer = Signer::from(&seeds);

    CreateAccount {
        from: payer,
        to: finalized_vaa_pda,
        lamports,
        space: FINALIZED_VAA_LEN as u64,
        owner: program_id,
    }
    .invoke_signed(&[signer])?;

    let slot = Clock::get()?.slot;
    let final_state = FinalizedVaaState {
        version: ACCOUNT_VERSION,
        bump: final_bump,
        emitter_chain: pending.emitter_chain,
        guardian_set_index: pending.guardian_set_index,
        verified_bitmap: pending.verified_bitmap,
        sequence: pending.sequence,
        finalized_slot: slot,
        emitter_address: pending.emitter_address,
        vaa_hash: pending.vaa_hash,
        payload_hash: pending.payload_hash,
    };
    {
        let mut fdst = finalized_vaa_pda.try_borrow_mut()?;
        final_state
            .pack(&mut fdst)
            .map_err(|_| qerr(OracleQuorumError::InvalidAccountData))?;
    }

    pending.finalized = true;
    let mut pdst = pending_vaa_pda.try_borrow_mut()?;
    pending
        .pack(&mut pdst)
        .map_err(|_| qerr(OracleQuorumError::InvalidAccountData))
}
