//! Mollusk-SVM SBF v3 execution, adversarial security suite (12+ attacks),
//! exact CU and wire-size benchmarks, and comparative multi-scheme export.

use mollusk_svm::{
    program::keyed_account_for_system_program, result::ProgramResult, Mollusk,
};
use serde::Serialize;
use solana_account::Account;
use solana_address::Address;
use solana_instruction::{AccountMeta, Instruction};
use solana_pq_oracle_quorum_interface::{
    error::OracleQuorumError,
    instruction::{
        encode_finalize_vaa, encode_initialize_guardian_set, encode_post_vaa_signatures,
        encode_verify_price_update, GuardianSigItem, PriceUpdatePayload, VaaHeader,
    },
    state::{
        FinalizedVaaState, GuardianSetState, PendingVaaState, PriceFeedState, FINALIZED_VAA_SEED,
        GUARDIAN_SET_SEED, OTS_KEY_COUNT, PENDING_VAA_SEED, PRICE_FEED_SEED,
    },
    wots::{
        build_guardian_merkle_tree, compute_vaa_hash, derive_guardian_pub_seed, merkle_proof_for,
        price_update_digest, vaa_hash_to_msg16, wots_sign, GUARDIAN_SIG_ITEM_BYTES,
        MERKLE_PROOF_BYTES, WOTS_SIG_BYTES,
    },
};
use solana_program_error::ProgramError;
use std::fs;
use std::path::Path;

const LAMPORTS_PER_SOL: u64 = 1_000_000_000;
const LEGACY_TX_MAX: usize = 1_232;
const TXV2_8K_MAX: usize = 8_192;
const TXV2_12K_MAX: usize = 12_288;
const CU_CAP: u64 = 1_400_000;

fn custom(e: OracleQuorumError) -> ProgramResult {
    ProgramResult::Failure(ProgramError::Custom(e.into()))
}

fn system_account(lamports: u64) -> Account {
    Account {
        lamports,
        data: vec![],
        owner: solana_system_interface::program::id(),
        executable: false,
        rent_epoch: 0,
    }
}

fn setup_mollusk(program_id: &Address) -> Mollusk {
    std::env::set_var(
        "SBF_OUT_DIR",
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .join("target/deploy"),
    );
    let mut mollusk = Mollusk::new(program_id, "solana_pq_oracle_quorum_program");
    mollusk.warp_to_slot(484_200_000);
    mollusk
}

/// Exact Solana legacy / single-instruction serialized transaction wire bytes
/// (1 Ed25519 payer signature, num_accounts unique keys including program_id).
fn tx_wire_bytes(num_signatures: usize, num_accounts: usize, ix_data_len: usize) -> usize {
    let compact_u16 = |n: usize| -> usize {
        if n < 0x80 {
            1
        } else if n < 0x4000 {
            2
        } else {
            3
        }
    };
    let sig_section = compact_u16(num_signatures) + num_signatures * 64;
    let header = 3;
    let accounts_section = compact_u16(num_accounts) + num_accounts * 32;
    let blockhash = 32;
    let ix_count = 1;
    let ix_acct_count = num_accounts - 1;
    let ix_section = 1
        + compact_u16(ix_acct_count)
        + ix_acct_count
        + compact_u16(ix_data_len)
        + ix_data_len;
    sig_section + header + accounts_section + blockhash + ix_count + ix_section
}

struct GuardianFixture {
    guardian_index: u8,
    master_seed: [u8; 32],
    pub_seed: [u8; 32],
    root: [u8; 32],
    leaves: [[u8; 32]; OTS_KEY_COUNT],
}

impl GuardianFixture {
    fn new(
        program_id: &Address,
        guardian_set_pda: &Address,
        set_index: u32,
        guardian_index: u8,
    ) -> Self {
        let mut master_seed = [0u8; 32];
        master_seed[0] = guardian_index.wrapping_add(1);
        master_seed[1] = (set_index & 0xff) as u8;
        master_seed[31] = 0xA5 ^ guardian_index;
        let pub_seed = derive_guardian_pub_seed(
            program_id.as_array(),
            guardian_set_pda.as_array(),
            set_index,
            guardian_index,
        );
        let (root, leaves) = build_guardian_merkle_tree(&master_seed, &pub_seed);
        Self {
            guardian_index,
            master_seed,
            pub_seed,
            root,
            leaves,
        }
    }

    fn sign(&self, ots_index: u8, msg16: &[u8; 16]) -> GuardianSigItem {
        let wots_sig = wots_sign(&self.master_seed, &self.pub_seed, ots_index, msg16);
        let merkle_proof = merkle_proof_for(&self.leaves, ots_index);
        GuardianSigItem {
            guardian_index: self.guardian_index,
            ots_index,
            wots_sig,
            merkle_proof,
        }
    }
}

struct SetEnv {
    program_id: Address,
    payer: Address,
    guardian_set_pda: Address,
    set_index: u32,
    guardians: Vec<GuardianFixture>,
    guardian_set_account: Account,
    payer_account: Account,
    init_cu: u64,
    init_ix_bytes: usize,
}

fn create_guardian_set(
    mollusk: &Mollusk,
    program_id: Address,
    set_index: u32,
    threshold: u8,
    guardian_count: u8,
) -> SetEnv {
    let payer = Address::new_unique();
    let (guardian_set_pda, _) = Address::find_program_address(
        &[GUARDIAN_SET_SEED, &set_index.to_le_bytes()],
        &program_id,
    );
    let guardians: Vec<GuardianFixture> = (0..guardian_count)
        .map(|i| GuardianFixture::new(&program_id, &guardian_set_pda, set_index, i))
        .collect();
    let roots: Vec<[u8; 32]> = guardians.iter().map(|g| g.root).collect();

    let ix_data = encode_initialize_guardian_set(set_index, threshold, &roots);
    let init_ix_bytes = ix_data.len();
    let ix = Instruction::new_with_bytes(
        program_id,
        &ix_data,
        vec![
            AccountMeta::new(payer, true),
            AccountMeta::new(guardian_set_pda, false),
            AccountMeta::new_readonly(solana_system_interface::program::id(), false),
        ],
    );
    let res = mollusk.process_instruction(
        &ix,
        &[
            (payer, system_account(10 * LAMPORTS_PER_SOL)),
            (guardian_set_pda, system_account(0)),
            keyed_account_for_system_program(),
        ],
    );
    assert_eq!(res.program_result, ProgramResult::Success);

    let payer_account = res.get_account(&payer).unwrap().clone();
    let guardian_set_account = res.get_account(&guardian_set_pda).unwrap().clone();

    SetEnv {
        program_id,
        payer,
        guardian_set_pda,
        set_index,
        guardians,
        guardian_set_account,
        payer_account,
        init_cu: res.compute_units_consumed,
        init_ix_bytes,
    }
}

fn sample_price_payload(set_index: u32, price: i64, publish_time: i64, slot: u64) -> PriceUpdatePayload {
    let mut feed_id = [0u8; 32];
    feed_id[0..8].copy_from_slice(b"SOL/USD!");
    PriceUpdatePayload {
        feed_id,
        price,
        conf: 125_000,
        expo: -8,
        publish_time,
        publish_slot: slot,
        guardian_set_index: set_index,
    }
}

fn sample_vaa_header(set_index: u32, sequence: u64, payload_tag: u8) -> VaaHeader {
    let mut emitter_address = [0u8; 32];
    emitter_address[0..8].copy_from_slice(b"WORMHOLE");
    let mut payload_hash = [payload_tag; 32];
    payload_hash[0] = 0x42;
    VaaHeader {
        emitter_chain: 2, // Ethereum -> Solana
        emitter_address,
        sequence,
        guardian_set_index: set_index,
        payload_hash,
    }
}

// =========================================================================
// HAPPY-PATH TESTS
// =========================================================================

#[test]
fn test_initialize_guardian_sets_5_and_19() {
    let program_id = Address::new_unique();
    let mollusk = setup_mollusk(&program_id);

    let env5 = create_guardian_set(&mollusk, program_id, 1, 3, 5);
    let gs5 = GuardianSetState::unpack(&env5.guardian_set_account.data).unwrap();
    assert_eq!(gs5.set_index, 1);
    assert_eq!(gs5.threshold, 3);
    assert_eq!(gs5.guardian_count, 5);

    let env19 = create_guardian_set(&mollusk, program_id, 2, 13, 19);
    let gs19 = GuardianSetState::unpack(&env19.guardian_set_account.data).unwrap();
    assert_eq!(gs19.set_index, 2);
    assert_eq!(gs19.threshold, 13);
    assert_eq!(gs19.guardian_count, 19);
}

#[test]
fn test_pyth_3of5_price_update_single_tx_and_monotonic_advance() {
    let program_id = Address::new_unique();
    let mollusk = setup_mollusk(&program_id);
    let mut env = create_guardian_set(&mollusk, program_id, 1, 3, 5);

    let payload1 = sample_price_payload(1, 18_542_000_000, 1_766_300_000, 484_200_000);
    let (feed_pda, _) =
        Address::find_program_address(&[PRICE_FEED_SEED, &payload1.feed_id], &program_id);
    let msg1 = price_update_digest(
        program_id.as_array(),
        env.guardian_set_pda.as_array(),
        payload1.guardian_set_index,
        &payload1.feed_id,
        payload1.price,
        payload1.conf,
        payload1.expo,
        payload1.publish_time,
        payload1.publish_slot,
    );
    let sigs1 = vec![
        env.guardians[0].sign(0, &msg1),
        env.guardians[2].sign(0, &msg1),
        env.guardians[4].sign(0, &msg1),
    ];
    let ix1_data = encode_verify_price_update(&payload1, &sigs1);
    let ix1 = Instruction::new_with_bytes(
        program_id,
        &ix1_data,
        vec![
            AccountMeta::new(env.payer, true),
            AccountMeta::new(env.guardian_set_pda, false),
            AccountMeta::new(feed_pda, false),
            AccountMeta::new_readonly(solana_system_interface::program::id(), false),
        ],
    );
    let res1 = mollusk.process_instruction(
        &ix1,
        &[
            (env.payer, env.payer_account.clone()),
            (env.guardian_set_pda, env.guardian_set_account.clone()),
            (feed_pda, system_account(0)),
            keyed_account_for_system_program(),
        ],
    );
    assert_eq!(res1.program_result, ProgramResult::Success);

    let feed_acct1 = res1.get_account(&feed_pda).unwrap().clone();
    let feed_state1 = PriceFeedState::unpack(&feed_acct1.data).unwrap();
    assert_eq!(feed_state1.price, 18_542_000_000);
    assert_eq!(feed_state1.verified_count, 3);
    assert_eq!(feed_state1.verified_bitmap, (1 << 0) | (1 << 2) | (1 << 4));

    env.payer_account = res1.get_account(&env.payer).unwrap().clone();
    env.guardian_set_account = res1.get_account(&env.guardian_set_pda).unwrap().clone();

    // Second monotonic update using ots_index = 1
    let payload2 = sample_price_payload(1, 18_610_000_000, 1_766_300_001, 484_200_005);
    let msg2 = price_update_digest(
        program_id.as_array(),
        env.guardian_set_pda.as_array(),
        payload2.guardian_set_index,
        &payload2.feed_id,
        payload2.price,
        payload2.conf,
        payload2.expo,
        payload2.publish_time,
        payload2.publish_slot,
    );
    let sigs2 = vec![
        env.guardians[0].sign(1, &msg2),
        env.guardians[1].sign(0, &msg2),
        env.guardians[3].sign(0, &msg2),
    ];
    let ix2_data = encode_verify_price_update(&payload2, &sigs2);
    let ix2 = Instruction::new_with_bytes(
        program_id,
        &ix2_data,
        vec![
            AccountMeta::new(env.payer, true),
            AccountMeta::new(env.guardian_set_pda, false),
            AccountMeta::new(feed_pda, false),
            AccountMeta::new_readonly(solana_system_interface::program::id(), false),
        ],
    );
    let res2 = mollusk.process_instruction(
        &ix2,
        &[
            (env.payer, env.payer_account.clone()),
            (env.guardian_set_pda, env.guardian_set_account.clone()),
            (feed_pda, feed_acct1),
            keyed_account_for_system_program(),
        ],
    );
    assert_eq!(res2.program_result, ProgramResult::Success);
    let feed_state2 = PriceFeedState::unpack(&res2.get_account(&feed_pda).unwrap().data).unwrap();
    assert_eq!(feed_state2.price, 18_610_000_000);
    assert_eq!(feed_state2.publish_time, 1_766_300_001);
}

#[test]
fn test_wormhole_13of19_vaa_chunked_legacy_end_to_end() {
    let program_id = Address::new_unique();
    let mollusk = setup_mollusk(&program_id);
    let mut env = create_guardian_set(&mollusk, program_id, 4, 13, 19);

    let header = sample_vaa_header(4, 1001, 0x11);
    let vaa_hash = compute_vaa_hash(
        program_id.as_array(),
        env.guardian_set_pda.as_array(),
        header.guardian_set_index,
        header.emitter_chain,
        &header.emitter_address,
        header.sequence,
        &header.payload_hash,
    );
    let msg16 = vaa_hash_to_msg16(&vaa_hash);
    let (pending_pda, _) =
        Address::find_program_address(&[PENDING_VAA_SEED, &vaa_hash], &program_id);
    let (final_pda, _) = Address::find_program_address(
        &[
            FINALIZED_VAA_SEED,
            &header.emitter_chain.to_le_bytes(),
            &header.emitter_address,
            &header.sequence.to_le_bytes(),
        ],
        &program_id,
    );

    let mut pending_acct = system_account(0);
    for g in 0..13usize {
        let sig = env.guardians[g].sign(0, &msg16);
        let ix_data = encode_post_vaa_signatures(&header, &[sig]);
        let wire = tx_wire_bytes(1, 5, ix_data.len());
        assert!(
            wire <= LEGACY_TX_MAX,
            "1-guardian legacy tx must fit <= 1,232 B, got {}",
            wire
        );
        let ix = Instruction::new_with_bytes(
            program_id,
            &ix_data,
            vec![
                AccountMeta::new(env.payer, true),
                AccountMeta::new(env.guardian_set_pda, false),
                AccountMeta::new(pending_pda, false),
                AccountMeta::new_readonly(solana_system_interface::program::id(), false),
            ],
        );
        let res = mollusk.process_instruction(
            &ix,
            &[
                (env.payer, env.payer_account.clone()),
                (env.guardian_set_pda, env.guardian_set_account.clone()),
                (pending_pda, pending_acct.clone()),
                keyed_account_for_system_program(),
            ],
        );
        assert_eq!(res.program_result, ProgramResult::Success);
        env.payer_account = res.get_account(&env.payer).unwrap().clone();
        env.guardian_set_account = res.get_account(&env.guardian_set_pda).unwrap().clone();
        pending_acct = res.get_account(&pending_pda).unwrap().clone();
    }

    let pstate = PendingVaaState::unpack(&pending_acct.data).unwrap();
    assert_eq!(pstate.verified_count, 13);
    assert_eq!(pstate.verified_bitmap, (1u32 << 13) - 1);
    assert!(!pstate.finalized);

    let fin_data = encode_finalize_vaa(&vaa_hash);
    let fin_ix = Instruction::new_with_bytes(
        program_id,
        &fin_data,
        vec![
            AccountMeta::new(env.payer, true),
            AccountMeta::new_readonly(env.guardian_set_pda, false),
            AccountMeta::new(pending_pda, false),
            AccountMeta::new(final_pda, false),
            AccountMeta::new_readonly(solana_system_interface::program::id(), false),
        ],
    );
    let fin_res = mollusk.process_instruction(
        &fin_ix,
        &[
            (env.payer, env.payer_account.clone()),
            (env.guardian_set_pda, env.guardian_set_account.clone()),
            (pending_pda, pending_acct),
            (final_pda, system_account(0)),
            keyed_account_for_system_program(),
        ],
    );
    assert_eq!(fin_res.program_result, ProgramResult::Success);

    let fstate = FinalizedVaaState::unpack(&fin_res.get_account(&final_pda).unwrap().data).unwrap();
    assert_eq!(fstate.sequence, 1001);
    assert_eq!(fstate.verified_bitmap.count_ones(), 13);
    let pstate_after =
        PendingVaaState::unpack(&fin_res.get_account(&pending_pda).unwrap().data).unwrap();
    assert!(pstate_after.finalized);
}

#[test]
fn test_wormhole_13of19_vaa_single_txv2_end_to_end() {
    let program_id = Address::new_unique();
    let mollusk = setup_mollusk(&program_id);
    let env = create_guardian_set(&mollusk, program_id, 5, 13, 19);

    let header = sample_vaa_header(5, 2002, 0x22);
    let vaa_hash = compute_vaa_hash(
        program_id.as_array(),
        env.guardian_set_pda.as_array(),
        header.guardian_set_index,
        header.emitter_chain,
        &header.emitter_address,
        header.sequence,
        &header.payload_hash,
    );
    let msg16 = vaa_hash_to_msg16(&vaa_hash);
    let (pending_pda, _) =
        Address::find_program_address(&[PENDING_VAA_SEED, &vaa_hash], &program_id);
    let (final_pda, _) = Address::find_program_address(
        &[
            FINALIZED_VAA_SEED,
            &header.emitter_chain.to_le_bytes(),
            &header.emitter_address,
            &header.sequence.to_le_bytes(),
        ],
        &program_id,
    );

    let sigs: Vec<GuardianSigItem> = (0..13usize)
        .map(|g| env.guardians[g].sign(0, &msg16))
        .collect();
    let ix_data = encode_post_vaa_signatures(&header, &sigs);
    let wire = tx_wire_bytes(1, 5, ix_data.len());
    assert!(
        wire <= TXV2_12K_MAX,
        "13-of-19 WOTS+ must fit in 12 KiB TxV2, got {}",
        wire
    );

    let ix = Instruction::new_with_bytes(
        program_id,
        &ix_data,
        vec![
            AccountMeta::new(env.payer, true),
            AccountMeta::new(env.guardian_set_pda, false),
            AccountMeta::new(pending_pda, false),
            AccountMeta::new_readonly(solana_system_interface::program::id(), false),
        ],
    );
    let res = mollusk.process_instruction(
        &ix,
        &[
            (env.payer, env.payer_account.clone()),
            (env.guardian_set_pda, env.guardian_set_account.clone()),
            (pending_pda, system_account(0)),
            keyed_account_for_system_program(),
        ],
    );
    assert_eq!(res.program_result, ProgramResult::Success);
    assert!(res.compute_units_consumed < CU_CAP);

    let fin_ix = Instruction::new_with_bytes(
        program_id,
        &encode_finalize_vaa(&vaa_hash),
        vec![
            AccountMeta::new(env.payer, true),
            AccountMeta::new_readonly(env.guardian_set_pda, false),
            AccountMeta::new(pending_pda, false),
            AccountMeta::new(final_pda, false),
            AccountMeta::new_readonly(solana_system_interface::program::id(), false),
        ],
    );
    let fin_res = mollusk.process_instruction(
        &fin_ix,
        &[
            (env.payer, res.get_account(&env.payer).unwrap().clone()),
            (
                env.guardian_set_pda,
                res.get_account(&env.guardian_set_pda).unwrap().clone(),
            ),
            (pending_pda, res.get_account(&pending_pda).unwrap().clone()),
            (final_pda, system_account(0)),
            keyed_account_for_system_program(),
        ],
    );
    assert_eq!(fin_res.program_result, ProgramResult::Success);
}

// =========================================================================
// ADVERSARIAL SECURITY TESTS (12 distinct attack vectors)
// =========================================================================

#[test]
fn adv_01_duplicate_guardian_in_same_price_tx() {
    let program_id = Address::new_unique();
    let mollusk = setup_mollusk(&program_id);
    let env = create_guardian_set(&mollusk, program_id, 1, 3, 5);

    let payload = sample_price_payload(1, 18_500_000_000, 1_766_300_100, 484_200_010);
    let (feed_pda, _) =
        Address::find_program_address(&[PRICE_FEED_SEED, &payload.feed_id], &program_id);
    let msg = price_update_digest(
        program_id.as_array(),
        env.guardian_set_pda.as_array(),
        1,
        &payload.feed_id,
        payload.price,
        payload.conf,
        payload.expo,
        payload.publish_time,
        payload.publish_slot,
    );
    // Guardian 0 signs twice with different OTS keys to try to forge 3-of-5 from 2 guardians
    let sigs = vec![
        env.guardians[0].sign(0, &msg),
        env.guardians[0].sign(1, &msg),
        env.guardians[1].sign(0, &msg),
    ];
    let ix = Instruction::new_with_bytes(
        program_id,
        &encode_verify_price_update(&payload, &sigs),
        vec![
            AccountMeta::new(env.payer, true),
            AccountMeta::new(env.guardian_set_pda, false),
            AccountMeta::new(feed_pda, false),
            AccountMeta::new_readonly(solana_system_interface::program::id(), false),
        ],
    );
    let res = mollusk.process_instruction(
        &ix,
        &[
            (env.payer, env.payer_account),
            (env.guardian_set_pda, env.guardian_set_account),
            (feed_pda, system_account(0)),
            keyed_account_for_system_program(),
        ],
    );
    assert_eq!(res.program_result, custom(OracleQuorumError::DuplicateGuardian));
}

#[test]
fn adv_02_duplicate_guardian_across_vaa_chunks() {
    let program_id = Address::new_unique();
    let mollusk = setup_mollusk(&program_id);
    let env = create_guardian_set(&mollusk, program_id, 4, 13, 19);

    let header = sample_vaa_header(4, 3001, 0x33);
    let vaa_hash = compute_vaa_hash(
        program_id.as_array(),
        env.guardian_set_pda.as_array(),
        4,
        header.emitter_chain,
        &header.emitter_address,
        header.sequence,
        &header.payload_hash,
    );
    let msg16 = vaa_hash_to_msg16(&vaa_hash);
    let (pending_pda, _) =
        Address::find_program_address(&[PENDING_VAA_SEED, &vaa_hash], &program_id);

    let ix1 = Instruction::new_with_bytes(
        program_id,
        &encode_post_vaa_signatures(&header, &[env.guardians[0].sign(0, &msg16)]),
        vec![
            AccountMeta::new(env.payer, true),
            AccountMeta::new(env.guardian_set_pda, false),
            AccountMeta::new(pending_pda, false),
            AccountMeta::new_readonly(solana_system_interface::program::id(), false),
        ],
    );
    let res1 = mollusk.process_instruction(
        &ix1,
        &[
            (env.payer, env.payer_account),
            (env.guardian_set_pda, env.guardian_set_account),
            (pending_pda, system_account(0)),
            keyed_account_for_system_program(),
        ],
    );
    assert_eq!(res1.program_result, ProgramResult::Success);

    // Same guardian 0 tries to post again in a second chunk with a fresh OTS key
    let ix2 = Instruction::new_with_bytes(
        program_id,
        &encode_post_vaa_signatures(&header, &[env.guardians[0].sign(1, &msg16)]),
        vec![
            AccountMeta::new(env.payer, true),
            AccountMeta::new(env.guardian_set_pda, false),
            AccountMeta::new(pending_pda, false),
            AccountMeta::new_readonly(solana_system_interface::program::id(), false),
        ],
    );
    let res2 = mollusk.process_instruction(
        &ix2,
        &[
            (env.payer, res1.get_account(&env.payer).unwrap().clone()),
            (
                env.guardian_set_pda,
                res1.get_account(&env.guardian_set_pda).unwrap().clone(),
            ),
            (pending_pda, res1.get_account(&pending_pda).unwrap().clone()),
            keyed_account_for_system_program(),
        ],
    );
    assert_eq!(res2.program_result, custom(OracleQuorumError::DuplicateGuardian));
}

#[test]
fn adv_03_below_threshold_price_update_rejected() {
    let program_id = Address::new_unique();
    let mollusk = setup_mollusk(&program_id);
    let env = create_guardian_set(&mollusk, program_id, 1, 3, 5);

    let payload = sample_price_payload(1, 18_500_000_000, 1_766_300_200, 484_200_020);
    let (feed_pda, _) =
        Address::find_program_address(&[PRICE_FEED_SEED, &payload.feed_id], &program_id);
    let msg = price_update_digest(
        program_id.as_array(),
        env.guardian_set_pda.as_array(),
        1,
        &payload.feed_id,
        payload.price,
        payload.conf,
        payload.expo,
        payload.publish_time,
        payload.publish_slot,
    );
    let sigs = vec![
        env.guardians[0].sign(0, &msg),
        env.guardians[1].sign(0, &msg),
    ];
    let ix = Instruction::new_with_bytes(
        program_id,
        &encode_verify_price_update(&payload, &sigs),
        vec![
            AccountMeta::new(env.payer, true),
            AccountMeta::new(env.guardian_set_pda, false),
            AccountMeta::new(feed_pda, false),
            AccountMeta::new_readonly(solana_system_interface::program::id(), false),
        ],
    );
    let res = mollusk.process_instruction(
        &ix,
        &[
            (env.payer, env.payer_account),
            (env.guardian_set_pda, env.guardian_set_account),
            (feed_pda, system_account(0)),
            keyed_account_for_system_program(),
        ],
    );
    assert_eq!(res.program_result, custom(OracleQuorumError::ThresholdNotMet));
}

#[test]
fn adv_04_below_threshold_vaa_finalization_rejected() {
    let program_id = Address::new_unique();
    let mollusk = setup_mollusk(&program_id);
    let env = create_guardian_set(&mollusk, program_id, 4, 13, 19);

    let header = sample_vaa_header(4, 4001, 0x44);
    let vaa_hash = compute_vaa_hash(
        program_id.as_array(),
        env.guardian_set_pda.as_array(),
        4,
        header.emitter_chain,
        &header.emitter_address,
        header.sequence,
        &header.payload_hash,
    );
    let msg16 = vaa_hash_to_msg16(&vaa_hash);
    let (pending_pda, _) =
        Address::find_program_address(&[PENDING_VAA_SEED, &vaa_hash], &program_id);
    let (final_pda, _) = Address::find_program_address(
        &[
            FINALIZED_VAA_SEED,
            &header.emitter_chain.to_le_bytes(),
            &header.emitter_address,
            &header.sequence.to_le_bytes(),
        ],
        &program_id,
    );

    // Only 12 of 19 signatures posted
    let sigs: Vec<GuardianSigItem> = (0..12usize)
        .map(|g| env.guardians[g].sign(0, &msg16))
        .collect();
    let post_ix = Instruction::new_with_bytes(
        program_id,
        &encode_post_vaa_signatures(&header, &sigs),
        vec![
            AccountMeta::new(env.payer, true),
            AccountMeta::new(env.guardian_set_pda, false),
            AccountMeta::new(pending_pda, false),
            AccountMeta::new_readonly(solana_system_interface::program::id(), false),
        ],
    );
    let post_res = mollusk.process_instruction(
        &post_ix,
        &[
            (env.payer, env.payer_account),
            (env.guardian_set_pda, env.guardian_set_account),
            (pending_pda, system_account(0)),
            keyed_account_for_system_program(),
        ],
    );
    assert_eq!(post_res.program_result, ProgramResult::Success);

    let fin_ix = Instruction::new_with_bytes(
        program_id,
        &encode_finalize_vaa(&vaa_hash),
        vec![
            AccountMeta::new(env.payer, true),
            AccountMeta::new_readonly(env.guardian_set_pda, false),
            AccountMeta::new(pending_pda, false),
            AccountMeta::new(final_pda, false),
            AccountMeta::new_readonly(solana_system_interface::program::id(), false),
        ],
    );
    let fin_res = mollusk.process_instruction(
        &fin_ix,
        &[
            (env.payer, post_res.get_account(&env.payer).unwrap().clone()),
            (
                env.guardian_set_pda,
                post_res.get_account(&env.guardian_set_pda).unwrap().clone(),
            ),
            (pending_pda, post_res.get_account(&pending_pda).unwrap().clone()),
            (final_pda, system_account(0)),
            keyed_account_for_system_program(),
        ],
    );
    assert_eq!(fin_res.program_result, custom(OracleQuorumError::ThresholdNotMet));
}

#[test]
fn adv_05_forged_wots_signature_rejected() {
    let program_id = Address::new_unique();
    let mollusk = setup_mollusk(&program_id);
    let env = create_guardian_set(&mollusk, program_id, 1, 3, 5);

    let payload = sample_price_payload(1, 18_500_000_000, 1_766_300_300, 484_200_030);
    let (feed_pda, _) =
        Address::find_program_address(&[PRICE_FEED_SEED, &payload.feed_id], &program_id);
    let msg = price_update_digest(
        program_id.as_array(),
        env.guardian_set_pda.as_array(),
        1,
        &payload.feed_id,
        payload.price,
        payload.conf,
        payload.expo,
        payload.publish_time,
        payload.publish_slot,
    );
    let mut bad_sig = env.guardians[1].sign(0, &msg);
    bad_sig.wots_sig[17] ^= 0x01; // 1-bit tamper

    let sigs = vec![
        env.guardians[0].sign(0, &msg),
        bad_sig,
        env.guardians[2].sign(0, &msg),
    ];
    let ix = Instruction::new_with_bytes(
        program_id,
        &encode_verify_price_update(&payload, &sigs),
        vec![
            AccountMeta::new(env.payer, true),
            AccountMeta::new(env.guardian_set_pda, false),
            AccountMeta::new(feed_pda, false),
            AccountMeta::new_readonly(solana_system_interface::program::id(), false),
        ],
    );
    let res = mollusk.process_instruction(
        &ix,
        &[
            (env.payer, env.payer_account),
            (env.guardian_set_pda, env.guardian_set_account),
            (feed_pda, system_account(0)),
            keyed_account_for_system_program(),
        ],
    );
    assert_eq!(res.program_result, custom(OracleQuorumError::InvalidPqSignature));
}

#[test]
fn adv_06_wrong_merkle_proof_rejected() {
    let program_id = Address::new_unique();
    let mollusk = setup_mollusk(&program_id);
    let env = create_guardian_set(&mollusk, program_id, 1, 3, 5);

    let payload = sample_price_payload(1, 18_500_000_000, 1_766_300_400, 484_200_040);
    let (feed_pda, _) =
        Address::find_program_address(&[PRICE_FEED_SEED, &payload.feed_id], &program_id);
    let msg = price_update_digest(
        program_id.as_array(),
        env.guardian_set_pda.as_array(),
        1,
        &payload.feed_id,
        payload.price,
        payload.conf,
        payload.expo,
        payload.publish_time,
        payload.publish_slot,
    );
    let mut bad_proof = env.guardians[2].sign(0, &msg);
    bad_proof.merkle_proof[63] ^= 0x80; // 1-bit tamper in Merkle sibling

    let sigs = vec![
        env.guardians[0].sign(0, &msg),
        env.guardians[1].sign(0, &msg),
        bad_proof,
    ];
    let ix = Instruction::new_with_bytes(
        program_id,
        &encode_verify_price_update(&payload, &sigs),
        vec![
            AccountMeta::new(env.payer, true),
            AccountMeta::new(env.guardian_set_pda, false),
            AccountMeta::new(feed_pda, false),
            AccountMeta::new_readonly(solana_system_interface::program::id(), false),
        ],
    );
    let res = mollusk.process_instruction(
        &ix,
        &[
            (env.payer, env.payer_account),
            (env.guardian_set_pda, env.guardian_set_account),
            (feed_pda, system_account(0)),
            keyed_account_for_system_program(),
        ],
    );
    assert_eq!(res.program_result, custom(OracleQuorumError::InvalidPqSignature));
}

#[test]
fn adv_07_stale_publish_time_rollback_rejected() {
    let program_id = Address::new_unique();
    let mollusk = setup_mollusk(&program_id);
    let env = create_guardian_set(&mollusk, program_id, 1, 3, 5);

    let p1 = sample_price_payload(1, 18_500_000_000, 1_766_300_500, 484_200_050);
    let (feed_pda, _) =
        Address::find_program_address(&[PRICE_FEED_SEED, &p1.feed_id], &program_id);
    let m1 = price_update_digest(
        program_id.as_array(),
        env.guardian_set_pda.as_array(),
        1,
        &p1.feed_id,
        p1.price,
        p1.conf,
        p1.expo,
        p1.publish_time,
        p1.publish_slot,
    );
    let sigs1 = vec![
        env.guardians[0].sign(0, &m1),
        env.guardians[1].sign(0, &m1),
        env.guardians[2].sign(0, &m1),
    ];
    let res1 = mollusk.process_instruction(
        &Instruction::new_with_bytes(
            program_id,
            &encode_verify_price_update(&p1, &sigs1),
            vec![
                AccountMeta::new(env.payer, true),
                AccountMeta::new(env.guardian_set_pda, false),
                AccountMeta::new(feed_pda, false),
                AccountMeta::new_readonly(solana_system_interface::program::id(), false),
            ],
        ),
        &[
            (env.payer, env.payer_account),
            (env.guardian_set_pda, env.guardian_set_account),
            (feed_pda, system_account(0)),
            keyed_account_for_system_program(),
        ],
    );
    assert_eq!(res1.program_result, ProgramResult::Success);

    // Attempt rollback with older publish_time (even with valid fresh PQ signatures!)
    let p_stale = sample_price_payload(1, 10_000_000_000, 1_766_300_499, 484_200_051);
    let m_stale = price_update_digest(
        program_id.as_array(),
        env.guardian_set_pda.as_array(),
        1,
        &p_stale.feed_id,
        p_stale.price,
        p_stale.conf,
        p_stale.expo,
        p_stale.publish_time,
        p_stale.publish_slot,
    );
    let sigs_stale = vec![
        env.guardians[0].sign(1, &m_stale),
        env.guardians[1].sign(1, &m_stale),
        env.guardians[2].sign(1, &m_stale),
    ];
    let res2 = mollusk.process_instruction(
        &Instruction::new_with_bytes(
            program_id,
            &encode_verify_price_update(&p_stale, &sigs_stale),
            vec![
                AccountMeta::new(env.payer, true),
                AccountMeta::new(env.guardian_set_pda, false),
                AccountMeta::new(feed_pda, false),
                AccountMeta::new_readonly(solana_system_interface::program::id(), false),
            ],
        ),
        &[
            (env.payer, res1.get_account(&env.payer).unwrap().clone()),
            (
                env.guardian_set_pda,
                res1.get_account(&env.guardian_set_pda).unwrap().clone(),
            ),
            (feed_pda, res1.get_account(&feed_pda).unwrap().clone()),
            keyed_account_for_system_program(),
        ],
    );
    assert_eq!(res2.program_result, custom(OracleQuorumError::StalePublishTime));
}

#[test]
fn adv_08_vaa_sequence_replay_rejected_even_with_different_payload() {
    let program_id = Address::new_unique();
    let mollusk = setup_mollusk(&program_id);
    let env = create_guardian_set(&mollusk, program_id, 4, 3, 5);

    let h1 = sample_vaa_header(4, 7777, 0xAA);
    let vh1 = compute_vaa_hash(
        program_id.as_array(),
        env.guardian_set_pda.as_array(),
        4,
        h1.emitter_chain,
        &h1.emitter_address,
        h1.sequence,
        &h1.payload_hash,
    );
    let (p1_pda, _) = Address::find_program_address(&[PENDING_VAA_SEED, &vh1], &program_id);
    let (final_pda, _) = Address::find_program_address(
        &[
            FINALIZED_VAA_SEED,
            &h1.emitter_chain.to_le_bytes(),
            &h1.emitter_address,
            &h1.sequence.to_le_bytes(),
        ],
        &program_id,
    );
    let m1 = vaa_hash_to_msg16(&vh1);
    let sigs1: Vec<_> = (0..3).map(|g| env.guardians[g].sign(0, &m1)).collect();
    let r1 = mollusk.process_instruction(
        &Instruction::new_with_bytes(
            program_id,
            &encode_post_vaa_signatures(&h1, &sigs1),
            vec![
                AccountMeta::new(env.payer, true),
                AccountMeta::new(env.guardian_set_pda, false),
                AccountMeta::new(p1_pda, false),
                AccountMeta::new_readonly(solana_system_interface::program::id(), false),
            ],
        ),
        &[
            (env.payer, env.payer_account),
            (env.guardian_set_pda, env.guardian_set_account),
            (p1_pda, system_account(0)),
            keyed_account_for_system_program(),
        ],
    );
    assert_eq!(r1.program_result, ProgramResult::Success);

    let f1 = mollusk.process_instruction(
        &Instruction::new_with_bytes(
            program_id,
            &encode_finalize_vaa(&vh1),
            vec![
                AccountMeta::new(env.payer, true),
                AccountMeta::new_readonly(env.guardian_set_pda, false),
                AccountMeta::new(p1_pda, false),
                AccountMeta::new(final_pda, false),
                AccountMeta::new_readonly(solana_system_interface::program::id(), false),
            ],
        ),
        &[
            (env.payer, r1.get_account(&env.payer).unwrap().clone()),
            (
                env.guardian_set_pda,
                r1.get_account(&env.guardian_set_pda).unwrap().clone(),
            ),
            (p1_pda, r1.get_account(&p1_pda).unwrap().clone()),
            (final_pda, system_account(0)),
            keyed_account_for_system_program(),
        ],
    );
    assert_eq!(f1.program_result, ProgramResult::Success);

    // Same (emitter_chain, emitter_address, sequence=7777) with DIFFERENT payload_hash!
    let h2 = sample_vaa_header(4, 7777, 0xBB);
    let vh2 = compute_vaa_hash(
        program_id.as_array(),
        env.guardian_set_pda.as_array(),
        4,
        h2.emitter_chain,
        &h2.emitter_address,
        h2.sequence,
        &h2.payload_hash,
    );
    let (p2_pda, _) = Address::find_program_address(&[PENDING_VAA_SEED, &vh2], &program_id);
    let m2 = vaa_hash_to_msg16(&vh2);
    let sigs2: Vec<_> = (0..3).map(|g| env.guardians[g].sign(1, &m2)).collect();
    let r2 = mollusk.process_instruction(
        &Instruction::new_with_bytes(
            program_id,
            &encode_post_vaa_signatures(&h2, &sigs2),
            vec![
                AccountMeta::new(env.payer, true),
                AccountMeta::new(env.guardian_set_pda, false),
                AccountMeta::new(p2_pda, false),
                AccountMeta::new_readonly(solana_system_interface::program::id(), false),
            ],
        ),
        &[
            (env.payer, f1.get_account(&env.payer).unwrap().clone()),
            (
                env.guardian_set_pda,
                f1.get_account(&env.guardian_set_pda).unwrap().clone(),
            ),
            (p2_pda, system_account(0)),
            keyed_account_for_system_program(),
        ],
    );
    assert_eq!(r2.program_result, ProgramResult::Success);

    // Finalize must fail because final_pda for (emitter_chain, emitter_address, seq=7777) already exists
    let f2 = mollusk.process_instruction(
        &Instruction::new_with_bytes(
            program_id,
            &encode_finalize_vaa(&vh2),
            vec![
                AccountMeta::new(env.payer, true),
                AccountMeta::new_readonly(env.guardian_set_pda, false),
                AccountMeta::new(p2_pda, false),
                AccountMeta::new(final_pda, false),
                AccountMeta::new_readonly(solana_system_interface::program::id(), false),
            ],
        ),
        &[
            (env.payer, r2.get_account(&env.payer).unwrap().clone()),
            (
                env.guardian_set_pda,
                r2.get_account(&env.guardian_set_pda).unwrap().clone(),
            ),
            (p2_pda, r2.get_account(&p2_pda).unwrap().clone()),
            (final_pda, f1.get_account(&final_pda).unwrap().clone()),
            keyed_account_for_system_program(),
        ],
    );
    assert_eq!(f2.program_result, custom(OracleQuorumError::VaaAlreadyFinalized));
}

#[test]
fn adv_09_wrong_guardian_set_epoch_rejected() {
    let program_id = Address::new_unique();
    let mollusk = setup_mollusk(&program_id);
    let env = create_guardian_set(&mollusk, program_id, 2, 3, 5);

    // Payload claims set_index = 1 while account is set_index = 2
    let payload = sample_price_payload(1, 18_500_000_000, 1_766_300_600, 484_200_060);
    let (feed_pda, _) =
        Address::find_program_address(&[PRICE_FEED_SEED, &payload.feed_id], &program_id);
    let msg = price_update_digest(
        program_id.as_array(),
        env.guardian_set_pda.as_array(),
        1,
        &payload.feed_id,
        payload.price,
        payload.conf,
        payload.expo,
        payload.publish_time,
        payload.publish_slot,
    );
    let sigs: Vec<_> = (0..3).map(|g| env.guardians[g].sign(0, &msg)).collect();
    let res = mollusk.process_instruction(
        &Instruction::new_with_bytes(
            program_id,
            &encode_verify_price_update(&payload, &sigs),
            vec![
                AccountMeta::new(env.payer, true),
                AccountMeta::new(env.guardian_set_pda, false),
                AccountMeta::new(feed_pda, false),
                AccountMeta::new_readonly(solana_system_interface::program::id(), false),
            ],
        ),
        &[
            (env.payer, env.payer_account),
            (env.guardian_set_pda, env.guardian_set_account),
            (feed_pda, system_account(0)),
            keyed_account_for_system_program(),
        ],
    );
    assert_eq!(res.program_result, custom(OracleQuorumError::GuardianSetMismatch));
}

#[test]
fn adv_10_wrong_domain_separator_cross_protocol_replay_rejected() {
    let program_id = Address::new_unique();
    let mollusk = setup_mollusk(&program_id);
    let env = create_guardian_set(&mollusk, program_id, 1, 3, 5);

    // Guardians sign a VAA digest, attacker tries to submit those sigs as a PriceUpdate
    let header = sample_vaa_header(1, 500, 0x55);
    let vaa_hash = compute_vaa_hash(
        program_id.as_array(),
        env.guardian_set_pda.as_array(),
        1,
        header.emitter_chain,
        &header.emitter_address,
        header.sequence,
        &header.payload_hash,
    );
    let vaa_msg = vaa_hash_to_msg16(&vaa_hash);
    let vaa_sigs: Vec<_> = (0..3).map(|g| env.guardians[g].sign(0, &vaa_msg)).collect();

    let payload = sample_price_payload(1, 99_999_000_000, 1_766_300_700, 484_200_070);
    let (feed_pda, _) =
        Address::find_program_address(&[PRICE_FEED_SEED, &payload.feed_id], &program_id);
    let res = mollusk.process_instruction(
        &Instruction::new_with_bytes(
            program_id,
            &encode_verify_price_update(&payload, &vaa_sigs),
            vec![
                AccountMeta::new(env.payer, true),
                AccountMeta::new(env.guardian_set_pda, false),
                AccountMeta::new(feed_pda, false),
                AccountMeta::new_readonly(solana_system_interface::program::id(), false),
            ],
        ),
        &[
            (env.payer, env.payer_account),
            (env.guardian_set_pda, env.guardian_set_account),
            (feed_pda, system_account(0)),
            keyed_account_for_system_program(),
        ],
    );
    assert_eq!(res.program_result, custom(OracleQuorumError::InvalidPqSignature));
}

#[test]
fn adv_11_ots_key_reuse_rejected() {
    let program_id = Address::new_unique();
    let mollusk = setup_mollusk(&program_id);
    let env = create_guardian_set(&mollusk, program_id, 1, 3, 5);

    let p1 = sample_price_payload(1, 18_500_000_000, 1_766_300_800, 484_200_080);
    let (feed_pda, _) =
        Address::find_program_address(&[PRICE_FEED_SEED, &p1.feed_id], &program_id);
    let m1 = price_update_digest(
        program_id.as_array(),
        env.guardian_set_pda.as_array(),
        1,
        &p1.feed_id,
        p1.price,
        p1.conf,
        p1.expo,
        p1.publish_time,
        p1.publish_slot,
    );
    let sigs1: Vec<_> = (0..3).map(|g| env.guardians[g].sign(0, &m1)).collect();
    let r1 = mollusk.process_instruction(
        &Instruction::new_with_bytes(
            program_id,
            &encode_verify_price_update(&p1, &sigs1),
            vec![
                AccountMeta::new(env.payer, true),
                AccountMeta::new(env.guardian_set_pda, false),
                AccountMeta::new(feed_pda, false),
                AccountMeta::new_readonly(solana_system_interface::program::id(), false),
            ],
        ),
        &[
            (env.payer, env.payer_account),
            (env.guardian_set_pda, env.guardian_set_account),
            (feed_pda, system_account(0)),
            keyed_account_for_system_program(),
        ],
    );
    assert_eq!(r1.program_result, ProgramResult::Success);

    // Guardian 0 tries to reuse ots_index = 0 on a newer price update
    let p2 = sample_price_payload(1, 18_600_000_000, 1_766_300_801, 484_200_085);
    let m2 = price_update_digest(
        program_id.as_array(),
        env.guardian_set_pda.as_array(),
        1,
        &p2.feed_id,
        p2.price,
        p2.conf,
        p2.expo,
        p2.publish_time,
        p2.publish_slot,
    );
    let sigs2 = vec![
        env.guardians[0].sign(0, &m2), // reused!
        env.guardians[1].sign(1, &m2),
        env.guardians[2].sign(1, &m2),
    ];
    let r2 = mollusk.process_instruction(
        &Instruction::new_with_bytes(
            program_id,
            &encode_verify_price_update(&p2, &sigs2),
            vec![
                AccountMeta::new(env.payer, true),
                AccountMeta::new(env.guardian_set_pda, false),
                AccountMeta::new(feed_pda, false),
                AccountMeta::new_readonly(solana_system_interface::program::id(), false),
            ],
        ),
        &[
            (env.payer, r1.get_account(&env.payer).unwrap().clone()),
            (
                env.guardian_set_pda,
                r1.get_account(&env.guardian_set_pda).unwrap().clone(),
            ),
            (feed_pda, r1.get_account(&feed_pda).unwrap().clone()),
            keyed_account_for_system_program(),
        ],
    );
    assert_eq!(r2.program_result, custom(OracleQuorumError::OtsKeyAlreadyUsed));
}

#[test]
fn adv_12_unauthorized_payer_and_wrong_pda_rejected() {
    let program_id = Address::new_unique();
    let mollusk = setup_mollusk(&program_id);
    let env = create_guardian_set(&mollusk, program_id, 1, 3, 5);

    let payload = sample_price_payload(1, 18_500_000_000, 1_766_300_900, 484_200_090);
    let fake_feed_pda = Address::new_unique();
    let msg = price_update_digest(
        program_id.as_array(),
        env.guardian_set_pda.as_array(),
        1,
        &payload.feed_id,
        payload.price,
        payload.conf,
        payload.expo,
        payload.publish_time,
        payload.publish_slot,
    );
    let sigs: Vec<_> = (0..3).map(|g| env.guardians[g].sign(0, &msg)).collect();

    // Wrong PDA rejected
    let res_pda = mollusk.process_instruction(
        &Instruction::new_with_bytes(
            program_id,
            &encode_verify_price_update(&payload, &sigs),
            vec![
                AccountMeta::new(env.payer, true),
                AccountMeta::new(env.guardian_set_pda, false),
                AccountMeta::new(fake_feed_pda, false),
                AccountMeta::new_readonly(solana_system_interface::program::id(), false),
            ],
        ),
        &[
            (env.payer, env.payer_account.clone()),
            (env.guardian_set_pda, env.guardian_set_account.clone()),
            (fake_feed_pda, system_account(0)),
            keyed_account_for_system_program(),
        ],
    );
    assert_eq!(res_pda.program_result, custom(OracleQuorumError::InvalidPda));

    // Non-signer payer rejected
    let (real_feed_pda, _) =
        Address::find_program_address(&[PRICE_FEED_SEED, &payload.feed_id], &program_id);
    let res_nosig = mollusk.process_instruction(
        &Instruction::new_with_bytes(
            program_id,
            &encode_verify_price_update(&payload, &sigs),
            vec![
                AccountMeta::new(env.payer, false), // not a signer!
                AccountMeta::new(env.guardian_set_pda, false),
                AccountMeta::new(real_feed_pda, false),
                AccountMeta::new_readonly(solana_system_interface::program::id(), false),
            ],
        ),
        &[
            (env.payer, env.payer_account),
            (env.guardian_set_pda, env.guardian_set_account),
            (real_feed_pda, system_account(0)),
            keyed_account_for_system_program(),
        ],
    );
    assert_eq!(res_nosig.program_result, custom(OracleQuorumError::UnauthorizedPayer));
}

// =========================================================================
// BENCHMARK & COMPARATIVE MULTI-SCHEME EXPORT (results.json + results.csv)
// =========================================================================

#[derive(Serialize)]
struct InstructionBench {
    name: String,
    cu: u64,
    ix_bytes: usize,
    tx_wire_bytes: usize,
    fits_legacy_1232: bool,
    fits_txv2_8k: bool,
    fits_txv2_12k: bool,
    fits_cu_1_4m: bool,
}

#[derive(Serialize)]
struct SchemeQuorumRow {
    scheme: String,
    quorum: String,
    threshold: usize,
    total_guardians: usize,
    sig_item_bytes: usize,
    total_sig_bytes: usize,
    est_tx_wire_bytes: usize,
    per_sig_cu: u64,
    total_quorum_cu: u64,
    cu_pct_of_1_4m: f64,
    tx_count_legacy_1232: usize,
    tx_count_txv2_8k: usize,
    tx_count_txv2_12k: usize,
    single_tx_12k_feasible: bool,
    syscalls_required: String,
    source: String,
}

#[derive(Serialize)]
struct BenchmarkReport {
    program_elf_bytes: u64,
    wots_sig_bytes: usize,
    merkle_proof_bytes: usize,
    guardian_sig_item_bytes: usize,
    measured_instructions: Vec<InstructionBench>,
    wormhole_13of19_legacy_total_cu: u64,
    wormhole_13of19_legacy_avg_chunk_cu: u64,
    wormhole_13of19_legacy_tx_count: usize,
    comparative_matrix: Vec<SchemeQuorumRow>,
}

#[test]
fn test_benchmark_and_export_results() {
    let program_id = Address::new_unique();
    let mollusk = setup_mollusk(&program_id);

    let so_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .join("target/deploy/solana_pq_oracle_quorum_program.so");
    let program_elf_bytes = fs::metadata(&so_path).map(|m| m.len()).unwrap_or(0);

    let mut rows: Vec<InstructionBench> = Vec::new();
    let push_row = |rows: &mut Vec<InstructionBench>,
                    name: &str,
                    cu: u64,
                    ix_bytes: usize,
                    num_accounts: usize| {
        let wire = tx_wire_bytes(1, num_accounts, ix_bytes);
        rows.push(InstructionBench {
            name: name.to_string(),
            cu,
            ix_bytes,
            tx_wire_bytes: wire,
            fits_legacy_1232: wire <= LEGACY_TX_MAX,
            fits_txv2_8k: wire <= TXV2_8K_MAX,
            fits_txv2_12k: wire <= TXV2_12K_MAX,
            fits_cu_1_4m: cu <= CU_CAP,
        });
    };

    // 1. InitializeGuardianSet (5 guardians, Pyth 3-of-5)
    let env5 = create_guardian_set(&mollusk, program_id, 10, 3, 5);
    push_row(&mut rows, "InitializeGuardianSet (3-of-5)", env5.init_cu, env5.init_ix_bytes, 4);

    // 2. InitializeGuardianSet (19 guardians, Wormhole 13-of-19)
    let mut env19_leg = create_guardian_set(&mollusk, program_id, 11, 13, 19);
    push_row(&mut rows, "InitializeGuardianSet (13-of-19)", env19_leg.init_cu, env19_leg.init_ix_bytes, 4);

    // 3. Pyth 3-of-5 VerifyPriceUpdate (single TxV2)
    let payload = sample_price_payload(10, 18_542_000_000, 1_766_301_000, 484_200_100);
    let (feed_pda, _) =
        Address::find_program_address(&[PRICE_FEED_SEED, &payload.feed_id], &program_id);
    let msg_p = price_update_digest(
        program_id.as_array(),
        env5.guardian_set_pda.as_array(),
        10,
        &payload.feed_id,
        payload.price,
        payload.conf,
        payload.expo,
        payload.publish_time,
        payload.publish_slot,
    );
    let sigs_p: Vec<_> = (0..3).map(|g| env5.guardians[g].sign(0, &msg_p)).collect();
    let ix_p_data = encode_verify_price_update(&payload, &sigs_p);
    let res_p = mollusk.process_instruction(
        &Instruction::new_with_bytes(
            program_id,
            &ix_p_data,
            vec![
                AccountMeta::new(env5.payer, true),
                AccountMeta::new(env5.guardian_set_pda, false),
                AccountMeta::new(feed_pda, false),
                AccountMeta::new_readonly(solana_system_interface::program::id(), false),
            ],
        ),
        &[
            (env5.payer, env5.payer_account.clone()),
            (env5.guardian_set_pda, env5.guardian_set_account.clone()),
            (feed_pda, system_account(0)),
            keyed_account_for_system_program(),
        ],
    );
    assert_eq!(res_p.program_result, ProgramResult::Success);
    push_row(
        &mut rows,
        "VerifyPriceUpdate (3-of-5 Pyth, 1 TxV2)",
        res_p.compute_units_consumed,
        ix_p_data.len(),
        5,
    );

    // 4. Wormhole 13-of-19 chunked legacy (13 x 1-guardian PostVaaSignatures + 1 FinalizeVaa)
    let hdr_leg = sample_vaa_header(11, 9001, 0x77);
    let vh_leg = compute_vaa_hash(
        program_id.as_array(),
        env19_leg.guardian_set_pda.as_array(),
        11,
        hdr_leg.emitter_chain,
        &hdr_leg.emitter_address,
        hdr_leg.sequence,
        &hdr_leg.payload_hash,
    );
    let msg_leg = vaa_hash_to_msg16(&vh_leg);
    let (p_leg_pda, _) =
        Address::find_program_address(&[PENDING_VAA_SEED, &vh_leg], &program_id);
    let (f_leg_pda, _) = Address::find_program_address(
        &[
            FINALIZED_VAA_SEED,
            &hdr_leg.emitter_chain.to_le_bytes(),
            &hdr_leg.emitter_address,
            &hdr_leg.sequence.to_le_bytes(),
        ],
        &program_id,
    );
    let mut p_leg_acct = system_account(0);
    let mut chunk_cus: Vec<u64> = Vec::new();
    let mut first_chunk_ix_len = 0usize;
    for g in 0..13usize {
        let sig = env19_leg.guardians[g].sign(0, &msg_leg);
        let d = encode_post_vaa_signatures(&hdr_leg, &[sig]);
        if g == 0 {
            first_chunk_ix_len = d.len();
        }
        let r = mollusk.process_instruction(
            &Instruction::new_with_bytes(
                program_id,
                &d,
                vec![
                    AccountMeta::new(env19_leg.payer, true),
                    AccountMeta::new(env19_leg.guardian_set_pda, false),
                    AccountMeta::new(p_leg_pda, false),
                    AccountMeta::new_readonly(solana_system_interface::program::id(), false),
                ],
            ),
            &[
                (env19_leg.payer, env19_leg.payer_account.clone()),
                (env19_leg.guardian_set_pda, env19_leg.guardian_set_account.clone()),
                (p_leg_pda, p_leg_acct.clone()),
                keyed_account_for_system_program(),
            ],
        );
        assert_eq!(r.program_result, ProgramResult::Success);
        chunk_cus.push(r.compute_units_consumed);
        env19_leg.payer_account = r.get_account(&env19_leg.payer).unwrap().clone();
        env19_leg.guardian_set_account = r.get_account(&env19_leg.guardian_set_pda).unwrap().clone();
        p_leg_acct = r.get_account(&p_leg_pda).unwrap().clone();
    }
    let avg_chunk_cu = chunk_cus.iter().sum::<u64>() / chunk_cus.len() as u64;
    push_row(
        &mut rows,
        "PostVaaSignatures (1 guardian, legacy tx, chunk 1)",
        chunk_cus[0],
        first_chunk_ix_len,
        5,
    );
    push_row(
        &mut rows,
        "PostVaaSignatures (1 guardian, legacy tx, avg chunks 2-13)",
        chunk_cus[1..].iter().sum::<u64>() / 12,
        first_chunk_ix_len,
        5,
    );

    let fin_data = encode_finalize_vaa(&vh_leg);
    let fin_res = mollusk.process_instruction(
        &Instruction::new_with_bytes(
            program_id,
            &fin_data,
            vec![
                AccountMeta::new(env19_leg.payer, true),
                AccountMeta::new_readonly(env19_leg.guardian_set_pda, false),
                AccountMeta::new(p_leg_pda, false),
                AccountMeta::new(f_leg_pda, false),
                AccountMeta::new_readonly(solana_system_interface::program::id(), false),
            ],
        ),
        &[
            (env19_leg.payer, env19_leg.payer_account.clone()),
            (env19_leg.guardian_set_pda, env19_leg.guardian_set_account.clone()),
            (p_leg_pda, p_leg_acct),
            (f_leg_pda, system_account(0)),
            keyed_account_for_system_program(),
        ],
    );
    assert_eq!(fin_res.program_result, ProgramResult::Success);
    push_row(&mut rows, "FinalizeVaa (anti-replay receipt PDA)", fin_res.compute_units_consumed, fin_data.len(), 6);

    let legacy_total_cu: u64 = chunk_cus.iter().sum::<u64>() + fin_res.compute_units_consumed;

    // 5. Wormhole 13-of-19 single 12 KiB TxV2
    let env19_v2 = create_guardian_set(&mollusk, program_id, 12, 13, 19);
    let hdr_v2 = sample_vaa_header(12, 9002, 0x88);
    let vh_v2 = compute_vaa_hash(
        program_id.as_array(),
        env19_v2.guardian_set_pda.as_array(),
        12,
        hdr_v2.emitter_chain,
        &hdr_v2.emitter_address,
        hdr_v2.sequence,
        &hdr_v2.payload_hash,
    );
    let msg_v2 = vaa_hash_to_msg16(&vh_v2);
    let (p_v2_pda, _) =
        Address::find_program_address(&[PENDING_VAA_SEED, &vh_v2], &program_id);
    let sigs_13: Vec<_> = (0..13).map(|g| env19_v2.guardians[g].sign(0, &msg_v2)).collect();
    let d13 = encode_post_vaa_signatures(&hdr_v2, &sigs_13);
    let r13 = mollusk.process_instruction(
        &Instruction::new_with_bytes(
            program_id,
            &d13,
            vec![
                AccountMeta::new(env19_v2.payer, true),
                AccountMeta::new(env19_v2.guardian_set_pda, false),
                AccountMeta::new(p_v2_pda, false),
                AccountMeta::new_readonly(solana_system_interface::program::id(), false),
            ],
        ),
        &[
            (env19_v2.payer, env19_v2.payer_account),
            (env19_v2.guardian_set_pda, env19_v2.guardian_set_account),
            (p_v2_pda, system_account(0)),
            keyed_account_for_system_program(),
        ],
    );
    assert_eq!(r13.program_result, ProgramResult::Success);
    let wots_13_cu = r13.compute_units_consumed;
    push_row(
        &mut rows,
        "PostVaaSignatures (13-of-19 Wormhole, 1x 12 KiB TxV2)",
        wots_13_cu,
        d13.len(),
        5,
    );

    // Comparative multi-scheme matrix (primary-source verified numbers only)
    let wots_3_cu = res_p.compute_units_consumed;
    let wots_3_wire = tx_wire_bytes(1, 5, ix_p_data.len());
    let wots_13_wire = tx_wire_bytes(1, 5, d13.len());
    let wots_per_sig_cu = wots_13_cu / 13;

    // Falcon-512 (blueshift-gg/vector-falcon512, cargo-build-sbf 4.2.0 --arch v3, 64-sample p50 = 180,258 CU, 666 B sig)
    let falcon_per_sig_cu: u64 = 180_258;
    let falcon_sig_bytes: usize = 666;
    // ML-DSA-44 prepared (blueshift-gg/solana-ml-dsa live Edgenet Exp 1, 267,210 CU, 2,420 B sig)
    let mldsa_prep_cu: u64 = 267_210;
    let mldsa_stateless_cu: u64 = 1_277_217;
    let mldsa_sig_bytes: usize = 2_420;

    let make_row = |scheme: &str,
                    quorum: &str,
                    t: usize,
                    n: usize,
                    sig_b: usize,
                    wire_b: usize,
                    per_cu: u64,
                    tot_cu: u64,
                    tx_leg: usize,
                    tx_8k: usize,
                    tx_12k: usize,
                    syscalls: &str,
                    source: &str|
     -> SchemeQuorumRow {
        SchemeQuorumRow {
            scheme: scheme.to_string(),
            quorum: quorum.to_string(),
            threshold: t,
            total_guardians: n,
            sig_item_bytes: sig_b,
            total_sig_bytes: t * sig_b,
            est_tx_wire_bytes: wire_b,
            per_sig_cu: per_cu,
            total_quorum_cu: tot_cu,
            cu_pct_of_1_4m: (tot_cu as f64 / CU_CAP as f64) * 100.0,
            tx_count_legacy_1232: tx_leg,
            tx_count_txv2_8k: tx_8k,
            tx_count_txv2_12k: tx_12k,
            single_tx_12k_feasible: wire_b <= TXV2_12K_MAX && tot_cu <= CU_CAP,
            syscalls_required: syscalls.to_string(),
            source: source.to_string(),
        }
    };

    let matrix = vec![
        make_row(
            "WOTS+ / Merkle (FIPS 205 width)",
            "Pyth 3-of-5",
            3,
            5,
            GUARDIAN_SIG_ITEM_BYTES,
            wots_3_wire,
            wots_3_cu / 3,
            wots_3_cu,
            4,
            1,
            1,
            "Stock sol_sha256 (0 custom)",
            "Measured SBPF v3 Mollusk (this repo)",
        ),
        make_row(
            "Falcon-512 (NIST FN-DSA)",
            "Pyth 3-of-5",
            3,
            5,
            falcon_sig_bytes,
            tx_wire_bytes(1, 5, 1 + 72 + 1 + 3 * (1 + falcon_sig_bytes)),
            falcon_per_sig_cu,
            3 * falcon_per_sig_cu,
            4,
            1,
            1,
            "Pure sBPF v3 (0 custom)",
            "blueshift-gg/vector-falcon512 p50 (180,258 CU)",
        ),
        make_row(
            "ML-DSA-44 Prepared PDA (FIPS 204)",
            "Pyth 3-of-5",
            3,
            5,
            mldsa_sig_bytes,
            7_687,
            mldsa_prep_cu,
            801_340,
            0, // 2,420 B single sig cannot fit in 1,232 B legacy tx!
            1,
            1,
            "Pure sBPF v3 + 20.5 KB PDA/guardian",
            "Live Edgenet Exp 1 slot 1393825 (801,340 CU / 7,687 B)",
        ),
        make_row(
            "ML-DSA-44 Stateless (FIPS 204)",
            "Pyth 3-of-5",
            3,
            5,
            mldsa_sig_bytes,
            tx_wire_bytes(1, 5, 1 + 72 + 1 + 3 * (mldsa_sig_bytes + 1_312)),
            mldsa_stateless_cu,
            3 * mldsa_stateless_cu,
            0,
            4,
            4,
            "Pure sBPF v3 (exceeds 1.4M CU)",
            "Live Edgenet Exp 1 slot 1393772 (1,277,217 CU/sig)",
        ),
        make_row(
            "WOTS+ / Merkle (FIPS 205 width)",
            "Wormhole 13-of-19",
            13,
            19,
            GUARDIAN_SIG_ITEM_BYTES,
            wots_13_wire,
            wots_per_sig_cu,
            wots_13_cu,
            14,
            2,
            1,
            "Stock sol_sha256 (0 custom)",
            "Measured SBPF v3 Mollusk (this repo)",
        ),
        make_row(
            "Falcon-512 (NIST FN-DSA)",
            "Wormhole 13-of-19",
            13,
            19,
            falcon_sig_bytes,
            tx_wire_bytes(1, 5, 1 + 78 + 1 + 13 * (1 + falcon_sig_bytes)),
            falcon_per_sig_cu,
            13 * falcon_per_sig_cu,
            14,
            3,
            2, // fits 12 KiB wire (9,019 B) but 2.34M CU > 1.4M CU cap -> 2 txs!
            "Pure sBPF v3 (2 txs due to 1.4M CU cap)",
            "blueshift-gg/vector-falcon512 p50 (180,258 CU)",
        ),
        make_row(
            "ML-DSA-44 Prepared PDA (FIPS 204)",
            "Wormhole 13-of-19",
            13,
            19,
            mldsa_sig_bytes,
            tx_wire_bytes(1, 5, 1 + 78 + 1 + 13 * (1 + mldsa_sig_bytes)),
            mldsa_prep_cu,
            13 * mldsa_prep_cu,
            0, // cannot fit even 1 sig in 1,232 B legacy tx
            5, // max 3 sigs per 8 KiB TxV2 -> 5 txs
            4, // max 4 sigs per 12 KiB TxV2 -> 4 txs (and 3.47M CU > 1.4M CU)
            "Pure sBPF v3 + 20.5 KB PDA/guardian (390 KB rent)",
            "Live Edgenet Exp 1 (267,210 CU/sig; 31.5 KB raw sigs)",
        ),
        make_row(
            "ML-DSA-44 Stateless (FIPS 204)",
            "Wormhole 13-of-19",
            13,
            19,
            mldsa_sig_bytes,
            tx_wire_bytes(1, 5, 1 + 78 + 1 + 13 * (mldsa_sig_bytes + 1_312)),
            mldsa_stateless_cu,
            13 * mldsa_stateless_cu,
            0,
            14,
            14,
            "Pure sBPF v3 (16.6M CU total)",
            "Live Edgenet Exp 1 (1,277,217 CU/sig)",
        ),
    ];

    let report = BenchmarkReport {
        program_elf_bytes,
        wots_sig_bytes: WOTS_SIG_BYTES,
        merkle_proof_bytes: MERKLE_PROOF_BYTES,
        guardian_sig_item_bytes: GUARDIAN_SIG_ITEM_BYTES,
        measured_instructions: rows,
        wormhole_13of19_legacy_total_cu: legacy_total_cu,
        wormhole_13of19_legacy_avg_chunk_cu: avg_chunk_cu,
        wormhole_13of19_legacy_tx_count: 14,
        comparative_matrix: matrix,
    };

    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    fs::write(
        root.join("results.json"),
        serde_json::to_string_pretty(&report).unwrap(),
    )
    .unwrap();

    let mut csv = String::from(
        "scheme,quorum,threshold,total_guardians,sig_item_bytes,total_sig_bytes,est_tx_wire_bytes,per_sig_cu,total_quorum_cu,cu_pct_of_1_4m,tx_count_legacy_1232,tx_count_txv2_8k,tx_count_txv2_12k,single_tx_12k_feasible,syscalls_required
",
    );
    for r in &report.comparative_matrix {
        csv.push_str(&format!(
            "\"{}\",\"{}\",{},{},{},{},{},{},{},{:.2},{},{},{},{},\"{}\"\n",
            r.scheme,
            r.quorum,
            r.threshold,
            r.total_guardians,
            r.sig_item_bytes,
            r.total_sig_bytes,
            r.est_tx_wire_bytes,
            r.per_sig_cu,
            r.total_quorum_cu,
            r.cu_pct_of_1_4m,
            r.tx_count_legacy_1232,
            r.tx_count_txv2_8k,
            r.tx_count_txv2_12k,
            r.single_tx_12k_feasible,
            r.syscalls_required
        ));
    }
    fs::write(root.join("results.csv"), csv).unwrap();

    println!("=== BENCHMARK SUMMARY ===");
    println!("ELF bytes: {}", report.program_elf_bytes);
    for m in &report.measured_instructions {
        println!(
            "{}: {} CU | ix {} B | wire {} B | leg={} 8k={} 12k={} cu_ok={}",
            m.name,
            m.cu,
            m.ix_bytes,
            m.tx_wire_bytes,
            m.fits_legacy_1232,
            m.fits_txv2_8k,
            m.fits_txv2_12k,
            m.fits_cu_1_4m
        );
    }
}
