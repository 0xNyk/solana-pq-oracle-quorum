//! Live Solana Edgenet client for the PQ Oracle & Bridge Guardian Quorum Verifier.
//!
//! Reads payer keypair path from EDGENET_PAYER_KEYPAIR (never committed in repo).
//! Executes:
//! 1. InitializeGuardianSet (Pyth 3-of-5, set_index = 1)
//! 2. InitializeGuardianSet (Wormhole 13-of-19, set_index = 2)
//! 3. Full Wormhole 13-of-19 chunked legacy VAA flow (13 x 1,008 B PostVaaSignatures + FinalizeVaa)
//! 4. Verifies FinalizedVaaState PDA on-chain via getAccountInfo
//! 5. Probes legacy 1,232 B cap with Pyth 3-of-5 (2,318 B) and exports instruction JSON for TxV2 runner.

use base64::Engine;
use serde::Serialize;
use serde_json::{json, Value};
use solana_address::Address;
use solana_hash::Hash;
use solana_instruction::{AccountMeta, Instruction};
use solana_keypair::Keypair;
use solana_message::Message;
use solana_pq_oracle_quorum_interface::{
    instruction::{
        encode_finalize_vaa, encode_initialize_guardian_set, encode_post_vaa_signatures,
        encode_verify_price_update, GuardianSigItem, PriceUpdatePayload, VaaHeader,
    },
    state::{
        FinalizedVaaState, FINALIZED_VAA_SEED, GUARDIAN_SET_SEED, OTS_KEY_COUNT,
        PENDING_VAA_SEED, PRICE_FEED_SEED,
    },
    wots::{
        build_guardian_merkle_tree, compute_vaa_hash, derive_guardian_pub_seed, merkle_proof_for,
        price_update_digest, vaa_hash_to_msg16, wots_sign,
    },
};
use solana_signer::Signer;
use solana_transaction::Transaction;
use std::env;
use std::fs;
use std::process::Command;
use std::str::FromStr;
use std::thread;
use std::time::Duration;

const DEFAULT_RPC_URL: &str = "https://edgenet.solana.com";
const DEFAULT_PROGRAM_ID: &str = "4y3GedtT2dARUaTNMD5XDetmuABZp3yks2mPgPYiXGSK";
const DEFAULT_DEPLOY_SIG: &str =
    "619TNgkGgc1pwVstUWijqNqUsSowZdGLtQnRBqaNhqtRkzSuWJVpZVHYZj2SYXkoPHSHAkkfP8wXugNLiKKQdE9N";

fn explorer_tx(sig: &str) -> String {
    format!(
        "https://explorer.solana.com/tx/{}?cluster=custom&customUrl=https%3A%2F%2Fedgenet.solana.com",
        sig
    )
}

fn explorer_addr(addr: &str) -> String {
    format!(
        "https://explorer.solana.com/address/{}?cluster=custom&customUrl=https%3A%2F%2Fedgenet.solana.com",
        addr
    )
}

fn rpc(rpc_url: &str, method: &str, params: Value) -> Value {
    let body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": method,
        "params": params
    })
    .to_string();

    for attempt in 0..6 {
        let out = Command::new("curl")
            .args([
                "-sS",
                "-X",
                "POST",
                "-H",
                "Content-Type: application/json",
                "-d",
                &body,
                rpc_url,
            ])
            .output()
            .expect("curl failed");
        if out.status.success() {
            if let Ok(v) = serde_json::from_slice::<Value>(&out.stdout) {
                return v;
            }
        }
        eprintln!("RPC retry {} for {}", attempt + 1, method);
        thread::sleep(Duration::from_millis(400));
    }
    panic!("RPC {} failed after retries", method);
}

fn get_balance(rpc_url: &str, pubkey: &Address) -> u64 {
    let r = rpc(
        rpc_url,
        "getBalance",
        json!([pubkey.to_string(), { "commitment": "confirmed" }]),
    );
    r["result"]["value"].as_u64().unwrap_or(0)
}

fn get_latest_blockhash(rpc_url: &str) -> Hash {
    let r = rpc(
        rpc_url,
        "getLatestBlockhash",
        json!([{ "commitment": "confirmed" }]),
    );
    let bh = r["result"]["value"]["blockhash"]
        .as_str()
        .expect("missing blockhash");
    Hash::from_str(bh).expect("invalid blockhash")
}

fn wait_confirm(rpc_url: &str, sig: &str) -> Value {
    for _ in 0..120 {
        let r = rpc(
            rpc_url,
            "getSignatureStatuses",
            json!([[sig], { "searchTransactionHistory": true }]),
        );
        let st = &r["result"]["value"][0];
        if !st.is_null() {
            if !st["err"].is_null() {
                panic!("Transaction {} failed: {}", sig, st["err"]);
            }
            let cs = st["confirmationStatus"].as_str().unwrap_or("");
            if cs == "confirmed" || cs == "finalized" {
                return st.clone();
            }
        }
        thread::sleep(Duration::from_millis(250));
    }
    panic!("Timed out waiting for confirmation of {}", sig);
}

fn get_tx_meta(rpc_url: &str, sig: &str) -> Value {
    for _ in 0..30 {
        let r = rpc(
            rpc_url,
            "getTransaction",
            json!([sig, { "encoding": "json", "maxSupportedTransactionVersion": 2, "commitment": "confirmed" }]),
        );
        if !r["result"].is_null() {
            return r["result"].clone();
        }
        thread::sleep(Duration::from_millis(300));
    }
    panic!("Could not fetch getTransaction for {}", sig);
}

#[derive(Serialize)]
struct TxReceipt {
    step: String,
    instruction: String,
    signature: String,
    explorer_url: String,
    slot: u64,
    fee_lamports: u64,
    compute_units_consumed: u64,
    wire_bytes: Option<usize>,
    status: String,
}

fn send_legacy_tx(
    rpc_url: &str,
    payer: &Keypair,
    ix: Instruction,
    step: &str,
    label: &str,
) -> TxReceipt {
    let bh = get_latest_blockhash(rpc_url);
    let msg = Message::new(&[ix], Some(&payer.pubkey()));
    let tx = Transaction::new(&[payer], msg, bh);
    let wire = bincode::serialize(&tx).expect("serialize tx");
    let wire_bytes = wire.len();
    let b64 = base64::engine::general_purpose::STANDARD.encode(&wire);

    let r = rpc(
        rpc_url,
        "sendTransaction",
        json!([b64, { "encoding": "base64", "preflightCommitment": "confirmed" }]),
    );
    if !r["error"].is_null() {
        panic!("sendTransaction {} failed: {}", label, r["error"]);
    }
    let sig = r["result"].as_str().expect("missing sig").to_string();
    wait_confirm(rpc_url, &sig);
    thread::sleep(Duration::from_millis(300));
    let meta = get_tx_meta(rpc_url, &sig);
    let slot = meta["slot"].as_u64().unwrap_or(0);
    let cu = meta["meta"]["computeUnitsConsumed"].as_u64().unwrap_or(0);
    let fee = meta["meta"]["fee"].as_u64().unwrap_or(0);

    println!(
        "[{}] {} | slot {} | {} CU | {} B wire | {}",
        step, label, slot, cu, wire_bytes, sig
    );

    TxReceipt {
        step: step.to_string(),
        instruction: label.to_string(),
        explorer_url: explorer_tx(&sig),
        signature: sig,
        slot,
        fee_lamports: fee,
        compute_units_consumed: cu,
        wire_bytes: Some(wire_bytes),
        status: "confirmed".to_string(),
    }
}

struct GuardianKey {
    index: u8,
    master_seed: [u8; 32],
    pub_seed: [u8; 32],
    root: [u8; 32],
    leaves: [[u8; 32]; OTS_KEY_COUNT],
}

impl GuardianKey {
    fn new(program_id: &Address, gs_pda: &Address, set_index: u32, index: u8) -> Self {
        let mut master_seed = [0u8; 32];
        master_seed[0] = index.wrapping_add(1);
        master_seed[1] = (set_index & 0xff) as u8;
        master_seed[31] = 0x5A ^ index;
        let pub_seed = derive_guardian_pub_seed(
            program_id.as_array(),
            gs_pda.as_array(),
            set_index,
            index,
        );
        let (root, leaves) = build_guardian_merkle_tree(&master_seed, &pub_seed);
        Self {
            index,
            master_seed,
            pub_seed,
            root,
            leaves,
        }
    }

    fn sign(&self, ots_index: u8, msg16: &[u8; 16]) -> GuardianSigItem {
        GuardianSigItem {
            guardian_index: self.index,
            ots_index,
            wots_sig: wots_sign(&self.master_seed, &self.pub_seed, ots_index, msg16),
            merkle_proof: merkle_proof_for(&self.leaves, ots_index),
        }
    }
}

fn load_keypair(path: &str) -> Keypair {
    let raw = fs::read_to_string(path).expect("read keypair json");
    let bytes: Vec<u8> = serde_json::from_str(&raw).expect("parse keypair json");
    Keypair::try_from(bytes.as_slice()).expect("valid keypair bytes")
}

fn main() {
    let rpc_url = env::var("EDGENET_RPC_URL").unwrap_or_else(|_| DEFAULT_RPC_URL.to_string());
    let program_id_str =
        env::var("EDGENET_PROGRAM_ID").unwrap_or_else(|_| DEFAULT_PROGRAM_ID.to_string());
    let deploy_sig =
        env::var("EDGENET_DEPLOY_SIG").unwrap_or_else(|_| DEFAULT_DEPLOY_SIG.to_string());
    let payer_path =
        env::var("EDGENET_PAYER_KEYPAIR").expect("Set EDGENET_PAYER_KEYPAIR env var");
    let out_path = env::var("EDGENET_RECEIPTS_OUT")
        .unwrap_or_else(|_| {
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../edgenet_receipts.json")
                .to_string_lossy()
                .into_owned()
        });
    let txv2_ix_out = env::var("TXV2_IX_OUT")
        .unwrap_or_else(|_| "/tmp/pyth_3of5_txv2_ix.json".to_string());

    let program_id = Address::from_str(&program_id_str).expect("valid program id");
    let payer = load_keypair(&payer_path);
    let bal_before = get_balance(&rpc_url, &payer.pubkey());
    println!(
        "Live Edgenet run | program={} | payer={} | balance={} lamports",
        program_id,
        payer.pubkey(),
        bal_before
    );

    // Fetch deploy tx metadata
    let deploy_meta = get_tx_meta(&rpc_url, &deploy_sig);
    let deploy_receipt = TxReceipt {
        step: "0".to_string(),
        instruction: "DeployProgram".to_string(),
        explorer_url: explorer_tx(&deploy_sig),
        signature: deploy_sig.clone(),
        slot: deploy_meta["slot"].as_u64().unwrap_or(0),
        fee_lamports: deploy_meta["meta"]["fee"].as_u64().unwrap_or(0),
        compute_units_consumed: deploy_meta["meta"]["computeUnitsConsumed"]
            .as_u64()
            .unwrap_or(0),
        wire_bytes: None,
        status: "confirmed".to_string(),
    };
    println!(
        "[0] DeployProgram | slot {} | {} CU",
        deploy_receipt.slot, deploy_receipt.compute_units_consumed
    );

    // 1. InitializeGuardianSet (Pyth 3-of-5, set_index = 1)
    let pyth_set_index: u32 = 1;
    let (pyth_gs_pda, _) = Address::find_program_address(
        &[GUARDIAN_SET_SEED, &pyth_set_index.to_le_bytes()],
        &program_id,
    );
    let pyth_guardians: Vec<GuardianKey> = (0..5u8)
        .map(|i| GuardianKey::new(&program_id, &pyth_gs_pda, pyth_set_index, i))
        .collect();
    let pyth_roots: Vec<[u8; 32]> = pyth_guardians.iter().map(|g| g.root).collect();
    let init_pyth_ix = Instruction::new_with_bytes(
        program_id,
        &encode_initialize_guardian_set(pyth_set_index, 3, &pyth_roots),
        vec![
            AccountMeta::new(payer.pubkey(), true),
            AccountMeta::new(pyth_gs_pda, false),
            AccountMeta::new_readonly(solana_system_interface::program::id(), false),
        ],
    );
    let init_pyth_receipt = send_legacy_tx(
        &rpc_url,
        &payer,
        init_pyth_ix,
        "1",
        "InitializeGuardianSet (Pyth 3-of-5)",
    );

    // 2. InitializeGuardianSet (Wormhole 13-of-19, set_index = 2)
    let wh_set_index: u32 = 2;
    let (wh_gs_pda, _) = Address::find_program_address(
        &[GUARDIAN_SET_SEED, &wh_set_index.to_le_bytes()],
        &program_id,
    );
    let wh_guardians: Vec<GuardianKey> = (0..19u8)
        .map(|i| GuardianKey::new(&program_id, &wh_gs_pda, wh_set_index, i))
        .collect();
    let wh_roots: Vec<[u8; 32]> = wh_guardians.iter().map(|g| g.root).collect();
    let init_wh_ix = Instruction::new_with_bytes(
        program_id,
        &encode_initialize_guardian_set(wh_set_index, 13, &wh_roots),
        vec![
            AccountMeta::new(payer.pubkey(), true),
            AccountMeta::new(wh_gs_pda, false),
            AccountMeta::new_readonly(solana_system_interface::program::id(), false),
        ],
    );
    let init_wh_receipt = send_legacy_tx(
        &rpc_url,
        &payer,
        init_wh_ix,
        "2",
        "InitializeGuardianSet (Wormhole 13-of-19)",
    );

    // 3. Full Wormhole 13-of-19 VAA quorum via 13 legacy 1,008 B chunks + FinalizeVaa
    let mut emitter_address = [0u8; 32];
    emitter_address[0..8].copy_from_slice(b"WORMHOLE");
    let mut payload_hash = [0x19u8; 32];
    payload_hash[0] = 0x42;
    let vaa_header = VaaHeader {
        emitter_chain: 2,
        emitter_address,
        sequence: 1001,
        guardian_set_index: wh_set_index,
        payload_hash,
    };
    let vaa_hash = compute_vaa_hash(
        program_id.as_array(),
        wh_gs_pda.as_array(),
        wh_set_index,
        vaa_header.emitter_chain,
        &vaa_header.emitter_address,
        vaa_header.sequence,
        &vaa_header.payload_hash,
    );
    let vaa_msg16 = vaa_hash_to_msg16(&vaa_hash);
    let (pending_vaa_pda, _) =
        Address::find_program_address(&[PENDING_VAA_SEED, &vaa_hash], &program_id);
    let (final_vaa_pda, _) = Address::find_program_address(
        &[
            FINALIZED_VAA_SEED,
            &vaa_header.emitter_chain.to_le_bytes(),
            &vaa_header.emitter_address,
            &vaa_header.sequence.to_le_bytes(),
        ],
        &program_id,
    );

    let mut wormhole_chunks: Vec<TxReceipt> = Vec::new();
    for g in 0..13usize {
        let sig_item = wh_guardians[g].sign(0, &vaa_msg16);
        let ix = Instruction::new_with_bytes(
            program_id,
            &encode_post_vaa_signatures(&vaa_header, &[sig_item]),
            vec![
                AccountMeta::new(payer.pubkey(), true),
                AccountMeta::new(wh_gs_pda, false),
                AccountMeta::new(pending_vaa_pda, false),
                AccountMeta::new_readonly(solana_system_interface::program::id(), false),
            ],
        );
        let r = send_legacy_tx(
            &rpc_url,
            &payer,
            ix,
            &format!("3.{}", g + 1),
            &format!("PostVaaSignatures (guardian {}/13, legacy 1,008 B)", g + 1),
        );
        wormhole_chunks.push(r);
    }

    let finalize_ix = Instruction::new_with_bytes(
        program_id,
        &encode_finalize_vaa(&vaa_hash),
        vec![
            AccountMeta::new(payer.pubkey(), true),
            AccountMeta::new_readonly(wh_gs_pda, false),
            AccountMeta::new(pending_vaa_pda, false),
            AccountMeta::new(final_vaa_pda, false),
            AccountMeta::new_readonly(solana_system_interface::program::id(), false),
        ],
    );
    let finalize_receipt = send_legacy_tx(
        &rpc_url,
        &payer,
        finalize_ix,
        "4",
        "FinalizeVaa (13-of-19 anti-replay receipt PDA)",
    );

    // Verify FinalizedVaaState PDA on-chain via getAccountInfo
    let acct_info = rpc(
        &rpc_url,
        "getAccountInfo",
        json!([final_vaa_pda.to_string(), { "encoding": "base64", "commitment": "confirmed" }]),
    );
    let data_b64 = acct_info["result"]["value"]["data"][0]
        .as_str()
        .expect("finalized_vaa_pda data");
    let raw_bytes = base64::engine::general_purpose::STANDARD
        .decode(data_b64)
        .expect("decode finalized_vaa_pda");
    let final_state = FinalizedVaaState::unpack(&raw_bytes).expect("unpack FinalizedVaaState");
    assert_eq!(final_state.sequence, 1001);
    assert_eq!(final_state.verified_bitmap.count_ones(), 13);
    println!(
        "Verified on-chain FinalizedVaaState PDA {} | sequence={} | guardians={} | finalized_slot={}",
        final_vaa_pda,
        final_state.sequence,
        final_state.verified_bitmap.count_ones(),
        final_state.finalized_slot
    );

    // 4. Pyth 3-of-5 VerifyPriceUpdate (2,318 B wire): probe legacy rejection + export for TxV2
    let mut feed_id = [0u8; 32];
    feed_id[0..8].copy_from_slice(b"SOL/USD!");
    let price_payload = PriceUpdatePayload {
        feed_id,
        price: 18_542_000_000,
        conf: 125_000,
        expo: -8,
        publish_time: 1_766_320_000,
        publish_slot: finalize_receipt.slot,
        guardian_set_index: pyth_set_index,
    };
    let (feed_pda, _) =
        Address::find_program_address(&[PRICE_FEED_SEED, &price_payload.feed_id], &program_id);
    let price_msg = price_update_digest(
        program_id.as_array(),
        pyth_gs_pda.as_array(),
        pyth_set_index,
        &price_payload.feed_id,
        price_payload.price,
        price_payload.conf,
        price_payload.expo,
        price_payload.publish_time,
        price_payload.publish_slot,
    );
    let pyth_sigs = vec![
        pyth_guardians[0].sign(0, &price_msg),
        pyth_guardians[2].sign(0, &price_msg),
        pyth_guardians[4].sign(0, &price_msg),
    ];
    let pyth_ix_data = encode_verify_price_update(&price_payload, &pyth_sigs);
    let pyth_ix = Instruction::new_with_bytes(
        program_id,
        &pyth_ix_data,
        vec![
            AccountMeta::new(payer.pubkey(), true),
            AccountMeta::new(pyth_gs_pda, false),
            AccountMeta::new(feed_pda, false),
            AccountMeta::new_readonly(solana_system_interface::program::id(), false),
        ],
    );

    // Probe legacy wire cap on Edgenet
    let bh_probe = get_latest_blockhash(&rpc_url);
    let msg_probe = Message::new(&[pyth_ix], Some(&payer.pubkey()));
    let tx_probe = Transaction::new(&[&payer], msg_probe, bh_probe);
    let wire_probe = bincode::serialize(&tx_probe).expect("serialize probe");
    let probe_b64 = base64::engine::general_purpose::STANDARD.encode(&wire_probe);
    let probe_res = rpc(
        &rpc_url,
        "sendTransaction",
        json!([probe_b64, { "encoding": "base64", "preflightCommitment": "confirmed" }]),
    );
    println!(
        "Legacy 2,318 B probe ({} B): {}",
        wire_probe.len(),
        probe_res["error"]
    );

    // Export Pyth 3-of-5 instruction for TransactionV2 runner
    let txv2_export = json!({
        "program_id": program_id.to_string(),
        "guardian_set_pda": pyth_gs_pda.to_string(),
        "price_feed_pda": feed_pda.to_string(),
        "system_program": solana_system_interface::program::id().to_string(),
        "ix_data_b64": base64::engine::general_purpose::STANDARD.encode(&pyth_ix_data),
        "expected_price": price_payload.price,
        "expected_publish_time": price_payload.publish_time,
    });
    fs::write(&txv2_ix_out, serde_json::to_string_pretty(&txv2_export).unwrap()).unwrap();

    let bal_after = get_balance(&rpc_url, &payer.pubkey());
    let receipts = json!({
        "cluster": rpc_url,
        "slot_ms": 200,
        "program_id": program_id.to_string(),
        "program_explorer_url": explorer_addr(&program_id.to_string()),
        "payer": payer.pubkey().to_string(),
        "payer_balance_before_lamports": bal_before,
        "payer_balance_after_legacy_lamports": bal_after,
        "elf_bytes": 38536,
        "pyth_guardian_set_pda": pyth_gs_pda.to_string(),
        "pyth_guardian_set_explorer_url": explorer_addr(&pyth_gs_pda.to_string()),
        "pyth_price_feed_pda": feed_pda.to_string(),
        "pyth_price_feed_explorer_url": explorer_addr(&feed_pda.to_string()),
        "wormhole_guardian_set_pda": wh_gs_pda.to_string(),
        "wormhole_guardian_set_explorer_url": explorer_addr(&wh_gs_pda.to_string()),
        "wormhole_pending_vaa_pda": pending_vaa_pda.to_string(),
        "wormhole_finalized_vaa_pda": final_vaa_pda.to_string(),
        "wormhole_finalized_vaa_explorer_url": explorer_addr(&final_vaa_pda.to_string()),
        "wormhole_finalized_vaa_verified_onchain": {
            "sequence": final_state.sequence,
            "verified_guardian_count": final_state.verified_bitmap.count_ones(),
            "verified_bitmap": final_state.verified_bitmap,
            "finalized_slot": final_state.finalized_slot,
        },
        "deploy": deploy_receipt,
        "init_pyth_3of5": init_pyth_receipt,
        "init_wormhole_13of19": init_wh_receipt,
        "wormhole_13of19_legacy_chunks": wormhole_chunks,
        "wormhole_13of19_finalize": finalize_receipt,
        "pyth_3of5_legacy_probe": {
            "wire_bytes": wire_probe.len(),
            "rpc_error": probe_res["error"],
        },
        "pyth_3of5_txv2": Value::Null,
    });

    fs::write(&out_path, serde_json::to_string_pretty(&receipts).unwrap()).unwrap();
    println!("Wrote live Edgenet receipts to {}", out_path);
}
