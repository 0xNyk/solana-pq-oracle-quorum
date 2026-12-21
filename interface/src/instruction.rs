//! Instruction discriminators, payload structs, and wire encoders.

#[cfg(not(any(target_os = "solana", target_arch = "bpf")))]
use crate::wots::{GUARDIAN_SIG_ITEM_BYTES, MERKLE_PROOF_BYTES, WOTS_SIG_BYTES};

pub const IX_INITIALIZE_GUARDIAN_SET: u8 = 0;
pub const IX_VERIFY_PRICE_UPDATE: u8 = 1;
pub const IX_POST_VAA_SIGNATURES: u8 = 2;
pub const IX_FINALIZE_VAA: u8 = 3;

/// Fixed 72-byte Pyth-style price payload.
pub const PRICE_PAYLOAD_LEN: usize = 32 + 8 + 8 + 4 + 8 + 8 + 4; // 72

/// Fixed 78-byte Wormhole-style VAA header.
pub const VAA_HEADER_LEN: usize = 2 + 32 + 8 + 4 + 32; // 78

#[cfg(not(any(target_os = "solana", target_arch = "bpf")))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuardianSigItem {
    pub guardian_index: u8,
    pub ots_index: u8,
    pub wots_sig: [u8; WOTS_SIG_BYTES],
    pub merkle_proof: [u8; MERKLE_PROOF_BYTES],
}

#[cfg(not(any(target_os = "solana", target_arch = "bpf")))]
impl GuardianSigItem {
    pub fn write_to(&self, out: &mut Vec<u8>) {
        out.push(self.guardian_index);
        out.push(self.ots_index);
        out.extend_from_slice(&self.wots_sig);
        out.extend_from_slice(&self.merkle_proof);
    }
}

#[cfg(not(any(target_os = "solana", target_arch = "bpf")))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PriceUpdatePayload {
    pub feed_id: [u8; 32],
    pub price: i64,
    pub conf: u64,
    pub expo: i32,
    pub publish_time: i64,
    pub publish_slot: u64,
    pub guardian_set_index: u32,
}

#[cfg(not(any(target_os = "solana", target_arch = "bpf")))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VaaHeader {
    pub emitter_chain: u16,
    pub emitter_address: [u8; 32],
    pub sequence: u64,
    pub guardian_set_index: u32,
    pub payload_hash: [u8; 32],
}

#[cfg(not(any(target_os = "solana", target_arch = "bpf")))]
pub fn encode_initialize_guardian_set(
    set_index: u32,
    threshold: u8,
    guardian_roots: &[[u8; 32]],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 4 + 1 + 1 + guardian_roots.len() * 32);
    out.push(IX_INITIALIZE_GUARDIAN_SET);
    out.extend_from_slice(&set_index.to_le_bytes());
    out.push(threshold);
    out.push(guardian_roots.len() as u8);
    for root in guardian_roots {
        out.extend_from_slice(root);
    }
    out
}

#[cfg(not(any(target_os = "solana", target_arch = "bpf")))]
pub fn encode_verify_price_update(
    payload: &PriceUpdatePayload,
    sigs: &[GuardianSigItem],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + PRICE_PAYLOAD_LEN + 1 + sigs.len() * GUARDIAN_SIG_ITEM_BYTES);
    out.push(IX_VERIFY_PRICE_UPDATE);
    out.extend_from_slice(&payload.feed_id);
    out.extend_from_slice(&payload.price.to_le_bytes());
    out.extend_from_slice(&payload.conf.to_le_bytes());
    out.extend_from_slice(&payload.expo.to_le_bytes());
    out.extend_from_slice(&payload.publish_time.to_le_bytes());
    out.extend_from_slice(&payload.publish_slot.to_le_bytes());
    out.extend_from_slice(&payload.guardian_set_index.to_le_bytes());
    out.push(sigs.len() as u8);
    for s in sigs {
        s.write_to(&mut out);
    }
    out
}

#[cfg(not(any(target_os = "solana", target_arch = "bpf")))]
pub fn encode_post_vaa_signatures(header: &VaaHeader, sigs: &[GuardianSigItem]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + VAA_HEADER_LEN + 1 + sigs.len() * GUARDIAN_SIG_ITEM_BYTES);
    out.push(IX_POST_VAA_SIGNATURES);
    out.extend_from_slice(&header.emitter_chain.to_le_bytes());
    out.extend_from_slice(&header.emitter_address);
    out.extend_from_slice(&header.sequence.to_le_bytes());
    out.extend_from_slice(&header.guardian_set_index.to_le_bytes());
    out.extend_from_slice(&header.payload_hash);
    out.push(sigs.len() as u8);
    for s in sigs {
        s.write_to(&mut out);
    }
    out
}

#[cfg(not(any(target_os = "solana", target_arch = "bpf")))]
pub fn encode_finalize_vaa(vaa_hash: &[u8; 32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 32);
    out.push(IX_FINALIZE_VAA);
    out.extend_from_slice(vaa_hash);
    out
}
