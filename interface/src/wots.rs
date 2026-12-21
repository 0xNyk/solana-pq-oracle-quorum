//! Tweaked SHA-256 WOTS+ (n=16, w=16, len=35) + Height-3 Merkle OTS
//! for Solana Post-Quantum Oracle & Bridge Guardian Quorum Verification.
//!
//! Parameters match NIST FIPS 205 (SLH-DSA-128s) WOTS+ chain width:
//! - n = 16 bytes (128-bit domain-tweaked hash chains, multi-target hardened)
//! - w = 16 (4 bits per digit, max 15 steps per chain)
//! - len1 = 32 message chains, len2 = 3 checksum chains, len = 35 total chains
//! - WOTS+ signature size = 35 * 16 = 560 bytes
//! - Height-3 Merkle proof (8 one-time keys per guardian epoch) = 3 * 32 = 96 bytes
//! - Uses stock Solana sol_sha256 syscall via solana_sha256_hasher::hashv
//!   (zero custom syscalls required).

use crate::state::{OTS_KEY_COUNT, OTS_TREE_HEIGHT};
use solana_sha256_hasher::hashv;

pub const WOTS_N: usize = 16;
pub const WOTS_W: usize = 16;
pub const WOTS_LEN1: usize = 32;
pub const WOTS_LEN2: usize = 3;
pub const WOTS_LEN: usize = WOTS_LEN1 + WOTS_LEN2; // 35
pub const WOTS_SIG_BYTES: usize = WOTS_LEN * WOTS_N; // 560
pub const MERKLE_PROOF_BYTES: usize = OTS_TREE_HEIGHT * 32; // 96
pub const GUARDIAN_SIG_ITEM_BYTES: usize = 1 + 1 + WOTS_SIG_BYTES + MERKLE_PROOF_BYTES; // 658

pub const TAG_PUB_SEED: &[u8] = b"solana-pq-oracle/v1/pub-seed";
pub const TAG_CHAIN: &[u8] = b"solana-pq-oracle/v1/wots-chain";
pub const TAG_PK: &[u8] = b"solana-pq-oracle/v1/wots-pk";
pub const TAG_LEAF: &[u8] = b"solana-pq-oracle/v1/merkle-leaf";
pub const TAG_NODE: &[u8] = b"solana-pq-oracle/v1/merkle-node";
pub const TAG_PRICE: &[u8] = b"solana-pq-oracle/v1/price-update";
pub const TAG_VAA: &[u8] = b"solana-pq-oracle/v1/wormhole-vaa";
pub const TAG_SK: &[u8] = b"solana-pq-oracle/v1/wots-sk";

/// Derive a 32-byte per-guardian public seed binding WOTS+ chains to
/// (program_id, guardian_set_pda, set_index, guardian_index).
pub fn derive_guardian_pub_seed(
    program_id: &[u8; 32],
    guardian_set_pda: &[u8; 32],
    set_index: u32,
    guardian_index: u8,
) -> [u8; 32] {
    *hashv(&[
        TAG_PUB_SEED,
        program_id,
        guardian_set_pda,
        &set_index.to_le_bytes(),
        &[guardian_index],
    ])
    .as_bytes()
}

/// Domain-separated tweaked chain step: F(pub_seed, ots_index, chain_idx, step_idx, x) -> [u8; 16].
#[inline]
pub fn wots_chain_step(
    pub_seed: &[u8; 32],
    ots_index: u8,
    chain_idx: u8,
    step_idx: u8,
    input: &[u8; WOTS_N],
) -> [u8; WOTS_N] {
    let adrs = [ots_index, chain_idx, step_idx];
    let h = hashv(&[TAG_CHAIN, pub_seed, &adrs, input]);
    let mut out = [0u8; WOTS_N];
    out.copy_from_slice(&h.as_bytes()[..WOTS_N]);
    out
}

/// Advance a WOTS+ chain from start_step for steps iterations.
pub fn wots_chain(
    pub_seed: &[u8; 32],
    ots_index: u8,
    chain_idx: u8,
    start_step: u8,
    steps: u8,
    input: &[u8; WOTS_N],
) -> [u8; WOTS_N] {
    let mut cur = *input;
    let mut i = 0u8;
    while i < steps {
        cur = wots_chain_step(pub_seed, ots_index, chain_idx, start_step + i, &cur);
        i += 1;
    }
    cur
}

/// Expand a 16-byte message digest into 35 base-16 digits (32 msg + 3 checksum).
pub fn message_to_digits(msg16: &[u8; WOTS_N]) -> [u8; WOTS_LEN] {
    let mut digits = [0u8; WOTS_LEN];
    let mut csum: u16 = 0;
    let mut i = 0usize;
    while i < WOTS_N {
        let hi = msg16[i] >> 4;
        let lo = msg16[i] & 0x0f;
        digits[2 * i] = hi;
        digits[2 * i + 1] = lo;
        csum += (15 - hi as u16) + (15 - lo as u16);
        i += 1;
    }
    digits[32] = ((csum >> 8) & 0x0f) as u8;
    digits[33] = ((csum >> 4) & 0x0f) as u8;
    digits[34] = (csum & 0x0f) as u8;
    digits
}

/// Compress 35 WOTS+ chain endpoints into a 32-byte Merkle leaf.
pub fn hash_wots_pk_to_leaf(
    pub_seed: &[u8; 32],
    ots_index: u8,
    endpoints: &[[u8; WOTS_N]; WOTS_LEN],
) -> [u8; 32] {
    let mut buf = [0u8; WOTS_SIG_BYTES];
    let mut i = 0usize;
    while i < WOTS_LEN {
        buf[i * WOTS_N..(i + 1) * WOTS_N].copy_from_slice(&endpoints[i]);
        i += 1;
    }
    let pk_hash = hashv(&[TAG_PK, pub_seed, &[ots_index], &buf]);
    *hashv(&[TAG_LEAF, pub_seed, &[ots_index], pk_hash.as_bytes()]).as_bytes()
}

/// Hash two 32-byte Merkle sibling nodes into their parent.
#[inline]
pub fn hash_merkle_node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    *hashv(&[TAG_NODE, left, right]).as_bytes()
}

/// Verify a WOTS+ signature + Height-3 Merkle proof against a guardian's 32-byte root.
pub fn verify_wots_merkle(
    pub_seed: &[u8; 32],
    expected_root: &[u8; 32],
    ots_index: u8,
    msg16: &[u8; WOTS_N],
    sig_bytes: &[u8],
    merkle_proof_bytes: &[u8],
) -> bool {
    if (ots_index as usize) >= OTS_KEY_COUNT
        || sig_bytes.len() != WOTS_SIG_BYTES
        || merkle_proof_bytes.len() != MERKLE_PROOF_BYTES
    {
        return false;
    }
    let digits = message_to_digits(msg16);
    let mut endpoints = [[0u8; WOTS_N]; WOTS_LEN];
    let mut i = 0usize;
    while i < WOTS_LEN {
        let mut elem = [0u8; WOTS_N];
        elem.copy_from_slice(&sig_bytes[i * WOTS_N..(i + 1) * WOTS_N]);
        let d = digits[i];
        let remaining = (WOTS_W as u8 - 1) - d;
        endpoints[i] = wots_chain(pub_seed, ots_index, i as u8, d, remaining, &elem);
        i += 1;
    }
    let mut node = hash_wots_pk_to_leaf(pub_seed, ots_index, &endpoints);
    let mut idx = ots_index;
    let mut level = 0usize;
    while level < OTS_TREE_HEIGHT {
        let mut sib = [0u8; 32];
        sib.copy_from_slice(&merkle_proof_bytes[level * 32..(level + 1) * 32]);
        node = if (idx & 1) == 0 {
            hash_merkle_node(&node, &sib)
        } else {
            hash_merkle_node(&sib, &node)
        };
        idx >>= 1;
        level += 1;
    }
    // Constant-time root comparison
    let mut diff = 0u8;
    let mut k = 0usize;
    while k < 32 {
        diff |= node[k] ^ expected_root[k];
        k += 1;
    }
    diff == 0
}

/// Canonical domain-separated 16-byte digest for a Pyth-style price update.
#[allow(clippy::too_many_arguments)]
pub fn price_update_digest(
    program_id: &[u8; 32],
    guardian_set_pda: &[u8; 32],
    set_index: u32,
    feed_id: &[u8; 32],
    price: i64,
    conf: u64,
    expo: i32,
    publish_time: i64,
    publish_slot: u64,
) -> [u8; WOTS_N] {
    let h = hashv(&[
        TAG_PRICE,
        program_id,
        guardian_set_pda,
        &set_index.to_le_bytes(),
        feed_id,
        &price.to_le_bytes(),
        &conf.to_le_bytes(),
        &expo.to_le_bytes(),
        &publish_time.to_le_bytes(),
        &publish_slot.to_le_bytes(),
    ]);
    let mut out = [0u8; WOTS_N];
    out.copy_from_slice(&h.as_bytes()[..WOTS_N]);
    out
}

/// Canonical domain-separated 32-byte VAA hash for Wormhole-style bridge VAA verification.
pub fn compute_vaa_hash(
    program_id: &[u8; 32],
    guardian_set_pda: &[u8; 32],
    set_index: u32,
    emitter_chain: u16,
    emitter_address: &[u8; 32],
    sequence: u64,
    payload_hash: &[u8; 32],
) -> [u8; 32] {
    *hashv(&[
        TAG_VAA,
        program_id,
        guardian_set_pda,
        &set_index.to_le_bytes(),
        &emitter_chain.to_le_bytes(),
        emitter_address,
        &sequence.to_le_bytes(),
        payload_hash,
    ])
    .as_bytes()
}

/// Extract the 16-byte WOTS+ message digest from a 32-byte VAA hash.
#[inline]
pub fn vaa_hash_to_msg16(vaa_hash: &[u8; 32]) -> [u8; WOTS_N] {
    let mut out = [0u8; WOTS_N];
    out.copy_from_slice(&vaa_hash[..WOTS_N]);
    out
}

// =========================================================================
// Off-chain guardian keygen & signing helpers (used by tests & CLI)
// =========================================================================

pub fn derive_wots_sk_elem(
    master_seed: &[u8; 32],
    ots_index: u8,
    chain_idx: u8,
) -> [u8; WOTS_N] {
    let h = hashv(&[TAG_SK, master_seed, &[ots_index, chain_idx]]);
    let mut out = [0u8; WOTS_N];
    out.copy_from_slice(&h.as_bytes()[..WOTS_N]);
    out
}

pub fn build_guardian_merkle_tree(
    master_seed: &[u8; 32],
    pub_seed: &[u8; 32],
) -> ([u8; 32], [[u8; 32]; OTS_KEY_COUNT]) {
    let mut leaves = [[0u8; 32]; OTS_KEY_COUNT];
    for ots_idx in 0..OTS_KEY_COUNT {
        let mut endpoints = [[0u8; WOTS_N]; WOTS_LEN];
        for c in 0..WOTS_LEN {
            let sk = derive_wots_sk_elem(master_seed, ots_idx as u8, c as u8);
            endpoints[c] = wots_chain(pub_seed, ots_idx as u8, c as u8, 0, (WOTS_W - 1) as u8, &sk);
        }
        leaves[ots_idx] = hash_wots_pk_to_leaf(pub_seed, ots_idx as u8, &endpoints);
    }
    let mut level1 = [[0u8; 32]; 4];
    for i in 0..4 {
        level1[i] = hash_merkle_node(&leaves[2 * i], &leaves[2 * i + 1]);
    }
    let level2 = [
        hash_merkle_node(&level1[0], &level1[1]),
        hash_merkle_node(&level1[2], &level1[3]),
    ];
    let root = hash_merkle_node(&level2[0], &level2[1]);
    (root, leaves)
}

pub fn merkle_proof_for(leaves: &[[u8; 32]; OTS_KEY_COUNT], ots_index: u8) -> [u8; MERKLE_PROOF_BYTES] {
    let idx = ots_index as usize;
    let mut level1 = [[0u8; 32]; 4];
    for i in 0..4 {
        level1[i] = hash_merkle_node(&leaves[2 * i], &leaves[2 * i + 1]);
    }
    let level2 = [
        hash_merkle_node(&level1[0], &level1[1]),
        hash_merkle_node(&level1[2], &level1[3]),
    ];
    let mut out = [0u8; MERKLE_PROOF_BYTES];
    out[0..32].copy_from_slice(&leaves[idx ^ 1]);
    out[32..64].copy_from_slice(&level1[(idx >> 1) ^ 1]);
    out[64..96].copy_from_slice(&level2[(idx >> 2) ^ 1]);
    out
}

pub fn wots_sign(
    master_seed: &[u8; 32],
    pub_seed: &[u8; 32],
    ots_index: u8,
    msg16: &[u8; WOTS_N],
) -> [u8; WOTS_SIG_BYTES] {
    let digits = message_to_digits(msg16);
    let mut sig = [0u8; WOTS_SIG_BYTES];
    for c in 0..WOTS_LEN {
        let sk = derive_wots_sk_elem(master_seed, ots_index, c as u8);
        let elem = wots_chain(pub_seed, ots_index, c as u8, 0, digits[c], &sk);
        sig[c * WOTS_N..(c + 1) * WOTS_N].copy_from_slice(&elem);
    }
    sig
}
