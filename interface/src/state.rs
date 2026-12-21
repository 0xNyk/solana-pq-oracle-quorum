//! Account state layouts and PDA seeds for the PQ Oracle & Bridge Guardian Quorum Verifier.

pub const MAX_GUARDIANS: usize = 19;
pub const OTS_TREE_HEIGHT: usize = 3;
pub const OTS_KEY_COUNT: usize = 1 << OTS_TREE_HEIGHT; // 8 one-time keys per guardian per set

pub const GUARDIAN_SET_SEED: &[u8] = b"guardian_set";
pub const PRICE_FEED_SEED: &[u8] = b"price_feed";
pub const PENDING_VAA_SEED: &[u8] = b"vaa_pending";
pub const FINALIZED_VAA_SEED: &[u8] = b"vaa_final";

pub const GUARDIAN_SET_MAGIC: [u8; 4] = *b"PQGS";
pub const PRICE_FEED_MAGIC: [u8; 4] = *b"PQPF";
pub const PENDING_VAA_MAGIC: [u8; 4] = *b"PQVP";
pub const FINALIZED_VAA_MAGIC: [u8; 4] = *b"PQVF";

pub const ACCOUNT_VERSION: u8 = 1;

/// GuardianSetState fixed size:
/// - 4  magic
/// - 1  version
/// - 1  bump
/// - 1  threshold (1..=guardian_count)
/// - 1  guardian_count (1..=19)
/// - 4  set_index (u32 LE)
/// - 19 ots_used ([u8; 19], 1 bit per OTS index 0..8 per guardian)
/// - 1  reserved
/// - 608 guardian_roots ([[u8; 32]; 19])
/// Total = 640 bytes.
pub const GUARDIAN_SET_LEN: usize = 4 + 1 + 1 + 1 + 1 + 4 + MAX_GUARDIANS + 1 + (MAX_GUARDIANS * 32);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuardianSetState {
    pub version: u8,
    pub bump: u8,
    pub threshold: u8,
    pub guardian_count: u8,
    pub set_index: u32,
    pub ots_used: [u8; MAX_GUARDIANS],
    pub guardian_roots: [[u8; 32]; MAX_GUARDIANS],
}

impl GuardianSetState {
    pub fn pack(&self, dst: &mut [u8]) -> Result<(), ()> {
        if dst.len() < GUARDIAN_SET_LEN {
            return Err(());
        }
        dst[0..4].copy_from_slice(&GUARDIAN_SET_MAGIC);
        dst[4] = self.version;
        dst[5] = self.bump;
        dst[6] = self.threshold;
        dst[7] = self.guardian_count;
        dst[8..12].copy_from_slice(&self.set_index.to_le_bytes());
        dst[12..12 + MAX_GUARDIANS].copy_from_slice(&self.ots_used);
        dst[31] = 0;
        let mut off = 32;
        let mut i = 0;
        while i < MAX_GUARDIANS {
            dst[off..off + 32].copy_from_slice(&self.guardian_roots[i]);
            off += 32;
            i += 1;
        }
        Ok(())
    }

    pub fn unpack(src: &[u8]) -> Result<Self, ()> {
        if src.len() < GUARDIAN_SET_LEN || src[0..4] != GUARDIAN_SET_MAGIC || src[4] != ACCOUNT_VERSION {
            return Err(());
        }
        let bump = src[5];
        let threshold = src[6];
        let guardian_count = src[7];
        if guardian_count == 0
            || guardian_count as usize > MAX_GUARDIANS
            || threshold == 0
            || threshold > guardian_count
        {
            return Err(());
        }
        let set_index = u32::from_le_bytes([src[8], src[9], src[10], src[11]]);
        let mut ots_used = [0u8; MAX_GUARDIANS];
        ots_used.copy_from_slice(&src[12..12 + MAX_GUARDIANS]);
        let mut guardian_roots = [[0u8; 32]; MAX_GUARDIANS];
        let mut off = 32;
        let mut i = 0;
        while i < MAX_GUARDIANS {
            guardian_roots[i].copy_from_slice(&src[off..off + 32]);
            off += 32;
            i += 1;
        }
        Ok(Self {
            version: ACCOUNT_VERSION,
            bump,
            threshold,
            guardian_count,
            set_index,
            ots_used,
            guardian_roots,
        })
    }
}

/// PriceFeedState fixed size:
/// - 4  magic
/// - 1  version
/// - 1  bump
/// - 2  reserved
/// - 32 feed_id
/// - 8  price (i64 LE)
/// - 8  conf (u64 LE)
/// - 4  expo (i32 LE)
/// - 4  last_guardian_set_index (u32 LE)
/// - 8  publish_time (i64 LE)
/// - 8  publish_slot (u64 LE)
/// - 4  verified_bitmap (u32 LE)
/// - 4  verified_count (u32 LE)
/// Total = 88 bytes.
pub const PRICE_FEED_LEN: usize = 88;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PriceFeedState {
    pub version: u8,
    pub bump: u8,
    pub feed_id: [u8; 32],
    pub price: i64,
    pub conf: u64,
    pub expo: i32,
    pub last_guardian_set_index: u32,
    pub publish_time: i64,
    pub publish_slot: u64,
    pub verified_bitmap: u32,
    pub verified_count: u32,
}

impl PriceFeedState {
    pub fn pack(&self, dst: &mut [u8]) -> Result<(), ()> {
        if dst.len() < PRICE_FEED_LEN {
            return Err(());
        }
        dst[0..4].copy_from_slice(&PRICE_FEED_MAGIC);
        dst[4] = self.version;
        dst[5] = self.bump;
        dst[6] = 0;
        dst[7] = 0;
        dst[8..40].copy_from_slice(&self.feed_id);
        dst[40..48].copy_from_slice(&self.price.to_le_bytes());
        dst[48..56].copy_from_slice(&self.conf.to_le_bytes());
        dst[56..60].copy_from_slice(&self.expo.to_le_bytes());
        dst[60..64].copy_from_slice(&self.last_guardian_set_index.to_le_bytes());
        dst[64..72].copy_from_slice(&self.publish_time.to_le_bytes());
        dst[72..80].copy_from_slice(&self.publish_slot.to_le_bytes());
        dst[80..84].copy_from_slice(&self.verified_bitmap.to_le_bytes());
        dst[84..88].copy_from_slice(&self.verified_count.to_le_bytes());
        Ok(())
    }

    pub fn unpack(src: &[u8]) -> Result<Self, ()> {
        if src.len() < PRICE_FEED_LEN || src[0..4] != PRICE_FEED_MAGIC || src[4] != ACCOUNT_VERSION {
            return Err(());
        }
        let mut feed_id = [0u8; 32];
        feed_id.copy_from_slice(&src[8..40]);
        Ok(Self {
            version: ACCOUNT_VERSION,
            bump: src[5],
            feed_id,
            price: i64::from_le_bytes(src[40..48].try_into().unwrap()),
            conf: u64::from_le_bytes(src[48..56].try_into().unwrap()),
            expo: i32::from_le_bytes(src[56..60].try_into().unwrap()),
            last_guardian_set_index: u32::from_le_bytes(src[60..64].try_into().unwrap()),
            publish_time: i64::from_le_bytes(src[64..72].try_into().unwrap()),
            publish_slot: u64::from_le_bytes(src[72..80].try_into().unwrap()),
            verified_bitmap: u32::from_le_bytes(src[80..84].try_into().unwrap()),
            verified_count: u32::from_le_bytes(src[84..88].try_into().unwrap()),
        })
    }
}

/// PendingVaaState (accumulator PDA for chunked legacy OR single-tx TxV2 Wormhole VAA quorum):
/// - 4  magic
/// - 1  version
/// - 1  bump
/// - 1  finalized (0 or 1)
/// - 1  verified_count (u8)
/// - 4  guardian_set_index (u32 LE)
/// - 4  verified_bitmap (u32 LE)
/// - 32 vaa_hash
/// - 2  emitter_chain (u16 LE)
/// - 6  reserved
/// - 32 emitter_address
/// - 8  sequence (u64 LE)
/// - 32 payload_hash
/// Total = 128 bytes.
pub const PENDING_VAA_LEN: usize = 128;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingVaaState {
    pub version: u8,
    pub bump: u8,
    pub finalized: bool,
    pub verified_count: u8,
    pub guardian_set_index: u32,
    pub verified_bitmap: u32,
    pub vaa_hash: [u8; 32],
    pub emitter_chain: u16,
    pub emitter_address: [u8; 32],
    pub sequence: u64,
    pub payload_hash: [u8; 32],
}

impl PendingVaaState {
    pub fn pack(&self, dst: &mut [u8]) -> Result<(), ()> {
        if dst.len() < PENDING_VAA_LEN {
            return Err(());
        }
        dst[0..4].copy_from_slice(&PENDING_VAA_MAGIC);
        dst[4] = self.version;
        dst[5] = self.bump;
        dst[6] = if self.finalized { 1 } else { 0 };
        dst[7] = self.verified_count;
        dst[8..12].copy_from_slice(&self.guardian_set_index.to_le_bytes());
        dst[12..16].copy_from_slice(&self.verified_bitmap.to_le_bytes());
        dst[16..48].copy_from_slice(&self.vaa_hash);
        dst[48..50].copy_from_slice(&self.emitter_chain.to_le_bytes());
        dst[50..56].fill(0);
        dst[56..88].copy_from_slice(&self.emitter_address);
        dst[88..96].copy_from_slice(&self.sequence.to_le_bytes());
        dst[96..128].copy_from_slice(&self.payload_hash);
        Ok(())
    }

    pub fn unpack(src: &[u8]) -> Result<Self, ()> {
        if src.len() < PENDING_VAA_LEN || src[0..4] != PENDING_VAA_MAGIC || src[4] != ACCOUNT_VERSION {
            return Err(());
        }
        let mut vaa_hash = [0u8; 32];
        vaa_hash.copy_from_slice(&src[16..48]);
        let mut emitter_address = [0u8; 32];
        emitter_address.copy_from_slice(&src[56..88]);
        let mut payload_hash = [0u8; 32];
        payload_hash.copy_from_slice(&src[96..128]);
        Ok(Self {
            version: ACCOUNT_VERSION,
            bump: src[5],
            finalized: src[6] != 0,
            verified_count: src[7],
            guardian_set_index: u32::from_le_bytes(src[8..12].try_into().unwrap()),
            verified_bitmap: u32::from_le_bytes(src[12..16].try_into().unwrap()),
            vaa_hash,
            emitter_chain: u16::from_le_bytes(src[48..50].try_into().unwrap()),
            emitter_address,
            sequence: u64::from_le_bytes(src[88..96].try_into().unwrap()),
            payload_hash,
        })
    }
}

/// FinalizedVaaState (permanent anti-replay receipt PDA seeded by emitter_chain + emitter_address + sequence):
/// - 4  magic
/// - 1  version
/// - 1  bump
/// - 2  emitter_chain (u16 LE)
/// - 4  guardian_set_index (u32 LE)
/// - 4  verified_bitmap (u32 LE)
/// - 8  sequence (u64 LE)
/// - 8  finalized_slot (u64 LE)
/// - 32 emitter_address
/// - 32 vaa_hash
/// - 32 payload_hash
/// Total = 128 bytes.
pub const FINALIZED_VAA_LEN: usize = 128;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FinalizedVaaState {
    pub version: u8,
    pub bump: u8,
    pub emitter_chain: u16,
    pub guardian_set_index: u32,
    pub verified_bitmap: u32,
    pub sequence: u64,
    pub finalized_slot: u64,
    pub emitter_address: [u8; 32],
    pub vaa_hash: [u8; 32],
    pub payload_hash: [u8; 32],
}

impl FinalizedVaaState {
    pub fn pack(&self, dst: &mut [u8]) -> Result<(), ()> {
        if dst.len() < FINALIZED_VAA_LEN {
            return Err(());
        }
        dst[0..4].copy_from_slice(&FINALIZED_VAA_MAGIC);
        dst[4] = self.version;
        dst[5] = self.bump;
        dst[6..8].copy_from_slice(&self.emitter_chain.to_le_bytes());
        dst[8..12].copy_from_slice(&self.guardian_set_index.to_le_bytes());
        dst[12..16].copy_from_slice(&self.verified_bitmap.to_le_bytes());
        dst[16..24].copy_from_slice(&self.sequence.to_le_bytes());
        dst[24..32].copy_from_slice(&self.finalized_slot.to_le_bytes());
        dst[32..64].copy_from_slice(&self.emitter_address);
        dst[64..96].copy_from_slice(&self.vaa_hash);
        dst[96..128].copy_from_slice(&self.payload_hash);
        Ok(())
    }

    pub fn unpack(src: &[u8]) -> Result<Self, ()> {
        if src.len() < FINALIZED_VAA_LEN || src[0..4] != FINALIZED_VAA_MAGIC || src[4] != ACCOUNT_VERSION {
            return Err(());
        }
        let mut emitter_address = [0u8; 32];
        emitter_address.copy_from_slice(&src[32..64]);
        let mut vaa_hash = [0u8; 32];
        vaa_hash.copy_from_slice(&src[64..96]);
        let mut payload_hash = [0u8; 32];
        payload_hash.copy_from_slice(&src[96..128]);
        Ok(Self {
            version: ACCOUNT_VERSION,
            bump: src[5],
            emitter_chain: u16::from_le_bytes(src[6..8].try_into().unwrap()),
            guardian_set_index: u32::from_le_bytes(src[8..12].try_into().unwrap()),
            verified_bitmap: u32::from_le_bytes(src[12..16].try_into().unwrap()),
            sequence: u64::from_le_bytes(src[16..24].try_into().unwrap()),
            finalized_slot: u64::from_le_bytes(src[24..32].try_into().unwrap()),
            emitter_address,
            vaa_hash,
            payload_hash,
        })
    }
}
