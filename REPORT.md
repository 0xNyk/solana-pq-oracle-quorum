# Solana Post-Quantum Oracle & Bridge Guardian Quorum Verifier

**Date:** December 21, 2026  
**Cluster:** Live Solana Edgenet (`https://edgenet.solana.com`, 200 ms slots)  
**Live Program ID:** [`4y3GedtT2dARUaTNMD5XDetmuABZp3yks2mPgPYiXGSK`](https://explorer.solana.com/address/4y3GedtT2dARUaTNMD5XDetmuABZp3yks2mPgPYiXGSK?cluster=custom&customUrl=https%3A%2F%2Fedgenet.solana.com)  
**Target:** Solana SBPF v3 (`cargo-build-sbf --arch v3`, Pinocchio `0.11.2`, `no_std`, `no_allocator`)  
**Program ELF Size:** `38,536` bytes (stripped `solana_pq_oracle_quorum_program.so`, 0 custom syscalls)  
**Test Suite:** 17 / 17 Mollusk-SVM SBF v3 tests passing (5 happy-path + benchmark + 12 adversarial attacks)  
**Formal Verification:** 8 / 8 Lean 4.36.0 theorems verified (zero `sorry`, zero custom axioms)  
**Live Receipts:** [`edgenet_receipts.json`](./edgenet_receipts.json) (17 confirmed live Edgenet transactions across slots `1,683,147` to `1,683,893`)

---

## 1. Problem Statement

As of December 21, 2026, **0 / 17** tracked oracle networks run post-quantum signatures on mainnet (source: [`pqtracker.xyz/oracles/`](https://pqtracker.xyz/oracles/)). On Solana, both **Pyth** (3-of-5 guardian threshold) and **Wormhole** (13-of-19 guardian threshold) verify classical secp256k1 signatures. Even if a DeFi protocol freezes its LoaderV3 upgrade authority and migrates user wallets to post-quantum keys, a quantum adversary that breaks secp256k1 can still forge price updates or bridge VAAs.

This repository implements, deploys, and benchmarks a live **Pinocchio `no_std` SBPF v3 guardian quorum verifier** using stock `sol_sha256` tweaked SHA-256 WOTS+ (`n=16, w=16, len=35`, matching NIST FIPS 205 SLH-DSA-128s chain width) with height-3 Merkle proofs (8 one-time keys per guardian epoch), and compares its measured SBPF v3 and live Edgenet cost against primary-source **Falcon-512** and **ML-DSA-44** benchmarks under Solana's real limits:

- 200 ms slot time (Edgenet / Alpenglow baseline)
- `1,232 B` legacy transaction cap vs `8,192 B` (8 KiB) and `12,288 B` (12 KiB) TxV2 caps
- `1,400,000 CU` per-transaction compute cap

---

## 2. Program Architecture

The program (`program/src/lib.rs`) exposes four instructions over four deterministic PDA account types:

1. **`InitializeGuardianSet` (disc 0):** Creates a `GuardianSetState` PDA (`640 B`, seed `[b"guardian_set", set_index_le]`) storing `threshold` (1..=19), `guardian_count` (up to 19), each guardian's 32-byte PQ Merkle root, and a 19-byte per-guardian OTS consumption bitmap (`ots_used`).
2. **`VerifyPriceUpdate` (disc 1, Pyth 3-of-5 style):** Verifies `t` distinct guardian WOTS+ signatures and Merkle proofs in a single atomic `TransactionV2` over a domain-separated 16-byte digest of `(program_id, guardian_set_pda, set_index, feed_id, price, conf, expo, publish_time, publish_slot)`. Enforces strictly monotonic `publish_time`, rejects guardian set epoch regressions, rejects duplicate guardian indices, marks consumed OTS bits, and writes `PriceFeedState` (`88 B`, seed `[b"price_feed", feed_id]`).
3. **`PostVaaSignatures` (disc 2, Wormhole 13-of-19 accumulator):** Accepts either **1 guardian per legacy transaction** (`1,008 B` wire, fitting inside `1,232 B` with `224 B` headroom) or **all 13 guardians in a single 12 KiB TxV2 transaction** (`8,904 B` wire, fitting inside `12,288 B` with `3,384 B` headroom). Auto-creates `PendingVaaState` (`128 B`, seed `[b"vaa_pending", vaa_hash]`) on the first chunk, tracks verified guardians in a `u32` bitmap, and rejects duplicate guardians both within a batch and across chunks.
4. **`FinalizeVaa` (disc 3):** Checks `popcount(verified_bitmap) >= threshold` and creates a permanent `FinalizedVaaState` anti-replay receipt PDA (`128 B`, seed `[b"vaa_final", emitter_chain_le, emitter_address, sequence_le]`). Because the receipt PDA is keyed strictly by `(emitter_chain, emitter_address, sequence)`, replaying a sequence number fails even if an attacker substitutes a different `payload_hash` or guardian set.

*Production key-tree note:* This implementation uses height-3 Merkle trees (8 OTS keys per guardian set) to keep per-guardian proof overhead at 96 B. Production oracle networks rotating keys less frequently can use height-16 XMSS trees (65,536 signatures per guardian), which adds `13 * 32 = 416 B` and roughly `1,300 CU` per guardian, or pair WOTS+ with native Falcon-512 / ML-DSA-44 precompiles once deployed.

---

## 3. Live Solana Edgenet On-Chain Receipts

All 17 transactions below were executed and confirmed live on `https://edgenet.solana.com` (slots `1,683,147` to `1,683,893`). Raw RPC receipts are stored in [`edgenet_receipts.json`](./edgenet_receipts.json).

### Live Deployed Accounts
- **Program ID:** [`4y3GedtT2dARUaTNMD5XDetmuABZp3yks2mPgPYiXGSK`](https://explorer.solana.com/address/4y3GedtT2dARUaTNMD5XDetmuABZp3yks2mPgPYiXGSK?cluster=custom&customUrl=https%3A%2F%2Fedgenet.solana.com)
- **Pyth 3-of-5 GuardianSet PDA:** [`AzQhnjFRNUvR7NJDD8bVumxDxm1U3ZPgyU5UXLh3wKUH`](https://explorer.solana.com/address/AzQhnjFRNUvR7NJDD8bVumxDxm1U3ZPgyU5UXLh3wKUH?cluster=custom&customUrl=https%3A%2F%2Fedgenet.solana.com)
- **Pyth 3-of-5 Verified PriceFeed PDA:** [`9zNadv6p979pckT4f6koRGktvkyGN9UqGw7bw2NK9gmy`](https://explorer.solana.com/address/9zNadv6p979pckT4f6koRGktvkyGN9UqGw7bw2NK9gmy?cluster=custom&customUrl=https%3A%2F%2Fedgenet.solana.com) (`price = 18542000000`, `verified_count = 3`)
- **Wormhole 13-of-19 GuardianSet PDA:** [`94inBroiGm2thdLkm26SPYzqpV6z2TJEvobvWEo991sS`](https://explorer.solana.com/address/94inBroiGm2thdLkm26SPYzqpV6z2TJEvobvWEo991sS?cluster=custom&customUrl=https%3A%2F%2Fedgenet.solana.com)
- **Wormhole 13-of-19 Verified FinalizedVaa PDA:** [`41AUh8XxWCDWkdiommUMfD3B1FYQ5rc3U1Bwbz6pSfvp`](https://explorer.solana.com/address/41AUh8XxWCDWkdiommUMfD3B1FYQ5rc3U1Bwbz6pSfvp?cluster=custom&customUrl=https%3A%2F%2Fedgenet.solana.com) (`sequence = 1001`, `verified_guardian_count = 13`, `finalized_slot = 1683769`)

### Live Confirmed Transactions

| Step | Instruction | Slot | Live CU | Wire Bytes | Explorer Link |
|---|---|---:|---:|---:|---|
| 0 | `DeployProgram` (38,536 B ELF) | 1,683,147 | 2,670 | N/A | [`619TNgkG...dE9N`](https://explorer.solana.com/tx/619TNgkGgc1pwVstUWijqNqUsSowZdGLtQnRBqaNhqtRkzSuWJVpZVHYZj2SYXkoPHSHAkkfP8wXugNLiKKQdE9N?cluster=custom&customUrl=https%3A%2F%2Fedgenet.solana.com) |
| 1 | `InitializeGuardianSet` (Pyth 3-of-5) | 1,683,630 | 3,302 | 404 B | [`w8LEynJk...ZFcz`](https://explorer.solana.com/tx/w8LEynJkXR7J6DBgDZA9PM1KmSw7nnsizhPgeLmgX42Cg16x1bMxputv5XynDdPt4oxbMDfFh5u4stRB4htZFcz?cluster=custom&customUrl=https%3A%2F%2Fedgenet.solana.com) |
| 2 | `InitializeGuardianSet` (Wormhole 13-of-19) | 1,683,639 | 3,540 | 852 B | [`62NZxLV2...v6wy`](https://explorer.solana.com/tx/62NZxLV2HS7TK79XsyGhr4vJmHwyLy6yeNCvswQJ9fjUdio36m9BVUtAByewFUY4mmQt4QhBrbvk9poCPLF2v6wy?cluster=custom&customUrl=https%3A%2F%2Fedgenet.solana.com) |
| 3.1 | `PostVaaSignatures` (guardian 1/13, legacy) | 1,683,648 | **51,794** | **1,008 B** | [`4fck8CnU...EJHF`](https://explorer.solana.com/tx/4fck8CnUv9J5kwyHMxwTmxY7ZsH3QGJvrBftA56VYttK814wk2jK1DRAuoXtmsdbx4AD6fpiYjpyCjhQ97vNEJHF?cluster=custom&customUrl=https%3A%2F%2Fedgenet.solana.com) |
| 3.2-3.12 | `PostVaaSignatures` (guardians 2-12/13, legacy) | 1,683,658-1,683,750 | **50,645** each | **1,008 B** each | See [`edgenet_receipts.json`](./edgenet_receipts.json) |
| 3.13 | `PostVaaSignatures` (guardian 13/13, legacy) | 1,683,759 | **50,645** | **1,008 B** | [`2Edssvfv...NX25`](https://explorer.solana.com/tx/2EdssvfvupjSzep37waGuMcMtM4amT47T5kWQFjDvUeyewAwPU9odndtDArtsRL4rc46JTWkMgRuafVuKGAYNX25?cluster=custom&customUrl=https%3A%2F%2Fedgenet.solana.com) |
| 4 | `FinalizeVaa` (13-of-19 anti-replay receipt) | 1,683,769 | **9,827** | **335 B** | [`2b9ZiGuQ...AQJ4`](https://explorer.solana.com/tx/2b9ZiGuQv3QD9nwSSKDZL2eQk5347Aw9wKTpAxs2U9Dh31eAooNZ1JPJ8JWxr92pVh1jNyYtN4GFTcTNAhf5AQJ4?cluster=custom&customUrl=https%3A%2F%2Fedgenet.solana.com) |
| 5 | `VerifyPriceUpdate` (Pyth 3-of-5, **1x TxV2**) | 1,683,893 | **153,672** | **2,331 B** | [`e2131616...bb29`](https://explorer.solana.com/tx/e213161674e5541a50f243f44e3e1e78bce9f25933ed22a961a0eb27cd68bb29?cluster=custom&customUrl=https%3A%2F%2Fedgenet.solana.com) |

**Live legacy wire-cap probe:** Submitting the identical `VerifyPriceUpdate` (Pyth 3-of-5, `2,318 B`) as a legacy transaction was rejected by Edgenet RPC with `code -32602: base64 encoded data too large: 3092 bytes (max: encoded/raw 1644/1232)`, whereas submitting it as a single `TransactionV2` (`2,331 B` wire) confirmed cleanly at slot `1,683,893` in `153,672 CU` (`10.98%` of the 1.4M CU cap).

**Live Wormhole 13-of-19 legacy total:** `669,361 CU` across all 14 confirmed legacy transactions (`51,794 + 12 * 50,645 + 9,827`), every transaction at or under `1,008 B` wire (runs on Solana mainnet today with zero protocol changes).

---

## 4. Local SBPF v3 Mollusk Benchmarks & Multi-Scheme Matrix

Local SBPF v3 Mollusk measurements (`mollusk-svm 0.18.0`) also benchmarked the single-tx **12 KiB TxV2** Wormhole 13-of-19 batch (`584,048 CU`, `41.72%` of 1.4M CU cap, `8,904 B` wire; Edgenet currently caps TxV2 at 8 KiB, so a single-tx 13-of-19 batch awaits a 12 KiB TxV2 cap SIMD).

Primary sources used for comparison (zero invented numbers):
- **WOTS+ / Merkle:** Measured directly in this repo's live Edgenet run (`153,672 CU` Pyth 3-of-5 TxV2; `50,645 CU/chunk` Wormhole legacy) and SBPF v3 Mollusk test suite (`146,043 CU` Pyth 3-of-5; `584,048 CU` / `8,904 B` Wormhole 13-of-19 single 12 KiB TxV2).
- **Falcon-512 (NIST FN-DSA):** `blueshift-gg/vector-falcon512` built with `cargo-build-sbf 4.2.0 --arch v3` (`platform-tools v1.56`), 64-sample benchmark: min `170,222 CU`, p50 `180,258 CU`, max `180,938 CU`, `666 B` signature.
- **ML-DSA-44 (FIPS 204):** Live Solana Edgenet (`solana-core 5.0.0-alpha.2`, `platform-tools v1.59`) Experiment 1 (`blueshift-gg/solana-ml-dsa v0.2.0`): stateless verify `1,277,217 CU` (slot `1393772`), prepared-key PDA verify `267,210 CU` (slot `1393801`, `20,544 B` / `0.1439 SOL` rent per guardian), live 3-of-5 multisig `801,340 CU` / `7,687 B` wire (slot `1393825`), `2,420 B` signature.

### Pyth-Style 3-of-5 Price Quorum

| Scheme | Sig / Item | Raw Sigs (3x) | Wire (1 tx) | Total CU (3x) | % of 1.4M CU | Legacy 1,232 B Txs | 8 KiB TxV2 Txs | 12 KiB TxV2 Txs | 1-Tx 12 KiB Fit |
|---|---:|---:|---:|---:|---:|---:|---:|---:|:---:|
| **WOTS+ / Merkle (live Edgenet TxV2)** | 658 B | 1,974 B | **2,331 B** | **153,672** (146,043 Mollusk) | **11.0%** | 4 | **1** | **1** | **YES** |
| **Falcon-512 (pure sBPF v3)** | 666 B | 1,998 B | 2,345 B | 540,774 | 38.6% | 4 | **1** | **1** | **YES** |
| **ML-DSA-44 Prepared PDA** | 2,420 B | 7,260 B | 7,687 B | 801,340 | 57.2% | Impossible | **1** | **1** | **YES** |
| **ML-DSA-44 Stateless** | 2,420 B | 7,260 B | 11,540 B | 3,831,651 | 273.7% | Impossible | 4 | 4 | NO (CU wall) |

### Wormhole-Style 13-of-19 Bridge VAA Quorum

| Scheme | Sig / Item | Raw Sigs (13x) | Wire (1 tx) | Total CU (13x) | % of 1.4M CU | Legacy 1,232 B Txs | 8 KiB TxV2 Txs | 12 KiB TxV2 Txs | 1-Tx 12 KiB Fit |
|---|---:|---:|---:|---:|---:|---:|---:|---:|:---:|
| **WOTS+ / Merkle (stock `sol_sha256`)** | 658 B | 8,554 B | **8,904 B** | **584,048** (669,361 live legacy) | **41.7%** | **14 (live)** | 2 | **1** | **YES** |
| **Falcon-512 (pure sBPF v3)** | 666 B | 8,658 B | 9,021 B | 2,343,354 | 167.4% | 14 | 3 | 2 | NO (CU wall) |
| **ML-DSA-44 Prepared PDA** | 2,420 B | 31,460 B | 31,824 B | 3,473,730 | 248.1% | Impossible | 5 | 4 | NO (Wire + CU) |
| **ML-DSA-44 Stateless** | 2,420 B | 31,460 B | 48,867 B | 16,603,821 | 1,186.0% | Impossible | 14 | 14 | NO (Wire + CU) |

### Core Engineering Finding

1. **WOTS+ with stock `sol_sha256` is the only scheme that fits a full 13-of-19 Wormhole PQ quorum inside one 12 KiB TxV2 transaction and Solana's 1.4M CU cap today with zero custom syscalls** (`584,048 CU` / `41.7%` of cap, `8,904 B` wire). On today's `1,232 B` mainnet, the same program already ran live on Edgenet via the `PendingVaaAccumulator` in 14 legacy transactions (`1,008 B` wire each, `669,361 CU` total).
2. **Falcon-512 fits 13-of-19 on the wire (`9,021 B` <= 12 KiB), but hits the 1.4M CU wall (`2.34M CU`).** Without a native Falcon-512 syscall/precompile, a 13-of-19 Falcon quorum splits across 2 TxV2 transactions, while 3-of-5 Pyth updates fit in 1 TxV2 at `540,774 CU`.
3. **Raw ML-DSA-44 cannot fit a 13-of-19 Wormhole VAA even in a 12 KiB TxV2.** Thirteen `2,420 B` signatures take `31,460 B` raw (2.56x the 12 KiB limit) and `3.47M CU` prepared (2.48x the 1.4M CU limit), plus `390.3 KB` (`2.734 SOL`) of prepared-key PDA rent across 19 guardians, and cannot fit even a single signature inside a `1,232 B` legacy transaction.

---

## 5. Security Verification & Formal Proofs

### Adversarial Mollusk-SVM Suite (12 / 12 Attacks Rejected)
- `adv_01_duplicate_guardian_in_same_price_tx` -> `DuplicateGuardian`
- `adv_02_duplicate_guardian_across_vaa_chunks` -> `DuplicateGuardian`
- `adv_03_below_threshold_price_update_rejected` -> `ThresholdNotMet`
- `adv_04_below_threshold_vaa_finalization_rejected` -> `ThresholdNotMet`
- `adv_05_forged_wots_signature_rejected` -> `InvalidPqSignature`
- `adv_06_wrong_merkle_proof_rejected` -> `InvalidPqSignature`
- `adv_07_stale_publish_time_rollback_rejected` -> `StalePublishTime`
- `adv_08_vaa_sequence_replay_rejected_even_with_different_payload` -> `VaaAlreadyFinalized`
- `adv_09_wrong_guardian_set_epoch_rejected` -> `GuardianSetMismatch`
- `adv_10_wrong_domain_separator_cross_protocol_replay_rejected` -> `InvalidPqSignature`
- `adv_11_ots_key_reuse_rejected` -> `OtsKeyAlreadyUsed`
- `adv_12_unauthorized_payer_and_wrong_pda_rejected` -> `InvalidPda`, `UnauthorizedPayer`

### Lean 4.36.0 Formal Invariants (`formal/QuorumInvariants.lean`)
All 8 theorems compile cleanly with zero `sorry` and zero custom axioms (standard `propext` only):
1. `duplicate_guardian_rejected`
2. `ots_reuse_rejected`
3. `invalid_pq_sig_rejected`
4. `accepted_sig_marks_guardian_and_ots`
5. `finalize_below_threshold_impossible`
6. `vaa_replay_impossible`
7. `finalize_records_permanent_receipt`
8. `stale_price_rollback_rejected`

---

## 6. Reproducibility

```bash
cargo-build-sbf --arch v3 --manifest-path program/Cargo.toml
cargo test --release --workspace -- --nocapture
lean formal/QuorumInvariants.lean
```
