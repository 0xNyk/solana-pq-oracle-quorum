# Solana Post-Quantum Oracle & Bridge Guardian Quorum Verifier

Live on Solana Edgenet ([Program `4y3GedtT...XGSK`](https://explorer.solana.com/address/4y3GedtT2dARUaTNMD5XDetmuABZp3yks2mPgPYiXGSK?cluster=custom&customUrl=https%3A%2F%2Fedgenet.solana.com)): a compiled `no_std` Pinocchio SBPF v3 Solana program solving the **0 / 17 post-quantum oracle gap** on Solana.

Verifies **Pyth-style 3-of-5 price updates** and **Wormhole-style 13-of-19 bridge VAAs** using stock `sol_sha256` tweaked SHA-256 WOTS+ (`n=16, w=16, len=35`, matching NIST FIPS 205 SLH-DSA-128s chain width) with height-3 Merkle proofs and zero custom syscalls.

## Live Solana Edgenet Receipts (38,536 B SBPF v3 ELF)

- **Deploy:** [`619TNgkG...dE9N`](https://explorer.solana.com/tx/619TNgkGgc1pwVstUWijqNqUsSowZdGLtQnRBqaNhqtRkzSuWJVpZVHYZj2SYXkoPHSHAkkfP8wXugNLiKKQdE9N?cluster=custom&customUrl=https%3A%2F%2Fedgenet.solana.com) (slot `1,683,147`, `2,670 CU`)
- **Live Pyth 3-of-5 `VerifyPriceUpdate` (1x `TransactionV2`):** [`e2131616...bb29`](https://explorer.solana.com/tx/e213161674e5541a50f243f44e3e1e78bce9f25933ed22a961a0eb27cd68bb29?cluster=custom&customUrl=https%3A%2F%2Fedgenet.solana.com) (slot `1,683,893`, `153,672 CU`, `2,331 B` wire; `PriceFeedState` PDA verified on-chain)
- **Live Wormhole 13-of-19 VAA Quorum (14 legacy txs, `1,008 B` wire/chunk):** [Chunk 1](https://explorer.solana.com/tx/4fck8CnUv9J5kwyHMxwTmxY7ZsH3QGJvrBftA56VYttK814wk2jK1DRAuoXtmsdbx4AD6fpiYjpyCjhQ97vNEJHF?cluster=custom&customUrl=https%3A%2F%2Fedgenet.solana.com) (`51,794 CU`), chunks 2-13 (`50,645 CU` each), [`FinalizeVaa`](https://explorer.solana.com/tx/2b9ZiGuQv3QD9nwSSKDZL2eQk5347Aw9wKTpAxs2U9Dh31eAooNZ1JPJ8JWxr92pVh1jNyYtN4GFTcTNAhf5AQJ4?cluster=custom&customUrl=https%3A%2F%2Fedgenet.solana.com) (slot `1,683,769`, `9,827 CU`, `335 B` wire; `669,361 CU` total; anti-replay PDA `41AUh8Xx...Sfvp` verified on-chain)
- **Single-Tx 12 KiB TxV2 Wormhole 13-of-19 (Mollusk SBPF v3):** `584,048 CU` (`41.7%` of 1.4M cap), `8,904 B` wire
- **Tests & Proofs:** 17 / 17 Mollusk-SVM SBF v3 tests passing (12 adversarial rejections) + 8 / 8 Lean 4.36.0 theorems verified in `formal/QuorumInvariants.lean` (zero `sorry`, zero custom axioms)

## Comparative Takeaway (13-of-19 Wormhole Quorum)

| Scheme | Raw Sigs (13x) | Wire (1 tx) | Total CU | 12 KiB TxV2 Txs |
|---|---:|---:|---:|---:|
| WOTS+ / Merkle (stock `sol_sha256`) | 8,554 B | 8,904 B | 584,048 | **1 tx** |
| Falcon-512 (`vector-falcon512` p50) | 8,658 B | 9,021 B | 2,343,354 | 2 txs (CU wall) |
| ML-DSA-44 Prepared PDA (Edgenet Exp 1) | 31,460 B | 31,824 B | 3,473,730 | 4 txs (Wire + CU) |

See [`REPORT.md`](./REPORT.md) for the full comparative tables and security architecture, and [`edgenet_receipts.json`](./edgenet_receipts.json) / [`results.json`](./results.json) for raw live receipts.

## Build & Verify

```bash
cargo-build-sbf --arch v3 --manifest-path program/Cargo.toml
cargo test --release --workspace -- --nocapture
lean formal/QuorumInvariants.lean
```
