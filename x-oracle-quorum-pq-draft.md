# X Thread Draft: Live Solana Edgenet Post-Quantum Oracle & Bridge Guardian Quorum Verifier

---

## Post 1 (attach `oracle-quorum-pq-card.png`, zero links, zero unverified tags)

0 / 17 tracked oracle networks run post-quantum signatures on mainnet today. Pyth (3-of-5) and Wormhole (13-of-19) both verify classical secp256k1.

I deployed and verified a Pinocchio no_std SBPF v3 PQ guardian quorum verifier live on Solana Edgenet (38,536 B ELF, stock sol_sha256 tweaked WOTS+ at FIPS 205 SLH-DSA-128s width, zero custom syscalls).

Live Edgenet on-chain receipts (17 confirmed txs, slots 1,683,147 to 1,683,893):

1) Pyth 3-of-5 atomic price update in ONE TransactionV2:
- Confirmed live at 153,672 CU (11.0% of 1.4M cap) and 2,331 B wire (same 2,318 B payload rejected on legacy 1,232 B cap)
- PriceFeedState PDA verified on-chain with monotonic publish_time enforcement

2) Wormhole 13-of-19 bridge VAA quorum on today's 1,232 B legacy cap:
- 13 x PostVaaSignatures chunks (1,008 B wire each, 51,794 CU chunk 1, 50,645 CU chunks 2-13) + FinalizeVaa (9,827 CU, 335 B wire) = 669,361 CU total across 14 legacy txs
- Permanent emitter + sequence anti-replay receipt PDA verified on-chain

3) Why WOTS+ wins for 13-of-19 PQ quorums under 12 KiB TxV2 and 1.4M CU:
- WOTS+ / Merkle: 584,048 CU (41.7%), 8,904 B wire -> 1x 12 KiB TxV2 today, 0 custom syscalls
- Falcon-512 (vector-falcon512 p50): 9,021 B wire fits 12 KiB, but 2.34M CU hits the 1.4M CU wall (2 txs)
- ML-DSA-44 Prepared PDA (Edgenet): 31,460 B raw sigs and 3.47M CU blow past both caps (4 txs + 390 KB PDA rent)

17 / 17 Mollusk-SVM tests (12 adversarial attacks rejected) + 8 Lean 4.36.0 proofs (0 sorry, 0 custom axioms).

Repo, live Edgenet explorer receipts, and PQ Index links below.

---

## Reply 1 (links + clickable Edgenet explorer receipts + closing question)

Repo (Pinocchio no_std program, live client, 17 Mollusk tests, 8 Lean 4 proofs): https://github.com/0xNyk/solana-pq-oracle-quorum

Live Solana Edgenet receipts:
- Program (4y3GedtT...XGSK): https://explorer.solana.com/address/4y3GedtT2dARUaTNMD5XDetmuABZp3yks2mPgPYiXGSK?cluster=custom&customUrl=https%3A%2F%2Fedgenet.solana.com
- Init Wormhole 13-of-19 (3,540 CU): https://explorer.solana.com/tx/62NZxLV2HS7TK79XsyGhr4vJmHwyLy6yeNCvswQJ9fjUdio36m9BVUtAByewFUY4mmQt4QhBrbvk9poCPLF2v6wy?cluster=custom&customUrl=https%3A%2F%2Fedgenet.solana.com
- Wormhole Chunk 1/13 (1,008 B legacy, 51,794 CU): https://explorer.solana.com/tx/4fck8CnUv9J5kwyHMxwTmxY7ZsH3QGJvrBftA56VYttK814wk2jK1DRAuoXtmsdbx4AD6fpiYjpyCjhQ97vNEJHF?cluster=custom&customUrl=https%3A%2F%2Fedgenet.solana.com
- Wormhole FinalizeVaa 13-of-19 (9,827 CU): https://explorer.solana.com/tx/2b9ZiGuQv3QD9nwSSKDZL2eQk5347Aw9wKTpAxs2U9Dh31eAooNZ1JPJ8JWxr92pVh1jNyYtN4GFTcTNAhf5AQJ4?cluster=custom&customUrl=https%3A%2F%2Fedgenet.solana.com
- Pyth 3-of-5 VerifyPriceUpdate (1x TxV2, 2,331 B, 153,672 CU): https://explorer.solana.com/tx/e213161674e5541a50f243f44e3e1e78bce9f25933ed22a961a0eb27cd68bb29?cluster=custom&customUrl=https%3A%2F%2Fedgenet.solana.com

Index & oracle data: https://pq.vardek.xyz | https://pqtracker.xyz/oracles/

For oracle and bridge teams: would you ship hash-based WOTS+ / XMSS guardian quorums now on stock sol_sha256, or wait for a native Falcon-512 / ML-DSA-44 precompile SIMD?
