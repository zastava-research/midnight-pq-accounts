# Two encryption-key changes, one verification key

The original [timing series](../RESULTS.md) used a fresh setup per proof. This run answers a deployment question raised by that design. Can one verifier configuration accept both successive updates to the same account?

**Yes, in the detached lab.** The two [signed requests](../data/signed.json) use the same enrolled device and different challenges. The first call advances its nonce from 0 to 1. The next starts at 1 and advances to 2. The encryption key changes on both calls. The device signing key stays fixed.

| k=21, decoder only | First change | Second change |
|---|---:|---:|
| Build one-shot proving key | 13.42 s | 13.50 s |
| Check preimage | 1.74 s | 1.77 s |
| Prove including preprocessing | 368.81 s | 361.34 s |
| Verify on Linux | 9.54 ms | 5.13 ms |
| Proof | [5,392 B](receipts/a-1.proof) | [5,392 B](receipts/a-2.proof) |
| Public instance | [9,664 B](receipts/a-1.pi) | [9,664 B](receipts/a-2.pi) |

[Machine-readable results](results.json) · [Raw phases](receipts/prove.log) · [Process accounting](receipts/prover.txt) · [Linux](receipts/verify.log) · [macOS](receipts/mac.verify) · [Input digests](receipts/inputs.sha256)

The process spent 102.20 s generating test parameters and 59.63 s building the [2,093-byte verification key](receipts/vk), each once. Its total wall time was 923.90 s and its peak RSS was 9,054,748 KiB (8.64 GiB). The peak covers both requests together. These are two different operations in order, one sample each. They do not measure warm-up or a speedup.

## What was shared

The [driver](prepare.py) creates one test SRS with `unsafe_setup` and calls `setup_vk` once. It passes the same parameters and VK to the two calls, using a fresh draw from `OsRng` for each proof. The low-memory prover consumes the PK. We rebuild it from the same VK for each call and count 2,944,217,569 serialized bytes each time. The 96-byte [verifier parameters](receipts/params) suffice to replay verification. They cannot recreate the proving setup.

[The audit](audit.py) checks matching circuit and preimage digests, the [recorded transitions](../data/states.json) and equality to each original run’s public instance. With `--lab` it verifies both proofs, rejects three altered fields per proof and swaps the two instances in both directions. Each swap must return an opening error. Only the two original proof/instance pairs should verify.

From the project root, run `make verify` for replay or `make prepare` followed by `make prove` on Linux for fresh proofs. See [the build requirements](../REPRODUCE.md). Each new run has new parameters and a new VK. The two calls within that run share them. No deployed key or ledger transaction is involved. A caller must still check continuity of the account state. The verifier alone does not enforce transaction order.
