# Post-quantum account authorization on Midnight

Project by [Yugo Fujii (@yugocabrio)](https://github.com/yugocabrio)

[Passport benchmarked post-quantum signatures](https://github.com/midnightntwrk/passport/pull/351). This project extends its [Schema 8 account (`4ff58c89`)](https://github.com/midnightntwrk/passport/blob/4ff58c89b4fd4ce857988f12cf83423e02f5b30a/contract/contracts/account.compact#L383) to prove that a registered device approved a specific update. WOTS+ w=8 isolates compiler and prover costs.

## Key results

| Layer | Result |
|---|---|
| **Application** · [ML-DSA-65](#ml-dsa-65-account-authorization) | Encryption-key rotations and an inbox append fit **k=21**, down from **k=22**. Both operations have verified proofs. |
| **Compiler** · [Compact PR #1066](https://github.com/LFDT-Minokawa/compact/pull/1066) | Automatic byte slicing used **71.9% fewer assigned rows** than stock Compact for WOTS+. |
| **Proving backend** · [Rust patch](bytepass/backend/shared-sha256.patch) | Reusing SHA-256 states cut median proving time by **51.87%** on Passport’s optimized WOTS+ circuit. |

## ML-DSA-65 account authorization

Passport’s [standalone verifier](https://github.com/midnightntwrk/passport/pull/237) with a [certified key](https://github.com/midnightntwrk/passport/tree/4ff58c89b4fd4ce857988f12cf83423e02f5b30a/experiments/ml-dsa/minocrab) used 97.9% of a k=21 domain. [Issue #243](https://github.com/midnightntwrk/passport/issues/243) asks what it takes to prove an actual account operation.

The [ZKIR linker](account65/compose.py) connects that verifier to [two Compact operations](account65/account/arm.compact). For rotation, the circuit derives the signed request from the account context, registered credential, new encryption key and device nonce. It verifies the signature, advances the nonce and updates the encryption key. The signing key stays fixed.

**Two successive rotations verified under [one test verification key](account65/common/README.md).** Swapping their public inputs caused both checks to fail. Each proof was **5,392 B** and took about **six minutes** to generate ([368.81 s and 361.34 s](account65/common/results.json)). The prover rebuilt its one-shot proving key for each call. These are detached proofs of software-signed operations. **Ledger acceptance remains untested.**

### What made the operations fit?

At k=21, seven of 2,097,152 positions are reserved. Rotation exceeded capacity by 6,153 rows. [Exact-width decoding](ml-dsa/decode.py) of the message, signature and key hash saved **9,038 rows (0.43% of the full operation)**. That alone halved the required proving domain and left 2,885 rows free. Proving time at k=22 was not measured.

![At k=21, rotation went from 6,153 rows over capacity to 2,885 rows free. Inbox append still needed 1,300 more rows.](account65/headroom.svg)

Appending a 192-byte inbox entry still exceeded capacity by 1,300 rows. Tracking Boolean complements in the [Rust backend](account65/optimization/synthesis.patch) saved another 109,175 rows. The append proof used k=21.

| Circuit | Assigned rows | k | Check |
|---|---:|---:|---|
| Passport certified verifier | 2,053,594 | 21 | [Apple fixture proof](account65/receipts/apple/) |
| Rotation, original decoder | 2,103,298 | 22 | [Layout](account65/logs/matrix.csv) |
| Rotation, [byte decoder](ml-dsa/decode.py) | **2,094,260** | **21** | [371.32 s](account65/receipts/primary/) and [361.65 s](account65/receipts/second/) |
| Inbox, byte decoder | 2,098,445 | 22 | [Layout](account65/logs/matrix.csv) |
| Inbox, byte decoder + [Rust polarity tracking](account65/optimization/README.md) | **1,989,270** | **21** | [358.88 s](account65/receipts/inbox/) |

Each proof in the [original Linux runs](account65/logs/proofs.csv) above used its own test setup. The common-key experiment repeated those two rotations. [Technical notes](account65/ARTICLE.md) · [Results and memory](account65/RESULTS.md)

## Compact compiler optimization

To take a 24-byte prefix of a SHA-256 digest, Compact extracted individual bytes and packed them back together. The change submitted in [PR #1066](https://github.com/LFDT-Minokawa/compact/pull/1066) updates how [`reduce-to-zkir`](https://github.com/LFDT-Minokawa/compact/pull/1066/files) handles these slices. The pass tracks the source and offset of unguarded byte references. For contiguous runs of 2–31 bytes, it can emit the existing ZKIR instructions `slice` and `bytes_into_natives`.

| WOTS+ SHA2 w=8 on Ledger 9 | Assigned rows | k |
|---|---:|---:|
| Stock Compact (`8b48c5ed`) | 6,590,800 | 23 |
| Compiler patch alone | 1,850,617 | 21 |
| Either compiler with Passport’s [`slicing.py`](https://github.com/midnightntwrk/passport/blob/4ff58c89b4fd4ce857988f12cf83423e02f5b30a/experiments/pq-signatures/slicing.py) | 1,840,501 | 21 |

The patch handled all 469 SHA-256 prefix slices automatically. Passport’s script also slices the final SHA-512 digest, saving the remaining 10,116 rows. With the script enabled, the patch saved no additional rows. These are layout measurements. The ML-DSA results above use the original compiler with SHA-256 sharing disabled.

## SHA-256 state reuse in the proving backend

Both configurations use [the same WOTS+ ZKIR](bytepass/full/ir/w8-B.zkir) with Passport’s slicing pass already applied. The [Rust backend](bytepass/backend/shared-sha256.patch) detects a common first block from the input operands. Before reusing its compression state, the circuit constrains each of the 64 bytes to equal its counterpart in the original block. Skipping 468 repeated compressions reduced assigned rows from **1,840,501 to 968,149** (k=21 → 20).

Across [four paired Linux runs](bytepass/full/pairs.csv), median proving time fell from **467.49 s to 224.99 s**. The **51.87%** reduction compares the two medians with the same prover and memory settings, varying only state reuse. [Measurements](bytepass/full/statistics.csv) · [Design and reproduction](WOTS.md)

For [SLH-DSA-SHA2-192s](WOTS.md#slh-dsa-sha2-192s), the same change reduced the [full seven-layer layout](tools/slh.json) from 23,449,894 to 13,438,350 rows (**42.69%**, k=25 → 24). [Key generation stopped](docs/SLH.md) before a proof could be produced.

## Reproduction and verification

Run from the root with Make, Bash, Python 3.12+ and Node 24.12.0. The first two commands work offline. The third builds a Rust verifier with Cargo 1.98.1. All build output goes outside the checkout.

```sh
make quickcheck
make test
make verify
```

[Setup and resource guide](docs/RUN.md) · [Layout table](docs/layout.md) · [Fixtures](account65/data/) · [Proofs](account65/receipts/) · [Compare your IR](account65/BENCHMARK.md)

```sh
# Set TOOLS to the directory containing Compact 0.37.0 and its ZKIR tools. Export it for subsequent commands.
make prepare
make benchmark
make test-live
make compare LOWER=1
# On Linux with adequate memory
make prove
```

## Limitations

The measurements cover Schema 8 only. Midnight’s unmodified verification code checked the detached proofs on Linux and macOS. All keys and parameters are local test artifacts. The [ledger simulation](account65/ledger/README.md) tested transitions with proofs removed. New Secure Enclave signatures, funded ledger acceptance and recovery after device loss remain untested. ML-DSA is a post-quantum signature scheme. The KZG proof system is classical.

**Porting to newer schemas.** [Schema 9](https://github.com/midnightntwrk/passport/pull/359) changes the recovery key in the constructor and ledger from a point to a hash. [PR #361](https://github.com/midnightntwrk/passport/pull/361) proposes advancing `view_revision` independently of `round`. This revision enters the signed request, so a port needs new fixtures, a rebuilt circuit and fresh measurements.

## Sources and acknowledgements

The base account contract, signature verifiers, benchmark fixtures and original slicing pass come from [Passport](https://github.com/midnightntwrk/passport/tree/4ff58c89b4fd4ce857988f12cf83423e02f5b30a). See [sources, credits and licenses](PROVENANCE.md) for the pinned dependencies and changes.
