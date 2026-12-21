# Post-quantum account authorization on Midnight

**Can a wallet prove that a registered device approved a particular account update?** I built a reference implementation for two Passport operations and a way to measure changes against the same signed requests.

Working on shielded payments at Bermuda made me interested in what users have to disclose when proving is too expensive to keep on their device. [Passport #243](https://github.com/midnightntwrk/passport/issues/243) gave me a concrete question on Midnight. Passport’s [certified ML-DSA-65 verifier](https://github.com/midnightntwrk/passport/tree/4ff58c89b4fd4ce857988f12cf83423e02f5b30a/experiments/ml-dsa/minocrab) already used 97.9% of a k=21 domain. Would a whole account operation fit?

**Two successive encryption-key changes fit at k=21 and verified under [one test key](account65/common/README.md).** Each 5,392-byte proof checks the signature, registered device, request derived from the account state and new key, nonce update and state change. The proofs took 368.81 and 361.34 seconds to generate. The prover rebuilt its one-shot proving key for each. A separate proof appends a 192-byte inbox entry to the same account.

| Question | Result | What was measured |
|---|---|---|
| Can ML-DSA-65 authorize a full account change? | **k=22 → k=21** for rotation and append | [Complete software-signed calls](account65/ARTICLE.md) |
| Does reusing SHA-256 work save time? | **51.87% less proving time** for WOTS+ w=8 | [Four paired Linux runs](bytepass/full/pairs.csv), median 467.49 → 224.99 s |
| Does the same backend change help a standardized stateless signature? | **42.69% fewer rows** for SLH-DSA-SHA2-192s | [Full seven-layer layout](WOTS.md#slh-dsa-sha2-192s), 23,449,894 → 13,438,350, k=25 → 24. [Stopped at key generation](docs/SLH.md). No proof. |

[Technical article](account65/ARTICLE.md) · [Compact operations](account65/account/arm.compact) · [ZKIR linker](account65/compose.py) · [Check a change](account65/BENCHMARK.md) · [Common-key timings](account65/common/results.json) · [Other measurements](account65/logs/proofs.csv)

## What Passport had measured

[PR #237](https://github.com/midnightntwrk/passport/pull/237) measured standalone verification after key certification. [PR #351](https://github.com/midnightntwrk/passport/pull/351) compared signature families. I used [Passport 4ff58c89](https://github.com/midnightntwrk/passport/tree/4ff58c89b4fd4ce857988f12cf83423e02f5b30a), the main branch on 21 December 2026. Issue #243 also asks for a transaction on a funded account and recovery after device loss. This study covers the signed operation and proof costs.

## What made it fit?

| Circuit | Assigned rows | k | Evidence |
|---|---:|---:|---|
| Passport certified verifier | 2,053,594 | 21 | [Standalone proof, published Apple fixture](account65/receipts/apple/) |
| Encryption-key change with that verifier | 2,103,298 | 22 | [Layout](account65/logs/matrix.csv) |
| With [exact-width byte decoding](ml-dsa/decode.py) | **2,094,260** | **21** | [371.32 s](account65/receipts/primary/) and [361.65 s](account65/receipts/second/) |
| Inbox append with the decoder | 2,098,445 | 22 | Layout |
| Append with [Boolean complements in the Rust backend](account65/optimization/README.md) | **1,989,270** | **21** | [358.88 s](account65/receipts/inbox/) |

The first rotation exceeded the usable space by 6,153 rows. Removing 9,038 rows of byte reconstruction left 2,885 free. The inbox needed another change. Representing Boolean complements statically saved 109,175 rows. The table reports the first Linux runs, each with its own test setup. The common-key pair above repeats those rotation requests. No k=22 time was measured. [Results and memory](account65/RESULTS.md)

## Try it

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

## What this establishes

This independent prototype extends a pinned Passport account. I signed the new requests with software keys and verified the detached proofs on Linux and macOS with Midnight’s unmodified verification code. All keys and parameters are local test artifacts. The [ledger simulation](account65/ledger/README.md) tested transitions with proofs removed. New Secure Enclave signatures, funded ledger acceptance and recovery after device loss remain open. The signature is post-quantum. The KZG proof system is classical.

## SHA-256 in other signature circuits

The [WOTS+ and SLH-DSA study](WOTS.md) isolates the effect of [reusing the first constrained SHA-256 block](bytepass/backend/shared-sha256.patch) across hash calls. This optimization was disabled for all account proofs.

[Sources, credits and licenses](PROVENANCE.md)
