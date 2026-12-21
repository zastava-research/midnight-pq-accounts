# Post-quantum account authorization on Midnight

**Can one proof show that a registered device approved this exact account update?**

This prototype adds ML-DSA-65 authorization to [Passport `4ff58c89`, account Schema 8](https://github.com/midnightntwrk/passport/blob/4ff58c89b4fd4ce857988f12cf83423e02f5b30a/contract/contracts/account.compact#L383). Two successive encryption-key changes on the same account each fit in one k=21 proof. **Both verified under [the same test verification key](account65/common/README.md).** Each proof was **5,392 B** and took about **six minutes** to generate (368.81 s and 361.34 s). The prover rebuilt its one-shot proving key for each call.

These are detached proofs of software-signed operations. **Acceptance of a proof-bearing transaction on the ledger remains untested.** The measurements apply to Schema 8. I have not tested this extension on Passport’s current `main`.

[Technical article](account65/ARTICLE.md) · [Compact operations](account65/account/arm.compact) · [ZKIR linker](account65/compose.py) · [Check a change](account65/BENCHMARK.md) · [Common-key timings](account65/common/results.json) · [Other measurements](account65/logs/proofs.csv)

## From a signature to an account update

Passport [measured standalone ML-DSA-65 verification](https://github.com/midnightntwrk/passport/pull/237). Its [tuned verifier with a certified key](https://github.com/midnightntwrk/passport/tree/4ff58c89b4fd4ce857988f12cf83423e02f5b30a/experiments/ml-dsa/minocrab) already used 97.9% of a k=21 domain. [Issue #243](https://github.com/midnightntwrk/passport/issues/243) asks what it takes to prove an actual account operation.

The prototype connects that verifier to two Compact operations. For rotation, the circuit derives the signed request from the account context, registered credential, new encryption key and device nonce. It verifies the signature, advances the nonce and updates the encryption key. The signing key stays fixed. A separate proof covers appending a 192-byte inbox entry to the same account.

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

**Porting to newer schemas.** [Schema 9](https://github.com/midnightntwrk/passport/pull/359) changes the recovery key in the constructor and ledger from a point to a hash. [PR #361](https://github.com/midnightntwrk/passport/pull/361) proposes advancing `view_revision` independently of `round`. This revision enters the signed request, so a port needs new fixtures, a rebuilt circuit and fresh measurements.

## SHA-256 in other signature circuits

Building on [Passport’s comparison of signature families](https://github.com/midnightntwrk/passport/pull/351), the [WOTS+ and SLH-DSA study](WOTS.md) isolates the effect of [reusing the first constrained SHA-256 block](bytepass/backend/shared-sha256.patch) across hash calls. This optimization was disabled for all account proofs.

| Question | Result | What was measured |
|---|---|---|
| Does reusing SHA-256 work save time? | **51.87% less proving time** for WOTS+ w=8 | [Four paired Linux runs](bytepass/full/pairs.csv), median 467.49 → 224.99 s |
| Does the same backend change help a standardized stateless signature? | **42.69% fewer rows** for SLH-DSA-SHA2-192s | [Full seven-layer layout](WOTS.md#slh-dsa-sha2-192s), 23,449,894 → 13,438,350, k=25 → 24. [Stopped at key generation](docs/SLH.md). No proof. |

[Sources, credits and licenses](PROVENANCE.md)
