# ML-DSA-65 from a public ledger opening

**A fresh Account can rotate its encryption key in 2,086,718 assigned rows and append to the inbox in 2,090,903. Both models fit k21 without a transient hash of the expanded verification key.** This alternative publishes the expanded key, the durable ID and a label. Rotation uses 64,768 bytes of public instances, up from 9,664. A private deployment should favor the [cached path](../logs/matrix.csv) when it needs unlinkability across key uses or smaller public data.

[One complete rotation proof](../receipts/exposed/) for the new software device took 367.62 s. It is 5,392 bytes. The unmodified verifier accepted the proof in separate processes on Linux and macOS and rejected three modified instances on each platform. The other public-opening results are layout or evaluator tests. The ledger reads here are part of a local transcript. No proof was submitted to a ledger.

This changes what the verifier learns. The device, address and input are different from the cached trials, so the timing is descriptive. [Measurements](../RESULTS.md) · [Verify the receipt](../REPRODUCE.md)

## What changes

The pinned [Passport verifier](https://github.com/midnightntwrk/passport/tree/4ff58c89b4fd4ce857988f12cf83423e02f5b30a/experiments/ml-dsa/minocrab) has two key-binding options. Both start with an authorized durable ID, the full SHA-256 digest of a domain-separated expanded key. Direct verification rehashes the opening for each signature. Certified verification checks that durable ID at registration and a `transientHash` of the private opening afterward. This study tests a third option.

| Standalone ML-DSA-65 | One-time circuit rows | Repeated rows | k per verification | Key material read on use |
|---|---:|---:|---:|---|
| [Passport direct](https://github.com/midnightntwrk/passport/blob/4ff58c89b4fd4ce857988f12cf83423e02f5b30a/experiments/ml-dsa/minocrab/direct-65.json) | constructor stores ID | 2,951,282 | 22 | durable ID |
| [Passport certified](https://github.com/midnightntwrk/passport/blob/4ff58c89b4fd4ce857988f12cf83423e02f5b30a/experiments/ml-dsa/minocrab/cached-65.json) | 935,037 | 2,053,594 | 21 | ID and transient digest |
| [Certified, byte decode](../../ml-dsa/results/decoded65.log) | 935,037 | 2,044,556 | 21 | ID and transient digest |
| [Public, byte decode](results/standalone.log) | [927,457](results/cert.log) | 2,036,977 | 21 | ID, active marker and all 842 fields |

The first two rows are upstream measurements. The latter two use the same [byte decoder](../../ml-dsa/decode.py). The account and standalone activation circuits are separate experiments. The account pays for activation once, with no additional `certify` call.

| Account operation | [Cached, byte decode](../logs/native.log) | Public, byte decode | Lookup rows | Free rows | [Cached instance bytes](results/private-instance.csv) | [Public instance bytes](results/manifest.csv) |
|---|---:|---:|---:|---:|---:|---:|
| Initial activation | [947,268](../logs/matrix.csv) | [939,858](results/activation.log) | 852,227 | 108,711 at k20 | 6,560 | [61,536](results/checks.csv) |
| Rotate encryption key | 2,094,260 | [2,086,718](results/account.log) | 1,769,731 | 10,427 at k21 | 9,664 | [64,768](results/checks.csv) |
| Append inbox entry | 2,098,445 | [2,090,903](results/append.log) | 1,769,731 | 6,242 at k21 | 10,304 | 65,408 |

The public variant saves 7,542 assigned rows per operation at the cost of 55,104 additional instance bytes. The cached inbox model exceeds k21 by 1,300 rows. The [Boolean complement optimization](../optimization/README.md) already brings that private variant inside k21. All public models here used the original synthesis backend. The instance sizes count serialized field elements at 32 bytes each. They exclude transaction framing, the proof and any ledger compression. Free rows are `2^k − max(assigned, lookups) − 7`. Each size log gives trial k, returned k, assigned rows, lookup rows, unusable rows, instruction count and model milliseconds. The [second run](results/replay.csv) reproduced all five row counts. The model times exclude proving and varied under host load.

## What binds the key

1. **Enrollment authority.** A device registrar must recompute the [expanded key](https://github.com/midnightntwrk/passport/blob/4ff58c89b4fd4ce857988f12cf83423e02f5b30a/experiments/ml-dsa/enrollment.py) from the intended 1,952-byte public key, then authorize the durable ID. The 842 words contain a suite tag, three words of SHAKE256 digest and 838 words of packed public coefficients. Eleven 23-bit coefficients fit per full word. This check occurs off circuit, as in Passport. The signer is a synthetic software device. Attestation and proof of possession at registration remain outside this experiment.
2. **Activation.** [The variant](variant.py) uses a distinct bootstrap commitment, `H(pad32("passport:boot:ml65:public:v1"), salt, lo, hi, label)`. The initializer recomputes `lo, hi` from the full supplied opening using Compact `persistentHash`, splitting the digest at byte 31 in little-endian order. It writes the opening and the three registration fields together and activates the initial device. The extra 845 fields represent 27,040 bytes before ledger encoding. The code targets a fresh account with device 0 at epoch 0. No other selected operation writes either cell.
3. **Operation.** The active device entry still binds the account, credential, epoch and use counter. The operation retains the network, account, request, device, nonce, revision and signed 32-byte challenge checks in [the account extension](../account/arm.compact). The registration vector and the entire opening come from the ledger transcript. An explicit nonzero check on the first opening field forces a read. The verifier already requires that field to equal the nonzero suite tag.
4. **Composition.** [splice.py](splice.py) accepts one pinned byte-decoded donor. It checks the precise unguarded 842-field transcript read and binds all 842 verifier operands to its ordered values. It removes the initial 842 private inputs and the two operations computing and comparing the cached digest. It keeps all 46,980 remaining hints and all signature constraints, including coefficient decoding, signature bounds, canonical hints and the donor's bounded challenge sampler. The 32-byte challenge and 107 packed signature words enter the same composed relation as the account checks. The unlinked Compact shell **does not check signatures**. Only use the linked ZKIR for verification keys.
5. **Ledger dependency.** A verifier needs authenticated reads from a state reached by that activation. Arbitrary caller-supplied expanded data would change the authorization policy. Any upgrade, recovery path or writer that changes an opening must enforce the same durable binding and epoch lifecycle. Those transitions are outside this first-device study. The transcript exposes a stable key identifier and material derived from the public key. An application must consider cross-account linkage and transaction limits before adopting this representation.

The opening authentication path adds no Poseidon dependency. Existing Midnight internals, including the communications commitment, remain unchanged. The control makes no quantum-resistance claim for the proof system.

## Evidence

- [Software device `plain`](plain.json) uses the constant label 1. [plain.py](plain.py) prepares its enrollment and advice without querying a transient digest. [fresh.mjs](fresh.mjs) generated the signature using a new in-memory key. [Node/OpenSSL](results/openssl.log) verifies it and rejects two edits. Regenerating a key changes the public fixture.
- For devices A and B the third credential field keeps the original cached value as an opaque, boot-authorized label. This lets both profiles reuse exactly the same six signatures and operation challenges. All eight [common state snapshots](results/states.json) match [the original traces](../data/states.json) excluding preimage length and hash. Public state, bootstrap commitment, transcript and verifying keys differ. A and B compare behavior across profiles, while `plain` demonstrates independence from transient digest generation.
- Native checks accepted [three activations, five key rotations](results/checks.csv) and [two inbox calls](results/append-check.log). The ten rotation edits include a modified ledger opening, a fully substituted opening, replay against a successor transcript and a signature for the wrong request. They exercise evaluator constraints with fixed test inputs. [44 original-device](results/controls.json) and [10 fresh-device](results/plain-controls.json) generated JS rejections test account logic separately.
- [The standalone fixture harness](results/standalone.json) uses the published Apple data, with two successful registrations and three accepted signatures in WASM. Its other WASM tests reject one mismatched registration and five invalid signature traces. The fixture called `substituted enrollment opening` supplies inconsistent signature advice while the certified opening stays in public state. The independent account controls explicitly mutate the opening itself. The Apple signatures cover the published standalone messages only.

## Replay

Apple M1, 16 GiB, macOS 14.0, single Rayon thread, Python 3.14.6, Node 24.12.0 with OpenSSL 3.5.4, Compact 0.37.0 (`60d8bf030`), Passport [4ff58c89](https://github.com/midnightntwrk/passport/tree/4ff58c89b4fd4ce857988f12cf83423e02f5b30a). The lightweight check audits recorded data and rechecks the fresh software signature.

```sh
python3 -IB audit.py
node check-plain.mjs
```

For the native replay use absolute paths. Prepare `L` via [build.sh](../build.sh), `S` via [donors.sh](../donors.sh) and `A` via [replay.sh](../replay.sh). `P` is the pinned Passport checkout and `TOOLS` the Compact binary directory. Use a fresh directory `X`. The replay runs one model at a time and retains about 204 MiB of local IR and traces. Allow another 120 MiB for intermediate JSON. Set `KEEP_JSON=1` to retain the three linked JSON programs as well.

```sh
bash run.sh "$P" "$TOOLS" "$S/experiments/bytes65" "$S/extra65" "$L" \
  "$A/vectors.json" "$A/bytes-input.json" "$X"
python3 -IB private-instance.py "$L/paired-lab" "$A" > "$X/private-instance.csv"
cmp "$X/private-instance.csv" results/private-instance.csv
```

The replay compares binary IR and instance digests, state traces, control outcomes and model sizes. The first measurements ran these stages separately. A full replay with fresh output directories and the parent’s buffered encoder reproduced the binary IR, instance bytes, all positive and negative preimages, surveyed state fields, model sizes and evaluator outcomes. The archived results contain public test data only.
