# How 9,038 rows kept a signed Midnight account update at k = 21

Working on shielded payments at Bermuda taught me to ask what a wallet needs to prove before a user can act. A standalone signature benchmark leaves out the link between the signer, the request and the account that will change. On Midnight that link can double the proving domain.

The most useful optimization in this experiment saved 0.44% of the standalone verifier. It made no difference to that verifier's proving domain. Put the verifier inside a Passport account, though, and the same change made the difference between two million and four million evaluation points.

[Passport issue #243](https://github.com/midnightntwrk/passport/issues/243) asks for a real operation on a funded test account, Apple Secure Enclave authorization, a proof accepted by the ledger, and recovery after loss. I took the circuit and measurement part of that problem. I used a software ML-DSA-65 key to rotate the **encryption key** on a local Passport account. The registered signing credential stayed the same.

I ran two experiments on the same pair of consecutive encryption-key changes. In the [common-key experiment](common/README.md), I kept one set of test parameters and one verification key alive. Only the one-shot proving key had to be rebuilt. Each proof verified with its own public instance. Swapping the instances caused both checks to fail. The two calls took 368.81 and 361.34 seconds to prove. Detached verification does not make the second transaction follow the first on a ledger. The [state trace](data/states.json) and signed nonce establish the order used in this experiment.

In the original timing series I proved the same two changes. Each was one proof covering the signature and the account transition. The two Linux runs took **371.32 and 361.65 seconds** to prove. They used separate test setups and distinct messages. I checked both on Linux and macOS with Midnight’s unmodified Rust verification routine. The low-memory build generated a fresh verification key for each trial. Neither proof was submitted to a ledger. [Measurements](RESULTS.md) · [Raw records](logs/proofs.csv) · [Verification instructions](REPRODUCE.md)

## Start with the operation

A detached signature verifier can tell me that a key signed 32 bytes. A wallet also has to establish who chose those bytes, which operation they authorize, whether the credential is active and which state will change. I added two actions and a bootstrap path to [the schema-8 contract](https://github.com/midnightntwrk/passport/blob/4ff58c89b4fd4ce857988f12cf83423e02f5b30a/contract/contracts/account.compact). The [Compact extension](account/arm.compact) calls the existing state transition functions.

| Responsibility | Passport reference | ML-DSA experiment |
|---|---|---|
| Initial registration | [Initial device](https://github.com/midnightntwrk/passport/blob/4ff58c89b4fd4ce857988f12cf83423e02f5b30a/contract/contracts/account.compact#L422-L446) | Open the bootstrap commitment and certify the expanded key in the same activation |
| Sign the intended change | [Jubjub and k256](https://github.com/midnightntwrk/passport/blob/4ff58c89b4fd4ce857988f12cf83423e02f5b30a/contract/contracts/account.compact#L1496-L1525) and [P-256](https://github.com/midnightntwrk/passport/blob/4ff58c89b4fd4ce857988f12cf83423e02f5b30a/contract/contracts/account-p256.compact#L251-L254) | Same domain arguments, payload and device nonce. A distinct ML-DSA domain tag and credential encoding |
| Authorize once | [Device binding and rollover](https://github.com/midnightntwrk/passport/blob/4ff58c89b4fd4ce857988f12cf83423e02f5b30a/contract/contracts/account.compact#L969-L1028) | Bind the slot, match the current entry, advance nonce and use counter, bump the round |
| Change viewing state | [Single mutation site](https://github.com/midnightntwrk/passport/blob/4ff58c89b4fd4ce857988f12cf83423e02f5b30a/contract/contracts/account.compact#L1204-L1208) | Call `do_rotate_enc_key`, which discloses the new key and sets `view_revision` to the advanced round |

The credential has three fields. The first two encode a durable SHA-256 ID as 31 little-endian bytes and one byte. The third is Passport's transient digest of the same versioned opening. The initial boot commitment binds a salt and the durable ID. The activation circuit computes both hashes over the same 842 fields and installs the resulting device entry. The repeated verifier checks the cached digest against the opening. The account binds **all three fields** to the device and the signed operation.

The setup has a trust boundary. [Passport's enrollment code](https://github.com/midnightntwrk/passport/blob/4ff58c89b4fd4ce857988f12cf83423e02f5b30a/experiments/ml-dsa/enrollment.py#L34-L43) computes the key hash, expanded matrix and transformed public polynomials off circuit. The registrar must derive the expected ID from the intended 1,952-byte public key. An activation proof certifies consistency with that ID. It does not attest to key origin or rerun matrix expansion. I scoped this test to initial device 0 at epoch 0. Other installation paths would need the same certified-registration invariant. A change to the transient hash requires versioning and recertification. This prototype pins the cache tag in the initial-device path and has no independent cache-epoch migration mechanism.

## Connecting two programs without an approval bit

The following pseudocode describes a single relation. `H` uses the pinned Compact persistent encoding. The two domain strings, widths and byte order are specified by [the Compact encoder](account/arm.compact) and cross-checked by [a separate byte-level encoder](account/challenge.mjs).

```text
domain  = device_approval_domain(network, self, epoch, 0, 0, view_revision)
inner   = H(rotation_tag, domain, credential, new_enc_key, device_nonce[id])
message = bind_device_challenge(id, inner)
require statement[3:5] == pack31LE(message)
require live_entry[id] == bind_device_entry(id, H(device_tag, self, credential, epoch, use_counter))
require ML_DSA_65_verify_certified(statement[0:3], statement[3:5], signature, advice)
advance_device(id, successor_entry)
bump_round()
do_rotate_enc_key(new_enc_key)
```

The binding helper preserves the inner value for slot zero. It domain-separates other slots. The use counter occurs in the device commitment, the nonce in the signed message. The global round advances but is not signed directly. Signing the viewing revision binds the change to the current viewing state. Success requires all constraints in the call, so the order of writing these assertions does not create an early commit.

[Passport's tuned generator](https://github.com/midnightntwrk/passport/blob/4ff58c89b4fd4ce857988f12cf83423e02f5b30a/experiments/ml-dsa/benchmark.py#L83-L106) produces a verifier with a small standalone ledger wrapper. I retained the verifier prefix through its last signature constraint and substituted the account transcript for that wrapper. The first 112 inputs have exactly the same names, types and order in both programs. Five fields encode the credential and message. The next 107 encode the 3,309-byte signature. Both sides use the same message wires. The linker checks that the retained prefix reads all 107 signature inputs, both message limbs and the cache digest. The account’s [roll_device call](account/arm.compact#L41-L44) checks the active device entry derived from all three credential fields. This replaces the standalone verifier’s ledger wrapper. There is no host-supplied success flag.

[compose.py](compose.py) accepts two exact donor digests. It checks the input schema, advice count, absence of guarded advice and name separation. It removes the account shell's unused reads and puts the verifier's constrained advice reads in their place. This depends on the pinned producer's serialization and instruction ordering. The temporary JS and Compact shell can prepare a trace without verifying a signature. **Generating a VK from the shell would omit the signature check.** Review the linked binary digest, proof and input record together.

I checked a complete, valid approval for the *next* request against the first state's target and nonce. The linked program rejected the preimage in the Rust VM. I used a separate [proof-verification test](../bytepass/host/src/main.rs#L55-L77) to check three altered public instances per proof. Substituting another device's valid input and advice, swapping an opening, and reusing a signed request against the successor state also failed. See the [control construction](account/negative.mjs), [Rust VM outcomes](logs/linked.csv) and [software signature checks](verify.mjs). These are differential tests. They do not prove equivalence for arbitrary IR.

## Crossing the boundary

![Row margins before the Boolean change. Rotation goes from 6,153 over budget to 2,885 spare. The inbox is 1,300 over.](headroom.svg)

[Regenerate the figure](headroom.py) · [Layout records](logs/matrix.csv)

On these layouts the domain margin is `2^k − max(assigned rows, lookup rows) − 7`. The two columns occupy overlapping regions. Adding them would give a misleading answer. At k21 the linked rotation has 1,769,731 lookup rows. The assigned gates determine the result.

| Program | Assigned rows | Margin at k21 | Evidence |
|---|---:|---:|---|
| Published tuned verifier, certified key | 2,053,594 | 43,551 | Reproduced and proved for the original Apple vector |
| Integrated baseline | 2,103,298 | −6,153 | Layout at k21 and k22 |
| Account code lowered, original verifier | 2,094,748 | 2,397 | Layout |
| Original account code, verifier byte decoder | 2,094,260 | 2,885 | Two full rotation proofs |
| Original account code, polarity alone | 1,994,123 | 103,022 | Layout |
| Decoder and polarity | 1,985,085 | 112,060 | Layout |
| All three changes | 1,976,535 | 120,610 | Layout |

All nine layouts of the first rotation have identical public instances. A clean rebuild reproduced all 16 [layout records](logs/matrix.csv), including the binary IR and public instance hashes. The [second run](logs/rebuilt-matrix.csv) records its own modeling times. There are several ways across the threshold. In particular, applying the earlier byte-window pass to the **account code** alone also fits. The directly generated ML-DSA verifier does not contain its split/join patterns.

The upstream byte decoder asks for a range-checked witness per octet and reconstructs the original word. The [replacement](../ml-dsa/decode.py) requests an exact-length native-to-byte conversion and projects each byte. For a limb of n bytes, both descriptions constrain `0 ≤ x < 256^n` and `x = Σ b_i 256^i` with each `b_i` in [0,255]. The integer is below the scalar modulus because n ≤ 31. This gives a unique little-endian representation. The last limb of the signature uses 23 bytes and the last limb of the message uses one. A fixed length of 31 would change the statement.

This change covers 32 message bytes, 3,309 signature bytes and 64 bytes of the key hash. After MinoCrab processing, the [original](../ml-dsa/results/cached65.ops.json) and [decoded](../ml-dsa/results/decoded65.log) programs differ by 3,405 fewer private inputs, 3,405 more projections, 112 conversions, 112 fewer equality instructions and 3,272 fewer each of add and multiply. That is **6,544 fewer instructions**. The **9,038 assigned rows** are measured separately. No formula equates the two differences.

## Why the Boolean optimization helped

The original IR has 924,336 XOR instructions. Variable arities turn them into 1,152,448 binary XOR gates. [The implementation](optimization/synthesis.patch) keeps those gates. It instead represents a Boolean wire by a constrained bit x and a compile-time flag p whose meaning is x XOR p. Negation toggles p. XOR combines the flags by parity. AND and OR use De Morgan's law or a constrained select for mixed signs. Ordinary consumers receive a materialized Boolean. No flag comes from the witness.

The backend eliminates 110,498 explicit inversions and pays for 1,323 at other consumers. The [instrumented counts](optimization/counts.json) predict the 109,175-row saving observed in the layout. When every intermediate value escapes to a non-Boolean consumer this approach can be worse. A [small counterexample](optimization/README.md) rose from 1,015 to 1,077 rows. A compiler should choose a layout before key generation and keep the original when the transformed one costs more.

### A second operation where the Rust change mattered

With a 192-byte inbox entry the decoded account took 2,098,445 rows, **1,300 too many**. The polarity change brought this to 1,989,270. It left the public instance unchanged. I used the state following both rotations and proved this append with a new key for the polarity layout. The [full call](receipts/inbox/) took 358.88 seconds to prove and 6.25 ms to verify on Linux. It increments the nonce and inbox count while preserving the encryption key and viewing revision. It does not claim that the opaque message was encrypted correctly.

The [reverse check](review.py) works from the end of the emitted program, compares the retained account instructions and the verifier prefix, and checks the assertion on both message limbs. It reports 110 distinct verifier inputs from the shared region. The remaining two are the durable ID, consumed by the account. [The review diff](optimization/synthesis.patch) and the [build recipe](optimization/polarity.py) yield [the same Rust source](logs/patch.txt).

## What if the application discloses the expanded key?

I also proved [one rotation](receipts/exposed/) with the [expanded key in public state](alternative/README.md). Activation writes 842 fields after checking the durable ID. The rotation reads them from its ledger transcript. This removes the transient hash used to bind the key cache. It leaves the rest of the Midnight protocol unchanged.

The circuit used 2,086,718 rows and the proof took 367.62 s. The public instance grew from 9,664 to 64,768 bytes. A wallet would have to weigh the larger transcript and the linkable key against saving 7,542 rows. The new trial used a separate device and policy. I would keep the certified private opening for the account in this study. It already fits at k21.

## What the proof establishes

I kept Passport's bounded pure ML-DSA-65 profile, empty context and 32-byte message. Its verifier checks the response bounds, canonical hints, sampled challenge, polynomial reconstruction, hint application and challenge digest. It rejects if the bounded sampler exhausts its 221-byte budget. [The upstream scope](https://github.com/midnightntwrk/passport/blob/4ff58c89b4fd4ce857988f12cf83423e02f5b30a/experiments/ml-dsa/README.md) and [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) describe the surrounding algorithm. No claim of independent standards certification follows from this test.

The actual account signatures came from OpenSSL. The [standalone proof](receipts/apple/) uses an upstream Apple signature on its original request. The [local ledger test](ledger/README.md) uses another pair of signatures over a deployment-derived address. It executes proof-erased transactions. The proof receipts bind the local transcript, but verifying their public inputs alone does not establish that those inputs represent a live ledger state.

The 5.4 kB proof is small compared with the 2.94 GB counted PK and the roughly six minutes of proving per rotation. A remote prover would receive the signed request, signature, expanded key and private trace in this implementation. It needs no device signing secret. That still exposes application data. [Artifact distribution](https://github.com/midnightntwrk/passport/issues/168) and [delegated proving](https://github.com/midnightntwrk/passport/issues/54) remain separate engineering problems. Issue #243 gives no numeric latency target to declare met.

This result concerns device authorization. The current proof uses a classical KZG backend. It does not upgrade the security of the proof system, other account entry points or Midnight as a whole.
