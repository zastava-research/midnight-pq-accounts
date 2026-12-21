# Integration and optimization notes

This document describes the ML-DSA-65 extension to Passport `4ff58c89`, account Schema 8. Each proof covers one signed operation, including the account state transition. The two operations are encryption-key rotation and a 192-byte inbox append. The enrolled signing key stays fixed.

[Passport issue #243](https://github.com/midnightntwrk/passport/issues/243) also calls for hardware authorization, acceptance on a funded ledger and recovery after device loss. The measurements here cover software-signed requests and detached proof verification. The local ledger simulation ran with transaction proofs removed.

[Compact operations](account/arm.compact) · [ZKIR linker](compose.py) · [Proof records](logs/proofs.csv) · [Reproduction](REPRODUCE.md)

## 1. Registration and account state

The [Compact extension](account/arm.compact) uses the state transitions in [Passport’s Schema 8 account](https://github.com/midnightntwrk/passport/blob/4ff58c89b4fd4ce857988f12cf83423e02f5b30a/contract/contracts/account.compact).

| Responsibility | Passport reference | ML-DSA experiment |
|---|---|---|
| Initial registration | [Initial device](https://github.com/midnightntwrk/passport/blob/4ff58c89b4fd4ce857988f12cf83423e02f5b30a/contract/contracts/account.compact#L422-L446) | Open the bootstrap commitment and certify the expanded key in the same activation |
| Sign the intended change | [Jubjub and k256](https://github.com/midnightntwrk/passport/blob/4ff58c89b4fd4ce857988f12cf83423e02f5b30a/contract/contracts/account.compact#L1496-L1525) and [P-256](https://github.com/midnightntwrk/passport/blob/4ff58c89b4fd4ce857988f12cf83423e02f5b30a/contract/contracts/account-p256.compact#L251-L254) | Same domain arguments, payload and device nonce. A distinct ML-DSA domain tag and credential encoding |
| Authorize once | [Device binding and rollover](https://github.com/midnightntwrk/passport/blob/4ff58c89b4fd4ce857988f12cf83423e02f5b30a/contract/contracts/account.compact#L969-L1028) | Bind the slot, match the current entry, advance nonce and use counter, bump the round |
| Change viewing state | [Single mutation site](https://github.com/midnightntwrk/passport/blob/4ff58c89b4fd4ce857988f12cf83423e02f5b30a/contract/contracts/account.compact#L1204-L1208) | Call `do_rotate_enc_key`, which discloses the new key and sets `view_revision` to the advanced round |

### Credential and trust boundary

[Passport’s enrollment code](https://github.com/midnightntwrk/passport/blob/4ff58c89b4fd4ce857988f12cf83423e02f5b30a/experiments/ml-dsa/enrollment.py#L34-L43) computes the key hash, expanded matrix and transformed public polynomials off circuit. The registrar derives a versioned opening of 842 fields from the intended 1,952-byte public key. The bootstrap commitment binds a salt and the opening’s durable ID.

Activation checks that commitment and installs a three-field device credential. The first two fields encode the durable SHA-256 ID in little-endian limbs of 31 bytes and one byte. The third is a tagged transient digest of the same opening. Later calls check the private opening against that digest. The account binds all three fields to the active device and the signed operation.

Activation establishes consistency with the registered ID. It neither derives the opening from the raw key in circuit nor attests to key origin. The tested installation path uses initial device 0 at epoch 0. Other installation paths would have to enforce the same registration checks. A change to the transient hash would require a new version and recertification. The prototype pins the initial cache tag and has no separate cache migration mechanism.

## 2. Binding the signature to the operation

The [Compact encoder](account/arm.compact) and [independent byte encoder](account/challenge.mjs) specify the operation tags, field widths and byte order. The following pseudocode describes the rotation constraints. `H` denotes the persistent hash over the pinned Compact encoding.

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

### Linker checks

[Passport's tuned generator](https://github.com/midnightntwrk/passport/blob/4ff58c89b4fd4ce857988f12cf83423e02f5b30a/experiments/ml-dsa/benchmark.py#L83-L106) produces a verifier with a small standalone ledger wrapper. The linker retains the verifier prefix through its last signature constraint and substitutes the account transcript for that wrapper. The first 112 inputs have exactly the same names, types and order in both programs. Five fields encode the credential and message. The next 107 encode the 3,309-byte signature. Both sides use the same message wires. The linker checks that the retained prefix reads all 107 signature inputs, both message limbs and the cache digest. The account’s [roll_device call](account/arm.compact#L41-L44) checks the active device entry derived from all three credential fields. There is no host-supplied success flag.

[compose.py](compose.py) accepts two exact donor digests. It checks the input schema, advice count, absence of guarded advice and name separation. It removes the account shell's unused reads and puts the verifier's constrained advice reads in their place. This depends on the pinned producer's serialization and instruction ordering. The temporary JS and Compact shell can prepare a trace without verifying a signature. **Generating a VK from the shell would omit the signature check.** Review the linked binary digest, proof and input record together.

The [reverse check](review.py) compares the emitted instructions with the account program and verifier prefix and checks both message limbs. The prefix reads 110 of the 112 shared inputs. The account consumes the two durable ID fields. These structural checks cover the pinned encodings. They do not prove equivalence for arbitrary ZKIR.

## 3. Proving domain and byte decoding

![Row margins before the Boolean change. Rotation goes from 6,153 over budget to 2,885 spare. The inbox is 1,300 over.](headroom.svg)

[Regenerate the figure](headroom.py) · [Layout records](logs/matrix.csv)

On these layouts the domain margin is `2^k − max(assigned rows, lookup rows) − 7`. The two columns occupy overlapping regions. Adding them would give a misleading answer. At k=21 the linked rotation has 1,769,731 lookup rows. The assigned gates determine the result.

| Program | Assigned rows | Margin at k=21 | Evidence |
|---|---:|---:|---|
| Published tuned verifier, certified key | 2,053,594 | 43,551 | Reproduced and proved for the original Apple vector |
| Integrated baseline | 2,103,298 | −6,153 | Layout at k=21 and k=22 |
| Account code lowered, original verifier | 2,094,748 | 2,397 | Layout |
| Original account code, verifier byte decoder | 2,094,260 | 2,885 | Two initial proofs and the common-key pair |
| Original account code, polarity alone | 1,994,123 | 103,022 | Layout |
| Decoder and polarity | 1,985,085 | 112,060 | Layout |
| All three changes | 1,976,535 | 120,610 | Layout |

The integrated account adds 49,704 rows to the certified verifier. The byte decoder saves 9,038 rows in either setting. That is 0.44% of the standalone verifier and 0.43% of the integrated rotation. The standalone verifier stays at k=21. The rotation moves from k=22 to k=21, halving the required domain. No k=22 proving time was measured.

All nine layout records for the first rotation have identical public instances. A [clean rebuild](logs/rebuilt-matrix.csv) reproduced the 16 layout records across operations, including the IR and instance hashes. Modeling times are recorded separately. The [experimental byte-window pass](../bytepass/lower.py) on the account code also fits the rotation at k=21. This pass is separate from Compact PR #1066. The directly generated ML-DSA verifier contains none of its split/join patterns.

### Decoder invariant and instruction counts

The upstream byte decoder asks for a range-checked witness per octet and reconstructs the original word. The [replacement](../ml-dsa/decode.py) requests an exact-length native-to-byte conversion and projects each byte. For a limb of n bytes, both descriptions constrain `0 ≤ x < 256^n` and `x = Σ b_i 256^i` with each `b_i` in [0,255]. The integer is below the scalar modulus because n ≤ 31. This gives a unique little-endian representation. The last limb of the signature uses 23 bytes and the last limb of the message uses one. A fixed length of 31 would change the statement.

This change covers 32 message bytes, 3,309 signature bytes and 64 bytes of the key hash. After MinoCrab processing, the [original](../ml-dsa/results/cached65.ops.json) and [decoded](../ml-dsa/results/decoded65.log) programs differ by 3,405 fewer private inputs, 3,405 more projections, 112 conversions, 112 fewer equality instructions and 3,272 fewer each of add and multiply. That is **6,544 fewer instructions**. The **9,038 assigned rows** are measured separately. No formula equates the two differences.

## 4. Boolean complements and inbox append

The original verifier has 924,336 XOR instructions. Variable arities expand them into 1,152,448 binary XOR gates. The [Rust change](optimization/synthesis.patch) preserves that gate count. It represents a Boolean wire as a constrained bit `x` and a compile-time flag `p` with value `x XOR p`. Negation toggles the flag. XOR combines flags by parity. AND and OR use De Morgan’s law or a constrained select for mixed signs. Consumers that need the bit itself receive a materialized Boolean. The flags depend on the program, never on the witness.

The [instrumented counts](optimization/counts.json) show 110,498 explicit inversions removed and 1,323 materializations added. The difference of **109,175 rows** matches the measured reduction. The [review patch](optimization/synthesis.patch) and [build recipe](optimization/polarity.py) produce [identical Rust source](logs/patch.txt).

**Counterexample.** When intermediate results frequently leave Boolean operations, materializing them can cost more than the removed negations. A [small circuit](optimization/README.md) grew from 1,015 rows at k=10 to 1,077 rows at k=11. [Key generation at k=10](optimization/data/k10.log) failed. Choosing between layouts requires comparing costs before key generation and fixing the choice independently of the witness.

**Inbox append.** With byte decoding alone the append required 2,098,445 rows, exceeding capacity by 1,300. Boolean polarity tracking reduced this to 1,989,270 rows without changing the public instance. The [append proof](receipts/inbox/) used the state after the two rotations and a new verification key for the changed layout. The transition advances the nonce and inbox count while preserving the encryption key and viewing revision. It authorizes the opaque entry without checking its encryption.

## 5. Proofs and rejection tests

| Operation and setup | Proving time on Linux | Verification key |
|---|---:|---|
| [Two rotations, original series](RESULTS.md) | 371.32 s and 361.65 s | Separate test parameters and VK per call |
| [Same two rotations, common setup](common/README.md) | 368.81 s and 361.34 s | One VK, one set of test parameters, rebuilt one-shot proving key per call |
| [Inbox append](receipts/inbox/) | 358.88 s | Separate VK for the append circuit |

Each rotation proof is 5,392 bytes. The serialized proving key is about 2.94 GB. The low-memory build generated the keys. Separate processes ran Midnight’s unmodified Rust verification routine on Linux and macOS. Linux verification of the inbox proof took 6.25 ms. [Timing and memory records](logs/proofs.csv)

- **Preimage checks.** The linked Rust VM rejected a valid approval for the next request against the first state’s target and nonce. It also rejected substitution of another device’s input and advice, a different opening, and reuse of a signed request against the successor state. [Control construction](account/negative.mjs) · [VM outcomes](logs/linked.csv) · [Software signature checks](verify.mjs)
- **Proof checks.** The [Rust verifier](../bytepass/host/src/main.rs#L55-L77) rejected three altered public instances per proof. In the common-key experiment both proofs verified with their own instances. Exchanging the instances caused both checks to fail.
- **State continuity.** The [recorded transitions](data/states.json) and signed nonce establish the order used in the test. Detached verification alone cannot establish that the ledger accepted the first transaction or that its output was the live state for the second.

## 6. Private and public expanded keys

In the [public-opening variant](alternative/README.md), activation checks the durable ID and writes all 842 fields of expanded key data. Rotation reads those fields from the ledger transcript. This removes the transient hash for the key cache. Other protocol components are unchanged.

| Rotation with the byte decoder | Assigned rows | Public instance | Disclosure |
|---|---:|---:|---|
| Certified private opening | 2,094,260 | 9,664 B | Credential includes the cache digest |
| Public opening | 2,086,718 | 64,768 B | Expanded verification data is public and linkable |

Both layouts fit k=21. The public variant saves 7,542 rows and adds 55,104 public bytes. [One public-opening proof](receipts/exposed/) took 367.62 s. That trial used a separate device and policy, so the timings do not isolate the effect of disclosure.

## 7. Verification scope and limitations

The verifier uses Passport’s bounded pure ML-DSA-65 profile, an empty context and a 32-byte message. It checks response bounds, canonical hints, the sampled challenge, polynomial reconstruction, hint application and the challenge digest. It rejects if the bounded sampler exhausts its 221-byte budget. [Upstream profile](https://github.com/midnightntwrk/passport/blob/4ff58c89b4fd4ce857988f12cf83423e02f5b30a/experiments/ml-dsa/README.md) · [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final). The tests do not constitute standards certification.

OpenSSL signed the account requests. The [standalone proof](receipts/apple/) uses an upstream Apple signature on its original request. The [local ledger test](ledger/README.md) uses a separate pair of signatures over a deployment-derived address. No proof-bearing transaction was tested on a funded ledger.

A remote prover in this implementation would receive the signed request, signature, expanded key and private trace. It would have no need for the device signing secret, but it would learn application data. [Artifact distribution](https://github.com/midnightntwrk/passport/issues/168) and [delegated proving](https://github.com/midnightntwrk/passport/issues/54) remain separate engineering problems. Issue #243 specifies no numerical latency target.

ML-DSA authenticates the device. The proof uses classical KZG commitments. The experiment makes no post-quantum security claim for the proof system, other account entry points or Midnight as a whole.
