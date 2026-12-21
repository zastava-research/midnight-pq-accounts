# Reproducing the ML-DSA account study

Run the following commands in this directory. Use fresh scratch paths outside the source tree. All inputs are synthetic or published fixtures. Verification needs no network after the locked Rust dependencies have been fetched. Proving uses fresh random blinding and test-only parameters.

## 1. Check saved results

Python 3.12+ with assertions, Node 24.12.0 with OpenSSL 3.5.4 and Bash. These first commands parse the logs, check hashes, verify software signatures and compare controls. They do not prove anything about a trusted source for the VK.

```sh
python3 -IB audit.py
python3 -IB headroom.py | cmp - headroom.svg
python3 -IB results.py | cmp - RESULTS.md
node verify.mjs
(cd optimization && python3 -IB audit.py | cmp - summary.csv)
(cd alternative && python3 -IB audit.py && node check-plain.mjs)
```

For cryptographic replay install Rust 1.98.1. The following command builds the [lab executable](../bytepass/host/src/main.rs) against the original Rust libraries. The audit runs its unmodified verification routine in a separate process for each saved proof. `lab verify` also alters public field 0, field 1 and the last field independently and requires rejection of all three. No proof server, proving key or Compact compiler is needed.

```sh
export RUSTUP_TOOLCHAIN=1.98.1
R=$(mktemp -d)
cargo build --release --locked -j3 --manifest-path ../bytepass/host/Cargo.toml --target-dir "$R/verifier"
python3 -IB audit.py --lab "$R/verifier/release/bytepass-lab"
```

Each trial directory contains the proof, public instance, processed VK, verifier parameters, public instance regenerated in a separate process by the same lab code, Linux and Mac verification logs and the SHA-256 digests of the preimage and binary IR. The verifier takes these keys and parameters as inputs. An independently authenticated key registry would be needed for deployment. We used local `unsafe_setup` for each experiment. These six original trials have no common SRS. The subsequent [two-request experiment](common/README.md) shares parameters and a VK within a single run. Neither experiment supplies a signed deployment manifest or inclusion proof.

The [lab’s k ≤ 18 guard](../bytepass/host/src/main.rs#L111-L120) applies to its proving command. The larger trials used experimental low-memory key generation and proving. Only the inbox proof used the `logic` build with Boolean polarity. The other five used `low`. The [k16 key comparison](../bytepass/full/samekeys/check.log) concerns WOTS+. It does not establish that the original and low-memory key generators would produce identical keys for an ML-DSA circuit at k21.

## 2. Generate inputs from source

The larger replay needs the stable [Compact compiler](https://github.com/LFDT-Minokawa/compact) 0.37.0 (60d8bf030), npm, git, gzip, Rust with Cargo's default home and the original [Passport repository](https://github.com/midnightntwrk/passport). Set `TOOLS` to the absolute directory containing `compactc` and the matching ZKIR tools. Use the same versions as above. Model and proof stages can consume several gigabytes. Run them sequentially. The library version used by the Rust verifier is pinned in [Cargo.lock](../bytepass/host/Cargo.lock).

```sh
: "${TOOLS:?set the Compact 0.37.0 directory}"
export RUSTUP_TOOLCHAIN=1.98.1 W8_BACKEND=original
R=$(mktemp -d)
P=$R/passport B=$R/bin S=$R/donors W=$R/account X=$R/public
git clone --filter=blob:none --no-checkout https://github.com/midnightntwrk/passport.git "$P"
git -C "$P" checkout --detach 4ff58c89b4fd4ce857988f12cf83423e02f5b30a
bash build.sh "$B"
python3 -IB optimization/check-patch.py "$B" | cmp logs/patch.txt -
bash donors.sh "$P" "$TOOLS" "$B" "$S"
bash replay.sh "$P" "$TOOLS" "$S" "$B" "$W"
python3 -IB audit.py --lab "$B/lab" --work "$W"
```

[build.sh](build.sh) builds the original verifier, an experiment-only low-memory prover and a second prover with Boolean polarity. It also builds a buffered encoder that uses the same tagged serializer. [donors.sh](donors.sh) uses the upstream manifest pinned to MinoCrab `258ec945` and [a controlled modification of the decoder](../ml-dsa/prepare.py). Both donor files must pass the exact pre-link digests in [compose.py](compose.py).

[replay.sh](replay.sh) includes two Compact builds, the generated JS, the original advisory witness generator, the two distinct donor circuits, the linker and the Rust checker. A raw Compact shell contains placeholders. **Only the linked artifact may be used for authorization.** All signing material needed for replay consists of public keys and pre-recorded signatures. [software.mjs](software.mjs) records newly randomized test credentials and signatures for a *different* run. Never send its private key files to a prover. The archived replay does not run it.

The optional experiments below use the replay directories.

```sh
python3 -IB matrix.py "$S" "$W" "$B/lab" "$B/logic" "$B/buf" > "$R/matrix.csv"
cut -d, -f1-9,11- logs/matrix.csv > "$R/reference"
cut -d, -f1-9,11- "$R/matrix.csv" | cmp "$R/reference" -
bash alternative/run.sh "$P" "$TOOLS" "$S/experiments/bytes65" "$S/extra65" "$B" \
  "$W/vectors.json" "$W/inputs.json" "$X"
python3 -IB audit.py --lab "$B/lab" --work "$W" --alternative "$X"
```

See [the Ledger v9 state test](ledger/README.md) for a separate offline simulation with its own address and signatures. Deployment, transaction binding and verification on a funded test ledger are outside this run.

## 3. Generate fresh proofs

Use Linux with /usr/bin/time (GNU time), at least 10.7 million KiB reported available before each job and sufficient cgroup headroom. The measured system has 15.24 GiB total memory, three Rayon threads, one Tokio worker, a 375% CPU quota, a 10,500 MiB service memory ceiling and a 1,250 MiB swap ceiling. Runner and verifier execute serially. The scripts do not configure a cgroup, download a trusted setup or submit a transaction. No SHA-256 block sharing is active in these measurements.

```sh
here=$PWD
(
  cd "$B"
  bash "$here/prove.sh" activation low 20 "$W/activation.bzkir" "$W/preimages/a-activate.bin"
  bash "$here/prove.sh" primary low 21 "$W/main.bzkir" "$W/preimages/a-1.bin"
  bash "$here/prove.sh" apple low 21 "$W/apple/standalone.bzkir" "$W/apple/apple-verify.bin"
  bash "$here/prove.sh" second low 21 "$W/main.bzkir" "$W/preimages/a-2.bin"
  bash "$here/prove.sh" inbox logic 21 "$W/append.bzkir" "$W/preimages/a-3.bin"
  # Requires the optional public-opening replay above.
  bash "$here/prove.sh" exposed low 21 "$X/account/managed/zkir/combined.bzkir" "$X/plain/plain-1.bin"
)
```

Each run uses one key for one proof. The resource timer covers parameter generation, VK, PK, a size-counting serialization, a preimage check and proving. It excludes the separate verifier process, the prior IR compilation, JS transcript creation and Python advice generation. The proof timer covers preprocessing and the one-shot proving call. The serialized PK byte count is measured with a counting writer. No multi-gigabyte PK is needed in this repository. Compare the deterministic IR and preimage digests, the resulting public bytes and the verifier outcome. New setup, key and proof bytes are expected to differ.
