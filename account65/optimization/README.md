# Carrying Boolean complements through ZKIR synthesis

On the [Passport verifier](https://github.com/midnightntwrk/passport/tree/4ff58c89b4fd4ce857988f12cf83423e02f5b30a/experiments/ml-dsa), **109,175 rows** pay for complements that the circuit can represent statically. In the linked account study the same saving changes the decoded inbox operation from k22 to k21. The decoded encryption-key rotation already fits k21 and gains headroom. The implementation is a Rust synthesis change in the v3.2.0 VM, independent of the ML-DSA parameters, SHAKE input lengths and IR identifiers. It preserves the original serialized IR, signatures, preimages, estimator inputs and public statement. An instrumented prover must regenerate its PK and VK from this new layout.

[Review the Rust changes](synthesis.patch) · [Patch a scratch copy](polarity.py) · [Standalone results](summary.csv) · [Counts](counts.json) · [Small proof](data/receipt/)

## Which gates cost rows?

The pinned [SHAKE generator](https://github.com/midnightntwrk/passport/blob/4ff58c89b4fd4ce857988f12cf83423e02f5b30a/experiments/ml-dsa/optimized_shake.py) already keeps some lanes complemented and uses both AND and OR. Its instructions can consume several bits. In `midnight-circuits 7.3.0`, see `src/field/native/native_chip.rs`, functions `xor`, `and`, `or`, `not` and `select`. XOR folds with the arithmetic gate `x + y − 2xy`. An n-way XOR takes n−1 binary gates. The two-input logical operations each have a one-row implementation on assigned bits. Complementing a bit with a linear combination also takes one row.

| Per standalone verifier, both inputs | Count |
|---|---:|
| XOR instructions | 924,336 |
| Binary XOR gates | 1,152,448 |
| AND / OR gates | 168,960 / 215,040 |
| Explicit Bool negations | 110,498 |
| Boolean encodings leaving the logic network | 10,472 |
| Complemented values requiring materialization | 1,323 |

[The census](census.py) independently propagates the signs in both pinned programs. It checks every known Boolean consumer and stops on unmodeled exits. A simple adjacency rule would miss propagation across XOR. There are 107,722 AND or OR gates with exactly one direct Neg input. After propagating signs through the graph, 193,804 gates become selects, 94,963 use De Morgan's law and 95,233 keep their ordinary two-input operation.

The binary XOR gate count does **not** decrease. The saving comes from removing 110,498 explicit negations and paying for 1,323 complemented encodings. The predicted difference of 109,175 agrees exactly with the size model in both runs. These are counts of synthesized arithmetic work. They say nothing by themselves about proving speed.

| Input | Stock assigned | With polarity | Lookup rows | k |
|---|---:|---:|---:|---:|
| Certified key, Passport | 2,053,594 | 1,944,419 | 1,114,371 | 21 |
| Same with byte decode | 2,044,556 | 1,935,381 | 1,114,371 | 21 |
| One-time certification | 935,037 | 935,037 | 852,227 | 20 |

The native cost model reports seven unusable rows in every case. The four verifier cells isolate the 9,038-row decoding gain and the 109,175-row synthesis gain. They are additive here. The certification path is a zero-gain control. All six cells are mock layouts. The stock and modified lab builds used different optimization settings and schedules. Ignore the diagnostic model timings in the logs for performance comparisons. See [binary digests](data/inputs.sha256).

## Equivalence invariant

A Boolean binding stores an already constrained bit x and a static polarity p. Its value is x XOR p. The flag only depends on the instruction sequence, operand types and producer flags. There is no advice for the flag. The checker compares the logical value to the unmodified evaluator's value when a witness is available. The argument for the circuit itself uses the following inductive steps.

* Ordinary assignments start with p = 0. Neg on a Boolean toggles p without changing the assigned cell. Neg on every other type and the separate Native instruction Not keep their old semantics.
* XOR uses the same assigned bits and XORs their flags. The flag sum is the parity of the p values. The physical result remains constrained by the existing binary XOR chain.
* With two clear flags use the original AND or OR. With both flags set, exchange AND and OR and keep a set flag. This is De Morgan's law.
* With one flag set call its physical bit x and the other y. The existing typed select gate gives `(!x AND y) = select(x,0,y)` and `(!x OR y) = select(x,y,1)`. The result has a clear flag. The selector and both inputs are assigned bits. The constant comes from a fixed cell. The same rules apply at every step of a multi-input fold.
* All ordinary uses, including encoding, assertions, the public transcript, return values and communications commitment, consume the interpreted value. A set flag is materialized with the ordinary constrained Boolean inversion. The backend never casts an unchecked field to a bit.

These rules preserve the logical value at each use in both directions. No ML-DSA field operation, canonicality check, transcript binding or signature condition is removed. This is an argument about typed programs, supported by execution tests. It is not a formal end-to-end equivalence proof. The patch also changes the error text for malformed Boolean gates. No deployment key should depend on IR bytes alone when multiple synthesis modes exist.

## A case where this rule costs more

[The fixture](truth.mjs) takes a tiny [Compact shell](bits.compact), replaces the two private input declarations by typed Bool reads with explicit encodings and adds 432 gates checked by 438 assertions. The two bits are fixed by the shell to 0 and 1. The fixture enumerates distinct wires, both logical values, negation, double negation, operand order, and arities 2, 3 and 5. It asks for every intermediate bit as a Native value. This forces 66 materializations in place of four explicit negations.

The stock program fits 1,015 rows at k10. The patch raises this to **1,077 rows at k11**. An initial [k10 keygen](data/k10.log) ended with `NotEnoughRowsAvailable`. Both [the saved proof](data/receipt/smoke.log) and [the fresh replay](data/repeat.log) use k11. The stock verifier checked the 3,824-byte proof using the new VK for that layout and rejected three altered public instances. The changed expected truth value is rejected by WASM and the stock evaluator. Its failure is visible in the log. This is a gate test separate from the ML-DSA account proof. A deployable rule should compare both layouts before key selection and keep the original layout on a regression. The decision must be pinned before proving and independent of the witness.

## Reproduction

Run in this directory using Python 3.12+, Rust 1.98.1, Node 24.12.0 and Compact 0.37.0. The archive checks require no build. The optional argument to the audit is a stock v3 lab binary.

```sh
python3 -IB audit.py | cmp - summary.csv
python3 -IB audit.py "$STOCK" | cmp - summary.csv
```

For a fresh build, set BYTEPASS to the absolute bytepass directory. Prepare the stock lab and locked Cargo cache as in its full proof guide, set STOCK to the absolute lab executable, TOOLS to the Compact directory and NPM to the pinned wide-signatures node_modules directory. The patch uses an isolated cargo tree. The ZKIR library in that tree already contains the separate SHA experiment, disabled by W8_BACKEND=original.

```sh
WORK=$(mktemp -d)
python3 -IB "$BYTEPASS/full/paired.py" "$WORK/pair"
python3 -IB polarity.py "$WORK/pair"
CARGO_INCREMENTAL=0 CARGO_PROFILE_RELEASE_DEBUG=0 CARGO_PROFILE_RELEASE_OPT_LEVEL=1 \
  CARGO_PROFILE_RELEASE_STRIP=debuginfo cargo +1.98.1 build --release --offline \
  --manifest-path "$WORK/pair/Cargo.toml" -j2
export STOCK TOOLS NPM
export POLAR="$WORK/pair/target/release/bytepass-lab"
bash smoke.sh "$WORK/smoke"
```

[encode.rs](encode.rs) is an optional buffered host helper. It uses exactly the existing tagged serialization. Its output on the test fixture was compared with the stock lab's encoder. It has no role in the circuit rewrite.

Set CACHED and DECODED to the two regenerated managed/zkir directories from the Passport cached-65 experiment and the byte decode experiment. If the JSON files were retained uncompressed, omit the .gz extensions. The binary IR must come from the corresponding JSON. Use the stock lab's encode command where necessary. The first command checks the exact JSON hashes used in the census.

```sh
python3 -IB census.py "$CACHED/verify.zkir.gz" "$DECODED/verify.zkir.gz" | cmp - counts.json
export RAYON_NUM_THREADS=1 TOKIO_WORKER_THREADS=1 W8_BACKEND=original
for lab in "$STOCK" "$POLAR"; do
  "$lab" size "$CACHED/verify.bzkir" 21
  "$lab" size "$DECODED/verify.bzkir" 21
  "$lab" size "$DECODED/certify.bzkir" 20
done
```

The measured order on M1 macOS 14 was patched decoded, patched cached, patched certificate, stock cached, stock decoded, stock certificate. Rust source context in the patch comes from the Midnight Foundation's Apache-2.0 licensed midnight-zkir 3.2.0 crate.
