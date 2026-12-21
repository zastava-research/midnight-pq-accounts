# A separate backend experiment with WOTS+

The account study asks whether a complete operation fits a proving domain. Here the question is how much proving time changes if the backend removes redundant SHA-256 work on an unchanged circuit description.

The benchmark uses [Passport's WOTS+ SHA2 n=24, w=8](https://github.com/midnightntwrk/passport/tree/4ff58c89b4fd4ce857988f12cf83423e02f5b30a/experiments/pq-signatures) with its existing prefix-slice optimization (arm B). [The frozen ZKIR](bytepass/full/ir/w8-B.zkir) covers the request, private signature, seed, root, checksum, all 67 chains and spent transition. This is a one-time signature experiment. The account extension uses ML-DSA-65.

## What changes in synthesis

The messages share a 64-byte first block. The [Rust change](bytepass/backend/shared-sha256.patch) keeps one constrained state after compression and feed-forward. A candidate must use the same static operand identities and lengths for complete byte atoms totaling 64 bytes. A hit also asserts equality of all 64 input bytes in the circuit. Synthesis resumes from the saved state and pads according to the entire message length. The decision depends only on the IR. Missing a reuse opportunity affects cost. A false match could reject a valid input. The equality checks keep different bytes from silently using the cached state. A changed layout needs new keys.

[Earlier jsnark code](https://github.com/akosba/jsnark/blob/0955389d0aae986ceb25affc72edf37a59109250/JsnarkCircuitBuilder/src/circuit/structure/CircuitGenerator.java#L335-L355) already reused common primitive operations. This experiment implements reuse across hash instructions inside Midnight and measures its effect on an optimized Passport circuit.

| Arm | Assigned | k | Median proof generation |
|---|---:|---:|---:|
| Original SHA constraints | 1,840,501 | 21 | 467.49 s |
| Shared first block | 968,149 | 20 | 224.99 s |

Both arms used the same [patched binary](bytepass/full/paired.py) and memory schedule. The control had sharing disabled. The 468 avoided compressions saved 872,352 assigned rows and crossed a domain boundary. The **51.87%** reduction is the ratio of medians across [four pairs](bytepass/full/pairs.csv). The [spread](bytepass/full/statistics.csv) and [raw logs](bytepass/full/repeat.log) include the alternating order. Prior pilot timings are excluded. Results depend on the machine, domain and memory pressure.

## SLH-DSA-SHA2-192s

The same optimization applies to a full seven-layer [Passport SLH-DSA fixture](https://github.com/midnightntwrk/passport/blob/4ff58c89b4fd4ce857988f12cf83423e02f5b30a/experiments/pq-signatures/results/SLH-DSA-SHA2-192s.json). [FIPS 205](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf) uses WOTS+ inside XMSS and combines a hypertree with FORS. The w=8 one-time profile above is a separate benchmark. Replaying a single signed request in the lab does not mean a wallet can sign multiple messages with one WOTS+ key.

With Passport's optimized IR fixed, 5,371 redundant first-block compressions at 1,864 rows each account for **10,011,544 rows**. The assigned count fell from 23,449,894 to 13,438,350, or **42.69%**. The model returned k=25 and k=24. This is a layout result. The [attempt to generate a proof](docs/SLH.md) reached the memory check before dense VK assembly. Proof time, proof size and peak memory for a completed run remain unknown.

[Model and VM records](tools/slh.json) · [Rebuild the pinned IR and remeasure](tools/slh.py). After `make prepare`, run `make slh` with TOOLS set. The driver requires the same optimized IR digest on both arms. It compares assigned rows, lookup rows, unusable rows, instructions and domain. The archived signature checks ran on the JS and WASM evaluators.

## Reproduce the WOTS+ comparison

To replay the proofs, use the [root checks](README.md). For new timings, follow [the account build](account65/REPRODUCE.md) through `bash build.sh "$B"`. On Linux, run these commands from the repository root with GNU time and sufficient free RAM. The repeat script checks for at least 10,900,000 KiB of available host memory. Check any cgroup limit separately. Keep the directory after the run. The two IR files are compared for public inputs and only B is timed.

```sh
mkdir "$B/prefix-model"
cp bytepass/full/ir/w8-{B,D}.zkir "$B/prefix-model/"
cp bytepass/full/{linux.sh,repeat.sh,w8.bin} "$B/full/"
(cd "$B" && bash full/repeat.sh > repeat.log)
```

The historical run used three Rayon workers. The account version of the build also permits k=20 with sharing off. That extra permitted domain leaves these two run configurations unchanged. Local setup is for experiments only.
