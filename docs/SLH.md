# Proving the seven-layer SLH-DSA-SHA2-192s call

[Layout results](../WOTS.md#slh-dsa-sha2-192s) · [Input record](../experiments/slh/input.json) · [Runner](../tools/slh_run.sh)

This is the full 16,224-byte signature profile. The public test fixture supplies a 32-byte message. The proof preimage encodes the registered public key and the contract transcript. Keep this experiment distinct from a single-layer recovery test.

## What ran

The Linux worker generated the local k=24 parameters in **812.10 s**. It stopped before allocating the VK assembly. The [process peak](../experiments/slh/prover.txt) was 4,739,164 KiB up to that point. The [instrumented key generator](../tools/slh_build.py) recorded the actual column counts and Rust type sizes just before allocation. The worker had 15.24 GiB of RAM and a 10,500 MiB service limit.

| Simultaneous data at this stage | Calculation | GiB |
|---|---|---:|
| Resident setup bases | 2 × 2²⁴ points × 144 B | 4.500 |
| Requested fixed columns | 19 × 2²⁴ rational cells × 72 B | 21.375 |
| Requested permutation arrays | 9 × 2²⁴ × 5 machine words × 8 B | 5.625 |
| Array payload alone | 33,822,867,456 B | **31.500** |

The 27 GiB of new arrays exceeded the explicit 5,300 MiB allocation budget. The driver stopped with exit code 75. This lower bound applies to this implementation. It omits selectors, allocator overhead, scratch buffers and the rest of the prover. Reducing the thread count leaves the array sizes unchanged. The packed proving key and tiled numerator evaluation help later stages. No VK, PK or proof was produced. [Raw layout](../experiments/slh/prove.log) · [Phase summary](../experiments/slh/footprint.json) · [Machine](../experiments/slh/environment.txt)

## Reproduce the input

After [setup](RUN.md), `make slh-inputs` compiles the original Compact source, applies Passport's slice pass and matches the upstream digest. The generated JS checks the valid call, a different challenge, a different registered root and four signature edits. The WASM evaluator checks a valid call and a changed WOTS element. The two Rust preprocessing runs must produce the same 1,312 public bytes. Preprocessing alone cannot establish equivalence of synthesized constraints.

Use `make slh` to include two large layout measurements. Use the archived binary for a standalone proving attempt without the compiler. This step requires Linux, GNU time and the Rust and Python toolchains in [the guide](RUN.md).

```sh
# This small cap reproduces the allocation stop on a limited worker.
make slh-prove SLH_VK_ASSEMBLY_MIB=5300
```

The ceiling is the maximum permitted size for the new fixed and permutation arrays alone. The process also needs room for the setup, other VK work and all later stages. Use a separate operating-system memory limit. The driver invokes the unmodified Rust verifier only if a proof exists. Do not interpret process exit 75 as verification. Local setup uses fresh randomness for testing only.

## Moving to another worker

Run `python3 -IB tools/footprint.py` first. It derives the initial VK allocation from the recorded column counts and type widths. It reads no secret material and starts no prover. The original fixture and serialized preimage are [included](../experiments/slh/). For a clean reconstruction, pass `SLH_INPUTS` pointing at the `replay/inputs` directory produced by `make slh-inputs`.

For a new attempt on a **dedicated, separately provisioned worker**, check the effective memory limit in addition to host RAM. The following example assumes at least 128 GiB of RAM and room for the rest of the prover. This capacity has not been tested. The 48 GiB argument applies only to the initial two array groups. Run one job at a time.

```sh
export WORK="$HOME/.cache/midnight-pq-accounts"
make slh-prove SLH_VK_ASSEMBLY_MIB=49152 OUT="$WORK/k24"
```

The runner uses three Rayon workers by default. It records the environment and separate prover and verifier process statistics in `$WORK/k24/results`. It counts serialized PK bytes without saving the PK. A successful run must have `receipt.sha256`, matching original and shared public instances and an independent `lab verify slh` result. Replay on a second machine with the same four files and a stock lab. The local parameter generation and keys are for research only.

The optional control uses `SLH_CONTROL=1` with k=25 and the same workload. Budget for its larger arrays separately. No paired speed comparison is available.
