# Run and compare

Use the repository root. Start with the smallest command that answers your question. Generated files belong outside this tree. The integrity check reports any added or edited source files. Keep a clean copy for verification and use a separate working copy for changes.

## Check the archive

Requirements are Git, GNU Make, Bash, Python 3.12 or newer with assertions and Node 24.12.0 with OpenSSL 3.5.4. The saved-proof verifier additionally uses Rust 1.98.1, Cargo and a C toolchain. Install the Rust toolchain with `rustup toolchain install 1.98.1 --profile minimal` if needed. The first Cargo build fetches the locked crates. CI runs these checks on Ubuntu when the repository is public.

| Command | Result | Approximate cost |
|---|---|---|
| `make test` | Checks comparison rules, consecutive state snapshots and six software signatures | Under 1 s offline |
| `make quickcheck` | Adds file hashes, links, archived control outcomes, regenerated result tables and chart | About 1 s offline |
| `make verify` | Adds cryptographic verification of saved proofs, including switched public instances in the common-VK pair | A few seconds with a built verifier. Allow several minutes for a fresh build |

To reuse a compatible verifier set `LAB` to the absolute path of the original `bytepass-lab`. The Rust [verification path](../bytepass/host/src/main.rs) reads the supplied keys, parameters and instances. It checks each proof and rejects three modified instances per proof. This establishes validity for the supplied keys. It does not reconstruct their provenance. Only the Rust step verifies ZK proofs. It checks eight ML-DSA receipts, eight paired WOTS+ receipts and a small Boolean control.

## Rebuild account operations

In addition to the tools above, install npm, gzip, tar and [Compact 0.37.0](https://github.com/LFDT-Minokawa/compact/releases) (60d8bf030). Use an absolute `TOOLS` path containing `compactc` and its matching ZKIR tools. Use the default Cargo home. Keep the same environment for consecutive commands.

```sh
export TOOLS=/absolute/path/to/compact-0.37.0
export WORK="$HOME/.cache/midnight-pq-accounts"
make prepare
make test-live
make benchmark
make compare LOWER=1
```

`prepare` checks out the pinned Passport source, builds the laboratories, constructs two verifier programs and links the Compact shell. Never use the unlinked shell on its own. It has placeholders. The four caches are `PASSPORT`, `BINS`, `DONORS` and `INPUTS` under `WORK`. To rebuild after a change, choose a new `WORK`. Reusing an incomplete cache after a failed build may fail the checks. The scripts do not delete existing directories.

| Command | What actually runs | Reference elapsed time |
|---|---|---:|
| `make prepare` | Regenerate Compact code, requests and linked inputs, replay the controls | 80 s with dependencies, Rust programs and donors cached |
| `make test-live` | Replay the binary VM control corpus and compare generated state and JS records | 26 s |
| `make benchmark` | Recompute assigned and lookup rows, unusable rows and domain estimates. CSV includes larger-domain retries | 209 s |
| `make compare LOWER=1` | Lower only the account side, relink with the pinned byte decoder and check 14 VM inputs | 52 s |
| `make prove` | Generate two fresh proofs of rotation under one VK, then verify both | 924 s prover process on Linux, plus build and replay |

The first four times are single macOS M1 observations. Allow extra time for initial network access and compilation. For account work budget 16 GiB RAM and 15 GiB free disk as planning figures. Run one job at a time. Proof generation needs Linux, GNU time and at least 10,700,000 KiB reported available. Check service limits separately. The [measured common-VK run](../account65/common/README.md) used three Rayon workers and a 10,500 MiB service limit. All setups are local and for testing only.

## Evaluate a candidate

Each command prints a new output directory. Set `OUT` to an absolute, nonexistent directory for a predictable name. The matrix writes `matrix.csv` and `report.md`. A single comparison writes `run.json` and `report.md`. The latter will leave time, proof bytes and RSS empty unless a matching receipt is provided.

```sh
make compare OUT="$WORK/base"
make compare LOGIC=1 OUT="$WORK/logic"
python3 -IB account65/bench.py diff "$WORK/base/run.json" "$WORK/logic/run.json"
make compare OP=append LOGIC=1
```

For an independently linked program, pass `IR=/absolute/path/to/candidate.bzkir`. You can also supply `RECEIPT=/absolute/path/to/a/single-proof-run`. See the [comparison contract](../account65/BENCHMARK.md) for what must match. A new upstream verifier ABI requires reviewing the linker. The archived results cover the pinned version.

## Separate signature experiments

[WOTS+ and SLH-DSA](../WOTS.md) use the SHA-256 change. Neither account authorization circuit uses it. `make slh-inputs` regenerated the full test call in 95 s on the M1 with the dependencies cached. `make slh` rebuilds the seven-layer program and measures layout. [SLH-DSA resource notes](SLH.md) cover the separate large-prover path. Keep the layout and proving jobs separate.
