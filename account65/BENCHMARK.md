# Compare a change to the account verifier

Start with one operation. Hold the device, request, prior state, secret witness layout and public transcript fixed. Change the linked binary IR or the Rust synthesis implementation. Save each run outside this checkout.

## Read the evidence without a build

From `account65/` with Python 3.12+:

```sh
python3 -IB bench.py diff logs/bench/rotate.json logs/bench/logic.json
```

The result is after minus before. Adding Boolean polarity to the byte decoder removes 109,175 assigned rows on rotation. Both layouts fit at k=21. Only the decoder layout has a rotation proof, so this comparison emits no timing. For append the polarity change crosses the domain boundary. [That proof](logs/bench/append.json) belongs to a different operation and cannot be paired with rotation.

## Run on your build

Follow [the build steps](REPRODUCE.md) through `replay.sh`. Keep `W` (replay), `B` (Rust programs) and `R` (scratch) set to absolute paths. Run these commands from this directory. The supplied receipts attach historical proof data. Layout, instances, VM cases and proof verification run locally.

```sh
python3 -IB bench.py run "$W" "$B" rotate --receipt receipts/primary > "$R/before.json"
python3 -IB bench.py run "$W" "$B" rotate --logic > "$R/polarity.json"
python3 -IB bench.py run "$W" "$B" append --logic --receipt receipts/inbox > "$R/inbox.json"
python3 -IB bench.py diff "$R/before.json" "$R/polarity.json"
```

For example, the [account-side lowering result](logs/bench/lowered.json) saved 8,550 rows against the decoder arm and matched all four positive instances and all ten rejection decisions. There is no timing claim for that layout.

For a compatible change, supply the whole linked program and the matching build. Use a fresh Linux lab directory containing `lab`, `low` and `logic`. Never point the prover at the unlinked Compact shell. Its placeholder verifier is incomplete.

```sh
: "${CANDIDATE:?absolute path to a linked .bzkir using the same preimage ABI}"
python3 -IB bench.py run "$W" "$B" rotate --ir "$CANDIDATE" > "$R/candidate.json"
python3 -IB bench.py diff "$R/before.json" "$R/candidate.json"
```

If the layout fits at k=21, rerun both arms on the same host. The following example uses the original synthesis rules for both. With Boolean polarity select `logic` in `prove.sh` and `--logic` in `bench.py`. Use separate directories for repetitions. Budget memory as in [the proving guide](REPRODUCE.md).

```sh
here=$PWD
for run in before after; do
  ir="$W/main.bzkir"
  if [ "$run" = after ]; then ir=$CANDIDATE; fi
  (cd "$B" && bash "$here/prove.sh" "$run" low 21 "$ir" "$W/preimages/a-1.bin")
  python3 -IB bench.py run "$W" "$B" rotate --ir "$ir" --receipt "$B/$run" > "$R/$run-timed.json"
done
python3 -IB bench.py diff "$R/before-timed.json" "$R/after-timed.json"
```

## What the comparison checks

* [The model](matrix.py) starts at k=21. The reported margin is `2^21 − max(assigned, lookup) − unusable`. A negative margin indicates overflow at that requested k. Use the full matrix to re-evaluate tables at a larger k.
* Rotation replays four positive and ten negative VM inputs. Append replays two positive inputs. Append has no negative VM corpus here. Unknown failures or unreadable preimages stop the command. An unexpected VM decision produces a nonzero exit and a named case in JSON.
* The tool checks the first instance against a pinned digest and compares all other positive calls against the reference IR on the same inputs. With a receipt it also matches the IR, preimage and instance, invokes the Rust verifier and requires rejection of three changed public inputs. The VK and lab parameters come from the receipt. This does not independently reconstruct the VK or authenticate the measurement host.
* With two receipts, the diff requires matching recorded OS, CPU, memory total, runner settings and Rust version. The time covers the proving call. RSS covers the whole prover process including parameter and key generation. A single pair is descriptive. Check quotas, machine load, run order and executable hashes before drawing any speed conclusion.
* The linker pins the donor format and source hashes. A new upstream verifier with different advice or input ordering needs an explicit adapter, new fixtures and review of the binding in [compose.py](compose.py). The runner is a regression tool for this account ABI. It cannot certify arbitrary circuits as equivalent.
