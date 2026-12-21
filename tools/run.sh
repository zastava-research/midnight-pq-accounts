#!/usr/bin/env bash
# Called by make, in the checkout root. All generated files go into WORK.
set -euo pipefail
export LC_ALL=C
root=$PWD
if [[ $1 = quickcheck ]]; then exec python3 -IB tools/check.py; fi
if [[ $1 = test ]]; then
    python3 -IB account65/test_bench.py
    python3 -IB tools/states.py
    exec node account65/verify.mjs
fi
[[ "$WORK" = /* && "$WORK" != "$root" && "$WORK" != "$root/"* ]] ||
    { echo 'Set WORK to an absolute directory outside the checkout.' >&2; exit 2; }
mkdir -p "$WORK"
if [[ $1 = verify ]]; then
    if [[ -z "${LAB:-}" ]]; then
        cargo build --release --locked -j3 --manifest-path bytepass/host/Cargo.toml --target-dir "$WORK/verifier"
        LAB="$WORK/verifier/release/bytepass-lab"
    fi
    exec python3 -IB tools/check.py --lab "$LAB"
fi
if [[ $1 = prepare ]]; then
    [[ -x "$TOOLS/compactc" ]] || { echo 'Set TOOLS to the Compact 0.37.0 binary directory.' >&2; exit 2; }
    "$TOOLS/compactc" --version | grep -F '0.37.0'
    if [[ ! -e "$PASSPORT" ]]; then
        git clone --filter=blob:none --no-checkout https://github.com/midnightntwrk/passport.git "$PASSPORT"
        git -C "$PASSPORT" checkout --detach 4ff58c89b4fd4ce857988f12cf83423e02f5b30a
    fi
    [[ $(git -C "$PASSPORT" rev-parse HEAD) = 4ff58c89b4fd4ce857988f12cf83423e02f5b30a ]]
    cd account65
    if [[ ! -e "$BINS" ]]; then bash build.sh "$BINS"; fi
    if [[ ! -e "$DONORS" ]]; then bash donors.sh "$PASSPORT" "$TOOLS" "$BINS" "$DONORS"; fi
    if [[ ! -e "$INPUTS" ]]; then bash replay.sh "$PASSPORT" "$TOOLS" "$DONORS" "$BINS" "$INPUTS"; fi
    exec python3 -IB audit.py --lab "$BINS/lab" --work "$INPUTS"
fi
newdir() {
    if [[ -n "$OUT" ]]; then mkdir "$OUT"; else OUT=$(mktemp -d "$WORK/$1.XXXXXXXX"); fi
    OUT=$(cd "$OUT" && pwd)
    echo "Results in $OUT" >&2
}
if [[ $1 = slh-prove ]]; then
    : "${SLH_VK_ASSEMBLY_MIB:?set explicit ceiling for additional dense VK assembly memory}"
    if [[ ! -e "$BINS" ]]; then bash account65/build.sh "$BINS"; fi
    newdir slh-proof
    python3 -IB tools/slh_build.py "$BINS/low-src" "$OUT/src"
    exec bash tools/slh_run.sh "$OUT/src" "${SLH_INPUTS:-$root/experiments/slh}" "$BINS" "$OUT/results"
fi
if [[ ! -f "$INPUTS/main.bzkir" || ! -x "$BINS/lab" ]]; then
    echo 'Run make prepare TOOLS=/absolute/path/to/compact-0.37.0 or set INPUTS and BINS.' >&2
    exit 2
fi
case "$1" in
  benchmark)
    newdir matrix
    python3 -IB account65/matrix.py "$DONORS" "$INPUTS" "$BINS/lab" "$BINS/logic" "$BINS/buf" > "$OUT/matrix.csv"
    python3 -IB tools/table.py "$OUT/matrix.csv" | tee "$OUT/report.md"
    ;;
  slh|slh-inputs)
    newdir slh
    python3 -IB tools/slh.py --rebuild "$OUT/replay" --inputs-only
    python3 -IB tools/slh_inputs.py "$OUT/replay" "$BINS"
    if [[ $1 = slh ]]; then python3 -IB tools/slh.py --measure "$OUT/replay"; fi
    ;;
  test-live)
    newdir cases
    python3 -IB account65/checks.py "$BINS/lab" "$INPUTS" > "$OUT/linked.csv"
    cmp account65/logs/linked.csv "$OUT/linked.csv"
    python3 -IB account65/review.py "$DONORS" "$INPUTS" | cmp account65/logs/review.txt -
    cmp account65/data/states.json "$INPUTS/preimages/states.json"
    cmp account65/data/controls.json "$INPUTS/preimages/controls.json"
    echo 'Linked verifier, account outputs and VM controls matched.'
    ;;
  prove)
    newdir prove
    python3 -IB account65/common/prepare.py "$BINS/low-src" "$OUT/src"
    cargo build --release --offline --locked --manifest-path "$OUT/src/Cargo.toml" --target-dir "$OUT/build" -j3
    cp "$OUT/build/release/bytepass-lab" "$OUT/common-prover"
    cp "$BINS/lab" "$OUT/lab"
    bash account65/common/run.sh "$OUT" "$INPUTS" "$OUT/receipts"
    python3 -IB account65/common/audit.py "$OUT/receipts" --lab "$OUT/lab"
    ;;
  compare)
    newdir comparison
    if [[ "$LOWER" = 1 ]]; then
        [[ -z "$IR" && "$OP" != append ]] || { echo 'LOWER is a rotation experiment. Leave IR unset.' >&2; exit 2; }
        shell="$INPUTS/account/managed/zkir/rotate_enc_key_with_mldsa65.zkir"
        python3 -IB bytepass/lower.py "$shell" "$OUT/lowered.zkir" > "$OUT/lowering.json"
        python3 -IB account65/compose.py bytes "$DONORS/extra65/managed/zkir/verify.zkir.gz" \
          "$OUT/lowered.zkir" "$OUT/linked.zkir" > "$OUT/link.json"
        IR="$OUT/linked.bzkir"
        "$BINS/buf" encode "$OUT/linked.zkir" "$IR"
    fi
    flags=()
    if [[ -n "$IR" ]]; then flags+=(--ir "$IR"); fi
    if [[ "$LOGIC" = 1 ]]; then flags+=(--logic); fi
    if [[ -n "$RECEIPT" ]]; then flags+=(--receipt "$RECEIPT"); fi
    python3 -IB account65/bench.py run "$INPUTS" "$BINS" "${OP:-rotate}" ${flags[@]+"${flags[@]}"} > "$OUT/run.json"
    python3 -IB tools/table.py "$OUT/run.json" | tee "$OUT/report.md"
    ;;
  *) exit 2 ;;
esac
