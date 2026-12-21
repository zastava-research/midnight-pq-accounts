#!/usr/bin/env bash
# Compile real Passport sources and regenerate this study's public and private transcripts.
set -euo pipefail
export LC_ALL=C W8_BACKEND=original
cd "$(dirname "$0")"
p=${1:?pinned Passport} tools=${2:?Compact 0.37.0} s=${3:?donors} b=${4:?binaries} w=${5:?new directory}
for path in "$@"; do [[ $path = /* ]]; done
mkdir "$w"
node verify.mjs
modules=$s/experiments/wide-signatures/node_modules
bash account/compile.sh "$p" "$tools" "$w/account" "$modules"
bash account/compile.sh "$p" "$tools" "$w/base" "$modules" 200 27
python3 -IB register.py "$s/experiments/bytes65" data/keys.json > "$w/vectors.json"
node account/challenge.mjs "$w/account" "$w/vectors.json" > "$w/intents.json"
cmp "$w/intents.json" data/intents.json
op=rotate_enc_key_with_mldsa65
for arm in base bytes; do
    if [[ $arm = base ]]; then
        shell=base src=ml-dsa dest=base-pi donor=cached65 flags=(--first) linked=initial
        negatives=()
    else
        shell=account src=bytes65 dest=preimages donor=extra65 flags=() linked=main
        negatives=("$w/account/negative")
    fi
    ir=$w/$shell/managed/zkir
    python3 -IB advice.py "$s/experiments/$src" "$w/vectors.json" data/signed.json "$ir/$op.zkir" ${flags[@]+"${flags[@]}"} > "$w/$arm-input.json"
    node account/gen.mjs "$w/$shell" "$w/vectors.json" "$w/$arm-input.json" "$w/$dest" ${negatives[@]+"${negatives[@]}"}
    python3 -IB compose.py "$arm" "$s/$donor/managed/zkir/verify.zkir.gz" "$ir/$op.zkir" "$w/$linked.zkir"
    "$b/buf" encode "$w/$linked.zkir" "$w/$linked.bzkir"
    "$b/paired-lab" instance "$w/$linked.bzkir" "$w/$dest/a-1.bin" "$w/$linked.pi"
done
ln -s bytes-input.json "$w/inputs.json"
cmp "$w/initial.pi" "$w/main.pi"
cmp data/states.json "$w/preimages/states.json"
cmp data/controls.json "$w/preimages/controls.json"
python3 -IB compose.py bytes "$s/extra65/managed/zkir/verify.zkir.gz" "$ir/append_inbox_with_mldsa65.zkir" "$w/append.zkir"
"$b/buf" encode "$w/append.zkir" "$w/append.bzkir"
"$b/buf" encode "$ir/activate_initial_device_with_mldsa65.zkir" "$w/activation.bzkir"
mkdir "$w/apple"
node apple.mjs "$s/cached65" "$p/experiments/ml-dsa" "$w/apple"
cp "$s/cached65/managed/zkir/verify.bzkir" "$w/apple/standalone.bzkir"
cp "$s/cached65/managed/zkir/certify.bzkir" "$w/apple/certify.bzkir"
node account/domains.mjs "$w/account" | cmp account/domains.json -
python3 -IB review.py "$s" "$w" | cmp logs/review.txt -
python3 -IB checks.py "$b/lab" "$w" > "$w/linked.csv"
cmp logs/linked.csv "$w/linked.csv"
echo "Matched compiled intents, preimages, state transitions and linked checks."
