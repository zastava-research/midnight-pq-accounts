#!/usr/bin/env bash
# Reconstruct the two calibrated verifiers. No treatment depends on a local Cargo checkout.
set -euo pipefail
export LC_ALL=C
cd "$(dirname "$0")"
p=${1:?Passport checkout} tools=${2:?Compact directory} b=${3:?binaries} s=${4:?new workspace}
for path in "$@"; do [[ $path = /* ]]; done
pin=4ff58c89b4fd4ce857988f12cf83423e02f5b30a
[[ $(git -C "$p" rev-parse HEAD) = "$pin" ]]
mkdir "$s"
git -C "$p" archive "$pin" experiments/ml-dsa experiments/wide-signatures | tar xf - -C "$s"
x=$s/experiments
npm ci --ignore-scripts --no-audit --no-fund --prefix "$x/wide-signatures"
cargo build --release --locked -j3 --target-dir "$s/build" --manifest-path "$x/ml-dsa/minocrab/Cargo.toml"
driver=$s/build/release/ml-dsa-minocrab-pass
python3 -IB ../ml-dsa/prepare.py "$x/ml-dsa" "$x/bytes65" bytes
for which in cached65 extra65; do
    src=ml-dsa
    if [[ $which = extra65 ]]; then src=bytes65; fi
    python3 -IB ../ml-dsa/more.py "$x/$src" "$tools" "$driver" "$b/lab" "$s/$which" 65 > "$s/$which.log"
    gzip -n -3 "$s/$which/managed/zkir/verify.zkir"
done
