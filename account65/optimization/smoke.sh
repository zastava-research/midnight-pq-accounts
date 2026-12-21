#!/usr/bin/env bash
# Run in a new absolute scratch directory with the two existing lab executables.
set -euo pipefail
export LC_ALL=C RAYON_NUM_THREADS=1 TOKIO_WORKER_THREADS=1 W8_BACKEND=original FULL_W8=yes
root=$(cd "$(dirname "$0")" && pwd)
: "${TOOLS:?Compact 0.37.0 tool directory}" "${NPM:?wide-signatures node_modules}"
: "${STOCK:?stock lab}" "${POLAR:?paired lab with polarity patch}"
work=${1:?new absolute path}
for item in "$TOOLS" "$NPM" "$STOCK" "$POLAR" "$work"; do [[ $item == /* ]]; done
mkdir "$work"
cd "$work"
ln -s "$NPM" node_modules
echo '{"type":"module"}' > package.json
cp "$root/bits.compact" .
"$TOOLS/compactc" --skip-zk bits.compact managed
node "$root/truth.mjs"
cmp "$root/data/receipt/bits.zkir" bits.zkir
"$STOCK" check bits.zkir bits.bin
if "$STOCK" check wrong.zkir bits.bin > negative.log 2>&1; then
    echo "Expected the altered truth value to be rejected" >&2
    exit 1
fi
grep 'Equality constraint failed' negative.log
"$STOCK" size bits.zkir 10
"$POLAR" size bits.zkir 10
"$POLAR" size bits.zkir 11
"$POLAR" instance bits.zkir bits.bin expected.pi
"$POLAR" prove bits.zkir 11 bits.bin
cmp expected.pi bits.pi
"$STOCK" verify bits
