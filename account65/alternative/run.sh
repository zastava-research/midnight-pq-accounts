#!/usr/bin/env bash
# Prepared workspace inputs as documented in README.md. All paths absolute.
set -euo pipefail
ulimit -c 0
export RAYON_NUM_THREADS=1 W8_BACKEND=original LC_ALL=C
[[ $# == 8 ]]
for p in "$@"; do [[ $p == /* ]]; done
p=$1; tools=$2; src=$3; decoded=$4; lab=$5; vectors=$6; inputs=$7; x=$8
e=$(cd "$(dirname "$0")" && pwd)
mkdir "$x"
cd "$x"
r=$x/results
mkdir "$r"
python3 -IB "$e/variant.py" "$x/variant"
bash variant/compile.sh "$p" "$tools" "$x/account" "$src/../wide-signatures/node_modules" 183 132
z=$x/account/managed/zkir
node variant/gen.mjs "$x/account" "$vectors" "$inputs" "$x/pre" "$x/neg"
node -p "JSON.stringify([require(process.argv[1])])" "$e/plain.json" > plain-signed.json
pk=$(node -p "require(process.argv[1]).publicKey" "$e/plain.json")
python3 -IB "$e/plain.py" "$src" "$pk" > plain-keys.json
node variant/challenge.mjs "$x/account" "$x/plain-keys.json" > plain-intents.json
node "$e/check-plain.mjs" plain-intents.json > "$r/openssl.log"
python3 -IB "$e/plain.py" "$src" plain-keys.json plain-signed.json "$z/rotate_enc_key_with_mldsa65.zkir" > plain-inputs.json
node variant/gen.mjs "$x/account" "$x/plain-keys.json" "$x/plain-inputs.json" "$x/plain"
cp pre/states.json pre/controls.json "$r/"
cp plain/states.json "$r/plain-states.json"
cp plain/controls.json "$r/plain-controls.json"
model() {
  local encoder="$lab/lab"
  if [[ -x "$lab/buf" ]]; then encoder="$lab/buf"; fi
  "$encoder" encode "$1.zkir" "$1.bzkir"
  # Keep the binary. Discard only the large, freshly generated JSON copies.
  if [[ $1 == */combined && ${KEEP_JSON:-0} != 1 ]]; then rm "$1.zkir"; fi
  "$lab/lab" size "$1.bzkir" "$2" > "$r/$3.log"
}
python3 -IB "$e/splice.py" "$decoded" "$z" rotate_enc_key_with_mldsa65
model "$z/combined" 21 account
model "$z/activate_initial_device_with_mldsa65" 20 activation
python3 -IB "$e/account-check.py" "$z" pre plain neg "$lab/lab" "$lab/paired-lab" > "$r/checks.csv"
mkdir append
cp "$z/append_inbox_with_mldsa65.zkir" append/
python3 -IB "$e/splice.py" "$decoded" append append_inbox_with_mldsa65
model append/combined 21 append
"$lab/lab" check append/combined.bzkir pre/a-3.bin pre/b-3.bin > "$r/append-check.log"
"$lab/paired-lab" instance append/combined.bzkir pre/a-3.bin append/a-3.pi

"$tools/compactc" --skip-zk "$e/public.compact" "$x/solo"
ln -s "$decoded/node_modules" solo/node_modules
echo '{"type":"module"}' > solo/package.json
python3 -IB "$e/splice.py" "$decoded" solo/zkir
model solo/zkir/combined 21 standalone
model solo/zkir/certify 20 cert
node "$e/exercise.mjs" "$decoded" "$x/solo" > "$r/standalone.json"
"$lab/paired-lab" instance solo/zkir/combined.bzkir solo/valid-0.bin solo/valid.pi
"$lab/paired-lab" instance solo/zkir/certify.bzkir solo/certify.bin solo/certify.pi
python3 -IB "$e/manifest.py" "$z" append solo > "$r/manifest.csv"
python3 -IB "$e/audit.py" "$r"
