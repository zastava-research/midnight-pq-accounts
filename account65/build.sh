#!/usr/bin/env bash
# Build the independent verifier first. Do not start a proof or edit Cargo's cache.
set -euo pipefail
export LC_ALL=C
here=$(cd "$(dirname "$0")" && pwd)
src=$here/../bytepass
d=${1:?new absolute directory}
[[ $d = /* && ! -e $d && ${CARGO_HOME:-$HOME/.cargo} = "$HOME/.cargo" ]]
python3 -IB -c 'import sys; assert sys.version_info >= (3,12)'
mkdir "$d" "$d/full" "$d/host"
cd "$d"
cp -R "$src"/host/{src,Cargo.toml,Cargo.lock} host/
cp "$src"/block.py .
cp "$src"/full/{enable,stream,once,compact_key,paired}.py full/
export CARGO_TARGET_DIR=$d/build
rustc -V
cargo build --locked --release -j3 --manifest-path host/Cargo.toml
cp build/release/bytepass-lab lab
for variant in low logic; do
    python3 -IB full/paired.py "$variant-src"
    python3 -IB - "$variant-src/src/main.rs" <<'PY'
from pathlib import Path
import sys
p=Path(sys.argv[1])
s=p.read_text()
a="k == 21 || k <= 18"
assert s.count(a)==1
p.write_text(s.replace(a,"k == 21 || k == 20 || k <= 18"))
PY
    if [[ $variant = logic ]]; then
        python3 -IB "$here/optimization/polarity.py" "$variant-src"
    fi
    cargo build --offline --release -j3 --manifest-path "$variant-src/Cargo.toml"
    cp build/release/bytepass-lab "$variant"
done
ln -s low paired-lab
mkdir host/examples
cp "$here/optimization/encode.rs" host/examples/buf.rs
cargo build --locked --offline --release --example buf --manifest-path host/Cargo.toml
cp build/release/examples/buf buf
