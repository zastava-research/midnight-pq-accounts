#!/usr/bin/env bash
set -euo pipefail
p=${1:?supply pinned Passport checkout}
tools=${2:?supply toolchain directory}
out=${3:?supply fresh absolute work directory}
modules=${4:?supply wide-signatures node_modules}
chunks=${5:-186}
tail=${6:-206}
[[ $out = /* && $modules = /* && $chunks =~ ^[1-9][0-9]*$ && $tail =~ ^[1-9][0-9]*$ ]]
[[ $tail -lt 256 && ! -e "$out/managed" ]]
[[ $(git -C "$p" rev-parse HEAD) = 4ff58c89b4fd4ce857988f12cf83423e02f5b30a ]]
git -C "$p" diff --exit-code HEAD -- contract/contracts
mkdir -p "$out/source"
cp "$p"/contract/contracts/*.compact "$out/source/"
sed -e "s/0\.\.186/0..$chunks/" -e "s/tail(): Vector<206/tail(): Vector<$tail/" \
  "$(dirname "$0")/arm.compact" >> "$out/source/account.compact"
echo '{"type":"module"}' > "$out/package.json"
ln -s "$modules" "$out/node_modules"
"$tools/compactc" --version
"$tools/compactc" --skip-zk "$out/source/account.compact" "$out/managed"
