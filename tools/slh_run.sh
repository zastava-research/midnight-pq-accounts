#!/usr/bin/env bash
# Linux. Build from the prepared source, use synthetic parameters, keep all transcripts.
set -euo pipefail
export LC_ALL=C RAYON_NUM_THREADS=${RAYON_NUM_THREADS:-3} TOKIO_WORKER_THREADS=1 MALLOC_ARENA_MAX=2
src=$(cd "$1" && pwd)
inputs=$(cd "$2" && pwd)
lab=$(cd "$3" && pwd)/lab
mkdir "$4"
cd "$4"
export W8_BACKEND=shared FULL_SLH=yes
k=24
if [[ ${SLH_CONTROL:-0} = 1 ]]; then export W8_BACKEND=original; k=25; fi
: "${SLH_VK_ASSEMBLY_MIB:?set explicit ceiling for additional dense VK assembly memory}"
export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-"$PWD/build"}
cargo build --offline --locked --release -j3 --manifest-path "$src/Cargo.toml"
cp "$CARGO_TARGET_DIR/release/bytepass-lab" ./runner
ir="$inputs/B.bzkir"
pre="$inputs/slh.bin"
(cd "$inputs" && sha256sum B.bzkir slh.bin shared.pi original.pi) >inputs.sha256
grep -qx '1eeda0d6a95c9ae5a733086c5959e383e5086d6e9aab3ecd7d43e39abce011d7  B.bzkir' inputs.sha256
{
  date -u '+%F %T UTC'
  uname -smr
  echo "backend=$W8_BACKEND k=$k rayon=$RAYON_NUM_THREADS max_new_MiB=$SLH_VK_ASSEMBLY_MIB"
  grep -m1 '^model name' /proc/cpuinfo
  grep -E '^Mem(Total|Available)|^Swap(Total|Free)' /proc/meminfo
  rustc -V
  cargo -V
} >environment.txt
"$lab" check "$ir" "$pre" >check.log
for arm in original shared; do
    W8_BACKEND=$arm ./runner instance "$ir" "$pre" "$arm.pi"
    cmp "$arm.pi" "$inputs/$arm.pi"
done
cmp original.pi shared.pi
fmt='wall_s=%e user_s=%U sys_s=%S maxrss_KiB=%M major_faults=%F exit=%x'
/usr/bin/time -f "$fmt" -o prover.txt ./runner prove "$ir" "$k" "$pre" >prove.log 2>&1
cmp shared.pi slh.pi
/usr/bin/time -f "$fmt" -o verifier.txt "$lab" verify slh >verify.log
sha256sum params vk slh.proof slh.pi >receipt.sha256
