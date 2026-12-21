#!/usr/bin/env bash
# Linux only. Binaries and rebuilt input files stay outside the receipt.
set -euo pipefail
export LC_ALL=C RAYON_NUM_THREADS=3 TOKIO_WORKER_THREADS=1
export FULL_W8=yes W8_BACKEND=original MALLOC_ARENA_MAX=2
bin=$(cd "$1" && pwd)
inputs=$(cd "$2" && pwd)
mkdir "$3"
cd "$3"
test "$(awk '/MemAvailable/ {print $2}' /proc/meminfo)" -ge 10700000
ir="$inputs/main.bzkir"
a="$inputs/preimages/a-1.bin"
b="$inputs/preimages/a-2.bin"
(cd "$inputs" && sha256sum main.bzkir preimages/a-{1,2}.bin) > inputs.sha256
(cd "$bin" && sha256sum lab common-prover) > binaries.sha256
{
    date -u '+%F %T UTC'
    uname -smr
    echo "runner=common-prover k=21 rayon=$RAYON_NUM_THREADS tokio=$TOKIO_WORKER_THREADS arenas=$MALLOC_ARENA_MAX"
    grep -m1 '^model name' /proc/cpuinfo
    grep -E '^Mem(Total|Available)' /proc/meminfo
    rustc -V
} > environment.txt
"$bin/lab" check "$ir" "$a" "$b" >check.log
fmt='wall_s=%e user_s=%U sys_s=%S maxrss_KiB=%M major_faults=%F exit=%x'
/usr/bin/time -f "$fmt" -o prover.txt "$bin/common-prover" prove "$ir" 21 "$a" "$b" > prove.log 2>&1
/usr/bin/time -f "$fmt" -o verifier.txt "$bin/lab" verify a-1 a-2 >verify.log
sha256sum params vk a-{1,2}.{proof,pi} > receipt.sha256
cat prove.log prover.txt verify.log
