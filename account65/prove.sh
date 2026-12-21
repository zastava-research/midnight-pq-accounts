#!/usr/bin/env bash
# Run in a private Linux lab directory containing lab, low and optional logic.
set -euo pipefail
export LC_ALL=C RAYON_NUM_THREADS=3 TOKIO_WORKER_THREADS=1
export FULL_W8=yes W8_BACKEND=original
trial=$1 runner=$2 k=$3 ir=$(realpath "$4") pre=$(realpath "$5")
[[ $runner == low || $runner == logic ]]
[[ $k == 20 || $k == 21 ]]
test -x ./lab && test -x ./"$runner"
test "$(awk '/MemAvailable/ {print $2}' /proc/meminfo)" -ge 10700000
mkdir "$trial"
sha256sum lab "$runner" > "$trial"/runner.sha256
(cd "$(dirname "$ir")" && sha256sum "$(basename "$ir")") > "$trial"/ir.sha256
(cd "$(dirname "$pre")" && sha256sum "$(basename "$pre")") > "$trial"/preimage.sha256
cd "$trial"
{
    date -u '+%F %T UTC'
    uname -smr
    echo "runner=$runner k=$k rayon=$RAYON_NUM_THREADS tokio=$TOKIO_WORKER_THREADS"
    grep -m1 '^model name' /proc/cpuinfo
    grep -E '^Mem(Total|Available)' /proc/meminfo
    rustc -V
} > environment.txt
fmt='wall_s=%e user_s=%U sys_s=%S maxrss_KiB=%M major_faults=%F exit=%x'
../lab check "$ir" "$pre" > check.log
../low instance "$ir" "$pre" expected.pi
/usr/bin/time -f "$fmt" -o prover.txt "../$runner" prove "$ir" "$k" "$pre" > prove.log 2>&1
name=$(basename "$pre" .bin)
cmp expected.pi "$name.pi"
/usr/bin/time -f "$fmt" -o verifier.txt ../lab verify "$name" > verify.log
sha256sum "$name.proof" "$name.pi" vk params > receipt.sha256
cat prove.log prover.txt verify.log verifier.txt
echo completed
