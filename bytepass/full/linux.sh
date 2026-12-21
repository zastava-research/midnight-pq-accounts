#!/usr/bin/env bash
# From an isolated runner root at the pinned revisions. Use an external memory budget.
# Arguments: v3 shared prover executable name, B or D, fresh output name.
set -euo pipefail
export LC_ALL=C RAYON_NUM_THREADS=3 TOKIO_WORKER_THREADS=1 FULL_W8=yes
root=$PWD
runner=$1
arm=$2
dest=$3
k=20
case "$runner" in
  paired-lab)
    case "${W8_BACKEND:?choose original or shared}" in
      original) k=21 ;;
      shared) k=20 ;;
      *) exit 2 ;;
    esac ;;
  tiles-lab|once-lab) export W8_BACKEND=shared ;;
  *) exit 2 ;;
esac
[[ "$arm" = B || "$arm" = D ]]
mkdir "$dest"
cd "$dest"
printf '%s\n' '990a72bb14011d423909c94f200d3ebc5d5489f0f56771a0083e1a2ce181671e  ../full/w8.bin' \
   'cbaf633fa2b923f0e8ad1a645a6f3da09e22ce27ea18d519600f5cef1e32c4b9  ../prefix-model/w8-B.zkir' \
   '5fa2fd9260f3199a1e3083137e325c038ee0778c25b1cc7623b525de65de30d2  ../prefix-model/w8-D.zkir' | sha256sum -c
{
  date -u '+%F %T UTC'
  uname -smr
  echo "backend=$W8_BACKEND k=$k"
  grep -m1 '^model name' /proc/cpuinfo
  grep -E '^Mem(Total|Available)' /proc/meminfo
  rustc -V
  printf 'runner=%s arm=%s rayon=%s\n' "$runner" "$arm" "$RAYON_NUM_THREADS"
} > environment.txt
for ir in B D; do
  "$root/$runner" instance "../prefix-model/w8-$ir.zkir" ../full/w8.bin "$ir.pi"
done
cmp B.pi D.pi
fmt='wall_s=%e user_s=%U sys_s=%S maxrss_KiB=%M major_faults=%F exit=%x'
/usr/bin/time -f "$fmt" -o prover.txt "$root/$runner" prove "../prefix-model/w8-$arm.zkir" "$k" ../full/w8.bin > prove.log 2>&1
cmp B.pi w8.pi
/usr/bin/time -f "$fmt" -o verifier.txt "$root/lab" verify w8 > verify.log
cat prove.log prover.txt verify.log verifier.txt
sha256sum w8.proof w8.pi vk params
