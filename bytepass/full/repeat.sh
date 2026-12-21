#!/usr/bin/env bash
# Start in the isolated Linux lab root after building lab and paired-lab.
# One fresh process per arm. Keep failed attempts. Never overwrite a trial.
set -euo pipefail
export LC_ALL=C
test -x ./paired-lab && test -x ./lab
sha256sum lab paired-lab full/linux.sh full/repeat.sh > repeat.sha256
mkdir repeat-meta
snapshot() {
    date -u '+%FT%TZ'
    grep '^cpu ' /proc/stat
    grep -E '^(MemAvailable|SwapFree):' /proc/meminfo
    awk '{print "load", $1, $2, $3}' /proc/loadavg
    grep '^Cpus_allowed_list:' /proc/self/status
}
for pair in 1 2 3 4; do
    if ((pair%2)); then order=(original shared); else order=(shared original); fi
    for mode in "${order[@]}"; do
        run="r$pair-$mode"
        for i in {1..120}; do
            if awk '/MemAvailable/ {exit ($2 < 10900000)}' /proc/meminfo; then break; fi
            sleep 3
        done
        awk '/MemAvailable/ {exit ($2 < 10900000)}' /proc/meminfo
        sha256sum --status -c repeat.sha256
        echo "start $run"
        snapshot > "repeat-meta/$run.start"
        W8_BACKEND="$mode" bash full/linux.sh paired-lab B "$run"
        snapshot > "repeat-meta/$run.end"
        printf '%s  %s\n' 43ae1550fdde1cf467d13cf83ee5f34730b30998d9022785fc92ee8debda5da2 "$run/w8.pi" | sha256sum --status -c
        echo "done $run"
    done
done
echo repeat-ok
