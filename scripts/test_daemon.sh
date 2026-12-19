#!/usr/bin/env bash
set -euo pipefail

CMD="${1:-id; getenforce; uname -a; ls -l /dev/df}"
TMP="/data/local/tmp"

adb shell "rm -f $TMP/dfroot_done $TMP/dfroot_req $TMP/dfroot_out.txt"
printf '%s\n__dfroot_rc=$?\necho ""\necho "DFROOT_RC=$__dfroot_rc"\n' "$CMD" \
    | adb shell "cat > $TMP/dfroot_cmd.sh"
adb shell "touch $TMP/dfroot_req"

for _ in $(seq 1 100); do
    if adb shell "[ -f $TMP/dfroot_done ]" >/dev/null 2>&1; then
        break
    fi
    sleep 0.2
done

adb shell "cat $TMP/dfroot_out.txt; rm -f $TMP/dfroot_done"
