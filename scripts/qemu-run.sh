#!/usr/bin/env bash
# Boot QEMU in the background for a check, and stop it when this script exits.
#
# Usage:
#   qemu-run.sh web LOG TIMEOUT URL -- QEMU-COMMAND...
#       Wait until the kernel serves URL, then run check.sh against it.
#   qemu-run.sh selftest LOG TIMEOUT -- QEMU-COMMAND...
#       Wait for the in-kernel selftests to power QEMU off, and report them.
#
# The script has QEMU write its serial console to LOG and its own messages to
# LOG.stderr. Both tails are shown when the kernel does not come up or the
# selftests fail. TIMEOUT is in seconds in selftest mode; in web mode it counts
# readiness probes, each of which can take up to two seconds. CONFIG_EVENTLOG=y
# in the environment adds the event log replay check to web mode.

set -uo pipefail

usage() {
    echo "usage: $0 web|selftest LOG TIMEOUT [URL] -- COMMAND..." >&2
    exit 2
}
[ "$#" -ge 3 ] || usage
mode=$1 log=$2 timeout=$3
shift 3
url=
case $mode in
    web)
        [ "$#" -ge 1 ] || usage
        url=$1
        shift
        ;;
    selftest) ;;
    *)
        echo "$0: unknown mode: $mode" >&2
        exit 2
        ;;
esac
[ "${1:-}" = -- ] || usage
shift

if [ "$mode" = web ] && command -v lsof >/dev/null 2>&1; then
    port=${url##*:}
    if lsof -i :"$port" -sTCP:LISTEN -t >/dev/null 2>&1; then
        echo "FAIL: port $port already in use (stale QEMU or another process)"
        echo "Kill it or use CHECK_PORT=<port> make check"
        exit 1
    fi
fi

rm -f "$log"
errlog=$log.stderr
"$@" -serial "file:$log" 2>"$errlog" &
qemu=$!

running() {
    kill -0 "$qemu" 2>/dev/null
}

cleanup() {
    if running; then
        kill "$qemu" 2>/dev/null
        sleep 0.5
        running && kill -9 "$qemu" 2>/dev/null
    fi
    wait "$qemu" 2>/dev/null
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# show_log LINES
show_log() {
    if [ -s "$errlog" ]; then
        echo "QEMU messages (last 20 lines of $errlog):"
        tail -n 20 "$errlog"
    fi
    if [ -f "$log" ]; then
        echo "Hint: see $log (last $1 lines):"
        tail -n "$1" "$log"
    else
        echo "Hint: no serial log found at $log"
    fi
}

check_web() {
    local i ready=0
    echo "Waiting for kernel (up to ${timeout} probes)..."
    for i in $(seq 1 "$timeout"); do
        if ! running; then
            echo "FAIL: QEMU exited before the kernel became ready"
            show_log 40
            return 1
        fi
        printf "  [%02d/%02d] kernel not ready yet (qemu pid=%s)\n" \
            "$i" "$timeout" "$qemu"
        if curl -s -o /dev/null --max-time 1 "$url/" 2>/dev/null; then
            ready=1
            break
        fi
        sleep 1
    done
    if [ "$ready" != 1 ]; then
        echo "FAIL: kernel did not become ready after ${timeout} probes"
        show_log 40
        return 1
    fi
    if ! running; then
        echo "FAIL: QEMU is not running ($url served by another process?)"
        show_log 40
        return 1
    fi
    echo "Kernel ready (pid $qemu)"
    if [ "${CONFIG_EVENTLOG:-}" = y ]; then
        echo "-- KTRACE replay verification (early snapshot) --"
        curl -s --max-time 5 "$url/api/klog" 2>/dev/null |
            python3 ./scripts/check_eventv1.py -q ||
            echo "  (KTRACE replay: warnings above are non-fatal)"
    fi
    echo "-- running integration tests --"
    bash ./scripts/check.sh "$url"
}

check_selftest() {
    local i last prev="" stalls=0 rc
    printf "  [001/%03d] starting selftests\n" "$timeout"
    for i in $(seq 2 "$timeout"); do
        sleep 1
        running || break
        last=$(tail -n 1 "$log" 2>/dev/null | tr -d '\r')
        [ -n "$last" ] || continue
        if [ "$last" != "$prev" ]; then
            printf "  [%03d/%03d] selftests running: %s\n" \
                "$i" "$timeout" "$last"
            prev=$last
            stalls=0
        else
            stalls=$((stalls + 1))
            if [ "$stalls" -eq 5 ]; then
                printf "  [%03d/%03d] stalled on: %s (waiting...)\n" \
                    "$i" "$timeout" "$last"
            fi
        fi
    done
    if running; then
        echo "FAIL (selftests timed out after ${timeout}s;" \
            "override with CHECK_SELFTEST_TIMEOUT=<sec>)"
        show_log 60
        return 1
    fi
    wait "$qemu" 2>/dev/null
    rc=$?
    if [ "$rc" -ne 0 ]; then
        echo "FAIL (exit $rc)"
        show_log 60
        return 1
    fi
    echo "PASS"
}

"check_$mode"
