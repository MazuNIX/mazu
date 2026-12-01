#!/usr/bin/env bash
# Smoke-test the host-side Python tools so they stay runnable:
#   scripts/mksfs.py      builds and inspects SFS disk images
#   scripts/wcrt_check.py offline worst-case response-time analysis

set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d "${TMPDIR:-/tmp}/mazu-tools.XXXXXX")
trap 'rm -rf "$work"' EXIT
pass=0

fail() {
    echo "FAIL: $1" >&2
    cat "$work/out" >&2
    exit 1
}

check() { # name, command...: the command must succeed
    local name=$1
    shift
    check_status "$name" 0 "$@"
}

check_status() { # name, status, command...: the command must exit with status
    local name=$1 want=$2 rc=0
    shift 2
    "$@" >"$work/out" 2>&1 || rc=$?
    [ "$rc" -eq "$want" ] || fail "$name (exit $rc, expected $want)"
    pass=$((pass + 1))
}

img="$work/disk.img"
check "mksfs format" python3 "$root/scripts/mksfs.py" format "$img" 1
check "mksfs populate" python3 "$root/scripts/mksfs.py" populate "$img" "$root/rootfs"
check "mksfs info" python3 "$root/scripts/mksfs.py" info "$img"
grep -q 'Magic: *0x5346534D' "$work/out" || fail "mksfs info shows no SFS magic"

cat >"$work/ok.json" <<'EOF'
[
  {"name": "ctl", "period": 1000, "runtime": 200, "deadline": 1000, "priority": 3},
  {"name": "log", "period": 4000, "runtime": 800, "deadline": 4000, "priority": 2}
]
EOF
cat >"$work/over.json" <<'EOF'
[
  {"name": "a", "period": 1000, "runtime": 700, "deadline": 1000, "priority": 3},
  {"name": "b", "period": 1000, "runtime": 700, "deadline": 1000, "priority": 2}
]
EOF
check "wcrt schedulable (fixed priority)" python3 "$root/scripts/wcrt_check.py" "$work/ok.json"
check "wcrt schedulable (EDF)" python3 "$root/scripts/wcrt_check.py" --policy edf "$work/ok.json"
# Exit 1 is the NOT SCHEDULABLE verdict; 2 is bad input, and a traceback is 1
# without the verdict line, so check both.
check_status "wcrt rejects an overloaded set" 1 python3 "$root/scripts/wcrt_check.py" "$work/over.json"
grep -q 'NOT SCHEDULABLE' "$work/out" || fail "wcrt gives no NOT SCHEDULABLE verdict"

echo "Host tools: $pass passed"
