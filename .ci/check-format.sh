#!/usr/bin/env bash
# Verify comment shape (commentflow) and clang-format-22 conformance for all
# C, header, and assembly sources. "make check-indent" holds the check itself,
# so CI, the Makefile, and contributors all run the same thing; this wrapper
# only makes a missing tool a hard error.

set -euo pipefail

cd "$(dirname "$0")/.."
. scripts/common.sh

if ! CLANG_FORMAT=$(find_clang_format); then
    echo "Error: clang-format-22 is required (older versions differ in style)" >&2
    exit 1
fi
COMMENTFLOW="${COMMENTFLOW:-commentflow}"
if ! command -v "$COMMENTFLOW" >/dev/null 2>&1; then
    echo "Error: commentflow is required (https://github.com/sysprog21/commentflow)" >&2
    exit 1
fi

exec make --no-print-directory check-indent \
    CLANG_FORMAT="$CLANG_FORMAT" COMMENTFLOW="$COMMENTFLOW"
