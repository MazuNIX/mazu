#!/usr/bin/env bash
# Shared utilities for Mazu git hooks and scripts.

# Terminal color support with graceful degradation for CI/headless environments.
set_colors() {
    RED="" GREEN="" YELLOW="" CYAN="" NC=""
    if [ -t 1 ] && command -v tput >/dev/null 2>&1; then
        local ncolors
        ncolors=$(tput colors 2>/dev/null || echo 0)
        if [ "$ncolors" -ge 8 ]; then
            RED=$(tput setaf 1)
            GREEN=$(tput setaf 2)
            YELLOW=$(tput setaf 3)
            CYAN=$(tput setaf 6)
            NC=$(tput sgr0)
        fi
    fi
}

# Libc calls with safer replacements, as an ERE alternation. The pre-commit hook
# and .ci/check-security.sh both reject them.
# shellcheck disable=SC2034
BANNED_FUNCTIONS='gets|sprintf|vsprintf|strcpy|stpcpy|strcat|atoi|atol|atoll|atof|mktemp|tmpnam|tempnam'

# Print the clang-format binary to use, or nothing if version 22 is missing.
# clang-format layout differs between major versions and CI pins 22, so any
# other version would report false drift.
find_clang_format() {
    local c
    for c in "${CLANG_FORMAT:-}" clang-format-22 clang-format; do
        if [ -n "$c" ] && "$c" --version 2>/dev/null | grep -qE 'version 22\.'; then
            echo "$c"
            return 0
        fi
    done
    return 1
}
