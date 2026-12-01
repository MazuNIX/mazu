#!/usr/bin/env python3
"""Fail when configs/Kconfig and the tree disagree about config symbols.

Two directions are checked:
  * a `config X` that nothing outside configs/ reads as CONFIG_X is dead;
  * a CONFIG_X named in code, scripts, docs, or a defconfig with no
    `config X` is stale. The build would silently treat it as unset: unset
    booleans are not written to config.h, and the build has no -Wundef.
Make variables that happen to start with CONFIG_ are listed in NOT_SYMBOLS.

Any mention counts as a reader, comments and docs included, so the check
catches a symbol nothing names, not one that is only ever described.
"""

import re
import subprocess
import sys

KCONFIG = "configs/Kconfig"
NOT_SYMBOLS = {"CONFIG_FRAGMENTS"}  # make variable, not a Kconfig symbol
SELF = ".ci/check-kconfig.py"  # its own docstring names CONFIG_X


def tracked_files():
    out = subprocess.run(
        ["git", "ls-files", "-z"], check=True, capture_output=True
    ).stdout
    return [p for p in out.decode().split("\0") if p]


def main():
    text = open(KCONFIG, encoding="utf-8").read()
    defined = set(re.findall(r"^\s*(?:menu)?config\s+(\w+)", text, re.M))

    used = {}  # symbol -> files that name it
    token = re.compile(r"\bCONFIG_([A-Z0-9_]+)\b")
    for path in tracked_files():
        if path in (KCONFIG, SELF):
            continue
        try:
            body = open(path, encoding="utf-8").read()
        except (UnicodeDecodeError, OSError):
            # Binary files, submodule directories, and tracked files deleted
            # from the working tree have no symbols to report.
            continue
        for name in token.findall(body):
            if "CONFIG_" + name in NOT_SYMBOLS:
                continue
            used.setdefault(name, set()).add(path)

    rc = 0
    for name in sorted(defined):
        readers = {p for p in used.get(name, ()) if not p.startswith("configs/")}
        if not readers:
            print(f"{KCONFIG}: config {name} has no CONFIG_{name} reader")
            rc = 1
    for name in sorted(set(used) - defined):
        where = ", ".join(sorted(used[name]))
        print(f"CONFIG_{name} has no 'config {name}' in {KCONFIG} ({where})")
        rc = 1
    return rc


if __name__ == "__main__":
    sys.exit(main())
