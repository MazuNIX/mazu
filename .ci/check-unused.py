#!/usr/bin/env python3
"""Fail when the kernel gains a global function that nothing references.

The kernel is linked with --gc-sections, so such a function silently drops out
of the image. This links an image with every optional feature and no
selftests, takes the global functions its objects define but the image lacks,
and compares them with the "APIs with no in-kernel caller" section of
docs/design.md, in both directions: an unlisted missing function is dead code,
a listed function the image keeps has gained a caller, and a listed name that
no object defines is stale. Every identifier in backticks in that section must
therefore name a global function.

Configure first, then run from the top of the tree:

    make CONFIG_FRAGMENTS=configs/fragments/all-features.config defconfig
    .ci/check-unused.py

The first command replaces .config, so configure again afterwards to get your
own configuration back. A new option that defconfig leaves off belongs in that
fragment.
"""

import os
import pathlib
import re
import shutil
import subprocess
import sys

KCONFIG = "configs/Kconfig"
DESIGN = "docs/design.md"
SECTION = "## APIs with no in-kernel caller"
# A build directory of its own: objects left from another configuration would
# count as defined, and other builds' outputs stay untouched.
BUILD_DIR = pathlib.Path("build/unused")
# Off on purpose: selftests would reference what only they use, and UBSan adds
# no functions.
MUST_BE_OFF = {"SEMIHOSTING", "UBSAN"}
# Functions the compiler may call from code it generates, so whether the linker
# keeps them depends on the compiler: this file's helpers, and memmove.
COMPILER_SUPPORT = str(BUILD_DIR / "lib/builtins.c.o")
COMPILER_CALLED = {"memmove"}


def die(message):
    sys.exit(f"check-unused: {message}")


def check_config():
    """Require every boolean option on, except those in MUST_BE_OFF."""
    sys.path.insert(0, "tools/kconfig")
    import kconfiglib  # pylint: disable=import-error,import-outside-toplevel

    if not pathlib.Path(".config").exists():
        die("no .config; see the usage at the top of this script")
    kconf = kconfiglib.Kconfig(KCONFIG, warn=False)
    kconf.load_config(".config")
    for sym in kconf.unique_defined_syms:
        if sym.orig_type != kconfiglib.BOOL:
            continue
        off = sym.name in MUST_BE_OFF
        # make reads .config itself, so a default missing from it is not on.
        ok = sym.tri_value == 0 if off else sym.tri_value == sym.user_value == 2
        if not ok:
            state = "off" if off else "on"
            die(
                f"CONFIG_{sym.name} must be {state} in .config; "
                "see the usage at the top of this script"
            )


def link():
    if BUILD_DIR.exists():
        shutil.rmtree(BUILD_DIR)
    image = BUILD_DIR / "kernel.elf"
    overrides = [
        f"BUILD_DIR={BUILD_DIR}",
        "DEBUG=0",
        # An optimized build inlines calls, so live functions would be dropped.
        # Debug information is not needed either.
        "PERF_FLAGS=",
        # Do not rewrite rootfs/bin; the archive's contents add no functions.
        "USER_BINS=",
        "ROOTFS_FILES=",
    ]
    make = subprocess.run(
        ["make", f"-j{os.cpu_count()}", *overrides, str(image)],
        capture_output=True,
        text=True,
    )
    if make.returncode != 0:
        sys.stderr.write(make.stdout + make.stderr)
        die("the build failed")
    return str(image)


def global_functions(files):
    """Map each of the files to the global functions it defines."""
    nm = os.environ.get("CROSS_COMPILE", "riscv-none-elf-") + "nm"
    out = subprocess.run(
        [nm, "-A", "-g", "--defined-only", *files],
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    functions = {name: set() for name in files}
    for line in out.splitlines():
        # file:value type name
        where, kind, symbol = line.rsplit(maxsplit=2)
        if kind in ("T", "W"):
            functions[where.rsplit(":", 1)[0]].add(symbol)
    return functions


def listed_names():
    text = pathlib.Path(DESIGN).read_text()
    if SECTION not in text:
        die(f"{DESIGN} has no '{SECTION}' section")
    section = text.split(SECTION, 1)[1].split("\n## ", 1)[0]
    return set(re.findall(r"`(\w+)`", section))


def main():
    check_config()
    image = link()
    kept = global_functions([image])[image]
    objects = sorted(str(p) for p in BUILD_DIR.rglob("*.c.o"))
    defined = global_functions(objects)
    dropped = {name: obj for obj, names in defined.items() for name in names - kept}
    if not dropped:
        die("every function is in the image; was it linked with --gc-sections?")

    listed = listed_names()
    compiler_called = COMPILER_CALLED | defined.get(COMPILER_SUPPORT, set())
    expected = listed | compiler_called
    failed = False
    for name, obj in sorted(dropped.items()):
        if name not in expected:
            source = obj.removeprefix(f"{BUILD_DIR}/").removesuffix(".o")
            print(f"{source}: {name} has no in-kernel caller")
            failed = True
    exported = set().union(*defined.values())
    for name in sorted(listed - exported):
        print(f"{DESIGN}: {name} is listed but no object defines it")
        failed = True
    for name in sorted((listed & exported) - dropped.keys() - compiler_called):
        print(f"{DESIGN}: {name} is listed as uncalled but the kernel uses it")
        failed = True
    if failed:
        print(
            "Delete dead functions, or list intentional ones in "
            f"{DESIGN}; drop entries that no longer apply."
        )
        sys.exit(1)
    print(f"check-unused: {len(dropped)} uncalled functions, all expected.")


if __name__ == "__main__":
    main()
