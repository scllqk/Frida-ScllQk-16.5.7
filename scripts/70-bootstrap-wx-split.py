#!/usr/bin/env python3
"""05h: bootstrap allocation must not be RWX.

`bootstrapper.c` mmaps one RWX region of `max(bootstrapper_size, loader_size)
+ 64KB stack` in the target process: code lives in the low pages, the stack in
the top 64KB.  Measured on com.oneplus.calculator that is the 72KB anonymous
`rwxp` VMA (8192 + 65536 = 73728) that survives every other memfd patch, since
it is allocated by frida-core's bootstrapper, not by Gum.

Fix: allocate RW, then mprotect only the code range RX once the bootstrapper
has written its code.  The stack range stays RW (it is never executed).
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

MARK = "/* scllqk-05h-bootstrap-wx */"

# --- bootstrapper.c: allocate RW instead of RWX -----------------------------
BOOT_OLD = (
    "    ctx->allocation_base = mmap (NULL, ctx->allocation_size, "
    "PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);\n"
    "    return (ctx->allocation_base == MAP_FAILED)\n"
)
BOOT_NEW = (
    "    /* scllqk-05h-bootstrap-wx: RW only; the code range is mprotected RX\n"
    "     * after it has been written, the stack range stays RW. */\n"
    "    ctx->allocation_base = mmap (NULL, ctx->allocation_size, "
    "PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);\n"
    "    return (ctx->allocation_base == MAP_FAILED)\n"
)

# --- helper backend: resolve mprotect next to mmap/munmap -------------------
OFF_OLD = (
    "\t\tprivate static uint64 mmap_offset;\n"
    "\t\tprivate static uint64 munmap_offset;\n"
)
OFF_NEW = (
    "\t\tprivate static uint64 mmap_offset;\n"
    "\t\tprivate static uint64 munmap_offset;\n"
    "\t\tprivate static uint64 mprotect_offset; /* scllqk-05h-bootstrap-wx */\n"
)
RESOLVE_OLD = (
    "\t\t\tmunmap_offset = (uint64) (uintptr) "
    "Gum.Module.find_export_by_name (libc_name, \"munmap\") - local_libc.base_address;\n"
)
RESOLVE_NEW = (
    RESOLVE_OLD
    + "\t\t\tmprotect_offset = (uint64) (uintptr) "
    "Gum.Module.find_export_by_name (libc_name, \"mprotect\") - local_libc.base_address;\n"
)

# --- helper backend: remember remote mprotect, flip code to RX after write --
REMOTE_OLD = (
    "\t\t\tuint64 remote_mmap = 0;\n"
    "\t\t\tuint64 remote_munmap = 0;\n"
)
REMOTE_NEW = (
    "\t\t\tuint64 remote_mmap = 0;\n"
    "\t\t\tuint64 remote_munmap = 0;\n"
    "\t\t\tuint64 remote_mprotect = 0; /* scllqk-05h-bootstrap-wx */\n"
)
SAME_OLD = (
    "\t\t\t\tremote_munmap = remote_libc.base_address + munmap_offset;\n"
)
SAME_NEW = (
    SAME_OLD
    + "\t\t\t\tremote_mprotect = remote_libc.base_address + mprotect_offset;\n"
)

WRITE_OLD = (
    "\t\t\t\twrite_memory (allocation_base, bootstrapper_code);\n"
    "\t\t\t\tmaybe_fixup_helper_code (allocation_base, bootstrapper_code);\n"
)
WRITE_NEW = (
    "\t\t\t\twrite_memory (allocation_base, bootstrapper_code);\n"
    "\t\t\t\tmaybe_fixup_helper_code (allocation_base, bootstrapper_code);\n"
    "\t\t\t\tif (remote_mprotect != 0) {\n"
    "\t\t\t\t\tyield protect_memory (remote_mprotect, allocation_base,\n"
    "\t\t\t\t\tbootstrapper_size, Posix.PROT_READ | Posix.PROT_EXEC, cancellable);\n"
    "\t\t\t\t}\n"
)

# --- helper backend: add protect_memory right after deallocate_memory -------
PROTECT_ANCHOR = (
    "\t\t\tif (res.return_value != 0)\n"
    "\t\t\t\tthrow new Error.NOT_SUPPORTED "
    "(\"Unexpected failure while trying to deallocate memory\");\n"
    "\t\t}\n"
)
PROTECT_NEW = (
    PROTECT_ANCHOR
    + "\n"
    "\t\t/* scllqk-05h-bootstrap-wx: flip the bootstrap code range to RX while the\n"
    "\t\t * stack range above it stays RW. */\n"
    "\t\tpublic async void protect_memory (uint64 mprotect_impl, uint64 address, size_t size, int prot, Cancellable? cancellable)\n"
    "\t\t\t\tthrows Error, IOError {\n"
    "\t\t\tvar builder = new BQvppnxs (mprotect_impl, saved_regs);\n"
    "\t\t\tbuilder\n"
    "\t\t\t\t.add_argument (address)\n"
    "\t\t\t\t.add_argument (size)\n"
    "\t\t\t\t.add_argument (prot);\n"
    "\t\t\tRemoteCall call = builder.build (this);\n"
    "\n"
    "\t\t\tRemoteCallResult res = yield call.execute (cancellable);\n"
    "\t\t\tif (res.status != COMPLETED)\n"
    "\t\t\t\tthrow new Error.NOT_SUPPORTED (\"Unexpected crash while trying to protect memory\");\n"
    "\t\t\tif (res.return_value != 0)\n"
    "\t\t\t\tthrow new Error.NOT_SUPPORTED (\"Unexpected failure while trying to protect memory\");\n"
    "\t\t}\n"
)


def find(root: Path, name: str):
    return sorted(root.rglob(name))


def patch_text(path: Path, pairs, check_only: bool, root: Path) -> bool:
    text = path.read_text(encoding="utf-8")
    # A file is applied when every marked replacement is present and its
    # original anchor is gone (MARK alone is unreliable: in bootstrapper.c it
    # lives in a trailing comment rather than at the top of the file).
    marked = [(old, new) for old, new in pairs if MARK in new and old not in new]
    applied = len(marked) > 0 and all(new in text and old not in text
                                     for old, new in marked)
    # bootstrapper.c: the MARK appears inside a line comment, and BOOT_OLD is a
    # prefix of BOOT_NEW, so decide by the exact RWX mmap line instead.
    if "ctx->allocation_size, PROT_READ | PROT_WRITE | PROT_EXEC" in text:
        applied = False
    elif "scllqk-05h-bootstrap-wx" in text and \
            "ctx->allocation_size, PROT_READ | PROT_WRITE, MAP_PRIVATE" in text:
        applied = True
    else:
        # Multi-pair files (backend .vala): each old is a prefix of its new, so
        # "old gone" never holds.  Applied means every new is present and each
        # old now occurs exactly as often as it does inside its new (i.e. it was
        # not left behind as a standalone anchor).
        applied = len(pairs) > 1 and all(new in text for _, new in pairs) and \
            all(text.count(old) == new.count(old) for old, new in pairs)
    if check_only:
        print(f"  [{'applied' if applied else 'missing'}] {path.relative_to(root)}")
        return applied
    if applied:
        print(f"  [skip] {path.relative_to(root)}")
        return True
    for old, new in pairs:
        if text.count(old) != 1:
            sys.exit(f"{path}: anchor not unique ({text.count(old)}): {old[:60]!r}")
        text = text.replace(old, new, 1)
    path.write_text(text, encoding="utf-8")
    print(f"  [ok] {path.relative_to(root)}")
    return True


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("root", type=Path)
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()

    root = args.root.resolve()

    boot_files = find(root, "bootstrapper.c")
    if not boot_files:
        sys.exit("bootstrapper.c not found")
    ok = patch_text(boot_files[0], [(BOOT_OLD, BOOT_NEW)], args.check, root)

    backend_files = [p for p in find(root, "scllqk-helper-backend.vala")
                     if OFF_OLD in p.read_text(encoding="utf-8")]
    if not backend_files:
        sys.exit("scllqk-helper-backend.vala with mmap_offset not found")
    ok = patch_text(
        backend_files[0],
        [(OFF_OLD, OFF_NEW), (RESOLVE_OLD, RESOLVE_NEW),
         (REMOTE_OLD, REMOTE_NEW), (SAME_OLD, SAME_NEW),
         (PROTECT_ANCHOR, PROTECT_NEW), (WRITE_OLD, WRITE_NEW)],
        args.check, root) and ok

    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
