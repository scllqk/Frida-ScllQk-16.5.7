#!/usr/bin/env python3
"""05: stop Frida's Gum code allocator from creating anonymous RWX pages.

On Linux/Android `gum_query_is_rwx_supported()` is TRUE, so Gum allocates its
code slices with GUM_PAGE_RWX and leaves them RWX. Those show up in
/proc/self/maps as anonymous `rwxp` lines. Hiding them in proccloak would also
hide the detector's own mmap(PROT_RWX) probe, so the right fix is to stop
creating them.

Gum already has a W^X path for non-RWX systems: allocate GUM_PAGE_RW, write
trampolines, then mprotect GUM_PAGE_RX on commit and drop reusable free slices.
Force only the code allocator down that path. Do not touch Stalker, whose
non-RWX path is not exercised on Android and would break JIT execution.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

MARK = "/* scllqk-05-no-anon-rwx */"
OLD = "rwx_supported = gum_query_is_rwx_supported ();"
NEW = "rwx_supported = FALSE; /* scllqk-05: W^X code allocator, no anon RWX */"


def find_sources(tree: Path):
    return sorted(tree.rglob("gum/gumcodeallocator.c"))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("root", type=Path)
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()

    root = args.root.resolve()
    files = find_sources(root)
    if not files:
        sys.exit("gumcodeallocator.c not found")

    ok = True
    for path in files:
        text = path.read_text(encoding="utf-8")
        applied = MARK in text and OLD not in text
        if args.check:
            print(f"  [{'applied' if applied else 'missing'}] {path.relative_to(root)}")
            ok = ok and applied
            continue
        if applied:
            print(f"  [skip] {path.relative_to(root)}")
            continue
        count = text.count(OLD)
        if count != 2:
            sys.exit(f"{path}: expected 2 rwx_supported assignments, found {count}")
        text = text.replace(OLD, NEW)
        text = "/* scllqk-05-no-anon-rwx */\n" + text
        path.write_text(text, encoding="utf-8")
        print(f"  [ok] {path.relative_to(root)}: {count} assignments -> W^X")

    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
