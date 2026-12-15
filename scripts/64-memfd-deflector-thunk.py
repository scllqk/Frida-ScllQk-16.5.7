#!/usr/bin/env python3
"""05c: deflector thunks via memfd instead of anonymous RW."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

MARK = "/* scllqk-05-memfd-deflector-thunk */"
OLD = """    dispatcher->thunk =
        gum_memory_allocate (NULL, thunk_size, thunk_size, GUM_PAGE_RW);
    dispatcher->thunk_size = thunk_size;"""
NEW = """    /* scllqk-05-memfd-deflector-thunk: anonymous RW thunk -> memfd, hidden. */
    dispatcher->thunk = gum_alloc_n_pages_memfd (1, GUM_PAGE_RW);
    dispatcher->thunk_size = thunk_size;"""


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
        if OLD not in text:
            sys.exit(f"{path}: thunk allocation block not found")
        text = text.replace(OLD, NEW, 1)
        text = MARK + "\n" + text
        path.write_text(text, encoding="utf-8")
        print(f"  [ok] {path.relative_to(root)}: deflector thunk -> memfd")

    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
