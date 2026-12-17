#!/usr/bin/env python3
"""08 (diagnostic): make gum_deinit skip _gum_interceptor_deinit.

Tests whether detach unmaps via gum_deinit -> interceptor deinit -> allocator free.
If crash persists with this, unmap is in frida-core (beyond frida-gum).
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

MARK = "/* scllqk-08-skip-interceptor-deinit */"
OLD = """  _gum_interceptor_deinit ();

  gum_initialized = FALSE;"""
NEW = """  /* scllqk-08-skip-interceptor-deinit: diagnostic — keep interceptor (and its
   * code allocator) alive on detach so code pages stay mapped. */
  /* _gum_interceptor_deinit (); */

  gum_initialized = FALSE;"""


def find_sources(tree: Path):
    return sorted(tree.rglob("gum/gum.c"))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("root", type=Path)
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()

    root = args.root.resolve()
    files = find_sources(root)
    if not files:
        sys.exit("gum.c not found")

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
            sys.exit(f"{path}: gum_deinit block not found")
        text = text.replace(OLD, NEW, 1)
        text = MARK + "\n" + text
        path.write_text(text, encoding="utf-8")
        print(f"  [ok] {path.relative_to(root)}: skip interceptor deinit on detach")

    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
