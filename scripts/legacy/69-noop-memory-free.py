#!/usr/bin/env python3
"""09 (diagnostic): make gum_memory_free / gum_memory_release no-ops.

Nuclear test: if the reserved region is unmapped via gum_memory_free/release,
this prevents ALL frida-gum munmap. Pages stay mapped; memory leaks but
process exit reclaims. If crash persists, unmap is in frida-core/kernel.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

MARK = "/* scllqk-09-noop-memory-free */"
OLD = """gboolean
gum_memory_free (gpointer address,
                 gsize size)
{
  return munmap (address, size) == 0;
}

gboolean
gum_memory_release (gpointer address,
                    gsize size)
{
  return gum_memory_free (address, size);
}"""
NEW = """gboolean
gum_memory_free (gpointer address,
                 gsize size)
{
  /* scllqk-09-noop-memory-free: diagnostic — never munmap. Keeps all Gum
   * pages (including reserved code ranges) mapped after detach. */
  (void) address;
  (void) size;
  return TRUE;
}

gboolean
gum_memory_release (gpointer address,
                    gsize size)
{
  /* scllqk-09-noop-memory-free: diagnostic — never munmap. */
  (void) address;
  (void) size;
  return TRUE;
}"""


def find_sources(tree: Path):
    return sorted(tree.rglob("gum/backend-posix/gummemory-posix.c"))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("root", type=Path)
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()

    root = args.root.resolve()
    files = find_sources(root)
    if not files:
        sys.exit("gummemory-posix.c not found")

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
            sys.exit(f"{path}: gum_memory_free/release block not found")
        text = text.replace(OLD, NEW, 1)
        text = MARK + "\n" + text
        path.write_text(text, encoding="utf-8")
        print(f"  [ok] {path.relative_to(root)}: noop memory free/release")

    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
