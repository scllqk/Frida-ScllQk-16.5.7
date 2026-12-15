#!/usr/bin/env python3
"""05d: restore RX after Interceptor patches on RWX systems."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

MARK = "/* scllqk-05-interceptor-restore-rx */"
OLD = """      if (!rwx_supported)
      {
        /*
         * We don't bother restoring the protection on RWX systems, as we would
         * have to determine the old protection to be able to do so safely.
         *
         * While we could easily do that, it would add overhead, but it's not
         * really clear that it would have any tangible upsides.
         */
        for (cur = addresses; cur != NULL; cur = cur->next)
        {
          gpointer target_page = cur->data;

          gum_mprotect (target_page, page_size, GUM_PAGE_RX);
        }
      }
"""
NEW = """      /*
       * scllqk-05-interceptor-restore-rx: always restore RX after patching,
       * even on RWX systems, so patched anonymous code pages do not remain
       * visible as rwxp in /proc/self/maps.
       */
      for (cur = addresses; cur != NULL; cur = cur->next)
      {
        gpointer target_page = cur->data;

        gum_mprotect (target_page, page_size, GUM_PAGE_RX);
      }
"""


def find_sources(tree: Path):
    return sorted(tree.rglob("gum/guminterceptor.c"))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("root", type=Path)
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()

    root = args.root.resolve()
    files = find_sources(root)
    if not files:
        sys.exit("guminterceptor.c not found")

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
            sys.exit(f"{path}: interceptor restore block not found")
        text = text.replace(OLD, NEW, 1)
        text = MARK + "\n" + text
        path.write_text(text, encoding="utf-8")
        print(f"  [ok] {path.relative_to(root)}: interceptor restores RX")

    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
