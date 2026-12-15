#!/usr/bin/env python3
"""05b: restore RX after gum_memory_patch_code on RWX systems.

On Android/Linux RWX is supported, so gum_memory_patch_code mprotects a page
RWX, applies the patch, and leaves it RWX.  That leaves anonymous pages
(typically deflector thunks) as rwxp in /proc/self/maps.  Restore GUM_PAGE_RX
after the apply, exactly like the non-RWX path, so patched pages do not stay
W+X.  Code pages are already memfd-backed and hidden; this removes the last
anonymous RWX leftovers from patch_code.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

MARK = "/* scllqk-05-patch-code-restore-rx */"
OLD = """    if (!rwx_supported)
    {
      /*
       * We don't bother restoring the protection on RWX systems, as we would
       * have to determine the old protection to be able to do so safely.
       *
       * While we could easily do that, it would add overhead, but it's not
       * really clear that it would have any tangible upsides.
       *
       * This behavior is also consistent with Interceptor, so if we later
       * decide to change it, it also needs changing there.
       */
      if (!gum_try_mprotect (start_page, range_size, GUM_PAGE_RX))
        return FALSE;
    }
"""
NEW = """    /*
     * scllqk-05-patch-code-restore-rx: always drop back to RX after patching,
     * even on RWX systems.  Leaving the page RWX makes anonymous patched pages
     * (deflector thunks etc.) visible as rwxp in /proc/self/maps.
     */
    if (!gum_try_mprotect (start_page, range_size, GUM_PAGE_RX))
      return FALSE;
"""


def find_sources(tree: Path):
    return sorted(tree.rglob("gum/gummemory.c"))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("root", type=Path)
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()

    root = args.root.resolve()
    files = find_sources(root)
    if not files:
        sys.exit("gummemory.c not found")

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
            sys.exit(f"{path}: target block not found")
        text = text.replace(OLD, NEW, 1)
        text = MARK + "\n" + text
        path.write_text(text, encoding="utf-8")
        print(f"  [ok] {path.relative_to(root)}: patch_code restores RX")

    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
