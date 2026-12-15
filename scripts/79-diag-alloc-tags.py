#!/usr/bin/env python3
"""Diagnostic-only: tag each anonymous-exec allocation branch that survived.

Does not change protection, backing, or hiding. Only adds stderr markers so a
single attach tells us which allocation path produced the remaining anonymous
r-xp pages.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

MARK = "SCLDIAG-79"

GUMCODE = [
    ("gum_alloc_n_pages_memfd (guint n_pages,\n                         GumPageProtection prot)\n{\n  gpointer result;\n  fprintf (stderr, \"[SCLDIAG] 62 code-pages\\n\");",
     "gum_alloc_n_pages_memfd (guint n_pages,\n                         GumPageProtection prot)\n{\n  gpointer result;"),
    ("    fprintf (stderr, \"[SCLDIAG] 64 deflector-thunk\\n\");\n    dispatcher->thunk = gum_alloc_n_pages_memfd (1, GUM_PAGE_RW);",
     "    dispatcher->thunk = gum_alloc_n_pages_memfd (1, GUM_PAGE_RW);"),
]

THUNKS = [
    ("  fprintf (stderr, \"[SCLDIAG] 66 interceptor-thunks memfd\\n\");\n  self->thunks = gum_thunks_alloc_memfd (code_size);",
     "  self->thunks = gum_thunks_alloc_memfd (code_size);"),
    ("    fprintf (stderr, \"[SCLDIAG] 66 interceptor-thunks fallback\\n\");\n  self->thunks = gum_memory_allocate (NULL, code_size, page_size, GUM_PAGE_RW);",
     "    self->thunks = gum_memory_allocate (NULL, code_size, page_size, GUM_PAGE_RW);"),
]


def patch_file(path: Path, rules, include_anchor: str | None, label: str, check: bool) -> bool:
    text = path.read_text(encoding="utf-8")
    ok = True
    if include_anchor and "#include <stdio.h>" not in text:
        if check:
            print(f"  [{label}] missing stdio include")
            ok = False
        else:
            text = text.replace(include_anchor, include_anchor + "#include <stdio.h>\n", 1)

    for new, old in rules:
        if new in text:
            continue
        if text.count(old) != 1:
            print(f"  [{label}] anchor count {text.count(old)} for {old[:60]!r}", file=sys.stderr)
            ok = False
            continue
        if check:
            ok = False
            continue
        text = text.replace(old, new, 1)

    if not check and ok:
        path.write_text(text, encoding="utf-8")
    return ok


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("root", type=Path)
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()
    root = args.root.resolve()
    check = args.check
    ok = True

    for path in sorted(root.rglob("gum/gumcodeallocator.c")):
        ok &= patch_file(path, GUMCODE, "#include <string.h>\n", path.name, check)
    for path in sorted(root.rglob("gum/backend-arm64/guminterceptor-arm64.c")):
        ok &= patch_file(path, THUNKS, '#include "gummemory.h"\n', path.name, check)

    if check:
        print("  diag markers present" if ok else "  diag markers MISSING")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
