#!/usr/bin/env python3
"""07: comprehensive detach use-after-unmap fix — keep ALL Gum code pages mapped.

Root cause (deepened): detach crashes target not only because trampoline slices
are unmapped (patch 66) but because the agent/gum reserved code region
(0x7e80... , ~15MB PROT_NONE during attach) is unmapped while a thread is still
executing a trampoline that jumps into it (br x4 -> 0x7e80...c7d0). Patch 66
only deferred trampoline-slice release; the reserved batch pages are unreffed in
gum_code_allocator_free -> gum_code_pages_unref -> gum_free_pages (munmap) +
gum_cloak_remove_range, so they still vanish on detach.

Fix: gum_code_pages_unref must NOT munmap / remove cloak range when ref_count
hits 0. Pages stay mapped (orphaned); metadata is freed; process exit reclaims
them via exit_mmap. Deactivate (in gum_interceptor_do_dispose, before finalize)
still restores original bytes, so the app runs normally after detach. This is
purely additive to the 05 hiding work: cloak ranges stay registered (consistent
with 05), and no new anonymous RWX is introduced (pages were already RWX/RX).
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

MARK = "/* scllqk-07-keep-code-pages-mapped-on-detach */"
OLD = """static void
gum_code_pages_unref (GumCodePages * self)
{
  self->ref_count--;
  if (self->ref_count == 0)
  {
    if (self->segment != NULL)
    {
      gum_code_segment_free (self->segment);
    }
    else
    {
      GumMemoryRange range;

      gum_free_pages (self->data);

      gum_query_page_allocation_range (self->data, self->size, &range);
      gum_cloak_remove_range (&range);
    }

    g_slice_free1 (self->allocator->pages_metadata_size, self);
  }
}
"""
NEW = """static void
gum_code_pages_unref (GumCodePages * self)
{
  self->ref_count--;
  if (self->ref_count == 0)
  {
    /* scllqk-07-keep-code-pages-mapped-on-detach: do NOT unmap the page or
     * drop its cloak range. On detach (gum_deinit -> gum_code_allocator_free)
     * this keeps every Gum code page (trampolines AND reserved batches such as
     * the 0x7e80... near-allocation range) mapped, so a thread still
     * executing a trampoline (br x4 -> agent code) never jumps into a released
     * page -> no SIGSEGV/SEGV_MAPERR. Deactivate (run earlier in detach)
     * already restored original bytes, so the app runs normally afterwards.
     * Pages are orphaned here; exit_mmap reclaims them at process exit. */
    (void) self->segment;
    (void) self->data;

    g_slice_free1 (self->allocator->pages_metadata_size, self);
  }
}
"""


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
            sys.exit(f"{path}: gum_code_pages_unref block not found")
        text = text.replace(OLD, NEW, 1)
        text = MARK + "\n" + text
        path.write_text(text, encoding="utf-8")
        print(f"  [ok] {path.relative_to(root)}: keep code pages mapped on detach")

    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
