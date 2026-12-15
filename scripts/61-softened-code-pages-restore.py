#!/usr/bin/env python3
"""61: restore RX for pages softened by gum_ensure_code_readable().

gum_ensure_code_readable() mprotects target code pages (libc/libart/...)
to RWX on Android and records them in gum_softened_code_pages, but nothing
ever puts the protection back.  After detach those pages stay rwxp in
/proc/<pid>/maps, which any integrity check can see for free.

The fix keeps the runtime behaviour identical (pages stay writable while the
agent is loaded) and restores RX when Gum shuts down.  Pages that were
already writable before Gum touched them (ART JIT caches) are not tracked,
so their protection is left exactly as ART expects it.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

MARK = "/* scllqk-61-softened-code-pages */"

INCLUDE_OLD = '#include "gummemory-priv.h"\n'
INCLUDE_NEW = '''#include "gummemory-priv.h"
#include "gum-init.h" /* scllqk-61-softened-code-pages */
'''

RESTORE_OLD = """void
gum_ensure_code_readable (gconstpointer address,
                          gsize size)
{
"""

RESTORE_NEW = """/* scllqk-61-softened-code-pages: gum_ensure_code_readable() leaves target
 * code pages RWX forever.  Put them back to RX at shutdown so detach does not
 * leave writable executable pages behind. */
static void
gum_memory_restore_softened_code_pages (void)
{
  GHashTableIter iter;
  gpointer page;

  if (gum_softened_code_pages == NULL)
    return;

  G_LOCK (gum_softened_code_pages);
  g_hash_table_iter_init (&iter, gum_softened_code_pages);
  while (g_hash_table_iter_next (&iter, &page, NULL))
    gum_try_mprotect (page, gum_query_page_size (), GUM_PAGE_RX);
  g_hash_table_destroy (gum_softened_code_pages);
  gum_softened_code_pages = NULL;
  G_UNLOCK (gum_softened_code_pages);
}

void
gum_ensure_code_readable (gconstpointer address,
                          gsize size)
{
"""

TRACK_OLD = """  G_LOCK (gum_softened_code_pages);

  if (gum_softened_code_pages == NULL)
    gum_softened_code_pages = g_hash_table_new (NULL, NULL);

  for (cur_page = start_page; cur_page != end_page; cur_page += page_size)
  {
    if (!g_hash_table_contains (gum_softened_code_pages, cur_page))
    {
      if (gum_try_mprotect ((gpointer) cur_page, page_size, GUM_PAGE_RWX))
        g_hash_table_add (gum_softened_code_pages, (gpointer) cur_page);
    }
  }

  G_UNLOCK (gum_softened_code_pages);
"""

TRACK_NEW = """  G_LOCK (gum_softened_code_pages);

  if (gum_softened_code_pages == NULL)
  {
    gum_softened_code_pages = g_hash_table_new (NULL, NULL);
    _gum_register_early_destructor (gum_memory_restore_softened_code_pages);
  }

  for (cur_page = start_page; cur_page != end_page; cur_page += page_size)
  {
    if (!g_hash_table_contains (gum_softened_code_pages, cur_page))
    {
      GumPageProtection old_prot;

      /*
       * scllqk-61-softened-code-pages: pages that were already writable
       * (ART JIT caches) are not ours to restore; ART keeps writing to them.
       */
      if (gum_memory_query_protection (cur_page, &old_prot) &&
          (old_prot & GUM_PAGE_WRITE) != 0)
        continue;

      if (gum_try_mprotect ((gpointer) cur_page, page_size, GUM_PAGE_RWX))
        g_hash_table_add (gum_softened_code_pages, (gpointer) cur_page);
    }
  }

  G_UNLOCK (gum_softened_code_pages);
"""


def find_sources(tree: Path):
    return sorted(tree.rglob("gum/gummemory.c"))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("tree", type=Path)
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()

    files = find_sources(args.tree.resolve())
    if not files:
        print("✗ gummemory.c not found", file=sys.stderr)
        return 1

    changed = 0
    for path in files:
        text = path.read_text()
        if MARK in text:
            if args.check:
                print(f"✓ already patched: {path}")
            continue
        if args.check:
            print(f"✗ not patched: {path}", file=sys.stderr)
            return 1
        for old, new in ((INCLUDE_OLD, INCLUDE_NEW),
                         (RESTORE_OLD, RESTORE_NEW),
                         (TRACK_OLD, TRACK_NEW)):
            if old not in text:
                print(f"✗ anchor not found in {path}: {old.splitlines()[0]}",
                      file=sys.stderr)
                return 1
            text = text.replace(old, new, 1)
        text = MARK + "\n" + text
        path.write_text(text)
        changed += 1

    if args.check:
        print(f"检查完成: {len(files)} 个 gummemory.c")
    else:
        print(f"完成: {changed}/{len(files)} 个 gummemory.c 已加 softened 页恢复")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
