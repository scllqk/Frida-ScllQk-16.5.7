#!/usr/bin/env python3
"""Scope 79's anonymous-exec memfd remap to Gum JS Memory.alloc pages only.

79 hooked gum_try_mprotect() globally and broke spawn/Zymbiote: bootstrap and
loader stages also mprotect anonymous pages, so they were remapped onto memfd
and the spawn gate lost its expected mapping. This script keeps 79's remap but
gates it on a page-range registry populated only by Memory.alloc() in the two
Gum JS runtimes (QuickJS and V8). Nothing is remapped unless the caller first
allocated that exact page range through the JS Memory API.
"""
import argparse
import sys
from pathlib import Path

MARKER = "scl64-80-jsheap-scope"

PATCHES = [
    (
        "gum/backend-linux/gummemory-linux.c",
        [
            (
                "static gboolean scl_anon_exec_remap (gpointer address, gsize size, gint prot);\n",
                """static gboolean scl_anon_exec_remap (gpointer address, gsize size, gint prot);

/* scl64-80-jsheap-scope: only pages allocated through JS Memory.alloc are eligible. */
#define SCL_ANON_EXEC_REGISTRY_MAX 512

typedef struct _SclAnonExecRange SclAnonExecRange;

struct _SclAnonExecRange
{
  guintptr start;
  guintptr end;
};

static SclAnonExecRange scl_anon_exec_registry[SCL_ANON_EXEC_REGISTRY_MAX];
static guint scl_anon_exec_registry_cursor = 0;
G_LOCK_DEFINE_STATIC (scl_anon_exec_registry);

G_GNUC_INTERNAL void scl_anon_exec_forget_remapped (gpointer address, gsize size);

G_GNUC_INTERNAL void
scl_anon_exec_register (gpointer address, gsize size)
{
  guintptr start, end;

  if (address == NULL || size == 0)
    return;

  start = (guintptr) address;
  end = start + size;
  scl_anon_exec_forget_remapped (address, size);

  G_LOCK (scl_anon_exec_registry);
  scl_anon_exec_registry[scl_anon_exec_registry_cursor].start = start;
  scl_anon_exec_registry[scl_anon_exec_registry_cursor].end = end;
  scl_anon_exec_registry_cursor =
      (scl_anon_exec_registry_cursor + 1) % SCL_ANON_EXEC_REGISTRY_MAX;
  G_UNLOCK (scl_anon_exec_registry);
}

G_GNUC_INTERNAL gboolean
scl_anon_exec_is_registered (gconstpointer address, gsize size)
{
  guintptr start, end;
  guint i;
  gboolean found = FALSE;

  if (address == NULL || size == 0)
    return FALSE;

  start = (guintptr) address;
  end = start + size;

  G_LOCK (scl_anon_exec_registry);
  for (i = 0; i != SCL_ANON_EXEC_REGISTRY_MAX; i++)
  {
    const SclAnonExecRange * range = &scl_anon_exec_registry[i];
    if (range->start != 0 && start >= range->start && end <= range->end)
    {
      found = TRUE;
      break;
    }
  }
  G_UNLOCK (scl_anon_exec_registry);

  return found;
}
""",
            ),
            (
                """  if ((posix_prot & PROT_EXEC) != 0 &&
      scl_anon_exec_remap (aligned_address, aligned_size, posix_prot))
""",
                """  if ((posix_prot & PROT_EXEC) != 0 &&
      scl_anon_exec_is_registered (aligned_address, aligned_size) &&
      scl_anon_exec_remap (aligned_address, aligned_size, posix_prot))
""",
            ),
        ],
    ),
    (
        "bindings/gumjs/gumcmodule.c",
        [
            (
                "#include <gum/gum.h>\n",
                "#include <gum/gum.h>\n\n/* scl64-80-jsheap-scope */\nvoid scl_anon_exec_register (gpointer address, gsize size);\n",
            ),
            (
                "  base = gum_memory_allocate (NULL, size, page_size, GUM_PAGE_RW);\n",
                "  base = gum_memory_allocate (NULL, size, page_size, GUM_PAGE_RW);\n  scl_anon_exec_register (base, size);\n",
            ),
        ],
    ),
    (
        "gum/gummemory-priv.h",
        [
            (
                "G_GNUC_INTERNAL gint _gum_page_protection_to_posix (GumPageProtection prot);\n",
                """G_GNUC_INTERNAL gint _gum_page_protection_to_posix (GumPageProtection prot);

/* scl64-80-jsheap-scope */
G_GNUC_INTERNAL void scl_anon_exec_register (gpointer address, gsize size);
G_GNUC_INTERNAL gboolean scl_anon_exec_is_registered (gconstpointer address, gsize size);
""",
            ),
        ],
    ),
    (
        "bindings/gumjs/gumquickmemory.c",
        [
            (
                '#include "gumquickmacros.h"\n',
                '#include "gumquickmacros.h"\n\n/* scl64-80-jsheap-scope */\nvoid scl_anon_exec_register (gpointer address, gsize size);\n',
            ),
            (
                """    result = gum_try_alloc_n_pages_near (size / page_size, GUM_PAGE_RW, &spec);
    if (result == NULL)
    {
      return _gum_quick_throw_literal (ctx,
          "unable to allocate free page(s) near address");
    }

    return _gum_quick_native_resource_new (ctx, result, gum_free_pages, core);
""",
                """    result = gum_try_alloc_n_pages_near (size / page_size, GUM_PAGE_RW, &spec);
    if (result == NULL)
    {
      return _gum_quick_throw_literal (ctx,
          "unable to allocate free page(s) near address");
    }

    scl_anon_exec_register (result, size);
    return _gum_quick_native_resource_new (ctx, result, gum_free_pages, core);
""",
            ),
            (
                """      return _gum_quick_native_resource_new (ctx,
          gum_alloc_n_pages (size / page_size, GUM_PAGE_RW), gum_free_pages,
          core);
""",
                """      gpointer result = gum_alloc_n_pages (size / page_size, GUM_PAGE_RW);
      if (result != NULL)
        scl_anon_exec_register (result, size);
      return _gum_quick_native_resource_new (ctx, result, gum_free_pages,
          core);
""",
            ),
        ],
    ),
    (
        "bindings/gumjs/gumv8memory.cpp",
        [
            (
                '#include "gumv8scope.h"\n',
                '#include "gumv8scope.h"\n\n/* scl64-80-jsheap-scope */\nextern "C" void scl_anon_exec_register (gpointer address, gsize size);\n',
            ),
            (
                """    result = gum_try_alloc_n_pages_near (size / page_size, GUM_PAGE_RW, &spec);
    if (result == NULL)
    {
      return _gum_v8_throw_ascii_literal (isolate,
          "unable to allocate free page(s) near address");
    }

    res = _gum_v8_native_resource_new (result, size, gum_free_pages, core);
""",
                """    result = gum_try_alloc_n_pages_near (size / page_size, GUM_PAGE_RW, &spec);
    if (result == NULL)
    {
      return _gum_v8_throw_ascii_literal (isolate,
          "unable to allocate free page(s) near address");
    }

    scl_anon_exec_register (result, size);
    res = _gum_v8_native_resource_new (result, size, gum_free_pages, core);
""",
            ),
            (
                """      res = _gum_v8_native_resource_new (
          gum_alloc_n_pages (size / page_size, GUM_PAGE_RW), size,
          gum_free_pages, core);
""",
                """      gpointer result = gum_alloc_n_pages (size / page_size, GUM_PAGE_RW);
      if (result != NULL)
        scl_anon_exec_register (result, size);
      res = _gum_v8_native_resource_new (result, size, gum_free_pages, core);
""",
            ),
        ],
    ),
]


def patch_one(path: Path, pairs, check: bool) -> bool:
    text = path.read_text(encoding="utf-8", errors="surrogateescape")
    if MARKER in text:
        return True
    if check:
        return False

    for old, new in pairs:
        count = text.count(old)
        if count != 1:
            raise SystemExit(f"{path}: anchor count {count} != 1 for {old[:60]!r}")
        text = text.replace(old, new, 1)

    path.write_text(text, encoding="utf-8", errors="surrogateescape")
    return True


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("tree", type=Path)
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()

    gum_root = args.tree / "subprojects" / "frida-gum"
    if not gum_root.is_dir():
        print("[fail] frida-gum not found", file=sys.stderr)
        return 1

    ok = True
    for rel, pairs in PATCHES:
        matches = list(args.tree.rglob(rel))
        if len(matches) != 1:
            print(f"[fail] expected one {rel}, got {len(matches)}", file=sys.stderr)
            return 1
        changed = patch_one(matches[0], pairs, args.check)
        print(f"[{'ok' if changed else 'missing'}] {rel}")
        ok &= changed

    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
