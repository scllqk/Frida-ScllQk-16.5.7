#!/usr/bin/env python3
"""Unified anonymous-executable page hardener (79 + 80 + 81 in one script).

This is the single entry point for making executable pages memfd-backed:

  79  gum_try_mprotect() gate: anonymous RW -> executable pages are remapped
      onto memfd("jit-cache") in place.
  80  scope: only ranges explicitly registered by Gum JS Memory.alloc are
      eligible, so spawn/bootstrap pages are never touched.
  81  libffi closure ranges: after ffi_closure_alloc() returns, the code
      pointer's whole anonymous executable VMA is hardened in place.  This
      closes the last two anonymous r-xp pages left by libffi's static
      trampoline table without widening 79's global gate.

One invocation patches every source file; --check verifies all of them.
"""
import argparse
import sys
from pathlib import Path

MARKER = "scl64-exec-mprotect-memfd-unified"
DIAG = "SCLDIAG-79-ANON-EXEC-MEMFD"

INCLUDES_ANCHOR = """#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>
"""

INCLUDES_NEW = INCLUDES_ANCHOR + f"""
/* {MARKER}: anonymous RW -> executable pages get memfd backing in place. */
static gboolean scl_anon_exec_range_is_anonymous (gpointer address, gsize size);
static gboolean scl_anon_exec_remap (gpointer address, gsize size, gint prot);
G_GNUC_INTERNAL void scl_anon_exec_harden_containing (gpointer address);
G_GNUC_INTERNAL void scl_anon_exec_harden_range (gpointer address, gsize size);
"""

HELPERS_ANCHOR = """static gboolean gum_memory_get_protection (gconstpointer address, gsize n,
    gsize * size, GumPageProtection * prot);
"""

HELPERS_NEW = HELPERS_ANCHOR + f"""
static gboolean
scl_anon_exec_range_is_anonymous (gpointer address, gsize size)
{{
  FILE * fp;
  gchar line[512];
  guintptr start_addr = (guintptr) address;
  guintptr end_addr = start_addr + size;
  gboolean found = FALSE;

  fp = fopen ("/proc/self/maps", "r");
  if (fp == NULL)
    return FALSE;

  while (fgets (line, sizeof (line), fp) != NULL)
  {{
    unsigned long start, end, offset, inode;
    gchar perms[16], dev[64];
    gint consumed = 0;
    gchar * rest;
    gint n;

    n = sscanf (line, "%lx-%lx %15s %lx %63s %lu %n",
        &start, &end, perms, &offset, dev, &inode, &consumed);
    if (n != 6 || consumed == 0)
      continue;
    if (start_addr < start || end_addr > end)
      continue;

    rest = line + consumed;
    while (*rest == ' ')
      rest++;
    found = inode == 0 && g_strcmp0 (dev, "00:00") == 0 &&
        (*rest == '\\0' || *rest == '\\n');
    break;
  }}

  fclose (fp);
  return found;
}}

static gboolean
scl_anon_exec_remap (gpointer address, gsize size, gint prot)
{{
  gint fd;
  gpointer mirror;
  gpointer remapped;

  fd = (gint) syscall (SYS_memfd_create, "jit-cache", 1U /* MFD_CLOEXEC */);
  if (fd < 0)
  {{
    fprintf (stderr, "[{DIAG}] memfd_create failed\\n");
    return FALSE;
  }}
  if (ftruncate (fd, (off_t) size) != 0)
  {{
    close (fd);
    return FALSE;
  }}

  mirror = mmap (NULL, size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  if (mirror == MAP_FAILED)
  {{
    close (fd);
    return FALSE;
  }}
  memcpy (mirror, address, size);
  munmap (mirror, size);

  remapped = mmap (address, size, prot, MAP_SHARED | MAP_FIXED, fd, 0);
  close (fd);
  if (remapped != address)
  {{
    fprintf (stderr, "[{DIAG}] MAP_FIXED failed\\n");
    return FALSE;
  }}
  return TRUE;
}}

/* {MARKER}: registry populated only by trusted Gum allocation paths. */
#define SCL_ANON_EXEC_REGISTRY_MAX 512

typedef struct _SclAnonExecRange SclAnonExecRange;

struct _SclAnonExecRange
{{
  guintptr start;
  guintptr end;
}};

static SclAnonExecRange scl_anon_exec_registry[SCL_ANON_EXEC_REGISTRY_MAX];
static guint scl_anon_exec_registry_cursor = 0;
G_LOCK_DEFINE_STATIC (scl_anon_exec_registry);

G_GNUC_INTERNAL void
scl_anon_exec_register (gpointer address, gsize size)
{{
  guintptr start, end;

  if (address == NULL || size == 0)
    return;

  start = (guintptr) address;
  end = start + size;

  G_LOCK (scl_anon_exec_registry);
  scl_anon_exec_registry[scl_anon_exec_registry_cursor].start = start;
  scl_anon_exec_registry[scl_anon_exec_registry_cursor].end = end;
  scl_anon_exec_registry_cursor =
      (scl_anon_exec_registry_cursor + 1) % SCL_ANON_EXEC_REGISTRY_MAX;
  G_UNLOCK (scl_anon_exec_registry);
}}

G_GNUC_INTERNAL gboolean
scl_anon_exec_is_registered (gconstpointer address, gsize size)
{{
  guintptr start, end;
  guint i;
  gboolean found = FALSE;

  if (address == NULL || size == 0)
    return FALSE;

  start = (guintptr) address;
  end = start + size;

  G_LOCK (scl_anon_exec_registry);
  for (i = 0; i != SCL_ANON_EXEC_REGISTRY_MAX; i++)
  {{
    const SclAnonExecRange * range = &scl_anon_exec_registry[i];
    if (range->start != 0 && start >= range->start && end <= range->end)
    {{
      found = TRUE;
      break;
    }}
  }}
  G_UNLOCK (scl_anon_exec_registry);

  return found;
}}

/* {MARKER}: harden the whole anonymous executable VMA containing ADDRESS.
 * Used for libffi closure code, which is mapped executable before Gum's
 * mprotect gate ever sees it. */
G_GNUC_INTERNAL void
scl_anon_exec_harden_containing (gpointer address)
{{
  FILE * fp;
  gchar line[512];
  guintptr target = (guintptr) address;
  guintptr start_addr = 0, end_addr = 0;
  gint prot = 0;
  gboolean found = FALSE;

  if (address == NULL)
    return;

  fp = fopen ("/proc/self/maps", "r");
  if (fp == NULL)
    return;

  while (fgets (line, sizeof (line), fp) != NULL)
  {{
    unsigned long start, end, offset, inode;
    gchar perms[16], dev[64];
    gint consumed = 0;
    gchar * rest;
    gint n;

    n = sscanf (line, "%lx-%lx %15s %lx %63s %lu %n",
        &start, &end, perms, &offset, dev, &inode, &consumed);
    if (n != 6 || consumed == 0)
      continue;
    if (target < start || target >= end)
      continue;

    rest = line + consumed;
    while (*rest == ' ')
      rest++;
    if (inode != 0 || g_strcmp0 (dev, "00:00") != 0 ||
        !(*rest == '\\0' || *rest == '\\n'))
      break;
    if (perms[2] != 'x')
      break;

    if (perms[0] == 'r')
      prot |= PROT_READ;
    if (perms[1] == 'w')
      prot |= PROT_WRITE;
    prot |= PROT_EXEC;
    start_addr = start;
    end_addr = end;
    found = TRUE;
    break;
  }}

  fclose (fp);
  if (!found || start_addr == end_addr)
  {{
    fprintf (stderr, "[{DIAG}] harden skip %p\\n", address);
    return;
  }}

  fprintf (stderr, "[{DIAG}] harden %lx-%lx\\n", start_addr, end_addr);
  scl_anon_exec_register ((gpointer) start_addr, end_addr - start_addr);
  if (!scl_anon_exec_remap ((gpointer) start_addr, end_addr - start_addr,
      prot))
    fprintf (stderr, "[{DIAG}] closure harden failed\\n");
}}

/* {MARKER}: harden a known executable range without consulting maps.
 * libffi passes its code-table address and size directly; proccloak may filter
 * /proc/self/maps inside the target, so the containing-VMA helper is not
 * reliable there. */
G_GNUC_INTERNAL void
scl_anon_exec_harden_range (gpointer address, gsize size)
{{
  if (address == NULL || size == 0)
    return;

  fprintf (stderr, "[{DIAG}] harden range %p %lu\\n", address,
      (unsigned long) size);
  scl_anon_exec_register (address, size);
  if (!scl_anon_exec_remap (address, size, PROT_READ | PROT_EXEC))
    fprintf (stderr, "[{DIAG}] range harden failed\\n");
}}
"""

MPROTECT_ANCHOR = """  posix_prot = _gum_page_protection_to_posix (prot);

  result = mprotect (aligned_address, aligned_size, posix_prot);
"""

MPROTECT_NEW = """  posix_prot = _gum_page_protection_to_posix (prot);

  if ((posix_prot & PROT_EXEC) != 0 &&
      scl_anon_exec_is_registered (aligned_address, aligned_size) &&
      scl_anon_exec_range_is_anonymous (aligned_address, aligned_size) &&
      scl_anon_exec_remap (aligned_address, aligned_size, posix_prot))
    return TRUE;

  result = mprotect (aligned_address, aligned_size, posix_prot);
"""

PATCHES = [
    (
        "gum/backend-linux/gummemory-linux.c",
        [
            (INCLUDES_ANCHOR, INCLUDES_NEW),
            (HELPERS_ANCHOR, HELPERS_NEW),
            (MPROTECT_ANCHOR, MPROTECT_NEW),
        ],
    ),
    (
        "gum/gummemory-priv.h",
        [
            (
                "G_GNUC_INTERNAL gint _gum_page_protection_to_posix (GumPageProtection prot);\n",
                """G_GNUC_INTERNAL gint _gum_page_protection_to_posix (GumPageProtection prot);

/* scl64-exec-mprotect-memfd-unified */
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
                '#include "gumquickmacros.h"\n\n/* scl64-exec-mprotect-memfd-unified */\nvoid scl_anon_exec_register (gpointer address, gsize size);\n',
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
                '#include "gumv8scope.h"\n\n/* scl64-exec-mprotect-memfd-unified */\nextern "C" void scl_anon_exec_register (gpointer address, gsize size);\n',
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
    (
        "gum/gum.c",
        [
            (
                """static void
gum_on_ffi_allocate (void * base_address,
                     size_t size)
{
  GumMemoryRange range;
""",
                """/* scl64-exec-mprotect-memfd-unified */
void scl_anon_exec_harden_containing (gpointer address);

static void
gum_on_ffi_allocate (void * base_address,
                     size_t size)
{
  scl_anon_exec_harden_containing (base_address);

  GumMemoryRange range;
""",
            ),
        ],
    ),
    (
        "bindings/gumjs/gumquickcore.c",
        [
            (
                '#include "gumquickmacros.h"\n',
                '#include "gumquickmacros.h"\n\n/* scl64-exec-mprotect-memfd-unified */\nvoid scl_anon_exec_harden_containing (gpointer address);\n',
            ),
            (
                """  cb->closure = ffi_closure_alloc (sizeof (ffi_closure), &ptr->value);
  if (cb->closure == NULL)
    goto alloc_failed;
""",
                """  cb->closure = ffi_closure_alloc (sizeof (ffi_closure), &ptr->value);
  if (cb->closure == NULL)
    goto alloc_failed;

  scl_anon_exec_harden_containing (ptr->value);
""",
            ),
        ],
    ),
    (
        "bindings/gumjs/gumv8core.cpp",
        [
            (
                '#include "gumv8scope.h"\n',
                '#include "gumv8scope.h"\n\n/* scl64-exec-mprotect-memfd-unified */\nextern "C" void scl_anon_exec_harden_containing (gpointer address);\n',
            ),
            (
                """  callback->closure =
      (ffi_closure *) ffi_closure_alloc (sizeof (ffi_closure), &func);
  if (callback->closure == NULL)
  {
    _gum_v8_throw_ascii_literal (isolate, "failed to allocate closure");
    goto error;
  }
""",
                """  callback->closure =
      (ffi_closure *) ffi_closure_alloc (sizeof (ffi_closure), &func);
  if (callback->closure == NULL)
  {
    _gum_v8_throw_ascii_literal (isolate, "failed to allocate closure");
    goto error;
  }

  scl_anon_exec_harden_containing (func);
""",
            ),
        ],
    ),
    (
        "scripts/74-libffi-memfd-wx.sh",
        [
            (
                "set -euo pipefail\n",
                "set -euo pipefail\n# scl64-exec-mprotect-memfd-unified: libffi memfd W^X via RW + mprotect\n",
            ),
            (
                """                codeseg = mmap (NULL, rounded_size,
                    PROT_READ | PROT_EXEC, MAP_SHARED, scl_fd, 0);
                if (codeseg == MAP_FAILED)
""",
                """                codeseg = mmap (NULL, rounded_size,
                    PROT_READ | PROT_WRITE, MAP_SHARED, scl_fd, 0);
                if (codeseg != MAP_FAILED &&
                    mprotect (codeseg, rounded_size,
                        PROT_READ | PROT_EXEC) == -1)
                  {
                    munmap (codeseg, rounded_size);
                    codeseg = MAP_FAILED;
                  }
                if (codeseg == MAP_FAILED)
""",
            ),
            (
                """                table->code_table = mmap (addr, tramp_globals.map_size,
                    PROT_READ | PROT_EXEC, MAP_SHARED | MAP_FIXED, scl_fd, 0);
                if (table->code_table != MAP_FAILED)
""",
                """                table->code_table = mmap (addr, tramp_globals.map_size,
                    PROT_READ | PROT_WRITE, MAP_SHARED | MAP_FIXED, scl_fd, 0);
                if (table->code_table != MAP_FAILED &&
                    mprotect (table->code_table, tramp_globals.map_size,
                        PROT_READ | PROT_EXEC) == -1)
                  table->code_table = MAP_FAILED;
                if (table->code_table != MAP_FAILED)
""",
            ),
            (
                """  /* Fallback: upstream anonymous mapping. */
  addr = mmap (NULL, tramp_globals.map_size * 2, PROT_READ | PROT_WRITE,
    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (addr == MAP_FAILED)
    return 0;

  table->code_table = mmap (addr, tramp_globals.map_size, PROT_READ | PROT_EXEC,
    MAP_PRIVATE | MAP_FIXED, tramp_globals.fd, tramp_globals.offset);
  if (table->code_table == MAP_FAILED)
    {
      (void) munmap (addr, tramp_globals.map_size * 2);
      return 0;
    }
  table->parm_table = table->code_table + tramp_globals.map_size;
  return 1;
}
""",
                """  /* Fallback: upstream anonymous mapping. */
  addr = mmap (NULL, tramp_globals.map_size * 2, PROT_READ | PROT_WRITE,
    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (addr == MAP_FAILED)
    return 0;

  table->code_table = mmap (addr, tramp_globals.map_size, PROT_READ | PROT_EXEC,
    MAP_PRIVATE | MAP_FIXED, tramp_globals.fd, tramp_globals.offset);
  if (table->code_table == MAP_FAILED)
    {
      (void) munmap (addr, tramp_globals.map_size * 2);
      return 0;
    }
  table->parm_table = table->code_table + tramp_globals.map_size;
  scl_anon_exec_harden_range (table->code_table, tramp_globals.map_size);
  return 1;
}
""",
            ),
            (
                '''        "const char scllqk_trampoline_memfd_marker[] = \\"scllqk-tramp-memfd\\";\\n\\n"''',
                '''        "#include <stddef.h>\\n\\nconst char scllqk_trampoline_memfd_marker[] = \\"scllqk-tramp-memfd\\";\\n\\nvoid scl_anon_exec_harden_range (void * address, size_t size);\\n\\n"''',
            ),
            (
                'ninja -C "$BUILD_ROOT-$arch" >/dev/null\n',
                'ninja -C "$BUILD_ROOT-$arch"\n',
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
        if rel.startswith("scripts/"):
            candidates = [p / rel for p in args.tree.parents] + [args.tree / rel]
        else:
            candidates = list(args.tree.rglob(rel))
        matches = [p for p in candidates if p.exists()]
        if len(matches) != 1:
            print(f"[fail] expected one {rel}, got {len(matches)}", file=sys.stderr)
            return 1
        changed = patch_one(matches[0], pairs, args.check)
        print(f"[{'ok' if changed else 'missing'}] {rel}")
        ok &= changed

    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
