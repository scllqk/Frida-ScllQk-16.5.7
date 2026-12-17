#!/usr/bin/env python3
"""Harden libffi closure and trampoline code pages onto memfd backing.

Split out of the former unified 79 script.  Run after 79 and 80:
  79 provides the mprotect gate and scl_anon_exec_remap();
  80 provides the JS-page registry;
  81 patches libffi's W^X mappings in scripts/legacy/74-libffi-memfd-wx.sh and
  adds explicit range hardening helpers.
"""
import argparse
import sys
from pathlib import Path

MARKER = "scl64-81-libffi-memfd"
DIAG = "SCLDIAG-79-ANON-EXEC-MEMFD"

HELPER_ANCHOR = r'''  remapped = mmap (address, size, prot, MAP_SHARED | MAP_FIXED, fd, 0);
  close (fd);
  if (remapped != address)
  {
    fprintf (stderr, "[SCLDIAG-79-ANON-EXEC-MEMFD] MAP_FIXED failed\n");
    return FALSE;
  }
  scl_anon_exec_note_remapped (address, size);
  return TRUE;
}
'''

HELPER_NEW = HELPER_ANCHOR + r'''
/* scl64-81-libffi-memfd: harden the whole anonymous executable VMA containing
 * ADDRESS.  Used for libffi closure code, which may be mapped executable before
 * Gum's mprotect gate ever sees it. */
G_GNUC_INTERNAL void
scl_anon_exec_harden_containing (gpointer address)
{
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
  {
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
        !(*rest == '\0' || *rest == '\n'))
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
  }

  fclose (fp);
  if (!found || start_addr == end_addr)
  {
    fprintf (stderr, "[SCLDIAG-79-ANON-EXEC-MEMFD] harden skip %p\n", address);
    return;
  }

  fprintf (stderr, "[SCLDIAG-79-ANON-EXEC-MEMFD] harden %lx-%lx\n", start_addr,
      end_addr);
  scl_anon_exec_register ((gpointer) start_addr, end_addr - start_addr);
  if (!scl_anon_exec_remap ((gpointer) start_addr, end_addr - start_addr, prot))
    fprintf (stderr, "[SCLDIAG-79-ANON-EXEC-MEMFD] closure harden failed\n");
}

/* scl64-81-libffi-memfd: harden a known executable range without consulting
 * maps; useful when proccloak filters /proc/self/maps inside the target. */
G_GNUC_INTERNAL void
scl_anon_exec_harden_range (gpointer address, gsize size)
{
  if (address == NULL || size == 0)
    return;

  fprintf (stderr, "[SCLDIAG-79-ANON-EXEC-MEMFD] harden range %p %lu\n",
      address, (unsigned long) size);
  scl_anon_exec_register (address, size);
  if (!scl_anon_exec_remap (address, size, PROT_READ | PROT_EXEC))
    fprintf (stderr, "[SCLDIAG-79-ANON-EXEC-MEMFD] range harden failed\n");
}
'''


PATCHES = [
    (
        "gum/backend-linux/gummemory-linux.c",
        [(HELPER_ANCHOR, HELPER_NEW)],
    ),
    (
        "gum/gum.c",
        [
            (
                r'''static void
gum_on_ffi_allocate (void * base_address,
                     size_t size)
{
  GumMemoryRange range;
''',
                r'''/* scl64-81-libffi-memfd */
void scl_anon_exec_harden_containing (gpointer address);

static void
gum_on_ffi_allocate (void * base_address,
                     size_t size)
{
  scl_anon_exec_harden_containing (base_address);

  GumMemoryRange range;
''',
            ),
        ],
    ),
    (
        "bindings/gumjs/gumquickcore.c",
        [
            (
                '#include "gumquickmacros.h"\n',
                '#include "gumquickmacros.h"\n\n/* scl64-81-libffi-memfd */\nvoid scl_anon_exec_harden_containing (gpointer address);\n',
            ),
            (
                r'''  cb->closure = ffi_closure_alloc (sizeof (ffi_closure), &ptr->value);
  if (cb->closure == NULL)
    goto alloc_failed;
''',
                r'''  cb->closure = ffi_closure_alloc (sizeof (ffi_closure), &ptr->value);
  if (cb->closure == NULL)
    goto alloc_failed;

  scl_anon_exec_harden_containing (ptr->value);
''',
            ),
        ],
    ),
    (
        "bindings/gumjs/gumv8core.cpp",
        [
            (
                '#include "gumv8scope.h"\n',
                '#include "gumv8scope.h"\n\n/* scl64-81-libffi-memfd */\nextern "C" void scl_anon_exec_harden_containing (gpointer address);\n',
            ),
            (
                r'''  callback->closure =
      (ffi_closure *) ffi_closure_alloc (sizeof (ffi_closure), &func);
  if (callback->closure == NULL)
  {
    _gum_v8_throw_ascii_literal (isolate, "failed to allocate closure");
    goto error;
  }
''',
                r'''  callback->closure =
      (ffi_closure *) ffi_closure_alloc (sizeof (ffi_closure), &func);
  if (callback->closure == NULL)
  {
    _gum_v8_throw_ascii_literal (isolate, "failed to allocate closure");
    goto error;
  }

  scl_anon_exec_harden_containing (func);
''',
            ),
        ],
    ),
    (
        "scripts/legacy/74-libffi-memfd-wx.sh",
        [
            (
                "set -euo pipefail\n",
                "set -euo pipefail\n# scl64-81-libffi-memfd: libffi memfd W^X via RW + mprotect\n",
            ),
            (
                r'''                codeseg = mmap (NULL, rounded_size,
                    PROT_READ | PROT_EXEC, MAP_SHARED, scl_fd, 0);
                if (codeseg == MAP_FAILED)
''',
                r'''                codeseg = mmap (NULL, rounded_size,
                    PROT_READ | PROT_WRITE, MAP_SHARED, scl_fd, 0);
                if (codeseg != MAP_FAILED &&
                    mprotect (codeseg, rounded_size,
                        PROT_READ | PROT_EXEC) == -1)
                  {
                    munmap (codeseg, rounded_size);
                    codeseg = MAP_FAILED;
                  }
                if (codeseg == MAP_FAILED)
''',
            ),
            (
                r'''                table->code_table = mmap (addr, tramp_globals.map_size,
                    PROT_READ | PROT_EXEC, MAP_SHARED | MAP_FIXED, scl_fd, 0);
                if (table->code_table != MAP_FAILED)
''',
                r'''                table->code_table = mmap (addr, tramp_globals.map_size,
                    PROT_READ | PROT_WRITE, MAP_SHARED | MAP_FIXED, scl_fd, 0);
                if (table->code_table != MAP_FAILED &&
                    mprotect (table->code_table, tramp_globals.map_size,
                        PROT_READ | PROT_EXEC) == -1)
                  table->code_table = MAP_FAILED;
                if (table->code_table != MAP_FAILED)
''',
            ),
            (
                r'''  /* Fallback: upstream anonymous mapping. */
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
''',
                r'''  /* Fallback: upstream anonymous mapping. */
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
''',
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
        if rel.startswith("scripts/legacy/"):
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
