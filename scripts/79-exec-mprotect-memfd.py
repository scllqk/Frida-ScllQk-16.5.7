#!/usr/bin/env python3
"""Make anonymous pages that become executable memfd-backed at Gum's mprotect gate.

Upstream gum_try_mprotect() calls mprotect() directly. Java bridge allocates its
ART perform/trampoline pages anonymously RW via Memory.alloc(), then makes them
executable via Memory.patchCode(); that two-step path never reaches the
allocation-time PROT_EXEC filter used by 75-memfd-exec-page-allocator.py.

This patch covers exactly that transition: when gum_try_mprotect() is asked to
add PROT_EXEC to a purely anonymous VMA, copy the page bytes into a
memfd("jit-cache") and remap in place with MAP_SHARED|MAP_FIXED. The real VMA
permissions remain what the caller asked for; only the backing store changes.
"""
import argparse
import sys
from pathlib import Path

MARKER = "scl64-79-anon-exec-mprotect"
DIAG = "SCLDIAG-79-ANON-EXEC-MEMFD"

INCLUDES_ANCHOR = """#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>
"""

INCLUDES_NEW = INCLUDES_ANCHOR + f"""
/* {MARKER}: anonymous RW -> executable pages get memfd backing in place. */
static gboolean scl_anon_exec_remap (gpointer address, gsize size, gint prot);
"""

HELPERS_ANCHOR = """static gboolean gum_memory_get_protection (gconstpointer address, gsize n,
    gsize * size, GumPageProtection * prot);
"""

HELPERS_NEW = HELPERS_ANCHOR + f"""
#define SCL_ANON_EXEC_REMAP_HISTORY_MAX 512

typedef struct _SclAnonExecRemapRange SclAnonExecRemapRange;

struct _SclAnonExecRemapRange
{{
  guintptr start;
  guintptr end;
}};

static SclAnonExecRemapRange
    scl_anon_exec_remap_history[SCL_ANON_EXEC_REMAP_HISTORY_MAX];
static guint scl_anon_exec_remap_history_cursor = 0;
G_LOCK_DEFINE_STATIC (scl_anon_exec_remap_history);

G_GNUC_INTERNAL void
scl_anon_exec_forget_remapped (gpointer address, gsize size)
{{
  guintptr start, end;
  guint i;

  if (address == NULL || size == 0)
    return;

  start = (guintptr) address;
  end = start + size;

  G_LOCK (scl_anon_exec_remap_history);
  for (i = 0; i != SCL_ANON_EXEC_REMAP_HISTORY_MAX; i++)
  {{
    SclAnonExecRemapRange * range = &scl_anon_exec_remap_history[i];
    if (range->start != 0 && start < range->end && end > range->start)
      range->start = range->end = 0;
  }}
  G_UNLOCK (scl_anon_exec_remap_history);
}}

static gboolean
scl_anon_exec_is_remapped (gpointer address, gsize size)
{{
  guintptr start, end;
  guint i;
  gboolean found = FALSE;

  if (address == NULL || size == 0)
    return FALSE;

  start = (guintptr) address;
  end = start + size;

  G_LOCK (scl_anon_exec_remap_history);
  for (i = 0; i != SCL_ANON_EXEC_REMAP_HISTORY_MAX; i++)
  {{
    const SclAnonExecRemapRange * range = &scl_anon_exec_remap_history[i];
    if (range->start != 0 && start >= range->start && end <= range->end)
    {{
      found = TRUE;
      break;
    }}
  }}
  G_UNLOCK (scl_anon_exec_remap_history);

  return found;
}}

static void
scl_anon_exec_note_remapped (gpointer address, gsize size)
{{
  guintptr start = (guintptr) address;

  G_LOCK (scl_anon_exec_remap_history);
  scl_anon_exec_remap_history[scl_anon_exec_remap_history_cursor].start = start;
  scl_anon_exec_remap_history[scl_anon_exec_remap_history_cursor].end =
      start + size;
  scl_anon_exec_remap_history_cursor =
      (scl_anon_exec_remap_history_cursor + 1) %
      SCL_ANON_EXEC_REMAP_HISTORY_MAX;
  G_UNLOCK (scl_anon_exec_remap_history);
}}

static gboolean
scl_anon_exec_remap (gpointer address, gsize size, gint prot)
{{
  gint fd;
  gpointer mirror;
  gpointer remapped;

  if (scl_anon_exec_is_remapped (address, size))
    return mprotect (address, size, prot) == 0;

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
  scl_anon_exec_note_remapped (address, size);
  return TRUE;
}}
"""

MPROTECT_ANCHOR = """  posix_prot = _gum_page_protection_to_posix (prot);

  result = mprotect (aligned_address, aligned_size, posix_prot);
"""

MPROTECT_NEW = """  posix_prot = _gum_page_protection_to_posix (prot);

  if ((posix_prot & PROT_EXEC) != 0 &&
      scl_anon_exec_remap (aligned_address, aligned_size, posix_prot))
    return TRUE;

  result = mprotect (aligned_address, aligned_size, posix_prot);
"""


def patch_file(path: Path, check: bool) -> bool:
    text = path.read_text(encoding="utf-8", errors="surrogateescape")
    if MARKER in text:
        return check

    if check:
        return False

    pairs = [
        (INCLUDES_ANCHOR, INCLUDES_NEW),
        (HELPERS_ANCHOR, HELPERS_NEW),
        (MPROTECT_ANCHOR, MPROTECT_NEW),
    ]
    for old, new in pairs:
        if text.count(old) != 1:
            raise SystemExit(f"{path}: anchor count {text.count(old)} != 1 for {old[:48]!r}")
        text = text.replace(old, new, 1)

    path.write_text(text, encoding="utf-8", errors="surrogateescape")
    return True


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("tree", type=Path)
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()

    sources = list(args.tree.rglob("gum/backend-linux/gummemory-linux.c"))
    if not sources:
        print("[fail] gummemory-linux.c not found", file=sys.stderr)
        return 1
    if len(sources) > 1:
        print(f"[fail] expected one gummemory-linux.c, got {len(sources)}", file=sys.stderr)
        return 1

    target = sources[0]
    changed = patch_file(target, args.check)
    print(f"[{'ok' if changed else 'missing'}] {target.relative_to(args.tree)}")
    if args.check:
        return 0 if changed else 1
    return 0


if __name__ == "__main__":
    sys.exit(main())