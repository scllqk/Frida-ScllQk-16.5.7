#!/usr/bin/env python3
"""05g: memfd-back every executable page that gum allocates.

`gum_allocate_page_aligned()` in gum/backend-posix/gummemory-posix.c is the
single mmap() funnel for all of Gum's memory.  62/64/66 only converted three
specific call sites (code-allocator batches, deflector thunks, interceptor
thunks); other executable allocations still land as anonymous rwxp/r-xp, e.g.
the 72KB (18-page) trampoline pool measured on com.oneplus.calculator, whose
first pages hold gum_emit_prolog code and module name/path metadata.

Doing it here covers every executable allocation at once, including future
ones: when prot has PROT_EXEC, back the mapping with a "jit-cache" memfd and
track it so a destructor can munmap it at agent unload (dlclose never frees
Gum's pages).  Non-executable and failed-memfd cases fall back to the original
anonymous mapping unchanged.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

MARK = "/* scllqk-05g-exec-memfd */"

OLD = """static gpointer
gum_allocate_page_aligned (gpointer address,
                           gsize size,
                           gint prot,
                           gint extra_flags)
{
  gpointer result;
  const gint base_flags = MAP_PRIVATE | MAP_ANONYMOUS | extra_flags;
  gint region_flags = 0;
"""

NEW = """/* scllqk-05g-exec-memfd */
#include <sys/syscall.h>
#include <unistd.h>
#include <fcntl.h>

#ifndef MFD_CLOEXEC
# define MFD_CLOEXEC 1U
#endif
#ifndef __NR_memfd_create
# if defined(__aarch64__)
#  define __NR_memfd_create 279
# elif defined(__arm__)
#  define __NR_memfd_create 385
# elif defined(__x86_64__)
#  define __NR_memfd_create 319
# endif
#endif

/* dlclose(agent .so) never frees Gum's pages, so track every memfd mapping and
 * munmap it from a destructor at agent unload (55 has reverted hooks by then). */
#define SCL_EXEC_MAX 256
static gpointer scl_exec_bases[SCL_EXEC_MAX];
static gsize scl_exec_sizes[SCL_EXEC_MAX];
static guint scl_exec_n = 0;

static void __attribute__((destructor))
scl_exec_cleanup (void)
{
  guint i;

  for (i = 0; i < scl_exec_n; i++)
    munmap (scl_exec_bases[i], scl_exec_sizes[i]);
  scl_exec_n = 0;
}

/* Returns NULL on failure (never MAP_FAILED), so callers can test == NULL. */
static gpointer
scl_exec_mmap (gpointer address,
               gsize size,
               gint prot,
               gint extra_flags)
{
  gpointer result;
  const gint base_flags = MAP_PRIVATE | MAP_ANONYMOUS | extra_flags;

  if ((prot & PROT_EXEC) != 0)
  {
    int fd = (int) syscall (__NR_memfd_create, "jit-cache", MFD_CLOEXEC);
    if (fd >= 0)
    {
      if (ftruncate (fd, (off_t) size) == 0)
      {
        result = mmap (address, size, prot,
            MAP_SHARED | extra_flags, fd, 0);
        close (fd);
        if (result != MAP_FAILED)
        {
          if (scl_exec_n < SCL_EXEC_MAX)
          {
            scl_exec_bases[scl_exec_n] = result;
            scl_exec_sizes[scl_exec_n] = size;
            scl_exec_n++;
          }
          return result;
        }
      }
      else
      {
        close (fd);
      }
    }
  }

  result = mmap (address, size, prot, base_flags, -1, 0);

  return (result != MAP_FAILED) ? result : NULL;
}

static gpointer
gum_allocate_page_aligned (gpointer address,
                           gsize size,
                           gint prot,
                           gint extra_flags)
{
  gpointer result;
  gint region_flags = 0;
"""

OLD_BODY = """  result = mmap (address, size, prot, base_flags | region_flags, -1, 0);

#if defined (HAVE_FREEBSD) && GLIB_SIZEOF_VOID_P == 8
  if (result == MAP_FAILED && (region_flags & MAP_32BIT) != 0)
  {
    result = mmap (NULL, size, prot, base_flags | region_flags, -1, 0);
    if (result == MAP_FAILED)
      result = mmap (address, size, prot, base_flags, -1, 0);
  }
#endif
"""

NEW_BODY = """  result = scl_exec_mmap (address, size, prot, region_flags);

#if defined (HAVE_FREEBSD) && GLIB_SIZEOF_VOID_P == 8
  if (result == NULL && (region_flags & MAP_32BIT) != 0)
  {
    result = scl_exec_mmap (NULL, size, prot, region_flags);
    if (result == NULL)
      result = scl_exec_mmap (address, size, prot, 0);
  }
#endif
"""


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("root", type=Path)
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()

    root = args.root.resolve()
    files = sorted(root.rglob("gum/backend-posix/gummemory-posix.c"))
    if not files:
        sys.exit("gum/backend-posix/gummemory-posix.c not found")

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
        if text.count(OLD) != 1:
            sys.exit(f"{path}: expected exactly one gum_allocate_page_aligned")
        if text.count(OLD_BODY) != 1:
            sys.exit(f"{path}: expected exactly one mmap body")
        text = text.replace(OLD, NEW, 1)
        text = text.replace(OLD_BODY, NEW_BODY, 1)
        path.write_text(text, encoding="utf-8")
        print(f"  [ok] {path.relative_to(root)}: executable allocations -> memfd")

    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
