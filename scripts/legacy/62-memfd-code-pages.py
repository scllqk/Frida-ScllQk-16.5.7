#!/usr/bin/env python3
"""05: make Frida's Gum code pages memfd-backed instead of anonymous RWX.

Forcing the code allocator down its W^X path (GUM_PAGE_RW -> GUM_PAGE_RX)
crashed the agent: Gum assumes these pages are RWX from allocation time, so
some trampoline/code is executed or rewritten after commit.  Do not change the
protection semantics.  Instead change only the allocation backing: anonymous
mmap -> memfd_create + mmap(MAP_SHARED).  The pages remain RWX, but
/proc/self/maps now shows /memfd:qvhhqbwp (deleted), which proccloak already
hides (all non-ART memfd lines).
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

MARK = "/* scllqk-05-memfd-code-pages */"
INCLUDE_ANCHOR = '#include <string.h>\n'
HELPER_ANCHOR = "static GumCodeSlice *\ngum_code_allocator_try_alloc_batch_near ("

HELPER = r'''
/* scllqk-05-memfd-code-pages */
#ifndef MFD_CLOEXEC
# define MFD_CLOEXEC 1U
#endif

/* Implicit declarations are dangerous here: an undeclared munmap() takes
 * 32-bit args, truncating the 64-bit base/size in the destructor below, and
 * an undeclared _gum_page_protection_to_posix() loses its prototype. */
#include "gummemory-priv.h"
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <fcntl.h>

/* scllqk-05-memfd-cleanup: dlclose(agent .so) never frees gum's code pages,
 * so each attach/detach leaks one memfd batch per interceptor.  Track every
 * memfd mapping and munmap them from a destructor, which runs when the agent
 * .so is unloaded.  55 has already reverted its hooks by then. */
#define SCL_MAX_MEMFD 128
static gpointer scl_memfd_bases[SCL_MAX_MEMFD];
static gsize scl_memfd_sizes[SCL_MAX_MEMFD];
static guint scl_memfd_n = 0;

static void __attribute__((destructor))
scl_memfd_cleanup (void)
{
  guint i;

  for (i = 0; i < scl_memfd_n; i++)
    munmap (scl_memfd_bases[i], scl_memfd_sizes[i]);
  scl_memfd_n = 0;
}

static void
scl_memfd_track (gpointer base,
                 gsize size)
{
  if (scl_memfd_n < SCL_MAX_MEMFD)
  {
    scl_memfd_bases[scl_memfd_n] = base;
    scl_memfd_sizes[scl_memfd_n] = size;
    scl_memfd_n++;
  }
}
#ifndef __NR_memfd_create
# if defined(__aarch64__)
#  define __NR_memfd_create 279
# elif defined(__arm__)
#  define __NR_memfd_create 385
# elif defined(__x86_64__)
#  define __NR_memfd_create 319
# endif
#endif

static gpointer
gum_try_alloc_n_pages_memfd (guint n_pages,
                             GumPageProtection prot,
                             const GumAddressSpec * spec)
{
  gsize page_size, size;
  int fd;
  gpointer addr, base;

  page_size = gum_query_page_size ();
  size = (1 + n_pages) * page_size;

  fd = (int) syscall (__NR_memfd_create, "jit-cache", MFD_CLOEXEC);
  if (fd < 0)
    return NULL;
  if (ftruncate (fd, (off_t) size) != 0)
  {
    close (fd);
    return NULL;
  }

  if (spec != NULL)
    addr = gum_memory_allocate_near (spec, size, page_size, prot);
  else
    addr = gum_memory_allocate (NULL, size, page_size, prot);

  if (addr == NULL)
  {
    close (fd);
    return NULL;
  }

  /* The anonymous mapping above was only used to find a suitable address
   * (and to keep the near-allocation logic).  Replace it with the memfd.
   * Keep the pages RWX: Gum writes into committed code slices after commit,
   * so dropping W here breaks the agent.  MAP_PRIVATE makes /proc/self/maps
   * show a private jit-cache line, which proccloak already hides (ART's
   * shared jit-cache lines stay visible). */
  gum_memory_free (addr, size);

  base = mmap (addr, size, _gum_page_protection_to_posix (prot),
      MAP_PRIVATE | (addr != NULL ? MAP_FIXED : 0), fd, 0);
  close (fd);
  if (base == MAP_FAILED)
    return NULL;

  scl_memfd_track (base, size);

  if ((prot & GUM_PAGE_WRITE) == 0)
    gum_mprotect (base, page_size, GUM_PAGE_RW);

  *((gsize *) base) = size;

  gum_mprotect (base, page_size, GUM_PAGE_READ);

  /* 63/65 restore RX after each patch commit, so the committed code slices do
   * not need to stay writable from allocation time.  Leaving them RWX is what
   * shows up as two /memfd:jit-cache rwxp lines in the external raw maps. */
  if ((prot & GUM_PAGE_EXECUTE) != 0)
    gum_mprotect ((guint8 *) base + page_size, size - page_size,
        prot & ~GUM_PAGE_WRITE);

  return (guint8 *) base + page_size;
}

static gpointer
gum_alloc_n_pages_memfd (guint n_pages,
                         GumPageProtection prot)
{
  gpointer result;

  result = gum_try_alloc_n_pages_memfd (n_pages, prot, NULL);
  g_assert (result != NULL);

  return result;
}

'''

OLD_NEAR = "      data = gum_try_alloc_n_pages_near (size_in_pages, protection, spec);"
NEW_NEAR = "      data = gum_try_alloc_n_pages_memfd (size_in_pages, protection, spec);"
OLD_PLAIN = "      data = gum_alloc_n_pages (size_in_pages, protection);"
NEW_PLAIN = "      data = gum_alloc_n_pages_memfd (size_in_pages, protection);"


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
        applied = MARK in text and OLD_NEAR not in text and OLD_PLAIN not in text
        if args.check:
            print(f"  [{'applied' if applied else 'missing'}] {path.relative_to(root)}")
            ok = ok and applied
            continue
        if applied:
            print(f"  [skip] {path.relative_to(root)}")
            continue
        if text.count(OLD_NEAR) != 1 or text.count(OLD_PLAIN) != 1:
            sys.exit(f"{path}: expected one near and one plain allocation call")

        if INCLUDE_ANCHOR not in text:
            sys.exit(f"{path}: include anchor missing")
        text = text.replace(INCLUDE_ANCHOR, INCLUDE_ANCHOR + HELPER, 1)

        if OLD_NEAR not in text or OLD_PLAIN not in text:
            sys.exit(f"{path}: allocation call missing")
        text = text.replace(OLD_NEAR, NEW_NEAR, 1)
        text = text.replace(OLD_PLAIN, NEW_PLAIN, 1)
        text = "/* scllqk-05-memfd-code-pages */\n" + text

        path.write_text(text, encoding="utf-8")
        print(f"  [ok] {path.relative_to(root)}: code pages -> memfd")

    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
