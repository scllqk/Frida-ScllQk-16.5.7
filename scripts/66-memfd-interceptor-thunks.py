#!/usr/bin/env python3
"""05e: interceptor enter/leave thunks via memfd instead of anonymous RW.

`gum_interceptor_backend_create_thunks()` in backend-arm64 allocates a 4KB
`gum_memory_allocate(..., GUM_PAGE_RW)` page and then `gum_memory_patch_code()`
writes the enter/leave thunks into it.  63/65 restore it to RX, so on arm64 it
shows up in /proc/self/maps as an anonymous `r-xp` page with no path — the last
anonymous executable allocation left after 62 (code slices) and 64 (deflector
thunks).

62's `gum_alloc_n_pages_memfd()` is `static` inside gumcodeallocator.c, so the
backend cannot call it.  This script injects a self-contained memfd helper into
guminterceptor-arm64.c and switches only that allocation, with an anonymous
fallback so a failed memfd_create never breaks hooking.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

MARK = "/* scllqk-05-memfd-interceptor-thunks */"

INCLUDE_ANCHOR = '#include "gummemory.h"\n'
INCLUDE_ADD = (
    '#include "gummemory.h"\n'
    "#include <sys/mman.h>\n"
    "#include <sys/syscall.h>\n"
    "#include <unistd.h>\n"
    "#include <fcntl.h>\n"
)

HELPER_ANCHOR = "static void\ngum_interceptor_backend_create_thunks ("

HELPER = r'''
/* scllqk-05-memfd-interceptor-thunks */
#ifndef MFD_CLOEXEC
# define MFD_CLOEXEC 1U
#endif

/* scllqk-05-thunks-cleanup: dlclose(agent .so) never calls
 * gum_interceptor_backend_destroy_thunks(), so each attach/detach leaks this
 * page.  Track it and munmap from a destructor at agent unload. */
#define SCL_MAX_THUNKS 16
static gpointer scl_thunks_bases[SCL_MAX_THUNKS];
static gsize scl_thunks_sizes[SCL_MAX_THUNKS];
static int scl_thunks_fds[SCL_MAX_THUNKS];
static guint scl_thunks_n = 0;

static void __attribute__((destructor))
scl_thunks_cleanup (void)
{
  guint i;

  for (i = 0; i < scl_thunks_n; i++)
    munmap (scl_thunks_bases[i], scl_thunks_sizes[i]);
  scl_thunks_n = 0;
}

/* scllqk-05-thunks-rx: file-backed exec needs mmap(MAP_FIXED), not
 * mprotect (SELinux execmod is neverallowed in app domain). */
static void
scl_thunks_remap_rx (gpointer base, gsize size, guint idx)
{
  gpointer remapped;

  remapped = mmap (base, size, PROT_READ | PROT_EXEC,
      MAP_SHARED | MAP_FIXED, scl_thunks_fds[idx], 0);
  if (remapped != MAP_FAILED && remapped == base)
    close (scl_thunks_fds[idx]);
  scl_thunks_fds[idx] = -1;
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
gum_thunks_alloc_memfd (gsize size)
{
  int fd;
  gpointer result;

  fd = (int) syscall (__NR_memfd_create, "jit-cache", MFD_CLOEXEC);
  if (fd < 0)
    return NULL;
  if (ftruncate (fd, (off_t) size) != 0)
  {
    close (fd);
    return NULL;
  }

  result = mmap (NULL, size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  if (result == MAP_FAILED)
  {
    close (fd);
    return NULL;
  }

  if (scl_thunks_n < SCL_MAX_THUNKS)
  {
    scl_thunks_bases[scl_thunks_n] = result;
    scl_thunks_sizes[scl_thunks_n] = size;
    scl_thunks_fds[scl_thunks_n] = fd;
    scl_thunks_n++;
  }
  else
  {
    close (fd);
  }

  return result;
}

'''

NEW_CALL = "  self->thunks = gum_thunks_alloc_memfd (code_size);"
OLD_ALLOC = "  self->thunks = gum_memory_allocate (NULL, code_size, page_size, GUM_PAGE_RW);"
NEW_ALLOC = """  /* scllqk-05-memfd-interceptor-thunks: memfd-backed, hidden; fall back to anonymous on failure. */
  self->thunks = gum_thunks_alloc_memfd (code_size);
  if (self->thunks == NULL)
    self->thunks = gum_memory_allocate (NULL, code_size, page_size, GUM_PAGE_RW);"""

PATCH_ANCHOR = ("  gum_memory_patch_code (self->thunks, 1024, "
                "(GumMemoryPatchApplyFunc) gum_emit_thunks, self);")
REMAP_CALL = """  /* scllqk-05-thunks-rx: drop W after thunks are emitted; mprotect on a
   * file mapping needs SELinux execmod, which app domain never has. */
  if (scl_thunks_n > 0)
    scl_thunks_remap_rx (self->thunks, code_size, scl_thunks_n - 1);"""


def find_sources(tree: Path):
    return sorted(tree.rglob("gum/backend-arm64/guminterceptor-arm64.c"))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("root", type=Path)
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()

    root = args.root.resolve()
    files = find_sources(root)
    if not files:
        sys.exit("guminterceptor-arm64.c not found")

    ok = True
    for path in files:
        text = path.read_text(encoding="utf-8")
        applied = (MARK in text and NEW_CALL in text and
                   "scllqk-05-thunks-rx" in text)
        if args.check:
            print(f"  [{'applied' if applied else 'missing'}] {path.relative_to(root)}")
            ok = ok and applied
            continue
        if applied:
            print(f"  [skip] {path.relative_to(root)}")
            continue

        if text.count(OLD_ALLOC) != 1:
            sys.exit(f"{path}: expected exactly one thunks allocation call")
        if text.count(PATCH_ANCHOR) != 1:
            sys.exit(f"{path}: expected exactly one thunks patch call")
        if INCLUDE_ANCHOR not in text:
            sys.exit(f"{path}: gummemory.h include anchor missing")
        if HELPER_ANCHOR not in text:
            sys.exit(f"{path}: create_thunks anchor missing")

        text = text.replace(INCLUDE_ANCHOR, INCLUDE_ADD, 1)
        text = text.replace(HELPER_ANCHOR, HELPER + HELPER_ANCHOR, 1)
        text = text.replace(OLD_ALLOC, NEW_ALLOC, 1)
        text = text.replace(PATCH_ANCHOR, PATCH_ANCHOR + "\n" + REMAP_CALL, 1)
        text = MARK + "\n" + text

        path.write_text(text, encoding="utf-8")
        print(f"  [ok] {path.relative_to(root)}: interceptor thunks -> memfd")

    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
