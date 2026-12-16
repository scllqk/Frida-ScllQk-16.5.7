#!/usr/bin/env python3
"""Make every executable page allocated through Gum's POSIX backend memfd-backed.

62 only patches two call sites in gumcodeallocator.c.  Java bridge trampolines
and several Gum users go through gum_memory_allocate() / gum_try_alloc_n_pages()
directly, so those pages stay anonymous (00:00 0, inode 0) and show up in
/proc/self/maps after Java.perform().

This patch changes the single choke point gum_allocate_page_aligned(): after the
normal mmap has picked an address, the same range is replaced by a memfd named
"jit-cache" with MAP_FIXED.  Protection flags are preserved exactly (RWX stays
RWX), so Gum's assumption that code pages are writable immediately after
allocation still holds.  Non-executable pages are untouched.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

MARK = "/* scllqk-75-memfd-exec-page-allocator */"
INCLUDE_ANCHOR = "#include <sys/mman.h>\n"

HELPER = r'''/* scllqk-75-memfd-exec-page-allocator */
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
# elif defined(__i386__)
#  define __NR_memfd_create 353
# endif
#endif

static void
scl_back_exec_pages_with_memfd (gpointer address,
                                gsize size,
                                gint prot)
{
  int fd;
  gpointer backed;

  if (address == NULL || address == MAP_FAILED || size == 0)
    return;
  if ((prot & PROT_EXEC) == 0)
    return;

  fd = (int) syscall (__NR_memfd_create, "jit-cache", MFD_CLOEXEC);
  if (fd < 0)
    return;
  if (ftruncate (fd, (off_t) size) != 0)
  {
    close (fd);
    return;
  }

  backed = mmap (address, size, prot, MAP_SHARED | MAP_FIXED, fd, 0);
  close (fd);
  /* Keep the original anonymous mapping if the remap is denied: functional
   * fallback is better than crashing the agent. */
  (void) backed;
}
'''

OLD_RETURN = '''#endif

  return (result != MAP_FAILED) ? result : NULL;
}
'''
NEW_RETURN = '''#endif

  scl_back_exec_pages_with_memfd (result, size, prot);

  return (result != MAP_FAILED) ? result : NULL;
}
'''


def find_sources(tree: Path):
    return sorted(tree.rglob("gum/backend-posix/gummemory-posix.c"))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("root", type=Path)
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()

    root = args.root.resolve()
    files = find_sources(root)
    if not files:
        sys.exit("gum/backend-posix/gummemory-posix.c not found")

    ok = True
    for path in files:
        text = path.read_text(encoding="utf-8")
        applied = MARK in text and "scl_back_exec_pages_with_memfd (result, size, prot);" in text
        if args.check:
            print(f"  [{'applied' if applied else 'missing'}] {path.relative_to(root)}")
            ok = ok and applied
            continue
        if applied:
            print(f"  [skip] {path.relative_to(root)}")
            continue
        if text.count(INCLUDE_ANCHOR) != 1:
            sys.exit(f"{path}: include anchor missing or duplicated")
        if text.count(OLD_RETURN) != 1:
            sys.exit(f"{path}: allocation return anchor missing or duplicated")

        text = text.replace(INCLUDE_ANCHOR, INCLUDE_ANCHOR + "\n" + HELPER + "\n", 1)
        text = text.replace(OLD_RETURN, NEW_RETURN, 1)
        text = MARK + "\n" + text
        path.write_text(text, encoding="utf-8")
        print(f"  [ok] {path.relative_to(root)}: exec pages -> memfd jit-cache")

    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
