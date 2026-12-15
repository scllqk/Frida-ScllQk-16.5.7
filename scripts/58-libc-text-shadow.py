#!/usr/bin/env python3
"""Automatically shadow Frida's own libc .text hooks with wxshadow.

The wxshadow KPM already provides the text-shadow primitive through
PR_WXSHADOW_PATCH (0x57580006) / PR_WXSHADOW_RELEASE (0x57580008).  What was
missing is a caller: the Frida agent installs ExitMonitor and gumexceptor
inline hooks into libc before any target script runs, so a user script cannot
shadow those pages in time.

This patch adds a C bootstrap routine to the agent.  After the agent's
interceptor/exceptor setup completes, it scans executable libc mappings,
compares each page against the on-disk libc, and, for every changed page:

  * saves the patched live page,
  * restores the clean page to live memory,
  * calls prctl(PR_WXSHADOW_PATCH, 0, page, patched, 4096).

CPU execution then uses the shadow page while /proc and data reads see the
clean page.  It is a no-op when wxshadow is not loaded or the page size is not
4 KiB.
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

MARK = "/* scllqk-auto-libc-text-shadow */"
INSTALL = "agent_libc_text_shadow_install"
REMOVE = "agent_libc_text_shadow_remove"

C_BLOCK = r'''
/* scllqk-auto-libc-text-shadow */
#ifdef __linux__
# include <errno.h>
# include <fcntl.h>
# include <stdio.h>
# include <stdlib.h>
# include <string.h>
# include <unistd.h>
# include <sys/mman.h>
# include <sys/syscall.h>

# define SCL_WX_GET_TLB_MODE 0x57580005UL
# define SCL_WX_PATCH        0x57580006UL
# define SCL_WX_RELEASE      0x57580008UL
# define SCL_PAGE            4096UL
# define SCL_MAX_PAGES       512U
# define SCL_MAX_SHADOW_PAGES 64U

static unsigned long scl_shadow_pages[SCL_MAX_PAGES];
static unsigned int scl_shadow_page_count = 0;
static unsigned long scl_target_pages[SCL_MAX_PAGES];
static unsigned long scl_target_offsets[SCL_MAX_PAGES];
static char scl_target_paths[SCL_MAX_PAGES][256];
static unsigned int scl_target_count = 0;
static gboolean scl_shadow_installed = FALSE;
static gboolean scl_skip_shadow = TRUE;

static gboolean
scl_text_shadow_target (const char * name)
{
  return strstr (name, "/libc.so") != NULL ||
         strstr (name, "/libdl.so") != NULL ||
         strstr (name, "/libsigchain.so") != NULL;
}

static gboolean
scl_libc_is_preloaded_slow (void)
{
  gchar *cmdline = NULL;
  gsize len = 0;
  gboolean skip = TRUE;

  if (g_file_get_contents ("/proc/self/cmdline", &cmdline, &len, NULL))
    {
      /* Zymbiote spawn briefly inherits the zygote cmdline; do not skip based
       * on that.  Only system_server genuinely must keep its original text. */
      skip = (strstr (cmdline, "system_server") != NULL);
      g_free (cmdline);
    }

  return skip;
}

/* Cached at install time: the commit path runs with Gum's lock held and may
 * have other threads suspended, so it must not call g_file_get_contents. */
static gboolean
scl_libc_is_preloaded (void)
{
  return scl_skip_shadow;
}

static void
scl_libc_shadow_page (unsigned long page, unsigned long file_offset,
    const char * path)
{
  unsigned char * clean;
  unsigned char * patched;
  int fd;
  long rc;

  if (scl_shadow_page_count >= SCL_MAX_SHADOW_PAGES)
    return;

  fd = open (path, O_RDONLY | O_CLOEXEC);
  if (fd < 0)
    return;

  clean = mmap (NULL, SCL_PAGE, PROT_READ | PROT_WRITE,
      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (clean == MAP_FAILED)
    {
      close (fd);
      return;
    }
  /* PR_WXSHADOW_PATCH reads the user buffer through a single PTE and
   * rejects buffers crossing a page.  Map a page-aligned buffer instead of
   * handing it a possibly-unaligned heap allocation. */
  patched = mmap (NULL, SCL_PAGE, PROT_READ | PROT_WRITE,
      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (patched == MAP_FAILED)
    {
      munmap (clean, SCL_PAGE);
      close (fd);
      return;
    }

  if (pread (fd, clean, SCL_PAGE, (off_t) file_offset) != (ssize_t) SCL_PAGE)
    goto beach;

  memcpy (patched, (void *) page, SCL_PAGE);
  if (memcmp (clean, patched, SCL_PAGE) == 0)
    goto beach;

  if (mprotect ((void *) page, SCL_PAGE,
          PROT_READ | PROT_WRITE | PROT_EXEC) != 0)
    goto beach;

  memcpy ((void *) page, clean, SCL_PAGE);
  __builtin___clear_cache ((char *) page, (char *) page + SCL_PAGE);
  (void) mprotect ((void *) page, SCL_PAGE, PROT_READ | PROT_EXEC);

  rc = syscall (SYS_prctl, SCL_WX_PATCH, 0UL, page,
      (unsigned long) patched, SCL_PAGE);
  if (rc < 0)
    {
      (void) syscall (SYS_prctl, SCL_WX_RELEASE, 0UL, page, 0UL, 0UL);
      (void) mprotect ((void *) page, SCL_PAGE,
          PROT_READ | PROT_WRITE | PROT_EXEC);
      memcpy ((void *) page, patched, SCL_PAGE);
      __builtin___clear_cache ((char *) page, (char *) page + SCL_PAGE);
      (void) mprotect ((void *) page, SCL_PAGE, PROT_READ | PROT_EXEC);
      goto beach;
    }

  scl_shadow_pages[scl_shadow_page_count++] = page;

beach:
  (void) munmap (patched, SCL_PAGE);
  munmap (clean, SCL_PAGE);
  close (fd);
}

static void
agent_libc_text_shadow_scan (void)
{
  FILE * f;
  char line[512];
  long mode;

  if (getpagesize () != (int) SCL_PAGE)
    return;
  if (scl_libc_is_preloaded ())
    return;

  /* GET_TLB_MODE only exists while wxshadow is loaded.  Do not touch the
   * live page before this succeeds; a failed PATCH would leave Frida's
   * inline hooks removed. */
  mode = syscall (SYS_prctl, SCL_WX_GET_TLB_MODE, 0UL, 0UL, 0UL, 0UL);
  if (mode < 0)
    return;

  f = fopen ("/proc/self/maps", "r");
  if (f == NULL)
    return;

  while (fgets (line, sizeof (line), f) != NULL)
    {
      unsigned long start, end, offset;
      char perms[8], dev[32], inode[32], name[256];
      char * p;
      unsigned long page;
      int n;

      memset (name, 0, sizeof (name));
      n = sscanf (line, "%lx-%lx %7s %lx %31s %31s %255[^\n]",
          &start, &end, perms, &offset, dev, inode, name);
      if (n < 6 || strchr (perms, 'x') == NULL)
        continue;

      p = name;
      while (*p == ' ' || *p == '\t')
        p++;
      if (*p == '\0' || !scl_text_shadow_target (p))
        continue;

      page = start & ~(SCL_PAGE - 1);
      if (page < start)
        page += SCL_PAGE;
      for (; page + SCL_PAGE <= end; page += SCL_PAGE)
        {
          if (scl_target_count < SCL_MAX_PAGES)
            {
              scl_target_pages[scl_target_count] = page;
              scl_target_offsets[scl_target_count] = offset + (page - start);
              g_strlcpy (scl_target_paths[scl_target_count], p,
                  sizeof (scl_target_paths[0]));
              scl_target_count++;
            }
          scl_libc_shadow_page (page, offset + (page - start), p);
        }
    }

  fclose (f);
}

void
agent_libc_text_shadow_install (void)
{
  if (scl_shadow_installed)
    return;
  scl_skip_shadow = scl_libc_is_preloaded_slow ();
  scl_shadow_installed = TRUE;
  agent_libc_text_shadow_scan ();
}

/* scllqk-interceptor-commit-shadow-helper */
/* Rebuild the shadow for ONE page right after Gum commits an inline hook.
 * The install-time scan records every executable target page, so this runs
 * without fopen/sscanf/malloc while Gum holds its lock and may have other
 * threads suspended.  Releasing an existing shadow first keeps all same-page
 * hooks in the new shadow and avoids double-PATCH. */
void
agent_libc_text_shadow_refresh_page (unsigned long page)
{
  unsigned int i, j;

  if (getpagesize () != (int) SCL_PAGE || scl_libc_is_preloaded ())
    return;
  if (syscall (SYS_prctl, SCL_WX_GET_TLB_MODE, 0UL, 0UL, 0UL, 0UL) < 0)
    return;
  if (!scl_shadow_installed)
    return;

  for (i = 0; i < scl_target_count; i++)
    {
      if (scl_target_pages[i] != page)
        continue;

      (void) syscall (SYS_prctl, SCL_WX_RELEASE, 0UL, page, 0UL, 0UL);
      for (j = 0; j < scl_shadow_page_count; j++)
        {
          if (scl_shadow_pages[j] == page)
            {
              scl_shadow_pages[j] =
                  scl_shadow_pages[scl_shadow_page_count - 1];
              scl_shadow_page_count--;
              break;
            }
        }
      scl_libc_shadow_page (page, scl_target_offsets[i],
          scl_target_paths[i]);
      return;
    }
}

/* Manual refresh hook (kept for callers that know exactly when the Java
 * bridge has rewritten a page). */
void
agent_libc_text_shadow_refresh (void)
{
  if (!scl_shadow_installed)
    return;
  agent_libc_text_shadow_scan ();
}

void
agent_libc_text_shadow_remove (void)
{
  unsigned int i;

  for (i = 0; i < scl_shadow_page_count; i++)
    (void) syscall (SYS_prctl, SCL_WX_RELEASE, 0UL,
        scl_shadow_pages[i], 0UL, 0UL);

  scl_shadow_page_count = 0;
  scl_shadow_installed = FALSE;
}
#endif
'''

VALA_EXTERN = r'''
	[CCode (cname = "agent_libc_text_shadow_install")]
	private extern static void install_libc_text_shadow ();

	[CCode (cname = "agent_libc_text_shadow_refresh")]
	private extern static void refresh_libc_text_shadow ();

	[CCode (cname = "agent_libc_text_shadow_remove")]
	private extern static void remove_libc_text_shadow ();

	/* scllqk-auto-libc-text-shadow */
'''


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("root", type=Path)
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()

    root = args.root.resolve() / "subprojects" / "frida-core"
    glue = root / "lib" / "agent" / "agent-glue.c"
    vala = root / "lib" / "agent" / "agent.vala"
    if not glue.is_file() or not vala.is_file():
        sys.exit("agent-glue.c / agent.vala not found")

    c = glue.read_text(encoding="utf-8")
    v = vala.read_text(encoding="utf-8")

    if args.check:
        ok_c = MARK in c and "scllqk-interceptor-commit-shadow-helper" in c
        ok_v = MARK in v and "install_libc_text_shadow ();" in v
        print(f"  [{'applied' if ok_c else 'missing'}] agent libc text-shadow C")
        print(f"  [{'applied' if ok_v else 'missing'}] agent libc text-shadow call")
        return 0 if ok_c and ok_v else 1

    if MARK not in c:
        anchor = '#include "frida-payload.h"'
        if anchor not in c:
            sys.exit("agent-glue.c include anchor missing")
        c = c.replace(anchor, anchor + "\n" + C_BLOCK, 1)
        glue.write_text(c, encoding="utf-8")
        print("[ok] agent libc text-shadow C")

    if MARK not in v:
        m = re.search(r"namespace Frida\.[A-Za-z0-9_]+ \{", v)
        if m is None:
            sys.exit("agent.vala namespace anchor missing")
        v = v[:m.start()] + m.group(0) + "\n" + VALA_EXTERN + v[m.end():]

        # The call must happen after ExitMonitor and Gum.Exceptor have been
        # installed.  Runner.start() closes that interceptor transaction here.
        anchor = (
            "\t\t\t\tthis.exceptor = Gum.Exceptor.obtain ();\n"
            "\n"
            "\t\t\t\tinterceptor.end_transaction ();\n"
            "\t\t\t}"
        )
        replacement = (
            "\t\t\t\tthis.exceptor = Gum.Exceptor.obtain ();\n"
            "\n"
            "\t\t\t\tinterceptor.end_transaction ();\n"
            "\n"
            "\t\t\t\tinstall_libc_text_shadow ();\n"
            "\t\t\t}"
        )
        if v.count(anchor) != 1:
            sys.exit("agent.vala Runner.start interceptor anchor not unique")
        v = v.replace(anchor, replacement, 1)

        unload = "private async void perform_unload () {"
        if unload not in v:
            sys.exit("agent.vala perform_unload anchor missing")
        v = v.replace(unload, unload + "\n\t\t\tremove_libc_text_shadow ();", 1)
        vala.write_text(v, encoding="utf-8")
        print("[ok] agent libc text-shadow call")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
