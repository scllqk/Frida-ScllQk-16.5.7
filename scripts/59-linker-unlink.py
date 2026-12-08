#!/usr/bin/env python3
"""Hide the injected agent from the dynamic linker's link_map, not just from
dl_iterate_phdr().

The Java bridge filter in 50 runs only after Java.perform().  A pure-native
check can call dl_iterate_phdr() before that, or — worse — obtain the real
link_map with dlinfo()/_r_debug and walk l_next.  This patch unlinks the agent
from _r_debug.r_map in the agent bootstrap and restores it on unload.

Only an entry whose l_addr equals dladdr(self).dli_fbase and whose name is a
/memfd: mapping is removed, so libc/main/linker are never touched.
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

GLUE = Path("subprojects/frida-core/lib/agent/agent-glue.c")
VALA = Path("subprojects/frida-core/lib/agent/agent.vala")
MARK = "/* scllqk-agent-linker-unlink */"
INSTALL = "agent_linker_unlink_install"
REMOVE = "agent_linker_unlink_remove"

C_BLOCK = r'''
/* scllqk-agent-linker-unlink */
#ifdef __linux__
# include <dlfcn.h>
# include <link.h>
# include <stdint.h>
# include <string.h>

# ifndef RTLD_DI_LINKMAP
#  define RTLD_DI_LINKMAP 2
# endif

extern void agent_linker_filter_install (const char * agent_path, void * base,
    size_t size);

static gboolean scl_linker_unlinked = FALSE;
static struct link_map *scl_linker_self = NULL;
static struct link_map *scl_linker_prev = NULL;
static struct link_map *scl_linker_next = NULL;
static void *scl_linker_handle = NULL;
typedef int (* scl_dlinfo_t) (void * handle, int request, void * arg);
static scl_dlinfo_t scl_dlinfo = NULL;

static struct link_map *
scl_linker_head (void)
{
  struct link_map * head = NULL;

  if (scl_linker_handle == NULL)
    scl_linker_handle = dlopen (NULL, RTLD_NOW);
  if (scl_linker_handle == NULL)
    return NULL;
  if (scl_dlinfo == NULL)
    scl_dlinfo = (scl_dlinfo_t) dlsym (RTLD_DEFAULT, "dlinfo");
  if (scl_dlinfo == NULL)
    return NULL;
  if (scl_dlinfo (scl_linker_handle, RTLD_DI_LINKMAP, &head) != 0)
    return NULL;
  return head;
}

void
agent_linker_unlink_install (void)
{
  Dl_info info;
  struct link_map * cur;
  struct link_map * prev = NULL;
  struct link_map * head;

  if (scl_linker_unlinked)
    return;

  if (dladdr ((void *) agent_linker_unlink_install, &info) == 0)
    return;
  if (info.dli_fname == NULL || strncmp (info.dli_fname, "/memfd:", 7) != 0)
    return;

  /* Android bionic does not export dlinfo()/_r_debug, so the public
   * dl_iterate_phdr path is the only reachable linker enumeration.  Install
   * the agent-level filter here, before any script runs. */
  agent_linker_filter_install (NULL, info.dli_fbase, 0);

  head = scl_linker_head ();
  for (cur = head; cur != NULL; cur = cur->l_next)
  {
    if ((void *) (uintptr_t) cur->l_addr == info.dli_fbase)
      break;
    prev = cur;
  }
  if (cur == NULL || prev == NULL)
    return;

  scl_linker_self = cur;
  scl_linker_prev = prev;
  scl_linker_next = cur->l_next;

  prev->l_next = cur->l_next;
  if (cur->l_next != NULL)
    cur->l_next->l_prev = prev;

  cur->l_prev = NULL;
  cur->l_next = NULL;
  scl_linker_unlinked = TRUE;
}

void
agent_linker_unlink_remove (void)
{
  if (!scl_linker_unlinked)
    return;

  scl_linker_self->l_prev = scl_linker_prev;
  scl_linker_self->l_next = scl_linker_next;
  scl_linker_prev->l_next = scl_linker_self;
  if (scl_linker_next != NULL)
    scl_linker_next->l_prev = scl_linker_self;

  scl_linker_self = NULL;
  scl_linker_prev = NULL;
  scl_linker_next = NULL;
  scl_linker_unlinked = FALSE;
}
#endif
'''

VALA_BLOCK = r'''
	[CCode (cname = "agent_linker_unlink_install")]
	private extern static void install_linker_unlink ();

	[CCode (cname = "agent_linker_unlink_remove")]
	private extern static void remove_linker_unlink ();

	/* scllqk-agent-linker-unlink */
'''


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("root", type=Path)
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()

    root = args.root.resolve()
    glue = root / GLUE
    vala = root / VALA
    for path in (glue, vala):
        if not path.is_file():
            sys.exit(f"missing {path}")

    c = glue.read_text(encoding="utf-8")
    v = vala.read_text(encoding="utf-8")

    if args.check:
        ok_c = MARK in c and INSTALL in c and REMOVE in c
        ok_v = MARK in v and "install_linker_unlink ();" in v and "remove_linker_unlink ();" in v
        print(f"  [{'applied' if ok_c else 'missing'}] agent linker unlink C")
        print(f"  [{'applied' if ok_v else 'missing'}] agent linker unlink Vala")
        return 0 if ok_c and ok_v else 1

    if MARK not in c:
        anchor = '#include "frida-payload.h"'
        if anchor not in c:
            sys.exit("agent-glue.c include anchor missing")
        c = c.replace(anchor, anchor + "\n" + C_BLOCK, 1)
        glue.write_text(c, encoding="utf-8")
        print("[ok] agent linker unlink C")

    if MARK not in v:
        m = re.search(r"namespace Frida\.[A-Za-z0-9_]+ \{", v)
        if m is None:
            sys.exit("agent.vala namespace anchor missing")
        ns = m.group(0)
        v = v[:m.end()] + "\n" + VALA_BLOCK + v[m.end():]

        call_anchor = "this.agent_range = agent_range;"
        if call_anchor not in v:
            sys.exit("agent.vala agent_range anchor missing")
        v = v.replace(call_anchor,
            call_anchor + "\n\t\t\tinstall_linker_unlink ();", 1)

        unload_anchor = "private async void perform_unload () {"
        if unload_anchor not in v:
            sys.exit("agent.vala perform_unload anchor missing")
        v = v.replace(unload_anchor,
            unload_anchor + "\n\t\t\tremove_linker_unlink ();", 1)
        vala.write_text(v, encoding="utf-8")
        print("[ok] agent linker unlink Vala")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
