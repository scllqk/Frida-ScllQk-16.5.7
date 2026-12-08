#!/usr/bin/env python3
"""03: cover raw syscall(SYS_rt_sigaction) queries, not only libc sigaction().

55 already spoofs sigaction() for SIGTRAP/SIGBUS/SIGSEGV/SIGILL.  A detector
can bypass it with syscall(__NR_rt_sigaction, sig, NULL, &old, 8).  This hook
rewrites that raw query to SIG_DFL on leave, without touching the real handler.

The kernel still has Frida's handlers installed; only the query result is
changed, matching 55's behavior.
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

GLUE = Path("subprojects/frida-core/lib/agent/agent-glue.c")
VALA = Path("subprojects/frida-core/lib/agent/agent.vala")
MARK = "/* scllqk-signal-syscall-filter */"
INSTALL = "agent_signal_syscall_install"
REMOVE = "agent_signal_syscall_remove"

C_BLOCK = r'''
/* scllqk-signal-syscall-filter */
#ifdef __linux__
# include <signal.h>
# include <string.h>
# include <sys/syscall.h>
# include <gum/guminterceptor.h>

# if defined(SYS_rt_sigaction)
#  define SCL_RT_SIGACTION SYS_rt_sigaction
# elif defined(__NR_rt_sigaction)
#  define SCL_RT_SIGACTION __NR_rt_sigaction
# endif

static GumInterceptor *agent_signal_syscall_interceptor = NULL;
static GumInvocationListener *agent_signal_syscall_listener = NULL;
static gboolean agent_signal_syscall_installed = FALSE;
static gpointer agent_signal_syscall_target = NULL;
static gboolean agent_signal_syscall_unsafe_to_unload = FALSE;
static struct sigaction agent_signal_syscall_scratch;

static gboolean agent_signal_syscall_is_target (int signum);

static void
agent_signal_syscall_on_enter (GumInvocationContext * context,
    gpointer user_data)
{
  long nr;
  int signum;
  const struct sigaction * act;
  struct sigaction * oldact;

  (void) user_data;

  nr = (long) (gssize) gum_invocation_context_get_nth_argument (context, 0);
#ifdef SCL_RT_SIGACTION
  if (nr != SCL_RT_SIGACTION)
    return;
#else
  return;
#endif

  signum = (int) (gssize) gum_invocation_context_get_nth_argument (context, 1);
  act = (const struct sigaction *)
      gum_invocation_context_get_nth_argument (context, 2);
  oldact = (struct sigaction *)
      gum_invocation_context_get_nth_argument (context, 3);

  if (act != NULL || oldact == NULL)
    return;
  if (!agent_signal_syscall_is_target (signum))
    return;

  /* Give the kernel a scratch buffer, and leave the caller's struct as
   * SIG_DFL.  This avoids needing a set-return-value API on Gum 16.5.7. */
  memset (oldact, 0, sizeof (*oldact));
  oldact->sa_handler = SIG_DFL;
  oldact->sa_flags = 0;
  gum_invocation_context_replace_nth_argument (context, 3,
      &agent_signal_syscall_scratch);
}

static void
agent_signal_syscall_on_leave (GumInvocationContext * context,
    gpointer user_data)
{
  (void) context;
  (void) user_data;
}

static gboolean
agent_signal_syscall_is_target (int signum)
{
  return signum == SIGTRAP || signum == SIGBUS ||
      signum == SIGSEGV || signum == SIGILL;
}

void
agent_signal_syscall_install (void)
{
#ifdef __linux__
  static const char * names[] = { "syscall", "__syscall" };
  guint i;

  if (agent_signal_syscall_installed)
    return;

  agent_signal_syscall_interceptor = gum_interceptor_obtain ();
  /* scllqk-73: NULL on_leave. Passing an empty on_leave made
   * will_trap_on_leave TRUE (guminterceptor.c:1577), which kept the usage
   * counter elevated for the whole duration of every syscall -- a blocked
   * futex/epoll thread would hold it for seconds. With NULL the counter is
   * released at the end of the enter phase instead. */
  agent_signal_syscall_listener = gum_make_call_listener (
      agent_signal_syscall_on_enter, NULL, NULL, NULL);

  for (i = 0; i < G_N_ELEMENTS (names); i++)
  {
    /* scllqk-73: resolve against libc explicitly.
     * gum_module_find_export_by_name(NULL, ..) is dlsym(RTLD_DEFAULT, ..)
     * (gumprocess-linux.c:2161), which can land on a main-program stub
     * instead of the libc export, silently disabling the hook. */
    gpointer target = gum_module_find_export_by_name ("libc.so", names[i]);
    if (target == NULL)
      target = gum_module_find_export_by_name ("libc.so.6", names[i]);
    if (target == NULL)
      target = gum_module_find_export_by_name (NULL, names[i]);
    if (target != NULL)
    {
      gum_interceptor_attach (agent_signal_syscall_interceptor, target,
          agent_signal_syscall_listener, NULL);
      if (agent_signal_syscall_target == NULL)
        agent_signal_syscall_target = target;
    }
  }
  gum_interceptor_flush (agent_signal_syscall_interceptor);
  agent_signal_syscall_installed = TRUE;
#endif
}

gboolean
agent_signal_syscall_unload_is_safe (void)
{
  return !agent_signal_syscall_unsafe_to_unload;
}

void
agent_signal_syscall_remove (void)
{
#ifdef __linux__
  if (!agent_signal_syscall_installed)
    return;

  if (agent_signal_syscall_interceptor != NULL &&
      agent_signal_syscall_listener != NULL)
  {
    /* scllqk-73-quiescent-drain: order matters.
     * (1) Let threads already inside the trampoline take the usage counter. */
    g_usleep (2000);
    /* (2) Wait until no thread holds an active invocation on this target, so
     *     no thread is left that already read the old dispatch state. */
    if (agent_signal_syscall_target != NULL)
    {
      guint waited = 0;
      while (!gum_interceptor_is_quiescent (agent_signal_syscall_interceptor,
          agent_signal_syscall_target) && waited < 5000)
      {
        g_usleep (1000);
        waited++;
      }
      if (waited >= 5000)
        agent_signal_syscall_unsafe_to_unload = TRUE;
    }
    /* (3) Detach: arrivals after this see no listener. */
    gum_interceptor_detach (agent_signal_syscall_interceptor,
        agent_signal_syscall_listener);
    /* (4) Cover the last-arrival window. */
    g_usleep (2000);
  }
  if (agent_signal_syscall_listener != NULL)
  {
    g_object_unref (agent_signal_syscall_listener);
    agent_signal_syscall_listener = NULL;
  }
  agent_signal_syscall_interceptor = NULL;
  agent_signal_syscall_installed = FALSE;
#endif
}
#endif
'''

VALA_BLOCK = r'''
	[CCode (cname = "agent_signal_syscall_install")]
	private extern static void install_signal_syscall_filter ();

	[CCode (cname = "agent_signal_syscall_remove")]
	private extern static void remove_signal_syscall_filter ();

	[CCode (cname = "agent_signal_syscall_unload_is_safe")]
	private extern static bool signal_syscall_unload_is_safe ();

	/* scllqk-signal-syscall-filter */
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
        ok_v = MARK in v and "install_signal_syscall_filter ();" in v
        print(f"  [{'applied' if ok_c else 'missing'}] signal syscall filter C")
        print(f"  [{'applied' if ok_v else 'missing'}] signal syscall filter Vala")
        return 0 if ok_c and ok_v else 1

    if MARK not in c:
        anchor = '#include "frida-payload.h"'
        if anchor not in c:
            sys.exit("agent-glue.c include anchor missing")
        c = c.replace(anchor, anchor + "\n" + C_BLOCK, 1)
        glue.write_text(c, encoding="utf-8")
        print("[ok] signal syscall filter C")

    if MARK not in v:
        m = re.search(r"namespace Frida\.[A-Za-z0-9_]+ \{", v)
        if m is None:
            sys.exit("agent.vala namespace anchor missing")
        v = v[:m.end()] + "\n" + VALA_BLOCK + v[m.end():]

        call_anchor = "this.agent_range = agent_range;"
        if call_anchor not in v:
            sys.exit("agent.vala agent_range anchor missing")
        v = v.replace(call_anchor,
            call_anchor + "\n\t\t\tinstall_signal_syscall_filter ();", 1)

        unload_anchor = "private async void perform_unload () {"
        if unload_anchor not in v:
            sys.exit("agent.vala perform_unload anchor missing")
        v = v.replace(unload_anchor,
            unload_anchor + "\n\t\t\tremove_signal_syscall_filter ();"
            + "\n\t\t\tif (!signal_syscall_unload_is_safe ())"
            + "\n\t\t\t\tensure_eternalized ();", 1)
        vala.write_text(v, encoding="utf-8")
        print("[ok] signal syscall filter Vala")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
