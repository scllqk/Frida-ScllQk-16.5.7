#!/usr/bin/env python3
"""Hide Frida's signal-handler registration from sigaction() queries.

The detector from the article calls sigaction(sig, NULL, &old) for
SIGTRAP/SIGBUS/SIGSEGV/SIGILL and then checks whether old.sa_handler points
into an anonymous/memfd mapping.  We leave the real handlers installed but
report SIG_DFL for those four signals on query.
"""
import re
import sys
from pathlib import Path

MARK = "/* scllqk-signal-filter */"

C_BLOCK = r'''
/* scllqk-signal-filter */
#ifdef __linux__
# include <signal.h>
# include <string.h>
# include <gum/guminterceptor.h>

static GumInterceptor *agent_signal_interceptor = NULL;
static gboolean agent_signal_unsafe_to_unload = FALSE;
static gpointer agent_signal_sigaction = NULL;
static gpointer agent_signal_original = NULL;
static gboolean agent_signal_installed = FALSE;

static int
agent_signal_sigaction_replacement (int signum, const struct sigaction *act,
    struct sigaction *oldact, gpointer user_data)
{
  int (*real_sigaction) (int, const struct sigaction *, struct sigaction *) =
      (int (*) (int, const struct sigaction *, struct sigaction *)) agent_signal_original;

  (void) user_data;

  if (real_sigaction == NULL)
    return -1;

  if (act == NULL && oldact != NULL &&
      (signum == SIGTRAP || signum == SIGBUS ||
       signum == SIGSEGV || signum == SIGILL))
  {
    memset (oldact, 0, sizeof (*oldact));
    oldact->sa_handler = SIG_DFL;
    oldact->sa_flags = 0;
    return 0;
  }

  return real_sigaction (signum, act, oldact);
}
#endif

void
agent_signal_filter_install (void)
{
#ifdef __linux__
  gpointer target;

  if (agent_signal_installed)
    return;

  target = gum_module_find_export_by_name (NULL, "sigaction");
  if (target == NULL)
    return;

  agent_signal_sigaction = target;
  agent_signal_interceptor = gum_interceptor_obtain ();
  gum_interceptor_replace (agent_signal_interceptor, target,
      agent_signal_sigaction_replacement, NULL, &agent_signal_original);
  gum_interceptor_flush (agent_signal_interceptor);
  agent_signal_installed = TRUE;
#endif
}

gboolean
agent_signal_unload_is_safe (void)
{
  return !agent_signal_unsafe_to_unload;
}

void
agent_signal_filter_remove (void)
{
#ifdef __linux__
  if (!agent_signal_installed)
    return;
  if (agent_signal_interceptor != NULL && agent_signal_sigaction != NULL)
  {
    /* scllqk-73-quiescent-drain: order matters.
     * (1) Give threads that already branched into the trampoline time to reach
     *     begin_invocation, where the usage counter is taken. */
    g_usleep (2000);
    /* (2) Wait until no thread holds an active invocation. A thread that has
     *     already read the old replacement_function pointer keeps the counter
     *     above zero until it leaves, so this removes precisely that window. */
    guint waited = 0;
    while (!gum_interceptor_is_quiescent (agent_signal_interceptor,
        agent_signal_sigaction) && waited < 5000)
    {
      g_usleep (1000);
      waited++;
    }
    /* Timed out: a thread is still inside the trampoline (e.g. a GC thread
     * parked in the hook). Unmapping the agent now would crash it, so record
     * that unloading is unsafe; perform_unload() then keeps the agent resident
     * instead of dlclose()ing it. Rare, but never a crash. */
    if (waited >= 5000)
      agent_signal_unsafe_to_unload = TRUE;
    /* (3) Revert: arrivals after this read replacement_function == NULL and
     *     fall back to on_invoke_trampoline instead of agent code. */
    gum_interceptor_revert (agent_signal_interceptor, agent_signal_sigaction);
    /* (4) Cover the last-arrival window: a thread that already latched the old
     *     next_hop but had not branched yet. */
    g_usleep (2000);
  }
  agent_signal_interceptor = NULL;
  agent_signal_sigaction = NULL;
  agent_signal_installed = FALSE;
#endif
}
'''

VALA_EXTERN = r'''
	[CCode (cname = "agent_signal_filter_install")]
	private extern static void install_signal_filter ();

	[CCode (cname = "agent_signal_filter_remove")]
	private extern static void remove_signal_filter ();

	[CCode (cname = "agent_signal_unload_is_safe")]
	private extern static bool signal_unload_is_safe ();

	/* scllqk-signal-filter */
'''


def main():
    tree = Path(sys.argv[1]).resolve()
    root = tree / "subprojects" / "frida-core"
    glue = root / "lib" / "agent" / "agent-glue.c"
    vala = root / "lib" / "agent" / "agent.vala"
    if not glue.exists() or not vala.exists():
        sys.exit("agent-glue.c / agent.vala not found")

    c = glue.read_text(encoding="utf-8")
    if MARK not in c:
        anchor = '#include "frida-payload.h"'
        if anchor not in c:
            sys.exit("agent-glue.c include anchor missing")
        c = c.replace(anchor, anchor + "\n" + C_BLOCK, 1)
        glue.write_text(c, encoding="utf-8")
        print("[ok] signal filter C")

    v = vala.read_text(encoding="utf-8")
    if MARK not in v:
        m = re.search(r"namespace Frida\.[A-Za-z0-9_]+ \{", v)
        if m is None:
            sys.exit("agent.vala namespace anchor missing")
        ns = m.group(0)
        v = v[:m.start()] + ns + "\n" + VALA_EXTERN + v[m.end():]
        call = "this.agent_range = agent_range;"
        if call not in v:
            sys.exit("agent.vala agent_range anchor missing")
        v = v.replace(call, call + "\n\t\t\tinstall_signal_filter ();", 1)
        unload = "private async void perform_unload () {"
        if unload not in v:
            sys.exit("agent.vala perform_unload anchor missing")
        v = v.replace(unload, unload + "\n\t\t\tremove_signal_filter ();"
            + "\n\t\t\tif (!signal_unload_is_safe ())"
            + "\n\t\t\t\tensure_eternalized ();", 1)
        vala.write_text(v, encoding="utf-8")
        print("[ok] signal filter Vala")


if __name__ == "__main__":
    main()
