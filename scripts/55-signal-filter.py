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
# include <sys/syscall.h>
# include <dlfcn.h>
# include <gum/guminterceptor.h>

static GumInterceptor *agent_signal_interceptor = NULL;
static gpointer agent_signal_sigaction = NULL;
static gpointer agent_signal_original = NULL;
static GumInterceptor *agent_syscall_interceptor = NULL;
static GumInvocationListener *agent_syscall_listener = NULL;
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

static void
agent_syscall_on_enter (GumInvocationContext * context, gpointer user_data)
{
  (void) user_data;
  (void) context;
}

static void
agent_syscall_on_leave (GumInvocationContext * context, gpointer user_data)
{
  long number;
  unsigned long a1, a2, a3;

  (void) user_data;

  number = (long) gum_invocation_context_get_nth_argument (context, 0);
  if (number != SYS_rt_sigaction)
    return;

  a1 = (unsigned long) gum_invocation_context_get_nth_argument (context, 1);
  a2 = (unsigned long) gum_invocation_context_get_nth_argument (context, 2);
  a3 = (unsigned long) gum_invocation_context_get_nth_argument (context, 3);

  if (a2 == 0 && a3 != 0 &&
      (a1 == SIGTRAP || a1 == SIGBUS || a1 == SIGSEGV || a1 == SIGILL))
  {
    struct sigaction *oldact = (struct sigaction *) a3;
    memset (oldact, 0, sizeof (*oldact));
    oldact->sa_handler = SIG_DFL;
    oldact->sa_flags = 0;
  }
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

  target = gum_module_find_export_by_name ("libc.so", "syscall");
  if (target == NULL)
    target = gum_module_find_export_by_name (NULL, "syscall");
  if (target == NULL)
    target = dlsym (RTLD_DEFAULT, "syscall");
  if (target != NULL)
  {
    agent_syscall_interceptor = gum_interceptor_obtain ();
    agent_syscall_listener = gum_make_call_listener (
        agent_syscall_on_enter, agent_syscall_on_leave, NULL, NULL);
    gum_interceptor_attach (agent_syscall_interceptor, target,
        agent_syscall_listener, NULL);
  }

  gum_interceptor_flush (agent_signal_interceptor);
  agent_signal_installed = TRUE;
#endif
}

void
agent_signal_filter_remove (void)
{
#ifdef __linux__
  if (!agent_signal_installed)
    return;
  if (agent_signal_interceptor != NULL && agent_signal_sigaction != NULL)
    gum_interceptor_revert (agent_signal_interceptor, agent_signal_sigaction);
  if (agent_syscall_interceptor != NULL && agent_syscall_listener != NULL)
    gum_interceptor_detach (agent_syscall_interceptor, agent_syscall_listener);
  if (agent_syscall_listener != NULL)
  {
    g_object_unref (agent_syscall_listener);
    agent_syscall_listener = NULL;
  }
  agent_syscall_interceptor = NULL;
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
        v = v.replace(unload, unload + "\n\t\t\tremove_signal_filter ();", 1)
        vala.write_text(v, encoding="utf-8")
        print("[ok] signal filter Vala")


if __name__ == "__main__":
    main()
