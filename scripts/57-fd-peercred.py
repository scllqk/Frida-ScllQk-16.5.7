#!/usr/bin/env python3
"""Spoof SO_PEERCRED for the Frida control socketpair.

A detector walks /proc/self/fd, finds the AF_UNIX SOCK_STREAM pair used by the
agent, calls getsockopt(SO_PEERCRED), and sees uid 0 + the root server's pid.
The hook leaves the real socketpair intact but reports the app's own
pid/uid/gid for SO_PEERCRED, so the peer no longer looks like a root process.

Installed from the same agent bootstrap path as the linker filter.
"""
import argparse
import pathlib
import sys

GLUE = pathlib.Path("subprojects/frida-core/lib/agent/agent-glue.c")
VALA = pathlib.Path("subprojects/frida-core/lib/agent/agent.vala")
MARKER = "scllqk-fd-peercred-filter"
INSTALL = "agent_fd_peercred_install"
REMOVE = "agent_fd_peercred_remove"

C_BLOCK = r"""

/* scllqk-fd-peercred-filter: keep the socketpair, hide the root peer. */
#ifdef __linux__
# include <sys/socket.h>
# include <unistd.h>
# include <gum/guminterceptor.h>

static GumInterceptor *agent_fd_peercred_interceptor = NULL;
static GumInvocationListener *agent_fd_peercred_listener = NULL;
static gboolean agent_fd_peercred_installed = FALSE;

static void
agent_fd_peercred_on_enter (GumInvocationContext * context, gpointer user_data)
{
  (void) context;
  (void) user_data;
}

static void
agent_fd_peercred_on_leave (GumInvocationContext * context, gpointer user_data)
{
  gint level, optname, ret;
  gpointer optval, optlen_ptr;
  socklen_t optlen;
  struct ucred * cred;

  (void) user_data;

  ret = (gint) (gssize) gum_invocation_context_get_return_value (context);
  if (ret != 0)
    return;

  level = (gint) (gssize) gum_invocation_context_get_nth_argument (context, 1);
  optname = (gint) (gssize) gum_invocation_context_get_nth_argument (context, 2);
  if (level != SOL_SOCKET || optname != SO_PEERCRED)
    return;

  optval = gum_invocation_context_get_nth_argument (context, 3);
  optlen_ptr = gum_invocation_context_get_nth_argument (context, 4);
  if (optval == NULL || optlen_ptr == NULL)
    return;

  optlen = *((socklen_t *) optlen_ptr);
  if (optlen < sizeof (struct ucred))
    return;

  cred = (struct ucred *) optval;
  cred->pid = getpid ();
  cred->uid = getuid ();
  cred->gid = getgid ();
}

void
agent_fd_peercred_install (void)
{
  gpointer target;

  if (agent_fd_peercred_installed)
    return;

  target = gum_module_find_export_by_name (NULL, "getsockopt");
  if (target == NULL)
    return;

  agent_fd_peercred_interceptor = gum_interceptor_obtain ();
  agent_fd_peercred_listener = gum_make_call_listener (
      agent_fd_peercred_on_enter, agent_fd_peercred_on_leave, NULL, NULL);
  gum_interceptor_attach (agent_fd_peercred_interceptor, target,
      agent_fd_peercred_listener, NULL);
  gum_interceptor_flush (agent_fd_peercred_interceptor);
  agent_fd_peercred_installed = TRUE;
}

void
agent_fd_peercred_remove (void)
{
  if (!agent_fd_peercred_installed)
    return;

  if (agent_fd_peercred_interceptor != NULL &&
      agent_fd_peercred_listener != NULL)
    gum_interceptor_detach (agent_fd_peercred_interceptor,
        agent_fd_peercred_listener);
  if (agent_fd_peercred_listener != NULL)
  {
    g_object_unref (agent_fd_peercred_listener);
    agent_fd_peercred_listener = NULL;
  }
  agent_fd_peercred_interceptor = NULL;
  agent_fd_peercred_installed = FALSE;
}
#endif
"""


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("root", type=pathlib.Path)
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()
    root = args.root.resolve()
    glue = root / GLUE
    vala = root / VALA
    for p in (glue, vala):
        if not p.is_file():
            sys.exit(f"missing {p}")

    g = glue.read_text(encoding="utf-8")
    v = vala.read_text(encoding="utf-8")
    applied = MARKER in g and INSTALL in v and REMOVE in v

    if args.check:
        print(f"  [{'applied' if applied else 'missing'}] fd peercred filter")
        return 0 if applied else 1

    if MARKER in g:
        print("  [skip] agent-glue.c already patched")
    else:
        glue.write_text(g + C_BLOCK, encoding="utf-8")
        print("  [ok] agent-glue.c fd peercred hook appended")

    if INSTALL not in v:
        extern_anchor = '\t[CCode (cname = "agent_linker_filter_install")]'
        extern_block = (
            '\t[CCode (cname = "agent_fd_peercred_install")]\n'
            '\tprivate extern static void install_fd_peercred_filter ();\n\n'
            '\t[CCode (cname = "agent_fd_peercred_remove")]\n'
            '\tprivate extern static void remove_fd_peercred_filter ();\n\n'
            + extern_anchor)
        if extern_anchor not in v:
            sys.exit("agent.vala linker extern anchor missing")
        v = v.replace(extern_anchor, extern_block, 1)

        call_anchor = (
            "install_linker_filter (agent_path, "
            "(void *) agent_range.base_address, agent_range.size);")
        if call_anchor not in v:
            sys.exit("agent.vala linker install anchor missing")
        v = v.replace(call_anchor, call_anchor + "\n\t\t\tinstall_fd_peercred_filter ();", 1)

        unload_anchor = (
            "private async void perform_unload () {\n"
            "\t\t\tremove_linker_filter ();")
        if unload_anchor not in v:
            sys.exit("agent.vala linker remove anchor missing")
        v = v.replace(unload_anchor,
            unload_anchor + "\n\t\t\tremove_fd_peercred_filter ();", 1)
        vala.write_text(v, encoding="utf-8")
        print("  [ok] agent.vala fd peercred filters wired")
    else:
        print("  [skip] agent.vala already wired")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
