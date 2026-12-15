#!/usr/bin/env python3
"""72: keep the injected agent's Gum/GLib/GIO runtime alive on detach.

With 71 the agent .so stays mapped after detach, so the code pages that
55/60's sigaction/syscall hook trampolines branch into remain valid. That
changed the crash from SIGSEGV (branch into unmapped page) to SIGABRT.

Why: the agent's teardown is _frida_agent_environment_deinit() in
lib/agent/agent-glue.c (NOT frida_deinit in src/frida-glue.c -- the agent
never calls that). It runs gum_shutdown / gio_shutdown / glib_shutdown /
gum_deinit_embedded, which destroys the Gum runtime: TLS keys, interceptor
thread contexts, the cached GumInterceptor (gum_clear_object), GObject/GLib
state. A thread that was inside one of 55/60's hook trampolines at detach
time then executes the replacement/listener, which calls Gum APIs --
gum_invocation_context_replace_nth_argument for 60's listener, interceptor
entry for 55 -- against freed state and the runtime aborts (SIGABRT,
abort+168, caller pc in the agent range that teardown unmapped).

Fix: replace the whole function body with a comment, keeping the runtime
initialized for the process lifetime; exit_mmap reclaims it at process exit.
55/60 already reverted the hooked functions earlier in perform_unload(), so
the app behaves normally after detach -- the runtime is only kept alive so
in-flight trampolines can finish safely.

Footprint: no new mappings/threads/files. The agent and its runtime were
already mapped during attach; they are not torn down on detach.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

MARK = "scllqk-72-keep-runtime-alive"

OLD = """void
_frida_agent_environment_deinit (void)
{
#ifndef HAVE_MUSL
  gum_shutdown ();
  gio_shutdown ();
  glib_shutdown ();

  gio_deinit ();
  gum_deinit_embedded ();

  frida_run_atexit_handlers ();

# ifdef HAVE_DARWIN
  /* Do what frida_deinit_memory() does on the other platforms. */
  gum_internal_heap_unref ();
# endif
#endif
}
"""

NEW = """void
_frida_agent_environment_deinit (void)
{
  /* scllqk-72-keep-runtime-alive: the agent stays resident (script 71), so
   * its Gum/GLib/GIO runtime must stay initialized too. A thread still
   * inside a 55/60 hook trampoline calls back into Gum after detach;
   * tearing the runtime down here (gum_shutdown / glib_shutdown /
   * gum_deinit_embedded) destroys the TLS keys and interceptor state that
   * call needs, so it aborts. Leave everything initialized; the kernel
   * reclaims it at process exit. 55/60 already reverted their hooked
   * functions earlier in perform_unload(), so app behaviour is unchanged. */
}
"""


def find_sources(tree: Path):
    return sorted(p for p in tree.rglob("agent-glue.c")
                  if p.parent.name == "agent" and p.parent.parent.name == "lib")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("root", type=Path)
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()

    root = args.root.resolve()
    files = find_sources(root)
    if not files:
        sys.exit("lib/agent/agent-glue.c not found under root")

    ok = True
    for path in files:
        text = path.read_text(encoding="utf-8")
        if MARK in text:
            if args.check:
                print(f"  [applied] {path.relative_to(root)}")
            else:
                print(f"  [skip] {path.relative_to(root)}")
            continue
        if OLD not in text:
            if args.check:
                print(f"  [missing] {path.relative_to(root)}: anchor not found", file=sys.stderr)
            ok = False
            continue
        if args.check:
            print(f"  [missing] {path.relative_to(root)}: not patched", file=sys.stderr)
            ok = False
            continue
        path.write_text(text.replace(OLD, NEW, 1), encoding="utf-8")
        print(f"  [ok] {path.relative_to(root)}: agent environment deinit no-op")

    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
