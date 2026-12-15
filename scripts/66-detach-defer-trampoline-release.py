#!/usr/bin/env python3
"""06: detach use-after-unmap fix — defer trampoline release to process exit.

Root cause: on RWX platforms (Android), guminterceptor detach does NOT suspend
other threads (guminterceptor.c:1091 guards the suspend with `if (!rwx_supported)`).
Meanwhile gum_function_context_perform_destroy calls
_gum_interceptor_backend_destroy_trampoline -> gum_code_slice_unref, which munmaps
the trampoline code page. An app thread still executing the trampoline (typical
`ldr x8,[x0]; ldr x4,[x8,#0x58]; br x4` vtable redirect) then jumps to an
already-unmapped address -> SIGSEGV/SEGV_MAPERR, fault addr low 16 bits fixed
(e.g. ...c7d0), #01 pc 1f8 <anonymous>. Reproduces on every server version
including baseline, on ordinary apps (calculator) with minimal empty scripts and
explicit s.detach() -> use-after-unmap, not anti-debug or script artifact.

Suspending threads alone does NOT fix it: a thread already inside the trampoline
when suspended resumes into the (now freed) trampoline. The only thorough fix is
to never unmap the trampoline on detach — deactivate restores the original bytes
at the target so the trampoline becomes unreachable, and the page is reclaimed at
process exit (exit_mmap / kernel). Memory grows per detach cycle but pages are
orphaned-unreachable, never executed-into after deactivate; acceptable for a
debugging tool and eliminates the race entirely.

Implementation: perform_destroy no longer calls destroy_trampoline (which unrefs
+ munmaps); it just nulls trampoline_slice/trampoline_deflector so finalize's
assert (trampoline_slice == NULL) still holds. Deactivate still runs (scheduled
before destroy) and restores original bytes.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

MARK = "/* scllqk-06-detach-defer-trampoline-release */"
OLD = """static void
gum_function_context_perform_destroy (GumFunctionContext * function_ctx)
{
  _gum_interceptor_backend_destroy_trampoline (
      function_ctx->interceptor->backend, function_ctx);

  gum_function_context_finalize (function_ctx);
}
"""
NEW = """static void
gum_function_context_perform_destroy (GumFunctionContext * function_ctx)
{
  /* scllqk-06-detach-defer-trampoline-release: do NOT unref/munmap the
   * trampoline slice here. On RWX platforms (Android) detach does not suspend
   * other threads, so a thread still executing the trampoline when it is
   * unmapped jumps into a released page -> SIGSEGV/SEGV_MAPERR. Deactivate
   * (scheduled before this) already restored the original bytes at the target,
   * so the trampoline is unreachable after detach; deferring its release to
   * process exit (exit_mmap) eliminates the use-after-unmap entirely. Null the
   * slice pointer so gum_function_context_finalize's assert holds. The
   * deflector is arm64-disabled (NULL) but unref is kept for parity with the
   * original ordering. */
  gum_code_deflector_unref (function_ctx->trampoline_deflector);
  function_ctx->trampoline_slice = NULL;
  function_ctx->trampoline_deflector = NULL;

  gum_function_context_finalize (function_ctx);
}
"""


def find_sources(tree: Path):
    return sorted(tree.rglob("gum/guminterceptor.c"))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("root", type=Path)
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()

    root = args.root.resolve()
    files = find_sources(root)
    if not files:
        sys.exit("guminterceptor.c not found")

    ok = True
    for path in files:
        text = path.read_text(encoding="utf-8")
        applied = MARK in text and OLD not in text
        if args.check:
            print(f"  [{'applied' if applied else 'missing'}] {path.relative_to(root)}")
            ok = ok and applied
            continue
        if applied:
            print(f"  [skip] {path.relative_to(root)}")
            continue
        if OLD not in text:
            sys.exit(f"{path}: perform_destroy block not found")
        text = text.replace(OLD, NEW, 1)
        text = MARK + "\n" + text
        path.write_text(text, encoding="utf-8")
        print(f"  [ok] {path.relative_to(root)}: defer trampoline release to exit")

    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
