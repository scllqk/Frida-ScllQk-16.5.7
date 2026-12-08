#!/usr/bin/env python3
"""70: keep the injected agent module mapped after detach.

Root cause of the detach SIGSEGV (SEGV_MAPERR, pc in a stale trampoline
target): src/linux/helpers/loader.c unloads the agent .so with
libc->dlclose() as soon as the agent reports FRIDA_UNLOAD_POLICY_IMMEDIATE.
dlclose unmaps every agent code page -- including the pages the inline-hook
trampolines branch into with `adr x16 / br x16`. Any late caller then jumps
into an unmapped page and crashes.

Previous attempts (67 keep-code-pages-mapped, 68 skip-interceptor-deinit,
69 noop gum_memory_free/release) all patch Gum-side munmap paths. dlclose
is libc-side and bypasses all of them, hence none helped.

Fix: make the dlclose call dead code. The agent stays resident for the
lifetime of the process; the process exit reclaims everything. No new
syscalls, mappings, threads or files are introduced -- the agent was already
mapped during attach, so the observable Frida footprint does not grow.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

MARK = "/* scllqk-70-agent-no-dlclose */"
OLD = """    if (unload_policy == FRIDA_UNLOAD_POLICY_IMMEDIATE && ctx->agent_handle != NULL)
      libc->dlclose (ctx->agent_handle);"""
NEW = """    /* scllqk-70-agent-no-dlclose: never unload the agent .so. Inline-hook
     * trampolines branch into agent code; dlclose would unmap those pages
     * and any late caller would SIGSEGV on a stale br target. */
    if (false && unload_policy == FRIDA_UNLOAD_POLICY_IMMEDIATE && ctx->agent_handle != NULL)
      libc->dlclose (ctx->agent_handle);"""


def find_sources(tree: Path):
    return sorted(tree.rglob("*/src/linux/helpers/loader.c"))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("root", type=Path)
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()

    root = args.root.resolve()
    files = find_sources(root)
    if not files:
        sys.exit("loader.c (src/linux/helpers/loader.c) not found under root")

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
            sys.exit(f"{path}: dlclose block not found")
        text = text.replace(OLD, NEW, 1)
        text = MARK + "\n" + text
        path.write_text(text, encoding="utf-8")
        print(f"  [ok] {path.relative_to(root)}: agent dlclose disabled")

    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
