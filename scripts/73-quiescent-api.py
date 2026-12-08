#!/usr/bin/env python3
"""Add Gum.Interceptor.is_quiescent() -- an authoritative "nobody is inside" check.

Why this exists
---------------
gum_interceptor_flush() only reports whether the destroy queue is empty
(guminterceptor.c:674-693). That is not the same as quiescence:

  * trampoline_usage_counter is incremented deep inside the trampoline
    (_gum_function_context_begin_invocation, guminterceptor.c:1532), ~30 pushes
    plus a `bl` after the thread already branched in, and
  * the bypass path decrements it again at 1667-1671 while next_hop is still
    set to on_invoke_trampoline (1558/1664).

So a thread can be executing trampoline code with usage == 0, and flushing can
therefore never prove that the agent .so is safe to dlclose().

What this adds
--------------
A tiny read-only query that exposes the counter under the interceptor lock.
Callers can then do: "wait until quiescent -> revert/detach -> short delay",
which removes the window where a thread had already read the old
replacement_function pointer, while later arrivals read NULL and fall back to
on_invoke_trampoline instead of agent code.

Marker: scllqk-73-quiescent
"""
import sys
from pathlib import Path

MARK = "scllqk-73-quiescent"

DECL_ANCHOR = """GUM_API gboolean gum_interceptor_flush (GumInterceptor * self);
"""

DECL_NEW = """GUM_API gboolean gum_interceptor_flush (GumInterceptor * self);
/* scllqk-73-quiescent: TRUE when no thread has an active invocation on this
 * function (trampoline_usage_counter == 0). Unlike flush(), which only reports
 * the destroy queue, this reflects the actual entry/leave counter, so callers
 * can wait for it before reverting a hook and unmapping agent code. */
GUM_API gboolean gum_interceptor_is_quiescent (GumInterceptor * self,
    gpointer function_address);
"""

IMPL_ANCHOR = """GumInvocationContext *
gum_interceptor_get_current_invocation (void)
"""

IMPL_NEW = """/* scllqk-73-quiescent */
gboolean
gum_interceptor_is_quiescent (GumInterceptor * self,
                              gpointer function_address)
{
  GumFunctionContext * function_ctx;
  gboolean result = TRUE;

  GUM_INTERCEPTOR_LOCK (self);

  function_address = gum_interceptor_resolve (self, function_address);
  function_ctx =
      g_hash_table_lookup (self->function_by_address, function_address);
  if (function_ctx != NULL)
    result = g_atomic_int_get (&function_ctx->trampoline_usage_counter) == 0;

  GUM_INTERCEPTOR_UNLOCK (self);

  return result;
}

GumInvocationContext *
gum_interceptor_get_current_invocation (void)
"""


def find_files(root: Path):
    out = {}
    for p in root.rglob("guminterceptor.h"):
        if p.parent.name == "gum":
            out["h"] = p
    for p in root.rglob("guminterceptor.c"):
        if p.parent.name == "gum":
            out["c"] = p
    return out


def main():
    if len(sys.argv) < 2:
        sys.exit("usage: 73-quiescent-api.py <repo-root> [--check]")
    root = Path(sys.argv[1])
    check = "--check" in sys.argv[2:]
    files = find_files(root)
    if "h" not in files or "c" not in files:
        sys.exit(f"[73] guminterceptor.{{h,c}} not found under {root}")

    h_path, c_path = files["h"], files["c"]
    h_src = h_path.read_text(encoding="utf-8")
    c_src = c_path.read_text(encoding="utf-8")

    h_done = MARK in h_src
    c_done = MARK in c_src

    if check:
        ok = h_done and c_done
        print(f"[73] {'applied' if ok else 'NOT applied'}: "
              f"is_quiescent declaration={'yes' if h_done else 'no'}, "
              f"definition={'yes' if c_done else 'no'}")
        sys.exit(0 if ok else 1)

    if h_done and c_done:
        print("[73] already applied")
        return

    if not h_done:
        if DECL_ANCHOR not in h_src:
            sys.exit("[73] declaration anchor not found in guminterceptor.h")
        h_src = h_src.replace(DECL_ANCHOR, DECL_NEW, 1)
        h_path.write_text(h_src, encoding="utf-8")
        print(f"[73] [ok] declared gum_interceptor_is_quiescent in {h_path.name}")

    if not c_done:
        if IMPL_ANCHOR not in c_src:
            sys.exit("[73] implementation anchor not found in guminterceptor.c")
        c_src = c_src.replace(IMPL_ANCHOR, IMPL_NEW, 1)
        c_path.write_text(c_src, encoding="utf-8")
        print(f"[73] [ok] defined gum_interceptor_is_quiescent in {c_path.name}")


if __name__ == "__main__":
    main()
