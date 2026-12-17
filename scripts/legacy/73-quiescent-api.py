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
import re
import sys
from pathlib import Path

MARK = "scllqk-73-quiescent"

DECL_PATTERN = re.compile(
    r"GUM_API\s+gboolean\s+gum_interceptor_flush\s*\(\s*GumInterceptor\s*\*\s*self\s*\)\s*;")

DECL_NEW = """GUM_API gboolean gum_interceptor_flush (GumInterceptor * self);
/* scllqk-73-quiescent: TRUE when no thread has an active invocation on this
 * function (trampoline_usage_counter == 0). Unlike flush(), which only reports
 * the destroy queue, this reflects the actual entry/leave counter, so callers
 * can wait for it before reverting a hook and unmapping agent code. */
GUM_API gboolean gum_interceptor_is_quiescent (GumInterceptor * self,
    gpointer function_address);
"""

IMPL_PATTERN = re.compile(
    r"GumInvocationContext\s*\*\s*\ngum_interceptor_get_current_invocation\s*\(\s*void\s*\)")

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
    # rglob also matches the gumjs cmodule stub headers under
    # bindings/gumjs/runtime/cmodule/gum/, which mirror the public headers
    # without the C API. Pin to the real Gum source tree instead.
    for p in root.rglob("guminterceptor.h"):
        if p.parent.name == "gum" and p.parent.parent.name == "frida-gum":
            out["h"] = p
            break
    for p in root.rglob("guminterceptor.c"):
        if p.parent.name == "gum" and p.parent.parent.name == "frida-gum":
            out["c"] = p
            break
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
        m = DECL_PATTERN.search(h_src)
        if m is None:
            sys.exit(
                f"[73] declaration anchor not found in {h_path}"
                f" (flush declared: {'gum_interceptor_flush' in h_src})")
        h_src = h_src[:m.start()] + m.group(0) + "\n" + DECL_NEW[len(
            "GUM_API gboolean gum_interceptor_flush (GumInterceptor * self);\n"):] + h_src[m.end():]
        h_path.write_text(h_src, encoding="utf-8")
        print(f"[73] [ok] declared gum_interceptor_is_quiescent in {h_path}")

    if not c_done:
        m = IMPL_PATTERN.search(c_src)
        if m is None:
            sys.exit(
                f"[73] implementation anchor not found in {c_path}"
                f" (get_current_invocation: "
                f"{'gum_interceptor_get_current_invocation' in c_src})")
        c_src = c_src[:m.start()] + IMPL_NEW + c_src[m.end():]
        c_path.write_text(c_src, encoding="utf-8")
        print(f"[73] [ok] defined gum_interceptor_is_quiescent in {c_path}")


if __name__ == "__main__":
    main()
