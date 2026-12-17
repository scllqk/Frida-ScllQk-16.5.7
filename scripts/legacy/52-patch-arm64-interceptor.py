#!/usr/bin/env python3
"""Keep Frida's arm64 Interceptor trampoline out of the protected page.

The old 16-byte redirect is:

  ldr x16, [pc, #8]
  br  x16
  .dword trampoline

Under KPM text-shadow the literal read is a same-page data read.  It faults to
the original page, then the next instruction fetch faults back to the shadow
page, producing a read/exec livelock.

This patch makes the trampoline allocation prefer the existing 8-byte
ADRP + BR form.  The trampoline slice is allocated within ADRP distance and is
page aligned, so the redirect contains no literal load at all:

  adrp x16, <trampoline page>
  br   x16

If a near slice cannot be allocated, Frida's original 16-byte form remains the
fallback.  The Java bridge wrapper (scripts/legacy/50) marks such pages as unsafe and
does not protect them, so a fallback cannot livelock the kernel.
"""
import argparse
import sys
from pathlib import Path

MARK = "scllqk: prefer adrp trampoline"
OLD = """  if (gum_arm64_relocator_can_relocate (function_address, 16,
      GUM_SCENARIO_ONLINE, &redirect_limit, &data->scratch_reg))
  {
    data->redirect_code_size = 16;

    ctx->trampoline_slice = gum_code_allocator_alloc_slice (self->allocator);
  }
"""
NEW = """  if (gum_arm64_relocator_can_relocate (function_address, 16,
      GUM_SCENARIO_ONLINE, &redirect_limit, &data->scratch_reg))
  {
    /* scllqk: prefer adrp trampoline
     * First try a page-aligned trampoline within ADRP range.  The
     * 8-byte adrp+br redirect has no same-page literal load, so it is
     * safe for KPM text-shadow pages. */
    if (redirect_limit >= 8)
    {
      GumAddressSpec spec;

      spec.near_address = GSIZE_TO_POINTER (
          GPOINTER_TO_SIZE (function_address) &
          ~((gsize) (GUM_ARM64_LOGICAL_PAGE_SIZE - 1)));
      spec.max_distance = GUM_ARM64_ADRP_MAX_DISTANCE;

      ctx->trampoline_slice = gum_code_allocator_try_alloc_slice_near (
          self->allocator, &spec, GUM_ARM64_LOGICAL_PAGE_SIZE);
      if (ctx->trampoline_slice != NULL)
      {
        data->redirect_code_size = 8;
        return TRUE;
      }
    }

    data->redirect_code_size = 16;

    ctx->trampoline_slice = gum_code_allocator_alloc_slice (self->allocator);
  }
"""


def find_sources(tree: Path):
    return sorted(tree.rglob("gum/backend-arm64/guminterceptor-arm64.c"))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("tree", type=Path)
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()

    files = find_sources(args.tree.resolve())
    if not files:
        print("✗ guminterceptor-arm64.c not found", file=sys.stderr)
        return 1

    changed = 0
    for path in files:
        text = path.read_text()
        if MARK in text:
            if args.check:
                print(f"✓ already patched: {path}")
            continue
        if OLD not in text:
            print(f"✗ prepare_trampoline block not found: {path}", file=sys.stderr)
            return 1
        if args.check:
            print(f"✗ not patched: {path}", file=sys.stderr)
            return 1
        path.write_text(text.replace(OLD, NEW, 1))
        changed += 1

    if args.check:
        print(f"检查完成: {len(files)} 个 guminterceptor-arm64.c")
    else:
        print(f"完成: {changed}/{len(files)} 个 guminterceptor-arm64.c 已改为优先 ADRP 跳板")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
