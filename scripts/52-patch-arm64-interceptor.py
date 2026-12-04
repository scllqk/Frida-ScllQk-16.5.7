#!/usr/bin/env python3
"""Avoid Frida's 16-byte same-page literal redirect on arm64.

Frida's arm64 Interceptor uses this 16-byte redirect when the target is not
within ADRP range:

  ldr x16, [pc, #8]
  br  x16
  .dword trampoline

Under KPM text-shadow the shadow page is execute-only.  The literal load is a
data read from the same page, so it faults to the original page, then the next
instruction fetch faults back to the shadow page: a livelock.  Android 14
Settings/Calculator show millions of read/exec faults and eventually SIGBUS.

Replace that form with four ALU/branch instructions (also exactly 16 bytes):

  movz xN, #bits[15:0]
  movk xN, #bits[31:16], lsl #16
  movk xN, #bits[47:32], lsl #32
  br   xN

No literal load means execution never reads the protected page as data.

The Java bridge path is handled separately in scripts/50 (Memory.patchCode
rewrites the same pattern before passing it to Frida).  This script covers the
native Interceptor path in frida-gum.
"""
import argparse
import sys
from pathlib import Path

MARK = "scllqk: no same-page literal redirect"
OLD = """      case 16:
        gum_arm64_writer_put_ldr_reg_address (aw, data->scratch_reg, on_enter);
        gum_arm64_writer_put_br_reg (aw, data->scratch_reg);
        break;
"""
NEW = """      case 16:
        /* scllqk: no same-page literal redirect
         * ldr literal on a KPM shadow page livelocks: read faults to the
         * original page, then instruction fetch faults back to shadow.
         * Four ALU/branch instructions are also exactly 16 bytes. */
        {
          guint64 target = (guint64) on_enter;
          guint32 reg = (guint32) data->scratch_reg;
          gum_arm64_writer_put_instruction (aw,
              0xd2800000U | (((guint32) (target & 0xffffU)) << 5) | reg);
          gum_arm64_writer_put_instruction (aw,
              0xf2a00000U | (((guint32) ((target >> 16) & 0xffffU)) << 5) | reg);
          gum_arm64_writer_put_instruction (aw,
              0xf2c00000U | (((guint32) ((target >> 32) & 0xffffU)) << 5) | reg);
          gum_arm64_writer_put_br_reg_no_auth (aw, data->scratch_reg);
        }
        break;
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
            print(f"✗ 16-byte redirect block not found: {path}", file=sys.stderr)
            return 1
        if args.check:
            print(f"✗ not patched: {path}", file=sys.stderr)
            return 1
        path.write_text(text.replace(OLD, NEW, 1))
        changed += 1

    if args.check:
        print(f"检查完成: {len(files)} 个 guminterceptor-arm64.c")
    else:
        print(f"完成: {changed}/{len(files)} 个 guminterceptor-arm64.c 已改写 16-byte redirect")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
