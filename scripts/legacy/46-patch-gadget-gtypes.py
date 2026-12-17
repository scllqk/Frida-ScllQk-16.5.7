#!/usr/bin/env python3
"""Gadget-only 名字层补刀（第二轮）：等长替换 GType / log domain / 路径残串。

移植自 scllqk/zygisk-gadget-scllqk 的 gadget/mods/gtypes.json（35 条）里
我们产物仍然命中的那一部分。替换全部等长，所以 ELF 偏移、重定位表、
字符串池布局都不变；词根由 build-identity.json 的 seed 派生，每次构建不同。

命中的 11 条（在 P3 gadget 产物上的实测值）：
    subprojects              x27   __FILE__ 断言路径
    bindings/gumjs/gumv8     x16   构建期路径
    gdbus                    x10   GLib 内部串（长键先替换，避免吃掉 GDBusProxy）
    GDBusProxy                x2   GType 名
    frida_gadget              x2   静态符号前缀
    GDBusProxyFlags           x1
    GLib-GObject              x1   log domain
    base-agent-session.vala   x1
    gadget.vala               x1
    lib/gadget                x1
    org_gtk_gdbus_general     x1   GVariant 接口名（跟随 gdbus 词根）

用法:
    python3 scripts/legacy/46-patch-gadget-gtypes.py out/scllqk-gadget.so \
        --identity build-identity.json
    ... --check        # 只验状态，不改
"""
from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import string
import sys

ALPHABET = string.ascii_letters + string.digits

# (原文, 长度) —— 长度即原文长度，等长替换的硬约束
PLAIN_ENTRIES = [
    ("base-agent-session.vala", 23),
    ("bindings/gumjs/gumv8", 20),
    ("GDBusProxyFlags", 15),
    ("GDBusProxy", 10),
    ("GLib-GObject", 12),
    ("frida_gadget", 12),
    ("subprojects", 11),
    ("gadget.vala", 11),
    ("lib/gadget", 10),
    ("gdbus", 5),
]

# 需要跟随 gdbus 词根的复合项：org_gtk_<gdbus>_general
GDBUS_COMPOSITE = ("org_gtk_gdbus_general", "org_gtk_", "_general")


def derive(seed: str, key: str, length: int, data: bytes, taken: set[str]) -> str:
    """从 seed 派生一个定长、未在 data 里出现过的词根。"""
    attempt = 0
    while True:
        h = hashlib.blake2b(
            f"{seed}|{key}|{attempt}".encode(), digest_size=64
        ).hexdigest()
        token = "".join(ALPHABET[int(h[i * 2 : i * 2 + 2], 16) % len(ALPHABET)]
                        for i in range(length))
        clash = token in taken or token.encode() in data or not token[0].isalpha()
        if not clash:
            taken.add(token)
            return token
        attempt += 1
        if attempt > 500:
            raise RuntimeError(f"派生词根失败: {key}")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("so", type=pathlib.Path)
    ap.add_argument("--identity", type=pathlib.Path, default=pathlib.Path("build-identity.json"))
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--map", type=pathlib.Path, default=pathlib.Path("gadget-gtypes.json"),
                    help="词根映射表（首次生成，--check 时复用，保证可复现）")
    args = ap.parse_args()

    seed = json.loads(args.identity.read_text())["seed"]
    data = args.so.read_bytes()
    original_size = len(data)

    # 映射表存在即复用（同 48）：重新派生会躲开已写入的旧词，导致不幂等
    if args.map.exists():
        mapping = json.loads(args.map.read_text())
        plan = list(mapping.items())
    else:
        taken: set[str] = set()
        for v in json.loads(args.map.read_text()).values() if args.map.exists() else []:
            taken.add(v)
        gdbus_token = derive(seed, "gdbus", 5, data, taken)
        plan = []
        for old, length in sorted(PLAIN_ENTRIES, key=lambda x: -len(x[0])):
            new = gdbus_token if old == "gdbus" else derive(seed, old, length, data, taken)
            plan.append((old, new))
        comp_old, comp_pre, comp_suf = GDBUS_COMPOSITE
        plan.append((comp_old, f"{comp_pre}{gdbus_token}{comp_suf}"))
        if not args.check:
            args.map.write_text(json.dumps(dict(plan), indent=2) + "\n")
            print(f"词根映射写入 {args.map}")

    failed = False
    for old, new in plan:
        assert len(old) == len(new), (old, new)
        old_b, new_b = old.encode(), new.encode()
        before, after = data.count(old_b), data.count(new_b)

        if args.check:
            ok = after > 0 and before == 0
            print(f"  [{'OK' if ok else 'BAD'}] {old:24s} -> {new:20s} old={before} new={after}")
            failed |= not ok
            continue

        if before == 0 and after > 0:
            print(f"  [skip] {old:24s} -> {new:20s} 已替换")
            continue
        if before == 0:
            print(f"  [warn] {old:24s} 未命中（产物里没有）")
            continue
        data = data.replace(old_b, new_b)
        print(f"  [ok] {old:24s} -> {new:20s} x{before}")

    if args.check:
        if failed:
            print("✗ gadget gtypes 状态不符合预期", file=sys.stderr)
            return 1
        print("gadget gtypes 检查通过")
        return 0

    if len(data) != original_size:
        print("✗ 等长约束被破坏（文件大小变化）", file=sys.stderr)
        return 1
    args.so.write_bytes(data)
    print(f"patched {args.so} ({original_size} bytes，等长)")

    # 复查：所有旧串必须为 0
    leftover = [(o, data.count(o.encode())) for o, _ in plan if data.count(o.encode())]
    if leftover:
        print(f"✗ 仍有残留: {leftover}", file=sys.stderr)
        return 1
    print("gadget gtypes 补刀完成，旧串全部归零")
    return 0


if __name__ == "__main__":
    sys.exit(main())
