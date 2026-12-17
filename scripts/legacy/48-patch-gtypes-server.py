#!/usr/bin/env python3
"""server/agent 名字层补刀：等长替换 GType / log domain / 源码路径残串。

背景：gadget 侧已经由 46 处理过（那 11 条是参考仓 gadget/mods/gtypes.json 里
命中的部分）。server 与 agent 里还留着一批同类串，本脚本按批次处理：

    P4（GLib 面，低风险）
        gdbus                  x38/10   GLib 源文件名 + 日志域
        GDBusProxy             x8/2     GType 名
        GDBusProxyFlags        x4/1     GType 名（必须先于 GDBusProxy 替换）
        GLib-GObject           x4/1     log domain
        org_gtk_gdbus_general  x4/1     GVariant 接口名（跟随 gdbus 词根）
        base-agent-session.vala x2/1    __FILE__ 断言路径

    P5（路径面，需单独验 spawn）
        subprojects            x98/30   __FILE__ 断言路径
        bindings/gumjs/gumv8   x32/16   V8 后端源文件路径

替代规则是**逐字符保形**：字母换成同大小写的随机字母，数字换随机数字，
`/ - _ .` 原样保留。所以长度、大小写形态、路径分隔都完全不变，ELF 偏移、
重定位、字符串池布局一律不动；词根由 build-identity.json 的 seed 派生。

用法:
    python3 scripts/legacy/48-patch-gtypes-server.py out/scllqk-server out/scllqk-agent.so \
        --identity build-identity.json --map dist/gtypes-server.json --batch p4
    ... --check --batch p4     # 只验状态，不改
"""
from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import string
import sys

# (原文, 批次) —— 前缀/后缀固定的复合项单独说明
ENTRIES = [
    ("GDBusProxyFlags", "p4"),
    ("GDBusProxy", "p4"),
    ("GLib-GObject", "p4"),
    ("gdbus", "p4"),
    ("base-agent-session.vala", "p4"),
    ("bindings/gumjs/gumv8", "p5"),
    ("subprojects", "p5"),
]
COMPOSITES = [
    # 跟随 gdbus 词根：org_gtk_<gdbus>_general
    ("org_gtk_gdbus_general", "org_gtk_", "_general", "p4"),
]

LOWER = string.ascii_lowercase
UPPER = string.ascii_uppercase
DIGITS = string.digits


def shape_like(seed: str, key: str, old: str, taken: set[str], data: bytes) -> str:
    """按 old 的字符形态派生等长词（字母同大小写、数字仍数字、其余原样）。"""
    attempt = 0
    while True:
        h = hashlib.blake2b(f"{seed}|{key}|{attempt}".encode(), digest_size=64).hexdigest()
        out = []
        for i, ch in enumerate(old):
            n = int(h[(i * 2) % 128 : (i * 2) % 128 + 2], 16)
            if ch in LOWER:
                out.append(LOWER[n % 26])
            elif ch in UPPER:
                out.append(UPPER[n % 26])
            elif ch in DIGITS:
                out.append(DIGITS[n % 10])
            else:
                out.append(ch)
        token = "".join(out)
        # 首字符不能变成数字（避免与标识符/路径语义冲突）
        if token[0].isdigit():
            token = ("x" if old[0].islower() else "X") + token[1:]
        if token == old or token in taken or token.encode() in data:
            attempt += 1
            if attempt > 800:
                raise RuntimeError(f"派生词根失败: {key}")
            continue
        taken.add(token)
        return token


def build_plan(seed: str, batch: str, data: bytes, taken: set[str]) -> list[tuple[str, str]]:
    plan: list[tuple[str, str]] = []
    gdbus_token = None

    selected = [(o, b) for o, b in ENTRIES if b == batch]
    # 长串先替换：GDBusProxyFlags 必须先于 GDBusProxy
    for old, _ in sorted(selected, key=lambda x: -len(x[0])):
        new = shape_like(seed, old, old, taken, data)
        if old == "gdbus":
            gdbus_token = new
        plan.append((old, new))

    for old, pre, suf, b in COMPOSITES:
        if b != batch:
            continue
        if gdbus_token is None:
            gdbus_token = shape_like(seed, "gdbus", "gdbus", taken, data)
        plan.append((old, pre + gdbus_token + suf))
    return plan


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("files", nargs="+", type=pathlib.Path)
    ap.add_argument("--identity", type=pathlib.Path, default=pathlib.Path("build-identity.json"))
    ap.add_argument("--map", type=pathlib.Path, default=pathlib.Path("gtypes-server.json"))
    ap.add_argument("--batch", choices=["p4", "p5"], required=True)
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()

    seed = json.loads(args.identity.read_text())["seed"]

    # 映射表一旦存在就复用：否则第二次跑会为了躲开"已经写进二进制的旧词"
    # 重新派生出另一套词根，既不幂等、也会让 --check 对着错的表验。
    if args.map.exists():
        plan = list(json.loads(args.map.read_text()).items())
    elif args.check:
        print(f"✗ --check 需要既有映射表 {args.map}", file=sys.stderr)
        return 1
    else:
        plan = None

    failed = False
    for path in args.files:
        data = path.read_bytes()
        original_size = len(data)

        if plan is None:
            taken: set[str] = set()
            plan_local = build_plan(seed, args.batch, data, taken)
            plan = plan_local
            args.map.parent.mkdir(parents=True, exist_ok=True)
            args.map.write_text(json.dumps(dict(plan), indent=2) + "\n")
            print(f"词根映射写入 {args.map}")
        else:
            plan_local = plan

        print(f"== {path} ({original_size} B)")
        for old, new in plan_local:
            assert len(old) == len(new), (old, new)
            old_b, new_b = old.encode(), new.encode()
            before, after = data.count(old_b), data.count(new_b)

            if args.check:
                ok = after > 0 and before == 0
                print(f"  [{'OK' if ok else 'BAD'}] {old:24s} old={before:3d} new={after:3d}")
                failed |= not ok
                continue

            if before == 0 and after > 0:
                print(f"  [skip] {old:24s} 已替换")
                continue
            if before == 0:
                print(f"  [warn] {old:24s} 未命中")
                continue
            data = data.replace(old_b, new_b)
            print(f"  [ok]   {old:24s} -> {new} x{before}")

        if args.check:
            continue

        if len(data) != original_size:
            print(f"✗ {path} 等长约束被破坏", file=sys.stderr)
            return 1
        path.write_bytes(data)
        leftover = [(o, data.count(o.encode())) for o, _ in plan_local if data.count(o.encode())]
        if leftover:
            print(f"✗ {path} 仍有残留: {leftover}", file=sys.stderr)
            return 1

    if args.check:
        if failed:
            print("✗ gtypes 状态不符合预期", file=sys.stderr)
            return 1
        print("gtypes 检查通过")
        return 0

    print("server/agent gtypes 补刀完成，旧串全部归零（等长）")
    return 0


if __name__ == "__main__":
    sys.exit(main())
