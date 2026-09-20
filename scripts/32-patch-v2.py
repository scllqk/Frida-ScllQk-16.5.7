#!/usr/bin/env python3
"""产物级补刀 v2：JS 模块 ID + GObject 类型名随机化（2026-08 真机验证版）。

用户硬性要求（三连拒，见 docs/07-obfuscation-rules.md）：
  ❌ leetspeak（fr1da）—— 归一化即可识别
  ❌ 倒序（tnegA.adirF）—— 反转即还原
  ❌ 常见词（cache）—— 与产物高频词撞名，真机枚举直接崩
  ✅ 随机字母表 qzxvjwkhmbp（排除 f/r/i/d/a 杜绝 frida 近似）+ 固定 seed 可复现
     + 三重校验（≠原文 / 互不相同 / 原产物 0 冲突）

用法: python3 scripts/32-patch-v2.py <产物...>   # 就地修改，先自动备份 .bak
铁律: 不碰 re.frida.* 接口名（协议）、不碰符号名、不碰 GDBusProxy（GLib 公共类型）、
      不碰独立 "frida" 词（误伤接口名风险）
"""
import re
import shutil
import random
import sys

# GObject 类型名：首字母大写（避免误伤 JS 全局 Frida._loadJava 等下划线属性）
TYPE_NAME_RE = re.compile(rb"Frida\.[A-Z][A-Za-z0-9_]{1,40}")
CHARSET = b"qzxvjwkhmbp"  # 排除 f/r/i/d/a

EQUAL_REPS = [
    # browserify 模块 ID / sourcemap 路径（等长 5→5）
    (b"frida/node_modules/", b"wzzbq/node_modules/"),
    (b"frida/runtime/",      b"wzzbq/runtime/"),
    (b"frida.js",            b"wzzbq.js"),
    (b"frida-swift-bridge",  b"wzzbq-swift-bridge"),
    (b"frida-objc-bridge",   b"wzzbq-objc-bridge"),
    (b"frida-java-bridge",   b"wzzbq-java-bridge"),
    # ⚠️ 不要加 frida/node_ → scllqk/node_：11→12 非等长，撑破 ELF（v3 实测）
]


def build_type_mapping(names, data):
    rng = random.Random(20260807)
    mapping, used = {}, set()
    for name in names:
        n = len(name)
        for _ in range(500):
            cand = bytes(rng.choice(CHARSET) for _ in range(n))
            if cand != name and cand not in used and data.count(cand) == 0:
                mapping[name] = cand
                used.add(cand)
                break
        else:
            raise SystemExit(f"无法为 {name} 生成无冲突随机串")
    return mapping


def patch(path):
    data = open(path, "rb").read()
    orig_len = len(data)
    for old, new in EQUAL_REPS:
        assert len(old) == len(new), f"NON-EQUAL: {old}"
        n = data.count(old)
        if n:
            data = data.replace(old, new)
            print(f"  eq   {old.decode():28s} x{n}")
    names = sorted(set(TYPE_NAME_RE.findall(data)))
    mapping = build_type_mapping(names, data)
    total = 0
    for name, cand in mapping.items():
        n = data.count(name)
        if n:
            data = data.replace(name, cand)
            total += n
    print(f"  rnd  Frida.* 类型名: {len(names)} 个, {total} 处")
    assert len(data) == orig_len, f"LENGTH CHANGED: {orig_len} -> {len(data)}"
    open(path, "wb").write(data)
    print(f"done: {path} ({orig_len} bytes, 等长校验通过)")


if __name__ == "__main__":
    for f in sys.argv[1:]:
        shutil.copy2(f, f + ".bak")
        print(f"== {f} (备份 {f}.bak)")
        patch(f)
