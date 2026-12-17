#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""产物级等长补刀第一刀：gmain/gdbus 线程名（GLib 预编译库内串，源码改不到）+ HTTP 头前缀。

铁律：
- 只替换独立串，绝不碰符号名（DT_GNU_HASH 不重算，dlsym 永远失败）
- 等长替换，脚本内置 assert；非等长会撑破 ELF（v4 血泪：dynsym 全空）
- gmain/gdbus 必须词边界匹配，否则误伤 gdbus_* / gmain_* 符号
- ★ 2026-10：替换目标来自 identity.json（每层独立随机词根），
  不再固定用 "scllq" —— 固定词根会让"一处样本泄露 → 全盘失效"

用法: python3 scripts/legacy/31-patch-strings.py --identity build-identity.json <产物...>
"""
import argparse
import json
import re
import shutil

ap = argparse.ArgumentParser()
ap.add_argument("--identity", required=True, help="identity.json（36-identity-config.py 产出）")
ap.add_argument("files", nargs="+", help="产物文件")
args = ap.parse_args()

IDENT = json.loads(open(args.identity, encoding="utf-8").read())
ROOTS = IDENT["roots"]
REPS = IDENT["artifact_reps"]

# (old, new, 是否词边界)  全部等长
# ⚠️ new 为空串 = 该项已在**源码级**处理（10-source-mod.py 第 4 组），
#    产物级无需再替换 —— 但仍要断言"原串在产物里确实为 0"（零残留校验）。
PAIRS = [
    (b"gmain", ROOTS["gmain"].encode(), True),   # GLib main loop 线程名
    (b"gdbus", ROOTS["gdbus"].encode(), True),   # GLib gio worker 线程名
    (b"Frida/", REPS["Frida/"].encode() if REPS.get("Frida/") else b"", False),
]


def patch(path):
    data = open(path, "rb").read()
    orig_len = len(data)
    for old, new, word_boundary in PAIRS:
        if not new:
            # 源码级已处理：断言原串在产物里为 0（零残留）
            n = data.count(old)
            if n:
                raise SystemExit(
                    f"[FAIL] {path}: 源码级应已消除 {old.decode()}，但产物里还有 {n} 处"
                    f" —— 10-source-mod.py 第 4 组没覆盖到")
            print(f"  {old.decode():10s} -> (源码级已处理, 0 命中 ✓)")
            continue
        assert len(old) == len(new), f"NON-EQUAL: {old} {len(old)} vs {new} {len(new)}"
        if word_boundary:
            pat = rb"(?<![A-Za-z0-9_])" + re.escape(old) + rb"(?![A-Za-z0-9_])"
            data, n = re.subn(pat, new, data)
        else:
            n = data.count(old)
            data = data.replace(old, new)
        print(f"  {old.decode():10s} -> {new.decode():10s} x{n}")
    assert len(data) == orig_len, f"LENGTH CHANGED: {orig_len} -> {len(data)}"
    tmp = path + ".patched"
    open(tmp, "wb").write(data)
    shutil.move(tmp, path)
    print(f"done: {path} ({orig_len} bytes, 等长校验通过)")


if __name__ == "__main__":
    for f in args.files:
        print(f"== {f}")
        patch(f)
