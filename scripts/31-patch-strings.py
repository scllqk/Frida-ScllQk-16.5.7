#!/usr/bin/env python3
"""产物级等长补刀第一刀：gmain/gdbus 线程名（GLib 预编译库内串，源码改不到）+ Frida/ HTTP 头。

铁律：
- 只替换独立串，绝不碰符号名（DT_GNU_HASH 不重算，dlsym 永远失败）
- 等长替换，脚本内置 assert；非等长会撑破 ELF（v4 血泪：dynsym 全空）
- gmain/gdbus 必须词边界匹配，否则误伤 gdbus_* / gmain_* 符号

用法: python3 scripts/31-patch-strings.py <产物...>   # 就地修改
"""
import re
import shutil
import sys

REPS = [
    # (old, new, 是否词边界)  全部 5=5 / 6=6 等长
    (b"gmain", b"scllq", True),   # GLib main loop 线程名
    (b"gdbus", b"scllq", True),   # GLib gio worker 线程名
    (b"Frida/", b"Scllq/", False),  # HTTP User-Agent/Server 头（6=6；Scllqk/ 是 7 字节会炸！）
]


def patch(path):
    data = open(path, "rb").read()
    orig_len = len(data)
    for old, new, word_boundary in REPS:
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
    for f in sys.argv[1:]:
        print(f"== {f}")
        patch(f)
