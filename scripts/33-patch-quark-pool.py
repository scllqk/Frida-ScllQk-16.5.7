#!/usr/bin/env python3
"""产物级补刀第三组（全部 2026-08 真机单项 A/B 验证过）：

1. GError 域 frida-error-quark / gum-error-quark —— 等长随机（quark 进程内一致即安全）
2. pool- 线程池前缀（GLib 库内格式串，源码改不到）pool-%s→wrkr-%s / pool-spawner→wrkr-spawner
3. /frida- abstract socket 独立串 → /scllq-（仅 server；server 全文件替换连带清理内嵌 helper）

用法: python3 scripts/33-patch-quark-pool.py <产物...>
黑名单（绝不能加，实测崩）: frida:. / frida-portal / frida-buffer / frida-ctrl / frida_file
  详见 docs/05-wire-boundary.md
"""
import re
import sys

RANDOM_SEED = 20260807


def rnd_equal(data: bytes, old: bytes, used: set) -> bytes:
    import random
    rng = random.Random(RANDOM_SEED)
    for _ in range(500):
        cand = bytes(rng.choice(b"qzxvjwkhmbp") for _ in range(len(old)))
        if cand != old and cand not in used and data.count(cand) == 0:
            return cand
    raise SystemExit(f"无法为 {old} 生成无冲突随机串")


def patch(path, is_server):
    data = open(path, "rb").read()
    orig_len = len(data)
    used = set()

    # 1. GError 域（等长随机）
    for old in [b"frida-error-quark", b"gum-error-quark", b"frida-selinux-error-quark"]:
        n = data.count(old)
        if n:
            new = rnd_equal(data, old, used)
            used.add(new)
            data = data.replace(old, new)
            print(f"  quark {old.decode():28s} -> {new.decode()} x{n}")

    # 2. pool- 前缀（等长 5=5 / 12=12）
    for old, new in [(b"pool-%s", b"wrkr-%s"), (b"pool-spawner", b"wrkr-spawner")]:
        assert len(old) == len(new)
        n = data.count(old)
        if n:
            data = data.replace(old, new)
            print(f"  pool {old.decode():16s} -> {new.decode():14s} x{n}")

    # 3. /frida- 独立串（仅 server；必须边界正则，全量 replace 会命中 108 处编译路径）
    if is_server:
        data, n = re.subn(rb"(?<![A-Za-z0-9_])/frida-(?![A-Za-z0-9_])", b"/scllq-", data)
        print(f"  sock /frida- -> /scllq- x{n}")

    assert len(data) == orig_len, "LENGTH CHANGED"
    open(path, "wb").write(data)
    print(f"done: {path} ({orig_len} bytes)")


if __name__ == "__main__":
    for f in sys.argv[1:]:
        is_server = "server" in f
        print(f"== {f}")
        patch(f, is_server)
