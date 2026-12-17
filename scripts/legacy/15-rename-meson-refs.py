#!/usr/bin/env python3
"""meson.build 引用的 scllqk-* 磁盘文件名对齐（10-source-mod.py 第 10 组的兜底校验）。

10-source-mod.py 只改了已知目录的文件名；本脚本全树扫 meson.build 里引用的
scllqk-*.{vala,c,h,m,resources,symbols,version,def}，把磁盘上仍叫 frida-* 的改名。
（valac 生成头 scllqk-agent.h / scllqk-gadget.h 磁盘本来就没有，天然跳过。）

用法: python3 scripts/legacy/15-rename-meson-refs.py src/frida-mod [--dry-run]
"""
import os
import re
import sys


def main():
    tree = sys.argv[1] if len(sys.argv) > 1 else "."
    core = os.path.join(tree, "subprojects", "frida-core")
    dry_run = "--dry-run" in sys.argv
    pat = re.compile(r"scllqk-[a-z0-9-]*\.(?:vala|c|h|m|resources|symbols|version|def)")

    refs = set()
    for root, dirs, files in os.walk(core):
        if any(x in root for x in ("/build", "/.git", "/deps", "/releng")):
            continue
        for fn in files:
            if fn == "meson.build":
                p = os.path.join(root, fn)
                try:
                    content = open(p, encoding="utf-8", errors="ignore").read()
                except Exception:
                    continue
                for m in pat.findall(content):
                    refs.add(m)

    print(f"meson.build 引用 scllqk-* 文件名: {len(refs)}")
    moved = 0
    for r in sorted(refs):
        old_name = "frida" + r[len("scllqk"):]
        for root, dirs, files in os.walk(core):
            if any(x in root for x in ("/build", "/.git", "/deps")):
                continue
            if old_name in files:
                f = os.path.join(root, old_name)
                target = os.path.join(os.path.dirname(f), r)
                if not os.path.exists(target):
                    if dry_run:
                        print(f"  [dry-run] mv {old_name} -> {r}")
                    else:
                        os.rename(f, target)
                        print(f"  mv {old_name} -> {r}")
                    moved += 1
    print(f"共 {'将改名' if dry_run else '改名'} {moved} 个文件")


if __name__ == "__main__":
    main()
