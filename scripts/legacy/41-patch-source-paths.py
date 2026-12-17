#!/usr/bin/env python3
"""P3 名字层：只改 `__FILE__` 类源码路径里的 `subprojects/frida-`。

这些串是 Vala/C 的 `__FILE__` 断言路径（形如
`../subprojects/frida-core/lib/base/session.vala`），只出现在
`g_assertion_message` / 日志里，**不参与任何资源查找或路径拼接**：

- 全库 98 处 `frida-core|frida-gum` 命中，100% 落在带扩展名的断言路径里；
- 单独成串的 `frida-ctrl` / `frida-context` / `frida-portal` 不在本脚本范围
  （前者可能是线程名/GQuark，后两者是文案），保持原样。

替换是**等长**的：`frida-` 6 字节 -> `<词根前5位>-` 6 字节，字符串池偏移不变。

用法：
    python3 scripts/legacy/40-patch-source-paths.py out/scllqk-server out/scllqk-agent.so \\
        --identity build-identity.json [--check]
"""
import argparse
import json
import pathlib
import re
import sys

PATH_RE = re.compile(rb'(?:\./|\.\./)*subprojects/frida-[^\x00]*\.(?:vala|c|cpp|h|cc|rs|js)\x00')


def derive_word(identity_path: str) -> bytes:
    roots = json.loads(pathlib.Path(identity_path).read_text(encoding="utf-8")).get("roots") or {}
    label = (roots.get("label") or "").strip()
    if len(label) < 5:
        sys.exit("✗ identity 词根太短，无法做 6 字节等长替换")
    return label[:5].lower().encode() + b"-"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("binaries", nargs="+")
    ap.add_argument("--identity", required=True)
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()

    new = derive_word(args.identity)
    print(f"frida-  ->  {new.decode()}")

    for path in args.binaries:
        p = pathlib.Path(path)
        if not p.is_file():
            print(f"✗ 不存在: {p}")
            return 1
        blob = p.read_bytes()
        out = bytearray(blob)
        total = 0
        replaced = 0   # 出现次数（嵌套路径 subprojects/frida-core/subprojects/frida-gum 一条串里有两个）
        outside_before = blob.count(b"frida-")

        for m in PATH_RE.finditer(blob):
            s, e = m.span()
            n = blob[s:e].count(b"frida-")
            if n == 0:
                continue
            out[s:e] = blob[s:e].replace(b"frida-", new)
            total += 1
            replaced += n

        patched = bytes(out)
        outside_after = patched.count(b"frida-")
        in_paths_after = sum(1 for m in PATH_RE.finditer(patched) if b"frida-" in m.group(0))
        print(f"  {p.name}: 改了 {total} 条路径（{replaced} 处）；frida- 总数 {outside_before} -> {outside_after}"
              f"（其余 {outside_after} 处为非路径串，保持原样）")

        if total == 0:
            print(f"  {p.name}: 已是目标状态，跳过")
            continue
        if in_paths_after:
            print(f"✗ {p.name}: 仍有 {in_paths_after} 条路径含 frida-")
            return 1
        if outside_before - outside_after != replaced:
            print(f"✗ {p.name}: 期望减少 {replaced}，实际减少 {outside_before - outside_after}")
            return 1

        if args.check:
            print(f"  {p.name}: check 模式，未写入")
        else:
            p.write_bytes(patched)
            print(f"  {p.name}: 已写入")

    return 0


if __name__ == "__main__":
    sys.exit(main())
