#!/usr/bin/env python3
"""P6/A 档：零风险杂项字符串（构建路径 / 断言文案 / sourceURL / 临时目录 / 纯文案）。

这些串不碰任何 wire 协议、GType 查找键或 CModule 符号，纯字符串池内容，
等长替换后行为不变：

    /frida/frida/              构建机路径（gettext locale 目录），**保留不动**：
                               TCC CModule 运行时也引用该前缀下的 lib/tcc
    frida_context              断言文案 "frida_context != null"，3 处
    _frida_worker_runtime.js   script sourceURL，2 处
    _on_frida_thread           `frida_<label>_schedule_on_frida_thread` 的后半段，1 处
    re.frida.server            D-Bus 临时目录名（stock 客户端 0 命中），1 处
    frida-portal 错误文案      2 条纯文案，各 2 份（server/agent）
    linjector                  仅 __FILE__ 断言路径里的源文件名，1 处

⚠️ 不动 NUL 包围的 `/frida/`：它是 `gum_tcc_cmodule_load_header()` 的
CModule 头文件查找前缀，不是构建路径。2026-11-30 实测单独替换这一项会让
所有 CModule `#include` 报 include file not found，Java bridge 起不来。
⚠️ 不动 `-isystem /frida -isystem /frida/capstone`：TCC CModule 运行时用它
定位内置头文件（stdarg.h/stdbool.h 等），替换同样会让 CModule 编译失败。

`frida` 这 5 个字母逐字符换成同形词根（全小写），长度与分隔符不变。
`linjector` 用 9 字词根，保持 9 字节。
不动的：`re.frida.*`（协议）、`/re/frida/*`（D-Bus 对象路径）、`Frida.*`（JS API）、
`frida_<label>_*` Vala 断言名（98 条，可能被 GType 按名查找）、`gum_*`（CModule dlsym）。

用法:
    python3 scripts/legacy/49-patch-misc-strings.py out/scllqk-server out/scllqk-agent.so \\
        --identity build-identity.json --map dist/gtypes-p6.json
    ... --check
"""
from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import string
import sys

LOWER = string.ascii_lowercase

# (标签, 旧串, 新串模板, 词根长度；{w}=词根，{socket}=identity.roots.socket)
PATTERNS = [
    ("context-assert", "frida_context", "{w}_context", 5),
    ("worker-runtime", "_frida_worker_runtime.js", "_{w}_worker_runtime.js", 5),
    ("schedule-thread", "_on_frida_thread", "_on_{w}_thread", 5),
    # A 档：临时目录名。stock 16.5.7 客户端 strings 里 re.frida.server = 0。
    ("dbus-dir", "re.frida.server", "re.{socket}.server", None),
    # A 档：仅错误文案，不是查找键；保持 "-portal" 结构不变。
    ("portal-unload", "Unload is not allowed with frida-portal",
     "Unload is not allowed with {w}-portal", 5),
    ("portal-migrate", "Session migration is not supported with frida-portal",
     "Session migration is not supported with {w}-portal", 5),
    # A 档：__FILE__ 路径里的源文件名；只改 9 字节标识符。
    ("linjector-file", "linjector", "{w}", 9),
    # ❌ 不要再加 "-isystem /frida -isystem /frida/capstone"：
    # 这不是纯构建参数，TCC CModule 运行时用它定位内置头文件
    # （stdarg.h/stdbool.h 等）。2026-11-30 实测：替换成随机路径后，
    # 所有 CModule #include 报 include file not found，Java bridge 起不来。
    # ❌ 不要再加 "\x00/frida/\x00"：这不是纯构建路径，而是
    # gum_tcc_cmodule_load_header() 的 CModule 头文件查找前缀
    # （gumcmodule.c: if (g_str_has_prefix (name, "/frida/")) name += 7）。
    # 2026-11-30 实测：单独替换这一项，CModule 的
    # `#include <gum/gumdefs.h>` 全部报 include file not found，
    # Java bridge 初始化失败，spawn/attach 直接不可用。
]


def derive_word(seed: str, key: str, data: bytes, n: int, taken: set[str]) -> str:
    attempt = 0
    while True:
        h = hashlib.blake2b(f"{seed}|p6|{key}|{attempt}".encode(), digest_size=16).hexdigest()
        w = "".join(LOWER[int(h[i * 2 : i * 2 + 2], 16) % 26] for i in range(n))
        if w not in ("flida", "fr1da") and w not in taken and w.encode() not in data:
            return w
        attempt += 1
        if attempt > 500:
            raise RuntimeError(f"派生词根失败: {key}")


def build_new(seed: str, key: str, tpl: str, n: int, data: bytes,
              taken: set[str], socket_root: str) -> str:
    if "{socket}" in tpl:
        if len(socket_root) != 5:
            raise SystemExit(f"✗ identity.roots.socket 必须是 5 字符，实际 {socket_root!r}")
        w = socket_root
        taken.add(w)
    else:
        w = derive_word(seed, key, data, n or 5, taken)
        taken.add(w)
    return tpl.format(w=w, socket=socket_root)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("files", nargs="+", type=pathlib.Path)
    ap.add_argument("--identity", type=pathlib.Path, default=pathlib.Path("build-identity.json"))
    ap.add_argument("--map", type=pathlib.Path, default=pathlib.Path("gtypes-p6.json"))
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()

    ident = json.loads(args.identity.read_text())
    seed = ident["seed"]
    socket_root = (ident.get("roots") or {}).get("socket") or ""
    if not socket_root:
        raise SystemExit("✗ identity 缺少 roots.socket")

    if args.map.exists():
        plan = json.loads(args.map.read_text())
    elif args.check:
        print(f"✗ --check 需要既有映射表 {args.map}", file=sys.stderr)
        return 1
    else:
        plan = {}

    # 新构建或旧 map：补齐缺失项；--check 时缺项直接失败。
    derived = False
    for key, _old, _tpl, _n in PATTERNS:
        if key not in plan:
            if args.check:
                print(f"✗ 映射表缺少新项 {key}（请先正常跑一次）", file=sys.stderr)
                return 1
            derived = True

    if derived:
        # 用第一份产物的字节做「新词不得预先存在」校验。
        sample = args.files[0].read_bytes()
        taken: set[str] = set()
        for key, _old, tpl, n in PATTERNS:
            if key not in plan:
                plan[key] = build_new(seed, key, tpl, n, sample, taken, socket_root)
        args.map.parent.mkdir(parents=True, exist_ok=True)
        args.map.write_text(json.dumps(plan, indent=2) + "\n")
        print(f"词根映射写入 {args.map}")

    pairs = [(old, plan[key]) for key, old, _tpl, _n in PATTERNS]

    failed = False
    for path in args.files:
        data = path.read_bytes()
        size = len(data)

        print(f"== {path} ({size} B)")
        for old, new in pairs:
            assert len(old) == len(new), (old, new)
            ob, nb = old.encode(), new.encode()
            before, after = data.count(ob), data.count(nb)
            if args.check:
                # 只要求旧串归零；某些串只存在于 server（例如 schedule_on_*），
                # 在 agent 里 absent 不是错误。新词是否落地由 CI 侧跨文件断言。
                ok = before == 0
                print(f"  [{'OK' if ok else 'BAD'}] {old:42s} old={before} new={after}")
                failed |= not ok
                continue
            if before == 0 and after > 0:
                print(f"  [skip] {old:42s} 已替换")
                continue
            if before == 0:
                print(f"  [warn] {old:42s} 未命中")
                continue
            data = data.replace(ob, nb)
            print(f"  [ok]   {old:42s} -> {new} x{before}")

        if args.check:
            continue
        if len(data) != size:
            print(f"✗ {path} 等长约束被破坏", file=sys.stderr)
            return 1
        path.write_bytes(data)

    if args.check:
        if failed:
            print("✗ P6 字符串状态不符合预期", file=sys.stderr)
            return 1
        print("P6 检查通过")
        return 0

    print("P6 杂项字符串替换完成（等长）")
    return 0


if __name__ == "__main__":
    sys.exit(main())
