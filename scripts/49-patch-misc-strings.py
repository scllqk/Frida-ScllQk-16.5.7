#!/usr/bin/env python3
"""P6：零风险杂项字符串（构建路径 / 断言文案 / sourceURL）。

这四条不碰任何协议、GType、符号名，纯字符串池内容，等长替换后行为不变：

    /frida/frida/              构建机路径（gettext locale 目录），服务器产物里 10 处
    frida_context              断言文案 "frida_context != null"，3 处
    _frida_worker_runtime.js   script sourceURL，2 处
    _on_frida_thread           `frida_<label>_schedule_on_frida_thread` 的后半段，1 处

`frida` 这 5 个字母逐字符换成同形词根（全小写），长度与分隔符不变。
不动的：`re.frida.*`（协议）、`/re/frida/*`（D-Bus 对象路径）、`Frida.*`（JS API）、
`frida_<label>_*` Vala 断言名（98 条，可能被 GType 按名查找）、`gum_*`（CModule dlsym）。

用法:
    python3 scripts/49-patch-misc-strings.py out/scllqk-server out/scllqk-agent.so \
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

# (标签, 旧串, 新串模板；{w} 会被替换成 5 字词根)
PATTERNS = [
    ("build-path", "/frida/frida/", "/{w}/{w}/"),
    ("context-assert", "frida_context", "{w}_context"),
    ("worker-runtime", "_frida_worker_runtime.js", "_{w}_worker_runtime.js"),
    ("schedule-thread", "_on_frida_thread", "_on_{w}_thread"),
]


def derive_word(seed: str, key: str, data: bytes) -> str:
    attempt = 0
    while True:
        h = hashlib.blake2b(f"{seed}|p6|{key}|{attempt}".encode(), digest_size=16).hexdigest()
        w = "".join(LOWER[int(h[i * 2 : i * 2 + 2], 16) % 26] for i in range(5))
        if w not in ("flida", "fr1da") and w.encode() not in data:
            return w
        attempt += 1
        if attempt > 500:
            raise RuntimeError(f"派生词根失败: {key}")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("files", nargs="+", type=pathlib.Path)
    ap.add_argument("--identity", type=pathlib.Path, default=pathlib.Path("build-identity.json"))
    ap.add_argument("--map", type=pathlib.Path, default=pathlib.Path("gtypes-p6.json"))
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()

    seed = json.loads(args.identity.read_text())["seed"]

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
        size = len(data)

        if plan is None:
            taken: set[str] = set()
            pairs = []
            for key, old, tpl in PATTERNS:
                w = derive_word(seed, key, data)
                taken.add(w)
                pairs.append((old, tpl.format(w=w)))
            plan = pairs
            args.map.parent.mkdir(parents=True, exist_ok=True)
            args.map.write_text(json.dumps(dict(plan), indent=2) + "\n")
            print(f"词根映射写入 {args.map}")
        else:
            pairs = plan

        print(f"== {path} ({size} B)")
        for old, new in pairs:
            assert len(old) == len(new), (old, new)
            ob, nb = old.encode(), new.encode()
            before, after = data.count(ob), data.count(nb)
            if args.check:
                # 只要求旧串归零；某些串只存在于 server（例如 schedule_on_*），
                # 在 agent 里 absent 不是错误。新词是否落地由 CI 侧跨文件断言。
                ok = before == 0
                print(f"  [{'OK' if ok else 'BAD'}] {old:28s} old={before} new={after}")
                failed |= not ok
                continue
            if before == 0 and after > 0:
                print(f"  [skip] {old:28s} 已替换")
                continue
            if before == 0:
                print(f"  [warn] {old:28s} 未命中")
                continue
            data = data.replace(ob, nb)
            print(f"  [ok]   {old:28s} -> {new} x{before}")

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
