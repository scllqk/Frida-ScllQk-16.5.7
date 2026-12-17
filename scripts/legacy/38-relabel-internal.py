#!/usr/bin/env python3
"""P1 名字层：把 JS 运行时里的内部句柄名 + 一处错误文案换成身份词根。

改的全是「进程内部名字」，不碰 wire 协议：

| 旧 | 新 | 位置 | 谁在用 |
|---|---|---|---|
| `Frida._java` | `Frida._<roots.java>` | runtime/java.js（赋值）、runtime/core.js（Java getter） | gumjs 内部句柄，用户脚本用公开的 `Java` |
| `Frida._objc` | `Frida._<label>o` | runtime/objc.js、core.js 的 ObjC getter | 同上（公开名是 `ObjC`） |
| `Frida._swift` | `Frida._<label>s` | runtime/swift.js、core.js 的 Swift getter | 同上（公开名是 `Swift`） |
| `_loadJava` / `_loadSwift` | `_l<word>` | gumquickcore.c 的 JS_CFUNC_DEF、core.js 的调用 | C 侧暴露给 JS 的加载函数 |
| `frida-gadget`（仅文案） | `<roots.gadget>-gadget` | lib/payload/portal-client.vala | 一句 NOT_SUPPORTED 的错误消息 |

不动的东西：裸 `Frida`（公开全局）、`Java`/`ObjC`/`Swift`（公开 API）、
`re.frida.*`（D-Bus 接口）、`frida:rpc`（wire 主题）。

用法：
    python3 scripts/legacy/38-relabel-internal.py src/frida-mod --identity build-identity.json
    python3 scripts/legacy/38-relabel-internal.py src/frida-mod --identity build-identity.json --check
"""
import argparse
import json
import pathlib
import sys

GUMJS = "subprojects/frida-gum/bindings/gumjs"
RUNTIME = f"{GUMJS}/runtime"


def load_words(identity_path: str) -> dict:
    data = json.loads(pathlib.Path(identity_path).read_text(encoding="utf-8"))
    roots = data.get("roots") or {}
    label = roots.get("label")
    if not label:
        sys.exit("✗ identity 里没有 roots.label")
    return {
        "java": roots.get("java") or f"{label}j",
        "objc": f"{label}o",
        "swift": f"{label}s",
        "gadget": roots.get("gadget") or label,
    }


def build_plan(words: dict) -> list:
    """(相对路径, 旧串, 新串, 期望出现次数) —— 次数为 None 表示至少 1 次。"""
    wj, wo, ws, wg = words["java"], words["objc"], words["swift"], words["gadget"]
    return [
        (f"{RUNTIME}/java.js", "Frida._java", f"Frida._{wj}", 1),
        (f"{RUNTIME}/objc.js", "Frida._objc", f"Frida._{wo}", 1),
        (f"{RUNTIME}/swift.js", "Frida._swift", f"Frida._{ws}", 1),
        (f"{RUNTIME}/core.js", "Frida._java", f"Frida._{wj}", None),
        (f"{RUNTIME}/core.js", "Frida._objc", f"Frida._{wo}", None),
        (f"{RUNTIME}/core.js", "Frida._swift", f"Frida._{ws}", None),
        (f"{RUNTIME}/core.js", "Frida._loadJava", f"Frida._l{wj}", 1),
        (f"{RUNTIME}/core.js", "Frida._loadObjC", f"Frida._l{wo}", 1),
        (f"{RUNTIME}/core.js", "Frida._loadSwift", f"Frida._l{ws}", 1),
        (f"{GUMJS}/gumquickcore.c", '"_loadJava"', f'"_l{wj}"', 1),
        (f"{GUMJS}/gumquickcore.c", '"_loadObjC"', f'"_l{wo}"', 1),
        (f"{GUMJS}/gumquickcore.c", '"_loadSwift"', f'"_l{ws}"', 1),
        # V8 引擎有一套同名定义，必须同步改，否则 V8 运行时下 Java/ObjC/Swift 加载会失配
        (f"{GUMJS}/gumv8core.cpp", '"_loadJava"', f'"_l{wj}"', 1),
        (f"{GUMJS}/gumv8core.cpp", '"_loadObjC"', f'"_l{wo}"', 1),
        (f"{GUMJS}/gumv8core.cpp", '"_loadSwift"', f'"_l{ws}"', 1),
        ("subprojects/frida-core/lib/payload/portal-client.vala",
         "Emulated realm is not supported by frida-gadget",
         f"Emulated realm is not supported by {wg}-gadget", 1),
        # gadget 的 worker 线程名会以 PR_SET_NAME 写进 /proc/<pid>/task/*/comm，
        # 是可直接被 `ps -T` / 扫描器看到的真实特征，必须换掉
        ("subprojects/frida-core/lib/gadget/gadget-glue.c",
         '"frida-gadget"', f'"{wg}"', 1),
    ]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("tree", help="frida 源码树（含 subprojects/）")
    ap.add_argument("--identity", required=True)
    ap.add_argument("--check", action="store_true", help="只检查不修改")
    args = ap.parse_args()

    root = pathlib.Path(args.tree)
    if not (root / GUMJS).is_dir():
        sys.exit(f"✗ 找不到 {root / GUMJS}")

    words = load_words(args.identity)
    plan = build_plan(words)

    missing = []
    to_patch = []
    for rel, old, new, expect in plan:
        p = root / rel
        if not p.is_file():
            missing.append(f"{rel}: 文件不存在")
            continue
        text = p.read_text(encoding="utf-8")
        if old in text:
            to_patch.append((p, rel, old, new, text.count(old), expect))
        elif new not in text:
            missing.append(f"{rel}: 既没有 {old!r} 也没有 {new!r}（源码结构变了？）")

    if missing:
        for m in missing:
            print("✗", m)
        return 1

    if not to_patch:
        print(f"已是目标状态（words: java={words['java']} objc={words['objc']} "
              f"swift={words['swift']} gadget={words['gadget']}）")
        return 0

    for p, rel, old, new, count, expect in to_patch:
        if expect is not None and count != expect:
            print(f"✗ {rel}: {old!r} 出现 {count} 次，期望 {expect} 次 —— 拒绝改")
            return 1
        print(f"{'+' if not args.check else '~'} {rel}: {old} -> {new}  ({count} 处)")

    if args.check:
        print("check 模式：未写入")
        return 0

    for p, rel, old, new, count, expect in to_patch:
        text = p.read_text(encoding="utf-8")
        p.write_text(text.replace(old, new), encoding="utf-8")

    # 复核：旧名必须全部消失
    bad = []
    for rel, old, new, expect in plan:
        if old in (root / rel).read_text(encoding="utf-8"):
            bad.append(f"{rel}: 仍残留 {old}")
    if bad:
        for b in bad:
            print("✗", b)
        return 1

    print("完成：JS 内部句柄名与 gadget 文案已换成身份词根")
    return 0


if __name__ == "__main__":
    sys.exit(main())
