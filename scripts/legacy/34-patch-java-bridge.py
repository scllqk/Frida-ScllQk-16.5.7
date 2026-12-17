#!/usr/bin/env python3
"""Java/ObjC 层特征清理（npm 包 frida-java-bridge / frida-objc-bridge，构建时打进 runtime）。

特征（Java/ObjC 反射 + ART 层可见）：
  - FridaAnonymousClass / FridaAnonymousProtocol（frida-objc-bridge/index.js makeClassName）
  - Memory.allocUtf8String('frida')（frida-java-bridge/lib/android.js ART hook tag）
  - prefix: 'frida'（frida-java-bridge/lib/class-factory.js Java 缓存文件前缀）
  - rawFridaType（frida-objc-bridge/index.js 函数名）

⚠️ 重建陷阱（node_modules 不是 ninja 依赖！）：
  改完 npm 包后 make，ninja 认为 no work to do —— 必须删 runtime 中间产物强制重建，
  且 compat/arch-support.bundle.p/arm/ 下有独立一份 node_modules + 独立 runtime 产物，
  两份都要改+删！否则 server 内嵌 4 个 agent 变体新旧串并存。
  排查技巧：server 里新旧串并存 = 某个内嵌 agent 变体没重编。

用法: python3 scripts/legacy/34-patch-java-bridge.py <frida-mod源码树> [--identity build-identity.json]
时机: 编译完成一次后跑（node_modules 已拉取），然后删中间产物 + 增量 make
"""
import argparse
import json
import re
import shutil
import sys
from pathlib import Path

ap = argparse.ArgumentParser()
ap.add_argument("tree", help="frida-mod 源码树")
ap.add_argument("--identity", default=None, help="identity.json（提供 java 词根；缺省用固定 scllqk）")
args = ap.parse_args()

TREE = Path(args.tree).resolve()
if not TREE.exists():
    sys.exit("用法: python3 scripts/legacy/34-patch-java-bridge.py <frida-mod源码树> [--identity <identity.json>]")

JAVA_ROOT = "scllqk"
if args.identity:
    _ident = json.loads(Path(args.identity).read_text(encoding="utf-8"))
    JAVA_ROOT = _ident["roots"]["java"]

BUILD = TREE / "build"

# runtime bundle 的 node_modules 位置（主树 + arm 兼容包 = 两份）
NM_GLOBS = [
    BUILD / "subprojects" / "frida-gum" / "bindings" / "gumjs" / "runtime.bundle.p" / "node_modules",
    # arm 兼容包（独立 node_modules，最容易漏）
]
compat_root = BUILD / "subprojects" / "frida-core" / "compat"
if compat_root.exists():
    for p in compat_root.rglob("arch-support.bundle.p"):
        nm = p / "arm" / "subprojects" / "frida-gum" / "bindings" / "gumjs" / "runtime.bundle.p" / "node_modules"
        if nm.exists():
            NM_GLOBS.append(nm)

REPS = [
    (b"FridaAnonymousClass", f"{JAVA_ROOT}AnonymousClass".encode()),
    (b"FridaAnonymousProtocol", f"{JAVA_ROOT}AnonymousProtocol".encode()),
    (b"Memory.allocUtf8String('frida')", f"Memory.allocUtf8String('{JAVA_ROOT}')".encode()),
    (b'Memory.allocUtf8String("frida")', f'Memory.allocUtf8String("{JAVA_ROOT}")'.encode()),
    (b"prefix: 'frida'", f"prefix: '{JAVA_ROOT}'".encode()),
    (b'prefix: "frida"', f'prefix: "{JAVA_ROOT}"'.encode()),
    (b"rawFridaType", f"raw{JAVA_ROOT}Type".encode()),
]
total = 0
for nm in NM_GLOBS:
    if not nm.exists():
        print(f"[warn] node_modules 不存在（先编译一次）: {nm}")
        continue
    for js in nm.rglob("*.js"):
        try:
            s = js.read_bytes()
        except Exception:
            continue
        orig_len = len(s)
        for old, new in REPS:
            if old in s:
                s = s.replace(old, new)
                total += 1
        if len(s) != orig_len:
            js.write_bytes(s)
print(f"替换完成: {total} 处")

# 删 runtime 中间产物强制重建（两份都要删）
# ⚠️ 布局：node_modules 在 .../gumjs/runtime.bundle.p/node_modules，
#    .h 与 runtime.bundle 在上一级 .../gumjs/，out-qjs/out-v8 在 runtime.bundle.p/ 下
STALE = [
    "gumquickscript-runtime.h", "gumv8script-runtime.h", "gumcmodule-runtime.h",
    "runtime.bundle",
]
deleted = 0
for nm in NM_GLOBS:
    if not nm.exists():
        continue
    gumjs = nm.parent.parent  # node_modules -> runtime.bundle.p -> gumjs
    for name in STALE:
        for p in gumjs.rglob(name):
            p.unlink()
            deleted += 1
    for outdir in ("out-qjs", "out-v8"):
        for p in gumjs.rglob(outdir):
            if p.is_dir():
                shutil.rmtree(p, ignore_errors=True)
                deleted += 1
print(f"删除中间产物 {deleted} 项 —— 现在重跑 20-build.sh 做增量 make")
