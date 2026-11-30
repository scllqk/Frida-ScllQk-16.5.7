#!/usr/bin/env python3
"""产物级补刀 v2：JS 模块 ID + GObject 类型名随机化（2026-08 真机验证版，2026-09 恢复无点号）。

用户硬性要求（三连拒，见 docs/07-obfuscation-rules.md）：
  ❌ leetspeak（fr1da）—— 归一化即可识别
  ❌ 倒序（tnegA.adirF）—— 反转即还原
  ❌ 常见词（cache）—— 与产物高频词撞名，真机枚举直接崩
  ✅ 随机字母表 qzxvjwkhmbp（排除 f/r/i/d/a 杜绝 frida 近似）+ 固定 seed 可复现
     + 三重校验（≠原文 / 互不相同 / 原产物 0 冲突）

★ 2026-10：seed 改为**构建期派生**（从 identity.json 读），不再硬编码 20260807。
  硬编码 seed 的后果：产物指纹可复现 —— 抓到一版就能反推所有随机串映射，
  之后每一版产物的随机串都完全相同。改为每次构建不同后，
  "抓到一版 → 反推全部" 的攻击链断掉。

GType 类型名三类全覆盖（2026-09-20 恢复无点号，历史 patch_v3 方案）：
  带点 Frida.*        —— vala 类 GType（2026-08 单 A/B 实测安全）
  无点 FridaXXX/GumXXX —— C 侧 GType 注册名（v3.4/v5 轮 bisect_rnd 单 A/B 实测安全：
                        仅无点号随机化真机枚举/spawn/Java/Native/RPC 全过；
                        v5 全量崩真凶是 frida:.，与无点号无关——见 docs/05）
  ⚠️ 新编译产物必须重新单 A/B 再合链（旧产物验证 ≠ 新产物安全，docs/04 判定铁律）

用法: python3 scripts/32-patch-v2.py --identity build-identity.json <产物...>
      # 就地修改，先自动备份 .bak
铁律: 不碰 re.frida.* 接口名（协议）、不碰符号名、不碰 GDBusProxy（GLib 公共类型）、
      不碰独立 "frida" 词（误伤接口名风险）
"""
import argparse
import json
import re
import shutil
import random
import sys

ap = argparse.ArgumentParser()
ap.add_argument("--identity", required=True, help="identity.json（提供构建期随机 seed）")
ap.add_argument("files", nargs="+", help="产物文件")
args = ap.parse_args()

IDENT = json.loads(open(args.identity, encoding="utf-8").read())
SEED = IDENT["seed"]

# GObject 类型名正则：首字母大写（避免误伤 JS 全局 Frida._loadJava 等下划线属性）。
# 无点正则要求 Frida/Gum 后紧跟大写字母 —— "Frida."（带点）/ "Frida_" / "Frida/"
# / "frida:rpc" 均不匹配；GDBusProxy 不匹配 Gum[A-Z]。
# GLib-GIO：gio 库 g_log domain（经典内存扫描特征，与 gum-js-loop/frida:rpc/
# LIBFRIDA 并列，2026-09 教案对照实测残留），纳入精确等长随机。
TYPE_NAME_RES = [
    re.compile(rb"Frida\.[A-Z][A-Za-z0-9_]{1,40}"),  # 带点 Frida.*（vala 类 GType）
    re.compile(rb"Frida[A-Z][A-Za-z0-9_]{0,40}"),   # 无点 FridaXXX（C 侧 GType）
    re.compile(rb"Gum[A-Z][A-Za-z0-9_]{0,40}"),     # 无点 GumXXX
    re.compile(rb"GLib-GIO"),                       # gio g_log domain（等长 8 随机）
]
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


def _is_escaped(data, pos):
    n = 0
    j = pos - 1
    while j >= 0 and data[j] == 0x5C:  # backslash
        n += 1
        j -= 1
    return (n % 2) == 1


def _enclosing_js_literal(data, pos):
    """Find the JS string/template literal that contains `pos`.

    CModule sources live inside `new CModule("...")` or backtick template
    literals.  We only need a conservative span: nearest preceding quote
    (unescaped) that has a matching closing quote after `pos`.
    """
    best = None
    for q in (0x22, 0x27, 0x60):  # " ' `
        i = data.rfind(bytes([q]), 0, pos)
        while i >= 0 and _is_escaped(data, i):
            i = data.rfind(bytes([q]), 0, i)
        if i >= 0 and (best is None or i > best[0]):
            best = (i, q)
    if best is None:
        return None
    start, q = best
    j = start + 1
    while j < len(data):
        if data[j] == q and not _is_escaped(data, j):
            return (start, j + 1)
        j += 1
    return None


def cmodule_source_spans(data):
    """Byte ranges of embedded CModule C source (contains <gum/...> includes).

    `32` must NOT rename C identifiers inside these strings:
    e.g. GumTlsKey / GumInvocationContext are C types, not GType names.
    """
    spans = []
    for m in re.finditer(rb"#[ \t]*include[ \t]*<[^>\x00\n]+>", data):
        r = _enclosing_js_literal(data, m.start())
        if r is not None:
            spans.append(r)
    spans.sort()
    merged = []
    for a, b in spans:
        if merged and a <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], b))
        else:
            merged.append((a, b))
    return merged


def replace_outside(data, old, new, spans):
    out = bytearray(data)
    start = 0
    while True:
        i = data.find(old, start)
        if i < 0:
            break
        if any(a <= i < b for a, b in spans):
            start = i + len(old)
            continue
        out[i:i + len(old)] = new
        start = i + len(old)
    return bytes(out)


def build_type_mapping(names, data):
    rng = random.Random(SEED)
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
    # CModule source strings contain C identifiers such as GumTlsKey and
    # GumInvocationContext.  Renaming those breaks the embedded C compiler
    # (javabridge CModule / #include <gum/...>), so protect literal spans.
    spans = cmodule_source_spans(data)
    protected_bytes = sum(b - a for a, b in spans)
    print(f"  protect CModule C source: {len(spans)} spans, {protected_bytes} bytes")
    names = set()
    for rx in TYPE_NAME_RES:
        names.update(rx.findall(data))
    names = sorted(names)
    mapping = build_type_mapping(names, data)
    total = 0
    for name, cand in mapping.items():
        n = data.count(name)
        if n:
            data = replace_outside(data, name, cand, spans)
            total += n
    # Regression guard: these C type names must survive inside CModule source.
    for token in (b"GumTlsKey", b"GumInvocationContext"):
        if token in open(path, "rb").read() and data.count(token) == 0:
            raise SystemExit(f"❌ {path}: CModule C 源码标识符被误改: {token!r}")
    print(f"  rnd  GType 类型名(带点+无点): {len(names)} 个, {total} 处")
    assert len(data) == orig_len, f"LENGTH CHANGED: {orig_len} -> {len(data)}"
    open(path, "wb").write(data)
    print(f"done: {path} ({orig_len} bytes, 等长校验通过)")


if __name__ == "__main__":
    for f in args.files:
        shutil.copy2(f, f + ".bak")
        print(f"== {f} (备份 {f}.bak)")
        patch(f)
