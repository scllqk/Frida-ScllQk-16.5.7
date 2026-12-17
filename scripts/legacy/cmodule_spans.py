"""CModule 嵌入 C 源码的字节区间保护。

`32-patch-v2.py` 会做 Gum[A-Z] / Frida[A-Z] 全局替换；这些正则也会命中
CModule 字符串里的 C 类型名（GumTlsKey / GumInvocationContext ...）。
本模块找出包含 `#include <...>` 的 JS 字符串/template literal 区间，
32 在替换时跳过这些区间，30 的静态验证也用它区分“允许的 C 源码残留”。
"""

QUOTES = (0x22, 0x27, 0x60)  # " ' `


def is_escaped(data, pos):
    n = 0
    j = pos - 1
    while j >= 0 and data[j] == 0x5C:  # backslash
        n += 1
        j -= 1
    return (n % 2) == 1


def enclosing_js_literal(data, pos):
    """找包含 pos 的 JS 字符串/template literal（保守区间）。"""
    best = None
    for q in QUOTES:
        i = data.rfind(bytes([q]), 0, pos)
        while i >= 0 and is_escaped(data, i):
            i = data.rfind(bytes([q]), 0, i)
        if i >= 0 and (best is None or i > best[0]):
            best = (i, q)
    if best is None:
        return None
    start, q = best
    j = start + 1
    while j < len(data):
        if data[j] == q and not is_escaped(data, j):
            return (start, j + 1)
        j += 1
    return None


def cmodule_source_spans(data):
    """返回需要保护、不能被 32 改名的 C 源码/头文件字节区间。"""
    import re
    spans = []
    # 1) CModule 源码：JS 字符串/template literal 中包含 #include <...> 的整段。
    for m in re.finditer(rb"#[ \t]*include[ \t]*<[^>\x00\n]+>", data):
        r = enclosing_js_literal(data, m.start())
        if r is not None:
            spans.append(r)
    # 2) CModule 内置头文件数据：NUL 分隔的 C header 文本（typedef/#define +
    #    Gum/GUM_）。它们不在 #include 字面量里，但同样不能被 GType 改名。
    for m in re.finditer(rb"(?<=\x00)[^\x00]{32,}(?=\x00)", data):
        s = m.group()
        if (b"typedef struct" in s or b"#define" in s) and (b"Gum" in s or b"GUM_" in s):
            spans.append((m.start(), m.end()))
    spans.sort()
    merged = []
    for a, b in spans:
        if merged and a <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], b))
        else:
            merged.append((a, b))
    return merged


def replace_outside(data, old, new, spans):
    """只替换不在 spans 内的 old（等长替换，偏移不变）。"""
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
