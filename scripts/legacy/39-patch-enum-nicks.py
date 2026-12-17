#!/usr/bin/env python3
"""P2 名字层：把枚举 nick 的 `FRIDA_` / `GUM_` 前缀换成身份词根。

这些串来自 Vala/GLib 的 `g_enum_register_static`——每个枚举成员一个 nick，
只用于调试输出与反射，**不参与任何协议或查找**（源码里没有
`g_enum_from_string` / `g_enum_get_value_by_nick` 调用；已 grep 核对）。

因此可以在产物里做**等长**前缀替换：字符串在 .rodata 共享池里，长度不变，
所有指针与偏移都不受影响。

保护项：
- `FRIDA_V8_EXTRA_FLAGS` 是真实环境变量（gumv8scriptbackend.cpp 里 g_getenv），
  整串跳过，不改。
- `GUM_` 没有环境变量，全量替换。

用法：
    python3 scripts/legacy/39-patch-enum-nicks.py out/scllqk-server out/scllqk-agent.so \\
        --identity build-identity.json [--check]
"""
import argparse
import json
import pathlib
import sys

PROTECTED = (b"FRIDA_V8_EXTRA_FLAGS",)


def derive_words(identity_path: str) -> tuple:
    roots = json.loads(pathlib.Path(identity_path).read_text(encoding="utf-8")).get("roots") or {}
    label = (roots.get("label") or "").strip()
    gadget = (roots.get("gadget") or "").strip()
    if len(label) < 5 or len(gadget) < 3:
        sys.exit("✗ identity 词根太短，无法做等长替换")
    # FRIDA_ 是 6 字节、GUM_ 是 4 字节，替换串必须同长：5+下划线 / 3+下划线
    return label[:5].upper().encode() + b"_", gadget[:3].upper().encode() + b"_"


def protected_spans(blob: bytes) -> list:
    spans = []
    for p in PROTECTED:
        start = 0
        while True:
            i = blob.find(p, start)
            if i < 0:
                break
            spans.append((i, i + len(p)))
            start = i + len(p)
    return spans


def patch_blob(blob: bytes, old: bytes, new: bytes, spans: list) -> tuple:
    assert len(old) == len(new), "必须等长"
    out = bytearray(blob)
    hits = 0
    skipped = 0
    start = 0
    while True:
        i = blob.find(old, start)
        if i < 0:
            break
        if any(a <= i < b for a, b in spans):
            skipped += 1
            start = i + len(old)
            continue
        out[i:i + len(old)] = new
        hits += 1
        start = i + len(old)
    return bytes(out), hits, skipped


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("binaries", nargs="+")
    ap.add_argument("--identity", required=True)
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()

    frida_new, gum_new = derive_words(args.identity)
    print(f"FRIDA_ -> {frida_new.decode()}   GUM_ -> {gum_new.decode()}")

    for path in args.binaries:
        p = pathlib.Path(path)
        if not p.is_file():
            print(f"✗ 不存在: {p}")
            return 1
        blob = p.read_bytes()
        spans = protected_spans(blob)
        blob2, f_hits, f_skip = patch_blob(blob, b"FRIDA_", frida_new, spans)
        blob2, g_hits, g_skip = patch_blob(blob2, b"GUM_", gum_new, [])

        left_f = blob2.count(b"FRIDA_") - sum(1 for a, b in protected_spans(blob2)) * 0
        left_g = blob2.count(b"GUM_")
        print(f"  {p.name}: FRIDA_ {f_hits} 处（跳过 {f_skip}）  GUM_ {g_hits} 处"
              f"  残留 FRIDA_={blob2.count(b'FRIDA_')} GUM_={left_g}")

        if f_hits == 0 and g_hits == 0:
            print(f"  {p.name}: 已是目标状态，跳过")
            continue

        # 允许的残留只有被保护串本身带的那个前缀
        allowed = len(protected_spans(blob2))
        if blob2.count(b"FRIDA_") > allowed:
            print(f"✗ {p.name}: FRIDA_ 仍有 {blob2.count(b'FRIDA_')} 处（允许 {allowed}）")
            return 1
        if left_g != 0:
            print(f"✗ {p.name}: GUM_ 仍有 {left_g} 处")
            return 1

        if args.check:
            print(f"  {p.name}: check 模式，未写入")
        else:
            p.write_bytes(blob2)
            print(f"  {p.name}: 已写入")

    return 0


if __name__ == "__main__":
    sys.exit(main())
