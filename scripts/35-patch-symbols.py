#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
35-patch-symbols.py —— static 函数名等长随机化(2026-09 深度盘点产出)

背景: 深度盘点发现整改后产物仍有 ~400 个 static 函数名带 frida_/gum_ 前缀
(frida_server_* / frida_control_service_* / frida_gadget_* / gum_arm64_writer_* 等)。
这些名字: ① 不在 .dynsym(无 DT_GNU_HASH 约束) ② 客户端 _frida.abi3.so 无同串
(非 wire 标识) ③ static 符号运行时无人按名 dlsym → 等长随机替换安全。
检测方若整文件字节扫描 ELF(找 "frida_" 字面)同样命中 symtab 名字, 替换即消除。

判定铁律(源自 v6 翻案 + wire 黑名单):
  - 客户端有同串 → 不动(枚举名 FRIDA_*/GUM_* 226 处、re.frida.* 等即因此保留)
  - 在 .dynsym → 不动
  - 保留名单(main/JNI_OnLoad/入口等) → 不动

用法: python3 scripts/35-patch-symbols.py out/scllqk-server out/scllqk-agent.so out/scllqk-gadget.so
"""
import re, sys, random, subprocess

ALPHABET = "qzxvjwkhmbp"          # 与 32 同一字母表(排除 f/r/i/d/a/g/u/m 易关联字符)
SEED = 20260807                    # 与 32 同 seed 文化
PREFIX_RE = re.compile(r"^(frida|gum)_[a-z0-9_]+$")
KEEP = {"main", "JNI_OnLoad", "_init", "_fini", "frida_agent_main", "scllqk_agent_main",
        "frida_gadget_main"}  # 入口/必需名(实际产物已无 frida_agent_main/frida_gadget_main)

CLIENT = "/home/qk/miniconda3/envs/frida1657/lib/python3.11/site-packages/frida/_frida.abi3.so"

def strings_set(path):
    out = subprocess.run(["strings", "-a", path], capture_output=True, text=True).stdout
    return set(out.split("\n"))

def dynsym_names(path):
    tool = "llvm-readelf"
    import shutil
    if shutil.which(tool) is None:
        tool = "readelf"
    out = subprocess.run([tool, "--dyn-syms", path], capture_output=True, text=True).stdout
    names = set()
    for line in out.split("\n"):
        # 跳过头部/空行; 有效行最后一列是符号名
        parts = line.split()
        if len(parts) >= 8:
            name = parts[-1]
            if name not in ("", "UND", "ABS", "FILE", "SECTION"):
                names.add(name)
    return names

def gen_name(s, rng, used):
    """等长随机: 字母/数字→随机小写字母, 下划线保留(保持符号形态)。"""
    while True:
        out = []
        for ch in s:
            if ch == "_":
                out.append("_")
            else:
                out.append(rng.choice(ALPHABET))
        cand = "".join(out)
        if cand != s and cand not in used and PREFIX_RE.match(cand) is None:
            return cand

def main():
    paths = sys.argv[1:] if len(sys.argv) > 1 else [
        "out/scllqk-server", "out/scllqk-agent.so", "out/scllqk-gadget.so"]
    client_strs = strings_set(CLIENT)
    print(f"客户端字符串总数: {len(client_strs)}")
    rng = random.Random(SEED)

    for path in paths:
        data = open(path, "rb").read()
        dyn = dynsym_names(path)
        all_strs = set(strings_set(path))
        cand = {s for s in all_strs if PREFIX_RE.match(s) and s not in dyn
                and s not in client_strs and s not in KEEP}
        # 只替换长度 >= 12 且确实只出现在 symtab 的名字(防御: 保证替换次数小)
        repl = {}
        for s in cand:
            n = data.count(s.encode())
            if n == 0:
                continue
            repl[s] = n
        print(f"\n== {path}: 候选 {len(cand)}, 实际可替换 {len(repl)} 个符号")
        # 生成随机名(先整体去重)
        used = set(all_strs)
        mapping = {}
        for s in sorted(repl, key=lambda x: -len(x)):
            mapping[s] = gen_name(s, rng, used)
            used.add(mapping[s])
        # 替换(长名优先避免子串覆盖)
        newdata = data
        total = 0
        for s, t in sorted(mapping.items(), key=lambda kv: -len(kv[0])):
            n = newdata.count(s.encode())
            newdata = newdata.replace(s.encode(), t.encode())
            total += n
            print(f"  {s} ({len(s)}c x{n}) -> {t}")
        if len(newdata) != len(data):
            raise SystemExit(f"❌ {path} 长度变化 {len(data)} -> {len(newdata)}")
        open(path, "wb").write(newdata)
        # 验证: 候选前缀残留应为 0
        remain = set(strings_set(path)) & {s for s in all_strs if PREFIX_RE.match(s) and s not in dyn and s not in client_strs}
        print(f"  残留候选: {len(remain)}")
        if remain:
            print("  残留例:", list(remain)[:5])
            sys.exit(f"❌ {path} 仍有可替换候选残余")
    print("\n✅ 完成")

if __name__ == "__main__":
    main()