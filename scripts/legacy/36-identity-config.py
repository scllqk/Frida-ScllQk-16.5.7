#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""36-identity-config.py —— 身份配置生成器（单一真源）

背景
----
2026-10 审计发现：原实现把 `scllqk` 一个词根贯穿 9 个检测面（线程名 / memfd 名 /
SELinux label / D-Bus 地址 / socket 前缀 / HTTP UA / SONAME / 入口符号 / Java 匿名类名）。
后果是"一处样本泄露 → 全盘失效"：只要检测方拿到任意一份产物，`strstr("scllqk")`
一条规则即可同时命中全部特征面。

本脚本改为**每层独立随机词根**：
  - 词根长度固定（便于等长替换）
  - 词根之间**互不关联**（不同随机种子各自生成）
  - 词根由**构建期环境派生**（非固定 seed），同一份源码两次构建产物不同
  - 生成结果落盘到 `identity.json`，构建链其余脚本全部从这里读取，
    保证"配置单一真源 + 全链路一致"

用法：
    python3 scripts/legacy/36-identity-config.py --out build-identity.json [--seed N]
    python3 scripts/legacy/36-identity-config.py --out build-identity.json --print

设计约束（不可放宽）：
  1. 词根字母表排除 f/r/i/d/a（杜绝 frida 近似）—— 沿用 07-obfuscation-rules.md 三连拒
  2. 词根长度 ≥ 5，避免与常见短词/系统词冲突
  3. 每个词根必须在"常见英文单词 + 系统路径片段"黑名单外
  4. seed 缺省时取环境熵（时间 + pid + 随机数），产物不可复现；
     显式给 --seed 则可复现（调试用）
"""
import argparse
import json
import os
import random
import sys
import time

# 排除 f/r/i/d/a/g/u/m —— 杜绝 frida 近似 + 避免与 gum/glib 混淆
ALPHABET = "qzxvjwkhbnpcyse"

# 词根长度（各面可不同，但都 ≥ 5）
LEN_THREAD = 6        # 线程名主体
LEN_MEMFD = 7         # memfd 资源名
LEN_MFDTYPE = 6       # SELinux memfd 类型后缀（替代固定 _memfd）
LEN_LABEL = 8         # SELinux type
LEN_SOCKET = 5        # abstract socket 前缀
LEN_UA = 6            # HTTP User-Agent / Server 头
LEN_ENTRY = 12        # 入口符号（dlsym 目标，必须 ≥ 原名长度方可等长替换路径）
LEN_JAVA = 7          # Java/ObjC 匿名类名前缀

# 产物级等长替换目标（长度受原串限制，必须严格等长）
LEN_GMAIN = 5         # 替换 GLib 库内串 "gmain"（5）
LEN_GDBUS = 5         # 替换 GLib 库内串 "gdbus"（5）
LEN_UA_HDR = 6        # 替换 "Frida/"（6，含斜杠）

# 黑名单：常见词 / 系统路径片段 —— 撞名会引发 browserify 模块 ID 冲突（07 文档 v4 血泪）
BLACKLIST = {
    "cache", "index", "main", "agent", "server", "client", "worker", "thread",
    "system", "module", "runtime", "script", "object", "string", "buffer",
    "socket", "stream", "helper", "inject", "loader", "library", "process",
    "package", "handler", "manager", "service", "control", "session",
    "frida", "gumjs", "gmain", "gdbus", "scllqk", "scllq", "qwerty",
    "android", "linux", "shell", "proc", "data", "temp", "core", "node",
}


def gen_root(rng, length, used):
    """生成一个不在黑名单、不与已用词根重复、且不近似已有词根的随机词根。"""
    for _ in range(2000):
        cand = "".join(rng.choice(ALPHABET) for _ in range(length))
        if cand in BLACKLIST or cand in used:
            continue
        # 避免与黑名单词共享 ≥4 字符前缀（防止"归一化即可识别"类弱混淆）
        if any(cand[:4] == b[:4] for b in BLACKLIST):
            continue
        used.add(cand)
        return cand
    raise SystemExit("[FAIL] 无法生成不冲突的随机词根")


def derive_seed(explicit):
    if explicit is not None:
        return explicit
    # 环境派生：时间(纳秒) + pid + 随机数 → 每次构建不同
    return (time.time_ns() ^ (os.getpid() << 32) ^ random.getrandbits(32)) & 0xFFFFFFFF


def build(explicit_seed):
    seed = derive_seed(explicit_seed)
    rng = random.Random(seed)
    used = set()

    ident = {
        "seed": seed,
        "roots": {
            "thread": gen_root(rng, LEN_THREAD, used),
            # ★ 2026-10-29 P3：memfd 名去掉 -<arch> 数字后缀。
            #   旧方案 PathTemplate("<memfd>-<arch>") 展开必带 -32/-64，
            #   正则 /memfd:.*-\d+ 即中。新方案 4 个 flavor 各配独立完整词根
            #   （无横杠、无数字、无 .so），AgentDescriptor 模板退化为纯占位符。
            "memfd32": gen_root(rng, LEN_MEMFD, used),
            "memfd64": gen_root(rng, LEN_MEMFD, used),
            "emuarm": gen_root(rng, LEN_MEMFD, used),
            "emuarm64": gen_root(rng, LEN_MEMFD, used),
            # helper 临时文件名（旧实现硬编码 scllqk-helper-32/64）同样独立随机
            "hlp32": gen_root(rng, LEN_MEMFD, used),
            "hlp64": gen_root(rng, LEN_MEMFD, used),
            "label": gen_root(rng, LEN_LABEL, used),
            "mfdtype": gen_root(rng, LEN_MFDTYPE, used),
            "socket": gen_root(rng, LEN_SOCKET, used),
            "ua": gen_root(rng, LEN_UA, used),
            "entry": gen_root(rng, LEN_ENTRY, used),
            "java": gen_root(rng, LEN_JAVA, used),
            "gmain": gen_root(rng, LEN_GMAIN, used),
            "gdbus": gen_root(rng, LEN_GDBUS, used),
            "gadget": gen_root(rng, LEN_MEMFD, used),
            "helper": gen_root(rng, LEN_MEMFD, used),
            # ★ 2026-10-29 batch3：agent/后端私有类+命名空间改名用（每类独立词根）
            "runner": gen_root(rng, LEN_MEMFD, used),
            "inject": gen_root(rng, LEN_MEMFD, used),
            "rcb": gen_root(rng, LEN_MEMFD, used),
            "susp": gen_root(rng, LEN_MEMFD, used),
            "upipe": gen_root(rng, LEN_MEMFD, used),
            "mfdns": gen_root(rng, LEN_MEMFD, used),
            # ★ 2026-10-29 batch4：agent/base 公有类改名用（BaseAgentSession/AgentContainer/
            #   AgentMessageTransmitter/PortalClient/LinuxHelperBackend）
            "basesess": gen_root(rng, LEN_MEMFD, used),
            "agentcont": gen_root(rng, LEN_MEMFD, used),
            "msgtx": gen_root(rng, LEN_MEMFD, used),
            "portalcli": gen_root(rng, LEN_MEMFD, used),
            "helperbe": gen_root(rng, LEN_MEMFD, used),
            # ★ 2026-10-29 batch5：控制面+web+dbus基类改名用（AgentSessionEntry/内部调度方法/
            #   WebService/BaseDBusHostSession/SystemServerAgent）
            "agententry": gen_root(rng, LEN_MEMFD, used),
            "schedth": gen_root(rng, LEN_MEMFD, used),
            "websvc": gen_root(rng, LEN_MEMFD, used),
            "basedbus": gen_root(rng, LEN_MEMFD, used),
            "sysagent": gen_root(rng, LEN_MEMFD, used),
            # ★ 2026-10-30 batch6：Frida.Agent 命名空间 + 内部 Promise 泛型类改名用
            "agentns": gen_root(rng, LEN_MEMFD, used),
            "promise": gen_root(rng, LEN_MEMFD, used),
        },
        # 产物级等长替换：值必须与原串等长，否则撑破 ELF（07 文档铁律）
        # ⚠️ "Frida/" 的替换目标必须与 roots.ua **同源** ——
        #    源码级（第 4 组）已把 "Frida/" 改成 "<ua>/"，
        #    产物级再替换一次就会期望一个不存在的串。
        #    留空 = 声明"源码级已处理，产物级无需再替换"。
        "artifact_reps": {
            "Frida/": "",
        },
    }
    # 各面之间不得存在互为子串的关系（否则一个串命中多面）
    roots = ident["roots"]
    items = list(roots.items())
    for i in range(len(items)):
        for j in range(i + 1, len(items)):
            ka, va = items[i]
            kb, vb = items[j]
            if va in vb or vb in va:
                raise SystemExit(f"[FAIL] 词根互为子串: {ka}={va} / {kb}={vb}")
    return ident


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="build-identity.json")
    ap.add_argument("--seed", type=int, default=None,
                    help="显式 seed（可复现）。缺省=环境派生，每次构建不同")
    ap.add_argument("--print", action="store_true", help="打印到 stdout")
    args = ap.parse_args()

    # 词根互为子串是概率事件（例如 5 字词恰好落在 7 字词内部）。
    # 显式 seed 时必须失败得响；缺省 seed 下重抽即可，不该让整条 CI 随机红。
    if args.seed is None:
        last = None
        for _ in range(40):
            try:
                ident = build(None)
                break
            except SystemExit as e:  # 词根互为子串 → 换一个环境 seed 重试
                last = e
        else:
            raise SystemExit(f"[FAIL] 连续 40 次都撞词根，放弃：{last}")
    else:
        ident = build(args.seed)

    out = os.path.abspath(args.out)
    os.makedirs(os.path.dirname(out), exist_ok=True)
    with open(out, "w", encoding="utf-8") as f:
        json.dump(ident, f, indent=2, ensure_ascii=False, sort_keys=True)

    if args.print:
        print(json.dumps(ident, indent=2, ensure_ascii=False, sort_keys=True))
    print(f"[identity] seed={ident['seed']} → {out}")
    for k, v in sorted(ident["roots"].items()):
        print(f"  {k:8s} = {v}")


if __name__ == "__main__":
    main()
