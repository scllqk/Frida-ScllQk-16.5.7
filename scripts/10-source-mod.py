#!/usr/bin/env python3
"""ScllQk frida 16.5.7 反检测魔改 —— 源码级改动（第一层）

对 frida-mod 树就地修改。所有行号/位置均按 16.5.7 tag 实测核对。
改动分 10 组，每组带 VERIFY 注释；跑完自动做静态自检，任何一项不过直接退出。

用法:
    python3 scripts/10-source-mod.py src/frida-mod

配套文档: docs/03-mod-points.md（逐点原理+检测面）
          docs/06-pitfalls.md     （14 个坑，含为什么不能图省事的说明）
"""
import re
import sys
from pathlib import Path

TREE = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else None
if TREE is None or not (TREE / "meson.build").exists():
    sys.exit("用法: python3 scripts/10-source-mod.py <frida-mod源码树>")

CORE = TREE / "subprojects" / "frida-core"
GUM = TREE / "subprojects" / "frida-gum"

changed = []


def sub(path: Path, old: str, new: str, count: int = -1, label: str = ""):
    """精确子串替换；count=-1 全部替换。替换次数 0 次即报错退出（防路径漂移）。"""
    s = path.read_text(encoding="utf-8")
    n = s.count(old)
    if n == 0:
        sys.exit(f"[FAIL] {label or old!r}: 在 {path} 中 0 命中 —— 源码与 16.5.7 不符？")
    if count >= 0 and n < count:
        sys.exit(f"[FAIL] {label or old!r}: 期望 ≥{count} 处，实际 {n} 处 @ {path}")
    s = s.replace(old, new) if count < 0 else s.replace(old, new, count)
    path.write_text(s, encoding="utf-8")
    changed.append((label or old[:40], str(path.relative_to(TREE)), n))
    print(f"  [ok] {label or old[:40]:<44} x{n}  {path.relative_to(TREE)}")


def regex_sub(path: Path, pattern: str, new: str, expect: int, label: str):
    s = path.read_text(encoding="utf-8")
    s2, n = re.subn(pattern, new, s)
    if n < expect:
        sys.exit(f"[FAIL] {label}: 正则期望 ≥{expect} 处，实际 {n} 处 @ {path}")
    path.write_text(s2, encoding="utf-8")
    changed.append((label, str(path.relative_to(TREE)), n))
    print(f"  [ok] {label:<44} x{n}  {path.relative_to(TREE)}")


# ---------------------------------------------------------------------------
print("==> [1/10] 入口符号 frida_agent_main -> scllqk_agent_main")
# server 侧（dlsym 查找点）2 处
sub(CORE / "src" / "linux" / "linux-host-session.vala",
    'string entrypoint = "frida_agent_main";',
    'string entrypoint = "scllqk_agent_main";', label="server entrypoint (linux)")
sub(CORE / "src" / "agent-container.vala",
    'container.module.symbol ("frida_agent_main", out main_func_symbol);',
    'container.module.symbol ("scllqk_agent_main", out main_func_symbol);',
    label="server dlsym (agent-container)")
# 其他平台 host-session 的 entrypoint（Android 构建不参与链接，但保持全树一致，
# 且 VERIFY 残留检查要求无 frida_agent_main）
for f in (CORE / "src").rglob("*-host-session.vala"):
    s = f.read_text(encoding="utf-8")
    n = s.count('"frida_agent_main"')
    if n:
        s = s.replace('"frida_agent_main"', '"scllqk_agent_main"')
        f.write_text(s, encoding="utf-8")
        changed.append((f.name + " entrypoint", str(f.relative_to(TREE)), n))
        print(f"  [ok] {f.name:<42} entrypoint x{n}")
# agent 侧导出控制 4 文件
sub(CORE / "lib" / "agent" / "agent-glue.c",
    "frida_agent_main (state->agent_parameters", "scllqk_agent_main (state->agent_parameters",
    label="agent-glue.c 调用点")
# embed-agent.py / embed-helper.py：嵌入资源文件名 = resource-compiler 生成
# blob 函数名（get_frida_agent_64_so_blob <- frida-agent-64.so）。文件名必须与
# 调点（get_scllqk_agent_*）对齐，否则 vala 编译报 "The name `get_scllqk_agent_xxx_so_blob'
# does not exist"（2026-09 CI 实测）。全平台统一改，函数名随之一致。
for emb, pairs in [
    (CORE / "src" / "embed-agent.py",
     [('f"frida-agent-{arch}.dll"', 'f"scllqk-agent-{arch}.dll"'),
      ('f"frida-agent-{missing_arch}.dll"', 'f"scllqk-agent-{missing_arch}.dll"'),
      ('"frida-agent.dylib"', '"scllqk-agent.dylib"'),
      ('f"frida-agent-{flavor}.so"', 'f"scllqk-agent-{flavor}.so"'),
      ('"frida-agent.so"', '"scllqk-agent.so"')]),
    (CORE / "src" / "embed-helper.py",
     [('f"frida-helper-{arch}.exe"', 'f"scllqk-helper-{arch}.exe"'),
      ('f"frida-helper-{missing_arch}.exe"', 'f"scllqk-helper-{missing_arch}.exe"'),
      ('"frida-helper"', '"scllqk-helper"'),
      ('f"frida-helper-64"', 'f"scllqk-helper-64"'),
      ('f"frida-helper-32"', 'f"scllqk-helper-32"')]),
]:
    for old, new in pairs:
        sub(emb, old, new, label=f"{emb.name} {old[:28]}")
# valala 生成头的 include 同步（vala_header: frida-agent.h -> scllqk-agent.h 后，
# 源码 include 不跟着改 = fatal error: 'frida-agent.h' file not found（2026-09 CI 实测）
sub(CORE / "lib" / "agent" / "agent-glue.c", '#include "frida-agent.h"',
    '#include "scllqk-agent.h"', label="agent-glue.c include")
sub(CORE / "lib" / "gadget" / "gadget-glue.c", '#include "frida-gadget.h"',
    '#include "scllqk-gadget.h"', label="gadget-glue.c include")
sub(CORE / "lib" / "gadget" / "gadget-darwin.m", '#include "frida-gadget.h"',
    '#include "scllqk-gadget.h"', label="gadget-darwin.m include")
sub(CORE / "src" / "linux" / "frida-helper-backend-glue.c",
    '#include "frida-helper-backend.h"', '#include "scllqk-helper-backend.h"',
    label="helper-backend-glue.c include")
sub(CORE / "src" / "linux" / "frida-helper-backend-types.c",
    '#include "frida-helper-backend.h"', '#include "scllqk-helper-backend.h"',
    label="helper-backend-types.c include")
sub(CORE / "lib" / "agent" / "frida-agent.symbols", "frida_agent_main", "scllqk_agent_main",
    label="frida-agent.symbols")
sub(CORE / "lib" / "agent" / "frida-agent.version", "frida_agent_main;", "scllqk_agent_main;",
    label="frida-agent.version")
sub(CORE / "lib" / "agent" / "frida-agent.def", "frida_agent_main", "scllqk_agent_main",
    label="frida-agent.def")
sub(CORE / "lib" / "agent" / "frida-agent-x86.symbols", "_frida_agent_main", "_scllqk_agent_main",
    label="frida-agent-x86.symbols (下划线变体)")
sub(CORE / "lib" / "agent" / "meson.build", "-Wl,-exported_symbol,_frida_agent_main",
    "-Wl,-exported_symbol,_scllqk_agent_main", label="meson.build exported_symbol")
# agent.vala：Vala 按 namespace 生成符号名，不能改 namespace（断内部类型引用），
# 用 [CCode(cname)] 直接指定 C 符号名 —— 这是第 9+1 处，漏了 = undefined symbol
agent_vala = CORE / "lib" / "agent" / "agent.vala"
s = agent_vala.read_text(encoding="utf-8")
if 'cname = "scllqk_agent_main"' not in s:
    s2, n = re.subn(r'(\n\tpublic void main \(string agent_parameters,)',
                    r'\n\t[CCode (cname = "scllqk_agent_main")]\1', s, count=1)
    if n != 1:
        sys.exit("[FAIL] agent.vala main() 未找到，无法插入 CCode cname")
    agent_vala.write_text(s2, encoding="utf-8")
    changed.append(("agent.vala CCode cname", "subprojects/frida-core/lib/agent/agent.vala", 1))
    print("  [ok] agent.vala [CCode(cname)] 插入                   x1")
else:
    print("  [ok] agent.vala 已含 cname，跳过")

# ---------------------------------------------------------------------------
print("==> [2/10] 线程名源码级（模式级特征一并清：-js-loop/-main-loop/pool-/gum-%d）")
sub(GUM / "bindings" / "gumjs" / "gumscriptscheduler.c",
    'g_thread_new ("gum-js-loop",', 'g_thread_new ("scllqk-worker",',
    label="gum-js-loop -> scllqk-worker")
sub(CORE / "src" / "frida-glue.c",
    'g_thread_new ("frida-main-loop", run_main_loop, NULL);',
    'g_thread_new ("scllqk-main", run_main_loop, NULL);',
    label="frida-main-loop -> scllqk-main")
sub(CORE / "server" / "server.vala",
    'new Thread<int> ("frida-server-main-loop", () => {',
    'new Thread<int> ("scllqk-server", () => {',
    label="server-main-loop -> scllqk-server (darwin)")
sub(CORE / "src" / "darwin" / "frida-helper-service.vala",
    'new Thread<int> ("frida-helper-main-loop", () => {',
    'new Thread<int> ("scllqk-helper", () => {', label="helper-main-loop (darwin)")
sub(CORE / "lib" / "agent" / "agent.vala", '"frida-eternal-agent"', '"scllqk-eternal-agent"',
    label="frida-eternal-agent")
sub(CORE / "lib" / "base" / "p2p.vala", '"frida-generate-certificate"', '"scllqk-generate-cert"',
    label="frida-generate-certificate")
sub(GUM / "gum" / "backend-linux" / "gumprocess-linux.c", '"gum-modify-thread-worker",',
    '"scllqk-modify-thread-worker",', label="gum-modify-thread-worker")
# gum-%d 内存 VFS 名（格式串，必须保留 %d）
sub(GUM / "bindings" / "gumjs" / "gummemoryvfs.c",
    'g_strdup_printf ("gum-%d",', 'g_strdup_printf ("vfs-%d",', label="gum-%d -> vfs-%d")
# gadget 线程名
sub(CORE / "lib" / "gadget" / "gadget.vala", '"frida-gadget-tcp-%u".printf (listen_port)',
    '"scllqk-tcp-%u".printf (listen_port)', label="gadget-tcp-%u")
sub(CORE / "lib" / "gadget" / "gadget.vala", '"frida-gadget-unix"', '"scllqk-unix"',
    label="gadget-unix")
# pool- 前缀：g_set_prgname（16.5.7 实测只有 gum 层一处：gum/gum.c:309。
# 旧笔记说 frida-glue.c 也有一层，对 16.5.7 是错的 —— grep 全树 0 命中）
sub(GUM / "gum" / "gum.c", 'g_set_prgname ("frida");', 'g_set_prgname ("scllqk");',
    label="prgname gum 层 (gum.c:309)")

# ---------------------------------------------------------------------------
print("==> [3/10] 端口 27042/27052 -> 33333/33334（结构性特征，光改名没用）")
sub(CORE / "lib" / "base" / "socket.vala",
    "public const uint16 DEFAULT_CONTROL_PORT = 27042;",
    "public const uint16 DEFAULT_CONTROL_PORT = 33333;", label="DEFAULT_CONTROL_PORT")
sub(CORE / "lib" / "base" / "socket.vala",
    "public const uint16 DEFAULT_CLUSTER_PORT = 27052;",
    "public const uint16 DEFAULT_CLUSTER_PORT = 33334;", label="DEFAULT_CLUSTER_PORT")

# ---------------------------------------------------------------------------
print("==> [4/10] HTTP 头 Frida/ -> Scllqk/（3 处）+ WebSocket /ws 路径")
sub(CORE / "lib" / "base" / "socket.vala", '"User-Agent", "Frida/" + _version_string ()',
    '"User-Agent", "Scllqk/" + _version_string ()', label="User-Agent 头")
sub(CORE / "lib" / "base" / "socket.vala", '"Server", "Frida/" + _version_string ()',
    '"Server", "Scllqk/" + _version_string ()', label="Server 响应头")
sub(CORE / "lib" / "base" / "socket.vala", '</html>""".printf ("Frida/" + _version_string ());',
    '</html>""".printf ("Scllqk/" + _version_string ());', label="HTTP 服务页 Frida/")

# ---------------------------------------------------------------------------
print("==> [5/10] frida:rpc 藏串（vala Base64 + JS join 防 esbuild 折叠）")
rpc = CORE / "lib" / "base" / "rpc.vala"
sub(rpc, '.add_string_value ("frida:rpc")',
    '.add_string_value ((string) GLib.Base64.decode ("ZnJpZGE6cnBj"))',
    label="rpc.vala 发送侧 Base64")
# vala 匹配侧也换 Base64 形式，保持两侧一致（0 命中即退出，防路径漂移）
s = rpc.read_text(encoding="utf-8")
rpc_pairs = [
    ('if (json.index_of ("\\"frida:rpc\\"") == -1)',
     'if (json.index_of ("\\"" + (string) GLib.Base64.decode ("ZnJpZGE6cnBj") + "\\"") == -1)'),
    ('if (type == null || type != "frida:rpc")',
     'if (type == null || type != (string) GLib.Base64.decode ("ZnJpZGE6cnBj"))'),
]
rpc_n = 0
for rpc_old, rpc_new in rpc_pairs:
    if rpc_old not in s:
        sys.exit(f"[FAIL] rpc.vala 匹配侧 {rpc_old!r} 0 命中 —— 源码与 16.5.7 不符？")
    s = s.replace(rpc_old, rpc_new)
    rpc_n += 1
rpc.write_text(s, encoding="utf-8")
changed.append(("rpc.vala 匹配侧 Base64 化", "subprojects/frida-core/lib/base/rpc.vala", rpc_n))
print(f"  [ok] rpc.vala 匹配侧 Base64 化                        x{rpc_n}")
# JS 层：worker.js x2 + message-dispatcher.js x4，用 join('') 防 esbuild 常量折叠
for js, n_expect in [(GUM / "bindings" / "gumjs" / "runtime" / "worker.js", 2),
                     (GUM / "bindings" / "gumjs" / "runtime" / "message-dispatcher.js", 4)]:
    s = js.read_text(encoding="utf-8")
    n = s.count("'frida:rpc'")
    if n < n_expect:
        sys.exit(f"[FAIL] {js.name}: 期望 {n_expect} 处 frida:rpc，实际 {n}")
    s = s.replace("'frida:rpc'", "'frida:' + ['rpc',''].join('')")
    js.write_text(s, encoding="utf-8")
    changed.append((f"{js.name} rpc 串 join 化", str(js.relative_to(TREE)), n))
    print(f"  [ok] {js.name:<42} join 防折叠 x{n}")

# ---------------------------------------------------------------------------
print("==> [6/10] memfd / agent 资源名（-agent-64.so 后缀本身是特征 -> scllqk-<arch>.so）")
lhs = CORE / "src" / "linux" / "linux-host-session.vala"
sub(lhs, 'Frida.Data.Agent.get_frida_agent_32_so_blob ()', 'Frida.Data.Agent.get_scllqk_agent_32_so_blob ()',
    label="blob 函数名 32")
sub(lhs, 'Frida.Data.Agent.get_frida_agent_64_so_blob ()', 'Frida.Data.Agent.get_scllqk_agent_64_so_blob ()',
    label="blob 函数名 64")
sub(lhs, 'get_frida_agent_arm_so_blob ()', 'get_scllqk_agent_arm_so_blob ()', label="blob 函数名 arm")
sub(lhs, 'get_frida_agent_arm64_so_blob ()', 'get_scllqk_agent_arm64_so_blob ()', label="blob 函数名 arm64")
sub(lhs, 'PathTemplate ("frida-agent-<arch>.so")', 'PathTemplate ("scllqk-<arch>.so")',
    label="PathTemplate 去 -agent- 后缀")
sub(lhs, 'new AgentResource ("frida-agent-arm.so"', 'new AgentResource ("scllqk-arm.so"',
    label="AgentResource arm")
sub(lhs, 'new AgentResource ("frida-agent-arm64.so"', 'new AgentResource ("scllqk-arm64.so"',
    label="AgentResource arm64")
sub(lhs, 'name = "frida-agent-arm.so";', 'name = "scllqk-arm.so";', label="emulated 分支 arm")
sub(lhs, 'name = "frida-agent-arm64.so";', 'name = "scllqk-arm64.so";', label="emulated 分支 arm64")
# 其他平台 host-session 的 blob 函数名（freebsd/qnx/windows/darwin —— 编译 Android 也会解析语法树）
for f in (CORE / "src").rglob("*-host-session.vala"):
    s = f.read_text(encoding="utf-8")
    n = s.count("get_frida_agent_")
    if n:
        s = s.replace("get_frida_agent_", "get_scllqk_agent_")
        f.write_text(s, encoding="utf-8")
        changed.append((f.name + " blob 引用", str(f.relative_to(TREE)), n))
        print(f"  [ok] {f.name:<42} get_frida_agent_* x{n}")

# ---------------------------------------------------------------------------
print("==> [7/10] SELinux label：frida_memfd/frida_file -> scllqk_memfd/scllqk_file")
# ⚠️ 注意：patch.c 规则表 + ensure_type + linjector.vala fsetfilecon + pipe.vala 四处必须同步改，
# 改一半 = spawn 崩。frida_file 是注入流程依赖（v4 实测单独改 frida_file 本身 OK，
# 但必须规则表同步），整组一起改才安全。
patch_c = CORE / "lib" / "selinux" / "patch.c"
sub(patch_c, '"frida_file"', '"scllqk_file"', label="patch.c frida_file 规则表+ensure")
sub(patch_c, '"frida_memfd"', '"scllqk_memfd"', label="patch.c frida_memfd 规则表+ensure")
sub(CORE / "src" / "linux" / "linjector.vala", '"u:object_r:frida_memfd:s0"',
    '"u:object_r:scllqk_memfd:s0"', label="linjector fsetfilecon")
# linjector.vala 还有 2 处 frida_file setfilecon（临时 agent 文件），一并改
regex_sub(CORE / "src" / "linux" / "linjector.vala",
          r'u:object_r:frida_file:s0', 'u:object_r:scllqk_file:s0',
          expect=2, label="linjector frida_file context x2")
sub(CORE / "lib" / "pipe" / "pipe.vala", '"u:object_r:frida_file:s0"',
    '"u:object_r:scllqk_file:s0"', label="pipe.vala setfilecon")

# ---------------------------------------------------------------------------
print("==> [8/10] server↔helper abstract socket 前缀 /frida- -> /scllq-")
sub(CORE / "src" / "linux" / "frida-helper-backend.vala", '"/frida-" + Uuid.string_random ()',
    '"/scllq-" + Uuid.string_random ()', label="helper-backend fallback address")
sub(CORE / "src" / "linux" / "frida-helper-process.vala", '"/frida-" + Uuid.string_random ()',
    '"/scllq-" + Uuid.string_random ()', label="helper-process socket_path")
# helper 临时文件名
sub(CORE / "src" / "linux" / "frida-helper-process.vala", 'make_temporary_helper ("frida-helper-32", blob32.data)',
    'make_temporary_helper ("scllqk-helper-32", blob32.data)', label="helper-32 临时名")
sub(CORE / "src" / "linux" / "frida-helper-process.vala", 'make_temporary_helper ("frida-helper-64", blob64.data)',
    'make_temporary_helper ("scllqk-helper-64", blob64.data)', label="helper-64 临时名")
sub(CORE / "src" / "linux" / "frida-helper-process.vala", "get_frida_helper_", "get_scllqk_helper_",
    label="helper blob 函数名")

# ---------------------------------------------------------------------------
print("==> [9/10] DEFAULT_DIRECTORY 保持 re.frida.server（与 stock frida 16.5.7 客户端兼容；改名会导致握手/agent connection closed）")
# 原魔改把 re.frida.server 改成 re.scllqk.server 会破坏官方客户端协议兼容性。
# 这里仅记录，不做替换。

# ---------------------------------------------------------------------------

# SELinux: /sys/fs/selinux/policy 在部分内核/设备上可存在但读取失败(EINVAL)，
# 原实现会 g_printerr 告警但继续运行；为避免无害告警刷屏/误导，静默忽略加载失败。
patch_c = CORE / "lib" / "selinux" / "patch.c"
if patch_c.exists():
    sub(patch_c,
        '  if (!frida_load_policy (system_policy, &db, &db_data, &error))\n  {\n    g_printerr ("Unable to load SELinux policy from the kernel: %s\\n", error->message);\n    g_error_free (error);\n    return;\n  }',
        '  if (!frida_load_policy (system_policy, &db, &db_data, &error))\n  {\n    g_clear_error (&error);\n    return;\n  }',
        label="silence SELinux policy load warning")

print("==> [10/10] 磁盘文件名对齐（mod 只改内容引用 → configure 会连环报 File does not exist）")
# 先 sed 3 个 meson.build 的符号文件/头/def 引用（agent/gadget/server），
# 再按新引用改磁盘名。⚠️ 顺序：引用先改，磁盘后改名，二者必须同步。
for mb in [CORE / "lib" / "agent" / "meson.build",
           CORE / "lib" / "gadget" / "meson.build",
           CORE / "server" / "meson.build"]:
    s = mb.read_text(encoding="utf-8")
    n = 0
    # ⚠️ 全量替换（不要带连字符）：磁盘改名是按 frida-agent* glob（含点号形式
    # .symbols/.version/.def/.h），引用必须同步 —— 只换 frida-agent- 会漏
    # frida-agent.symbols 等点号引用 → configure 报 File does not exist
    for old, new in [("frida-agent", "scllqk-agent"),
                     ("frida-gadget", "scllqk-gadget"),
                     ("frida-server", "scllqk-server")]:
        n += s.count(old)
        s = s.replace(old, new)
    mb.write_text(s, encoding="utf-8")
    print(f"  [ok] {mb.relative_to(TREE)} 引用 sed x{n}")
    changed.append(("meson 引用 sed", str(mb.relative_to(TREE)), n))
# src/meson.build 的 helper 引用（同样全量，覆盖 frida-helper.version 等点号形式）
s = (CORE / "src" / "meson.build").read_text(encoding="utf-8")
n = 0
for old, new in [("frida-helper", "scllqk-helper"), ("frida-server", "scllqk-server")]:
    n += s.count(old)
    s = s.replace(old, new)
(CORE / "src" / "meson.build").write_text(s, encoding="utf-8")
print(f"  [ok] src/meson.build helper+server 引用 x{n}")
changed.append(("src/meson.build 引用", "subprojects/frida-core/src/meson.build", n))
# compat/build.py：路径含 "build" 会被排除规则跳过（踩坑 #12），其 HELPER/AGENT/
# GADGET/SERVER_TARGET + FILE_UNIX 常量仍指向 frida-* → meson 报
# "Can't invoke target `frida-helper`: target not found"。这里全量替换文件名相关常量。
build_py = CORE / "compat" / "build.py"
s = build_py.read_text(encoding="utf-8")
n = 0
for old in ["frida-helper", "frida-agent", "frida-gadget", "frida-server"]:
    n += s.count(old)
    s = s.replace(old, "scllqk" + old[len("frida"):])
build_py.write_text(s, encoding="utf-8")
print(f"  [ok] compat/build.py 常量 sed x{n}")
changed.append(("compat/build.py 常量", "subprojects/frida-core/compat/build.py", n))
# frida-core 根 meson.build：helper_name/agent_name/gadget_name 变量（2026-09 CI 实测漏网，
# 没改 → meson compile 回算 target 时仍找 frida-agent.so，且 helper 生成 segfault 连带）
for mb_extra in [CORE / "meson.build",
                 CORE / "src" / "linux" / "helpers" / "meson.build"]:
    s = mb_extra.read_text(encoding="utf-8")
    n = 0
    for old in ["frida-helper", "frida-agent", "frida-gadget", "frida-server"]:
        n += s.count(old)
        s = s.replace(old, "scllqk" + old[len("frida"):])
    mb_extra.write_text(s, encoding="utf-8")
    print(f"  [ok] {mb_extra.relative_to(TREE)} 引用 sed x{n}")
    changed.append(("meson 引用 sed2", str(mb_extra.relative_to(TREE)), n))
# 导出控制文件：frida-agent.{symbols,version,def,x86.symbols} / frida-gadget.* / frida-server.*
# 源文件：src/linux/frida-helper-*.{vala,c,resources}；⚠️ frida-android.resources 引用
# 未被 sed 匹配、绝不能改名（改了报反方向错误）。
# ⚠️ 顺序：上面先把 meson 引用 + build.py 都 sed 成 scllqk-*，这里再按新引用改磁盘名，
#    二者必须同步 —— 只改一边 configure 连环报 File does not exist / target not found。
renames = []
for base_dir, pat in [
    (CORE / "lib" / "agent", "frida-agent*"),
    (CORE / "lib" / "gadget", "frida-gadget*"),
    (CORE / "server", "frida-server*"),
    (CORE / "src" / "linux", "frida-helper-*"),
]:
    for f in base_dir.glob(pat):
        new_name = f.name.replace("frida-agent", "scllqk-agent").replace(
            "frida-gadget", "scllqk-gadget").replace(
            "frida-server", "scllqk-server").replace(
            "frida-helper-", "scllqk-helper-")
        target = f.with_name(new_name)
        if not target.exists():
            f.rename(target)
            renames.append(str(f.relative_to(TREE)))
print(f"  [ok] 磁盘改名 {len(renames)} 个文件")
changed.append(("磁盘文件名对齐", "(多处)", len(renames)))

# ---------------------------------------------------------------------------
print("\n==> VERIFY 静态自检（全部通过才能进容器）")
fails = []
checks = [
    # (文件 glob 相对 CORE/GUM, 禁止出现的串)
    (["lib/agent", "src", "server"], ["frida_agent_main"]),
    (["lib/base/socket.vala"], ['"Frida/"', "27042", "27052"]),
    (["lib/base/rpc.vala", "bindings/gumjs/runtime/worker.js",
      "bindings/gumjs/runtime/message-dispatcher.js"], ["'frida:rpc'", '"frida:rpc"']),
    (["src/frida-glue.c", "../frida-gum/gum/gum.c"], ['g_set_prgname ("frida")']),
    (["src/linux/linux-host-session.vala"], ["frida-agent-arm", "PathTemplate (\"frida-agent"]),
    (["lib/selinux/patch.c", "src/linux/linjector.vala", "lib/pipe/pipe.vala"],
     ["frida_memfd", "frida_file"]),
]
base_scan = [CORE, GUM]
bad = 0
for roots, patterns in checks:
    for pat in patterns:
        for root in roots:
            if root.startswith("../"):
                scan_root = [(CORE / root).resolve()]
            elif root in ("lib/agent", "src", "server", "lib/base/socket.vala",
                          "lib/base/rpc.vala", "src/frida-glue.c",
                          "src/linux/linux-host-session.vala",
                          "lib/selinux/patch.c", "src/linux/linjector.vala",
                          "lib/pipe/pipe.vala"):
                scan_root = [CORE / root]
            else:
                scan_root = [GUM / root]
            for sr in scan_root:
                if sr.is_file():
                    files = [sr]
                elif sr.is_dir():
                    files = [p for p in sr.rglob("*") if p.suffix in (".vala", ".c", ".h")]
                else:
                    continue
                for p in files:
                    try:
                        content = p.read_text(encoding="utf-8")
                    except Exception:
                        continue
                    if pat in content:
                        # x86.symbols 的 _scllqk_agent_main 含 frida_agent_main? 否。
                        # 但 meson.build 中 frida-android.resources 引用不含这些串。
                        print(f"  [!!] 残留 {pat} @ {p.relative_to(TREE)}")
                        bad += 1
if bad:
    sys.exit(f"\n[FAIL] {bad} 处残留，修复后再进容器")
print("  全部通过 ✓  下一步: rename-meson-refs 已内置；直接 20-build.sh")
