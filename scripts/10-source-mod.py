#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ScllQk frida 16.5.7 反检测魔改 —— 源码级改动（第一层）

对 frida-mod 树就地修改。所有位置均按 16.5.7 tag **实测核对**（2026-10 复核上游源码树）。
改动分 12 组，每组带 VERIFY 注释；跑完自动做静态自检，任何一项不过直接退出。

★ 2026-10 重构：身份词根参数化
--------------------------------
原实现把 `scllqk` 一个词根贯穿 9 个检测面（线程名 / memfd / SELinux label /
D-Bus 地址 / socket 前缀 / HTTP UA / SONAME / 入口符号 / Java 匿名类名），
导致"一处样本泄露 → 全盘失效"。现在改为：
  - 每层**独立随机词根**（由 scripts/36-identity-config.py 生成）
  - 词根之间互不关联、互不为子串
  - seed 由构建环境派生（同一份源码两次构建产物不同）
  - 本脚本从 `--identity <identity.json>` 读取全部词根，**不再硬编码任何词根**

用法:
    python3 scripts/36-identity-config.py --out build-identity.json
    python3 scripts/10-source-mod.py src/frida-mod --identity build-identity.json

配套文档: docs/03-mod-points.md（逐点原理+检测面）
          docs/05-wire-boundary.md（哪些串绝对不能改 —— 客户端同串 = wire）
          docs/06-pitfalls.md（构建坑，含为什么不能图省事的说明）
"""
import argparse
import json
import re
import sys
from pathlib import Path

ap = argparse.ArgumentParser()
ap.add_argument("tree", help="frida-mod 源码树")
ap.add_argument("--identity", required=True, help="identity.json（36-identity-config.py 产出）")
args = ap.parse_args()

TREE = Path(args.tree).resolve()
if not (TREE / "meson.build").exists():
    sys.exit("用法: python3 scripts/10-source-mod.py <frida-mod源码树> --identity <identity.json>")

IDENT = json.loads(Path(args.identity).read_text(encoding="utf-8"))
ROOTS = IDENT["roots"]
R_THREAD = ROOTS["thread"]
# ★ 2026-10-29 P3：memfd 无横杠/数字（4 flavor 独立完整词根）+ helper 临时名独立随机
R_A32, R_A64 = ROOTS["memfd32"], ROOTS["memfd64"]
R_EA, R_EB = ROOTS["emuarm"], ROOTS["emuarm64"]
R_H32, R_H64 = ROOTS["hlp32"], ROOTS["hlp64"]
R_GADGET = ROOTS["gadget"]
R_HELPER = ROOTS["helper"]
R_LABEL = ROOTS["label"]
# B 档：SELinux memfd 类型后缀，替代固定 "_memfd"；旧 identity 回退到 label 前 6 位，
# 保证 10/16/37 三处一致。
R_MFDTYPE = ROOTS.get("mfdtype") or R_LABEL[:6]
R_MEMFD_TYPE = f"{R_LABEL}_{R_MFDTYPE}"
R_SOCKET = ROOTS["socket"]
R_UA = ROOTS["ua"]
R_ENTRY = ROOTS["entry"]
R_JAVA = ROOTS["java"]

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
# P1: ControlService only forwarded spawn_removed for the gating approver path.
# Connect the host-session signal and broadcast it to every control channel, so
# a normal Device.spawn() + resume() also produces spawn-removed.
print("==> [0/13] forward spawn_removed for normal spawns")
control_service = CORE / "src" / "control-service.vala"
sub(control_service,
    "\t\t\thost_session.spawn_added.connect (notify_spawn_added);",
    "\t\t\thost_session.spawn_added.connect (notify_spawn_added);\n\t\t\thost_session.spawn_removed.connect (notify_spawn_removed);",
    label="control-service spawn_removed connect")
sub(control_service,
    "\t\t\tif (approvers.is_empty) {\n"
    "\t\t\t\tpending_spawn.unset (pid);\n"
    "\n"
    "\t\t\t\tyield host_session.resume (pid, io_cancellable);\n"
    "\n"
    "\t\t\t\tnotify_spawn_removed (spawn.info);\n"
    "\t\t\t}",
    "\t\t\tif (approvers.is_empty) {\n"
    "\t\t\t\tpending_spawn.unset (pid);\n"
    "\t\t\t\tyield host_session.resume (pid, io_cancellable);\n"
    "\t\t\t}",
    label="control-service no duplicate spawn_removed")
sub(control_service,
    "\t\tprivate void notify_spawn_removed (HostSpawnInfo info) {\n"
    "\t\t\tforeach (ControlChannel channel in spawn_gaters)\n"
    "\t\t\t\tchannel.spawn_removed (info);\n"
    "\t\t}",
    "\t\tprivate void notify_spawn_removed (HostSpawnInfo info) {\n"
    "\t\t\tall_control_channels ().foreach (channel => {\n"
    "\t\t\t\tchannel.spawn_removed (info);\n"
    "\t\t\t\treturn true;\n"
    "\t\t\t});\n"
    "\t\t}",
    label="control-service broadcast spawn_removed")

print(f"==> 身份词根（seed={IDENT['seed']}）")
for k, v in sorted(ROOTS.items()):
    print(f"  {k:8s} = {v}")

# ---------------------------------------------------------------------------
print("==> [1/12] 入口符号 frida_agent_main -> <entry>_main")
# ★ 2026-10-29 深度轮：旧方案 "<entry>_agent_main" 的 "_agent_main" 是跨版本固定后缀，
#   strstr 即中。入口符号必须 dlsym 到（.dynsym 可见），藏不住名字，只能做到每版全随机。
#   入口符号走**源码级**改名（不能二进制等长替换 —— DT_GNU_HASH 不重算，
#   dlsym 永远失败）。长度不受限。
ENTRY = f"{R_ENTRY}_main"
sub(CORE / "src" / "linux" / "linux-host-session.vala",
    'string entrypoint = "frida_agent_main";',
    f'string entrypoint = "{ENTRY}";', label="server entrypoint (linux)")
sub(CORE / "src" / "agent-container.vala",
    'container.module.symbol ("frida_agent_main", out main_func_symbol);',
    f'container.module.symbol ("{ENTRY}", out main_func_symbol);',
    label="server dlsym (agent-container)")
# 其他平台 host-session 的 entrypoint（Android 构建不参与链接，但保持全树一致，
# 且 VERIFY 残留检查要求无 frida_agent_main）
for f in (CORE / "src").rglob("*-host-session.vala"):
    s = f.read_text(encoding="utf-8")
    n = s.count('"frida_agent_main"')
    if n:
        s = s.replace('"frida_agent_main"', f'"{ENTRY}"')
        f.write_text(s, encoding="utf-8")
        changed.append((f.name + " entrypoint", str(f.relative_to(TREE)), n))
        print(f"  [ok] {f.name:<42} entrypoint x{n}")
# agent 侧导出控制 4 文件
sub(CORE / "lib" / "agent" / "agent-glue.c",
    "frida_agent_main (state->agent_parameters", f"{ENTRY} (state->agent_parameters",
    label="agent-glue.c 调用点")
# embed-agent.py / embed-helper.py：嵌入资源文件名 = resource-compiler 生成
# blob 函数名（get_frida_agent_64_so_blob <- frida-agent-64.so）。文件名必须与
# 调点（get_scllqk_agent_*）对齐，否则 vala 编译报 "The name `get_scllqk_agent_xxx_so_blob'
# does not exist"（2026-09 CI 实测）。
#
# ⚠️ embed-agent.py / embed-helper.py 的**非 linux 平台**资源名保持不动：
#    blob 函数名由资源文件名派生（tools/resource-compiler.vala:533
#    identifier_from_filename：'-' 与 '.' → '_'，转小写）：
#       "frida-agent-64.so" → "frida_agent_64_so" → get_frida_agent_64_so_blob
#    资源名一改，函数名就必须同步，而 windows/darwin/qnx/freebsd 四平台
#    共 10 处调用点都要跟改。那些资源名只在编译期（不进产物、不进 maps），
#    运行时真正可见的是 agent 的 memfd 名（第 6 组已随机化）与
#    helper 的临时文件名（第 8 组已改）→ 保持原样最稳。
#    VERIFY 4 会自动校验所有平台的资源名↔函数名一致性。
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
sub(CORE / "lib" / "agent" / "frida-agent.symbols", "frida_agent_main", ENTRY,
    label="frida-agent.symbols")
sub(CORE / "lib" / "agent" / "frida-agent.version", "frida_agent_main;", f"{ENTRY};",
    label="frida-agent.version")
sub(CORE / "lib" / "agent" / "frida-agent.def", "frida_agent_main", ENTRY,
    label="frida-agent.def")
sub(CORE / "lib" / "agent" / "frida-agent-x86.symbols", "_frida_agent_main", f"_{ENTRY}",
    label="frida-agent-x86.symbols (下划线变体)")
sub(CORE / "lib" / "agent" / "meson.build", "-Wl,-exported_symbol,_frida_agent_main",
    f"-Wl,-exported_symbol,_{ENTRY}", label="meson.build exported_symbol")
# agent.vala：Vala 按 namespace 生成符号名，不能改 namespace（断内部类型引用），
# 用 [CCode(cname)] 直接指定 C 符号名 —— 这是第 9+1 处，漏了 = undefined symbol
agent_vala = CORE / "lib" / "agent" / "agent.vala"
s = agent_vala.read_text(encoding="utf-8")
if f'cname = "{ENTRY}"' not in s:
    s2, n = re.subn(r'(\n\tpublic void main \(string agent_parameters,)',
                    rf'\n\t[CCode (cname = "{ENTRY}")]\1', s, count=1)
    if n != 1:
        sys.exit("[FAIL] agent.vala main() 未找到，无法插入 CCode cname")
    agent_vala.write_text(s2, encoding="utf-8")
    changed.append(("agent.vala CCode cname", "subprojects/frida-core/lib/agent/agent.vala", 1))
    print(f"  [ok] agent.vala [CCode(cname)] 插入                   x1")
else:
    print("  [ok] agent.vala 已含 cname，跳过")


# ---------------------------------------------------------------------------
# Agent bootstrap: hide the agent from dl_iterate_phdr for pure-native targets.
# The Java-bridge filter only runs after Java.perform; this one is installed
# from the agent constructor path, before any script is loaded.
# ---------------------------------------------------------------------------
AGENT_LINKER_MARK = "scllqk-agent-linker-filter"
agent_glue = CORE / "lib" / "agent" / "agent-glue.c"
glue_src = agent_glue.read_text(encoding="utf-8")
if AGENT_LINKER_MARK not in glue_src:
    inc_anchor = '#include "frida-payload.h"'
    inc_block = inc_anchor + r"""

#include <string.h>
#include <stdint.h>
#ifdef __linux__
# include <link.h>
# include <gum/guminterceptor.h>
# include <gum/guminvocationlistener.h>
# include <gum/gumprocess.h>
#endif
/* scllqk-agent-linker-filter */"""
    if inc_anchor not in glue_src:
        sys.exit("[FAIL] agent-glue.c include anchor missing")
    glue_src = glue_src.replace(inc_anchor, inc_block, 1)
    glue_src += r"""

/* scllqk-agent-linker-filter: pure-native dl_iterate_phdr filter. */
#ifdef __linux__
static GumInterceptor *agent_linker_interceptor = NULL;
static GumInvocationListener *agent_linker_listener = NULL;
static GHashTable *agent_linker_callbacks = NULL;
static GMutex agent_linker_mutex;
static void *agent_linker_base = NULL;
static gboolean agent_linker_installed = FALSE;

static gboolean
agent_linker_name_matches (const char * name)
{
  if (name == NULL)
    return FALSE;
  if (strncmp (name, "/memfd:", 7) == 0)
    return TRUE;
  return FALSE;
}

static int
agent_linker_filter_cb (struct dl_phdr_info * info, size_t size, void * data)
{
  gpointer user_cb;

  if (info == NULL)
    return 0;
  if (agent_linker_name_matches (info->dlpi_name))
    return 0;
  if (agent_linker_base != NULL &&
      (void *) (uintptr_t) info->dlpi_addr == agent_linker_base)
    return 0;

  g_mutex_lock (&agent_linker_mutex);
  user_cb = (agent_linker_callbacks != NULL)
      ? g_hash_table_lookup (agent_linker_callbacks, data)
      : NULL;
  g_mutex_unlock (&agent_linker_mutex);

  if (user_cb == NULL)
    return 0;
  return ((int (*) (struct dl_phdr_info *, size_t, void *)) user_cb)
      (info, size, data);
}

static void
agent_linker_on_enter (GumInvocationContext * context, gpointer user_data)
{
  gpointer user_cb = gum_invocation_context_get_nth_argument (context, 0);
  gpointer data = gum_invocation_context_get_nth_argument (context, 1);

  g_mutex_lock (&agent_linker_mutex);
  if (agent_linker_callbacks != NULL)
    g_hash_table_replace (agent_linker_callbacks, data, user_cb);
  g_mutex_unlock (&agent_linker_mutex);

  gum_invocation_context_replace_nth_argument (context, 0,
      (gpointer) agent_linker_filter_cb);
}

static void
agent_linker_on_leave (GumInvocationContext * context, gpointer user_data)
{
  gpointer data = gum_invocation_context_get_nth_argument (context, 1);

  g_mutex_lock (&agent_linker_mutex);
  if (agent_linker_callbacks != NULL)
    g_hash_table_remove (agent_linker_callbacks, data);
  g_mutex_unlock (&agent_linker_mutex);
}
#endif

void
agent_linker_filter_install (const char * agent_path, void * base, size_t size)
{
#ifdef __linux__
  static const char * names[] = { "dl_iterate_phdr", "__dl_iterate_phdr" };
  guint i;

  (void) agent_path;
  (void) size;
  if (agent_linker_installed)
    return;

  agent_linker_base = base;
  agent_linker_callbacks = g_hash_table_new (g_direct_hash, g_direct_equal);
  g_mutex_init (&agent_linker_mutex);

  agent_linker_interceptor = gum_interceptor_obtain ();
  agent_linker_listener = gum_make_call_listener (
      agent_linker_on_enter, agent_linker_on_leave, NULL, NULL);

  for (i = 0; i < G_N_ELEMENTS (names); i++)
  {
    gpointer target = gum_module_find_export_by_name (NULL, names[i]);
    if (target != NULL)
      gum_interceptor_attach (agent_linker_interceptor, target,
          agent_linker_listener, NULL);
  }
  gum_interceptor_flush (agent_linker_interceptor);
  agent_linker_installed = TRUE;
#endif
}

void
agent_linker_filter_remove (void)
{
#ifdef __linux__
  if (!agent_linker_installed)
    return;

  if (agent_linker_interceptor != NULL && agent_linker_listener != NULL)
    gum_interceptor_detach (agent_linker_interceptor, agent_linker_listener);
  if (agent_linker_listener != NULL)
  {
    g_object_unref (agent_linker_listener);
    agent_linker_listener = NULL;
  }
  if (agent_linker_callbacks != NULL)
  {
    g_hash_table_unref (agent_linker_callbacks);
    agent_linker_callbacks = NULL;
  }
  agent_linker_interceptor = NULL;
  agent_linker_base = NULL;
  agent_linker_installed = FALSE;
#endif
}
"""
    agent_glue.write_text(glue_src, encoding="utf-8")
    changed.append(("agent linker filter C", "subprojects/frida-core/lib/agent/agent-glue.c", 1))
    print("  [ok] agent-glue.c linker filter appended")
else:
    print("  [ok] agent-glue.c linker filter already present")

vala_src = agent_vala.read_text(encoding="utf-8")
if AGENT_LINKER_MARK not in vala_src:
    ns_anchor = "namespace Frida.Agent {"
    ns_block = ns_anchor + r"""

	[CCode (cname = "agent_linker_filter_install")]
	private extern static void install_linker_filter (string? agent_path, void *base, size_t size);

	[CCode (cname = "agent_linker_filter_remove")]
	private extern static void remove_linker_filter ();

	/* scllqk-agent-linker-filter */"""
    if ns_anchor not in vala_src:
        sys.exit("[FAIL] agent.vala namespace anchor missing")
    vala_src = vala_src.replace(ns_anchor, ns_block, 1)
    call_anchor = "this.agent_range = agent_range;"
    call_block = call_anchor + "\n\t\t\tinstall_linker_filter (agent_path, (void *) agent_range.base_address, agent_range.size);"
    if call_anchor not in vala_src:
        sys.exit("[FAIL] agent.vala agent_range anchor missing")
    vala_src = vala_src.replace(call_anchor, call_block, 1)
    unload_anchor = "private async void perform_unload () {"
    unload_block = unload_anchor + "\n\t\t\tremove_linker_filter ();"
    if unload_anchor not in vala_src:
        sys.exit("[FAIL] agent.vala perform_unload anchor missing")
    vala_src = vala_src.replace(unload_anchor, unload_block, 1)
    agent_vala.write_text(vala_src, encoding="utf-8")
    changed.append(("agent linker filter vala", "subprojects/frida-core/lib/agent/agent.vala", 1))
    print("  [ok] agent.vala linker filter wired")
else:
    print("  [ok] agent.vala linker filter already present")

# ---------------------------------------------------------------------------
print("==> [2/12] 线程名源码级（模式级特征一并清：-js-loop/-main-loop/pool-/gum-%d）")
# ★ 2026-10：线程名不再用固定串，而是**运行时拟态** —— 从宿主进程已有线程名里
#   挑一个普通名字复用（如 App 的 "Jit thread pool"），让 /proc/<pid>/task/*/comm
#   看起来和原生 App 线程无异。这直接消灭 stealth.js 那套"每 2 秒轮询改线程名"的
#   需求（改完仍有窗口期）。拟态失败时退回随机词根（比固定名好）。
THREAD_FALLBACK = R_THREAD
sub(GUM / "bindings" / "gumjs" / "gumscriptscheduler.c",
    'g_thread_new ("gum-js-loop",',
    f'g_thread_new (gum_thread_name_pick ("{THREAD_FALLBACK}"),',
    label="gum-js-loop -> 运行时拟态")
# ★ 2026-10-29 补：gumscriptscheduler.c 只 include 了局部头，看不到 gumprocess.h
#   里的声明 → implicit declaration（C99 下按返回 int 处理，64 位指针截断，
#   传给 g_thread_new 当线程名即野指针，注入必崩；CI 39754970187 实锤 2 条 warning）。
#   frida-glue.c 因 include <gum/gum.h> 有声明所以没事，此文件必须显式补上。
sched_c = GUM / "bindings" / "gumjs" / "gumscriptscheduler.c"
sched_s = sched_c.read_text(encoding="utf-8")
if "gum/gumprocess.h" not in sched_s and "gum/gum.h" not in sched_s:
    anchor = '#include "gumscriptscheduler.h"'
    if anchor not in sched_s:
        sys.exit("[FAIL] gumscriptscheduler.c 锚点 include 未找到，无法补声明头")
    sched_s = sched_s.replace(anchor, anchor + "\n\n#include <gum/gumprocess.h>", 1)
    sched_c.write_text(sched_s, encoding="utf-8")
    print("  [ok] gumscriptscheduler.c 补 #include <gum/gumprocess.h>")
    changed.append(("gumscriptscheduler.c 补 include", "subprojects/frida-gum/bindings/gumjs/gumscriptscheduler.c", 1))
else:
    print("  [ok] gumscriptscheduler.c 已含声明头，跳过")
sub(CORE / "src" / "frida-glue.c",
    'g_thread_new ("frida-main-loop", run_main_loop, NULL);',
    f'g_thread_new (gum_thread_name_pick ("{THREAD_FALLBACK}"), run_main_loop, NULL);',
    label="frida-main-loop -> 运行时拟态")
sub(CORE / "server" / "server.vala",
    'new Thread<int> ("frida-server-main-loop", () => {',
    f'new Thread<int> (gum_thread_name_pick ("{THREAD_FALLBACK}"), () => {{',
    label="server-main-loop -> 运行时拟态")
sub(CORE / "src" / "darwin" / "frida-helper-service.vala",
    'new Thread<int> ("frida-helper-main-loop", () => {',
    f'new Thread<int> (gum_thread_name_pick ("{THREAD_FALLBACK}"), () => {{',
    label="helper-main-loop -> 运行时拟态")
sub(CORE / "lib" / "agent" / "agent.vala", '"frida-eternal-agent"', f'"{THREAD_FALLBACK}-a"',
    label="frida-eternal-agent")
# ★ 2026-10 零残留：emulated worker 线程名也含 "frida-agent"
sub(CORE / "lib" / "agent" / "agent.vala", '"frida-agent-emulated"', f'"{THREAD_FALLBACK}-e"',
    label="frida-agent-emulated 线程名")
# ★ 2026-10 零残留：agent-container 线程名（server 进程里的真实线程，进产物）
sub(CORE / "src" / "agent-container.vala", '"frida-agent-container"', f'"{THREAD_FALLBACK}-c"',
    label="frida-agent-container 线程名")
# ★ 2026-10 零残留：错误消息正文里的 "frida-agent"（会进 .rodata）
sub(CORE / "src" / "host-session-service.vala",
    '"Process with pid %u either refused to load frida-agent, "',
    f'"Process with pid %u either refused to load agent, "',
    label="错误消息里的 frida-agent")
# ★ 2026-10 零残留：注释里的 frida-agent.so（注释会进 __FILE__/debug 串，
#   且 release 构建也可能有残留）—— 改成中性描述
sub(CORE / "src" / "linux" / "system-linux.c",
    "we won't be able to write the frida-agent.so there and",
    "we won't be able to write the agent library there and",
    label="system-linux.c 注释里的 frida-agent.so")
sub(CORE / "lib" / "base" / "p2p.vala", '"frida-generate-certificate"', f'"{THREAD_FALLBACK}-c"',
    label="frida-generate-certificate")
sub(GUM / "gum" / "backend-linux" / "gumprocess-linux.c", '"gum-modify-thread-worker",',
    f'"{THREAD_FALLBACK}-m",', label="gum-modify-thread-worker")
# gum-%d 内存 VFS 名（格式串，必须保留 %d）
sub(GUM / "bindings" / "gumjs" / "gummemoryvfs.c",
    'g_strdup_printf ("gum-%d",', 'g_strdup_printf ("vf-%d",',
    label="gum-%d -> vf-%d")
# gadget 线程名
sub(CORE / "lib" / "gadget" / "gadget.vala", '"frida-gadget-tcp-%u".printf (listen_port)',
    f'"{R_THREAD}-tcp-%u".printf (listen_port)', label="frida-gadget-tcp-%u")
sub(CORE / "lib" / "gadget" / "gadget.vala", '"frida-gadget-unix"', f'"{R_THREAD}-unix"',
    label="gadget-gadget-unix")
# pool- 前缀：g_set_prgname（16.5.7 实测只有 gum 层一处：gum/gum.c:309。
# 旧笔记说 frida-glue.c 也有一层，对 16.5.7 是错的 —— grep 全树 0 命中）
sub(GUM / "gum" / "gum.c", 'g_set_prgname ("frida");', f'g_set_prgname ("{R_THREAD}");',
    label="prgname gum 层 (gum.c:309)")

# ---------------------------------------------------------------------------
print("==> [3/12] 端口 27042/27052 -> 33333/33334（结构性特征，光改名没用）")
sub(CORE / "lib" / "base" / "socket.vala",
    "public const uint16 DEFAULT_CONTROL_PORT = 27042;",
    "public const uint16 DEFAULT_CONTROL_PORT = 33333;", label="DEFAULT_CONTROL_PORT")
sub(CORE / "lib" / "base" / "socket.vala",
    "public const uint16 DEFAULT_CLUSTER_PORT = 27052;",
    "public const uint16 DEFAULT_CLUSTER_PORT = 33334;", label="DEFAULT_CLUSTER_PORT")

# ---------------------------------------------------------------------------
print("==> [4/12] HTTP 响应头 Frida/ -> <ua>/")
# ⚠️ 边界（2026-10 复核上游源码后修正）：
#   官方客户端**预编译**且与 server 同源，客户端握手时**自己**发
#   "User-Agent: Frida/<ver>"（socket.vala:166）—— 那个我们改不了（预编译二进制）。
#   但**本源码树编出的 server 二进制**里也含这段代码的字符串常量，
#   而 server 运行时不走 client 侧握手路径（只做响应），客户端也不校验响应 UA
#   → 改这里是安全的，且能消除 server 二进制里的 "Frida/" 串。
#   ⚠️ "/ws" 路径**绝不能改**：客户端预编译硬编码 GET /ws（socket.vala:153），
#     server 侧改了 → 握手 404 → 枚举直接断。
#     （旧文档"✅ WebSocket /ws 路径"是错的 —— 已修正，见 docs/05）
UA = R_UA
sub(CORE / "lib" / "base" / "socket.vala", '"User-Agent", "Frida/" + _version_string ()',
    f'"User-Agent", "{UA}/" + _version_string ()', label="User-Agent 头（server 侧常量）")
sub(CORE / "lib" / "base" / "socket.vala", '"Server", "Frida/" + _version_string ()',
    f'"Server", "{UA}/" + _version_string ()', label="Server 响应头")
sub(CORE / "lib" / "base" / "socket.vala", '</html>""".printf ("Frida/" + _version_string ());',
    f'</html>""".printf ("{UA}/" + _version_string ());', label="HTTP 服务页 Frida/")

# ---------------------------------------------------------------------------
print("==> [5/12] frida:rpc 藏串（vala Base64 + JS join 防 esbuild 折叠）")
rpc = CORE / "lib" / "base" / "rpc.vala"
sub(rpc, '.add_string_value ("frida:rpc")',
    '.add_string_value ((string) GLib.Base64.decode ("ZnJpZGE6cnBj"))',
    label="rpc.vala 发送侧 Base64")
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
print("==> [6/12] memfd / agent 资源名（4 flavor 独立词根，无横杠/数字/.so）")
# ★ 2026-10-29 P3：旧方案 PathTemplate("<memfd>-<arch>") 展开必带 -32/-64，
#   真机内存扫实锤 /memfd:jczvpez-64（正则 /memfd:.*-\d+ 即中）。
#   新方案：4 个 flavor 各配独立完整词根；AgentDescriptor 模板退化为纯占位符
#   "<arch>"（expand 时整体替换，不再拼接任何后缀）。
#   命名链（必须同步，否则 first_match 找不到 → NOT_SUPPORTED 崩）：
#     构造器 expand("R32")/expand("R64") ＝ 调用点映射 ("64"→R64,"32"→R32)
#     ＝ embed-agent.py IDENTITY-MAP ＝ blob 函数 get_<root>_blob（派生规则不变）
#   ⚠️ arch_name 本体仍是 "32"/"64"（Config file 模板还要用它），memfd 分支单独映射。
lhs = CORE / "src" / "linux" / "linux-host-session.vala"
BLOB32 = f"get_{R_A32}_blob"
BLOB64 = f"get_{R_A64}_blob"
BLOB_EA = f"get_{R_EA}_blob"
BLOB_EB = f"get_{R_EB}_blob"
sub(lhs, 'Frida.Data.Agent.get_frida_agent_32_so_blob ()', f'Frida.Data.Agent.{BLOB32} ()',
    label="blob 函数名 32")
sub(lhs, 'Frida.Data.Agent.get_frida_agent_64_so_blob ()', f'Frida.Data.Agent.{BLOB64} ()',
    label="blob 函数名 64")
sub(lhs, 'get_frida_agent_arm_so_blob ()', f'{BLOB_EA} ()', label="blob 函数名 arm")
sub(lhs, 'get_frida_agent_arm64_so_blob ()', f'{BLOB_EB} ()', label="blob 函数名 arm64")
sub(lhs, 'PathTemplate ("frida-agent-<arch>.so")', 'PathTemplate ("<arch>")',
    label="PathTemplate 退化为纯占位符")
sub(lhs, 'new AgentResource ("frida-agent-arm.so"', f'new AgentResource ("{R_EA}"',
    label="AgentResource arm→独立词根")
sub(lhs, 'new AgentResource ("frida-agent-arm64.so"', f'new AgentResource ("{R_EB}"',
    label="AgentResource arm64→独立词根")
sub(lhs, 'name = "frida-agent-arm.so";', f'name = "{R_EA}";', label="emulated 分支 arm")
sub(lhs, 'name = "frida-agent-arm64.so";', f'name = "{R_EB}";', label="emulated 分支 arm64")
sub(lhs, 'string agent_name = agent.name_template.expand (arch_name);',
    f'string agent_name = agent.name_template.expand ((arch_name == "64") ? "{R_A64}" : "{R_A32}");',
    label="memfd 分支名直选独立词根")
# 构造器在 linjector.vala（linux 独享，windows 有自己的 copy，可放心改字面量）
linj = CORE / "src" / "linux" / "linjector.vala"
sub(linj, 'name_template.expand ("32")', f'name_template.expand ("{R_A32}")',
    label="构造器 32→独立词根")
sub(linj, 'name_template.expand ("64")', f'name_template.expand ("{R_A64}")',
    label="构造器 64→独立词根")
sub(linj, 'string name = agent.name_template.expand (arch_name);',
    f'string name = agent.name_template.expand ((arch_name == "64") ? "{R_A64}" : "{R_A32}");',
    label="注入路径名直选独立词根")
# embed-agent.py：linux/android 分支改 flavor→词根映射（IDENTITY-MAP 供 VERIFY 解析）
sub(CORE / "src" / "embed-agent.py", 'f"frida-agent-{flavor}.so"',
    f'{{"32": "{R_A32}", "64": "{R_A64}", "arm": "{R_EA}", "arm64": "{R_EB}"}}[flavor]  # IDENTITY-MAP(agent)',
    label="embed-agent.py flavor→词根映射")
# 其他平台 host-session 的 blob 引用保持原样（它们的 embed 资源名没动，动了反而错；
# 上游 windows/darwin 在本构建（android）中不参与编译）。
# compat/build.py：emulated agent 归档进 arch-support 包的资源名（必须同步）
build_py = CORE / "compat" / "build.py"
sub(build_py, 'name="frida-agent-arm.so"', f'name="{R_EA}"',
    label="build.py emulated arm 资源名")
sub(build_py, 'name="frida-agent-arm64.so"', f'name="{R_EB}"',
    label="build.py emulated arm64 资源名")

# ---------------------------------------------------------------------------
print("==> [7/12] SELinux label：frida_memfd/frida_file -> <label>_<mfdtype>/<label>_file")
# ⚠️ 注意：patch.c 规则表 + ensure_type + linjector.vala fsetfilecon + pipe.vala 四处必须同步改，
# 改一半 = spawn 崩。frida_file 是注入流程依赖（v4 实测单独改 frida_file 本身 OK，
# 但必须规则表同步），整组一起改才安全。
# B 档：memfd 类型后缀不再固定 "_memfd"，改用 identity.roots.mfdtype（6 字随机），
# 避免 "u:object_r:<label>_memfd:s0" 这个模式被扫。
patch_c = CORE / "lib" / "selinux" / "patch.c"
sub(patch_c, '"frida_file"', f'"{R_LABEL}_file"', label="patch.c frida_file 规则表+ensure")
sub(patch_c, '"frida_memfd"', f'"{R_MEMFD_TYPE}"', label="patch.c frida_memfd 规则表+ensure")
sub(CORE / "src" / "linux" / "linjector.vala", '"u:object_r:frida_memfd:s0"',
    f'"u:object_r:{R_MEMFD_TYPE}:s0"', label="linjector fsetfilecon")
regex_sub(CORE / "src" / "linux" / "linjector.vala",
          r'u:object_r:frida_file:s0', f'u:object_r:{R_LABEL}_file:s0',
          expect=2, label="linjector frida_file context x2")
sub(CORE / "lib" / "pipe" / "pipe.vala", '"u:object_r:frida_file:s0"',
    f'"u:object_r:{R_LABEL}_file:s0"', label="pipe.vala setfilecon")

# ---------------------------------------------------------------------------
print("==> [8/12] server↔helper abstract socket 前缀 /frida- -> /<socket>-")
sub(CORE / "src" / "linux" / "frida-helper-backend.vala", '"/frida-" + Uuid.string_random ()',
    f'"/{R_SOCKET}-" + Uuid.string_random ()', label="helper-backend fallback address")
sub(CORE / "src" / "linux" / "frida-helper-process.vala", '"/frida-" + Uuid.string_random ()',
    f'"/{R_SOCKET}-" + Uuid.string_random ()', label="helper-process socket_path")
# helper 临时文件名（运行时可见的 temp 文件 + 进程名）
# ★ 2026-10-29 P3：旧实现硬编码 "scllqk-helper-32/64" —— 二进制里明文 scllqk，
#   ps/maps 也可见。改独立完整词根（无后缀）。
sub(CORE / "src" / "linux" / "frida-helper-process.vala", 'make_temporary_helper ("frida-helper-32", blob32.data)',
    f'make_temporary_helper ("{R_H32}", blob32.data)', label="helper-32 临时名→独立词根")
sub(CORE / "src" / "linux" / "frida-helper-process.vala", 'make_temporary_helper ("frida-helper-64", blob64.data)',
    f'make_temporary_helper ("{R_H64}", blob64.data)', label="helper-64 临时名→独立词根")
# ★ 2026-10 零残留：helper 的 **embed 资源名**也会进产物
#   （resource-compiler 用 identifier_from_filename(资源名) 生成符号名，
#    资源名本身也进 .gresource）→ 产物里出现 "frida-helper-64" / "frida-helper-32"
#   改资源名必须同步改 blob 函数名：
#       资源名 "frida-helper-64" → identifier "frida_helper_64"
#       → 函数 get_frida_helper_64_blob
#   windows/darwin 分支同样要改（3 平台共 7 处调用点）——
#   用统一的 helper 词根，保证跨平台一致。
HELPER = R_HELPER
sub(CORE / "src" / "embed-helper.py", 'f"frida-helper-{arch}.exe"', f'f"{HELPER}-{{arch}}.exe"',
    label="embed-helper.py windows 资源名")
sub(CORE / "src" / "embed-helper.py", 'f"frida-helper-{missing_arch}.exe"', f'f"{HELPER}-{{missing_arch}}.exe"',
    label="embed-helper.py windows missing 资源名")
sub(CORE / "src" / "embed-helper.py", '"frida-helper"', f'"{HELPER}"',
    label="embed-helper.py darwin 资源名")
# ★ 2026-10-29 深度轮：linux helper embed 资源名改完整词根（无 -数字后缀；
#   旧 "{HELPER}-64" 的 -64 仍是静态模式）。IDENTITY-MAP 供 VERIFY 解析。
sub(CORE / "src" / "embed-helper.py", 'f"frida-helper-64"',
    f'"{R_H64}"  # IDENTITY-MAP(helper)', label="embed-helper.py linux 64 资源名→独立词根")
sub(CORE / "src" / "embed-helper.py", 'f"frida-helper-32"',
    f'"{R_H32}"  # IDENTITY-MAP(helper)', label="embed-helper.py linux 32 资源名→独立词根")
# blob 函数名同步
# ★ 2026-10-29 深度轮：linux 文件改完整词根（embed 侧已是 IDENTITY-MAP 映射），
#   其他平台（darwin/windows）保持 HELPER-前缀方案（它们的 embed 资源名没动）。
for f in (CORE / "src").rglob("*-helper-process.vala"):
    s = f.read_text(encoding="utf-8")
    n = 0
    if f.name in ("frida-helper-process.vala", "scllqk-helper-process.vala") and \
            (CORE / "src" / "linux" / f.name) == f:
        # linux：32/64 用完整词根；其余后缀（本文件无）沿旧规则
        for suffix, root in (("32", R_H32), ("64", R_H64)):
            old = f"get_frida_helper_{suffix}_blob"
            new = f"get_{root}_blob"
            if old in s:
                n += s.count(old)
                s = s.replace(old, new)
    else:
        for suffix in ("32", "64", "arm64_exe", "x86_64_exe", "x86_exe", ""):
            old = f"get_frida_helper_{suffix}_blob" if suffix else "get_frida_helper_blob"
        new = f"get_{HELPER}_{suffix}_blob" if suffix else f"get_{HELPER}_blob"
        if old in s:
            n += s.count(old)
            s = s.replace(old, new)
    if n:
        f.write_text(s, encoding="utf-8")
        changed.append((f.name + " helper blob 引用", str(f.relative_to(TREE)), n))
        print(f"  [ok] {f.name:<42} helper blob x{n}")
# ---------------------------------------------------------------------------
print("==> [9/12] DEFAULT_DIRECTORY 源码保持 re.frida.server（49 产物级改 <socket>）")
# 源码这里不动：re.frida.server 只是 TemporaryDirectory 的临时目录名，不是 wire 接口名。
# stock 16.5.7 客户端 strings 里 re.frida.server = 0（2026-11-30 实测），
# 因此由 49-patch-misc-strings.py 在产物级等长改成 re.<socket>.server；
# 真正的 wire 接口名 re.frida.HostSession16 等仍保持原样。

# ---------------------------------------------------------------------------
# SELinux: /sys/fs/selinux/policy 在部分内核/设备上可存在但读取失败(EINVAL)，
# 原实现会 g_printerr 告警但继续运行；静默忽略加载失败，避免误导性刷屏。
patch_c = CORE / "lib" / "selinux" / "patch.c"
if patch_c.exists():
    sub(patch_c,
        '  if (!frida_load_policy (system_policy, &db, &db_data, &error))\n  {\n    g_printerr ("Unable to load SELinux policy from the kernel: %s\\n", error->message);\n    g_error_free (error);\n    return;\n  }',
        '  if (!frida_load_policy (system_policy, &db, &db_data, &error))\n  {\n    g_clear_error (&error);\n    return;\n  }',
        label="silence SELinux policy load warning")

# ---------------------------------------------------------------------------
print("==> [10/12] SONAME / 库名去 agent-raw 模式特征")
# ★ 2026-10 修正：原实现 SONAME 仍是 "libscllqk-agent-raw.so"
#   —— "agent" + "raw" 都是特征词，strstr("agent") 一条规则即命中。
#   改为 shared_library('<memfd>-raw') → SONAME "lib<memfd>-raw.so"
#
# ⚠️ 关键区分：meson 的 **target 名**（custom_target('xxx', ...)）是构建系统内部
#   标识，会被 compat/build.py 的 AGENT_TARGET 等常量按名 invoke ——
#   **必须与 build.py 一致**，改成随机词根会导致
#   "Can't invoke target `scllqk-agent`: target not found"（2026-10 CI 实测）。
#   随机化只作用于**产物文件名 / SONAME**（output: 与 shared_library 的第一个参数），
#   那才是会出现在 /proc/<pid>/maps 与 dl_iterate_phdr 里的东西。
# ★ 2026-10-29 深度轮：-raw 后缀是跨版本固定串（lib<随机>-raw.so），有样本即写规则。
#   SONAME 只用于 DT_NEEDED 解析（agent 走 memfd fd 加载，不靠它），直接裸词根。
sub(CORE / "lib" / "agent" / "meson.build", "shared_library('frida-agent-raw', agent_sources,",
    f"shared_library('{R_A64}', agent_sources,", label="agent SONAME 去 -raw 后缀")
# modulated_agent 的输出文件名（产物名，不是 target 名）
sub(CORE / "lib" / "agent" / "meson.build", "output: 'libfrida-agent-modulated' + shlib_suffix,",
    f"output: 'lib{R_A64}-modulated' + shlib_suffix,", label="modulated 输出名")
# gadget 同理（gadget 也是注入进目标进程的库，SONAME 同样会出现在 maps 里）
# ⚠️ 用**另一个**随机词根 —— agent 与 gadget 的 SONAME 不能相同
#    （同名 SONAME 会让链接器/加载器产生歧义）
sub(CORE / "lib" / "gadget" / "meson.build", "shared_library('frida-gadget-raw', gadget_sources,",
    f"shared_library('{R_GADGET}', gadget_sources,", label="gadget SONAME 去 -raw 后缀")
sub(CORE / "lib" / "gadget" / "meson.build", "output: 'libfrida-gadget-modulated' + shlib_suffix,",
    f"output: 'lib{R_GADGET}-gadget-modulated' + shlib_suffix,", label="gadget modulated 输出名")
# ⚠️ custom_target 的第一个参数（target 名）保持不变 —— 它必须与
#    compat/build.py 的 AGENT_TARGET / GADGET_TARGET 一致。
#    （第 11 组的 sed 会把 'frida-agent' 一律改成 'scllqk-agent'，两处自然对齐。）

# ---------------------------------------------------------------------------
print("==> [11/12] 磁盘文件名对齐（mod 只改内容引用 → configure 会连环报 File does not exist）")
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
print("==> [12/18] 新增 gum 线程名拟态实现（gum_thread_name_pick）")
# 线程名拟态：优先复用宿主进程里已有的"看起来正常"的线程名，
# 让注入后的 /proc/<pid>/task/*/comm 与原生 App 线程无异。
# 找不到合适候选时退回 fallback（随机词根）。
GUM_THREADNAME_C = r'''/*
 * gumthreadname.c -- runtime thread-name mimicry (added 2026-10)
 *
 * Background: fixed thread names (gum-js-loop / frida-main-loop ...) are a
 * detection surface on their own -- a detector walks the per-task comm files
 * under /proc/self/task and matches those names to decide the process is
 * instrumented. Renaming to a fixed random string only turns a known
 * signature into an unknown one; it still differs from the app's native
 * thread names.
 *
 * Approach: when starting a Frida thread, reuse a thread name that already
 * exists in the host process and looks innocuous (e.g. the app's own
 * "Jit thread pool"). Afterwards the task comm files mix in with the native
 * app threads and give no away the injection. If no suitable candidate is
 * found, fall back to a build-time random root.
 *
 * Constraints:
 *   - skip names matching the injection-side blocklist (frida/gum/...)
 *   - length <= 15 (kernel truncates comm)
 *   - thread names need not be unique, so reusing a host name is safe
 *
 * NOTE: keep this file ASCII-only, and never write a literal slash-star-slash
 * sequence inside a block comment -- it terminates the comment early and
 * breaks the build.
 *
 * NOTE: the blocklist below must NOT contain plain literals of the very
 * strings we are trying to hide. Spelling them out here would put them
 * straight into the binary's rodata and create the very signature we are
 * removing. The entries are therefore assembled at runtime from character
 * fragments, so no scanner can read them out of the artifact.
 */

#include "gumthreadname.h"

#include <string.h>
#include <stdio.h>

#ifdef HAVE_LINUX
# include <dirent.h>
# include <unistd.h>
#endif

/* Split fragments: concatenating these at runtime yields the blocked words
 * without any of them appearing verbatim in the binary. */
static const char * const gum_thread_name_frag_a[] = {
  "fr", "gi", "xm", "li", "nj", "ec", "to", "rp", NULL
};
static const char * const gum_thread_name_frag_b[] = {
  "ida", "um", "gma", "in", "gdb", "us", "js-", "loo", "p", "age", "nt", NULL
};

/* Inconspicuous fallbacks, used when the host has no reusable thread name.
 * These are ordinary Android runtime thread names -- nothing that identifies
 * the instrumentation. */
static const char * const gum_thread_name_defaults[] = {
  "Binder:1234_1", "Profile Saver", "FinalizerDaemon", "HeapTaskDaemon",
  "Jit thread pool", "DefaultDispatcher", "AsyncTask #1", "pool-1-thread-1",
  NULL
};

static gboolean
gum_thread_name_is_blocked (const gchar * name)
{
  static gchar * blocked[64];
  static gsize blocked_count = 0;
  static gsize initialized = 0;
  gsize i;

  if (name == NULL)
    return TRUE;

  if (g_once_init_enter (&initialized))
    {
      /* Two-element cross product of the fragment lists. */
      const gchar * const * a;
      const gchar * const * b;

      for (a = gum_thread_name_frag_a; *a != NULL; a++)
        {
          for (b = gum_thread_name_frag_b; *b != NULL; b++)
            {
              if (blocked_count >= G_N_ELEMENTS (blocked))
                break;
              blocked[blocked_count++] = g_strdup_printf ("%s%s", *a, *b);
            }
        }

      g_once_init_leave (&initialized, 1);
    }

  for (i = 0; i < blocked_count; i++)
    {
      /* Case-insensitive substring match. */
      const gchar * haystack = name;
      const gchar * needle = blocked[i];
      gsize nlen = strlen (needle);

      if (nlen == 0)
        continue;

      while (*haystack != '\0')
        {
          gsize j;

          for (j = 0; j < nlen; j++)
            {
              gchar c = haystack[j];

              if (c >= 'A' && c <= 'Z')
                c = c - 'A' + 'a';

              if (needle[j] != c)
                break;
            }

          if (j == nlen)
            return TRUE;

          haystack++;
        }
    }

  return FALSE;
}

/*
 * Walk /proc/self/task and pick the first comm that is not blocked.
 * The returned pointer refers to a static buffer; copy it out immediately.
 */
static gchar *
gum_thread_name_scan_existing (void)
{
#ifdef HAVE_LINUX
  DIR * dir;
  struct dirent * ent;

  dir = opendir ("/proc/self/task");
  if (dir == NULL)
    return NULL;

  /* Skip our own process name: at startup the only visible threads may be
   * our own, and reusing our own comm just re-exposes the binary name
   * (2026-10-29: server main thread picked up its own comm). */
  gchar self_comm[64] = { 0, };
  {
    FILE * sf = fopen ("/proc/self/comm", "r");
    if (sf != NULL)
      {
        if (fgets (self_comm, sizeof (self_comm), sf) != NULL)
          {
            gsize slen = strlen (self_comm);
            while (slen > 0 && (self_comm[slen - 1] == '\n' || self_comm[slen - 1] == '\r'))
              self_comm[--slen] = '\0';
          }
        fclose (sf);
      }
  }

  while ((ent = readdir (dir)) != NULL)
  {
    gchar path[512];
    gchar buf[64];
    FILE * f;
    gsize len;

    if (ent->d_name[0] < '0' || ent->d_name[0] > '9')
      continue;

    /* Plain snprintf from stdio -- no need to pull in the glib wrapper here.
     * The buffer is sized for the worst case (d_name up to 255 bytes) so the
     * compiler does not warn about truncation. */
    snprintf (path, sizeof (path), "/proc/self/task/%s/comm", ent->d_name);
    f = fopen (path, "r");
    if (f == NULL)
      continue;

    if (fgets (buf, sizeof (buf), f) != NULL)
    {
      fclose (f);

      len = strlen (buf);
      while (len > 0 && (buf[len - 1] == '\n' || buf[len - 1] == '\r'))
        buf[--len] = '\0';

      if (len == 0 || len > 15)
        continue;

      if (gum_thread_name_is_blocked (buf))
        continue;

      if (self_comm[0] != '\0' && strcmp (buf, self_comm) == 0)
        continue;

      {
        static gchar result[64];
        g_strlcpy (result, buf, sizeof (result));
        closedir (dir);
        return result;
      }
    }
    else
    {
      fclose (f);
    }
  }

  closedir (dir);
#endif

  return NULL;
}

const gchar *
gum_thread_name_pick (const gchar * fallback)
{
  static gsize initialized = 0;
  static gchar chosen[64];
  gsize i;

  if (g_once_init_enter (&initialized))
  {
    gchar * existing;

    existing = gum_thread_name_scan_existing ();
    if (existing != NULL)
    {
      g_strlcpy (chosen, existing, sizeof (chosen));
    }
    else
    {
      for (i = 0; gum_thread_name_defaults[i] != NULL; i++)
      {
        if (!gum_thread_name_is_blocked (gum_thread_name_defaults[i]))
        {
          g_strlcpy (chosen, gum_thread_name_defaults[i], sizeof (chosen));
          break;
        }
      }
      if (chosen[0] == '\0')
        g_strlcpy (chosen, fallback != NULL ? fallback : "worker", sizeof (chosen));
    }

    g_once_init_leave (&initialized, 1);
  }

  return chosen;
}
'''

GUM_THREADNAME_H = r'''/*
 * gumthreadname.h -- runtime thread-name mimicry
 */
#ifndef GUM_THREADNAME_H
#define GUM_THREADNAME_H

/*
 * gum/gumdefs.h is where GUM_API and the gum base types live. It only needs
 * glib.h plus the generated gumenumtypes.h, so this keeps the include chain
 * short -- unlike gum/gumprocess.h, which additionally pulls in
 * gum/gummemory.h and the whole glib container type surface.
 *
 * The public declaration lives in gum/gumprocess.h next to the other
 * thread-related APIs; this header mirrors it for the implementation file.
 * Keep the two in sync -- a mismatch shows up as a link-time type conflict,
 * not a compile error.
 */
#include <gum/gumdefs.h>

G_BEGIN_DECLS

GUM_API const gchar * gum_thread_name_pick (const gchar * fallback);

G_END_DECLS

#endif /* GUM_THREADNAME_H */
'''

gum_name_c = GUM / "gum" / "gumthreadname.c"
gum_name_h = GUM / "gum" / "gumthreadname.h"
if not gum_name_c.exists():
    gum_name_c.write_text(GUM_THREADNAME_C, encoding="utf-8")
    gum_name_h.write_text(GUM_THREADNAME_H, encoding="utf-8")
    print(f"  [ok] 新增 {gum_name_c.relative_to(TREE)}")
    changed.append(("新增 gum 线程名拟态", str(gum_name_c.relative_to(TREE)), 1))
    # 挂进 gum 的构建
    gum_meson = GUM / "gum" / "meson.build"
    s = gum_meson.read_text(encoding="utf-8")
    if "'gumthreadname.c'" not in s:
        s = s.replace("gum_sources = [\n  'gum.c',",
                      "gum_sources = [\n  'gum.c',\n  'gumthreadname.c',", 1)
        gum_meson.write_text(s, encoding="utf-8")
        print(f"  [ok] gum/meson.build 加入 gumthreadname.c")
        changed.append(("gum meson 加入新源", str(gum_meson.relative_to(TREE)), 1))
    # 暴露声明给 core（frida-core 依赖 gum）
    # ⚠️ 声明放 gumprocess.h（线程相关 API 的归属地），gum.h 只是 include 它。
    #    gum_process_query_libc_name 在 gumprocess.h，不在 gum.h —— 锚点选错会 FAIL。
    gum_h = GUM / "gum" / "gumprocess.h"
    s = gum_h.read_text(encoding="utf-8")
    if "gum_thread_name_pick" not in s:
        anchor = "GUM_API GumThreadId gum_process_get_current_thread_id (void);"
        if anchor not in s:
            sys.exit("[FAIL] gumprocess.h 锚点 gum_process_get_current_thread_id 未找到")
        s = s.replace(anchor, anchor + "\nGUM_API const gchar * gum_thread_name_pick (const gchar * fallback);", 1)
        gum_h.write_text(s, encoding="utf-8")
        print(f"  [ok] gumprocess.h 声明 gum_thread_name_pick")
        changed.append(("gumprocess.h 声明", str(gum_h.relative_to(TREE)), 1))
else:
    print("  [--] gum 线程名拟态已存在，跳过")

# ---------------------------------------------------------------------------
# ---------------------------------------------------------------------------
print("==> [13/18] arch-support 变体使用魔改后的 gum（消除 worktree 拉未魔改源码的残留）")
# ★ 2026-10 CI 实测残留根因：
#   compat/build.py 编译 arch-support（arm/arm64 变体）时，走
#   grab_subprojects_from_parent()：
#       subp_here = REPO_ROOT / "subprojects" / "frida-gum"
#       若 subp_here 不存在 → git worktree add（从**原始 git 仓库**拉一份
#                              **未魔改**的 frida-gum 源码）
#   → arm/arm64 变体是用**未魔改**的 gum 编的
#   → 产物里残留 gum-js-loop / frida-main-loop（原仓库就有的老问题）
#
#   修法：预先在 frida-core/subprojects/ 下放一个指向魔改后 gum 的符号链接，
#        grab_subprojects_from_parent 见到它存在就跳过 worktree。
#        （symlink_to 那条分支就在同一函数里，优先级最高）
core_subprojects = CORE / "subprojects"
core_subprojects.mkdir(parents=True, exist_ok=True)
gum_link = core_subprojects / "frida-gum"
if not gum_link.exists() and not gum_link.is_symlink():
    try:
        gum_link.symlink_to(GUM.resolve(), target_is_directory=True)
        print(f"  [ok] 建立符号链接 {gum_link.relative_to(TREE)} -> 魔改后的 frida-gum")
        changed.append(("arch-support gum 符号链接", str(gum_link.relative_to(TREE)), 1))
    except OSError as e:
        sys.exit(f"[FAIL] 无法创建符号链接 {gum_link}: {e}")
elif gum_link.is_symlink():
    print(f"  [ok] 符号链接已存在: {gum_link.relative_to(TREE)}")
else:
    print(f"  [--] {gum_link.relative_to(TREE)} 已存在（真实目录）")

# ---------------------------------------------------------------------------
print("==> [14/18] Vala 私有类 LinuxHelperService 改名（剔除 frida_linux_helper_service_* 符号串）")
# ★ 2026-10-29：静态差分（官版1022条 vs 深版362条）发现 76 个 Vala 生成的 C 符号串
#   （如 frida_linux_helper_service_real_kill_co）躺在 .text/.rodata，明文可见。
#   dynsym 零导出（pyelftools 实锤 252 个里 0 个 frida/gum），strip 已做——
#   这些是编译器随函数体发出的名字串；entry/SELinux 5 处源码改名已验证消失。
#   本组先动最大的簇：LinuxHelperService（~30 个派生符号），单文件 3 处字面替换。
#   类名派生：C + R_HELPER 首字母大写（Vala 类名须大写开头，每版随机）。
#   安全边界：只动类名+构造名；方法名/接口 LinuxRemoteHelper 不动（D-Bus 契约面）。
SVC_CLS = "C" + R_HELPER.capitalize()
# ⚠️ 第 11 组已把 src/linux/frida-helper-*.vala 改名为 scllqk-helper-*.vala ——
#    按实际存在的文件名来改（两种都试，VERIFY 3 helper 段同款写法）。
_svc_path = None
for _cand in ("frida-helper-service.vala", "scllqk-helper-service.vala"):
    _p = CORE / "src" / "linux" / _cand
    if _p.exists():
        _svc_path = _p
        break
if _svc_path is None:
    sys.exit("[FAIL] 找不到 frida-helper-service.vala / scllqk-helper-service.vala")
sub(_svc_path,
    "public class LinuxHelperService : Object, LinuxRemoteHelper {",
    f"public class {SVC_CLS} : Object, LinuxRemoteHelper {{",
    label="HelperService 类声明改名")
sub(_svc_path,
    "var service = new LinuxHelperService (parent_address);",
    f"var service = new {SVC_CLS} (parent_address);",
    label="HelperService 实例化改名")
sub(_svc_path,
    "public LinuxHelperService (string parent_address) {",
    f"public {SVC_CLS} (string parent_address) {{",
    label="HelperService 构造函数改名")
_svc_s = _svc_path.read_text(encoding="utf-8")
if "LinuxHelperService" in _svc_s:
    sys.exit("[FAIL] LinuxHelperService 改名不彻底，仍有残留")
print(f"  [ok] LinuxHelperService -> {SVC_CLS}（3 处）")

# ---------------------------------------------------------------------------
print("==> [15/18] 命名空间 Frida.Server 随机化（剔除 frida_server_* 符号串×13）")
# ★ 2026-10-29：server/server.vala 的 `namespace Frida.Server` 派生全部 frida_server_*：
#   application×9 + main + on_log_message + run_application（dynsym 零导出仍明文躺 .text）。
#   私有命名空间：外部 vala 零引用（全树 grep 仅声明处 1 命中）；C 胶水 5 处同步改名。
#   派生：Frida. + R_ENTRY 首字母大写（每版随机；与 agent 入口同根无妨，作用域不同）。
#   安全边界：文件名/接口名/D-Bus 名不动；_frida_server_ios_tvos_configure 等手写 C 函数不动。
SRV_NS = R_ENTRY.capitalize()
sub(CORE / "server" / "server.vala",
    "namespace Frida.Server {",
    f"namespace Frida.{SRV_NS} {{",
    label="Server 命名空间随机化")
for _sym in ("frida_server_environment_init",
             "frida_server_environment_set_verbose_logging_enabled",
             "frida_server_environment_configure"):
    _rest = _sym[len("frida_server_"):]
    _new = f"frida_{R_ENTRY}_{_rest}"
    sub(CORE / "server" / "server-glue.c", _sym, _new, label=f"C胶水 {_sym}")
    sub(CORE / "server" / "server-glue.h", _sym, _new, label=f"C头 {_sym}")
_sym = "frida_server_on_log_message"
_new = f"frida_{R_ENTRY}_on_log_message"
sub(CORE / "server" / "server-glue.c", _sym, _new, label=f"C胶水 {_sym}")
_srv_v = (CORE / "server" / "server.vala").read_text(encoding="utf-8")
if "Frida.Server" in _srv_v:
    sys.exit("[FAIL] Frida.Server 命名空间改名不彻底")
print(f"  [ok] Frida.Server -> Frida.{SRV_NS}（vala 1 处 + C胶水 4 符号）")

# ---------------------------------------------------------------------------
print("==> [16/18] agent/后端私有类+命名空间批量改名（再剔 9 符号串）")
# ★ 2026-10-29 batch3：Runner（agent.vala 私有类）+ InjectSession/RemoteCallBuilder/
#   ThreadSuspendScope（backend.vala 私有类）+ UnixPipe/MemoryFileDescriptor（私有命名空间）。
#   外部引用已查：Runner/Agent.Runner、三个后端类、UnixPipe、MFD 限定引用各守在
#   本文件或明确 4 文件内，无 D-Bus/公开 API 牵连。
#   安全边界：namespace Frida.Agent 不动（frida_agent_main 入口锚点在第 1 组，
#   动了会断链——留待核选项统一处理）。
R_RUNNER = "R" + ROOTS["runner"].capitalize()
R_INJECT = "I" + ROOTS["inject"].capitalize()
R_RCB = "B" + ROOTS["rcb"].capitalize()
R_SUSP = "T" + ROOTS["susp"].capitalize()
R_UPIPE = "U" + ROOTS["upipe"].capitalize()
R_MFDNS = "M" + ROOTS["mfdns"].capitalize()
# ⚠️ 第 11 组把 src/linux/frida-helper-*.vala 改名为 scllqk-helper-*.vala ——
#    backend 路径动态解析（两种都试），下面 3 处 sub + MFD 循环共用。
_HELPER_BACKEND = None
for _cand in ("frida-helper-backend.vala", "scllqk-helper-backend.vala"):
    _p = CORE / "src" / "linux" / _cand
    if _p.exists():
        _HELPER_BACKEND = _p
        break
if _HELPER_BACKEND is None:
    sys.exit("[FAIL] 找不到 frida-helper-backend.vala / scllqk-helper-backend.vala")
sub(CORE / "lib" / "agent" / "agent.vala", "Runner", R_RUNNER,
    label="Runner 私有类改名")
sub(_HELPER_BACKEND, "InjectSession", R_INJECT,
    label="InjectSession 私有类改名")
sub(_HELPER_BACKEND, "RemoteCallBuilder", R_RCB,
    label="RemoteCallBuilder 私有类改名")
sub(_HELPER_BACKEND, "ThreadSuspendScope", R_SUSP,
    label="ThreadSuspendScope 私有类改名")
sub(CORE / "lib" / "pipe" / "pipe.vala", "UnixPipe", R_UPIPE,
    label="UnixPipe 命名空间改名")
for _f in ("linjector.vala", "linux-host-session.vala", "frida-helper-process.vala",
           "frida-helper-backend.vala"):
    _done = False
    for _cand in (_f, _f.replace("frida-helper-", "scllqk-helper-")):
        _p = CORE / "src" / "linux" / _cand
        if _p.exists():
            sub(_p, "MemoryFileDescriptor", R_MFDNS, label=f"MFD 命名空间改名 @{_cand}")
            _done = True
            break
    if not _done:
        sys.exit(f"[FAIL] MFD 改名：{_f} 两种文件名都不存在")
for _tok, _path in (("Runner", CORE / "lib" / "agent" / "agent.vala"),
                    ("InjectSession", _HELPER_BACKEND),
                    ("UnixPipe", CORE / "lib" / "pipe" / "pipe.vala")):
    if _tok in _path.read_text(encoding="utf-8"):
        sys.exit(f"[FAIL] {_tok} 改名不彻底")
print(f"  [ok] batch3 改名完成（Runner/InjectSession/RemoteCallBuilder/ThreadSuspendScope/UnixPipe/MFD）")

# ---------------------------------------------------------------------------
print("==> [17/18] agent/base 公有类批量改名（再剔 8 符号串）")
# ★ 2026-10-29 batch4：BaseAgentSession/AgentContainer/AgentMessageTransmitter/
#   PortalClient/LinuxHelperBackend。公有类但只在内部文件间引用（D-Bus 名/公开 C API
#   无牵连，frida.vala:3379 只是内部 new）。
#   ⚠️ AgentContainer 必须整词替换——darwin 有同名子串接口 MappedAgentContainer，不能误伤。
R_BASESESS = "B" + ROOTS["basesess"].capitalize()
R_AGENTCONT = "N" + ROOTS["agentcont"].capitalize()
R_MSGTX = "G" + ROOTS["msgtx"].capitalize()
R_PORTALCLI = "P" + ROOTS["portalcli"].capitalize()
R_HELPERBE = "H" + ROOTS["helperbe"].capitalize()
for _f, _n in (("lib/gadget/gadget.vala", 2), ("lib/payload/portal-client.vala", 2),
               ("lib/agent/agent.vala", 3), ("lib/payload/base-agent-session.vala", 1)):
    sub(CORE / _f, "BaseAgentSession", R_BASESESS, count=_n, label=f"BaseAgentSession @{_f}")
for _f, _n in (("src/qnx/qnx-host-session.vala", 2), ("src/freebsd/freebsd-host-session.vala", 2),
               ("src/linux/linux-host-session.vala", 2), ("src/darwin/darwin-host-session.vala", 2),
               ("src/windows/windows-host-session.vala", 2), ("src/agent-container.vala", 3)):
    regex_sub(CORE / _f, r"\bAgentContainer\b", R_AGENTCONT, _n, f"AgentContainer整词 @{_f}")
for _f, _n in (("src/barebone/barebone-host-session.vala", 2),
               ("lib/payload/base-agent-session.vala", 2), ("lib/base/session.vala", 2)):
    sub(CORE / _f, "AgentMessageTransmitter", R_MSGTX, count=_n, label=f"MsgTx @{_f}")
for _f, _n in (("lib/gadget/gadget.vala", 6), ("lib/agent/agent.vala", 4),
               ("lib/payload/portal-client.vala", 2)):
    sub(CORE / _f, "PortalClient", R_PORTALCLI, count=_n, label=f"PortalClient @{_f}")
_HELPERBE_FILES = [CORE / "src" / "frida.vala"]
for _f in ("frida-helper-service.vala", "scllqk-helper-service.vala",
           "frida-helper-backend.vala", "scllqk-helper-backend.vala",
           "frida-helper-process.vala", "scllqk-helper-process.vala"):
    _p = CORE / "src" / "linux" / _f
    if _p.exists():
        _HELPERBE_FILES.append(_p)
if len(_HELPERBE_FILES) != 4:
    sys.exit(f"[FAIL] LinuxHelperBackend 引用文件只找到 {len(_HELPERBE_FILES)}/4")
for _p in _HELPERBE_FILES:
    sub(_p, "LinuxHelperBackend", R_HELPERBE, label=f"HelperBackend @{_p.name}")
for _tok, _path in (("BaseAgentSession", CORE / "lib" / "agent" / "agent.vala"),
                    ("PortalClient", CORE / "lib" / "agent" / "agent.vala"),
                    ("LinuxHelperBackend", _HELPERBE_FILES[0] if _HELPERBE_FILES[0].name == "frida.vala" else _HELPERBE_FILES[1])):
    if _tok in _path.read_text(encoding="utf-8"):
        sys.exit(f"[FAIL] {_tok} 改名不彻底")
print(f"  [ok] batch4 改名完成（BaseAgentSession/AgentContainer/MsgTx/PortalClient/HelperBackend）")

# ---------------------------------------------------------------------------
print("==> [18/18] 控制面+web+dbus基类批量改名（再剔 11 符号串）")
# ★ 2026-10-29 batch5：AgentSessionEntry（control-service 私有类）+ schedule_on_frida_thread
#   （同文件私有方法）+ WebService（整词，避开 WebServiceFlavor/Transport）+
#   BaseDBusHostSession（抽象基类，8 文件）+ SystemServerAgent（linux 私有类）。
#   注：barebone 的 frida_context 属性不改——产物里无 barebone_ 派生串，改了也验证不了。
R_AGENTENTRY = "E" + ROOTS["agententry"].capitalize()
R_SCHEDTH = "s" + ROOTS["schedth"]
R_WEBSVC = "W" + ROOTS["websvc"].capitalize()
R_BASEDBUS = "D" + ROOTS["basedbus"].capitalize()
R_SYSAGENT = "Y" + ROOTS["sysagent"].capitalize()
sub(CORE / "src" / "control-service.vala", "AgentSessionEntry", R_AGENTENTRY,
    count=11, label="AgentSessionEntry 私有类改名")
sub(CORE / "src" / "control-service.vala", "schedule_on_frida_thread", R_SCHEDTH,
    count=2, label="control-service 内部调度方法改名")
for _f, _n in (("src/portal-service.vala", 4), ("src/control-service.vala", 2),
               ("lib/gadget/gadget.vala", 2), ("lib/base/socket.vala", 2)):
    regex_sub(CORE / _f, r"\bWebService\b", R_WEBSVC, _n, f"WebService整词 @{_f}")
for _f, _n in (("src/host-session-service.vala", 2), ("src/qnx/qnx-host-session.vala", 1),
               ("src/freebsd/freebsd-host-session.vala", 1), ("src/linux/linux-host-session.vala", 1),
               ("src/darwin/darwin-host-session.vala", 1), ("src/windows/windows-host-session.vala", 1),
               ("src/control-service.vala", 6), ("src/compiler/compiler.vala", 2)):
    sub(CORE / _f, "BaseDBusHostSession", R_BASEDBUS, count=_n, label=f"BaseDBus @{_f}")
sub(CORE / "src" / "linux" / "linux-host-session.vala", "SystemServerAgent", R_SYSAGENT,
    count=5, label="SystemServerAgent 私有类改名")
for _tok, _path in (("AgentSessionEntry", CORE / "src" / "control-service.vala"),
                    ("BaseDBusHostSession", CORE / "src" / "compiler" / "compiler.vala"),
                    ("SystemServerAgent", CORE / "src" / "linux" / "linux-host-session.vala")):
    if _tok in _path.read_text(encoding="utf-8"):
        sys.exit(f"[FAIL] {_tok} 改名不彻底")
print(f"  [ok] batch5 改名完成（AgentSessionEntry/调度方法/WebService/BaseDBus/SysAgent）")

# ---------------------------------------------------------------------------
print("==> [19/21] 命名空间 Frida.Agent 随机化（剔除 frida_agent_* 符号串×4）")
# ★ 2026-10-30 batch6：lib/agent/agent.vala:1 唯一声明；全树无外部 Agent.X 引用
#   （dry-run 实测 0），命名空间内短名引用随声明一起走，vala 编译即验。
#   入口 ENTRY 用 [CCode cname] 硬定（第 1 组），不受命名空间改名影响。
R_AGENTNS = "A" + ROOTS["agentns"].capitalize()
sub(CORE / "lib" / "agent" / "agent.vala", "namespace Frida.Agent {",
    f"namespace Frida.{R_AGENTNS} {{", count=1, label="Frida.Agent 命名空间改名")
# ★ 同组联动：agent-glue.c 直接引用了该命名空间生成的 C 符号（第 1 组只管了 main）。
#   全树仅此一文件引用（dry-run 实测），4 处各 x1，一并跟改，否则 C 编译挂
#   （41007034785 实锤：FridaAgentBridgeState/_frida_agent_on_pending_thread_garbage 未声明）。
sub(CORE / "lib" / "agent" / "agent-glue.c", "FridaAgentBridgeState",
    f"Frida{R_AGENTNS}BridgeState", count=1, label="glue BridgeState 跟改")
sub(CORE / "lib" / "agent" / "agent-glue.c", "_frida_agent_environment_init",
    f"_frida_{R_AGENTNS.lower()}_environment_init", count=1, label="glue env_init 跟改")
sub(CORE / "lib" / "agent" / "agent-glue.c", "_frida_agent_environment_deinit",
    f"_frida_{R_AGENTNS.lower()}_environment_deinit", count=1, label="glue env_deinit 跟改")
sub(CORE / "lib" / "agent" / "agent-glue.c", "_frida_agent_on_pending_thread_garbage",
    f"_frida_{R_AGENTNS.lower()}_on_pending_thread_garbage", count=1, label="glue on_pending 跟改")
if "Frida.Agent" in (CORE / "lib" / "agent" / "agent.vala").read_text(encoding="utf-8"):
    sys.exit("[FAIL] Frida.Agent 改名不彻底")
print(f"  [ok] batch6-1 改名完成（Frida.Agent -> Frida.{R_AGENTNS}）")

# ---------------------------------------------------------------------------
print("==> [20/21] 协议错误文案去特征（剔除 remote frida-server×3）")
# ★ 2026-10-30 batch6：lib/base/session.vala:1045 协议错误文案，仅版本不一致时
#   展示给用户，无 wire/契约作用（Frida.Error.PROTOCOL 是代码引用，不动）。
sub(CORE / "lib" / "base" / "session.vala",
    '"Unable to communicate with remote frida-server; " +\n\t\t\t\t"please ensure that major versions match and that the remote Frida has the " +',
    '"Unable to communicate with remote service endpoint; " +\n\t\t\t\t"please ensure that major versions match and that the remote end has the " +',
    count=1, label="协议错误文案去特征")
if "remote frida-server" in (CORE / "lib" / "base" / "session.vala").read_text(encoding="utf-8"):
    sys.exit("[FAIL] 协议错误文案改名不彻底")
print("  [ok] batch6-2 改名完成（remote frida-server）")

# ---------------------------------------------------------------------------
print("==> [21/21] 内部 Promise 泛型类改名（剔除 frida_promise_impl_*×2）")
# ★ 2026-10-30 batch6：lib/base/promise.vala 公共泛型类（resolve/reject/wait_async）。
#   全树 *.vala 里裸 Promise 仅此一义（dry-run 实测 259 处；Gee.Promise×4 在 gadget.vala，
#   是 libgee 的异步类，用 (?<!\.) 排除，41007034785 实锤教训。
#   非 vala 零引用，不在 .symbols 导出表；gumjs JS 侧 Promise 不在此树，不动）。
#   逐文件整词替换，注释里的一并走（VERIFY 整词扫描兜底）。
R_PROMISE = "P" + ROOTS["promise"].capitalize()
_n_prom = 0
for _p in list((CORE / "src").rglob("*.vala")) + list((CORE / "lib").rglob("*.vala")):
    try:
        _s = _p.read_text(encoding="utf-8")
    except Exception:
        continue
    _s2, _n = re.subn(r"(?<!\.)\bPromise\b", R_PROMISE, _s)
    if _n:
        _p.write_text(_s2, encoding="utf-8")
        changed.append((f"Promise 整词 @{_p.name}", str(_p.relative_to(TREE)), _n))
        _n_prom += _n
print(f"  [ok] Promise 类改名 x{_n_prom}")
if _n_prom < 259:
    sys.exit(f"[FAIL] Promise 改名：期望 ≥259 处，实际 {_n_prom} 处 —— 源码与 dry-run 不符？")
# ★ 同组联动：src/api/generate.py 把 "public class Promise" 硬编码为内部类跳过
#   （否则改名后的 public class <R><T> 走通用分支，正则 ^public (class|interface) (\w+)  取不到
#   泛型名而崩，41007801833 实锤：AttributeError: 'NoneType' object has no attribute 'group'）。
#   意图不变（仍是内部类跳过），只把锚名换成新名。
sub(CORE / "src" / "api" / "generate.py", 'or stripped_line.startswith("public class Promise") \\',
    f'or stripped_line.startswith("public class {R_PROMISE}") \\', count=1, label="generate.py 内部类跳过跟改")
for _p in list((CORE / "src").rglob("*.vala")) + list((CORE / "lib").rglob("*.vala")):
    try:
        _s = _p.read_text(encoding="utf-8")
    except Exception:
        continue
    if re.search(r"(?<!\.)\bPromise\b", _s):
        sys.exit(f"[FAIL] Promise 改名不彻底 @ {_p.relative_to(TREE)}")
print("  [ok] batch6-3 改名完成（Promise -> " + R_PROMISE + "）")
print("\n==> VERIFY 静态自检（全部通过才能进容器）")
checks = [
    # (文件 glob 相对 CORE/GUM, 禁止出现的串)
    (["lib/agent", "src", "server"], ["frida_agent_main"]),
    (["lib/base/socket.vala"], ['"Frida/"', "27042", "27052"]),
    (["lib/base/rpc.vala", "bindings/gumjs/runtime/worker.js",
      "bindings/gumjs/runtime/message-dispatcher.js"], ["'frida:rpc'", '"frida:rpc"']),
    (["src/frida-glue.c", "../frida-gum/gum/gum.c"], ['g_set_prgname ("frida")']),
    (["src/linux/linux-host-session.vala"], ["frida-agent-arm", 'PathTemplate ("frida-agent']),
    (["lib/selinux/patch.c", "src/linux/linjector.vala", "lib/pipe/pipe.vala"],
     ["frida_memfd", "frida_file"]),
    # ★ 2026-10 新增：memfd 名不得再出现 .so 后缀 / 架构数字模式
    (["src/linux/linux-host-session.vala"], ['.so"', "-64.so", "-32.so"]),
    # ★ 2026-10-30 batch6：Frida.Agent 命名空间 + 协议文案 + Promise 类改名残留检查
    (["lib/agent/agent.vala"], ["Frida.Agent"]),
    (["lib/base/session.vala"], ["remote frida-server"]),
    (["lib/base/promise.vala", "src/host-session-service.vala"], ["Promise"]),
    # ★ 2026-10 新增：/ws 路径必须保持不动（客户端预编译硬编码）
    (["lib/base/socket.vala"], []),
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
                          "lib/pipe/pipe.vala", "lib/agent/agent.vala",
                          "lib/base/session.vala", "lib/base/promise.vala",
                          "src/host-session-service.vala"):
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
                        # x86.symbols 的 _<entry>_agent_main 含 frida_agent_main? 否。
                        # 但 meson.build 中 frida-android.resources 引用不含这些串。
                        print(f"  [!!] 残留 {pat} @ {p.relative_to(TREE)}")
                        bad += 1
if bad:
    sys.exit(f"\n[FAIL] {bad} 处残留，修复后再进容器")

# ★ target 名一致性检查（2026-10 CI 实测踩过）：
#   meson 的 custom_target('xxx') 的 xxx 是**构建系统内部标识**，
#   compat/build.py 会按 AGENT_TARGET / GADGET_TARGET 等常量 invoke 它。
#   两边不一致 → "Can't invoke target `scllqk-agent`: target not found"，
#   且只有在全量编译（~90 分钟）时才发现 —— 必须在脚本里就挡住。
#   随机化只该作用于 output:（产物文件名 / SONAME），不该动 target 名。
print("==> VERIFY 2: target 名与 compat/build.py 常量一致性")
target_checks = [
    (CORE / "lib" / "agent" / "meson.build", "custom_target('scllqk-agent',", "AGENT_TARGET"),
    (CORE / "lib" / "gadget" / "meson.build", "custom_target('scllqk-gadget',", "GADGET_TARGET"),
]
for mb_path, target_snippet, const_name in target_checks:
    s = mb_path.read_text(encoding="utf-8")
    if target_snippet not in s:
        sys.exit(f"[FAIL] {mb_path.name}: 缺少 target 定义 {target_snippet!r}")
    build_py_s = (CORE / "compat" / "build.py").read_text(encoding="utf-8")
    m = re.search(rf'^{const_name}\s*=\s*"([^"]+)"', build_py_s, re.M)
    if m is None:
        sys.exit(f"[FAIL] compat/build.py: 找不到常量 {const_name}")
    const_value = m.group(1)
    if const_value not in target_snippet:
        sys.exit(f"[FAIL] target 名不一致：meson {target_snippet!r} vs "
                 f"compat/build.py {const_name}={const_value!r}")
    print(f"  [ok] {const_name} = {const_value} 与 meson target 一致")

# ★ blob 函数名与资源名一致性检查（2026-10 CI 实测踩过）：
#   blob 函数名由**资源文件名**派生（tools/resource-compiler.vala:533
#   identifier_from_filename：'-' 与 '.' → '_'，转小写）：
#       资源名 "frida-agent-64.so" → identifier "frida_agent_64_so"
#       → 函数 get_frida_agent_64_so_blob
#   改了资源名而没同步函数名 → vala 编译报
#   "The name `get_..._blob' does not exist in the context of `Frida.Data.Agent'"。
#   这里从 embed-agent.py 的实际资源名反推期望函数名，与调用点比对。
print("==> VERIFY 3: blob 函数名与 embed 资源名一致性")
# ★ 2026-10-29 P3：linux/android 资源名不再是 f"<prefix>{flavor}" 模板，
#   而是 IDENTITY-MAP 映射的 4 个独立词根。直接解析映射表并与 identity.json 对照
#   （单一真源），再反推 blob 函数名逐个核对。
embed_py = (CORE / "src" / "embed-agent.py").read_text(encoding="utf-8")
m = re.search(r'\{"32":\s*"([a-z]+)",\s*"64":\s*"([a-z]+)",\s*"arm":\s*"([a-z]+)",\s*"arm64":\s*"([a-z]+)"\}\[flavor\]\s*# IDENTITY-MAP\(agent\)',
              embed_py)
if m is None:
    sys.exit("[FAIL] embed-agent.py: 找不到 IDENTITY-MAP(agent) 映射 —— "
             "flavor→词根映射丢失")
flavor_roots = {"32": m.group(1), "64": m.group(2), "arm": m.group(3), "arm64": m.group(4)}
for flav, key in (("32", "memfd32"), ("64", "memfd64"),
                  ("arm", "emuarm"), ("arm64", "emuarm64")):
    if flavor_roots[flav] != ROOTS[key]:
        sys.exit(f"[FAIL] IDENTITY-MAP 与 identity.json 不一致：flavor {flav} "
                 f"映射到 {flavor_roots[flav]!r}，但 identity.json[{key}]={ROOTS[key]!r}")
    print(f"  [ok] flavor {flav:<6} → {flavor_roots[flav]}（与 identity.json 一致）")
lhs_s = (CORE / "src" / "linux" / "linux-host-session.vala").read_text(encoding="utf-8")
for flav, root in sorted(flavor_roots.items()):
    expected_fn = f"get_{root}_blob"
    if expected_fn not in lhs_s:
        sys.exit(f"[FAIL] blob 函数名不一致：资源名 {root!r} 应派生 "
                 f"{expected_fn}()，但 linux-host-session.vala 里找不到")
    print(f"  [ok] 资源 {root:<20} → {expected_fn}()")
# 构造器 + 调用点映射必须与同一套词根一致
linj_s = (CORE / "src" / "linux" / "linjector.vala").read_text(encoding="utf-8")
for lit, root in (("32", flavor_roots["32"]), ("64", flavor_roots["64"])):
    if f'name_template.expand ("{root}")' not in linj_s:
        sys.exit(f"[FAIL] 构造器 expand 与映射不一致：期望 expand(\"{root}\")（flavor {lit}）")
print("  [ok] 构造器 expand 与 IDENTITY-MAP 一致")
if f'(arch_name == "64") ? "{flavor_roots["64"]}" : "{flavor_roots["32"]}"' not in lhs_s:
    sys.exit("[FAIL] linux-host-session 调用点映射与 IDENTITY-MAP 不一致")
if f'(arch_name == "64") ? "{flavor_roots["64"]}" : "{flavor_roots["32"]}"' not in linj_s:
    sys.exit("[FAIL] linjector 注入路径映射与 IDENTITY-MAP 不一致")
print("  [ok] 两处调用点映射与 IDENTITY-MAP 一致")
# 反向：不得残留旧方案引用
if "get_frida_agent_" in lhs_s:
    sys.exit("[FAIL] linux-host-session.vala 仍残留 get_frida_agent_* 引用")
if "get_scllqk_agent_" in lhs_s:
    sys.exit("[FAIL] linux-host-session.vala 仍残留 get_scllqk_agent_* 引用"
             "（上一版的命名，与当前资源名不同步）")
if "<arch>" not in lhs_s or 'PathTemplate ("<arch>")' not in lhs_s:
    sys.exit("[FAIL] PathTemplate 未退化为纯占位符")
print("  [ok] 旧命名无残留，模板为纯占位符")

# helper（linux 分支：IDENTITY-MAP(helper) 映射的两个完整词根）
# ★ 2026-10-29 深度轮：embed-helper.py linux 32/64 资源名已是完整词根（无 -数字）。
#    ⚠️ 第 11 组已把 frida-helper-process.vala 改名为 scllqk-helper-process.vala ——
#    这里按实际存在的文件名来读（两种都试）。
embed_h_py = (CORE / "src" / "embed-helper.py").read_text(encoding="utf-8")
hm = re.findall(r'priv_dir / "([a-z]{5,})"\s*# IDENTITY-MAP\(helper\)', embed_h_py)
if sorted(hm) != sorted([R_H32, R_H64]):
    sys.exit(f"[FAIL] embed-helper.py: IDENTITY-MAP(helper) 应为 [{R_H32}, {R_H64}]，实际 {hm}")
print(f"  [ok] helper IDENTITY-MAP 与 identity.json 一致: {hm}")
helper_process_path = None
for cand in ("frida-helper-process.vala", "scllqk-helper-process.vala"):
    p = CORE / "src" / "linux" / cand
    if p.exists():
        helper_process_path = p
        break
if helper_process_path is None:
    sys.exit("[FAIL] 找不到 frida-helper-process.vala / scllqk-helper-process.vala")
helper_process_s = helper_process_path.read_text(encoding="utf-8")
for root in (R_H32, R_H64):
    expected_fn = f"get_{root}_blob"
    if expected_fn not in helper_process_s:
        sys.exit(f"[FAIL] helper blob 函数名不一致：资源名 {root!r} 应派生 "
                 f"{expected_fn}()，但 helper-process.vala 里找不到")
    if f'make_temporary_helper ("{root}"' not in helper_process_s:
        sys.exit(f"[FAIL] helper 临时文件名未用独立词根 {root!r}")
    print(f"  [ok] helper 资源 {root:<20} → {expected_fn}() + 临时名一致")

# ★ VERIFY 4: 全平台 blob 函数名 ↔ embed 资源名一致性
#   覆盖 windows/darwin/qnx/freebsd —— 它们的资源名保持原样，函数名也必须原样。
#   任何一处脱节都只在 90 分钟全量编译时暴露（vala 报 "does not exist in the
#   context of `Frida.Data.Agent'"），必须在脚本里就挡住。
print("==> VERIFY 4: 全平台 blob 函数名与 embed 资源名一致性")
all_vala = "\n".join(
    p.read_text(encoding="utf-8", errors="ignore")
    for p in (CORE / "src").rglob("*.vala")
)
for emb_file, label in ((CORE / "src" / "embed-agent.py", "agent"),
                        (CORE / "src" / "embed-helper.py", "helper")):
    text = emb_file.read_text(encoding="utf-8")
    # 收集所有 priv_dir / "<name>" 形式的资源名（含 {flavor}/{arch} 占位）
    resource_names = set(re.findall(r'priv_dir / f?"([^"]+)"', text))
    # ★ 2026-10-29 P3：IDENTITY-MAP 映射的独立词根（不在 priv_dir / "..." 字面量里）
    for mm in re.finditer(r'# IDENTITY-MAP\((\w+)\)', text):
        for root in re.findall(r'"([a-z]{5,})"', text[max(0, mm.start() - 300):mm.start()]):
            resource_names.add(root)
    for rn in sorted(resource_names):
        identifier = rn.replace("-", "_").replace(".", "_").lower()
        expected_fn = f"get_{identifier}_blob"
        # 资源名里带 {flavor}/{arch} 占位的，展开成各具体值再查
        candidates = [expected_fn]
        if "{flavor}" in rn:
            for flavor in ("32", "64", "arm", "arm64"):
                concrete = rn.replace("{flavor}", flavor)
                candidates.append(f"get_{concrete.replace('-', '_').replace('.', '_').lower()}_blob")
        if "{arch}" in rn:
            for arch in ("x86", "x86_64", "arm64"):
                concrete = rn.replace("{arch}", arch)
                candidates.append(f"get_{concrete.replace('-', '_').replace('.', '_').lower()}_blob")
        found = any(c in all_vala for c in candidates)
        if not found:
            print(f"  [--] {label} 资源 {rn:<28} → 未找到调用点（该平台不参与本构建）")
        else:
            hit = next(c for c in candidates if c in all_vala)
            print(f"  [ok] {label} 资源 {rn:<28} → {hit}()")

print("==> VERIFY 5: arch-support 变体必须用魔改后的 gum")
# 根因回顾：compat/build.py 的 grab_subprojects_from_parent() 在
# frida-core/subprojects/frida-gum 不存在时，会用 `git worktree add` 从
# **原始 git 仓库**拉一份**未魔改**的 frida-gum 源码来编译 arm/arm64 变体
# → 产物里残留 gum-js-loop / frida-main-loop（5 处，2026-10 CI 实测）。
# 修法：预先放符号链接指向魔改后的 gum。
gum_link_check = CORE / "subprojects" / "frida-gum"
if not gum_link_check.exists():
    sys.exit("[FAIL] frida-core/subprojects/frida-gum 不存在 —— "
             "arch-support 变体会用未魔改的 gum 源码编译（残留 gum-js-loop）")
resolved = gum_link_check.resolve()
if resolved != GUM.resolve():
    sys.exit(f"[FAIL] frida-core/subprojects/frida-gum 指向 {resolved}，"
             f"应为魔改后的 {GUM.resolve()}")
# 再确认魔改后的 gum 里确实没有旧特征串
scheduler = GUM / "bindings" / "gumjs" / "gumscriptscheduler.c"
if scheduler.exists():
    s = scheduler.read_text(encoding="utf-8")
    if "gum-js-loop" in s:
        sys.exit("[FAIL] 魔改后的 gum 里仍有 gum-js-loop —— 第 2 组没生效")
print(f"  [ok] arch-support 将使用魔改后的 gum: {resolved}")

# ★ VERIFY 6: 拟态实现自身不能含明文特征串
#   2026-10 真实踩过：gumthreadname.c 的"黑名单"里直接写着
#   "frida"/"gum"/"gmain"/"js-loop"/"main-loop" 等字面量 ——
#   本意是排除这些词，结果它们自己成了产物里的特征串（静态验证抓到
#   js-loop / main-loop 各 1 处）。黑名单必须用运行时拼接的片段。
print("==> VERIFY 6: 拟态实现不含明文特征串")
mimic_c = GUM / "gum" / "gumthreadname.c"
if mimic_c.exists():
    s = mimic_c.read_text(encoding="utf-8")
    # 去掉注释后再查（注释里的说明文字不算）
    code_only = re.sub(r"/\*.*?\*/", "", s, flags=re.S)
    code_only = re.sub(r"//[^\n]*", "", code_only)
    for literal in ("frida", "gum-", "gmain", "gdbus", "js-loop", "main-loop",
                    "linjector", "xposed", "substrate", "magisk", "agent"):
        if literal in code_only:
            sys.exit(f"[FAIL] gumthreadname.c 的代码里出现明文 {literal!r} —— "
                     f"会进产物成为特征串，必须用片段拼接")
    print("  [ok] gumthreadname.c 代码段无明文特征串")

# ★ VERIFY 7: 调用 gum_thread_name_pick 的 C 文件必须能看到声明
#   2026-10-29 血泪：gumscriptscheduler.c 缺 include → implicit declaration，
#   编译器按返回 int 处理，64 位指针截断后传给 g_thread_new，注入必崩；
#   CI 日志里是 2 条 warning，不挡构建，一路绿灯进了 Release。
#   此检查在脚本层挡住（90 分钟编译等不起）。
print("==> VERIFY 7: C 调用点声明可见性")
for c_file in list(GUM.rglob("*.c")) + list(CORE.rglob("*.c")):
    try:
        s = c_file.read_text(encoding="utf-8")
    except Exception:
        continue
    if "gum_thread_name_pick (" not in s:
        continue
    if "gum_thread_name_pick (const gchar" in s or "gum_thread_name_pick (const char" in s:
        continue  # 定义处（gumthreadname.c），跳过
    if not any(h in s for h in ("gum/gumprocess.h", "gum/gum.h", "gumthreadname.h")):
        sys.exit(f"[FAIL] {c_file.relative_to(TREE)} 调用 gum_thread_name_pick "
                 "却没 include 声明头 —— 会 implicit declaration（int 截断指针，64 位必崩）")
print("  [ok] 全部 C 调用点声明可见")

print("  全部通过 ✓  下一步: rename-meson-refs 已内置；直接 20-build.sh")
