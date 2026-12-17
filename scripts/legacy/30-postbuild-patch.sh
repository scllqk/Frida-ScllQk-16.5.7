#!/bin/bash
# ============================================================================
# 编译后总装：拷产物 → 补刀链 → 静态验证
#
# 补刀链顺序（唯一验证过的安全链，勿乱序/勿加项）:
#   31-patch-strings (gmain/gdbus/Frida/)
#   → 32-patch-v2 (JS 模块 ID + 带点 Frida.* 类型名)
#   → 33-patch-quark-pool (错误域 quark + pool- 前缀 + /frida- socket)
#   → 35-patch-symbols (static 函数名等长随机化)
#
# ⚠️ 绝不能加的补刀项（实测单项即崩，见 docs/05-wire-boundary.md）:
#   frida:. / frida-portal / frida-buffer / frida-ctrl / frida_file / 编译路径
#   /ws （客户端预编译硬编码 GET /ws —— 改了握手 404，枚举直接断）
#
# ★ 2026-10：所有随机目标词根来自 identity.json（36-identity-config.py），
#   每层独立随机、构建期派生 seed → 产物不可复现，打断"抓一版反推全部"。
#
# 用法: bash scripts/legacy/30-postbuild-patch.sh [--identity build-identity.json]
#                             [--client /path/to/_frida.abi3.so]
# 产物: out/scllqk-server scllqk-agent.so scllqk-gadget.so
# ============================================================================
set -euo pipefail
cd "$(dirname "$0")/../.."

IDENTITY="build-identity.json"
CLIENT_LIB="${FRIDA_CLIENT_LIB:-}"
while [ $# -gt 0 ]; do
    case "$1" in
        --identity) IDENTITY="$2"; shift 2 ;;
        --client) CLIENT_LIB="$2"; shift 2 ;;
        *) echo "未知参数: $1"; exit 1 ;;
    esac
done

# 转成绝对路径 —— 下面会 cd 到 out/，相对路径会算错
# （2026-10 CI 实踩：cd out/ 后 "../../build-identity.json" 越过了仓库根 → FileNotFoundError）
IDENTITY_ABS="$(cd "$(dirname "$IDENTITY")" && pwd)/$(basename "$IDENTITY")"

if [ ! -f "$IDENTITY_ABS" ]; then
    echo "✗ 缺少身份配置 $IDENTITY_ABS —— 先跑: python3 scripts/legacy/36-identity-config.py --out $IDENTITY"
    exit 1
fi

B=src/frida-mod/build/subprojects/frida-core
OUT=out
mkdir -p "$OUT"

echo "==> 0. 读取身份配置 $IDENTITY"
python3 - "$IDENTITY_ABS" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
print(f"  seed = {d['seed']}")
for k, v in sorted(d["roots"].items()):
    print(f"  {k:8s} = {v}")
PY

echo "==> 1. 拷贝基线产物"
cp "$B/server/scllqk-server" "$B/lib/agent/scllqk-agent.so" "$B/lib/gadget/scllqk-gadget.so" "$OUT/"
ls -la "$OUT"

cd "$OUT"
echo "==> 2. patch_strings (gmain/gdbus/HTTP 头)"
python3 ../scripts/legacy/31-patch-strings.py --identity "$IDENTITY_ABS" scllqk-server scllqk-agent.so scllqk-gadget.so

echo "==> 3. patch_v2 (JS 模块 ID + 带点 Frida.* 类型名随机化)"
python3 ../scripts/legacy/32-patch-v2.py --identity "$IDENTITY_ABS" scllqk-server scllqk-agent.so scllqk-gadget.so
python3 - <<'PY'
from pathlib import Path
for f in ("scllqk-server", "scllqk-agent.so"):
    b = Path(f).read_bytes()
    if b"#include <gum/guminterceptor.h>" in b and b"GumInvocationContext" not in b:
        raise SystemExit(f"✗ {f}: CModule C 源码里的 GumInvocationContext 被 32 误改")
print("CModule C 源码标识符保留 OK")
PY

echo "==> 4. quark + pool + /frida- socket"
python3 ../scripts/legacy/33-patch-quark-pool.py --identity "$IDENTITY_ABS" scllqk-server scllqk-agent.so scllqk-gadget.so

echo "==> 4.5 static 函数名等长随机(35)"
# static 函数名(^(frida|gum)_) 等长随机: 不在 dynsym + 客户端无同串 → 安全。
# 判定铁律与不可改集合(客户端同串的 frida_*/gum_* 协议符号)见 docs/05。
if [ -n "$CLIENT_LIB" ]; then
    python3 ../scripts/legacy/35-patch-symbols.py --identity "$IDENTITY_ABS" --client "$CLIENT_LIB" \
        scllqk-server scllqk-agent.so scllqk-gadget.so
else
    echo "  [warn] 未提供客户端库（--client / FRIDA_CLIENT_LIB）—— 跳过 35（static 函数名保留）"
fi

echo "==> 5. 静态验证"
FAIL=0
# 5a. 特征串必须为 0 —— **零容忍**，分文件报告（这样能直接看出哪个文件有残留）
# ⚠️ gmain/gdbus 必须词边界：裸 grep 会命中 gdbus_* 符号 / glib 路径子串（误报，
#    实测产物内 gdbus 子串 58 处但独立串 0）。见 docs/06-pitfalls.md #16
ARTIFACTS="scllqk-server scllqk-agent.so scllqk-gadget.so"
for pat in 'js-loop' 'main-loop' 'pool-frida' 'gum-%d' 'frida:rpc' 'Frida/' \
           'Frida[A-Z]' 'GLib-GIO' \
           'frida-error-quark' 'gum-error-quark' 'linjector-' 'pool-%s' '27042' '27052' \
           'frida-agent' 'agent-raw' 'gum-js-loop' 'frida-main-loop' \
           'frida-eternal-agent' 'frida-agent-container' 'frida-agent-emulated' \
           'gum-modify-thread-worker' 'frida-generate-certificate' 'frida-helper' \
           'gmain' 'gdbus' 'gum-agent' 'gum-js' 'gumjs-runtime' 'gum-'; do
    for f in $ARTIFACTS; do
        if [ "$pat" = "gmain" ] || [ "$pat" = "gdbus" ]; then
            n=$(strings -a "$f" 2>/dev/null \
                | grep -cE "(^|[^A-Za-z0-9_])$pat([^A-Za-z0-9_]|$)" || true)
        else
            n=$(strings -a "$f" 2>/dev/null | grep -c -- "$pat" || true)
        fi
        if [ "$n" != "0" ]; then
            echo "  ✗ 残留 $pat = $n  ($f)"
            strings -a "$f" | grep -- "$pat" | head -3 | sed 's/^/      /'
            FAIL=1
        fi
    done
done
# 5a-2. Gum[A-Z] 只允许出现在 CModule 嵌入 C 源码里（GumTlsKey /
# GumInvocationContext 等是 C 类型，不能删；32 已保护这些 span）。
python3 - <<'PY'
import pathlib, re, sys
sys.path.insert(0, "../scripts/legacy")
from cmodule_spans import cmodule_source_spans
bad = 0
for f in ("scllqk-server", "scllqk-agent.so", "scllqk-gadget.so"):
    b = pathlib.Path(f).read_bytes()
    spans = cmodule_source_spans(b)
    outside = 0
    for m in re.finditer(rb"Gum[A-Z][A-Za-z0-9_]{0,40}", b):
        if not any(a <= m.start() < z for a, z in spans):
            outside += 1
    if outside:
        print(f"  ✗ {f}: CModule span 之外仍有 Gum[A-Z] x{outside}")
        bad = 1
    else:
        print(f"  ✓ {f}: Gum[A-Z] 仅存在于 CModule C 源码 span")
sys.exit(1 if bad else 0)
PY
# 5b. 替换特征必须在（从 identity.json 读，不硬编码）
python3 - "$IDENTITY_ABS" <<'PY' || FAIL=1
import json, os, subprocess, sys
d = json.load(open(sys.argv[1]))
r = d["roots"]
mfdtype = r.get("mfdtype") or r["label"][:6]
# 17-skip-selinux-write 已让 frida 完全不读/不写 policy：
# frida_selinux_{memfd,file}_context() 恒返回 NULL，编译器会消掉 label 字面量。
# 这时的正确断言是「label 不存在」，而不是「label 必须在」。
label_removed = os.environ.get("SELINUX_LABEL_REMOVED") == "1"
checks = [
    # ★ 2026-10-29 P3：memfd 4 flavor 独立词根（无横杠/数字），逐个查存在
    ("memfd 名 32", r["memfd32"]),
    ("memfd 名 64", r["memfd64"]),
    ("memfd 名 emulated-arm", r["emuarm"]),
    ("memfd 名 emulated-arm64", r["emuarm64"]),
    ("helper 临时名 32", r["hlp32"]),
    ("helper 临时名 64", r["hlp64"]),
    # B 档：memfd SELinux 类型后缀不再固定 _memfd
    # 17 生效时该类型已不再使用，字面量会被编译器消除（见下方反向断言）
    (("selinux label", r["label"] + "_" + mfdtype) if not label_removed else None),
    ("socket 前缀", "/" + r["socket"] + "-"),
    # ⚠️ 30 在 49 之前跑：这里仍校验源码态 re.frida.server；
    #    产物级改成 re.<socket>.server 由 49 之后断言（见 build.yml）。
    ("D-Bus 目录", "re.frida.server"),
    # HTTP 头用 roots.ua —— 源码级（第 4 组）已把 "Frida/" 改成 "<ua>/"，
    # artifact_reps["Frida/"] 为空表示"产物级不再替换"（避免期望一个不存在的串）
    ("HTTP 头", r["ua"] + "/"),
    ("端口", "33333"),
    ("gmain 词根", r["gmain"]),
    ("gdbus 词根", r["gdbus"]),
]
files = ["scllqk-server", "scllqk-agent.so", "scllqk-gadget.so"]
blob = subprocess.run(["strings", "-a"] + files, capture_output=True, text=True).stdout
fail = False
for item in checks:
    if item is None:
        continue
    name, needle = item
    if needle not in blob:
        print(f"  ✗ 缺失 {name}: {needle}")
        fail = True
    else:
        print(f"  ✓ {name}: {needle}")
if label_removed:
    token = r["label"] + "_" + mfdtype
    if token in blob:
        print(f"  ✗ 17 已启用但 SELinux label 仍在产物里: {token}")
        fail = True
    else:
        print(f"  ✓ SELinux label 已移除（17-skip-selinux-write 生效）")
# B 档防倒退：旧的固定 _memfd 类型不得再出现
old_memfd_ctx = f"u:object_r:{r['label']}_memfd:s0"
if old_memfd_ctx in blob:
    print(f"  ✗ 旧 SELinux memfd 类型仍存在: {old_memfd_ctx}")
    fail = True
else:
    print(f"  ✓ 旧 SELinux memfd 类型已清零")
# ★ 2026-10-29 P3 防倒退：独立词根后不得再挂 -数字（旧 <root>-<arch> 链残留即中）
#   SONAME 的 -raw 后缀无数字，不在此列，故只查 -\d
import re
for key in ("memfd32", "memfd64", "emuarm", "emuarm64", "hlp32", "hlp64"):
    if re.search(re.escape(r[key]) + r"-\d", blob):
        print(f"  ✗ 词根 {key}={r[key]} 后仍带 -数字（旧命名链残留）")
        fail = True
    else:
        print(f"  ✓ 词根 {key} 后无 -数字")
sys.exit(1 if fail else 0)
PY
# 5c. ELF 完整性（file 不报错）
for f in scllqk-server scllqk-agent.so scllqk-gadget.so; do
    file "$f" | grep -q ELF || { echo "  ✗ $f 非 ELF"; FAIL=1; }
done
# 5d. gdbus 词边界残留允许（符号名），但独立串必须 0
n=$(strings -a scllqk-server | grep -cE '(^|[^A-Za-z0-9_])gdbus([^A-Za-z0-9_]|$)' || true)
echo "  [info] gdbus 词边界命中（符号+路径属预期）: $n"
# 5e. Vala 私有类改名实验 gates：frida_linux_helper_service_* 符号串必须 0
# ★ 2026-10-29：LinuxHelperService 类名随机化后，其派生 C 符号串应整体消失
n2=$(strings -a scllqk-server | grep -c 'frida_linux_helper_service_' || true)
if [ "$n2" != "0" ]; then echo "  ✗ Vala 类改名未生效，残留 frida_linux_helper_service_* x$n2"; FAIL=1; else echo "  ✓ frida_linux_helper_service_* 已清零"; fi
# 5f. 命名空间改名 gates：frida_server_application_/environment_/on_log/run_application/main 必须 0
# ★ 2026-10-29：Frida.Server 命名空间随机化后，派生 13 符号串应整体消失
#   （裸 frida_server_ 不查：darwin policy-softener 那条是下一批，不在此列）
n3=$(strings -a scllqk-server | grep -cE 'frida_server_(application_|environment_|on_log_message|run_application|main)' || true)
if [ "$n3" != "0" ]; then echo "  ✗ Server 命名空间改名未生效，残留 x$n3"; FAIL=1; else echo "  ✓ frida_server_* 应用符号已清零"; fi
# 5g. batch3 gates：agent_runner/inject_session/remote_call_builder/thread_suspend/unix_pipe/memory_file 必须 0
# ★ 2026-10-29：Runner 等 4 私有类 + UnixPipe/MFD 命名空间随机化后派生符号应整体消失
n4=$(strings -a scllqk-server | grep -cE 'frida_(agent_runner_|inject_session|remote_call_builder_|thread_suspend_scope_|unix_pipe|memory_file_descriptor_)' || true)
if [ "$n4" != "0" ]; then echo "  ✗ batch3 改名未生效，残留 x$n4"; FAIL=1; else echo "  ✓ batch3 派生符号已清零"; fi
# 5h. batch4 gates：base_agent_session/agent_container/agent_message/portal_client/helper_backend 必须 0
# ★ 2026-10-29：5 个 agent/base 公有类随机化后派生符号应整体消失
n5=$(strings -a scllqk-server | grep -cE 'frida_(base_agent_session_|agent_container_|agent_message_transmitter_|portal_client_|linux_helper_backend_)' || true)
if [ "$n5" != "0" ]; then echo "  ✗ batch4 改名未生效，残留 x$n5"; FAIL=1; else echo "  ✓ batch4 派生符号已清零"; fi
# 5i. batch5 gates：control_service_entry/schedule + web_service_schedule + base_dbus + system_server_agent 必须 0
# ★ 2026-10-29：AgentSessionEntry/调度方法/WebService/BaseDBusHostSession/SystemServerAgent 改名后派生符号应整体消失
n6=$(strings -a scllqk-server | grep -cE 'frida_(control_service_agent_session_entry_|control_service_schedule_on_frida_thread|web_service_schedule_|base_dbus_host_session_|system_server_agent_)' || true)
if [ "$n6" != "0" ]; then echo "  ✗ batch5 改名未生效，残留 x$n6"; FAIL=1; else echo "  ✓ batch5 派生符号已清零"; fi
# 5j. batch6 gates：frida_agent_ 命名空间派生符号必须 0
# ★ 2026-10-30：Frida.Agent 命名空间随机化后，frida_agent_<runner>_*（close_all_sessions_co/
#   detach_and_steal_direct_dbus_connection 各×2）应整体消失。注意 darwin/linjector glue
#   的 frida_agent_context_*/_descriptor_* 是另一族（非 android 产物），此处锚定 android 实测串。
n7=$(strings -a scllqk-server | grep -c 'frida_agent_' || true)
if [ "$n7" != "0" ]; then echo "  ✗ batch6-1 改名未生效，残留 frida_agent_ x$n7"; FAIL=1; else echo "  ✓ frida_agent_* 已清零"; fi
# 5k. batch6 gates：协议文案 remote frida-server + frida_promise_impl_* 必须 0
# ★ 2026-10-30：session.vala 报错文案改写 + Promise 类改名后，两串应整体消失
n8=$(strings -a scllqk-server | grep -cE 'remote frida-server|frida_promise_impl_' || true)
if [ "$n8" != "0" ]; then echo "  ✗ batch6-2/3 改名未生效，残留 x$n8"; FAIL=1; else echo "  ✓ 协议文案/promise 符号已清零"; fi

if [ "$FAIL" != "0" ]; then
    echo "❌ 静态验证失败"
    exit 1
fi
echo "✅ 静态验证通过。产物: $OUT/"
echo "   下一步真机验收: scripts/legacy/40-verify-real-device.py（见 docs/04-verification.md）"
