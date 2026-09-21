#!/bin/bash
# ============================================================================
# 编译后总装：拷产物 → 补刀链 → 静态验证
#
# 补刀链顺序（唯一验证过的安全链，勿乱序/勿加项）:
#   31-patch-strings (gmain/gdbus/Frida/)
#   → 32-patch-v2 (JS 模块 ID + 带点 Frida.* 类型名)
#   → 33-patch-quark-pool (错误域 quark + pool- 前缀 + /frida- socket)
#
# ⚠️ 绝不能加的补刀项（实测单项即崩，见 docs/05-wire-boundary.md）:
#   frida:. / frida-portal / frida-buffer / frida-ctrl / frida_file / 编译路径
#
# 用法: bash scripts/30-postbuild-patch.sh
# 产物: out/scllqk-server scllqk-agent.so scllqk-gadget.so
# ============================================================================
set -euo pipefail
cd "$(dirname "$0")/.."

B=src/frida-mod/build/subprojects/frida-core
OUT=out
mkdir -p "$OUT"

echo "==> 1. 拷贝基线产物"
cp "$B/server/scllqk-server" "$B/lib/agent/scllqk-agent.so" "$B/lib/gadget/scllqk-gadget.so" "$OUT/"
ls -la "$OUT"

cd "$OUT"
echo "==> 2. patch_strings (gmain/gdbus/Frida/)"
python3 ../scripts/31-patch-strings.py scllqk-server scllqk-agent.so scllqk-gadget.so

echo "==> 3. patch_v2 (JS 模块 ID + 带点 Frida.* 类型名随机化)"
python3 ../scripts/32-patch-v2.py scllqk-server scllqk-agent.so scllqk-gadget.so

echo "==> 4. quark + pool + /frida- socket"
python3 ../scripts/33-patch-quark-pool.py scllqk-server scllqk-agent.so scllqk-gadget.so

echo "==> 4.5 static 函数名等长随机(35, 2026-09 深度盘点)"
# static 函数名(^(frida|gum)_) 等长随机: 不在 dynsym + 客户端无同串 → 安全。
# 判定铁律与不可改集合(客户端同串的 frida_*/gum_* 协议符号)见 docs/05。
python3 ../scripts/35-patch-symbols.py scllqk-server scllqk-agent.so scllqk-gadget.so

echo "==> 5. 静态验证"
FAIL=0
# 5a. 特征串必须为 0
# ⚠️ gmain/gdbus 必须词边界：裸 grep 会命中 gdbus_* 符号 / glib 路径子串（误报，
#    实测产物内 gdbus 子串 58 处但独立串 0）。见 docs/06-pitfalls.md #16
for pat in 'js-loop' 'main-loop' 'pool-frida' 'gum-%d' 'frida:rpc' 'Frida/' \
           'Frida[A-Z]' 'Gum[A-Z]' 'GLib-GIO' \
           'frida-error-quark' 'gum-error-quark' 'linjector-' 'pool-%s' '27042' '27052'; do
    n=$(strings -a scllqk-server scllqk-agent.so scllqk-gadget.so 2>/dev/null | grep -c -- "$pat" || true)
    if [ "$n" != "0" ]; then
        echo "  ✗ 残留 $pat = $n"
        FAIL=1
    fi
done
for pat in 'gmain' 'gdbus'; do
    n=$(strings -a scllqk-server scllqk-agent.so scllqk-gadget.so 2>/dev/null \
        | grep -cE "(^|[^A-Za-z0-9_])$pat([^A-Za-z0-9_]|$)" || true)
    if [ "$n" != "0" ]; then
        echo "  ✗ 残留 $pat（词边界）= $n"
        FAIL=1
    fi
done
# 5b. 替换特征必须在
for pat in 'scllqk_memfd' 're.scllqk.server' 'scllqk-agent' 'Scllqk/' 'wrkr-' '33333'; do
    n=$(strings -a scllqk-server scllqk-agent.so scllqk-gadget.so 2>/dev/null | grep -c -- "$pat" || true)
    if [ "$n" = "0" ]; then
        echo "  ✗ 缺失 $pat（应为正）"
        FAIL=1
    fi
done
# 5c. ELF 完整性（file 不报错）
for f in scllqk-server scllqk-agent.so scllqk-gadget.so; do
    file "$f" | grep -q ELF || { echo "  ✗ $f 非 ELF"; FAIL=1; }
done
# 5d. gdbus 词边界残留允许（符号名），但独立串必须 0
n=$(strings -a scllqk-server | grep -cE '(^|[^A-Za-z0-9_])gdbus([^A-Za-z0-9_]|$)' || true)
echo "  [info] gdbus 词边界命中（符号+路径属预期）: $n"

if [ "$FAIL" != "0" ]; then
    echo "❌ 静态验证失败"
    exit 1
fi
echo "✅ 静态验证通过。产物: $OUT/"
echo "   下一步真机验收: scripts/40-verify-real-device.py（见 docs/04-verification.md）"