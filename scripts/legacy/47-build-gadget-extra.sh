#!/bin/bash
# ============================================================================
# 第二次构建：只产出「强化版 gadget」。
#
# 背景：gadget 用到的 B1-B3（信号表）与 D1（不 hook exit/_exit/abort）是
# 行为层改动，改的是 frida-gum / frida-core 的共享代码，一旦进主线会同时
# 影响 server 与 agent。因此单独跑一遍构建：
#   第一次构建 → server / agent（保持现状）
#   第二次构建 → gadget（额外套 45 + 46）
#
# 用法: bash scripts/legacy/47-build-gadget-extra.sh [android-arm64] [build-identity.json]
# 产物: dist/scllqk-gadget.so + dist/gadget-gtypes.json
# ============================================================================
set -euo pipefail
cd "$(dirname "$0")/../.."

HOST="${1:-android-arm64}"
IDENTITY="${2:-build-identity.json}"
ITEMS="${DROP_HOOKS:-jdwp}"

if [ ! -f "$IDENTITY" ]; then
    echo "✗ 缺少 $IDENTITY" >&2
    exit 1
fi

echo "==> [1/9] 重建干净源码树（复用已 clone 的 src/frida）"
rm -rf src/frida-mod
bash scripts/legacy/00-fetch-source.sh

echo "==> [2/9] 基础源码魔改（10 + 38）"
python3 scripts/legacy/10-source-mod.py src/frida-mod --identity "$IDENTITY"
python3 scripts/legacy/38-relabel-internal.py src/frida-mod --identity "$IDENTITY"
# 79/80/81 分开跑：gadget 第二趟也要统一补丁，避免产物之间行为分叉
python3 scripts/legacy/79-exec-mprotect-memfd.py src/frida-mod
python3 scripts/legacy/79-exec-mprotect-memfd.py src/frida-mod --check
python3 scripts/legacy/80-exec-mprotect-jsheap-scope.py src/frida-mod
python3 scripts/legacy/80-exec-mprotect-jsheap-scope.py src/frida-mod --check
python3 scripts/legacy/81-libffi-exec-memfd.py src/frida-mod
python3 scripts/legacy/81-libffi-exec-memfd.py src/frida-mod --check

echo "==> [3/9] gadget 专属行为层（45：B1-B3 + D1）"
python3 scripts/legacy/45-gadget-extra-source.py src/frida-mod

echo "==> [4/9] 跳过 policy 读写 + meson 引用"
python3 scripts/legacy/17-skip-selinux-write.py src/frida-mod
python3 scripts/legacy/17-skip-selinux-write.py src/frida-mod --check
python3 scripts/legacy/15-rename-meson-refs.py src/frida-mod

echo "==> [5/9] 编译"
# 源码类 memfd 补丁必须在 20 编译之前应用；否则只能靠增量 make 补救。
for p in 62-memfd-code-pages.py 63-patch-code-restore-rx.py \
         64-memfd-deflector-thunk.py 66-memfd-interceptor-thunks.py \
         65-interceptor-restore-rx.py 75-memfd-exec-page-allocator.py; do
  python3 "scripts/legacy/$p" src/frida-mod
  python3 "scripts/legacy/$p" src/frida-mod --check
done
bash scripts/legacy/20-build-native.sh "$HOST"
# 20 在这里重新部署全新 SDK，会把第一阶段 74 打好的 libffi.a 覆盖回原版。
# 47 产出的 gadget/agent/server 才是最终 artifact，所以必须在本次 SDK
# deploy 之后重放 74，否则最终 agent 仍会带匿名 RWX closure 池。
CFLAGS="-Wno-format -Wno-unused-function -Wno-unused-variable -Wno-unused-parameter -Wno-unused-but-set-variable -Wno-int-conversion -Wno-sign-compare -Wno-format-nonliteral" \
  bash scripts/legacy/74-libffi-memfd-wx.sh

echo "==> [6/9] java-bridge 清理 + 增量重编"
python3 scripts/legacy/34-patch-java-bridge.py src/frida-mod --identity "$IDENTITY"
if [ "$ITEMS" != "none" ]; then
    python3 scripts/legacy/34b-drop-libart-hooks.py src/frida-mod --items "$ITEMS"
else
    echo "drop_hooks=none —— 跳过 34b"
fi
python3 scripts/legacy/50-text-shadow-java-bridge.py src/frida-mod
python3 scripts/legacy/50-text-shadow-java-bridge.py src/frida-mod --check
python3 scripts/legacy/54-restore-art-flags.py src/frida-mod
python3 scripts/legacy/54-restore-art-flags.py src/frida-mod --check
# 55 (signal filter) depends on 73's gum_interceptor_is_quiescent(). This tree is
# rebuilt from scratch above, so 73 must be replayed here too or the gadget link
# fails with an undefined symbol.
python3 scripts/legacy/73-quiescent-api.py src/frida-mod
python3 scripts/legacy/73-quiescent-api.py src/frida-mod --check
python3 scripts/legacy/55-signal-filter.py src/frida-mod
make -C src/frida-mod/build -j"$(nproc)"

echo "==> [7/9] 补刀链（30）+ 名字层 P2/P3（39/41）"
bash scripts/legacy/30-postbuild-patch.sh --identity "$IDENTITY"
python3 scripts/legacy/39-patch-enum-nicks.py out/scllqk-gadget.so --identity "$IDENTITY"
python3 scripts/legacy/41-patch-source-paths.py out/scllqk-gadget.so --identity "$IDENTITY"

echo "==> [8/9] gadget gtypes（46）+ 杂项字符串（49）"
mkdir -p dist
python3 scripts/legacy/46-patch-gadget-gtypes.py out/scllqk-gadget.so \
    --identity "$IDENTITY" --map dist/gadget-gtypes.json
# 复用 server 那一份 P6 映射，保证三件套用同一套词根
python3 scripts/legacy/49-patch-misc-strings.py out/scllqk-gadget.so \
    --identity "$IDENTITY" --map dist/gtypes-p6.json

echo "==> [9/9] 断言"
cp out/scllqk-gadget.so dist/scllqk-gadget.so
# grep 无命中时 exit 1，在 pipefail 下会直接中断脚本 —— 统一用 cnt() 包一层
cnt() { { grep -a -o -- "$1" "$2" || true; } | wc -l | tr -d ' '; }

fail=0
for pat in subprojects GDBusProxy GDBusProxyFlags GLib-GObject base-agent-session.vala \
           frida_gadget gadget.vala lib/gadget GUM_ frida-gadget \
           frida_context _frida_worker_runtime.js _on_frida_thread \
           re.frida.server frida-portal linjector; do
    n=$(cnt "$pat" dist/scllqk-gadget.so)
    if [ "$n" != "0" ]; then
        echo "✗ gadget 里仍有 $pat x$n"
        fail=1
    fi
done
# FRIDA_ 只允许剩 V8 环境变量；上面按 0 断言，这里单独放宽
allowed=$(cnt "FRIDA_V8_EXTRA_FLAGS" dist/scllqk-gadget.so)
actual=$(cnt "FRIDA_" dist/scllqk-gadget.so)
if [ "$allowed" != "$actual" ]; then
    echo "✗ FRIDA_ 残留 $actual 处，允许 $allowed 处（仅 V8 环境变量）"
    fail=1
fi
if [ "$fail" != "0" ]; then
    exit 1
fi

file dist/scllqk-gadget.so
ls -la dist/scllqk-gadget.so dist/gadget-gtypes.json
echo "gadget 强化版构建完成"
