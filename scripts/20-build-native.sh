#!/bin/bash
# ============================================================================
# 原生 Linux 编译（GitHub Actions runner / 任意 amd64 Linux 直接跑，无需 Docker）
#
# 与 20-build.sh（Docker 版）唯一的区别：环境装在宿主机而不是容器里。
# 铁律不变（详见 docs/06-pitfalls.md）:
#   1. --build=linux-x86_64，绝不 --build=build-a64
#   2. 不加 --without-prebuilds=sdk:build
#   3. ANDROID_NDK_ROOT 全程 export（configure 和 make 共享进程环境即可）
#
# 用法: bash scripts/20-build-native.sh [android-arm64|android-arm|android-x86_64]
# 产物: src/frida-mod/build/subprojects/frida-core/{server/scllqk-server,
#        lib/agent/scllqk-agent.so, lib/gadget/scllqk-gadget.so, src/scllqk-helper}
# ============================================================================
set -euo pipefail
cd "$(dirname "$0")/.."

TARGET_HOST="${1:-android-arm64}"

# ---------- 环境自检 ----------
if [ "$(uname -m)" != "x86_64" ]; then
    echo "✗ 需要 x86_64 Linux（NDK r25c 官方工具链只有 linux-x86_64 版）"
    exit 1
fi
if [ -z "${ANDROID_NDK_ROOT:-}" ] || [ ! -d "$ANDROID_NDK_ROOT" ]; then
    echo "✗ ANDROID_NDK_ROOT 未设置或目录不存在（需要 NDK r25c）"
    exit 1
fi
export ANDROID_NDK_ROOT
export PATH="$ANDROID_NDK_ROOT/toolchains/llvm/prebuilt/linux-x86_64/bin:$PATH"

node --version 2>/dev/null | grep -qE '^v(1[89]|[2-9][0-9])' || {
    echo "✗ 需要 Node.js >= 18"; exit 1;
}

TREE=src/frida-mod
cd "$TREE"

# ---------- toolchain（16.5.7 源码树自带 git 内提交的 toolchain-linux-x86_64/，直接用） ----------
if [ ! -x deps/toolchain-linux-x86_64/bin/valac-0.58 ] && [ ! -f deps/toolchain-linux-x86_64.tar.xz ]; then
    # 树内没有打包 toolchain 才本地构建（build.frida.re 旧 bundle 部分已 404）
    echo "==> 本地构建 toolchain（约 2 分钟）"
    python3 releng/deps.py build --bundle=toolchain
else
    echo "==> toolchain 已就绪（源码树自带/本地构建产物）"
    ls deps/toolchain-linux-x86_64/bin/valac-0.58 2>/dev/null || true
fi

# ---------- configure（幂等） ----------
if [ ! -f build/build.ninja ]; then
    echo "==> configure --build=linux-x86_64 --host=$TARGET_HOST"
    ./configure --build=linux-x86_64 --host="$TARGET_HOST"
else
    echo "==> build/ 已配置，跳过 configure"
fi

# ---------- make ----------
echo "==> make -j\$(nproc)（首次 40-90 分钟，runner 4 核约 90 分钟）"
cd build
make -j"$(nproc)"

echo "==> 产物清单"
ls -la subprojects/frida-core/server/scllqk-server \
       subprojects/frida-core/lib/agent/scllqk-agent.so \
       subprojects/frida-core/lib/gadget/scllqk-gadget.so \
       subprojects/frida-core/src/scllqk-helper 2>/dev/null || true
echo "✅ 编译完成。下一步: bash scripts/30-postbuild-patch.sh"
