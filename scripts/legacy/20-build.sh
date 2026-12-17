#!/bin/bash
# ============================================================================
# Docker 内编译（configure + make，两次都要 export ANDROID_NDK_ROOT！）
#
# 铁律（全部实测，详见 docs/06-pitfalls.md）:
#   1. --build=linux-x86_64，绝不 --build=build-a64（MachineSpec 解析错位连环崩）
#   2. 不加 --without-prebuilds=sdk:build（触发 frida fork meson glib override bug）
#   3. configure 和 make 两次 docker exec 都 export ANDROID_NDK_ROOT
#      （漏了 agent/gadget 编完后 arch-support.bundle 重跑 configure 才崩，NdkNotFoundError）
#   4. 首次 make 40-60 分钟；增量几分钟
#   5. 34(Java/ObjC npm 层清理)必须在容器内执行——宿主编译产物属 root,
#      build 树 node_modules 宿主不可写(PermissionError)。本脚本已内置
#      34 + 增量重编;如需跳过: FRIDA_SKIP_JAVA=1
#
# 用法: bash scripts/legacy/20-build.sh [--no-image]   # --no-image 跳过 docker build
# 产物: src/frida-mod/build/subprojects/frida-core/{server/scllqk-server,
#        lib/agent/scllqk-agent.so, lib/gadget/scllqk-gadget.so, src/scllqk-helper}
# ============================================================================
set -euo pipefail
cd "$(dirname "$0")/../.."

IMAGE=frida-build-env
PLATFORM=linux/amd64
TARGET_HOST="${FRIDA_HOST:-android-arm64}"
SKIP_IMAGE=0
[ "${1:-}" = "--no-image" ] && SKIP_IMAGE=1

# 平台自检
if ! docker run --rm --platform "$PLATFORM" ubuntu:22.04 uname -m 2>/dev/null | grep -qx x86_64; then
    echo "✗ 无法执行 amd64 容器。Apple Silicon: Docker Desktop → Settings → General →"
    echo "  勾选 \"Use Rosetta for x86_64/amd64 emulation\" 后重启 Docker"
    exit 1
fi

if [ "$SKIP_IMAGE" != 1 ] && ! docker image inspect "$IMAGE" >/dev/null 2>&1; then
    echo "==> 构建镜像 $IMAGE（首次下载 NDK r25c 约 1GB）"
    docker build --platform "$PLATFORM" -t "$IMAGE" docker/
fi

# toolchain 优先仓库内置 vendor 包（离线 3.1MB，避免容器内 deps.py 联网构建）——
# 宿主侧解包到 src/frida-mod/deps/（docker run 挂载该目录，容器内可见）
if [ ! -x src/frida-mod/deps/toolchain-linux-x86_64/bin/valac-0.58 ] \
   && [ ! -f src/frida-mod/deps/toolchain-linux-x86_64.tar.xz ] \
   && [ -f vendor/toolchain-linux-x86_64.tar.xz ]; then
    echo "==> 解包 vendor/toolchain-linux-x86_64.tar.xz"
    mkdir -p src/frida-mod/deps
    tar -xJf vendor/toolchain-linux-x86_64.tar.xz -C src/frida-mod/deps
fi

echo "==> configure --build=linux-x86_64 --host=$TARGET_HOST"
docker run --rm --platform "$PLATFORM" -e TARGET_HOST="$TARGET_HOST" \
    -v "$PWD/src/frida-mod":/workspace/frida "$IMAGE" bash -c '
    set -e
    export ANDROID_NDK_ROOT=/opt/android-ndk-r25c
    cd /workspace/frida
    if [ ! -f build/build.ninja ]; then
        # toolchain：16.5.7 源码树自带 git 内提交的 deps/toolchain-linux-x86_64/，
        # 仅当缺失时才本地构建（build.frida.re 旧 bundle 部分已 404）
        if [ ! -x deps/toolchain-linux-x86_64/bin/valac-0.58 ] && [ ! -f deps/toolchain-linux-x86_64.tar.xz ]; then
            echo "==> 本地构建 toolchain（约 2 分钟）"
            python3 releng/deps.py build --bundle=toolchain
        fi
        ./configure --build=linux-x86_64 --host="$TARGET_HOST"
    else
        echo "==> build/ 已配置，跳过 configure"
    fi
'

echo "==> make -j\$(nproc)（首次 40-60 分钟）"
docker run --rm --platform "$PLATFORM" -v "$PWD/src/frida-mod":/workspace/frida "$IMAGE" bash -c '
    set -e
    export ANDROID_NDK_ROOT=/opt/android-ndk-r25c
    cd /workspace/frida/build
    make -j"$(nproc)"
'

if [ "${FRIDA_SKIP_JAVA:-0}" != "1" ]; then
    echo "==> 34 Java/ObjC npm 层清理 + 增量重编（容器内执行，见铁律 #5）"
    # 删 runtime 中间产物强制重编 —— node_modules 不是 ninja 依赖;
    # 34 幂等,重复执行仅删产物触发重建
    docker run --rm --platform "$PLATFORM" \
        -v "$PWD":/repo \
        -v "$PWD/src/frida-mod":/workspace/frida \
        "$IMAGE" bash -c '
            set -e
            export ANDROID_NDK_ROOT=/opt/android-ndk-r25c
            cd /workspace/frida
            python3 /repo/scripts/legacy/34-patch-java-bridge.py /workspace/frida \
                --identity /repo/build-identity.json
            cd build
            make -j"$(nproc)"
        '
else
    echo "==> FRIDA_SKIP_JAVA=1 跳过 34（Java 层特征将残留,须自行补跑 34）"
fi

echo "==> 产物清单"
ls -la src/frida-mod/build/subprojects/frida-core/server/scllqk-server \
       src/frida-mod/build/subprojects/frida-core/lib/agent/scllqk-agent.so \
       src/frida-mod/build/subprojects/frida-core/lib/gadget/scllqk-gadget.so \
       src/frida-mod/build/subprojects/frida-core/src/scllqk-helper 2>/dev/null || true
echo "✅ 编译完成。下一步: bash scripts/legacy/30-postbuild-patch.sh"
