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
# 用法: bash scripts/legacy/20-build-native.sh [android-arm64|android-arm|android-x86_64]
# 产物: src/frida-mod/build/subprojects/frida-core/{server/scllqk-server,
#        lib/agent/scllqk-agent.so, lib/gadget/scllqk-gadget.so, src/scllqk-helper}
# ============================================================================
set -euo pipefail
cd "$(dirname "$0")/../.."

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
# ⚠️ 不要把 NDK 的 llvm/bin 加进 PATH！frida releng 检测 build machine 的
#    C compiler/linker 时走 PATH，会命中 NDK 的 clang/ld.lld（CI 实测
#    "C linker: ld.lld 14.0.7"）→ 与 SDK 预编译 native 库（GNU 布局）不一致，
#    生成的 host 工具（frida-resource-compiler 等）运行时 segfault。
#    NDK 只通过 ANDROID_NDK_ROOT 使用，build machine 用系统 gcc。

node --version 2>/dev/null | grep -qE '^v(1[89]|[2-9][0-9])' || {
    echo "✗ 需要 Node.js >= 18"; exit 1;
}

TREE=src/frida-mod
REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"   # 仓库根（vendor/ 所在），绝对路径防 cd 漂移
cd "$TREE"

# ---------- toolchain ----------
# 优先级: 树内已有 → vendor/ 打包（git 内置，Mac 上从 2026-08 实测环境打出来的 3.1MB）
#        → deps.py 本地构建（runner GCC 11.4 会触发 frida vendored deps.py 的
#          LinkerDetectionError: unknown linker 'collect2 version 11.4.0'，不可靠）
if [ ! -x deps/toolchain-linux-x86_64/bin/valac-0.58 ] && [ ! -f deps/toolchain-linux-x86_64.tar.xz ]; then
    if [ -f "$REPO_ROOT/vendor/toolchain-linux-x86_64.tar.xz" ]; then
        echo "==> 解包 vendor/toolchain-linux-x86_64.tar.xz"
        mkdir -p deps
        tar -xJf "$REPO_ROOT/vendor/toolchain-linux-x86_64.tar.xz" -C deps
    else
        echo "==> 本地构建 toolchain（约 2 分钟，GCC 11.4 环境可能报 LinkerDetectionError）"
        python3 releng/deps.py build --bundle=toolchain
    fi
fi
echo "==> toolchain 就绪: $(ls deps/toolchain-linux-x86_64/bin/valac* 2>/dev/null | head -1)"

# ---------- runner GCC 11.4 兼容（releng 构建脚本层，不进产物） ----------
# Ubuntu 22.04 runner 的 gcc 11.4：`gcc -Wl,--version` 首行输出 "collect2 version 11.4.0"
# → frida releng/env_generic.py::detect_linker_flavor 只取首行 → LinkerDetectionError。
# Docker 环境的 gcc 11.2 输出 "GNU ld..." 无此问题。patch 幂等，每次 configure 前保障。
if grep -q 'collect2" in linker_version' releng/env_generic.py 2>/dev/null; then
    echo "==> releng linker 检测补丁已存在，跳过"
else
    python3 - <<'PY'
import pathlib
p = pathlib.Path("releng/env_generic.py")
s = p.read_text(encoding="utf-8")
old = 'if "GNU ld " in linker_version:'
new = 'if "GNU ld " in linker_version or "collect2" in linker_version:'
if old not in s:
    raise SystemExit("releng/env_generic.py 结构变化，补丁需人工核对")
p.write_text(s.replace(old, new), encoding="utf-8")
print("==> releng linker 检测补丁已应用（collect2 视为 gnu-ld）")
PY
fi

# ---------- 警告压制（仅上游已知无害类型，不改源码） ----------
# -Wformat: 18 处 guint64/gulong 格式串不匹配，只影响日志文本
# -Wunused-*: 上游保留的未用函数/变量（含 our 55/56 关掉后的 replacement）
# -Wint-conversion: GumAddress(guint64) <-> gpointer，上游跨平台惯用写法
# -Wsign-compare: 上游 gsize/gint 混比
# Vala 的 unhandled error / never used 来自上游 .vala，用 valac 的开关压制。
# 我们自己的 patch（62/66/67）已单独修掉真实警告（munmap 隐式声明等）。
export CFLAGS="${CFLAGS:-} -Wno-format -Wno-unused-function -Wno-unused-variable -Wno-unused-parameter -Wno-unused-but-set-variable -Wno-int-conversion -Wno-sign-compare -Wno-format-nonliteral"
export VALAFLAGS="${VALAFLAGS:-} --disable-warnings"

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
echo "✅ 编译完成。下一步: bash scripts/legacy/30-postbuild-patch.sh"
