#!/bin/bash
# 增量重编 src/frida-mod/build。
#
# 两个坑：
#  1) PATH 里如果有别的 ninja（本机 /home/qk/.local/bin/ninja 是 1.12.x），
#     它会把这棵树里 1.11.x 写的 .ninja_log(v5) 判成 "build log version is
#     too old; starting over"，并把 log 清掉，下一次 1.11.x 构建就全量重编
#     282 步。这里强制把 tree 自带 toolchain 的 ninja 放到 PATH 最前。
#  2) `make ... | tail -N` 会等管道 EOF，构建期间完全没有输出，看起来像卡死。
#     改为 stdbuf 行缓冲 + tee 到日志文件，构建中即可 tail -f 观察。
set -euo pipefail
cd "$(dirname "$0")/../.."

BUILD_DIR="src/frida-mod/build"
TOOLCHAIN_BIN="$PWD/src/frida-mod/deps/toolchain-linux-x86_64/bin"
NODE_BIN="/home/qk/.local/bin"
# toolchain ninja 必须排第一；node 只在 /home/qk/.local/bin（非登录 shell 没有）。
if [ -x "$TOOLCHAIN_BIN/ninja" ]; then
  export PATH="$TOOLCHAIN_BIN:$PATH"
fi
if [ -d "$NODE_BIN" ]; then
  export PATH="$PATH:$NODE_BIN"
fi
export ANDROID_NDK_ROOT="${ANDROID_NDK_ROOT:-/home/qk/frida-build/android-ndk-r25c}"

LOG="${1:-$PWD/build-make.log}"
STDBUF=()
if command -v stdbuf >/dev/null 2>&1; then
  STDBUF=(stdbuf -oL -eL)
fi

cd "$BUILD_DIR"
echo "==> ninja $(ninja --version 2>/dev/null || echo unknown), log -> $LOG"
"${STDBUF[@]}" make -j"$(nproc)" 2>&1 | tee -a "$LOG"
