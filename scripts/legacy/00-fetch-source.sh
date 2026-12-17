#!/bin/bash
# ============================================================================
# 拉取 frida 16.5.7 源码（含 submodules）+ 复制出魔改工作树
# 用法: bash scripts/legacy/00-fetch-source.sh
# 产物: src/frida（原始树，留作对照）  src/frida-mod（魔改树）
# ============================================================================
set -euo pipefail
cd "$(dirname "$0")/../.."

FRIDA_TAG=16.5.7

if [ ! -d src/frida/.git ]; then
    echo "==> 拉取 frida $FRIDA_TAG（含 submodules，约 1GB）"
    git clone --branch "$FRIDA_TAG" --depth 1 --recurse-submodules --shallow-submodules \
        https://github.com/frida/frida.git src/frida
else
    echo "==> 源码已存在: src/frida"
fi

if [ ! -d src/frida-mod ]; then
    echo "==> 复制魔改工作树 src/frida-mod（保留原始树作对照）"
    cp -R src/frida src/frida-mod
else
    echo "==> 魔改树已存在: src/frida-mod"
fi
