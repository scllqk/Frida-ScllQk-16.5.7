#!/bin/bash
# 本地构建（source-mod + build），严格按 .github/workflows/build.yml 的 build job 顺序。
# 不含 postbuild 的 48/49 字符串伪装（需要 out/ 产物后再做）。
set -euo pipefail
cd "$(dirname "$0")/.."

SEED="${1:-2456574419}"
export PATH="/home/qk/.local/bin:$PATH"
# deps/toolchain 自带的 ninja 1.11.x 必须优先于 PATH 里的 1.12.x：后者会把
# 1.11.x 写的 .ninja_log(v5) 判成 too old 并清掉，导致下一次全量重编。
if [ -x "$PWD/src/frida-mod/deps/toolchain-linux-x86_64/bin/ninja" ]; then
  export PATH="$PWD/src/frida-mod/deps/toolchain-linux-x86_64/bin:$PATH"
fi
: "${ANDROID_NDK_ROOT:=/home/qk/frida-build/android-ndk-r25c}"
export ANDROID_NDK_ROOT

echo "==> [1/4] 重建干净的 frida-mod"
rm -rf src/frida-mod
cp -R src/frida src/frida-mod

echo "==> [2/4] identity (seed=$SEED)"
python3 scripts/36-identity-config.py --out build-identity.json --seed "$SEED"

echo "==> [3/4] source patches（按 workflow 顺序）"
python3 scripts/10-source-mod.py src/frida-mod --identity build-identity.json
python3 scripts/59-linker-unlink.py src/frida-mod
python3 scripts/62-memfd-code-pages.py src/frida-mod
python3 scripts/63-patch-code-restore-rx.py src/frida-mod
python3 scripts/64-memfd-deflector-thunk.py src/frida-mod
python3 scripts/66-memfd-interceptor-thunks.py src/frida-mod
python3 scripts/67-memfd-name-jit-cache.py src/frida-mod
python3 scripts/73-quiescent-api.py src/frida-mod
python3 scripts/65-interceptor-restore-rx.py src/frida-mod
python3 scripts/56-sigtrap-passthrough.py src/frida-mod
python3 scripts/57-fd-peercred.py src/frida-mod
python3 scripts/55-signal-filter.py src/frida-mod
python3 scripts/38-relabel-internal.py src/frida-mod --identity build-identity.json
python3 scripts/17-skip-selinux-write.py src/frida-mod
python3 scripts/15-rename-meson-refs.py src/frida-mod
python3 scripts/53-backport-zymbiote.py src/frida-mod
bash scripts/53-build-zymbiote.sh

echo "==> [4/4] build (android-arm64)"
bash scripts/20-build-native.sh android-arm64

# 50 patches the Java bridge inside build/, so it must run after the first
# build and be followed by an incremental make (node_modules is not a ninja
# dependency; the script deletes the runtime intermediates to force a rebuild).
# 顺序与 CI 的 "Java/ObjC layer feature cleanup + incremental rebuild" 一致：
# 34 (identity) → 34b (删 libart hook 安装器) → 50 (text-shadow) →
# 54 (access_flags) → 51 (system_server launch-timeout) → 52 (ADRP 跳板) → make。
# 90-build-make.sh pins the toolchain ninja and tees to a log so the rebuild
# does not look hung while make buffers its output.
python3 scripts/34-patch-java-bridge.py src/frida-mod --identity build-identity.json
ITEMS="${DROP_HOOKS:-jdwp,interp,oat,pretty,gc,jdwpsym}"
if [ "$ITEMS" != "none" ]; then
  python3 scripts/34b-drop-libart-hooks.py src/frida-mod --items "$ITEMS"
else
  echo "drop_hooks=none —— 跳过 34b"
fi
python3 scripts/50-text-shadow-java-bridge.py src/frida-mod
python3 scripts/50-text-shadow-java-bridge.py src/frida-mod --check
python3 scripts/54-restore-art-flags.py src/frida-mod
python3 scripts/54-restore-art-flags.py src/frida-mod --check
python3 scripts/51-wrap-system-server-launch-timeout.py src/frida-mod
python3 scripts/51-wrap-system-server-launch-timeout.py src/frida-mod --check
python3 scripts/52-patch-arm64-interceptor.py src/frida-mod
python3 scripts/52-patch-arm64-interceptor.py src/frida-mod --check
python3 scripts/61-softened-code-pages-restore.py src/frida-mod
python3 scripts/61-softened-code-pages-restore.py src/frida-mod --check
bash scripts/90-build-make.sh
bash scripts/91-postbuild-full.sh build-identity.json

echo "==> 产物"
ls -la build/subprojects/frida-core/server/scllqk-server \
       build/subprojects/frida-core/lib/agent/scllqk-agent.so 2>/dev/null || true
md5sum build/subprojects/frida-core/server/scllqk-server 2>/dev/null || true
