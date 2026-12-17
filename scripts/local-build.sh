#!/bin/bash
# 本地构建 —— 严格复刻 .github/workflows/build.yml 的 build job。
#
# 三步纪律（和 CI 一一对应，不要动顺序）：
#   1. 源码补丁顺序 = build.yml 里 step 的顺序
#   2. 编译 → 74（libffi memfd）→ 重链接 → Java/ObjC 链 → 重链接
#   3. postbuild = 91（30/39/41/P4/P5/P6/37/collect）→ 47（强化版 gadget）→ md5sums
#
# 用法: bash scripts/local-build.sh [SEED] [--skip-gadget]
# 产物: dist/（与 CI Release 同构）+ out/（server/agent/gadget）
set -euo pipefail
cd "$(dirname "$0")/.."

SEED="2456574419"
SKIP_GADGET=0
for a in "$@"; do
  case "$a" in
    --skip-gadget) SKIP_GADGET=1 ;;
    *) SEED="$a" ;;
  esac
done

export PATH="/home/qk/.local/bin:$PATH"
# deps/toolchain 自带的 ninja 1.11.x 必须优先：1.12.x 会把 v5 日志判成过旧并清空，
# 下一次 1.11.x 就全量重编 282 步。
if [ -x "$PWD/src/frida-mod/deps/toolchain-linux-x86_64/bin/ninja" ]; then
  export PATH="$PWD/src/frida-mod/deps/toolchain-linux-x86_64/bin:$PATH"
fi
: "${ANDROID_NDK_ROOT:=/home/qk/frida-build/android-ndk-r25c}"
export ANDROID_NDK_ROOT

echo "==> [1/6] 重建干净 frida-mod（10 是改名型补丁，不可重复叠加）"
# 保留已 deploy 的 deps：构建机到 build.frida.re 的传输会被重置（TLS 能握手、
# 数据 0 字节），而 src/frida 里没有 deps 副本，删掉就得重新下载。
DEPS_CACHE="$PWD/src/.deps-cache"
if [ -d src/frida-mod/deps ]; then
  rm -rf "$DEPS_CACHE"
  mv src/frida-mod/deps "$DEPS_CACHE"
fi
rm -rf src/frida-mod
cp -R src/frida src/frida-mod
if [ -d "$DEPS_CACHE" ]; then
  rm -rf src/frida-mod/deps
  mv "$DEPS_CACHE" src/frida-mod/deps
fi

echo "==> [2/6] identity (seed=$SEED)"
python3 scripts/36-identity-config.py --out build-identity.json --seed "$SEED"

echo "==> [3/6] 源码补丁（严格按 build.yml 顺序）"
python3 scripts/10-source-mod.py src/frida-mod --identity build-identity.json
python3 scripts/59-linker-unlink.py src/frida-mod
python3 scripts/62-memfd-code-pages.py src/frida-mod
python3 scripts/63-patch-code-restore-rx.py src/frida-mod
# 05g: softened code pages 在 Gum shutdown 恢复 RX（CI build.yml:113，必须编译前打）
python3 scripts/61-softened-code-pages-restore.py src/frida-mod
python3 scripts/61-softened-code-pages-restore.py src/frida-mod --check
python3 scripts/64-memfd-deflector-thunk.py src/frida-mod
python3 scripts/66-memfd-interceptor-thunks.py src/frida-mod
python3 scripts/67-memfd-name-jit-cache.py src/frida-mod
python3 scripts/73-quiescent-api.py src/frida-mod
python3 scripts/65-interceptor-restore-rx.py src/frida-mod
python3 scripts/56-sigtrap-passthrough.py src/frida-mod
# 58: libdl/libart .text shadow（CI build.yml:233，编译前打）
python3 scripts/58-libc-text-shadow.py src/frida-mod
python3 scripts/58-libc-text-shadow.py src/frida-mod --check
python3 scripts/78-interceptor-commit-shadow.py src/frida-mod
python3 scripts/78-interceptor-commit-shadow.py src/frida-mod --check
python3 scripts/57-fd-peercred.py src/frida-mod
python3 scripts/55-signal-filter.py src/frida-mod
python3 scripts/38-relabel-internal.py src/frida-mod --identity build-identity.json
python3 scripts/17-skip-selinux-write.py src/frida-mod
python3 scripts/15-rename-meson-refs.py src/frida-mod
python3 scripts/53-backport-zymbiote.py src/frida-mod
bash scripts/53-build-zymbiote.sh
# 75 放在最后一个源码补丁：它往 helper-backend 里插新方法，越晚打越不会
# 干扰前面那些按锚点定位的补丁。
python3 scripts/75-bootstrap-memfd-wx.py src/frida-mod
python3 scripts/75-bootstrap-memfd-wx.py src/frida-mod --check
python3 scripts/76-bootstrap-wx-split.py src/frida-mod
python3 scripts/76-bootstrap-wx-split.py src/frida-mod --check
# 79/80/81 分开跑：mprotect 收口 / JS 页登记 / libffi 收口
python3 scripts/79-exec-mprotect-memfd.py src/frida-mod
python3 scripts/79-exec-mprotect-memfd.py src/frida-mod --check
python3 scripts/80-exec-mprotect-jsheap-scope.py src/frida-mod
python3 scripts/80-exec-mprotect-jsheap-scope.py src/frida-mod --check
python3 scripts/81-libffi-exec-memfd.py src/frida-mod
python3 scripts/81-libffi-exec-memfd.py src/frida-mod --check

echo "==> [4/6] 编译 + libffi memfd 化 + 重链接"
bash scripts/20-build-native.sh android-arm64
# 74 必须在 20 之后：SDK 由它 deploy。改完 libffi.a 只有重新链接才会进产物。
bash scripts/74-libffi-memfd-wx.sh
bash scripts/90-build-make.sh

echo "==> [5/6] Java/ObjC 层清理 + 增量重编"
python3 scripts/34-patch-java-bridge.py src/frida-mod --identity build-identity.json
ITEMS="${DROP_HOOKS:-jdwp,interp,pretty,gc,jdwpsym}"   # 最终配置：E1 删、E2 保留并改名
export ITEMS DROP_HOOKS="$ITEMS"   # 47 第二阶段也要用同一套 drop_hooks
if [ "$ITEMS" != "none" ]; then
  python3 scripts/34b-drop-libart-hooks.py src/frida-mod --items "$ITEMS"
else
  echo "  drop_hooks=none —— 跳过 34b"
fi
# 35: E2 保留（drop_hooks 不含 oat），只改名为中性标识；与 CI 同位置同参数
python3 scripts/35-stealth-java-bridge-rename.py src/frida-mod
python3 scripts/35-stealth-java-bridge-rename.py src/frida-mod --check
# 50 把 KPM text-shadow ABI 接到真实 frida-java-bridge 的 libart 补丁上
python3 scripts/50-text-shadow-java-bridge.py src/frida-mod
python3 scripts/50-text-shadow-java-bridge.py src/frida-mod --check
if [ "${SKIP_ART_FLAGS:-false}" != "true" ]; then
  python3 scripts/54-restore-art-flags.py src/frida-mod
  python3 scripts/54-restore-art-flags.py src/frida-mod --check
else
  echo "SKIP_ART_FLAGS=true —— 跳过 54（A/B 功能验证用，不能作为最终产物）"
fi
python3 scripts/51-wrap-system-server-launch-timeout.py src/frida-mod
python3 scripts/51-wrap-system-server-launch-timeout.py src/frida-mod --check
python3 scripts/52-patch-arm64-interceptor.py src/frida-mod
python3 scripts/52-patch-arm64-interceptor.py src/frida-mod --check
# 55/57 必须在 Java 层补丁之后再刷一遍（CI build.yml:339-342）
python3 scripts/55-signal-filter.py src/frida-mod
python3 scripts/57-fd-peercred.py src/frida-mod
python3 scripts/57-fd-peercred.py src/frida-mod --check
bash scripts/90-build-make.sh

echo "==> [6/6] postbuild 全链（= CI）"
bash scripts/91-postbuild-full.sh build-identity.json

# 必须在 47 之前收集：47 会重铺源码并重编，out/ 里的 server 会变成没跑名字层的副本
echo "==> [6/6] 收集 server/identity 到 dist（47 之前，CI 同款）"
mkdir -p dist
cp out/scllqk-server dist/
cp build-identity.json dist/
if grep -aq "GUM_" dist/scllqk-server; then echo "✗ GUM_ 未清零"; exit 1; fi
if grep -aq "subprojects" dist/scllqk-server; then echo "✗ subprojects 未清零"; exit 1; fi
if grep -aq "bindings/gumjs/gumv8" dist/scllqk-server; then echo "✗ gumv8 未清零"; exit 1; fi

if [ "$SKIP_GADGET" = "0" ]; then
  echo "==> [6/6+] 第二次构建：强化版 gadget（会 rm -rf src/frida-mod 重建）"
  bash scripts/47-build-gadget-extra.sh android-arm64 build-identity.json
else
  echo "==> 跳过 47；dist 里会缺 scllqk-gadget.so / gadget-gtypes.json"
fi

echo "==> 校验和"
[ -f dist/scllqk-gadget.so ] || cp out/scllqk-gadget.so dist/
find dist -maxdepth 1 -type f -exec md5sum {} + | tee dist/md5sums.txt

echo
echo "==> dist/"
ls -la dist/
echo
echo "==> 打包（与 CI artifact 同名结构）"
NAME="scllqk-frida-android-arm64-$(date +%Y%m%d-%H%M%S)"
(cd dist && zip -qr "../${NAME}.zip" .)
ls -l "${NAME}.zip"
echo "完成: $(pwd)/${NAME}.zip"
