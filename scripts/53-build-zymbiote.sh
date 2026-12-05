#!/bin/bash
# Build the raw ARM64 Zymbiote payload that is embedded into frida-data-android.
set -euo pipefail
cd "$(dirname "$0")/.."

NDK="${ANDROID_NDK_ROOT:-}"
if [ -z "$NDK" ] || [ ! -d "$NDK" ]; then
    echo "✗ ANDROID_NDK_ROOT missing"
    exit 1
fi

TREE=src/frida-mod
HELPERS="$TREE/subprojects/frida-core/src/linux/helpers"
SRC="$HELPERS/zymbiote.c"
LDS="$HELPERS/zymbiote.lds"
OUT="$HELPERS/zymbiote-arm64.bin"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

CC="$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin/clang"
OBJCOPY="$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin/llvm-objcopy"

test -f "$SRC"
test -f "$LDS"

"$CC" \
    --target=aarch64-linux-android21 \
    -fPIC -shared -nostdlib \
    -fvisibility=hidden \
    -fno-function-sections -fno-data-sections \
    -fno-optimize-strlen -fno-asynchronous-unwind-tables \
    -fno-stack-protector \
    -Wl,-T,"$LDS" \
    -Wl,--build-id=none \
    -o "$TMP/zymbiote.so" \
    "$SRC"

"$OBJCOPY" -O binary -j .payload "$TMP/zymbiote.so" "$OUT"
ls -l "$OUT"
file "$OUT"
echo "✅ zymbiote payload: $(wc -c < "$OUT") bytes"
