#!/bin/bash
# 与 CI 的 postbuild 链一致：30 → 39 → 41 → 断言 → 48(gtypes) → 断言
# 用法: bash scripts/91-postbuild-full.sh [build-identity.json]
set -euo pipefail
cd "$(dirname "$0")/.."

IDENTITY="${1:-build-identity.json}"
FILES=(out/scllqk-server)
[ -f out/scllqk-agent.so ] && FILES+=(out/scllqk-agent.so)
[ -f out/scllqk-gadget.so ] && FILES+=(out/scllqk-gadget.so)

echo "==> [1/4] 30-postbuild-patch"
bash scripts/30-postbuild-patch.sh --identity "$IDENTITY"

echo "==> [2/4] 39 enum nicks + 41 source paths"
python3 scripts/39-patch-enum-nicks.py "${FILES[@]}" --identity "$IDENTITY"
python3 scripts/41-patch-source-paths.py "${FILES[@]}" --identity "$IDENTITY"

echo "==> [3/4] P2/P3 断言"
for f in "${FILES[@]}"; do
  if grep -aq "subprojects/frida-" "$f"; then
    echo "✗ $f 仍有 subprojects/frida-"; exit 1
  fi
  if grep -aq "GUM_" "$f"; then
    echo "✗ $f 仍有 GUM_ 枚举 nick"; exit 1
  fi
done
allowed=$(grep -ao "FRIDA_V8_EXTRA_FLAGS" out/scllqk-server | wc -l | tr -d ' ')
actual=$(grep -ao "FRIDA_" out/scllqk-server | wc -l | tr -d ' ')
if [ "$allowed" != "$actual" ]; then
  echo "✗ FRIDA_ 残留 $actual 处，允许 $allowed 处"; exit 1
fi
for pat in Frida._java Frida._objc Frida._swift _loadJava _loadObjC _loadSwift; do
  for f in "${FILES[@]}"; do
    if grep -aq -- "$pat" "$f"; then
      echo "✗ $f 残留 $pat"; exit 1
    fi
  done
done

echo "==> [4/4] 48 gtypes P4"
mkdir -p dist
python3 scripts/48-patch-gtypes-server.py "${FILES[@]}" --identity "$IDENTITY" \
  --map dist/gtypes-server.json --batch p4
for f in "${FILES[@]}"; do
  for pat in gdbus GDBusProxy base-agent-session.vala; do
    if grep -aq -- "$pat" "$f"; then
      echo "✗ $f 残留 $pat"; exit 1
    fi
  done
done

echo "✅ postbuild 全链完成"
