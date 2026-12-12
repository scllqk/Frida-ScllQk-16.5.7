#!/bin/bash
# 与 CI 的 postbuild 链完全一致（.github/workflows/build.yml）：
#   30 → 39 → 41 → 断言 → 48 P4 → 48 P5 → 49 P6 → 断言
#   → 37 sepolicy → collect(server/identity)
# 之后由调用方跑 47（强化版 gadget）再算 md5sums —— 见 local-build.sh。
# 用法: bash scripts/91-postbuild-full.sh [build-identity.json]
set -euo pipefail
cd "$(dirname "$0")/.."

IDENTITY="${1:-build-identity.json}"
FILES=(out/scllqk-server out/scllqk-agent.so out/scllqk-gadget.so)

cnt() { { grep -a -o -F -- "$1" "$2" || true; } | wc -l | tr -d ' '; }

echo "==> [1/5] 30-postbuild-patch"
bash scripts/30-postbuild-patch.sh --identity "$IDENTITY"

echo "==> [2/5] P2/P3 名字层（39 enum nicks + 41 source paths）"
python3 scripts/39-patch-enum-nicks.py "${FILES[@]}" --identity "$IDENTITY"
python3 scripts/41-patch-source-paths.py "${FILES[@]}" --identity "$IDENTITY"

for f in "${FILES[@]}"; do
  if grep -aq "subprojects/frida-" "$f"; then
    echo "✗ $f 仍有 subprojects/frida-"; exit 1
  fi
  if grep -aq "GUM_" "$f"; then
    echo "✗ $f 仍有 GUM_ 枚举 nick"; exit 1
  fi
done
allowed=$(cnt "FRIDA_V8_EXTRA_FLAGS" out/scllqk-server)
actual=$(cnt "FRIDA_" out/scllqk-server)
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
echo "  ✓ P2/P3 断言通过"

echo "==> [3/5] P4 gtypes（GLib 名 / log domain / 路径）"
mkdir -p dist
python3 scripts/48-patch-gtypes-server.py \
  out/scllqk-server out/scllqk-agent.so \
  --identity "$IDENTITY" --map dist/gtypes-server.json --batch p4
for f in out/scllqk-server out/scllqk-agent.so; do
  for pat in gdbus GDBusProxy GDBusProxyFlags GLib-GObject \
             org_gtk_gdbus_general base-agent-session.vala; do
    n=$(cnt "$pat" "$f")
    if [ "$n" != "0" ]; then echo "✗ $f 残留 $pat x$n"; exit 1; fi
  done
  for new in $(python3 -c 'import json,sys;print(" ".join(json.load(open(sys.argv[1])).values()))' dist/gtypes-server.json); do
    n=$(cnt "$new" "$f")
    if [ "$n" = "0" ]; then echo "✗ $f 缺少新词 $new"; exit 1; fi
  done
done
python3 scripts/48-patch-gtypes-server.py \
  out/scllqk-server out/scllqk-agent.so \
  --identity "$IDENTITY" --map dist/gtypes-server.json --batch p4 --check
echo "  ✓ P4 断言通过"

echo "==> [4/5] P5 源码路径 / V8 后端路径"
python3 scripts/48-patch-gtypes-server.py \
  out/scllqk-server out/scllqk-agent.so \
  --identity "$IDENTITY" --map dist/gtypes-p5.json --batch p5
for f in out/scllqk-server out/scllqk-agent.so; do
  for pat in subprojects bindings/gumjs/gumv8; do
    n=$(cnt "$pat" "$f")
    if [ "$n" != "0" ]; then echo "✗ $f 残留 $pat x$n"; exit 1; fi
  done
  for new in $(python3 -c 'import json,sys;print(" ".join(json.load(open(sys.argv[1])).values()))' dist/gtypes-p5.json); do
    n=$(cnt "$new" "$f")
    if [ "$n" = "0" ]; then echo "✗ $f 缺少新词 $new"; exit 1; fi
  done
done
python3 scripts/48-patch-gtypes-server.py \
  out/scllqk-server out/scllqk-agent.so \
  --identity "$IDENTITY" --map dist/gtypes-p5.json --batch p5 --check
echo "  ✓ P5 断言通过"

echo "==> [5/5] P6 杂项字符串 + KSU sepolicy + 收集 dist"
python3 scripts/49-patch-misc-strings.py \
  out/scllqk-server out/scllqk-agent.so \
  --identity "$IDENTITY" --map dist/gtypes-p6.json
python3 scripts/49-patch-misc-strings.py \
  out/scllqk-server out/scllqk-agent.so \
  --identity "$IDENTITY" --map dist/gtypes-p6.json --check
echo "  ✓ P6 断言通过"

python3 scripts/37-gen-sepolicy.py --identity "$IDENTITY" --out dist
unzip -l dist/frida_sepolicy-*.zip >/dev/null
echo "  ✓ sepolicy 模块已生成"

# 与 CI 的 "Collect artifacts (pass 1)" 一致：只放 server 和 identity。
# agent.so 不进 dist（没有独立入口，只能被 server 加载）；gadget 由 47 写。
cp out/scllqk-server dist/
cp "$IDENTITY" dist/
if grep -aq "GUM_" dist/scllqk-server; then
  echo "✗ dist/server 里 GUM_ 未清零（P2 没生效）"; exit 1
fi
if grep -aq "subprojects" dist/scllqk-server; then
  echo "✗ dist/server 里仍有 subprojects（P3/P5 没生效）"; exit 1
fi
if grep -aq "bindings/gumjs/gumv8" dist/scllqk-server; then
  echo "✗ dist/server 里仍有 bindings/gumjs/gumv8（P5 没生效）"; exit 1
fi
echo "  ✓ dist/server 断言通过"

echo "✅ postbuild 全链完成（P2/P3/P4/P5/P6 + sepolicy + collect）"
ls -la dist/
