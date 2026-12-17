#!/bin/bash
# 与 CI 的 postbuild 链一致：30 → 39 → 41 → 断言 → 48(gtypes) → 断言
# 用法: bash scripts/legacy/91-postbuild-full.sh [build-identity.json]
set -euo pipefail
cd "$(dirname "$0")/../.."

IDENTITY="${1:-build-identity.json}"
FILES=(out/scllqk-server)
[ -f out/scllqk-agent.so ] && FILES+=(out/scllqk-agent.so)
[ -f out/scllqk-gadget.so ] && FILES+=(out/scllqk-gadget.so)

echo "==> [1/4] 30-postbuild-patch"
bash scripts/legacy/30-postbuild-patch.sh --identity "$IDENTITY"

echo "==> [2/4] 39 enum nicks + 41 source paths"
python3 scripts/legacy/39-patch-enum-nicks.py "${FILES[@]}" --identity "$IDENTITY"
python3 scripts/legacy/41-patch-source-paths.py "${FILES[@]}" --identity "$IDENTITY"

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

echo "==> [4/7] 48 gtypes P4"
mkdir -p dist
python3 scripts/legacy/48-patch-gtypes-server.py "${FILES[@]}" --identity "$IDENTITY" \
  --map dist/gtypes-server.json --batch p4
for f in "${FILES[@]}"; do
  for pat in gdbus GDBusProxy base-agent-session.vala; do
    if grep -aq -- "$pat" "$f"; then
      echo "✗ $f 残留 $pat"; exit 1
    fi
  done
done
python3 scripts/legacy/48-patch-gtypes-server.py "${FILES[@]}" --identity "$IDENTITY" \
  --map dist/gtypes-server.json --batch p4 --check

echo "==> [5/7] 48 gtypes P5（source paths / V8 backend paths）"
python3 scripts/legacy/48-patch-gtypes-server.py "${FILES[@]}" --identity "$IDENTITY" \
  --map dist/gtypes-p5.json --batch p5
for f in "${FILES[@]}"; do
  for pat in subprojects bindings/gumjs/gumv8; do
    if grep -aq -- "$pat" "$f"; then
      echo "✗ $f 残留 $pat"; exit 1
    fi
  done
  for new in $(python3 -c 'import json,sys;print(" ".join(json.load(open(sys.argv[1])).values()))' dist/gtypes-p5.json); do
    if ! grep -aq -- "$new" "$f"; then echo "✗ $f 缺少新词 $new"; exit 1; fi
  done
done
python3 scripts/legacy/48-patch-gtypes-server.py "${FILES[@]}" --identity "$IDENTITY" \
  --map dist/gtypes-p5.json --batch p5 --check

echo "==> [6/7] 49 misc strings (P6/A)"
python3 scripts/legacy/49-patch-misc-strings.py out/scllqk-server out/scllqk-agent.so \
  --identity "$IDENTITY" --map dist/gtypes-p6.json
python3 - "$IDENTITY" <<'PY'
import json, pathlib, sys
identity = sys.argv[1]
pats = [b"frida_context", b"_frida_worker_runtime.js", b"_on_frida_thread",
        b"re.frida.server", b"Unload is not allowed with frida-portal",
        b"Session migration is not supported with frida-portal", b"linjector"]
for fn in ("out/scllqk-server", "out/scllqk-agent.so"):
    data = pathlib.Path(fn).read_bytes()
    for p in pats:
        assert p not in data, f"{fn} still has {p!r}"
    if b"gum/guminterceptor.h" in data:
        assert b"\x00/frida/\x00" in data, f"{fn} lost CModule prefix"
        assert b"-isystem /frida" in data, f"{fn} lost TCC prefix"
        assert b"/frida/frida/" in data, f"{fn} lost TCC runtime path"
for k, v in json.load(open("dist/gtypes-p6.json")).items():
    assert v.encode() in pathlib.Path("out/scllqk-server").read_bytes(), f"server missing new string {k}: {v}"
print("P6/A check OK（CModule/TCC 前缀保留）")
PY
python3 scripts/legacy/49-patch-misc-strings.py out/scllqk-server out/scllqk-agent.so \
  --identity "$IDENTITY" --map dist/gtypes-p6.json --check

echo "==> [7/7] 37 gen sepolicy"
python3 scripts/legacy/37-gen-sepolicy.py --identity "$IDENTITY" --out dist

echo "✅ postbuild 全链完成"
