#!/usr/bin/env python3
"""Rename the E1/E2 libart installers so Java replacement works without the
known frida-java-bridge identifier strings.

34b-drop-libart-hooks.py removes these installers to erase strings such as
`maybeInstrumentGetOatQuickMethodHeaderInlineCopies`.  Deleting E2 also breaks
ArtMethod replacement on Android 14: without the inline-copy guard ART rejects
the patched entry point and `Java.use().implementation` silently no-ops.

This patch keeps E1/E2 installed (build with drop_hooks that excludes
`interp,oat`) but renames their identifiers to neutral names.  The ART symbol
patterns they match are intrinsic to libart and are already present in clean
apps, so they are not Frida markers; the Frida-specific identifier strings
are the ones removed here.  Existing 50/54/61 patches hide the resulting
libart/.oat writes from PVM and restore ArtMethod flags.
"""
import argparse
import pathlib
import sys

RENAMES = {
    "maybeInstrumentGetOatQuickMethodHeaderInlineCopies": "syncCompiledHeaderViews",
    "artGetOatQuickMethodHeaderInlinedCopyHandler": "sclArtHeaderGuard",
    "instrumentArtMethodInvocationFromInterpreter": "observeManagedDispatch",
}
MARKER = "scl-java-bridge-stealth-rename"


def targets(tree: pathlib.Path):
    build = tree.resolve() / "build"
    out = []
    main = build / "subprojects/frida-gum/bindings/gumjs/runtime.bundle.p/node_modules"
    if main.is_dir():
        out.append(main)
    compat = build / "subprojects/frida-core/compat"
    if compat.is_dir():
        for p in compat.rglob("arch-support.bundle.p"):
            nm = p / "arm/subprojects/frida-gum/bindings/gumjs/runtime.bundle.p/node_modules"
            if nm.is_dir():
                out.append(nm)
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("tree", type=pathlib.Path)
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()

    n = 0
    for nm in targets(args.tree):
        js = nm / "frida-java-bridge/lib/android.js"
        if not js.is_file():
            sys.exit(f"missing {js}")
        src = js.read_text(encoding="utf-8")
        if args.check:
            # 34b may have removed the E1/E2 installers entirely (drop_hooks
            # includes interp,oat). In that case the old identifiers are gone
            # and the renamed ones were never emitted; that is a valid state.
            old_present = any(old in src for old in RENAMES)
            ok = (not old_present) or (
                "syncCompiledHeaderViews" in src and
                "sclArtHeaderGuard" in src)
            print(f"  [{'applied' if ok else 'missing'}] stealth rename {js}")
            if not ok:
                return 1
            continue
        need = [old for old, new in RENAMES.items() if old in src]
        if not need and MARKER in src:
            print(f"  [skip] already renamed {js}")
            continue
        for old, new in RENAMES.items():
            src = src.replace(old, new)
        if "ensureArtKnowsHowToHandleReplacementMethods" not in src:
            sys.exit(f"refusing to write: replacement entry point missing in {js}")
        src = src.replace("function syncCompiledHeaderViews", f"/* {MARKER} */\nfunction syncCompiledHeaderViews", 1)
        js.write_text(src, encoding="utf-8")
        n += 1
        print(f"  [ok] renamed E1/E2 identifiers in {js}")
    if not args.check and n == 0:
        print("  [warn] no android.js found — build tree not generated yet")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
