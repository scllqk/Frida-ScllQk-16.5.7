#!/usr/bin/env python3
"""Restore the original ArtMethod access_flags after Frida installs a Java hook.

Frida 16.5.7 / frida-java-bridge 6.3.6 changes the *hooked* ArtMethod flags to
force interpreter/quick-entry handling.  The replacement ArtMethod is a clone
in agent memory; the hooked method still dispatches through the quick-code
interceptor.  Restoring the original flags keeps the Java hook working while
removing the access_flags delta that an ArtMethod scanner can see.
"""
import argparse
import sys
from pathlib import Path

BEGIN = "/* scllqk-art-flags-begin */"
END = "/* scllqk-art-flags-end */"

OLD = """    patchArtMethod(hookedMethodId, {
      accessFlags: ((originalFlags & ~(hookedMethodRemovedFlags)) | kAccCompileDontBother) >>> 0
    }, vm);
"""

NEW = OLD + """
    /* scllqk-art-flags-begin */
    patchArtMethod(hookedMethodId, {
      accessFlags: originalFlags
    }, vm);
    /* scllqk-art-flags-end */
"""


def find_android_js(tree: Path):
    build = tree / "build"
    found = sorted(build.rglob("frida-java-bridge/lib/android.js")) if build.exists() else []
    return [p for p in found if "node_modules" in p.parts]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("tree", type=Path)
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()
    files = find_android_js(args.tree.resolve())
    if not files:
        sys.exit("no frida-java-bridge/lib/android.js under build/node_modules")
    changed = 0
    for p in files:
        src = p.read_text(encoding="utf-8")
        if BEGIN in src:
            print(f"[skip] {p}")
            continue
        if src.count(OLD) != 1:
            sys.exit(f"{p}: expected exactly one hookedMethodId accessFlags block")
        if not args.check:
            p.write_text(src.replace(OLD, NEW, 1), encoding="utf-8")
            changed += 1
            print(f"[inject] {p}")
    if args.check:
        for p in files:
            src = p.read_text(encoding="utf-8")
            if BEGIN not in src:
                sys.exit(f"{p}: missing {BEGIN}")
            import subprocess
            subprocess.run(["node", "--check", str(p)], check=True)
            print(f"[ok] {p}")
    else:
        print(f"done: {changed}/{len(files)}")


if __name__ == "__main__":
    main()
