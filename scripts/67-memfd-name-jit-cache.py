#!/usr/bin/env python3
"""05f: name the injected agent memfd "jit-cache" instead of the identity word.

`MemoryFileDescriptor.from_bytes(name, ...)` in frida-core names the agent
memfd after the identity (e.g. `bwvsqwb`).  `/proc/self/map_files/` shows that
name as a symlink, and proccloak does not filter map_files, so any in-process
reader sees `/memfd:bwvsqwb (deleted)` — a 10-14MB anonymous-code mapping whose
name has nothing to do with the app.

ART already maps several `/memfd:jit-cache` regions, of the same order of
magnitude.  Naming the agent memfd `jit-cache` makes the map_files entry
indistinguishable from ART's own JIT cache.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

MARK = "/* scllqk-05f-memfd-jit-name */"

OLD = "return Linux.syscall (SysCall.memfd_create, name, flags);"
NEW = 'return Linux.syscall (SysCall.memfd_create, "jit-cache", flags);'


def find_sources(tree: Path):
    """10-source-mod renames src/linux/frida-helper-*.vala to
    scllqk-helper-*.vala (and the MemoryFileDescriptor namespace), so look
    for both names; darwin keeps the original name but has no memfd_create,
    which the content filter below skips."""
    out = []
    for pattern in ("scllqk-helper-backend.vala", "frida-helper-backend.vala"):
        out.extend(tree.rglob(pattern))
    return sorted(set(out))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("root", type=Path)
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()

    root = args.root.resolve()
    files = find_sources(root)
    if not files:
        sys.exit("frida-helper-backend.vala not found")

    targets = []
    for path in files:
        text = path.read_text(encoding="utf-8")
        if OLD in text or (MARK in text and 'memfd_create, "jit-cache"' in text):
            targets.append(path)
    if not targets:
        sys.exit("no frida-helper-backend.vala with memfd_create found")

    ok = True
    for path in targets:
        text = path.read_text(encoding="utf-8")
        applied = MARK in text and OLD not in text
        if args.check:
            print(f"  [{'applied' if applied else 'missing'}] {path.relative_to(root)}")
            ok = ok and applied
            continue
        if applied:
            print(f"  [skip] {path.relative_to(root)}")
            continue
        if text.count(OLD) != 1:
            sys.exit(f"{path}: expected exactly one memfd_create syscall")
        text = text.replace(OLD, NEW, 1)
        text = MARK + "\n" + text
        path.write_text(text, encoding="utf-8")
        print(f"  [ok] {path.relative_to(root)}: agent memfd name -> jit-cache")

    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
