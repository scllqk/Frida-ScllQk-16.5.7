#!/usr/bin/env python3
"""Keep the optional system_server launch-timeout hook from aborting init.

frida-core's `src/linux/agent/system-server.js` calls
`installLaunchTimeoutRemovalInstrumentation()` during `init()`.  That helper
replaces `android.os.Process.start` and `android.os.Handler.sendMessageDelayed`
through frida-java-bridge.  On Android 14/ART the second quick-entry patch can
throw `Error: invalid address` from `Memory.patchCode`; the exception escapes
`Java.perform(init)` and is printed by frida-server:

  Error: invalid address
    at installLaunchTimeoutRemovalInstrumentation (internal-agent.js:435)
    at init (internal-agent.js:51)

The instrumentation is only a launch-timeout removal for spawn(), not needed
for attach()/Java.perform() in the target.  Wrap the call so system_server
keeps initializing silently.  Do not add a global skip for target patches.
"""
import argparse
import sys
from pathlib import Path

MARK = "// scllqk: optional launch-timeout hook is non-fatal"
OLD = "  installLaunchTimeoutRemovalInstrumentation();\n"
NEW = """  // scllqk: optional launch-timeout hook is non-fatal
  try {
    installLaunchTimeoutRemovalInstrumentation();
  } catch (e) {
    // Android 14 ART can reject the Handler.sendMessageDelayed quick-entry
    // patch with "invalid address".  It only affects spawn()'s launch
    // timeout, never target attach(), so keep system_server init alive.
  }
"""


def find_sources(tree: Path):
    return sorted(tree.rglob("src/linux/agent/system-server.js"))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("tree", type=Path)
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()

    files = find_sources(args.tree.resolve())
    if not files:
        print("✗ system-server.js not found", file=sys.stderr)
        return 1

    changed = 0
    for path in files:
        text = path.read_text()
        if MARK in text:
            if args.check:
                print(f"✓ already patched: {path}")
            continue
        if OLD not in text:
            print(f"✗ call site not found: {path}", file=sys.stderr)
            return 1
        if args.check:
            print(f"✗ not patched: {path}", file=sys.stderr)
            return 1
        path.write_text(text.replace(OLD, NEW, 1))
        changed += 1

    if args.check:
        print(f"检查完成: {len(files)} 个 system-server.js")
    else:
        print(f"完成: {changed}/{len(files)} 个 system-server.js 已加保护")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
