#!/usr/bin/env python3
"""Let the target app's own SIGTRAP handler receive real SIGTRAP deliveries.

Frida's gumexceptor claims SIGTRAP for breakpoints.  Detectors such as
RiskEngine install their own handler, tgkill(SIGTRAP), and expect it to run;
if gumexceptor swallows the signal the probe fails and the process is flagged.

Removing SIGTRAP from the handled set means Frida no longer intercepts it.
The app's handler gets the signal normally.  This costs Frida breakpoint
support, which this build does not need; Java/native Interceptor still works.
"""
import argparse
import pathlib
import sys

PATH = pathlib.Path(
    "subprojects/frida-gum/gum/backend-posix/gumexceptor-posix.c")
MARKER = "/* scllqk-sigtrap-passthrough */"

OLD = """  const gint handled_signals[] = {
    SIGABRT,
    SIGSEGV,
    SIGBUS,
    SIGILL,
    SIGFPE,
    SIGTRAP,
    SIGSYS,
  };"""

NEW = """  /* scllqk-sigtrap-passthrough: leave SIGTRAP to the target app. */
  const gint handled_signals[] = {
    SIGABRT,
    SIGSEGV,
    SIGBUS,
    SIGILL,
    SIGFPE,
    SIGSYS,
  };"""


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("root", type=pathlib.Path)
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()
    path = args.root.resolve() / PATH
    if not path.is_file():
        sys.exit(f"missing {path}")
    text = path.read_text(encoding="utf-8")
    if args.check:
        ok = MARKER in text and OLD not in text
        print(f"  [{'applied' if ok else 'missing'}] SIGTRAP passthrough")
        return 0 if ok else 1
    if MARKER in text and OLD not in text:
        print("  [skip] SIGTRAP passthrough already applied")
        return 0
    if text.count(OLD) != 1:
        sys.exit(f"expected exactly one handled_signals block, got {text.count(OLD)}")
    path.write_text(text.replace(OLD, NEW, 1), encoding="utf-8")
    print("  [ok] SIGTRAP removed from gumexceptor handled_signals")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
