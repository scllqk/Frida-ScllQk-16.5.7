#!/usr/bin/env python3
"""v17 build orchestrator: one checklist item -> one script.

Usage:
    python3 scripts/v17/build_all.py [SEED] [--skip-gadget] [--dry-run]

Phases mirror the existing local-build.sh:
  pre  : source-tree patches (before first compile)
  gum  : libffi memfd patch (after native build)
  java : Java/ART patches (after first full link), then relink
  post : product string cleanup, sepolicy, dist collection
"""
from __future__ import annotations

import argparse
import json
import os
import shlex
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
LEGACY = REPO / "scripts" / "legacy"
V17 = HERE

PRE = [
    "05-01-transport-identity.py",
    "01-04-dlsym-sigaction.py",  # 58-libc-text-shadow.py is phase=pre here
    "01-02-sigaction-query.py", "01-03-raw-syscall-rtsigaction.py",
    "01-05-sigtrap-delivery.py", "02-01-agent-memfd-name.py",
    "02-04-named-wx.py", "02-05-java-bridge-exec-pages.py",
    "02-07-memfd-fd-leak.py", "02-08-linker-enum.py",
    "03-01-thread-name.py", "03-02-peercred.py", "03-03-proc-net-tcp.py",
    "04-05-got-plt.py",
]
GUM = ["02-05-java-bridge-exec-pages.py"]
JAVA = [
    "01-02-sigaction-query.py", "01-04-dlsym-sigaction.py",
    "02-01-agent-memfd-name.py", "02-04-named-wx.py",
    "02-05-java-bridge-exec-pages.py", "03-02-peercred.py",
    "03-06-thread-pc-stack.py", "04-01-text-integrity.py",
    "04-02-sigchain-text.py", "04-03-oat-pages.py",
    "04-04-native-hook-write.py", "04-06-artmethod.py",
]
POST = [
    "02-09-runtime-strings.py", "05-04-frida-rpc.py", "05-05-dbus-auth.py",
    "06-01-gum-prefixes.py", "06-02-frida-prefix.py", "06-03-jdwp-dbg.py",
    "06-04-gdbus-gmain.py", "06-05-known-plain.py", "06-06-wire-kept.py",
]


def run(cmd: list[str], dry: bool) -> int:
    if dry:
        print("[dry-run] " + " ".join(shlex.quote(c) for c in cmd))
        return 0
    print("[build] " + " ".join(shlex.quote(c) for c in cmd), flush=True)
    return subprocess.run(cmd, cwd=str(REPO)).returncode


def run_v17(name: str, phase: str, tree: str, dry: bool) -> int:
    return run([sys.executable, str(V17 / name), tree, "--phase", phase], dry)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("seed", nargs="?", default="2456574419")
    ap.add_argument("--skip-gadget", action="store_true")
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()
    tree = str(REPO / "src" / "frida-mod")
    dry = args.dry_run

    # One global execution registry across all phase scripts: every legacy
    # patcher runs at most once per build, even if several checklist rows
    # reference it.  Non-idempotent patchers (10-source-mod.py etc.) need this.
    state_path = REPO / "build-v17-executed.json"
    os.environ["V17_EXEC_STATE"] = str(state_path)
    state_path.write_text(json.dumps({"done": []}), encoding="utf-8")

    steps = []
    steps.append(("legacy", ["bash", str(LEGACY / "00-fetch-source.sh")]))
    # identity must be generated with the requested seed, before any source mod.
    ident_cmd = [sys.executable, str(LEGACY / "36-identity-config.py"),
                 "--out", str(REPO / "build-identity.json")]
    if args.seed:
        ident_cmd += ["--seed", str(args.seed)]
    steps.append(("legacy", ident_cmd))
    for n in PRE:
        steps.append(("v17", (n, "pre")))
    steps.append(("legacy", ["bash", str(LEGACY / "53-build-zymbiote.sh")]))
    steps.append(("legacy", ["bash", str(LEGACY / "20-build-native.sh"), "android-arm64"]))
    for n in GUM:
        steps.append(("v17", (n, "gum")))
    steps.append(("legacy", ["bash", str(LEGACY / "90-build-make.sh")]))
    for n in JAVA:
        steps.append(("v17", (n, "java")))
    steps.append(("legacy", ["bash", str(LEGACY / "90-build-make.sh")]))
    steps.append(("legacy", [sys.executable, str(LEGACY / "37-gen-sepolicy.py"),
                             "--identity", str(REPO / "build-identity.json"), "--out", str(REPO / "dist")]))
    for n in POST:
        steps.append(("v17", (n, "post")))
    # 47 rebuilds src/frida-mod from scratch and overwrites out/scllqk-server
    # with a second-build server missing 57/58/59 source patches.  Collect the
    # fully patched first-build server here, before 47 runs.
    steps.append(("legacy", ["bash", "-c",
        "mkdir -p dist && cp out/scllqk-server dist/scllqk-server && "
        "cp build-identity.json dist/build-identity.json"]))
    if not args.skip_gadget:
        steps.append(("legacy", ["bash", str(LEGACY / "47-build-gadget-extra.sh"),
                                 "android-arm64", "build-identity.json"]))
    steps.append(("legacy", ["bash", str(LEGACY / "91-postbuild-full.sh"), "build-identity.json"]))

    for kind, payload in steps:
        if kind == "legacy":
            rc = run(payload, dry)
        else:
            rc = run_v17(payload[0], payload[1], tree, dry)
        if rc != 0:
            print(f"[build] FAILED rc={rc}", file=sys.stderr)
            return rc
    print("[build] OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
