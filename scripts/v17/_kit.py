#!/usr/bin/env python3
"""Shared runtime for the v17 one-script-per-checklist-item patchers.

Every script under scripts/v17/ declares a list of legacy atomic patchers that
implement one row of the six-class audit table.  This module runs them with a
single CLI shape:

    python3 scripts/v17/<item>.py <frida-tree>            # apply
    python3 scripts/v17/<item>.py <frida-tree> --check    # verify
    python3 scripts/v17/<item>.py <frida-tree> --dry-run  # show planned steps

Nothing is deleted: the original atomic patchers live in scripts/legacy/.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
LEGACY = REPO / "scripts" / "legacy"


def _state_path() -> Path | None:
    raw = os.environ.get("V17_EXEC_STATE")
    return Path(raw) if raw else None


def _load_done(path: Path) -> set[str]:
    try:
        return set(json.loads(path.read_text(encoding="utf-8")).get("done", []))
    except (OSError, ValueError):
        return set()


def _save_done(path: Path, done: set[str]) -> None:
    path.write_text(json.dumps({"done": sorted(done)}), encoding="utf-8")


def run_step(step, tree: str, check: bool = False, dry_run: bool = False) -> int:
    if isinstance(step, str):
        step = {"name": step, "args": ["{tree}"]}
    name = step["name"]
    path = LEGACY / name
    if not path.exists():
        print(f"[v17] MISSING legacy step: {name}", file=sys.stderr)
        return 2
    repo = str(REPO)
    placeholders = {
        "{tree}": tree,
        "{repo}": repo,
        "{server}": f"{repo}/out/scllqk-server",
        "{agent}": f"{repo}/out/scllqk-agent.so",
        "{gadget}": f"{repo}/out/scllqk-gadget.so",
        "{identity}": f"{repo}/build-identity.json",
        "{dist}": f"{repo}/dist",
    }
    args = []
    for a in step.get("args", ["{tree}"]):
        for k, v in placeholders.items():
            a = a.replace(k, v)
        args.append(a)
    if name.endswith(".sh"):
        cmd = ["bash", str(path)] + args
    else:
        cmd = [sys.executable, str(path)] + args
        if check and step.get("check", True):
            cmd.append("--check")
    key = f"{name}|{'|'.join(str(a) for a in args)}"
    state = _state_path()
    done = _load_done(state) if state and not check and not dry_run else set()
    if key in done:
        print(f"[v17] SKIP duplicate: {name} {' '.join(args)}", flush=True)
        return 0
    if dry_run:
        print("[dry-run] " + " ".join(cmd))
        return 0
    print("[v17] " + " ".join(cmd), flush=True)
    p = subprocess.run(cmd, cwd=str(REPO))
    if p.returncode == 0 and state:
        done.add(key)
        _save_done(state, done)
    return p.returncode


def main(steps: list, description: str, reason: str = "") -> int:
    ap = argparse.ArgumentParser(description=description)
    ap.add_argument("tree", help="frida-mod source tree")
    ap.add_argument("--check", action="store_true", help="run --check on python steps")
    ap.add_argument("--dry-run", action="store_true", help="print steps, do not execute")
    ap.add_argument("--phase", default="all", choices=["all", "pre", "gum", "java", "post"],
                    help="only run steps belonging to this build phase")
    args = ap.parse_args()

    print(f"[v17] {description}")
    if not steps:
        print(f"[v17] no compile-side step: {reason}")
        print("[v17] OK (ownership only; enforcement lives in KPM/behavior layer)")
        return 0
    rc = 0
    for step in steps:
        if isinstance(step, str):
            step = {"name": step, "args": ["{tree}"]}
        phases = step.get("phases") or [step.get("phase", "pre")]
        if args.phase != "all" and args.phase not in phases:
            continue
        r = run_step(step, args.tree, check=args.check, dry_run=args.dry_run)
        if r != 0:
            print(f"[v17] FAILED step: {step} (rc={r})", file=sys.stderr)
            rc = r
            break
    if rc == 0:
        print("[v17] OK")
    return rc


def run_steps(steps: list[str], tree: str, check: bool = False) -> int:
    rc = 0
    for step in steps:
        r = run_step(step, tree, check=check)
        if r != 0:
            return r
    return rc
