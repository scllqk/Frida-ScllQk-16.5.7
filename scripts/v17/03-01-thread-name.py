#!/usr/bin/env python3
"""③ 进程 FD / 线程名

One v17 checklist item -> one script.  The atomic patchers are preserved
verbatim under scripts/legacy/; this script is the single owner of this row.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _kit import main

STEPS = [{'name': '10-source-mod.py', 'args': ['{tree}', '--identity', '{identity}'], 'phase': 'pre'}, {'name': '38-relabel-internal.py', 'args': ['{tree}', '--identity', '{identity}'], 'phase': 'pre'}, {'name': '39-patch-enum-nicks.py', 'args': ['{tree}'], 'phase': 'post'}]
REASON = ''

if __name__ == "__main__":
    raise SystemExit(main(STEPS, '③ 进程 FD / 线程名', REASON))
