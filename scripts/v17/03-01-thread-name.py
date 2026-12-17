#!/usr/bin/env python3
"""③ 进程 FD / 线程名

One v17 checklist item -> one script.  The atomic patchers are preserved
verbatim under scripts/legacy/; this script is the single owner of this row.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _kit import main

STEPS = [{'name': '38-relabel-internal.py', 'args': ['{tree}', '--identity', '{identity}'], 'phase': 'pre'}, {'name': '39-patch-enum-nicks.py', 'args': ['{server}', '{agent}', '--identity', '{identity}'], 'phase': 'post'}]
REASON = '10-source-mod.py 在 05-01 已执行（非幂等，不重复）'

if __name__ == "__main__":
    raise SystemExit(main(STEPS, '③ 进程 FD / 线程名', REASON))
