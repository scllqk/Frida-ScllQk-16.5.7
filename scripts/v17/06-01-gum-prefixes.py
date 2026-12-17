#!/usr/bin/env python3
"""⑥ 字符串产物 / GUM_·subprojects·gumv8

One v17 checklist item -> one script.  The atomic patchers are preserved
verbatim under scripts/legacy/; this script is the single owner of this row.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _kit import main

STEPS = [{'name': '39-patch-enum-nicks.py', 'args': ['{server}', '{agent}', '--identity', '{identity}'], 'phase': 'post'}, {'name': '41-patch-source-paths.py', 'args': ['{server}', '{agent}', '--identity', '{identity}'], 'phase': 'post'}, {'name': '48-patch-gtypes-server.py', 'args': ['{server}', '{agent}', '--identity', '{identity}', '--map', '{dist}/gtypes-server.json', '--batch', 'p4'], 'phase': 'post'}]
REASON = ''

if __name__ == "__main__":
    raise SystemExit(main(STEPS, '⑥ 字符串产物 / GUM_·subprojects·gumv8', REASON))
