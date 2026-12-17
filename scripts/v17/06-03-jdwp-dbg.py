#!/usr/bin/env python3
"""⑥ 字符串产物 / art::Dbg·JdwpAdbState

One v17 checklist item -> one script.  The atomic patchers are preserved
verbatim under scripts/legacy/; this script is the single owner of this row.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _kit import main

STEPS = [{'name': '34b-drop-libart-hooks.py', 'args': ['{tree}'], 'phase': 'java'}]
REASON = ''

if __name__ == "__main__":
    raise SystemExit(main(STEPS, '⑥ 字符串产物 / art::Dbg·JdwpAdbState', REASON))
