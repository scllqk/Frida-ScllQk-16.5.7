#!/usr/bin/env python3
"""④ 代码完整性 / .oat 代码页

One v17 checklist item -> one script.  The atomic patchers are preserved
verbatim under scripts/legacy/; this script is the single owner of this row.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _kit import main

STEPS = [{'name': '34b-drop-libart-hooks.py', 'args': ['{tree}'], 'phase': 'java'}, {'name': '35-stealth-java-bridge-rename.py', 'args': ['{tree}'], 'phase': 'java'}]
REASON = ''

if __name__ == "__main__":
    raise SystemExit(main(STEPS, '④ 代码完整性 / .oat 代码页', REASON))
