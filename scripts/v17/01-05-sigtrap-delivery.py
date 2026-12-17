#!/usr/bin/env python3
"""① 信号层 / SIGTRAP 实际投递

One v17 checklist item -> one script.  The atomic patchers are preserved
verbatim under scripts/legacy/; this script is the single owner of this row.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _kit import main

STEPS = [{'name': '56-sigtrap-passthrough.py', 'args': ['{tree}'], 'phase': 'pre'}]
REASON = ''

if __name__ == "__main__":
    raise SystemExit(main(STEPS, '① 信号层 / SIGTRAP 实际投递', REASON))
