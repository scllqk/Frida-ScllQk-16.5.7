#!/usr/bin/env python3
"""② 内存映射 / linker 枚举

One v17 checklist item -> one script.  The atomic patchers are preserved
verbatim under scripts/legacy/; this script is the single owner of this row.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _kit import main

STEPS = [{'name': '59-linker-unlink.py', 'args': ['{tree}'], 'phase': 'pre'}]
REASON = ''

if __name__ == "__main__":
    raise SystemExit(main(STEPS, '② 内存映射 / linker 枚举', REASON))
