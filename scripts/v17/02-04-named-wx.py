#!/usr/bin/env python3
"""② 内存映射 / 具名 W+X

One v17 checklist item -> one script.  The atomic patchers are preserved
verbatim under scripts/legacy/; this script is the single owner of this row.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _kit import main

STEPS = [{'name': '63-patch-code-restore-rx.py', 'args': ['{tree}'], 'phase': 'pre'}, {'name': '65-interceptor-restore-rx.py', 'args': ['{tree}'], 'phase': 'pre'}, {'name': '61-softened-code-pages-restore.py', 'args': ['{tree}'], 'phase': 'pre'}, {'name': '66-memfd-interceptor-thunks.py', 'args': ['{tree}'], 'phase': 'pre'}, {'name': '67-memfd-name-jit-cache.py', 'args': ['{tree}'], 'phase': 'pre'}]
REASON = ''

if __name__ == "__main__":
    raise SystemExit(main(STEPS, '② 内存映射 / 具名 W+X', REASON))
