#!/usr/bin/env python3
"""② 内存映射 / agent memfd ELF 与名称

One v17 checklist item -> one script.  The atomic patchers are preserved
verbatim under scripts/legacy/; this script is the single owner of this row.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _kit import main

STEPS = [{'name': '62-memfd-code-pages.py', 'args': ['{tree}'], 'phase': 'pre'}, {'name': '64-memfd-deflector-thunk.py', 'args': ['{tree}'], 'phase': 'pre'}, {'name': '66-memfd-interceptor-thunks.py', 'args': ['{tree}'], 'phase': 'pre'}, {'name': '67-memfd-name-jit-cache.py', 'args': ['{tree}'], 'phase': 'pre'}, {'name': '73-quiescent-api.py', 'args': ['{tree}'], 'phase': 'pre'}, {'name': '75-bootstrap-memfd-wx.py', 'args': ['{tree}', '--identity', '{identity}'], 'phase': 'pre'}, {'name': '76-bootstrap-wx-split.py', 'args': ['{tree}', '--identity', '{identity}'], 'phase': 'pre'}]
REASON = ''

if __name__ == "__main__":
    raise SystemExit(main(STEPS, '② 内存映射 / agent memfd ELF 与名称', REASON))
