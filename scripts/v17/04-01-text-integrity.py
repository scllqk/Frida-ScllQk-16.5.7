#!/usr/bin/env python3
"""④ 代码完整性 / libc·libdl·libart·libandroid_runtime .text

One v17 checklist item -> one script.  The atomic patchers are preserved
verbatim under scripts/legacy/; this script is the single owner of this row.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _kit import main

STEPS = [{'name': '50-text-shadow-java-bridge.py', 'args': ['{tree}'], 'phase': 'java'}, {'name': '58-libc-text-shadow.py', 'args': ['{tree}'], 'phase': 'pre'}, {'name': '78-interceptor-commit-shadow.py', 'args': ['{tree}'], 'phase': 'pre'}]
REASON = ''

if __name__ == "__main__":
    raise SystemExit(main(STEPS, '④ 代码完整性 / libc·libdl·libart·libandroid_runtime .text', REASON))
