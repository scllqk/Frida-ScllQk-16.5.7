#!/usr/bin/env python3
"""③ 进程 FD / 线程 PC·调用栈

One v17 checklist item -> one script.  The atomic patchers are preserved
verbatim under scripts/legacy/; this script is the single owner of this row.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _kit import main

STEPS = [{'name': '78-interceptor-commit-shadow.py', 'args': ['{tree}'], 'phase': 'pre'}]
REASON = '影子页由 wxshadow 提供'

if __name__ == "__main__":
    raise SystemExit(main(STEPS, '③ 进程 FD / 线程 PC·调用栈', REASON))
