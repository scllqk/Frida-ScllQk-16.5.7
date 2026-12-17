#!/usr/bin/env python3
"""③ 进程 FD / /proc/net/tcp·tcp6

One v17 checklist item -> one script.  The atomic patchers are preserved
verbatim under scripts/legacy/; this script is the single owner of this row.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _kit import main

STEPS = [{'name': '10-source-mod.py', 'args': ['{tree}', '--identity', '{identity}'], 'phase': 'pre'}]
REASON = '端口改到非 27042；读取 EACCES 由沙箱保证'

if __name__ == "__main__":
    raise SystemExit(main(STEPS, '③ 进程 FD / /proc/net/tcp·tcp6', REASON))
