#!/usr/bin/env python3
"""⑤ 网络字符串 / /proc/net/tcp

One v17 checklist item -> one script.  The atomic patchers are preserved
verbatim under scripts/legacy/; this script is the single owner of this row.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _kit import main

STEPS = []
REASON = '端口改到非 27042（10-source-mod.py 已在 05-01 执行，全局去重）'

if __name__ == "__main__":
    raise SystemExit(main(STEPS, '⑤ 网络字符串 / /proc/net/tcp', REASON))
