#!/usr/bin/env python3
"""⑥ 字符串产物 / /frida/ 保留类

One v17 checklist item -> one script.  The atomic patchers are preserved
verbatim under scripts/legacy/; this script is the single owner of this row.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _kit import main

STEPS = []
REASON = 'TCC CModule 需要的编译路径，设计性保留'

if __name__ == "__main__":
    raise SystemExit(main(STEPS, '⑥ 字符串产物 / /frida/ 保留类', REASON))
