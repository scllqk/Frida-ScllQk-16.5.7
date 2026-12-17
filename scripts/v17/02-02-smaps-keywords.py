#!/usr/bin/env python3
"""② 内存映射 / smaps 关键字 frida·gum

One v17 checklist item -> one script.  The atomic patchers are preserved
verbatim under scripts/legacy/; this script is the single owner of this row.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _kit import main

STEPS = []
REASON = 'proccloak 的 maps/smaps 输出层过滤'

if __name__ == "__main__":
    raise SystemExit(main(STEPS, '② 内存映射 / smaps 关键字 frida·gum', REASON))
