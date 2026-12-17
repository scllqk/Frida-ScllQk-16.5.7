#!/usr/bin/env python3
"""② 内存映射 / smaps 统计字段差分

One v17 checklist item -> one script.  The atomic patchers are preserved
verbatim under scripts/legacy/; this script is the single owner of this row.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _kit import main

STEPS = []
REASON = '注入态落在干净自然漂移内；KPM/行为层'

if __name__ == "__main__":
    raise SystemExit(main(STEPS, '② 内存映射 / smaps 统计字段差分', REASON))
