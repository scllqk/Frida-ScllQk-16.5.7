#!/usr/bin/env python3
"""⑤ 网络字符串 / 默认端口·进程名

One v17 checklist item -> one script.  The atomic patchers are preserved
verbatim under scripts/legacy/; this script is the single owner of this row.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _kit import main

STEPS = [{'name': '10-source-mod.py', 'args': ['{tree}', '--identity', '{identity}'], 'phase': 'pre'}, {'name': '17-skip-selinux-write.py', 'args': ['{tree}'], 'phase': 'pre'}, {'name': '15-rename-meson-refs.py', 'args': ['{tree}'], 'phase': 'pre'}]
REASON = 'identity 由 orchestrator 按 seed 生成；本项只执行源码层改名'

if __name__ == "__main__":
    raise SystemExit(main(STEPS, '⑤ 网络字符串 / 默认端口·进程名', REASON))
