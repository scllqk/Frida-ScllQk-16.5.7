#!/usr/bin/env python3
"""⑤ 网络字符串 / netlink sock_diag

One v17 checklist item -> one script.  The atomic patchers are preserved
verbatim under scripts/legacy/; this script is the single owner of this row.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _kit import main

STEPS = []
REASON = '沙箱 EPERM；无编译侧补丁'

if __name__ == "__main__":
    raise SystemExit(main(STEPS, '⑤ 网络字符串 / netlink sock_diag', REASON))
