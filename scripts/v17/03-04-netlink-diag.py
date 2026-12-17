#!/usr/bin/env python3
"""③ 进程 FD / netlink sock_diag

One v17 checklist item -> one script.  The atomic patchers are preserved
verbatim under scripts/legacy/; this script is the single owner of this row.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _kit import main

STEPS = []
REASON = 'seccomp 沙箱返回 EPERM；无编译侧补丁'

if __name__ == "__main__":
    raise SystemExit(main(STEPS, '③ 进程 FD / netlink sock_diag', REASON))
