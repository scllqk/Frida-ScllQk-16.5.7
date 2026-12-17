#!/usr/bin/env python3
"""⑤ 网络字符串 / 静态 frida·gum 保留类

One v17 checklist item -> one script.  The atomic patchers are preserved
verbatim under scripts/legacy/; this script is the single owner of this row.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _kit import main

STEPS = []
REASON = 'wire/API/CModule 契约串，设计性保留'

if __name__ == "__main__":
    raise SystemExit(main(STEPS, '⑤ 网络字符串 / 静态 frida·gum 保留类', REASON))
