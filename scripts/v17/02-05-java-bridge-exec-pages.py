#!/usr/bin/env python3
"""② 内存映射 / Java 桥匿名可执行页

One v17 checklist item -> one script.  The atomic patchers are preserved
verbatim under scripts/legacy/; this script is the single owner of this row.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _kit import main

STEPS = [{'name': '53-backport-zymbiote.py', 'args': ['{tree}'], 'phase': 'pre'}, {'name': '79-exec-mprotect-memfd.py', 'args': ['{tree}'], 'phase': 'pre'}, {'name': '80-exec-mprotect-jsheap-scope.py', 'args': ['{tree}'], 'phase': 'pre'}, {'name': '81-libffi-exec-memfd.py', 'args': ['{tree}'], 'phase': 'pre'}, {'name': '74-libffi-memfd-wx.sh', 'args': ['{tree}'], 'check': False, 'phase': 'gum'}, {'name': '75-memfd-exec-page-allocator.py', 'args': ['{tree}'], 'phase': 'pre'}, {'name': '77-java-bridge-spawn-perform.py', 'args': ['{tree}'], 'phase': 'java'}, {'name': '78-interceptor-commit-shadow.py', 'args': ['{tree}'], 'phase': 'pre'}]
REASON = ''

if __name__ == "__main__":
    raise SystemExit(main(STEPS, '② 内存映射 / Java 桥匿名可执行页', REASON))
