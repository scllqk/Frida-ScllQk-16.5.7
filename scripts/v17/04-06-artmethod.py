#!/usr/bin/env python3
"""④ 代码完整性 / ArtMethod flags·entry·method_integrity

One v17 checklist item -> one script.  The atomic patchers are preserved
verbatim under scripts/legacy/; this script is the single owner of this row.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _kit import main

STEPS = [{'name': '34-patch-java-bridge.py', 'args': ['{tree}', '--identity', '{identity}'], 'phase': 'java'}, {'name': '54-restore-art-flags.py', 'args': ['{tree}'], 'phase': 'java'}, {'name': '52-patch-arm64-interceptor.py', 'args': ['{tree}'], 'phase': 'java'}, {'name': '51-wrap-system-server-launch-timeout.py', 'args': ['{tree}'], 'phase': 'java'}]
REASON = ''

if __name__ == "__main__":
    raise SystemExit(main(STEPS, '④ 代码完整性 / ArtMethod flags·entry·method_integrity', REASON))
