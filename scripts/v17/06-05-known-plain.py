#!/usr/bin/env python3
"""⑥ 字符串产物 / frida:rpc·frida-agent·gum-js-loop

One v17 checklist item -> one script.  The atomic patchers are preserved
verbatim under scripts/legacy/; this script is the single owner of this row.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _kit import main

STEPS = [{'name': '30-postbuild-patch.sh', 'args': ['--identity', '{identity}'], 'check': False, 'phase': 'post'}, {'name': '49-patch-misc-strings.py', 'args': ['{server}', '{agent}', '--identity', '{identity}', '--map', '{dist}/gtypes-p6.json'], 'phase': 'post'}]
REASON = ''

if __name__ == "__main__":
    raise SystemExit(main(STEPS, '⑥ 字符串产物 / frida:rpc·frida-agent·gum-js-loop', REASON))
