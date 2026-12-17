#!/usr/bin/env python3
"""Backport Frida 17.6.2's Zymbiote spawn path onto Frida 16.5.7.

This is intentionally a *small* first cut:
- Zymbiote hardware payload lives in app_process's last executable page.
- Only setArgV0 is hooked; no setcontext yet.
- The existing SystemServerAgent is kept for start/stop package.
- Attach and -P behavior are untouched.

The generated payload itself is produced by scripts/legacy/53-build-zymbiote.sh.
"""
import argparse
import re
import shutil
import sys
from pathlib import Path

ap = argparse.ArgumentParser()
ap.add_argument("tree", help="frida-mod source tree")
args = ap.parse_args()

TREE = Path(args.tree)
CORE = TREE / "subprojects" / "frida-core"
HELPERS = CORE / "src" / "linux" / "helpers"
HOST_SESSION = CORE / "src" / "linux" / "linux-host-session.vala"
CORE_MESON = CORE / "src" / "meson.build"

HERE = Path(__file__).resolve().parent
PAYLOAD_C = HERE / "zymbiote" / "zymbiote.c"
PAYLOAD_LDS = HERE / "zymbiote" / "zymbiote.lds"
ROBO = HERE / "zymbiote" / "robo_launcher.vala"

for p in (HOST_SESSION, CORE_MESON, PAYLOAD_C, PAYLOAD_LDS, ROBO):
    if not p.exists():
        sys.exit(f"[FAIL] missing {p}")

def replace_once(text: str, old: str, new: str, label: str) -> str:
    if old not in text:
        sys.exit(f"[FAIL] anchor not found: {label}")
    if text.count(old) != 1:
        sys.exit(f"[FAIL] anchor not unique ({text.count(old)}): {label}")
    print(f"  [ok] {label}")
    return text.replace(old, new, 1)

# 1. Copy the payload source and linker script into frida-core.
shutil.copy2(PAYLOAD_C, HELPERS / "zymbiote.c")
shutil.copy2(PAYLOAD_LDS, HELPERS / "zymbiote.lds")
print("  [ok] copied zymbiote.c / zymbiote.lds")

# 2. Replace the old ZygoteAgent-based RoboLauncher with the Zymbiote launcher.
source = HOST_SESSION.read_text(encoding="utf-8")
start_marker = "\tprivate class RoboLauncher : Object {"
start = source.find(start_marker)
if start == -1:
    sys.exit("[FAIL] cannot locate RoboLauncher block")

# The old RoboLauncher owns ZygoteAgent as a nested class.  SystemServerAgent
# is renamed by scripts/legacy/10-source-mod.py, so locate its declaration *after*
# ZygoteAgent by shape, not by its randomized name.
zygote_marker = "\tprivate class ZygoteAgent : InternalAgent {"
zygote_start = source.find(zygote_marker, start)
if zygote_start == -1:
    sys.exit("[FAIL] cannot locate ZygoteAgent block")

system_agent_re = re.search(r"\n\tprivate class [A-Za-z0-9_]+ : InternalAgent \{", source[zygote_start:])
if system_agent_re is None:
    sys.exit("[FAIL] cannot locate SystemServerAgent boundary")
end = zygote_start + system_agent_re.start() + 1

# scripts/legacy/10-source-mod.py randomizes the internal Promise<T> class name.
# Resolve it from the already-modified source before substituting our template.
promise_source = (CORE / "lib" / "base" / "promise.vala").read_text(encoding="utf-8")
m = re.search(r"public class ([A-Za-z0-9_]+)<T>", promise_source)
if m is None:
    sys.exit("[FAIL] cannot resolve randomized Promise class")
promise_name = m.group(1)
print(f"  [ok] internal Promise class = {promise_name}")
class_text = ROBO.read_text(encoding="utf-8").replace("__PROC_PROMISE__", promise_name)
source = source[:start] + class_text + source[end:]
print("  [ok] replaced RoboLauncher/ZygoteAgent with Zymbiote launcher")

# 3. Let resume() release the Zymbiote child instead of using helper.resume().
old_resume = """\t\tprotected override async void perform_resume (uint pid, Cancellable? cancellable) throws Error, IOError {
\t\t\tyield helper.resume (pid, cancellable);
\t\t}
"""
new_resume = """\t\tprotected override async void perform_resume (uint pid, Cancellable? cancellable) throws Error, IOError {
#if ANDROID
\t\t\tif (robo_launcher.try_resume (pid))
\t\t\t\treturn;
#endif

\t\t\tyield helper.resume (pid, cancellable);
\t\t}
"""
source = replace_once(source, old_resume, new_resume, "perform_resume -> Zymbiote ack")
HOST_SESSION.write_text(source, encoding="utf-8")

# 4. Add the prebuilt ARM64 payload to the Android resource bundle.
meson = CORE_MESON.read_text(encoding="utf-8")
old_input = """        input: [
          'linux' / 'frida-android.resources',
          'linux' / 'agent' / 'system-server.js',
        ],"""
new_input = """        input: [
          'linux' / 'frida-android.resources',
          'linux' / 'agent' / 'system-server.js',
          'linux' / 'helpers' / 'zymbiote-arm64.bin',
        ],"""
meson = replace_once(meson, old_input, new_input, "android_data input")

old_command = """          '@INPUT1@',
        ],"""
new_command = """          '@INPUT1@',
          '@INPUT2@',
        ],"""
meson = replace_once(meson, old_command, new_command, "android_data resource compiler input")
CORE_MESON.write_text(meson, encoding="utf-8")

print("== zymbiote backport source changes complete")
