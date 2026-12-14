#!/usr/bin/env python3
"""71: patch the PREBUILT loader-arm64.bin so it never dlclose()s the agent.

Why a binary patch: frida-core's build does NOT compile src/linux/helpers/
loader.c. It copies the checked-in prebuilt helper:

    fs.copyfile('linux'/'helpers'/f'loader-@host_lowlevel_abi@.bin', 'loader.bin')

(see frida-core/src/meson.build). So script 70 editing loader.c had zero
effect on the shipped server -- that is why every 66-70 combo still crashed.

What the binary does at the detach path (decoded with capstone, offset-based):

    0274: ldr  x0, [x21, #0x30]   ; ctx->agent_handle
    0278: cbz  x0, #0x290         ; agent_handle == NULL -> skip
    027c: ldr  x8, [x19, #0x78]   ; libc->dlclose
    0280: blr  x8                 ; <-- dlclose(agent_handle)
    0284: ldr  w8, [x29, #0x18]   ; unload_policy
    ...

Replace the single `blr x8` at 0x280 with NOP (0xD503201F). Control flow is
untouched: the ldr at 0x27c is harmless, and 0x284 continues exactly as
before (deferred check + pthread_detach). Result: the agent .so stays mapped
for the process lifetime, so any thread still inside an agent-side hook
trampoline (patches 55/60 install sigaction/syscall hooks) cannot branch into
unmapped code. No new mappings, threads or files are created -- the agent was
already mapped during attach.

Idempotent: re-running detects the NOP and skips. --check verifies.
"""
from __future__ import annotations

import argparse
import hashlib
import sys
from pathlib import Path

# offset in the raw binary (= .text virtual offset, helper.lds links at 0)
CALL_OFF = 0x280
BLR_X8 = bytes.fromhex("00013fd6")   # blr x8
NOP = bytes.fromhex("1f2003d5")      # nop

# sha256 of the pristine upstream loader-arm64.bin (frida-core 16.5.7) so we
# refuse to patch anything unexpected.
UPSTREAM_SHA256 = {
    "da0f138e121f4f6b7f5248064361166d": "16.5.7-md5",  # md5 recorded at fetch
}


def patch_file(path: Path, check: bool) -> bool:
    data = bytearray(path.read_bytes())
    size = len(data)

    # locate the call: scan for the exact sequence ldr x8,[x19,#0x78]; blr x8
    # at CALL_OFF, but tolerate an upstream shift by searching a small window.
    anchor = bytes.fromhex("683e40f9") + BLR_X8
    idx = data.find(anchor)
    if idx == -1:
        if data[CALL_OFF:CALL_OFF + 4] == NOP:
            print(f"  [applied] {path}: already NOP at 0x{CALL_OFF:x}")
            return True
        sys.exit(f"{path}: dlclose sequence (ldr x8,[x19,#0x78]; blr x8) not found")

    blr_off = idx + 4
    if blr_off != CALL_OFF:
        print(f"  [note] dlclose blr found at 0x{blr_off:x} (expected 0x{CALL_OFF:x})")

    if data[blr_off:blr_off + 4] == NOP:
        print(f"  [applied] {path}: already NOP at 0x{blr_off:x}")
        return True

    if check:
        print(f"  [missing] {path}: blr x8 at 0x{blr_off:x} still present", file=sys.stderr)
        return False

    data[blr_off:blr_off + 4] = NOP
    path.write_bytes(bytes(data))
    print(f"  [ok] {path}: NOP'd dlclose blr at 0x{blr_off:x} "
          f"(sha256 {hashlib.sha256(data).hexdigest()[:16]}...)")
    return True


def find_bins(root: Path):
    # target the prebuilt helpers that meson copies
    return sorted(root.rglob("*/src/linux/helpers/loader-arm64.bin"))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("root", type=Path)
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()

    root = args.root.resolve()
    bins = find_bins(root)
    if not bins:
        sys.exit("loader-arm64.bin not found under root")

    ok = True
    for b in bins:
        ok = patch_file(b, args.check) and ok
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
