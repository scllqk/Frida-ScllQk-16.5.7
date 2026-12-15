#!/usr/bin/env python3
"""Shadow inline hooks at Gum interceptor commit time.

58's install-time scan only covers hooks already present when the agent
starts, and 50's JS wrapper only exists after frida-java-bridge is loaded.
A pure-native script calling Interceptor.attach(getpid) writes .text through
mprotect+memcpy, so neither path creates a wxshadow page and an external
/proc/<pid>/mem read sees the patched 8 bytes.

Patch guminterceptor.c so that gum_interceptor_transaction_end() rebuilds the
shadow for every page it just committed.  The C helper from 58
(agent_libc_text_shadow_refresh_page) releases any old shadow on that page
first, so same-page hooks remain hidden and no double-PATCH occurs.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

MARK = "/* scllqk-interceptor-commit-shadow */"
DECL = """#ifdef __linux__
/* scllqk-interceptor-commit-shadow */
extern void agent_libc_text_shadow_refresh_page (unsigned long page)
    __attribute__ ((weak));
#endif

"""
DECL_ANCHOR = '#include "guminterceptor.h"\n'

CALL_ANCHOR = """      for (cur = addresses; cur != NULL; cur = cur->next)
      {
        gpointer target_page = cur->data;

        gum_clear_cache (target_page, page_size);
      }
"""
CALL_REPL = CALL_ANCHOR + """#ifdef __linux__
      if (agent_libc_text_shadow_refresh_page != NULL)
      {
        for (cur = addresses; cur != NULL; cur = cur->next)
          agent_libc_text_shadow_refresh_page (GPOINTER_TO_SIZE (cur->data));
      }
#endif
"""


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("tree", type=Path)
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()

    p = (args.tree.resolve() / "subprojects" / "frida-gum" / "gum" /
         "guminterceptor.c")
    if not p.is_file():
        sys.exit(f"guminterceptor.c not found: {p}")
    src = p.read_text(encoding="utf-8")

    if args.check:
        ok = (MARK in src and
              "agent_libc_text_shadow_refresh_page (GPOINTER_TO_SIZE" in src and
              "__attribute__ ((weak))" in src)
        print(f"  [{'applied' if ok else 'missing'}] interceptor commit shadow")
        return 0 if ok else 1

    if MARK not in src:
        if src.count(DECL_ANCHOR) != 1:
            sys.exit("guminterceptor.c include anchor not unique")
        src = src.replace(DECL_ANCHOR, DECL_ANCHOR + DECL, 1)
        if src.count(CALL_ANCHOR) != 1:
            sys.exit("guminterceptor.c commit anchor not unique")
        src = src.replace(CALL_ANCHOR, CALL_REPL, 1)
        p.write_text(src, encoding="utf-8")
        print("[ok] interceptor commit shadow")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
