#!/usr/bin/env python3
"""Gadget-only 行为层补丁（第二轮，只作用于 gadget 构建）。

移植自 scllqk/zygisk-gadget-scllqk 的 gadget/patches：

  B1-B3（frida-gum/0003-exceptor-signals-and-no-inline-hook.patch）
    - handled_signals 去掉 SIGABRT、加上 SIGUSR1
    - attach/detach 不再 hook libc 的 signal()/sigaction()
    目的：不接管 abort，也不暴露"有人改写了 signal 表"这个特征。

  D1（frida-core/0005-exit-monitor.patch）
    - exit-monitor 不再 hook libc 的 exit/_exit/abort，只保留 Windows ExitProcess
    目的：少三处 libc 代码改写（该补丁在参考仓里标注为"推断项，未 A/B 证实"，
          因此只进 gadget，不进 server）。

这两项都改运行时行为，所以单独成批：只在 gadget 的第二次构建里跑，
server/agent 仍走不带它们的第一次构建。

用法: python3 scripts/legacy/45-gadget-extra-source.py src/frida-mod [--check]
"""
from __future__ import annotations

import argparse
import pathlib
import sys

EXCEPTOR = "subprojects/frida-gum/gum/backend-posix/gumexceptor-posix.c"
EXIT_MONITOR = "subprojects/frida-core/lib/payload/exit-monitor.vala"

SIGNALS_OLD = """  const gint handled_signals[] = {
    SIGABRT,
    SIGSEGV,
    SIGBUS,
    SIGILL,
    SIGFPE,
    SIGTRAP,
    SIGSYS,
  };"""

SIGNALS_NEW = """  const gint handled_signals[] = {
    SIGILL,
    SIGTRAP,
    SIGBUS,
    SIGFPE,
    SIGUSR1,
    SIGSEGV,
    SIGSYS,
  };"""

HOOK_OLD = """  gum_interceptor_begin_transaction (interceptor);

  gum_interceptor_replace (interceptor, gum_original_signal,
      gum_exceptor_backend_replacement_signal, self, NULL);
  gum_interceptor_replace (interceptor, gum_original_sigaction,
      gum_exceptor_backend_replacement_sigaction, self, NULL);

  gum_interceptor_end_transaction (interceptor);
"""

HOOK_NEW = """  gum_interceptor_begin_transaction (interceptor);

  gum_interceptor_end_transaction (interceptor);
"""

REVERT_OLD = """  gum_interceptor_begin_transaction (interceptor);

  gum_interceptor_revert (interceptor, gum_original_signal);
  gum_interceptor_revert (interceptor, gum_original_sigaction);

  gum_interceptor_end_transaction (interceptor);

"""

REVERT_NEW = ""

EXIT_OLD = """\t\tconstruct {
\t\t\tvar interceptor = Gum.Interceptor.obtain ();

\t\t\tunowned Gum.InvocationListener listener = this;

#if WINDOWS
\t\t\tinterceptor.attach ((void *) Gum.Module.find_export_by_name ("kernel32.dll", "ExitProcess"), listener);
#else
\t\t\tunowned string libc = Gum.Process.query_libc_name ();
\t\t\tconst string[] apis = {
\t\t\t\t"exit",
\t\t\t\t"_exit",
\t\t\t\t"abort",
\t\t\t};
\t\t\tforeach (var symbol in apis) {
\t\t\t\tinterceptor.attach ((void *) Gum.Module.find_export_by_name (libc, symbol), listener);
\t\t\t}
#endif
\t\t}"""

EXIT_NEW = """\t\tconstruct {
#if WINDOWS
\t\t\tvar interceptor = Gum.Interceptor.obtain ();
\t\t\tunowned Gum.InvocationListener listener = this;
\t\t\tinterceptor.attach ((void *) Gum.Module.find_export_by_name ("kernel32.dll", "ExitProcess"), listener);
#endif
\t\t}"""

EDITS = [
    (EXCEPTOR, SIGNALS_OLD, SIGNALS_NEW, "exceptor: 信号表 SIGABRT→SIGUSR1",
     "SIGUSR1,"),
    (EXCEPTOR, HOOK_OLD, HOOK_NEW, "exceptor: 不再 hook signal/sigaction",
     None),  # 判据见下：旧钩子符号消失
    (EXCEPTOR, REVERT_OLD, REVERT_NEW, "exceptor: detach 不再 revert signal 钩子",
     None),
    (EXIT_MONITOR, EXIT_OLD, EXIT_NEW, "exit-monitor: 不再 hook exit/_exit/abort",
     "#if WINDOWS"),
]

# 空替换项不能靠"新串存在"判断，用旧特征消失作为已应用判据
ABSENT_MARKERS = {
    "exceptor: 不再 hook signal/sigaction": "gum_interceptor_replace (interceptor, gum_original_signal",
    "exceptor: detach 不再 revert signal 钩子": "gum_interceptor_revert (interceptor, gum_original_signal)",
}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("root", type=pathlib.Path)
    ap.add_argument("--check", action="store_true", help="只检查是否已应用")
    args = ap.parse_args()

    failed = False
    for rel, old, new, label, marker in EDITS:
        path = args.root / rel
        text = path.read_text(encoding="utf-8")
        todo = text.count(old)
        if marker is not None:
            done = marker in text and todo == 0
        else:
            absent = ABSENT_MARKERS[label]
            done = absent not in text and todo == 0

        if args.check:
            state = "已应用" if done else ("未应用" if (todo == 1 or not done) else "异常")
            print(f"  [{state}] {label}  (old={todo})")
            failed |= not done
            continue

        if done:
            print(f"  [skip] {label} —— 已应用")
            continue
        if todo != 1:
            print(f"✗ {rel}: {label} 期望 1 处锚点，实际 {todo} 处", file=sys.stderr)
            failed = True
            continue
        path.write_text(text.replace(old, new, 1), encoding="utf-8")
        print(f"  [ok] {label}")

    if failed:
        print("✗ gadget 行为层补丁未达成预期状态", file=sys.stderr)
        return 1
    print("gadget 行为层补丁完成（B1-B3 + D1）")
    return 0


if __name__ == "__main__":
    sys.exit(main())
