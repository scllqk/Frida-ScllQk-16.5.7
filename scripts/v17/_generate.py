#!/usr/bin/env python3
"""Generate one script per v17 checklist item under scripts/v17/.

The generated scripts are thin, idempotent owners: each declares the legacy
atomic patchers that implement one row of the six-class audit table.
"""
from pathlib import Path

HERE = Path(__file__).resolve().parent
OUT = HERE

# (filename, description, steps, reason)
# step = "legacy.py" (tree positional, supports --check) or
#        {"name": ..., "args": [...], "check": False}
ROWS = [
("01-01-signal-status.py", "① 信号层 / SigCgt·SigBlk·TracerPid·Seccomp", [], "proccloak 的 /proc/status 视图；无编译侧补丁"),
("01-02-sigaction-query.py", "① 信号层 / sigaction 查询（正常解析路径）", ["55-signal-filter.py"], ""),
("01-03-raw-syscall-rtsigaction.py", "① 信号层 / 裸 syscall(134) rt_sigaction", ["55-signal-filter.py"], "KPM do_sigaction 层不启用；保留 libc 侧伪装"),
("01-04-dlsym-sigaction.py", "① 信号层 / dlsym(libc.so, sigaction) 直取", ["50-text-shadow-java-bridge.py", "58-libc-text-shadow.py"], ""),
("01-05-sigtrap-delivery.py", "① 信号层 / SIGTRAP 实际投递", ["56-sigtrap-passthrough.py"], ""),

("02-01-agent-memfd-name.py", "② 内存映射 / agent memfd ELF 与名称", ["62-memfd-code-pages.py", "64-memfd-deflector-thunk.py", "66-memfd-interceptor-thunks.py", "67-memfd-name-jit-cache.py", "73-quiescent-api.py", "75-bootstrap-memfd-wx.py", "76-bootstrap-wx-split.py"], ""),
("02-02-smaps-keywords.py", "② 内存映射 / smaps 关键字 frida·gum", [], "proccloak 的 maps/smaps 输出层过滤"),
("02-03-smaps-stats.py", "② 内存映射 / smaps 统计字段差分", [], "注入态落在干净自然漂移内；KPM/行为层"),
("02-04-named-wx.py", "② 内存映射 / 具名 W+X", ["63-patch-code-restore-rx.py", "65-interceptor-restore-rx.py", "61-softened-code-pages-restore.py", "66-memfd-interceptor-thunks.py", "67-memfd-name-jit-cache.py"], ""),
("02-05-java-bridge-exec-pages.py", "② 内存映射 / Java 桥匿名可执行页", ["53-backport-zymbiote.py", "79-exec-mprotect-memfd.py", "80-exec-mprotect-jsheap-scope.py", "81-libffi-exec-memfd.py", {"name": "74-libffi-memfd-wx.sh", "args": ["{tree}"], "check": False}, "75-memfd-exec-page-allocator.py", "77-java-bridge-spawn-perform.py", "78-interceptor-commit-shadow.py"], ""),
("02-06-mincore-holes.py", "② 内存映射 / mincore 地址空洞", [], "proccloak guard 改写；无持久空洞"),
("02-07-memfd-fd-leak.py", "② 内存映射 / memfd fd 泄漏", ["75-bootstrap-memfd-wx.py", "76-bootstrap-wx-split.py", "62-memfd-code-pages.py"], ""),
("02-08-linker-enum.py", "② 内存映射 / linker 枚举", ["59-linker-unlink.py"], ""),
("02-09-runtime-strings.py", "② 内存映射 / 运行时特征串扫描", [{"name": "30-postbuild-patch.sh", "args": ["--identity", "{identity}"], "check": False}, {"name": "49-patch-misc-strings.py", "args": ["{server}", "{agent}", "--identity", "{identity}", "--map", "{dist}/gtypes-p6.json"]}], ""),

("03-01-thread-name.py", "③ 进程 FD / 线程名", ["38-relabel-internal.py", {"name": "39-patch-enum-nicks.py", "args": ["{server}", "{agent}", "--identity", "{identity}"]}], "10-source-mod.py 在 05-01 已执行（非幂等，不重复）"),
("03-02-peercred.py", "③ 进程 FD / SO_PEERCRED", ["57-fd-peercred.py"], ""),
("03-03-proc-net-tcp.py", "③ 进程 FD / /proc/net/tcp·tcp6", [], "端口改到非 27042（10-source-mod.py 已在 05-01 执行）；读取 EACCES 由沙箱保证"),
("03-04-netlink-diag.py", "③ 进程 FD / netlink sock_diag", [], "seccomp 沙箱返回 EPERM；无编译侧补丁"),
("03-05-server-fds.py", "③ 进程 FD / server fd 0·1·2", [], "部署约定：fd0=/dev/null，fd1/2=日志"),
("03-06-thread-pc-stack.py", "③ 进程 FD / 线程 PC·调用栈", ["78-interceptor-commit-shadow.py"], "影子页由 wxshadow 提供"),

("04-01-text-integrity.py", "④ 代码完整性 / libc·libdl·libart·libandroid_runtime .text", ["50-text-shadow-java-bridge.py", "58-libc-text-shadow.py", "78-interceptor-commit-shadow.py"], ""),
("04-02-sigchain-text.py", "④ 代码完整性 / libsigchain .text 外部 PVM", ["50-text-shadow-java-bridge.py", "58-libc-text-shadow.py"], ""),
("04-03-oat-pages.py", "④ 代码完整性 / .oat 代码页", ["34b-drop-libart-hooks.py", "35-stealth-java-bridge-rename.py"], ""),
("04-04-native-hook-write.py", "④ 代码完整性 / 显式 native hook 后的写入", ["78-interceptor-commit-shadow.py", "58-libc-text-shadow.py"], ""),
("04-05-got-plt.py", "④ 代码完整性 / GOT·PLT 指向隐藏 agent", ["59-linker-unlink.py"], ""),
("04-06-artmethod.py", "④ 代码完整性 / ArtMethod flags·entry·method_integrity", ["34-patch-java-bridge.py", {"name": "54-restore-art-flags.py", "args": ["{tree}"]}, "52-patch-arm64-interceptor.py", "51-wrap-system-server-launch-timeout.py"], ""),

("05-01-transport-identity.py", "⑤ 网络字符串 / 默认端口·进程名", ["10-source-mod.py", "17-skip-selinux-write.py", "15-rename-meson-refs.py"], "identity 由 orchestrator 按 seed 生成；本项只执行源码层改名"),
("05-02-proc-net-tcp.py", "⑤ 网络字符串 / /proc/net/tcp", [], "端口改到非 27042（10-source-mod.py 已在 05-01 执行，全局去重）"),
("05-03-netlink.py", "⑤ 网络字符串 / netlink sock_diag", [], "沙箱 EPERM；无编译侧补丁"),
("05-04-frida-rpc.py", "⑤ 网络字符串 / 运行时 frida:rpc", [{"name": "30-postbuild-patch.sh", "args": ["--identity", "{identity}"], "check": False}, {"name": "49-patch-misc-strings.py", "args": ["{server}", "{agent}", "--identity", "{identity}", "--map", "{dist}/gtypes-p6.json"]}], ""),
("05-05-dbus-auth.py", "⑤ 网络字符串 / D-Bus AUTH EXTERNAL·NEGOTIATE", [{"name": "30-postbuild-patch.sh", "args": ["--identity", "{identity}"], "check": False}], ""),
("05-06-static-frida-strings.py", "⑤ 网络字符串 / 静态 frida·gum 保留类", [], "wire/API/CModule 契约串，设计性保留"),

("06-01-gum-prefixes.py", "⑥ 字符串产物 / GUM_·subprojects·gumv8", [{"name": "39-patch-enum-nicks.py", "args": ["{server}", "{agent}", "--identity", "{identity}"]}, {"name": "41-patch-source-paths.py", "args": ["{server}", "{agent}", "--identity", "{identity}"]}, {"name": "48-patch-gtypes-server.py", "args": ["{server}", "{agent}", "--identity", "{identity}", "--map", "{dist}/gtypes-server.json", "--batch", "p4"]}], ""),
("06-02-frida-prefix.py", "⑥ 字符串产物 / FRIDA_", [{"name": "39-patch-enum-nicks.py", "args": ["{server}", "{agent}", "--identity", "{identity}"]}, {"name": "48-patch-gtypes-server.py", "args": ["{server}", "{agent}", "--identity", "{identity}", "--map", "{dist}/gtypes-server.json", "--batch", "p4"]}], ""),
("06-03-jdwp-dbg.py", "⑥ 字符串产物 / art::Dbg·JdwpAdbState", ["34b-drop-libart-hooks.py"], ""),
("06-04-gdbus-gmain.py", "⑥ 字符串产物 / gdbus·gmain", ["35-stealth-java-bridge-rename.py", {"name": "46-patch-gadget-gtypes.py", "args": ["{gadget}", "--identity", "{identity}"]}, {"name": "48-patch-gtypes-server.py", "args": ["{server}", "{agent}", "--identity", "{identity}", "--map", "{dist}/gtypes-server.json", "--batch", "p4"]}], ""),
("06-05-known-plain.py", "⑥ 字符串产物 / frida:rpc·frida-agent·gum-js-loop", [{"name": "30-postbuild-patch.sh", "args": ["--identity", "{identity}"], "check": False}, {"name": "49-patch-misc-strings.py", "args": ["{server}", "{agent}", "--identity", "{identity}", "--map", "{dist}/gtypes-p6.json"]}], ""),
("06-06-wire-kept.py", "⑥ 字符串产物 / re.frida.server·frida_context·linjector", [{"name": "30-postbuild-patch.sh", "args": ["--identity", "{identity}"], "check": False}], ""),
("06-07-frida-paths-kept.py", "⑥ 字符串产物 / /frida/ 保留类", [], "TCC CModule 需要的编译路径，设计性保留"),
]

PHASE = {
    "55-signal-filter.py": ["pre", "java"], "57-fd-peercred.py": ["pre", "java"],
    "34-patch-java-bridge.py": "java", "34b-drop-libart-hooks.py": "java",
    "35-stealth-java-bridge-rename.py": "java", "50-text-shadow-java-bridge.py": "java",
    "51-wrap-system-server-launch-timeout.py": "java", "52-patch-arm64-interceptor.py": "java",
    "54-restore-art-flags.py": "java",
    "74-libffi-memfd-wx.sh": "gum",
    "77-java-bridge-spawn-perform.py": "java",  # patches generated build/*/frida-java-bridge/index.js
    "30-postbuild-patch.sh": "post", "36-identity-config.py": "pre",
    "37-gen-sepolicy.py": "post", "39-patch-enum-nicks.py": "post",
    "41-patch-source-paths.py": "post", "46-patch-gadget-gtypes.py": "post",
    "48-patch-gtypes-server.py": "post", "49-patch-misc-strings.py": "post",
}

IDENTITY_REQUIRED = {"10-source-mod.py", "34-patch-java-bridge.py", "38-relabel-internal.py",
                     "39-patch-enum-nicks.py", "75-bootstrap-memfd-wx.py", "76-bootstrap-wx-split.py"}

def normalize(steps):
    out = []
    for s in steps:
        if isinstance(s, str):
            s = {"name": s, "args": ["{tree}"]}
        s = dict(s)
        if s["name"] in IDENTITY_REQUIRED and "--identity" not in s.get("args", []):
            s["args"] = list(s.get("args", [])) + ["--identity", "{identity}"]
        ph = PHASE.get(s["name"], "pre")
        s.setdefault("phases" if isinstance(ph, list) else "phase", ph)
        out.append(s)
    return out

TEMPLATE = '''#!/usr/bin/env python3
"""{desc}

One v17 checklist item -> one script.  The atomic patchers are preserved
verbatim under scripts/legacy/; this script is the single owner of this row.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _kit import main

STEPS = {steps!r}
REASON = {reason!r}

if __name__ == "__main__":
    raise SystemExit(main(STEPS, {desc!r}, REASON))
'''

def main():
    for name, desc, steps, reason in ROWS:
        (OUT / name).write_text(TEMPLATE.format(desc=desc, steps=normalize(steps), reason=reason), encoding="utf-8")
    lines = ["# v17 小类脚本清单", "", "| 脚本 | 对应清单项 | 调用的 legacy 原子脚本 |", "|---|---|---|"]
    for name, desc, steps, reason in ROWS:
        called = ", ".join((s if isinstance(s, str) else s["name"]) for s in steps) or "—（KPM/行为层）"
        lines.append(f"| `{name}` | {desc} | {called} |")
    (OUT / "README.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"generated {len(ROWS)} scripts + README.md")

if __name__ == "__main__":
    main()
