# v17 小类脚本清单

| 脚本 | 对应清单项 | 调用的 legacy 原子脚本 |
|---|---|---|
| `01-01-signal-status.py` | ① 信号层 / SigCgt·SigBlk·TracerPid·Seccomp | —（KPM/行为层） |
| `01-02-sigaction-query.py` | ① 信号层 / sigaction 查询（正常解析路径） | 55-signal-filter.py |
| `01-03-raw-syscall-rtsigaction.py` | ① 信号层 / 裸 syscall(134) rt_sigaction | 55-signal-filter.py |
| `01-04-dlsym-sigaction.py` | ① 信号层 / dlsym(libc.so, sigaction) 直取 | 50-text-shadow-java-bridge.py, 58-libc-text-shadow.py |
| `01-05-sigtrap-delivery.py` | ① 信号层 / SIGTRAP 实际投递 | 56-sigtrap-passthrough.py |
| `02-01-agent-memfd-name.py` | ② 内存映射 / agent memfd ELF 与名称 | 62-memfd-code-pages.py, 64-memfd-deflector-thunk.py, 66-memfd-interceptor-thunks.py, 67-memfd-name-jit-cache.py, 73-quiescent-api.py, 75-bootstrap-memfd-wx.py, 76-bootstrap-wx-split.py |
| `02-02-smaps-keywords.py` | ② 内存映射 / smaps 关键字 frida·gum | —（KPM/行为层） |
| `02-03-smaps-stats.py` | ② 内存映射 / smaps 统计字段差分 | —（KPM/行为层） |
| `02-04-named-wx.py` | ② 内存映射 / 具名 W+X | 63-patch-code-restore-rx.py, 65-interceptor-restore-rx.py, 61-softened-code-pages-restore.py, 66-memfd-interceptor-thunks.py, 67-memfd-name-jit-cache.py |
| `02-05-java-bridge-exec-pages.py` | ② 内存映射 / Java 桥匿名可执行页 | 53-backport-zymbiote.py, 79-exec-mprotect-memfd.py, 80-exec-mprotect-jsheap-scope.py, 81-libffi-exec-memfd.py, 74-libffi-memfd-wx.sh, 75-memfd-exec-page-allocator.py, 77-java-bridge-spawn-perform.py, 78-interceptor-commit-shadow.py |
| `02-06-mincore-holes.py` | ② 内存映射 / mincore 地址空洞 | —（KPM/行为层） |
| `02-07-memfd-fd-leak.py` | ② 内存映射 / memfd fd 泄漏 | 75-bootstrap-memfd-wx.py, 76-bootstrap-wx-split.py, 62-memfd-code-pages.py |
| `02-08-linker-enum.py` | ② 内存映射 / linker 枚举 | 59-linker-unlink.py |
| `02-09-runtime-strings.py` | ② 内存映射 / 运行时特征串扫描 | 30-postbuild-patch.sh, 49-patch-misc-strings.py |
| `03-01-thread-name.py` | ③ 进程 FD / 线程名 | 38-relabel-internal.py, 39-patch-enum-nicks.py |
| `03-02-peercred.py` | ③ 进程 FD / SO_PEERCRED | 57-fd-peercred.py |
| `03-03-proc-net-tcp.py` | ③ 进程 FD / /proc/net/tcp·tcp6 | —（KPM/行为层） |
| `03-04-netlink-diag.py` | ③ 进程 FD / netlink sock_diag | —（KPM/行为层） |
| `03-05-server-fds.py` | ③ 进程 FD / server fd 0·1·2 | —（KPM/行为层） |
| `03-06-thread-pc-stack.py` | ③ 进程 FD / 线程 PC·调用栈 | 78-interceptor-commit-shadow.py |
| `04-01-text-integrity.py` | ④ 代码完整性 / libc·libdl·libart·libandroid_runtime .text | 50-text-shadow-java-bridge.py, 58-libc-text-shadow.py, 78-interceptor-commit-shadow.py |
| `04-02-sigchain-text.py` | ④ 代码完整性 / libsigchain .text 外部 PVM | 50-text-shadow-java-bridge.py, 58-libc-text-shadow.py |
| `04-03-oat-pages.py` | ④ 代码完整性 / .oat 代码页 | 34b-drop-libart-hooks.py, 35-stealth-java-bridge-rename.py |
| `04-04-native-hook-write.py` | ④ 代码完整性 / 显式 native hook 后的写入 | 78-interceptor-commit-shadow.py, 58-libc-text-shadow.py |
| `04-05-got-plt.py` | ④ 代码完整性 / GOT·PLT 指向隐藏 agent | 59-linker-unlink.py |
| `04-06-artmethod.py` | ④ 代码完整性 / ArtMethod flags·entry·method_integrity | 34-patch-java-bridge.py, 54-restore-art-flags.py, 52-patch-arm64-interceptor.py, 51-wrap-system-server-launch-timeout.py |
| `05-01-transport-identity.py` | ⑤ 网络字符串 / 默认端口·进程名 | 10-source-mod.py, 17-skip-selinux-write.py, 15-rename-meson-refs.py |
| `05-02-proc-net-tcp.py` | ⑤ 网络字符串 / /proc/net/tcp | —（KPM/行为层） |
| `05-03-netlink.py` | ⑤ 网络字符串 / netlink sock_diag | —（KPM/行为层） |
| `05-04-frida-rpc.py` | ⑤ 网络字符串 / 运行时 frida:rpc | 30-postbuild-patch.sh, 49-patch-misc-strings.py |
| `05-05-dbus-auth.py` | ⑤ 网络字符串 / D-Bus AUTH EXTERNAL·NEGOTIATE | 30-postbuild-patch.sh |
| `05-06-static-frida-strings.py` | ⑤ 网络字符串 / 静态 frida·gum 保留类 | —（KPM/行为层） |
| `06-01-gum-prefixes.py` | ⑥ 字符串产物 / GUM_·subprojects·gumv8 | 39-patch-enum-nicks.py, 41-patch-source-paths.py, 48-patch-gtypes-server.py |
| `06-02-frida-prefix.py` | ⑥ 字符串产物 / FRIDA_ | 39-patch-enum-nicks.py, 48-patch-gtypes-server.py |
| `06-03-jdwp-dbg.py` | ⑥ 字符串产物 / art::Dbg·JdwpAdbState | 34b-drop-libart-hooks.py |
| `06-04-gdbus-gmain.py` | ⑥ 字符串产物 / gdbus·gmain | 35-stealth-java-bridge-rename.py, 46-patch-gadget-gtypes.py, 48-patch-gtypes-server.py |
| `06-05-known-plain.py` | ⑥ 字符串产物 / frida:rpc·frida-agent·gum-js-loop | 30-postbuild-patch.sh, 49-patch-misc-strings.py |
| `06-06-wire-kept.py` | ⑥ 字符串产物 / re.frida.server·frida_context·linjector | 30-postbuild-patch.sh |
| `06-07-frida-paths-kept.py` | ⑥ 字符串产物 / /frida/ 保留类 | —（KPM/行为层） |
