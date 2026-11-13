# gadget 强化版：从参考仓移植的 B/D/gtypes

参考实现：`scllqk/zygisk-gadget-scllqk` 的 `gadget/`（13 个 patch + 35 条 gtypes）。
那一版在真机上能正常 attach，说明它的等长改名与信号表改动是**可运行**的；本文记录
哪些已经进了我们的构建、哪些没进、以及为什么。

## 落地方式：两次构建

```
第一次：10 → 38 → 16 → 15 → build → 34/34b → 30 → 39 → 41
        └→ server（现状）+ agent（内嵌用）

第二次：重铺源码 → 10 → 38 → 45 → 16 → 15 → build → 34/34b
        → 30 → 39 → 41 → 46 → dist/scllqk-gadget.so
        └→ 只出强化版 gadget
```

原因：`45` 改的是 `gumexceptor-posix.c` 与 `exit-monitor.vala`，这两处是
frida-gum / frida-core 的**共享代码**，进了主线会同时改掉 server 与 agent 的行为。
server 侧这两项没有 A/B 结论，所以不能混。

## 45：行为层（B1–B3 + D1）

| 项 | 改动 | 参考仓状态 | 我们的取舍 |
|---|---|---|---|
| B1–B3 | `handled_signals` 去掉 `SIGABRT`、加 `SIGUSR1`；attach/detach 不再 hook libc `signal`/`sigaction` | 已在真机 attach 验证 | 进 gadget |
| D1 | `exit-monitor` 不再 hook `exit/_exit/abort`，只留 Windows `ExitProcess` | 参考仓自标「推断项，未 A/B」 | 只进 gadget |

`SIGABRT` 从 handled 里移除意味着 abort 时 gum 不再接管——崩溃行为会变；
`SIGUSR1` 可能与其他运行时抢信号。这两点决定了它不能进 server。

## 46：名字层（等长，gadget 专属）

在 P3 的 gadget 产物上实测命中 11 条：

| 原文 | 次数 | 性质 |
|---|---|---|
| `subprojects` | 27 | `__FILE__` 断言路径前缀 |
| `bindings/gumjs/gumv8` | 16 | 构建期路径 |
| `gdbus` | 10 | GLib 内部串（线程名/日志域残串） |
| `GDBusProxy` / `GDBusProxyFlags` | 2 / 1 | GType 名 |
| `frida_gadget` | 2 | 静态符号前缀 |
| `GLib-GObject` | 1 | log domain |
| `base-agent-session.vala` | 1 | `__FILE__` |
| `gadget.vala` / `lib/gadget` | 1 / 1 | 路径 |
| `org_gtk_gdbus_general` | 1 | GVariant 接口名（跟随 `gdbus` 词根） |

词根由 `build-identity.json` 的 `seed` 派生（blake2b → 定长字母数字），映射写入
`dist/gadget-gtypes.json`，便于复现与 `--check` 复查。替换严格等长，不动偏移与重定位。

`r25b → r25c` 我们本来就是 0，不需要。

## 与参考仓的差异

| 参考仓项 | 我们 |
|---|---|
| A1 prgname / A5 `gum-js-loop` / A2–A4 线程名 | 已有（`10-source-mod.py`） |
| A6 portal 文案 / A7 gadget SONAME | 已有（`38` / `15`） |
| C1–C16 `frida:rpc` 运行时构造 | 已有（`10-source-mod.py` 的 vala Base64 + JS join） |
| E0–E7 java-bridge 去安装器 | 已有（`34`） |
| gmain / gdbus 线程名 | 已有（`31`） |
| B1–B3 / D1 | **本轮新增（只进 gadget）** |
| gtypes 35 条 | 命中 11 条，**本轮新增（只进 gadget）** |

## 验证

- 构建期：`46` 完成后断言所有旧串为 0、新串出现、文件大小不变；`47` 再跑一遍
  `subprojects/GDBusProxy/GDBusProxyFlags/GLib-GObject/base-agent-session.vala/
  frida_gadget/gadget.vala/lib/gadget/GUM_/frida-gadget` 全部为 0。
- 真机：把 `dist/scllqk-gadget.so` 与配套 `<libname>.config.so` 放进模块，冷启目标 App
  后 `frida -H ... -p <pid>` attach；重点看 **Java.perform 是否正常**（B1–B3 动了信号
  表，异常处理路径最容易在这里出问题）与 **进程能否正常退出**（D1 不再 hook exit）。

## 已知风险

1. B1–B3 改信号表：Java 异常、ART 的 SIGSEGV 兜底（QuickDeliverException）都依赖
   gum 的 exceptor。真机上必须测一次「故意抛未捕获异常」的路径。
2. D1 不再 hook exit：`frida-gadget` 原有的 exit monitor 用于在进程退出时清理；
   去掉后如果进程被 `exit()` 结束，gadget 可能来不及拆除监听端口。参考仓未 A/B。
3. `subprojects` 等长改名会改到所有含该词的字符串；参考仓在 gadget 上验证可 attach，
   但我们的产物字符串分布不同（P1–P3 已改过一批），因此仍以真机 attach 为准。
