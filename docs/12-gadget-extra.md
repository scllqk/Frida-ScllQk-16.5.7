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

## 首个强化版产物（构建 43349581430）

```
tag   scllqk-16.5.7-android-arm64-43349581430
file  scllqk-gadget.so   25,666,576 B
md5   5536e553cd77975ed9bf9e01e08abe69
map   gadget-gtypes.json（11 条词根）
```

静态核对：

```
subprojects=0  bindings/gumjs/gumv8 旧串=0  gdbus=0  GDBusProxy=0  GDBusProxyFlags=0
GLib-GObject=0  base-agent-session.vala=0  frida_gadget=0  gadget.vala=0  lib/gadget=0
GUM_=0  frida-gadget=0  Frida._java=0
FRIDA_=1   FRIDA_V8_EXTRA_FLAGS=1（只允许这一处）
```

与 P3 的 gadget 对比（同一份 16.5.7 源码，仅多 45/46）：

```
.text            13,982,828 → 13,982,820   (-8 B)
.rodata           5,075,892 →  5,075,876   (-16 B)
.eh_frame         3,161,204 →  3,161,116   (-88 B)
整体              7,731,295 字节不同
```

`.text/.eh_frame` 变小与「删掉两处 `gum_interceptor_replace`、三处 `exit/_exit/abort` attach」
一致；`.rodata` 变化来自 46 的等长改名与字符串复用。总文件大小不变是页对齐的结果。

### 尚未验证（必须真机）

| 路径 | 为什么 | 怎么测 |
|---|---|---|
| Java 未捕获异常 | B1–B3 动了 `handled_signals`，ART 的 SIGSEGV 兜底与 gum exceptor 是同一套 | `Java.perform` 里抛 `java.lang.RuntimeException`，看进程是否存活、栈是否完整 |
| 正常退出 | D1 不再 hook `exit/_exit/abort` | 杀进程后看端口是否释放、gadget 线程是否残留 |
| 长驻 | 信号表变化可能影响周期性异常 | attach 后挂 5–10 分钟，观察无 SIGSEGV / 无 toast |

## 真机验证（2026-11-13，8T / Android 14 / KernelSU）

装置：`/data/adb/modules/zygisk_gadget/libscllqk.so` 换成强化版（sha256 `efd119a3…`），
config 指向 `libscllqk.config.so`（listen 0.0.0.0:14725），对 `com.oneplus.calculator`
开 `inject: true` 后冷启。

### 装载

```
ZygiskGadget: armed for [com.oneplus.calculator]
ZygiskGadget: Copying gadget → Successfully copied gadget
ZygiskGadget: Frida-gadget loaded → Deleted gadget file / config file
ss: LISTEN 0.0.0.0:14725  users:(("plus.calculator",pid=18774,fd=80))
```

### 功能

| 项 | 结果 |
|---|---|
| attach | PID 18774，`Java.enumerateLoadedClassesSync()` = **28,317** |
| RPC | `pong:arm64` |
| Java replacement | `StringBuilder.append(java.lang.String)` 命中 **1** 次，返回原值 |
| 长驻 | 185 s，6 次 30 s 采样，0 失败，进程存活、端口稳定 |

### B1–B3：未捕获异常路径

Java 后台线程抛 `RuntimeException`：

```
E AndroidRuntime: FATAL EXCEPTION: scllqk-exn
E AndroidRuntime: Process: com.oneplus.calculator, PID: 18774
E AndroidRuntime: java.lang.RuntimeException: scllqk-test-exn
E AndroidRuntime:  at com.scllqk.dead.Thrower.run(Native Method)
E AndroidRuntime:  at java.lang.Thread.run(Thread.java:1012)
```

栈完整、有方法名，进程正常死亡，14725 端口释放。**信号表改动没有破坏 ART 的
未捕获异常渲染路径。**

### D1：退出路径

`System.exit(0)` 后进程消失、`ss` 里 14725 不再监听，没有残留监听者。

### 线程名

注入进程 `/proc/<pid>/task/*/comm` 里没有 `frida-gadget` / `gum-js-loop` /
`gmain` / `gdbus`，只有身份词根派生名（`wrkr-sezcqz`、`vhwyy`、`sbqbcyv` 等）。

### 部署坑：adb push 后的 SELinux 标签

`adb push` 到 `/data/local/tmp` 再 `cp` 进模块目录，文件会带 **`u:object_r:adb_data_file:s0`**，
zygote 读不到，表现是 `ZygiskGadget: gadget [libscllqk.so] not found, skip`（文件明明在）。

必须显式改标签：

```bash
su -c 'chcon u:object_r:system_file:s0 /data/adb/modules/zygisk_gadget/libscllqk.so'
```

`restorecon` 对 `/data/adb` 无效，别指望它。改完重新冷启才生效。

### 现场状态

- 模块里保留强化版 `libscllqk.so`（sha256 `efd119a3…`）
- `config.json` 已还原成测试前的内容（只留 coolapk，`inject:false`）
- 原 `libscllqk.so` 与 config 备份在 `~/Downloads/zygisk-gadget-backup-20261113-1100/`

## 顺序 bug：第二次构建会覆盖第一次的 server（已修）

第一次两趟构建（run 43349581430）出的 Release 里，server 的 `GUM_` 又回到 **946 处**、
`FRIDA_` 回到 **155 处**，`KZVEQ_`/`subprojects/kzveq-` 全为 0——P2/P3 名字层丢了。

原因：`47` 会 `rm -rf src/frida-mod` 重铺源码并重编，`out/` 下的 server/agent 被换成
"只跑了 30 补刀链、没跑 39/41"的新副本；而 Collect 步骤在 47 **之后**，`cp out/scllqk-server`
把这份新副本收进了 dist。构建期的 P2/P3 断言是在 47 之前对旧副本跑的，所以没拦住。

修复：

1. Collect 拆出来放到 **47 之前**，先收 server/agent/identity 进 `dist/`；
2. 在 Collect 里补 server 侧断言（`GUM_` 必须 0、`FRIDA_` 只允许等于 V8 环境变量数、
   `subprojects/frida-` 必须 0），这样顺序再被改坏会立刻红；
3. `md5sums.txt` 挪到独立的 Checksums 步骤，在 47 之后算（此时 dist 里才有 gadget）。

教训：**凡是"多趟构建 + 共用 out/ 目录"的流水线，收集步骤必须紧跟在对应那趟之后**，
否则后面那趟会静默覆盖前面的产物。
