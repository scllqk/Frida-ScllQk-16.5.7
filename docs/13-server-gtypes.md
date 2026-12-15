# 13. server/agent 名字层（P4 / P5）

gadget 侧的名字层由 `46-patch-gadget-gtypes.py` 收尾后，server 与 agent 里还剩同一
类串。本文件记录它们的来源、批次划分与验收口径。

## 为什么 agent 必须一起改

server 启动时把 agent 以 memfd 形式注入目标进程（`--asset-root` / `agent-path`），
agent 的字符串会原样出现在被注入进程的 `maps` 里。只改 server 不改 agent，等于
把特征搬到了另一个文件里。

## 实测残留（P3 产物，2026-11-13）

| 串 | server | agent | 本质（抽样确认） |
|---|---:|---:|---|
| `subprojects` | 98 | 30 | `__FILE__` 断言路径，如 `../subprojects/qpwzs-core/src/...` |
| `gdbus` | 38 | 10 | GLib 源文件名（`gdbuserror.c`…）+ 日志域 |
| `bindings/gumjs/gumv8` | 32 | 16 | V8 后端源文件路径 |
| `GDBusProxy` | 8 | 2 | GType 名 |
| `GDBusProxyFlags` | 4 | 1 | GType 名（必须先于 `GDBusProxy` 替换） |
| `GLib-GObject` | 4 | 1 | GLib log domain |
| `org_gtk_gdbus_general` | 4 | 1 | GVariant 接口名（跟随 `gdbus` 词根） |
| `base-agent-session.vala` | 2 | 1 | `__FILE__` 断言路径 |

抽样方式：按可打印串切分后取包含目标串的完整字符串，确认全部是路径 / GType /
log domain，没有一处是运行时查找键。`frida-core` 在 P3 里已被 `41` 一起改成
`qpwzs-core`，此处为 0。

## 批次

| 批次 | 内容 | 理由 |
|---|---|---|
| **P4** | `gdbus`、`GDBusProxy`、`GDBusProxyFlags`、`GLib-GObject`、`org_gtk_gdbus_general`、`base-agent-session.vala` | 纯 GLib/GType 面，不参与任何查找；先上，单独验收 |
| **P5** | `subprojects`、`bindings/gumjs/gumv8` | 路径面。历史上整体替换 `subprojects` 让 server 的 spawn 直接 `connection closed`，必须单独一版并以 spawn 为准 |

## 替换规则

`48-patch-gtypes-server.py`：

- **逐字符保形**：字母→同大小写随机字母，数字→随机数字，`/ - _ .` 原样保留。
  长度、大小写形态、路径分隔都不变，所以 ELF 偏移、重定位、字符串池布局不动。
- 词根由 `build-identity.json` 的 `seed` 经 blake2b 派生；映射写
  `dist/gtypes-server.json` 随 Release 发布，`--check` 复用它，保证同一次构建内
  可复现。
- 长串优先：`GDBusProxyFlags` 先于 `GDBusProxy`，否则后者会把前者吃成
  `<new>Flags`。
- `org_gtk_gdbus_general` 跟随 `gdbus` 词根（`org_gtk_<token>_general`）。
- 映射表存在即复用。**不要**在第二次运行时重新派生：`shape_like` 会为躲开
  "已经写进二进制的新词"而换一套词根，既不幂等，也会让 `--check` 对着错的表验。

## CI 接线

P4 在 `41-patch-source-paths.py` 之后、KSU sepolicy 之前执行，随后是双向断言：

- 六个旧串在 server/agent 里必须为 0；
- 映射表里的每个新词必须真实出现（防"替换了个空"）；
- 再跑一次 `--check`；
- 文件大小与执行前一致（脚本内部断言）。

`subprojects/frida-`、`GUM_`、`FRIDA_`（仅允许 V8 环境变量）、`Frida._java` 等
P1–P3 断言仍在同一 job 里，顺序不变。

## 验收

静态（CI）：

```bash
for s in gdbus GDBusProxy GDBusProxyFlags GLib-GObject; do
  grep -a -c "$s" dist/scllqk-server   # 期望 0
done
```

真机（P4 必做，P5 加做 spawn 压测）：

1. `accept3.py` 10 项全绿（枚举 / attach / spawn / RPC / 并发 / 重连 / detach）；
2. `accept-e1`（replacement 三件套）、`accept-deopt`；
3. 一次 Java 未捕获异常，确认崩溃栈仍带方法名（ART 路径没被影响）；
4. `ps -T` / `/proc/<pid>/task/*/comm` 无 `gdbus`、`frida` 类线程名。

## 不做

- **B1–B3 / D1**：行为层。server 要跑 spawn，而 8T 上反复 spawn 本身就会把
  zygote 搞崩（见 docs/06、docs/12），再叠信号表改动无法归因。gadget 侧已单独
  验证并冻结。
- **`re.frida.*` / `frida:rpc` / `Frida.*` / `gum_*`**：协议与 CModule 契约，
  改了直接不可用。

## P4 落地结果（run 43361187942）

| 项 | 值 |
|---|---|
| commit | `138cafa` |
| Release | `scllqk-16.5.7-android-arm64-43361187942` |
| server | 56,524,880 B，sha256 `62395d3b925c46df…`，md5 `0d0a971255ed2b57…` |
| gadget | 25,666,576 B，md5 `e5afc6892d412a20…` |
| 映射 | `gtypes-server.json`：`gdbus→mtpdl`、`GDBusProxy→CJOivPyxik`、`GDBusProxyFlags→AYSdhQzmyiYiwra`、`GLib-GObject→JBqg-XSnsqwo`、`org_gtk_gdbus_general→org_gtk_mtpdl_general`、`base-agent-session.vala→ifro-muytf-enhbvwj.uujg` |

静态（本地复核下载到的 Release 资产）：

```
gdbus=0 GDBusProxy=0 GDBusProxyFlags=0 GLib-GObject=0
org_gtk_gdbus_general=0 base-agent-session.vala=0
GUM_=0 FRIDA_=2(=V8 变量) subprojects/frida-=0 Frida._java=0 frida-gadget=0
新词计数：gdbus 38 / GDBusProxy 4 / GDBusProxyFlags 4 / GLib-GObject 4 /
          org_gtk_* 4 / base-agent-session.vala 2
```

真机（8T / Android 14 / KSU，server pid 27540，`/proc/27540/exe` sha256 与本地一致）：

| 套件 | 结果 |
|---|---|
| `accept3` | **10/10 PASS**：309 进程 / 46 应用 / spawn pid=27610 classes=28295 rpc=pong:arm64 add=42 / 保活 6 s / detach=application-requested / attach 27661 类 / 并发两路 / 异常容错 / 重连 311 进程 |
| `accept-e1` | PASS，`{replace:1, ctor:1, native:1}` |
| `accept-deopt` | PASS，`deoptAll=ok deoptMethod=ok after=ok:11` |
| 设备态 | `am start` 正常、uptime 4:25、无 zygote 异常 |

结论：P4 可以冻结，P5（`subprojects` / `bindings/gumjs/gumv8`）待单独一版。

## P5 落地结果（run 43367919565）

| 项 | 值 |
|---|---|
| commit | `6c30edf` |
| Release | `scllqk-16.5.7-android-arm64-43367919565` |
| server | 56,524,880 B，sha256 `1fcf1db0fd44ea85…`，md5 `5481affeb2c6b619…` |
| gadget | 25,666,576 B，md5 `7c64ebb6b3f2c74b…` |
| 映射 | `subprojects→zoyjnhtvdll`、`bindings/gumjs/gumv8→ezwpnijs/vqmcw/aozk9` |

静态（Release 资产复核）：

```
subprojects=0  bindings/gumjs/gumv8=0  gdbus=0  GDBusProxy=0  GLib-GObject=0
base-agent-session.vala=0  GUM_=0  FRIDA_=2(=V8)  frida-gadget=0  Frida._java=0
新词计数：zoyjnhtvdll 98 / ezwpnijs/vqmcw/aozk9 32 / org_gtk_yzbkt_general 4 …
```

真机（8T / Android 14 / KSU，server pid 28934，`/proc/28934/exe` sha256 与本地一致）：

| 轮次 | 结果 |
|---|---|
| 第 1 轮 `accept3` | 前 7 项 PASS（含 **spawn classes=28295 / rpc=pong:arm64 / add=42**），第 8 项 `TransportError: the connection is closed`，随后 `ServerNotRunningError` |
| 现场核查 | p5 进程 28934 仍存活、33333 仍在监听、设备 uptime 4:53 正常 → **是无线 adb forward 掉了**，不是 server 崩 |
| 第 2 轮（重建 forward） | **10/10 PASS**：311 进程 / spawn pid=29368 / attach 27,661 类 / 并发两路 / 异常容错 / 重连 312 进程 |
| `accept-e1` | PASS `{replace:1, ctor:1, native:1}` |
| `accept-deopt` | PASS |

### 运维提醒

无线 adb（`adb connect <ip>:5555`）在跑多套测试时会静默掉 forward，表现为
`TransportError: the connection is closed` → `ServerNotRunningError`。
判据：设备上 `pidof scllqk-*` 还在、`ss -lntp` 还在监听，就是传输入口丢了，
`adb forward --remove-all && adb forward tcp:33333 tcp:33333` 即可，不用重启 server。

## 运行时面复核（P5 server 注入后）

对 `com.oneplus.calculator`（pid 29913）attach 后读 `/proc`：

```
/memfd:yyyzcbe (deleted)          ← agent 的 memfd 名，身份词根
线程：wrkr-yqhesx / nwhxx / ehbbv / sauAar
TracerPid: 0
```

`gum-js-loop`、`gmain`、`gdbus`、`frida-*` 均未出现。也就是说 server 侧现在
**静态字符串**只剩协议与 API 面，**运行时**只剩身份词根。

## 剩下的 300 条 frida 串（P6 候选，暂不做）

| 类别 | 数量 | 结论 |
|---|---:|---|
| `re.frida.*`（D-Bus 接口/错误） | 76 | 协议契约，动不得 |
| `frida_<label>_*` Vala 断言/方法名 | 98 | 可能是 GType / 方法名字符串，改名需先确认没有 `g_type_from_name` 查找 |
| `/re/frida/*` D-Bus 对象路径 | 27 | 客户端（stock 16.5.7 CLI）会用到，动不得 |
| `Frida.*` JS API | 17 | 契约 |
| `/frida/frida/` 构建期绝对路径 | 10 | 纯泄露，可等长改，零风险 |
| `frida_context != null` 断言 | 3 | 纯文案 |
| `/_frida_worker_runtime.js` | 2 | sourceURL，改了只影响调试显示 |
| `frida_*_schedule_on_frida_thread` | 1 | 纯文案 |

要再往下走，只有「10 + 3 + 2 + 1」这 16 条是零风险的；98 条 Vala 名与 66 条类型名
需要先确认运行时没有按名字查找，否则会像 `re.frida.server` 那次一样把握手搞坏。

## P6：零风险杂项字符串（run 43372411758）

四条，全部等长、纯字符串池，不碰协议/GType/符号：

| 旧串 | 位置 | server | agent |
|---|---|---:|---:|
| `/frida/frida/` | 构建机路径（gettext locale 目录） | 10 | 3 |
| `frida_context` | 断言文案 `frida_context != null` | 3 | 1 |
| `_frida_worker_runtime.js` | script sourceURL | 2 | 1 |
| `_on_frida_thread` | `frida_<label>_schedule_on_*` 后半段 | 1 | 0 |

映射（本次构建）：`/vipvd/vipvd/`、`kiphw_context`、`_gdtiw_worker_runtime.js`、`_on_jmcxk_thread`。

刻意不动的：`re.frida.*`（76）、`/re/frida/*` D-Bus 路径（27）、`Frida.*`（17）、
`frida_<label>_*` Vala 断言名（98，可能被 GType 按名查找）、`gum_*`（CModule dlsym）。

### A 档追加（2026-11-30）

`49-patch-misc-strings.py` 在 P6 四条之外又加了六组纯字符串：
`re.frida.server → re.<socket>.server`、两条 `frida-portal` 错误文案、
`linjector → 9 字词根`、`-isystem /frida ...` **保留不动**。NUL 包围的 `/frida/` 是 CModule 头文件加载器前缀，`-isystem /frida` 是 TCC CModule 内置头文件路径，两者都禁止替换。
全部等长；`/re/frida/*`、`re.frida.*`、`gum_*`、`frida:rpc` 仍保持不动。
`frida-ctrl` / `frida-context` 仍保留（改名曾导致 `ProtocolError`）。

真机（`scllqk-p6` pid 9655，exe sha `5b2fb68c…`）：

| 套件 | 结果 |
|---|---|
| `accept3` | **10/10 PASS**（spawn pid=10766 classes=28295 / attach systemui 46,465 类 / 并发两路 / 重连 315 进程） |
| `accept-e1` / `accept-e3` / `accept-e5b` / `accept-deopt` | 全 PASS |

### 同一时段的一次设备事故（与 P6 无关，需记录）

13:54:15，**32 位 zygote**（pid 1104）SIGSEGV：`SEGV_ACCERR`，只有 1 帧，
`#00 pc 0001b730 /system/lib/libui.so`，栈已损坏；`pidof zygote` 之后为空、`zygote64` 仍活，
`SYSTEM_RESTART` 计数 9→9 未变、uptime 连续（无重启）。

这是这条 8T 线（Mystic 内核 + KSU + Zygisk 实现）反复出现过的同一形态，之前在三份不同
二进制（含三天前验收版）上都出现过。之后的 `accept3` 依旧 10/10，说明 64 位路径正常；
`zygote32` 要等重启才会恢复。

### gadget 漏跑 P6（已在 0046de2 修）

`47` 的第二次构建只跑到 46，gadget 里还留 `/frida/frida/` x3。已让 47 在 46 之后
调用 49 并复用 `dist/gtypes-p6.json`，断言补 4 条，下一次构建起三件套一致。

## P6 收尾：gadget 补齐（run 43375478384）

`47` 补跑 49 之后重建，三件套现在一致：

| 文件 | 大小 | md5 |
|---|---|---|
| `scllqk-server` | 56,524,880 | `0eec9ddbdc9b175b9ccbc48607616742` |
| `scllqk-gadget.so` | 25,666,576 | `581836b7d2b98edba572970a419fa847` |

P6 映射：`/frida/frida/ → /nibsb/nibsb/`、`frida_context → zrdeo_context`、
`_frida_worker_runtime.js → _koarn_worker_runtime.js`、`_on_frida_thread → _on_itdkj_thread`。
server / agent / gadget 三处旧串全部为 0，新词落地（server 10/3/2/1，gadget 3/1/1/1）。

真机：

| 项 | 结果 |
|---|---|
| server `accept3`（pid 21377，sha `0c44e736…`） | 10/10 PASS，spawn pid=21452 classes=28295、attach 27,660 类、重连 332 进程 |
| gadget（模块内 `libscllqk.so`，sha `7997a228…`） | injected → 14725 → attach：classes 28,317、`StringBuilder.append` replacement 命中 1；线程 `wrkr-hvjhvb / vehpe / kqnqysb / sauAar`，无 frida/gum 名；maps 为 `/data/data/<pkg>/libscllqk.so (deleted)` |

模块内所有 per-app payload 同步换成同一份 `7997a228`（config 名不动），
`config.json` 已还原成测试前的 5 条。

## 12:54 设备事故：zygote32 SIGSEGV（非本次改动）

- `Process name: zygote`，pid 1104，ABI arm，`signal 11 SEGV_ACCERR`，**只有 1 帧**，
  `#00 pc 0001b730 /system/lib/libui.so`，栈已损坏
- `SYSTEM_RESTART` 9→9，uptime 连续（未重启），`zygote64`(1100) 仍活，`zygote32` 消失
- 事故后 P6b server 的 `accept3` 仍 10/10，说明 64 位路径正常
- 该形态在本机历史上出现过多次（含旧验收版二进制），**32 位 zygote 需重启恢复**

## 重启后复测（14:30，uptime 90 s 起步）

设备重启后 `zygote`(32 位) 与 `zygote64` 都回来了（pid 1103 / 1102）。同一份
`43375478384` 产物重跑：

| 项 | 结果 |
|---|---|
| `accept3` | **10/10 PASS**：329 进程 / spawn pid=12188 classes=28295 `pong:arm64` `add=42` / attach 27,400 类 / 并发两路 / 重连 334 进程 |
| `accept-e1` / `accept-e3` / `accept-e5b` / `accept-deopt` | 全 PASS |
| gadget（模块 `libscllqk.so` sha `7997a228…` = Release 同名文件） | injected → 14725 → attach：classes 28,317、replacement 命中 1；线程 `wrkr-hvjhvb / vehpe / sauAar` |
| 稳定性 | 开测前 restarts=10 tombstones=61 → 收尾仍 10/61，uptime 连续（246 s，无重启） |

> 复测脚本里的健康检查写死了 `pidof scllqk-p5`，这轮跑的是 p6b，所以日志里
> `server=DEAD` 是误报；端口 `listen=1` 与 server 实际 pid 都正常。

现场：`config.json` 已还原（coolapk / canvasresources / opbackup / note / hfbank 五条），
calculator 已移除并 force-stop，14725 forward 已回收；`scllqk-p6b` 仍在 33333 监听。
