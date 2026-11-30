# 魔改点清单 —— 按检测面（16.5.7 逐点定位）

> 行号按 16.5.7 tag 实测（10-source-mod.py 自动应用并自检）。检测面对应
> koohai 特征汇总 / 沐阳 31/32 / 30 号 44 点全维度汇总。

## 检测面速查表

| # | 检测面 | 检测方式 | 状态 |
|---|---|---|---|
| 1 | frida-server 进程名 | `ps -A` | 二进制改名 + exec -a（部署层） |
| 2 | 27042/27043/27047 端口 | connect/proc/net/tcp | ✅ 源码改 33333/33334 + `-l` |
| 3 | 线程名 gum-js-loop/gmain/gdbus/pool-* | /proc/task/*/comm | ✅ 源码 + 产物双层 |
| 4 | 内存字符串 frida/gum- | maps + 段扫描 | ✅ 源码整树 + GType 随机化 |
| 5 | agent .so 名 / memfd 名 | dl_iterate_phdr/maps | ✅ scllqk-\<arch\>.so |
| 6 | frida:rpc 协议串 | 遍历端口发 D-Bus 查询 | ✅ Base64 + join 防折叠 |
| 7 | abstract socket /frida- | /proc/net/unix | ✅ /scllq- 边界正则 |
| 8 | D-Bus 地址 re.frida.server | 进程内 D-Bus | ✅ 49 产物级改 `re.<socket>.server`（wire 接口名保留） |
| 9 | HTTP User-Agent Frida/ | WebSocket 握手抓包 | ✅ Scllqk/ ×3 |
| 10 | TracerPid 非零 | /proc/self/status | ❌ 官方未解决，行为层 |
| 11 | Java 层特征 | 反射/ART | ✅ npm 包串全清（34 脚本） |
| 12 | GType 类型名 | strings 扫 Frida[A-Z] | ✅ 带点 Frida.* + 无点 FridaXXX/GumXXX + GLib-GIO 等长随机（32 扩展版） |

## 分层改动

### 入口符号（9+1 处，漏任何一处 = undefined symbol）
- server 侧 dlsym 查找 ×2（linux-host-session.vala:429 / agent-container.vala:31）
- agent 侧导出 ×6（agent-glue.c:75 调用点 + .symbols/.version/.def + meson.build:29）
- agent.vala `[CCode (cname = "scllqk_agent_main")]`（第 9+1 处，Vala 符号名由 namespace 生成，
  不能改 namespace —— 会断内部类型引用）
- ⚠️ 符号名不能二进制等长替换（DT_GNU_HASH 哈希表不重算，readelf 可见但 dlsym 永远失败）
  —— 必须源码级。

### 线程名（task comm 15 字符截断，注意长度）
| 原名 | 改后 | 位置 |
|---|---|---|
| gum-js-loop | scllqk-worker | gumscriptscheduler.c:117 |
> **ART 改名陷阱（2026-09 实测）**：一旦脚本执行 `Java.performNow`/`Java.use`，
> JS 调度线程 attach 进 ART 后 comm 被 ART 改写为 `Thread-N`（同一 tid，非线程退出；
> 实测 tid 14128: `scllqk-worker` → `Thread-10`）。故带 Java hook 的验收场景下
> **线程表里看不到 scllqk-worker 属正常**，JS runtime 存活由 RPC/Java hook 证明。
> 这也意味着 Java hook 卸载前 comm 检测面会自动缩小一个特征（有利）。
| frida-main-loop | scllqk-main | frida-glue.c:47 |
| frida-server-main-loop | scllqk-server | server.vala:180 (darwin) |
| frida-helper-main-loop | scllqk-helper | frida-helper-service.vala:8 (darwin) |
| frida-eternal-agent | scllqk-eternal-agent | agent.vala ×3 |
| frida-generate-certificate | scllqk-generate-cert | p2p.vala:1090 |
| gum-modify-thread-worker | scllqk-modify-thread-worker | gumprocess-linux.c:1004 |
| gum-%d | vfs-%d | gummemoryvfs.c:121（格式串保 %d） |
| frida-gadget-tcp-%u / -unix | scllqk-tcp-%u / scllqk-unix | gadget.vala:653/664 |
| gmain / gdbus | scllq（产物级词边界） | GLib 库内串，源码改不到 |
| pool-%s / pool-spawner | wrkr-%s / wrkr-spawner（产物级） | GLib 库内串 |
| pool-frida 前缀 | g_set_prgname（16.5.7 仅 gum 层一处） | gum.c:309（frida-glue.c 无，VERIFY #4 兜底） |

⚠️ 模式级特征（`-js-loop`/`-main-loop`/`pool-`/`gum-%d`/`-agent-64.so`）本身就是检测点 ——
光去掉 frida 字样不够，后缀也要清（用户硬性要求）。

### memfd / agent 资源名
- PathTemplate `frida-agent-<arch>.so` → `scllqk-<arch>.so`（-agent- 后缀是特征）
- AgentResource ×2 + emulated 分支 name ×2 + compat/build.py:301/308（frida 前缀漏网点）
- memfd_create SELinux label `frida_memfd` → `<label>_<mfdtype>`（B 档；后缀不再固定 `_memfd`，linjector.vala:281）
- 结果：memfd 名本身是独立随机词根（无 `-64.so` 后缀），SELinux 类型名也不再带固定 `_memfd`

### SELinux（4 处必须同步，改一半 = spawn 崩）
- patch.c 规则表 frida_file/frida_memfd 行 + frida_ensure_type ×2 + patch.c context 串
- linjector.vala fsetfilecon + pipe.vala setfilecon

### frida:rpc（vala 3 + JS 6）
- vala：`(string) GLib.Base64.decode("ZnJpZGE6cnBj")`（strongR patch 1）
- JS：`'frida:' + ['rpc',''].join('')` 防 esbuild 常量折叠
- 位置：rpc.vala:20/73/102 + worker.js:31/53 + message-dispatcher.js:28/73/75/77

### 端口（结构性特征，光改名没用）
- DEFAULT_CONTROL_PORT 27042 → 33333；DEFAULT_CLUSTER_PORT 27052 → 33334
- 部署再 `-l 0.0.0.0:33333`，避开 27042/27043/27047 三个常见扫点

### Java/ObjC 层（npm 包，构建时打进 runtime）
- FridaAnonymousClass/Protocol → ScllqkAnonymous*（ObjC 反射可见）
- Memory.allocUtf8String('frida') → 'scllqk'（ART hook tag）
- prefix: 'frida' → 'scllqk'（Java 缓存文件名）
- rawFridaType → rawScllqkType
- ⚠️ 改完必须删 runtime 中间产物（两份！见 docs/06-pitfalls.md #17）

### GObject 类型名（patch_v2，产物级，2026-09-20 恢复无点号）
- 带点 Frida.[A-Z]*（vala 类 GType）+ 无点 FridaXXX/GumXXX（C 侧注册名）
  → 等长随机（seed 20260807），32-patch-v2.py 三类正则统一处理
- 无点号安全性历史实证：v3.4/v5 轮 bisect_rnd（仅无点号随机化）真机全功能过 ✅；
  v5 全量崩真凶是 `frida:.`（见 docs/05）——恢复实现，但 ⚠️ 新产物必须重新单 A/B
- GDBusProxy 例外保留（GLib 公共类型）；GLib-GIO（gio g_log domain，经典内存扫描
  特征，2026-09 教案对照实测）已纳入精确随机 —— 真机 8 项全过 ✅

## 有意保留（wire 协议，改 = 崩）
见 docs/05-wire-boundary.md。README 也要标注，避免下家误判为漏刀。

## 已知静态残留（v5-final 审计，不影响功能）
- `./subprojects/frida-core/...` 编译路径 ~45 处（gresource 拼接引用风险，保留）
- `__w/frida` CI 路径少量（可改低优先）
- gum_* C 符号（静态链接后已大部分 local 化；strip 的 -raw 产物无此问题）
- FRIDA_\*/GUM_\* 枚举 nickname（**实测客户端 666+ 同串 = 共享 ABI，判死不可改**；
  2026-09 深度盘点推翻早前"客户端 0"误判）

## static 函数名等长随机化（35-patch-symbols.py，2026-09 深度盘点产出）

整改后产物仍带 ~400 个 `frida_*`/`gum_*` **static 函数名**
（frida_server_application_*/frida_control_service_*/frida_gadget_*/gum_arm64_writer_* 家族）——
检测方整文件字节扫 "frida_" 字面同样会命中它们。判定（沿用 v6 翻案铁律）：
**不在 dynsym + 客户端 0 同串 → 等长随机替换安全**；客户端同串/dynsym = 协议符号不动。

- 实测：server 236(+frida_server_main 1) / agent 81 / gadget 83 全等长随机
  （字母表 qzxvjwkhmbp + seed 20260807，下划线保留，数字→随机字母）
- 真机 A/B：spawn/attach/Java hook/RPC pong/maps/线程/fd/unix 全过（verify6 8 项）
- 排查教训：**spawn 全挂 ≠ 补刀破坏**——先查设备 zygote 状态（反复注入会搞崩 zygote，
  重启兜底；本次 35 后 spawn 超时实为 zygote 问题，重启后 35 版全链通过）
- 残留判死类（客户端同串铁律）：FRIDA_*/GUM_* 枚举名 226 处、re.frida.*、
  frida:rpc 协议串、错误消息、post_rpc_message/_onRpcMessage、GTK-Doc 原型
  (gum_access_type_to_string 等)、gum 头文件路径、frida_context != null、0.9.27-frida

## 强壳内容级扫描的极限（2026-08-16 恒丰/爱加密实测）

v5 产物（memfd/线程名/端口/类型名全清）attach 恒丰依然 1s 必死 —— 排除 maps 定位后确认：
**壳直接对 agent 映射做内容深度扫描**，scllqk-agent.so 内仍有 531 处 frida 串
（FridaAgentXXX 类型名、wire 串 re.frida.\*/frida_promise_impl 等客户端依赖项），
任一命中即杀。**结论：官方 frida 系对带内容扫描的强壳，静态去特征无解**
（wire 串是客户端硬编码不能清）。此类目标走 Zygisk 注入路线（如 ZygiskFrida）。