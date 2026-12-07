# Wire 协议边界 —— 哪些串绝对不能改（2026-08 四轮真机实验结论）

v4 全量替换枚举崩 → A/B 逐类定位 → 全部回退，之后 v6 又对"黑名单"逐串翻案。
本文是最终裁决版。**判定铁律：`strings <客户端>_frida.abi3.so | grep 目标串` ——
客户端有同串 = 真 wire，不能改；客户端 0 = 可改（仍须单独 A/B 部署验证）。**

## ❌ 实锤不能改（单项替换即崩）

| 串 | 崩法 | 证据 |
|---|---|---|
| `frida:.` | agent 注入后 SIGABRT，tombstone `Runtime bundle could not be parsed` | 2026-08-07 单项实锤；v4 全量崩的真凶 |
| `frida_promise_impl` | 枚举直接 ProtocolError（major versions match） | 客户端 ×10 同串 |
| `frida-ctrl` | 枚举崩 ProtocolError | v4/v5 两轮实测 |
| `frida_file`（运行时 label） | spawn 崩（注入流程依赖） | v4 实测 |
| `frida-portal` / `frida-buffer` | 与 frida:. 同组崩过，未单独洗清 | 动前必须单项 A/B |
| `0.9.27-frida` / `10.9.42-frida` | quickjs/v8 fork 版本串，客户端同串 | 未测，保留 |
| 编译路径 `frida-core`/`frida-gum`/`/frida`/`frida/deps/src/` | spawn/attach 崩 connection closed（gresource 拼接引用） | v4 实测 |
| `re.frida.*` 16 版接口名 + `/re/frida/` 对象路径 + `re.frida.Error.*` | 客户端硬编码协议 | 客户端 strings 实测 |

## ✅ 实测安全（真机验证）

| 类别 | 明细 |
|---|---|
| 线程名全套 | gum-js-loop/gmain/gdbus/pool-frida/frida-eternal-agent/frida-main-loop/frida-generate-certificate/pool-spawner/gum-modify-thread-worker/gum-%d（保 %d） |
| GType 类型名 | 带点 Frida.\* + 无点号 FridaXXX/GumXXX 等长随机 ✅（patch_v2 扩展版；无点号安全性 = v3.4 bisect_rnd 实证） |
| GError 域 | frida-error-quark / gum-error-quark / frida-selinux-error-quark（quark 进程内一致） |
| marker | FridaScriptEngine / GumScript（patch_v2 随机）；**GLib-GIO（gio g_log domain，内存扫描特征）已随机；GDBusProxy 例外保留** |
| sourcemap/browserify | frida/node_modules、frida/runtime、frida.js、frida-\*-bridge（等长 5→5 wzzbq） |
| socket 前缀 | `/frida-` 独立串（边界正则！全量 replace 会命中 108 处编译路径）→ `/scllq-` |
| HTTP 头 | `Frida/` → `Scllqk/`（6=6 等长） |
| server↔helper 内部串（v6 翻案） | `frida_linux_helper_service`(29)/`frida_linux_helper_backend`/`frida_inject_session`/`frida_control_service`/`frida_server_*` 等 14 个 —— **客户端全部 0 同串**，等长替换真机全过（条件：server 全文件替换，内嵌 helper 区域同步） |

## ⚠️ 带点号 Frida.* 类型名（patch_v2）—— v4 崩溃悬案已裁决

v4 曾怀疑带点号 `Frida.Agent` 类 GType 随机化导致 spawn 崩。
**2026-08 单独 A/B 澄清：单独替换实测通过，全链崩溃真凶是 `frida:.`
（+手机 system_server 不稳定的干扰项）。**
结论：patch_v2 的带点号类型名随机化保留。教训：**新编译产物必须先单独 A/B
再合链**，别把手机问题栽到 patch 上（判定顺序：tombstone → 基线 → 手机）。

## ⚠️ Java 桥行为层边界：PrettyMethod（非字符串，2026-09 教案对照）

`Java.use` 初始化时 frida-java-bridge 的 artController 会 `Interceptor.attach`
`art::ArtMethod::PrettyMethod`（libart.so 入口字节被改写，映射转 rwxp）。
**字符串魔改无法消除此痕迹**——检测方对 libart 做"磁盘 vs 内存前 16 字节"
memcmp 即可命中（老牌检测点，demo: FridaNativeDetectLab 检测点 8）。

对策分级：
1. 常规目标：不处理（Java hook 必需；只有专门做 libart 完整性校验的 App 会命中）
2. 强对抗目标：魔改 frida-java-bridge 不 hook PrettyMethod（代价：部分
   `ObjC/Java 方法名解析` 降级)或运行时 fread/memcmp 伪造（行为层脚本）
3. 已有实证：8T 上 libart maps 出现 rwxp 段属预期（Frida 注入后正常形态）

## ⚠️ frida:rpc 协议前缀：构建级定案（2026-09，不可改）

四组合对照 + 构建级实验证明 `frida:rpc` 前缀**静态替换彻底无解**：

| 组合 | 结果 |
|---|---|
| 旧 server + 旧客户端 | ✅ 全通（基线） |
| 旧 server + 改后客户端（scllq:） | enumerate OK，attach 超时 |
| 新构建 server（全 scllq:）+ 任意客户端 | enumerate 静默握手失败 |

失败机制（三层）：
1. 客户端 `_frida.abi3.so` 的 `frida:rpc` 明文全在 **JS 文本区**（可换）
2. **server/agent C 层协议串是拆开字节构造**（无连续文本，grep 不到）——
   对 server 做文本替换会**误伤 C 层连续字节**（含握手 magic），换来静态
   `frida:=0` 的 server 直接失联（接受 TCP 但握手静默超时，两个客户端都连不上）
3. agent runtime 的检查点可单独改（JS 文本），但 server C 透传客户端消息，
   客户端发 frida:rpc → agent 不认 → attach 必断

结论：
- **frida:rpc 只出现在运行时 RPC 消息缓冲（rw-p 匿名段，瞬时）**，纯 hook
  场景（无 rpc.exports 往返）实测 0 残留（demo 8/8 全过）
- 静态层全树 0 明文（官方混淆 `"frida:"+["rpc",""].join()` 磁盘永远拆开）已到极限
- **彻底隐藏 = 内核级 sanitize**（KPM：`after_access_remote_vm` 在检测方
  pread /proc/self/mem 时动态抹特征字节，如教学包 kernel-hide.kpm），frida 侧无路

教训：**改 build 脚本（generate-runtime.py）做字符串替换能产出静态全 0 的
server，但"全 0"正是 C 层被误伤的信号**——替换前先确认目标串在文件内
是否只有文本形态（grep -abo 命中处全部在 JS/rodata 文本区），C 层字节数组
虽可被 sed 命中但替换即死。

## 双检查法（判断产物字符串能否替换）

1. **dynsym 检查**：`llvm-readelf --dyn-syms <产物> | grep <串>` —— 在 .dynsym 的绝不能改
2. **客户端同串检查**：`strings _frida.abi3.so | grep <串>` —— 有 = wire，不能改
   （⚠️ "不在 dynsym ≠ 可替换"！frida_promise_impl 不在符号表但客户端同串）
3. **gresource/拼接检查**：编译路径类默认不动

替换后验证三连（缺一不可）：**枚举 → spawn → load**。
⚠️ 枚举 OK 不代表 spawn OK。

## 3-agent 交叉审计法（发现残留的高效手段）

并行 3 个子 agent：静态深挖（strings 全量分类）/ 检测面+协议边界（grep 客户端绑定）/
社区对照（strongR/Florida/rusda/phantom patch 源码逐条对比）。
教训：**"证伪清单"会自我固化** —— v4 全量崩 → 一批串进黑名单 → 后续轮次直接跳过 →
没人单独验证。每个候选串都应重跑客户端 grep 裁决，黑名单只能当线索不能当判决。