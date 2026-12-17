# Frida-ScllQk-16.5.7

frida 16.5.7 反检测魔改编译工具链（ScllQk 定制版）。所有构建都在 GitHub Actions 上完成，
Release 发布 server / gadget 两件套 + 一个 KSU 补丁模块（agent 只留在 workflow artifact 里）：

| 产物 | 说明 |
|---|---|
| `scllqk-server` | 服务端，唯一需要部署的文件（helper/agent 编译期内嵌，运行时走 memfd） |
| `scllqk-gadget.so` | gadget 形态（喂给 ZygiskGadget，只支持 attach） |
| `frida_sepolicy-<词根>.zip` | KSU 模块：给 `su`/`ksu` 域补 `allow`，解决 Zygisk 装了之后 policy 读不到 |
| `build-identity.json` | 本次构建的身份词根表（label / mfdtype / java / gadget / memfd…） |
| `md5sums.txt` | 产物校验和 |

流水线：

```
第一次构建（server / agent / gadget 基础版）：
00-fetch-source → 10-source-mod → 38-relabel-internal → 17-skip-selinux-write
              → 15-rename-meson-refs → 75/76 → 79/80 → 20-build → 34/34b/50 → make
              → 30-postbuild(31/32/33/35/36) → 39/41 → 49

第二次构建（只出 gadget 强化版，47-build-gadget-extra.sh）：
重铺源码 → 10 → 38 → 79/80 → 45(B1-B3/D1) → 17 → 15 → 20-build → 34/34b/50
              → 30-postbuild → 39 → 41 → 46(gtypes) → dist/scllqk-gadget.so

37-gen-sepolicy → Release（server + gadget + zip）
```

`45`/`46` 只作用在 gadget：前者改 gum/core 的共享代码（信号表、exit-monitor），
后者做 GType/log domain/路径的等长改名。这两项没在 server 上验证过，所以不混进
第一次构建。`dist/gadget-gtypes.json` 记录本次 gadget 的等长词根映射，便于复现与审计。

## 快速开始

```bash
# 客户端（本机）
conda env frida1657  # frida 16.5.7 python 绑定

# 构建（CI，不需要本地工具链）
gh workflow run build.yml -R scllqk/Frida-ScllQk-16.5.7 --ref main \
  -f target_host=android-arm64 -f make_release=true \
  -f drop_hooks=jdwp,interp,oat,pretty,gc,jdwpsym

# 拉产物（release 直链经常 TLS 超时，用 assets API 更稳）
TAG=scllqk-16.5.7-android-arm64-<run_id>
ID=$(gh api repos/scllqk/Frida-ScllQk-16.5.7/releases/tags/$TAG \
     --jq '.assets[] | select(.name=="scllqk-server") | .id')
gh api -H "Accept: application/octet-stream" \
  repos/scllqk/Frida-ScllQk-16.5.7/releases/assets/$ID > scllqk-server

# 部署 + 验收：文件名用本次 identity 的随机词根，不用固定名
# -P 必带：禁用 preload，避免 agent 预加载进 zygote 后污染所有 App
NAME=$(python3 -c 'import json;print(json.load(open("build-identity.json"))["roots"]["helper"])')
adb push scllqk-server /data/local/tmp/$NAME
adb shell "su -c 'chmod 755 /data/local/tmp/$NAME'"
adb shell "su -c 'nohup /data/local/tmp/$NAME -P -l 0.0.0.0:33333 >/dev/null 2>&1 &'"
adb forward tcp:33333 tcp:33333
python3 scripts/40-verify-real-device.py 127.0.0.1:33333 com.android.settings
```

`drop_hooks` 是逗号分隔的字符串（不是枚举），可选：
`jdwp` `interp` `oat` `pretty` `gc` `jdwpsym`；未知项由 `34b` 直接报错退出。
**默认值已是全六项**（此前仅 `jdwp`，导致 PrettyMethod/OAT/GC 等 libart hook 仍在）；
要回退单项就显式传少了那项的字符串，完全不删传 `none`。

## 三层魔改

### 1. 行为层 —— 删掉 libart hook 安装器

`scripts/34b-drop-libart-hooks.py` 按项删除 `frida-java-bridge` 里对 ART 的 hook 安装代码，
每项可单独开关、fail loud，版本锁定 6.3.6：

| 开关 | 删掉的东西 | 效果 |
|---|---|---|
| `jdwp` (E4/E6/E7) | `JdwpAdbState`、`startJdwp()`、`gRegistry` 相关探测 | 进程不再尝试启用 JDWP |
| `interp` (E1) | `interpreter6DoCall` 解释器 hook | 解释执行阶段无 libart 改写 |
| `oat` (E2) | `GetOatQuickMethodHeaderInlineCopies` 整段扫描（161 行） | 不再扫描 OAT 内联副本 |
| `pretty` (E5) | `prettyMethod` 的 `Interceptor.attach` | 只留符号解析；代价是 `QuickDeliverException()` 空帧兜底消失 |
| `gc` (E3) | GC 三处 hook（`RunFlipFunction` / `CopyingPhase` / `MarkingPhase` 整块 if/else） | 不再挂 GC 阶段回调 |
| `jdwpsym` (E1b) | `gRegistry`/`gDebuggerActive` 符号表条目 + 重写 `requestDeoptimization` | `art::Dbg::` 字符串与 deopt 分支统一走 Instrumentation；单跑时自动带上 `jdwp`，否则 `startJdwp()` 会留 3 处 `art::Dbg::` |

判据是**字符串归零断言**，不是删了多少行（E5 只删 1 行、E3 删 24 行）。

### 2. 名字层 —— 静态面去指纹

| 脚本 | 改什么 | 量级 |
|---|---|---|
| `38-relabel-internal.py` | `Frida._java/_objc/_swift`、`_loadJava/_loadObjC/_loadSwift`（QuickJS + V8 两套引擎）、`…by frida-gadget` 文案、gadget 线程名 `frida-gadget` | server 4/4/4 + 6，agent 2/2/2 + 3，gadget 线程名 1 |
| `39-patch-enum-nicks.py` | 枚举 nick 前缀 `FRIDA_`（5+1 字节）/ `GUM_`（3+1 字节）等长替换 | 155→2（保留 `FRIDA_V8_EXTRA_FLAGS`）、946→0 |
| `41-patch-source-paths.py` | `__FILE__` 断言路径里的 `subprojects/frida-` 等长替换 | server 82 条/98 处，agent 30 条 |
| `49-patch-misc-strings.py` | A 档杂项：`frida_context`、sourceURL、`re.frida.server`、`frida-portal` 文案、`linjector` | 全部等长；**保留** `/frida/frida/`、NUL `/frida/`、`-isystem /frida`（TCC CModule 运行时路径） |

理由与边界：

- 枚举 nick 来自 `g_enum_register_static`，只用于调试/反射；源码里没有
  `g_enum_from_string` / `g_enum_get_value_by_nick` 调用，改名不影响查找；
- 源码路径只出现在 `g_assertion_message`，不参与资源拼接；
- `FRIDA_V8_EXTRA_FLAGS` 是真实环境变量（`gumv8scriptbackend.cpp` 的 `g_getenv`），整串保留；
- `frida-ctrl` / `frida-context` / `frida-portal` 单独成串，来源未定（可能是线程名或文案），暂不动。

### 3. SELinux 降级（B 方案）

装了任何 Zygisk 实现（OnyxZygisk / ZygiskNext）后，KernelSU 会在 `post-fs-data` 往内核策略里
加类型与 `execmem`，此后 `/sys/fs/selinux/policy` **读不到**（EINVAL），frida 原本的
「给 memfd 打 `*_memfd` 标签」必然失败，表现为 `agent connection closed unexpectedly`。
（当前版本已把固定 `_memfd` 后缀改成每版随机的 `<mfdtype>`，见 `36`/`37`。）

三处根因修复（第 1 项已随 2026-12-02 的改动退出构建链，保留脚本仅供对照）：

1. `scripts/16-selinux-fallback.py`（历史方案，不再调用）：policy 读不到时跳过 `setfilecon`，
   失败时打印真实原因；memfd 落到自身域（`u:r:ksu:s0`）。真机证明此路径不可用
   （memfd 实际停在 `u:object_r:tmpfs:s0`，Enforcing 下 agent dlopen 失败），已改由
   第 3 项 + `10` 的随机字面量打标；
2. `scripts/37-gen-sepolicy.py`（生成 KSU 模块）：`su` + `ksu` 双域、补
   `allow <dom> <dom> file {…}` 与 `process execmem`，并自带 `post-fs-data.sh` 自 apply
   （该版 KSU 开机只应用 `type`，不应用 `allow`）。2026-12-02 起还补齐了 Frida 原本
   policy patch 注入的通用规则（`$self fd use` / `unix_stream_socket` / `process sigchld`
   / `shell_data_file` / `zygote_exec`）——`17` 完全跳过 policy patch 后，这些规则没人加，
   agent 回连会被 SELinux 掐断。另新增 `domain` 级规则：spawn 时 agent 在 App 域而非
   `su`/`ksu`，只授权后者时 `frida-ps -a` 能过但 spawn 必失败；helper memfd 保持
   `tmpfs` 标签，也需要 `domain -> tmpfs file`。热加验证过，补齐后 spawn+attach 成功。
3. `scripts/17-skip-selinux-write.py`（新增，根因层）：既然 37 模块已预置全部类型与
   allow，frida 根本不需要读 `/sys/fs/selinux/policy` 再写回 `/sys/fs/selinux/load`。
   现在 `frida_selinux_patch_policy()` 开头直接返回 —— 既不再产生 policy 写回带来的
   `NETLINK_ROUTE`/`NETLINK_GETNEIGH` 位丢失（文章第 02 检测面），也少一个 SELinux
   写内核的行为痕迹。memfd 打标继续用 `10-source-mod.py` 写入的随机字面量
   `u:object_r:<label>_<mfdtype>:s0`——**不能跳过打标**：2026-12-02 真机实测，
   memfd 停在 `u:object_r:tmpfs:s0` 时 Enforcing 下 agent `dlopen` 报
   `segment 2: Permission denied`，Permissive 下则正常。
   **因此 server/gadget 必须与同版 `frida_sepolicy-<label>.zip` 配对使用**；
   本构建链不再调用 `16` 的 helper/降级分支，未装该模块时 setfilecon 直接失败。

规则文件对 frida 版本不敏感：真正生效的是 4 条纯域级 `allow`，任何 16.x server 配任何一版 zip 都能跑。

## 目录

```
scripts/
  00-fetch-source.sh        拉 16.5.7 源码 + 复制魔改树
  10-source-mod.py          源码级魔改（10 组改动 + VERIFY 自检）
  15-rename-meson-refs.py   meson 引用的 scllqk-* 文件名对齐
  16-selinux-fallback.py    B 方案：policy 读不到时跳过 memfd 打标
  17-skip-selinux-write.py  根因层：完全不读/不写 policy（配合 37 模块）
  20-build.sh               本地 Docker 编译（CI 用 20-build-native.sh）
  30-postbuild-patch.sh     补刀链总装 + 静态验证
  31/32/33/35               字符串、GType、quark、static 符号等长随机化
  34-patch-java-bridge.py   Java/ObjC 层 npm 包清洗
  34b-drop-libart-hooks.py  按项删除 libart hook 安装器（行为层）
  36-identity-config.py     生成 build-identity.json（身份词根）
  37-gen-sepolicy.py        生成 KSU sepolicy 模块 zip
  38-relabel-internal.py    JS 内部句柄 + gadget 文案/线程名
  39-patch-enum-nicks.py    枚举 nick 前缀等长替换
  40-verify-real-device.py  真机验收（枚举/spawn/attach/并发/RPC/异常/重连）
  41-patch-source-paths.py  __FILE__ 路径里的 subprojects/frida-
docs/                       原理 / 魔改点 / 验证 / wire 边界 / 坑清单 / Java 桥删项记录
```

## 验收矩阵（8T，Android 14 / API 34）

| 项 | 构建 | 全链路 `accept3` | 专项 |
|---|---|---|---|
| E4 jdwp | `43187326560` | 10/10 | — |
| E1 interp | `43208064848` | 10/10 | replace=1 ctor=1 native=1 |
| E2 oat | `43211370221` | 10/10 | 四标记归零 |
| E5 pretty | `43212616293` | 10/10 | 名字渲染 + 200 轮 JNI 异常 |
| E3 gc | `43214721385` | 10/10 | 6 轮 GC pre=1 post=6 |
| E1b jdwpsym | `43219096017` | 10/10 | deoptAll/deoptMethod/after 全 ok |
| P1 名字层 | `43224258694` | 10/10 | Java getter 链无回归 |
| P2 枚举 nick | `43227704843` | 10/10（重启后） | GUM_ 0 / FRIDA_ 只剩 V8 环境变量 |

`accept3` 十项：枚举进程/应用、spawn+Java+RPC、保活 6s、detach 原因、attach 运行中进程、
两路并发、异常脚本容错、断开重连、清理。

注意：反复 spawn 后 zygote 会残留坏状态，表现为子进程 `pre-initialized` 段 SIGSEGV、
server 报 `TimedOutError`；**重启设备即恢复**，不是二进制回归（已用旧版二进制对照确认）。

## 有意保留（客户端 wire 协议依赖）

`re.frida.*` D-Bus 接口名、`frida:rpc`（运行时拼接）、`GET /ws`、`re.frida.Error.*`、
`gum_*` C 符号面（CModule 靠 `dlsym` 解析，改名 = 废掉 CModule）。

## 尚未覆盖

- `gum_*` 758 处、`gdbus` 38 处、`frida-ctrl`/`frida-context`：收益低或代价高，暂不动；
- 结构面：libart 段被改 `rwx`、`TracerPid`、`/proc/self/map_files` —— 属注入行为与内核视角，
  字符串层无解，需要 KPM / 换载体；
- API<30（Android 7–11）无真机可验：手头 8T=API 34、MI6=API 35。

## 免责声明

仅用于授权安全测试与研究。请遵守当地法律法规。
