# 构建环境坑清单（16.5.7 全部实测，2026-08）

每一条都是真金白银的时间换来的。照抄可以避开约 3 个工作日的排错。

## 环境层

### 1. build.frida.re 旧 bundle 已下线
frida 定期清理旧版本预编译包，16.5.7 的 toolchain bundle 404。解法（20-build.sh 已内置）：
```bash
python3 releng/deps.py build --bundle=toolchain   # 本地构建，约 2 分钟
```
⚠️ 是 `--bundle=toolchain`，位置参数形式报 `unrecognized arguments`。
产物 `deps/toolchain-linux-x86_64.tar.xz`，configure 按 `toolchain-<identifier>.tar.xz` 找本地包。

### 2. `--build=build-a64` 是 identifier 错位陷阱
`MachineSpec.parse("build-a64")` → os="build"/arch="a64"（2-token 走兜底分支）。连锁错误：
- toolchain 缓存名 `toolchain-build-a64` vs `linux-x86_64`
- SDK bundle 名 `sdk-build-a64.tar.xz` 404 vs `sdk-linux-x86_64.tar.xz` 200
- NDK prebuilt 路径 `prebuilt/build-a64/`（不存在）vs `prebuilt/linux-x86_64/` ✓

**统一用 `--build=linux-x86_64`。**

### 3. frida fork meson 的确定性 bug（glib override 崩溃）
症状：`subprojects/glib/gobject/meson.build:104: ERROR: Tried to override glib-genmarshal
with a file that does not exist.`
根因：cross 构建时 build machine 的 subproject 产物在 `build/build.subprojects/`（
`is_build_only` 时 subdir 加 `build.` 前缀），但 `File.from_built_file(self.subdir, ...)`
用未映射 subdir → override 检查路径错位。
触发条件：`--without-prebuilds=sdk:build`。
**解法：不要禁用 sdk:build**，`sdk-linux-x86_64.tar.xz` 仍在服务器。

### 4. Python 必须 3.11
vendored meson 1.4.99 在 Python 3.10 下 `from .. import build` 报 ImportError。
Dockerfile 已固定 3.11 + update-alternatives。

### 5. Node ≥ 18
ubuntu 22.04 自带 12.22 报 "Need Node.js >= 18.0.0"。Dockerfile 装 20.18（npmmirror）。

### 6. valac 必须 frida fork
frida-core/meson.build 硬检查 `meson.get_compiler('vala').version().endswith('-frida')`。
toolchain 本地构建后自动满足（valac-0.58 = 0.58.0-frida），无需系统安装。

### 7. NDK r25c 是硬要求
`releng/env_android.py NDK_REQUIRED=25`。且官方 Linux 包只有 x86_64 工具链
（aarch64 变体 404 实测）→ 容器锁 amd64，Apple Silicon 走 Rosetta。

### 8. configure 和 make 两次都要 export ANDROID_NDK_ROOT
⚠️ 伪装性极强：agent/gadget 编完了，到 arch-support.bundle（compat/build.py）重跑
meson configure 才崩 `NdkNotFoundError`。20-build.sh 两次 docker exec 都已 export。

### 9. 容器时钟是 UTC
比宿主 CST 慢 8h，容器内文件时间戳与宿主机对照时别误判。

## 魔改层

### 10. sed 改引用不改文件名
mod 脚本对内容做替换，磁盘文件名不变 → configure 连环报
`File scllqk-agent.version does not exist`。
需要改名：`lib/agent/frida-agent.{symbols,version,def,x86.symbols}`、
`lib/gadget/frida-gadget.*`、`server/frida-server.{symbols,version,xcent,plist}`、
`src/linux/frida-helper-*.{vala,c,resources}`（10-source-mod.py 第 10 组 +
15-rename-meson-refs.py 兜底）。
⚠️ `frida-android.resources` 的引用**不匹配**替换模式，**不要改名**（改了报反方向错误）。

### 11. 下划线变体漏改（blob 函数名）
gresource 资源名 `frida-agent-64.so` 改成 `scllqk-agent-64.so` 后，vala 生成函数名自动变
`get_scllqk_agent_64_so_blob`，但调用处 `get_frida_agent_64_so_blob`（下划线）不被
连字符模式匹配 → 编译报 "The name `get_frida_agent_64_so_blob' does not exist"。
批量 `get_frida_agent_ → get_scllqk_agent_`、`get_frida_helper_ → get_scllqk_helper_`
（5 平台 host-session + helper-process，10-source-mod.py 已覆盖）。

### 12. compat/build.py 被排除规则跳过
路径含 "build" 的排除规则会跳过 compat/build.py，其 TARGET 常量
（HELPER/AGENT/GADGET/SERVER_TARGET + FILE 路径）还是 frida-* →
meson compile 报 "Can't invoke target `frida-helper`: target not found"。
手动改成 scllqk-*（约 20 处常量）。

### 13. g_set_prgname：16.5.7 只有 gum 层一处（勿照抄旧笔记改两层）

GLib 线程池前缀 = `"pool-" + prgname`。16.5.7 实测 `g_set_prgname ("frida")` 只在
`gum/gum.c:309` 一处；`src/frida-glue.c` 全树 0 命中（旧笔记说"两层"对 16.5.7 是错的，
grep 全树核实过）。漏 gum 层 = 真机线程名 `pool-frida` 残留（重灾区，静态扫描查不出来，
只有真机 /proc/task/*/comm 能发现）—— 10-source-mod 的 VERIFY #4 已对该残留做硬检查，
上游版本若漂移会直接 FAIL。

### 14. JS 层 esbuild 常量折叠
`'frida:' + 'rpc'` 在 bundle 时被折叠回 `"frida:rpc"`。
必须 `'frida:' + ['rpc',''].join('')`（join 调用不求值，不折叠）。
（phantom 项目用 String.fromCharCode 等价。）

## 产物层

### 15. 非等长替换撑破 ELF
`frida/node_ → scllqk/node_` 是 11→12 字节。产物 90 处替换后 ELF 损坏
（file 报 "too large section header offset"）。所有产物级替换必须等长 +
`assert len(old)==len(new)` 程序化校验（禁止手数）。排查：补刀后 `file` + readelf。

### 16. gmain/gdbus 验证要用词边界
`strings | grep -cE "gmain|gdbus"` 误报子串（g_main 相关符号）。
正确：`grep -cE "\bgmain\b|\bgdbus\b"`。patch 用 `(?<![A-Za-z0-9_])...(?![A-Za-z0-9_])`。

### 17. ⚠️ node_modules 不是 ninja 依赖（34 脚本的重建陷阱）
改完 npm 包（frida-java-bridge 等）后 make，ninja 认为 "no work to do"。
必须删 runtime 中间产物强制重建：
```
runtime.bundle.p/out-qjs/*.js  out-v8/*.js  + gum*-runtime.h + runtime.bundle
```
**并且 compat/arch-support.bundle.p/arm/ 下有独立一份 node_modules + 独立 runtime 产物，
两份都要改+删！** 否则 32 位 agent 变体和 server 内嵌资源残留旧串。
排查技巧：**server 里新旧串并存 = 内嵌的某个 agent 变体没重编**
（server 内嵌 4 个变体 32/64/arm/arm64）。

## 源码树位置对照（16.5.7 tag 实测）

| 改动 | 文件:行 |
|---|---|
| gum-js-loop | frida-gum/bindings/gumjs/gumscriptscheduler.c:117 |
| gum-%d | frida-gum/bindings/gumjs/gummemoryvfs.c:121 |
| gum-modify-thread-worker | frida-gum/gum/backend-linux/gumprocess-linux.c:1004 |
| prgname gum 层 | frida-gum/gum/gum.c:309 |
| frida-main-loop | frida-core/src/frida-glue.c:47 |
| prgname（16.5.7 仅 gum 层） | frida-gum/gum/gum.c:309（VERIFY #4 兜底） |
| frida-eternal-agent | frida-core/lib/agent/agent.vala:346/542/650 |
| frida-generate-certificate | frida-core/lib/base/p2p.vala:1090 |
| server-main-loop (darwin) | frida-core/server/server.vala:180 |
| helper-main-loop (darwin) | frida-core/src/darwin/frida-helper-service.vala:8 |
| gadget-tcp-%u / gadget-unix | frida-core/lib/gadget/gadget.vala:653/664 |
| 端口 27042/27052 | frida-core/lib/base/socket.vala:2-3 |
| HTTP 头 Frida/ ×3 | frida-core/lib/base/socket.vala:166/575/792 |
| frida:rpc vala ×3 | frida-core/lib/base/rpc.vala:20/73/102 |
| frida:rpc JS ×6 | gumjs runtime worker.js ×2 + message-dispatcher.js ×4 |
| memfd PathTemplate/资源名 | frida-core/src/linux/linux-host-session.vala:131-136/454-457 |
| agent blob 函数名 | linux-host-session.vala:126-129 + 各平台 host-session |
| SELinux 规则表/ensure | frida-core/lib/selinux/patch.c:44-45/85/92 |
| frida_memfd context | frida-core/src/linux/linjector.vala:281 |
| frida_file context | frida-core/lib/pipe/pipe.vala:170 |
| /frida- socket ×2 | frida-helper-backend.vala:1245 + frida-helper-process.vala:318 |
| helper 临时名 | frida-helper-process.vala:625/629 |
| re.frida.server | frida-core/server/server.vala:4 |
| entrypoint dlsym | linux-host-session.vala:429 + agent-container.vala:31 |
| 导出控制 4 文件 | lib/agent/frida-agent.{symbols,version,def,x86.symbols} + meson.build:29 |
| server 导出控制 | server/frida-server.{symbols,version,xcent,plist} |

## CI 断言：`grep` 无命中会打断 `set -euo pipefail`

`scripts/47-build-gadget-extra.sh` 第一版在断言阶段写：

```bash
n=$(grep -a -o -- "$pat" dist/scllqk-gadget.so | wc -l)
```

`pipefail` 下 `grep` 无命中返回 1，整条管道失败、脚本**在打印 ✗ 之前**就退出，
日志只剩 `[9/9] 断言` + `Process completed with exit code 1`，看不出是哪个串。
正确写法：

```bash
cnt() { { grep -a -o -- "$1" "$2" || true; } | wc -l | tr -d ' '; }
```

任何「期望为 0」的 grep 断言都要这样包一层。同一条规则适用于 30/39/41 之后的任何校验步骤。

## CModule 头文件加载器前缀 / 嵌入 C 源码不能乱改

`gumcmodule.c` 的 `gum_tcc_cmodule_load_header()` 用 NUL 包围的 `"/frida/"`
作为 include 路径前缀：

```c
if (g_str_has_prefix (name, "/frida/"))
  name += 7;
```

`49-patch-misc-strings.py` 曾把 `\x00/frida/\x00` 当“构建路径”等长替换，
结果所有 `new CModule("#include <gum/gumdefs.h>")` 都报
`include file not found`，Java bridge 初始化失败，spawn/attach 直接不可用。
**这个串禁止替换**；`49` 已删除该 pattern，CI 会断言它仍存在。

`-isystem /frida -isystem /frida/capstone` 同样是运行时路径：TCC CModule
用它找内置头文件（`stdarg.h` / `stdbool.h`），替换后 CModule 依然编译失败。
`49` 已删除该 pattern；`/frida/frida/` 也不再替换。

`32-patch-v2.py` 的 `Gum[A-Z]*` GType 随机化还会命中 CModule 源码里的
C 类型名（`GumTlsKey` / `GumInvocationContext`）。必须在替换前保护
`#include <...>` 所在的 JS 字符串/template literal，否则 CModule 编译同样失败。

## 临时脚本别放 /tmp：跑后台任务时会被清掉

现象：后台起 `python3 /tmp/hold_attach.py`，返回
`can't open file '/tmp/hold_attach.py': [Errno 2] No such file or directory`，
而脚本几分钟前才写过。

原因：Hermes 的 scratch/TMPDIR 清理策略会回收空闲条目；`/tmp` 在部分环境里同样
受管。做法：验证脚本一律放 `~/.hermes/cache/scratch/`（`TMPDIR` 指向那里），
或落进项目 `scripts/`，不要赌 `/tmp` 的生命周期。
