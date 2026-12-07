# 09 · Zygisk 与 frida 的 SELinux 冲突（必读）

> 现象：装了任何 Zygisk 实现（OnyxZygisk / ZygiskNext …）之后，scllqk-server
> 能启动、能监听、HTTP 也正常，但客户端一连接就 `Agent connection closed
> unexpectedly`；换成官方 frida-server 同样失败。
> 结论：**与 frida 版本、与魔改无关**，是 KernelSU 的 sepolicy 机制与 frida
> 的运行时策略注入打架。

## 一、因果链（2026-11-12 实测）

```
启用 Zygisk 实现（Onyx / ZygiskNext 都算）
  → 它的 sepolicy.rule 由 KernelSU 在 post-fs-data 阶段打进内核策略
     （Zygisk 必须往 zygote 注入 .so 并执行匿名内存，硬需求）
  → 此后 /sys/fs/selinux/policy 读取返回 EINVAL
     （stat 有大小 2166370 B，dd 读到 0 B）
  → frida 启动时要读这份 policy，把自己的 <label>_<mfdtype> / <label>_file 类型
     和 `domain self:process execmem` 规则写回内核；读不到就直接放弃
  → agent memfd 打不上标签，内核日志：
     SELinux: Context u:object_r:<label>_<mfdtype>:s0 is not valid (left unmapped)
  → agent 加载失败 → 客户端看到 Agent connection closed
```

决定性证据：内核日志里出现的是**本版随机词根**（例如 `eqwksqze`），说明 frida
确实尝试打标，只是类型不在策略里。

对照：小米 6（无 KSU 策略补丁）上 `/sys/fs/selinux/policy` 可正常读，
同一份二进制完整通过（枚举 / spawn / Java 3.5 万类 / RPC）。

## 二、解法：独立 KSU 模块补规则

不在 frida 侧改内核策略，而是由 root 侧在开机时把需要的类型和 allow 规则
直接加进去 —— frida 的 `setfilecon` 就能成功。

CI 每次构建都会用**同一份 `build-identity.json`** 生成：

```
frida_sepolicy-<label>.zip     ← KSU / APatch 直接刷
  ├── module.prop
  └── sepolicy.rule
```

`sepolicy.rule` 内容（`<label>` 为本版词根，`<mfdtype>` 为独立 6 字随机后缀）：

```
type <label>_file file_type
typeattribute <label>_file mlstrustedobject
type <label>_<mfdtype> file_type
typeattribute <label>_<mfdtype> mlstrustedobject

allow su <label>_file dir { search }
allow su <label>_file file { open read getattr execute map }
allow su <label>_<mfdtype> file { open read write getattr execute map }
allow su su process execmem
```

> 权限收窄到 `su` 域（frida 源码里那条是给 `domain` 全体的），不额外扩大攻击面。
> server 从 `su` 起，够用；若日后要让 gadget 注入普通 App，需要再加
> `allow untrusted_app ...`。

### 部署

```bash
# 1. 刷模块（任选其一）
#    a) root 管理器里"从本地安装"选 zip
#    b) adb 手工放：
adb push frida_sepolicy-<label>.zip /data/local/tmp/
adb shell su -c 'ksud module install /data/local/tmp/frida_sepolicy-<label>.zip'
#    或手工建目录：
adb shell su -c 'mkdir -p /data/adb/modules/frida_sepolicy && \
  unzip -o /data/local/tmp/frida_sepolicy-<label>.zip -d /data/adb/modules/frida_sepolicy'

# 2. 必须重启（sepolicy.rule 只在 post-fs-data 阶段应用）
adb reboot

# 3. 验证
adb shell su -c '/data/local/tmp/scllqk-server -P -l 0.0.0.0:33333 &'
adb shell su -c 'grep -c memfd /proc/$(pidof scllqk-server)/maps'   # 应 > 0
frida-ps -H 127.0.0.1:33333
```

### 注意

- **必须与同版 server 配对**：`<label>` 每版构建都不同（深度随机化）。
  用错版本的 zip，规则加的是别的类型名，等于没加。
- 规则只在开机时应用，改完必须重启。
- 规则写错可能影响开机策略加载。首次上机建议先在测试机验证；
  出问题可 `adb shell su -c 'rm -rf /data/adb/modules/frida_sepolicy'` 后重启恢复。

## 三、为什么不改成"frida 侧跳过打标"

那是最初的方案 B：policy 读不到时跳过 `setfilecon`。它能消掉"静默断链"，
但能否真正加载 agent 取决于 `su` 域是否已有 `execmem` —— 不可控。
由 root 侧补规则是确定性的，所以作为主方案保留 B 作为后续降级项（让失败可诊断）。

## 四、2026-11-12 现场两处修正

### 4.1 root 域不是 `su`，是 `ksu`

```
adb shell su -c 'id -Z'  →  u:r:ksu:s0
```

KernelSU / BakaSU / SukiSU 的 root 域实际叫 `ksu`；Magisk / APatch 才是 `su`。
规则只写 `allow su ...` 时，类型虽然加进了策略（`chcon` 能成功），但**权限没授给
真正跑 server 的域**，agent 仍然加载失败。所以生成器对 `su` 和 `ksu` 都出规则。

判据：`chcon u:object_r:<label>_file:s0 <file>` 静默成功 = 类型存在；
用 `zzznope_file` 之类不存在的类型做对照，内核会打 `is not valid (left unmapped)`。

### 4.2 B 补丁：policy 读不到时不再致命（`scripts/16-selinux-fallback.py`）

> **2026-12-02 更新**：本构建链已不再调用 `16`。保留本节作为历史方案与真机反证：
> 它跳过打标后 memfd 实际停在 `u:object_r:tmpfs:s0`，Enforcing 下 agent 加载失败。
> 现在由 `10` 的随机字面量负责打标，`17` 只负责不读/不写 policy。

| 改动点 | 内容 |
|---|---|
| `lib/selinux/patch.c` | 新增 `frida_selinux_policy_patched` 状态位；导出 `frida_selinux_memfd_context()` / `frida_selinux_file_context()`，策略没打成功时返回 NULL |
| `lib/selinux/frida-selinux.h` | 两个新函数声明 |
| `vapi/frida-selinux.vapi` | 新增，让 Vala 能调用上面两个函数（`--pkg=frida-selinux`） |
| `lib/selinux/meson.build` | `frida_selinux_vala_args` 追加 `--pkg=frida-selinux` |
| `src/linux/linjector.vala` | 三处置标 → `ctx != null` 守卫 |
| `lib/pipe/pipe.vala` | 一处置标 → 同上 |

效果：策略打不上时跳过打标（由 root 侧模块提供类型与权限），而不是带着无效标签
继续跑；同时失败路径会留下可诊断的痕迹，不再只有一句
`Agent connection closed unexpectedly`。

### 4.3 根因层：不读也不写 policy（`scripts/17-skip-selinux-write.py`）

B 补丁只处理"读不到 policy"的失败分支；policy **可读**时 frida 仍会走完整的
"读 `/sys/fs/selinux/policy` → 内存改规则 → 写回 `/sys/fs/selinux/load`"路径。
高版本 Android 上这次写回会让 `NETLINK_ROUTE` / `NETLINK_GETNEIGH` 的位在恢复时
丢失（文章第 02 检测面），且这是独立的行为层痕迹，改名挡不住。

既然 37 模块已在开机阶段预置全部类型与 allow，frida 无需再改策略。`17` 在
`frida_selinux_patch_policy()` 开头直接 `return`：

| 变化 | 结果 |
|---|---|
| 不再 `g_file_get_contents ("/sys/fs/selinux/policy")` | 没有 policy 读取行为 |
| 不再 `frida_save_policy ("/sys/fs/selinux/load")` | 没有写回 → 无 netlink 位丢失 |
| `17` 跳过整个 policy patch，官方那组通用规则也没了 | `37` 补上 `$self fd use` / `unix_stream_socket` / `process sigchld` / `shell_data_file` / `zygote_exec`，否则 agent 回连失败 |
| 不再有状态位/context helper（`16` 退出构建链） | `setfilecon` 直接用 `10` 写入的随机字面量 `u:object_r:<label>_<mfdtype>:s0` |
| memfd 仍打标为 `<label>_<mfdtype>` | 由 37 模块的 `allow ksu <label>_<mfdtype> file {... map}` 授权，**不能跳过打标** |

**真机反证（2026-12-02，8T / Android 14 / Enforcing）**：早期版本把状态位留 FALSE，
memfd 实际标签是 `u:object_r:tmpfs:s0`（`stat -L /proc/<pid>/fd/N`），
`dlopen failed: couldn't map "/memfd:xxx" segment 2: Permission denied`；
Permissive 下同一构建枚举正常。所以必须保留 `10` 写入的打标字面量，`17` 只跳过读写。

**配对要求**：未装同版 `frida_sepolicy-<label>.zip` 时，`setfilecon` 直接因未知类型失败，
agent 加载失败；没有降级兜底。集成顺序固定为 `10 → 38 → 45(gadget) → 17 → 15`，
`17` 必须在 `10` 之后（`10` 负责写随机 label 字面量）。workflow 和 `47` 第二次构建
都已接入，并有 `--check` 断言。

## 五、2026-11-12 终态：三处修正缺一不可

在 8T（KB2003 / Android 14 / BakaSU v4.2.0-rc3）上逐项验收后确认，只有三条同时到位才可用：

| # | 修正 | 不做会怎样 |
|---|---|---|
| 1 | 规则覆盖 `ksu` 域（不只 `su`） | 类型能建、`chcon` 也成功，但真正跑 server 的域没有权限 |
| 2 | 补 `allow <dom> <dom> file {...}` + `execmem` | B 补丁跳过打标后，memfd 没有专用标签，标签就是自身域类型，缺这条直接 `dlopen ... Permission denied` |
| 3 | 模块内 `post-fs-data.sh` 自己 `ksud sepolicy apply` | 该 KernelSU 版本开机只应用了 type/typeattribute，`allow` 行没生效；重启后必须手动 apply 一次才恢复 |

### 5.1 判断工具

```bash
# 类型是否真的进了内核策略：真实类型静默，对照类型会打印 not valid
adb shell su -c 'chcon u:object_r:<label>_file:s0 /data/local/tmp/x; chcon u:object_r:zzznope_file:s0 /data/local/tmp/y'
adb shell su -c 'dmesg | grep -E "not valid" | tail -3'
```

### 5.2 B 补丁的可观测收益

打补丁前：`Agent connection closed unexpectedly`（无任何线索）。
打补丁后：`dlopen failed: couldn't map "/memfd:xxx (deleted)" segment 2: Permission denied`
—— 直接指向 SELinux 与 memfd exec 映射，排查从数小时缩到一次 `setenforce 0` 对照。

### 5.3 未标注 memfd 反而是隐收益

B 补丁跳过 `setfilecon` 后，memfd 的标签是 `u:r:ksu:s0`，不再出现任何自定义类型：

```
/proc/<pid>/fd/9 -> /memfd:ycnnqbc (deleted) : u:r:ksu:s0
```

检测方从 fd 标签里看不到 `<label>_<mfdtype>`，比原来更干净。
