# 名字层：P1 / P2 / P3 落地记录

行为层（E1–E5、E1b）见 `docs/10-java-bridge-drop-hooks.md`。本文只讲**名字**：
把产物里能指向 frida 的内部命名换成身份词根，且不碰 wire 协议。

## 三条线

| 批次 | 脚本 | 改什么 | 机制 |
|---|---|---|---|
| P1 | `38-relabel-internal.py` | `Frida._java/_objc/_swift`、`_loadJava/_loadObjC/_loadSwift`、`…by frida-gadget` 文案、gadget worker 线程名 | **源码级**，构建前改 |
| P2 | `39-patch-enum-nicks.py` | 枚举 nick 前缀 `FRIDA_`（6 字节）/ `GUM_`（4 字节） | 产物级**等长**替换 |
| P3 | `41-patch-source-paths.py` | `__FILE__` 断言路径里的 `subprojects/frida-` | 产物级**等长**替换 |

为什么 P1 是源码级：`Frida._java` 在 `runtime/java.js` 赋值、`core.js` 读取；C 侧的
`_loadJava/_loadObjC/_loadSwift` 在 `gumquickcore.c`（QuickJS）与 `gumv8core.cpp`（V8）
**各注册一份**。只改一套时，另一个运行时下 `Java/ObjC/Swift` 会静默变成
`{available:false}` 的 stub——不报错，看起来像桥没加载。

## 判据与保护项

| 项 | 依据 |
|---|---|
| 枚举 nick 可改 | 来自 `g_enum_register_static`，源码里没有 `g_enum_from_string` / `g_enum_get_value_by_nick` 调用；改串不改值 |
| `FRIDA_V8_EXTRA_FLAGS` 必须保留 | `gumv8scriptbackend.cpp` 里真实 `g_getenv`，是用户可设的环境变量 |
| `__FILE__` 路径可改 | 只进 `g_assertion_message`；带扩展名的串才动，`frida-ctrl` / `frida-context` / `frida-portal` 保持原样 |
| `gum_*` 不可改 | CModule 运行时按符号名 `dlsym`，改名 = 废掉 CModule |
| `re.frida.*` / `frida:rpc` / `GET /ws` 不可改 | 跨进程 wire 常量 |

## 实测数字（server / agent / gadget）

| 面 | P2 前 | P2 后 |
|---|---|---|
| `FRIDA_` | 155 / 31 / ? | 2 / 1 / 1（只剩 V8 环境变量） |
| `GUM_` | 946 / 274 / 278 | 0 / 0 / 0 |

| 面 | P3 前 | P3 后 |
|---|---|---|
| `subprojects/frida-` | 82 条串 / 98 处（server）、30 条（agent）、27 条（gadget） | 0 / 0 / 0 |

`FRIDA_` 的残留数是**动态**的：等于 `FRIDA_V8_EXTRA_FLAGS` 的出现次数，门禁就是这么断言的。

## 门禁

`build.yml` 在 postbuild 链后依次执行 39、41，然后断言：

```
GUM_ 必须为 0
FRIDA_ 残留数 == FRIDA_V8_EXTRA_FLAGS 出现数
subprojects/frida- 必须为 0
P1 旧名（Frida._java 等 7 个）必须为 0
```

任何一条不满足即构建失败。这样「某次改动把某个面悄悄改回来」会当场暴露。

## 验收状态

| 批次 | 静态 | 真机 |
|---|---|---|
| P1 | ✅ | ✅ `accept3` 10/10（Java getter 链、spawn、replace、deopt） |
| P2 | ✅ | ✅ `accept3` 10/10（重启设备后复测） |
| P3 | ✅ | ❌ **未完成**：设备 zygote 被反复 spawn 探测搞崩，先记录，待重启后补验 |

P3 是纯字符串替换（不改代码路径），风险理论上最低，但**在真机跑通之前不写"已验证"**。

## 设备态坑：zygote 会被 spawn 探测搞崩

- 现象一（server 级）：`enumerate_processes` 正常，任何 `dev.spawn()` 抛
  `TimedOutError`。按端口 pid `kill -9` 重启 server 即可恢复。
- 现象二（zygote 级）：连 `am start` 都起不来任何 App，logcat 报
  `Failure starting process <pkg>` +
  `NullPointerException: … Process$ProcessStartResult.pid on a null object reference`，
  `ps` 里 32 位 `zygote` 消失。frida spawn 是在 zygote 里装 fork 钩子的，
  半装状态会让 fork 返回 null。**只能重启设备**。
- 纪律：重启后每次只跑一轮干净验收；探测性 spawn 尽量用 attach 代替；
  两次 spawn 之间留间隔，失败一次就先查 `am start` 是否还正常。

## 与行为层的关系

两层独立：行为层删的是「会不会去 hook libart」，名字层删的是「静态扫到 frida 的命名」。
只做名字层，`art::Dbg::` 之类的行为痕迹仍在；只做行为层，`FRIDA_*`/`GUM_*`/
`subprojects/frida-` 仍会出现在 `strings` 里。
