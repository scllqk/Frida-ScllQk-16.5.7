# 14 · 把 KPM text-shadow 接到真实 Java bridge

> 适用产物：`scllqk-server` / `scllqk-agent.so` / `scllqk-gadget.so`
> 脚本：`scripts/50-text-shadow-java-bridge.py`
> ABI：`wxshadow` v1.8.0+ 的 `0x45820 / 0x45821 / 0x45822`

## 为什么不能直接加载 `_agent(1).js`

`_agent(1).js` 是一个**独立打包的 Java bridge**，它自己的 `TextShadowProtector`
会包住自己的 `Interceptor.attach`。但正常 Frida 会话里 `Java` 已经由 Frida
内置的 `frida-java-bridge` 提供；把 `_agent(1).js` 当普通脚本 `-l` 加载，实际
Java 调用仍可能落到内置 bridge（或两个 bridge 混用），因此看不到
`wxshadow: created page`，`libart` 入口字节也没有变化。

真正要改的是构建期打进 `runtime.bundle` 的
`node_modules/frida-java-bridge/lib/android.js`。

## 注入点

`50` 在 `android.js` 的 `module.exports = {` 之前插入一个自包含包装器：

| 被包装的 API | 作用 |
|---|---|
| `Interceptor.attach` | 记录 target，保存该页 clean 副本；若页已保护先 `UNPROTECT` |
| `Interceptor.replace` | 同上 |
| `Interceptor.flush` | 原 flush 落盘后，对所有 dirty 页调 `PROTECT(pc, orig)` |
| `Memory.patchCode` | 原 patch 前 `UNPROTECT`，patch 后立即 `PROTECT` |
| `Interceptor.detachAll` | 先 detach，再 `UNPROTECT` 所有页，避免 shadow 里留下已撤销的补丁 |

顺序必须保持：

```
save clean page
  -> unprotect page (if active)
  -> original Interceptor/patchCode writes patched live page
  -> prctl(0x45820, pc, clean_page)
       shadow = patched live page (execution)
       clean  = original page     (data read / /proc/pid/mem)
```

`PROTECT` 必须在补丁**之后**调用；反过来 shadow 会保存未补丁页，hook 不生效。

## 覆盖范围与边界

- 只处理 `libart.so` / `libdvm.so` 的代码页；`ArtMethod` 堆对象、Java 缓存文件、
  `epoll_wait` 等非 libart patch 不碰。
- 只启用 `linux / arm64 / 4096` 页；16K 页设备与 KPM `text-shadow` 的 ABI 不匹配。
- KPM 未加载或返回负值时，包装器只打印一次 `[ts] unavailable`，然后静默降级，
  不阻断 Java hook。
- **不要在 Java bridge 模块加载时调用 `prctl(0x45822)`（CLEAR）做支持性探测。**
  这个 prelude 会在所有加载 `frida-java-bridge` 的进程里执行；scllqk-server 的
  preload 路径会把 agent 带进 `system_server`，在 Android 14 上实测 CLEAR 的
  内核 teardown 路径会触发 `system_server` watchdog/abort（`Signal Catcher`
  `sig:6`，随后 `critical svc ... exit with 6`）。现在探测改为惰性：第一次真正
  `PROTECT` 返回错误时才禁用，安装期不做任何 KPM 调用。
- **补丁失败时不能进入 `protectDirty()`。** `installLaunchTimeoutRemovalInstrumentation()`
  在 stock Frida 上也会抛 `Error: invalid address`；原包装器在调用
  `Memory.patchCode` 前就登记 PC/dirty，并在 `finally` 里无条件 PROTECT，
  等于把“没打成功的页”交给 KPM。现在只有 `attach` / `replace` /
  `patchCode` 真正成功后才登记并 PROTECT，失败路径直接清掉 dirty 并原样抛出。
- **不要把这个 prelude 安装进 `system_server` / `zygote`。** 实测 KPM 未加载时，
  新 server 仅启动一段时间后仍会让 `system_server` 出现
  `Signal Catcher`/`sig:6` 并重启；同版本去掉包装器的旧 server 和 stock
  `frida-server` 均稳定。prelude 现在先读 `/proc/self/cmdline`，命中
  `system_server` 或 `zygote` 直接返回，只在目标 App 进程里安装。
- **安装赋值本身必须包 try/catch。** 2026-12-04 抓到 system_server tombstone：
  `TypeError: Cannot assign to read only property 'attach' of object '#<Object>'`
  at `wzzbq/node_modules/wzzbq-java-bridge/lib/android.js:2191`，随后
  `Signal Catcher`/`sig:6`。preloaded system_server 的 `Interceptor` 是只读对象，
  `Interceptor.attach = ...` 会直接抛 TypeError。现在整个安装块失败就返回，
  绝不把异常漏进 Java bridge 初始化；`/proc/self/cmdline` 读不到时也 fail closed。
- **不解决**：匿名可执行段（Frida trampoline）、linker list、smaps、zygote 分段。
  这些仍需要 KPM 侧或 loader 侧处理，不能靠本包装器。

## 与 34b 的关系

`34b` 默认删掉 `interp` / `oat` / `pretty` / `gc` 等 libart hook 安装器，这些
页本来就不会再被 patch；仍保留的 `ArtQuickEntrypoints`、替换方法 trampoline、
`ensureArtKnowsHowToHandleReplacementMethods` 等路径由本包装器覆盖。
`drop_hooks=none` 时覆盖更完整，但行为面也更大，按目标取舍。

## 构建

`build.yml` 在 34/34b 之后、`make` 之前：

```yaml
python3 scripts/50-text-shadow-java-bridge.py src/frida-mod
python3 scripts/50-text-shadow-java-bridge.py src/frida-mod --check
```

`47-build-gadget-extra.sh` 的第二次构建同样在 34b 后插入这两行。
脚本会删除 `gumquickscript-runtime.h` / `gumv8script-runtime.h` /
`runtime.bundle` / `out-qjs` / `out-v8`，强制 ninja 重编 Java bridge；
node_modules 不是 ninja 依赖，不删会出现“源码改了、产物没变”。

## 非真机验证

1. `python3 scripts/50-text-shadow-java-bridge.py <tree> --check`：
   每个 `android.js` 都含 marker、`0x45820`、`Interceptor.attach`、`Memory.patchCode`，
   且 `node --check` 通过。
2. 本地 mock harness（当前结果）：

```json
{
  "patchOnlyLog": ["COPY:0x300000<-0x100000", "PATCH:0x100200:16", "CODE_ONLY", "PRCTL:284704:0x100000"],
  "attachLog": ["PRCTL:284705:0x100000", "ATTACH:0x100100", "FLUSH", "PRCTL:284704:0x100000", "PRCTL:284704:0x100100"],
  "patchLog": ["PRCTL:284705:0x100000", "PATCH:0x100100:16", "CODE", "PRCTL:284704:0x100000", "PRCTL:284704:0x100100"]
}
```

   说明 `Memory.patchCode` 单独使用时也会在 patch 后 `PROTECT`（这条路径是
   `instrumentArtQuickEntrypoints` 的主路径，不能漏）；已保护页再次 patch 时先
   `UNPROTECT`，再按页内所有 PC 重建 shadow。

3. 真机（待做，手机当前被占用）：
   - 加载 `wxshadow-v1.8.0-text-shadow.kpm`
   - `Java.perform` + 一个 `implementation` hook
   - `dmesg | grep 'created page'` 应出现 libart 页
   - 外部 `/proc/<pid>/mem` 读同一页应为 clean（patch 前字节）
   - 同进程 `Memory.readU8` 也应为 clean，但 hook 仍命中
