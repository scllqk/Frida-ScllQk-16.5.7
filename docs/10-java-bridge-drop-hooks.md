# 10 · Java Bridge 行为面削减（E1–E5）落地记录

> 适用产物：`scllqk-server` / `scllqk-agent.so`（frida 16.5.7 + frida-java-bridge 6.3.6）
> 执行方式：`scripts/34b-drop-libart-hooks.py --items jdwp,interp,oat,pretty,gc`
> 开关可逐项组合，构建参数 `drop_hooks=jdwp,interp,oat,pretty,gc`

## 一、为什么要删

改 libart 的痕迹不在字符串层，而在**行为层**：脚本一启动，bridge 就会往 `libart.so`
上装 Interceptor hook / 解析 ART 内部符号。反注入方只要 hook 一次 `Interceptor.attach`、
或对比 `libart.so` 的 inline 补丁、或检查 `art::Dbg::*` 符号被谁引用，就能判定"有人挂了 Frida"。

因此这组改动是**减少行为面**，不是改名字：删掉 bridge 主动安装的那些 libart hook，
保留 `ensureArtKnowsHowToHandleReplacementMethods` 这类功能性机制。

## 二、逐项说明（与 34b 的 `--items` 对齐）

| 编号 | 项 | 删除内容 | 行为影响 | 风险 |
|---|---|---|---|---|
| E4+E6/E7 | `jdwp` | `JdwpAdbState` / `jdwpSessions` / `startJdwp` / `makeSocketPair` / `makeJdwpOptions` 及死代码 | 不再尝试走 JDWP 备用通道（API < 30 时的兜底） | 零：API 28 实测 `enumerateClassLoaders` 正常 |
| E1 | `interp` | `instrumentArtMethodInvocationFromInterpreter()` 及调用点，`art::interpreter::DoCall` 的 hook | 解释执行阶段对 replacement 的即时可见性下降；JIT 后照常 | 低：`ensureArtKnowsHowToHandleReplacementMethods` 保留 |
| E2 | `oat` | `maybeInstrumentGetOatQuickMethodHeaderInlineCopies()` 整段（161 行）+ 调用点 | 不再扫描/热修 ART 内联副本 | 低：`Interceptor.replace(getOatQuickMethodHeaderImpl)` 回退路径保留 |
| E5 | `pretty` | `Interceptor.attach(prettyMethod.impl, …)` | 去掉 ART `QuickDeliverException` 空帧 bug 的兜底 | 中（罕见竞态）：原生线程调抛异常的 JNI 函数时理论可崩 |
| E3 | `gc` | `mayUseCollector` / `kCollectorTypeCMC` / 整个 if-else：`RunFlipFunction`、`CopyingPhase`、`MarkingPhase` 三处 hook | 并发 GC 搬迁对象期间，replacement 的可见性不再被主动维护 | 中：实测 6 轮强制 GC 无回归 |

### 两个容易删错的地方

1. **GC 是二选一的 if/else，不是三行并列**。源码是
   `if (mayUseCollector(CMC)) { attach RunFlipFunction } else { attach CopyingPhase|MarkingPhase }`。
   最初按"从第一个 attach 起按缩进截断"实现，实际只删掉 1 行，`else` 分支的 hook 仍在装 ——
   产物里 `MarkingPhase` 仍有残留。现改为从 `const mayUseCollector` 起按花括号配对整块删除。
2. **别按行数判断删干净**。E5 只删 1 行，E3 删 24 行；真正可靠的是断言字符串归零
   （`ASSERT_GONE` + `node --check` + 构建期 verify 门禁）。

## 三、真机验收（OnePlus 8T / KB2003 / Android 14 / Enforcing / root 域 ksu）

每项单独一次 CI 构建 + 一次真机验收，全部通过后才并入下一项。

| 项 | run | 产物 sha256(前16) | 全链路 `accept3.py` | 专项 |
|---|---|---|---|---|
| E4 | 43187326560 | `3a00f7e4a312d6f0` | 10/10 | — |
| E1 | 43208064848 | `4c03509fc0b256dc` | 10/10 | `accept-e1`：GC 无关；解释执行早期窗口 replacement 命中 1 |
| E2 | 43211370221 | `7875c924ac52a169` | 10/10 | 同上 PASS |
| E5 | 43212616293 | `8cf8cd6c60b2f01d` | 10/10 | `accept-e5`：`Method.toString()` = `public int java.lang.String.length()`；`accept-e5b`：200 次原生线程 `FindClass` 抛异常不崩 |
| E3 | 43214721385 | `982fe033c0ac0788` | 10/10 | `accept-e3`：GC 前 1 次命中、6 轮强制 GC 后 6 次全命中、1200 次分配、进程存活 |

> `accept3.py` 十项：进程/应用枚举、spawn+Java+RPC、保活、detach 原因、attach 运行中进程、
> 并发双会话、异常脚本容错、断开重连、清理。

## 四、残余风险（明说）

- **E5** 删掉的是 ART `Thread::QuickDeliverException()` 空帧场景的兜底。200 次原生线程
  `FindClass` 压测在"删了"和"没删"两版上都通过，说明该 bug 是罕见竞态，**本次未能构造出可复现的
  崩溃**；风险是"未观察到"，不是"已消除"。要零残余就单独回退 `pretty`。
- **E1/E2/E3** 影响的都是"replacement 在特定阶段是否被 ART 识别"。验收只覆盖了
  spawn、attach、并发、GC；**长时间（>30 min）在热点方法上反复 replace 的场景未测**。
- 静态面仍有残留（`FRIDA_*`/`GUM_*`/`Frida._java`/`subprojects/frida-` 源路径），属另一阶段（名字层）。

## 五、如何回退

单个构建即可回退，不影响其他项：

```bash
gh workflow run build.yml -f drop_hooks=jdwp,interp,oat,pretty   # 去掉 gc
gh workflow run build.yml -f drop_hooks=jdwp,interp,oat,gc       # 去掉 pretty
```

`sepolicy` zip 与版本无关（真正生效的是域级规则），换二进制不用换 zip。
