# 验证方法论 —— 静态 + 真机双闭环

## 静态验证（交付前必跑，30-postbuild-patch.sh 已内置）

1. **特征串必须为 0**（逐文件 `strings -a <f> | grep -cF <pat>`）：
   gmain / js-loop / main-loop / pool- / gum-%d / frida:rpc / Frida/ /
   frida-error-quark / gum-error-quark / linjector- / 27042 / 27052
   （gdbus 用词边界 `\bgdbus\b` —— 符号残留可接受）
2. **替换特征必须在**：re.<socket>.server / Scllqk/ / wrkr- / 33333；
   `<label>_<mfdtype>` 仅在未启用 `17-skip-selinux-write` 时必须存在——启用 17 后
   frida 不再读/写 policy，该字面量被编译器消除，`30` 以 `SELINUX_LABEL_REMOVED=1`
   改做反向断言（label 必须不在产物里）。CI 的两条构建路径都已设置该环境变量。
3. **ELF 结构**（NDK llvm-readelf）：
   - agent.so：SONAME=`libscllqk-agent-raw.so`、dynsym 含 `scllqk_agent_main` + `JNI_OnLoad`
   - server：DYN PIE、NEEDED 仅 libm/liblog/libdl/libc
   - ⚠️ --dyn-syms 输出名字在第 8 列（awk $5 会取到 Bind 列 → 误判"无 frida 导出"）
4. **file 检查** ELF 完整（非等长替换会报 "too large section header offset"）
5. **模式扫描而非清单核验**：`Frida[A-Z]`/`Gum[A-Z]` 已归入 30-postbuild 硬门禁
   （32-patch-v2 扩展正则统一随机）；`FRIDA_`/`GUM_`/`frida_`/`gum_`/`pool-`/`*-loop`
   仍是方法论级扫描 —— 交付笔记的"全 0"只对清单内串成立（v5-final 审计教训）

## 真机 6 项（40-verify-real-device.py 自动化）

1. 枚举：`frida-ps -H 127.0.0.1:33333 -a`
2. 版本对齐：客户端 frida --version == 16.5.7（server/客户端必须匹配）
3. spawn：dev.spawn + attach + resume
4. Native hook 真实拦截：hook libc open，主动触发，计数 >0
5. Java hook 真实拦截：Java.use("java.lang.System").currentTimeMillis（触发 12+ 次）
6. 注入后检查：
   - 线程名：`cat /proc/<pid>/task/*/comm` 无 gum-js-loop/gmain/gdbus/pool-frida/frida；
     期望 wrkr-scllqk/scllq（pool-4-thread-* 是 ART 自身线程池，勿误判；scllqk-worker 会在
     Java hook 后因 ART attach 改名 Thread-N——同一 tid，属正常，见 docs/03 陷阱注）
   - maps：`grep -ci frida` = 0；期望 `memfd:scllqk-64.so`
   - /proc/net/unix：全部 @/scllq-*，零 /frida-
   - 进程存活 + RPC ping

## 验证纪律

- **CLI `frida -q` 静默失败** —— 必须 python frida API（错误信息完整可见）
- **线程名验证必须保持 session**（python API 挂 session + sleep）—— CLI 执行完就退出，
  detach 后 JS 线程销毁，查不到
- **maps 检查必须 su**（shell 用户 Permission denied）
- **崩溃先查 tombstone**：`adb shell su -c 'head -30 /data/tombstones/tombstone_<最新>'`
  Abort message 直接给答案（例：`Runtime bundle could not be parsed` = 补刀破坏 bundle）
- **判定顺序铁律**：tombstone → 基线 A/B（原始未补刀产物连测 3 次）→ 才谈手机问题。
  别把产物 bug 栽给"手机不稳定"
- **手机稳定性**：反复 spawn/kill + 强杀 server 会把 zygote/system_server 搞崩；
  系统崩后所有测试作废（连原始产物都随机失败），必须先重启手机再验收

## 多批次产物统一（同一家族 md5 不同的处理）

- **权威版本 = server 内嵌的 agent**（真机 memfd 注入的就是内嵌资源）
- md5 不同 ≠ 有问题：GType 随机串每次生成不同 → 结构相同、内容随机 → 魔改等价
- 等价性三层证据链：特征清单逐项计数对比 → 差异区域 ELF section 映射 →
  .text 零差异 = 代码一致。任何一项不等（尤其 .text）→ 禁止覆盖，先人工定位
