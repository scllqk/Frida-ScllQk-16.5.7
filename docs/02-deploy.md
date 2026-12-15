# 部署指南（Android）

## 部署只需一个文件

```
adb push out/scllqk-server /data/local/tmp/syshelperd
adb shell 'su -c "chmod 755 /data/local/tmp/syshelperd"'
adb shell 'su -c "nohup /data/local/tmp/syshelperd -P -l 0.0.0.0:33333 &"'
adb forward tcp:33333 tcp:33333
```

- **必须带 `-P`（`--disable-preload`）**：2026-12-05 日照银行 A/B 实测，不带 `-P` 时
  server 启动/attach 会把 agent 预加载进 zygote，`zygote-maps` 多出 189 行，包含
  libc / libselinux / libandroid_runtime 的 `rwxp` 拆分和 `/memfd:<agent>`；带 `-P`
  时 zygote 前后 4089 行完全一致（added=0, removed=0）。不带 `-P` 会污染所有从
  zygote fork 的 App，后续 KPM 过滤无法区分继承物和 App 自产特征。
- **helper/agent 不需要单独部署** —— HAVE_EMBEDDED_ASSETS 下 helper 是编译时打进
  server 的内嵌资源，运行时 memfd 加载（实测：独立 helper 改名删除后 spawn 照常工作；
  `/proc/<pid>/fd` 可见 `memfd:scllqk-helper-32 (deleted)` 等内嵌提取）
- 设备清理时 `/data/local/tmp/` 只保留 `syshelperd` 一个文件

## 进程名双保险

- 二进制改名 `syshelperd` → `/proc/pid/comm`（内核截断 15 字符）
- 可选 `exec -a system-helper` → `/proc/pid/cmdline`（argv[0]）
  ⚠️ mksh 的 `su -c` 里 `exec -a` 可能报 inaccessible or not found —— 直接 nohup 即可
  （/proc/comm 即二进制名，已够）

## 启停坑

- `pkill -f syshelperd` **自杀**：su -c 的命令行含匹配词，pkill 把执行它的 su 进程也杀了，
  后续启动命令没执行 → server 没起来（netstat 空）。用精确 `kill -9 <pid>` 或换匹配词
  （`pkill -f system-helper` 对 exec -a 场景）
- 启动后双确认：`ps -A | grep syshelperd` + `ss -tlnp | grep 33333`
- pkill 与 nohup 同一条 su -c 命令时 server 常起不来 → **拆成两条独立 adb 命令**

## 客户端

- 版本必须与 server 对齐：conda env `frida1657`（16.5.7）
- 非交互 shell `conda activate` 报 "Run 'conda init'" → 直接用完整路径
  `~/miniforge/envs/frida1657/bin/frida-ps`
- USB 连接时无线 adb 可能不可达，`adb devices` 认 USB；
  adb 中途断线：`adb kill-server && adb start-server && adb wait-for-device`，forward 需重设

## 社区魔改方案对照（为什么这套实现长这样）

| 项目 | 它做的 | 本项目的选择 |
|---|---|---|
| strongR-frida | 8 patch 祖师爷：frida:rpc Base64 / linjector %p%u / agent SO 名随机 / LIEF 改符号 | 源码级符号改名（更稳）；frida:rpc 连 JS 层都清（更彻底） |
| Florida | strongR 超集 + prgname ggbond + memfd jit-cache | 等长随机优于固定词；Florida 不改端口（27042 照样被秒杀）—— 本项目改 |
| rusda | XOR 运行时解码线程名 / rodata 倒序 | 倒序可被"反转还原"识别 → 随机；quark 类产物级替换即可（无需 XOR） |
| phantom-frida | 90 patches / 21 项 FORBIDDEN 硬门禁 / js rpcTag fromCharCode | join('') 等价防折叠；--strict-wx 三件套（P1）可参考移植 |

保留清单与全部社区方案 100% 一致：re.frida.\* 协议名 + Frida JS 全局 + C ABI 符号
—— "官方客户端兼容"前提下的必选项。
