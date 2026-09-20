# Frida-ScllQk-16.5.7

frida 16.5.7 反检测魔改编译工具链（ScllQk 定制版）。一条流水线从源码到真机验收：

```
00-fetch-source → 10-source-mod → 20-build(docker) → 30-postbuild-patch → 40-verify-real-device
```

2026-08 实测基线：静态 10 项 + 真机 6 项全过（spawn/attach/Native+Java hook/RPC/线程名/maps frida=0）。

## 快速开始

```bash
# 0. 依赖: docker（Apple Silicon 开 Rosetta）、python3、adb、conda env frida1657 客户端
bash scripts/00-fetch-source.sh          # 拉 16.5.7 源码 + 复制魔改树（~1GB）
python3 scripts/10-source-mod.py src/frida-mod   # 源码级魔改（带静态自检）
bash scripts/20-build.sh                 # Docker 内 configure + make（首次 40-60 分钟）
python3 scripts/34-patch-java-bridge.py src/frida-mod  # Java/ObjC npm 层清洗 + 删 runtime 中间产物
bash scripts/20-build.sh --no-image      # 增量 make（34 删了 ninja 不依赖的产物，必须重编）
bash scripts/30-postbuild-patch.sh       # 产物补刀链 + 静态验证 → out/

# 部署 + 真机验收
adb push out/scllqk-server /data/local/tmp/syshelperd
adb shell 'su -c "chmod 755 /data/local/tmp/syshelperd && nohup /data/local/tmp/syshelperd -l 0.0.0.0:33333 &"'
adb forward tcp:33333 tcp:33333
python3 scripts/40-verify-real-device.py 127.0.0.1:33333 com.android.settings
```

产物只有 `scllqk-server` 一个文件需要部署 —— helper/agent 都是编译期内嵌资源，
运行时走 memfd（实测：独立 helper 改名删除后 spawn 照常工作）。

## 目录

```
scripts/
  00-fetch-source.sh        拉源码 + 复制魔改工作树
  10-source-mod.py          源码级魔改（10 组改动 + VERIFY 自检，任何一项 0 命中即退出）
  15-rename-meson-refs.py   meson.build 引用的 scllqk-* 文件名对齐（10 的兜底）
  20-build.sh               Docker 编译（铁律: --build=linux-x86_64 + 两次 export NDK）
  30-postbuild-patch.sh     补刀链总装 + 静态验证
  31-patch-strings.py       gmain/gdbus 词边界 + Frida/ 头（等长铁律内置 assert）
  32-patch-v2.py            JS 模块 ID + 带点 Frida.* GType 随机化（seed 20260807）
  33-patch-quark-pool.py    GError quark + pool- 前缀 + /frida- socket 边界正则
  34-patch-java-bridge.py   Java/ObjC 层特征（npm 包）+ 删 runtime 中间产物强制重建
  40-verify-real-device.py  真机 6 项验收（含期望值对照 + 坑位提示）
docker/Dockerfile           ubuntu22.04+python3.11+node20+NDK r25c（amd64 锁定）
docs/                       原理 / 魔改点 / 验证 / wire 边界 / 坑清单 / 混淆规则
```

## 魔改范围一览（详见 docs/03-mod-points.md）

| 层 | 改动 |
|---|---|
| 入口符号 | `frida_agent_main` → `scllqk_agent_main`（9+1 处，agent.vala 用 `[CCode(cname)]`） |
| 线程名 | gum-js-loop/gmain/gdbus/pool-frida/pool-spawn/gum-%d 全清 → scllqk-worker 等 |
| 端口 | 27042/27052 → 33333/33334 |
| memfd | `memfd:scllqk-64.so`（-agent-64.so 后缀是特征，已去） |
| HTTP | `Frida/` → `Scllqk/`、WebSocket `/ws` |
| frida:rpc | vala Base64 藏串 + JS join 防 esbuild 折叠 |
| SELinux | frida_file/frida_memfd → scllqk_file/scllqk_memfd（规则表 4 处同步） |
| Java 层 | FridaAnonymousClass/allocUtf8String('frida')/prefix:'frida' 全清 |
| GType | 带点 Frida.* 等长随机化；无点 FridaXXX/GumXXX 保留（字母表排除 f/r/i/d/a） |

**有意保留**（客户端 wire 协议依赖，改 = 枚举/注入崩，实测清单见 docs/05-wire-boundary.md）：
`re.frida.*` 接口名、`frida_promise_impl` 等客户端同串、编译路径、`frida_file` 运行时 label。

## 免责声明

仅用于授权安全测试与研究。请遵守当地法律法规。
