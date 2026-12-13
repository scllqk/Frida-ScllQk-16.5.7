#!/usr/bin/env python3
"""生成独立的 KernelSU/APatch 模块：给 scllqk-server 补 SELinux 策略。

为什么需要它
------------
frida 启动时会读 /sys/fs/selinux/policy、把自己的 `frida_memfd` / `frida_file`
类型和 execmem 规则写回内核。但装了任何 Zygisk 实现（OnyxZygisk / ZygiskNext）
之后，KernelSU 会在 post-fs-data 阶段把模块的 sepolicy.rule 打进内核策略，
此后 selinuxfs 的 policy 读取返回 EINVAL —— frida 拿不到 policy 就无法注入类型，
agent memfd 打标失败（内核日志 `Context u:object_r:<root>_<mfdtype>:s0 is not valid
(left unmapped)`），客户端表现为 `Agent connection closed unexpectedly`。

解法：让 frida 完全不需要改内核策略 —— 由本模块在开机时把这几个类型和 allow
规则加进去，frida 的 setfilecon 就能成功。

另外，`17-skip-selinux-write.py` 让 frida 连 policy patch 都不再执行，官方 patch.c
里那组通用规则（$self fd use / unix_stream_socket / process sigchld、shell_data_file、
zygote_exec）也要由本模块补齐，否则 agent 回连通道会被 SELinux 掐断。

身份耦合（重要）
----------------
类型名带构建身份的词根（identity.json 的 roots.label），每版构建都不同。
所以本脚本必须用**同一份 build-identity.json** 生成，zip 必须和同版二进制配对。

用法
----
  python3 scripts/37-gen-sepolicy.py --identity build-identity.json --out dist
产出
----
  <out>/frida_sepolicy/module.prop
  <out>/frida_sepolicy/sepolicy.rule
  <out>/frida_sepolicy-<label>.zip     （KSU/APatch 直接刷）
"""
import argparse
import json
import sys
import zipfile
from pathlib import Path

MODULE_ID = "frida_sepolicy"

POST_FS_DATA = """#!/system/bin/sh
# 实测：本模块的 sepolicy.rule 在部分 KernelSU 版本上开机不会自动应用
# （重启后类型能存在但 allow 缺失，agent memfd 仍旧 EACCES）。
# 这里在 post-fs-data 阶段自己再打一次，幂等：重复应用只会打印
# \"Type ... already exists\"，不影响开机。
MODDIR=${0%/*}
RULE=\"$MODDIR/sepolicy.rule\"
LOG=/data/local/tmp/frida_sepolicy_apply.log
[ -f \"$RULE\" ] || exit 0

for KSUD in /data/adb/ksu/bin/ksud /data/adb/ksud /system/bin/ksud /data/adb/magisk/magiskpolicy; do
  [ -x \"$KSUD\" ] || continue
  case \"$KSUD\" in
    *magiskpolicy)
      # Magisk 没有 ksud，用 magiskpolicy --live 直接载入规则文件
      \"$KSUD\" --live \"$RULE\" > \"$LOG\" 2>&1
      ;;
    *)
      \"$KSUD\" sepolicy apply \"$RULE\" > \"$LOG\" 2>&1
      ;;
  esac
  exit 0
done

echo \"ksud not found\" > \"$LOG\"
"""

MODULE_PROP = """id={id}
name=Frida SELinux Rules
version={version}
versionCode={version_code}
author=ScllQk
description=为 scllqk-server 补 SELinux 类型与 execmem 规则（label={label} mfdtype={mfdtype}），使 frida 无需改写内核策略即可加载 agent
"""

# 权限集合说明：
#   dir search        —— 找 <root>_file 目录（helper/pipe 落地用）
#   file open/read/getattr/execute/map —— 执行 agent .so
#   memfd open/read/write/getattr/execute/map —— agent memfd 打标并映射
#   process execmem   —— 允许映射可执行匿名/内存文件（frida 自己的规则表里是给 domain 的，
#                        这里收窄到 su，不扩大攻击面）
RULES_TEMPLATE = """# frida (scllqk) SELinux rules —— 由 scripts/37-gen-sepolicy.py 生成
# label={label}   生成自 identity.json（与同版 scllqk-server 配对使用）
#
# 作用：让 frida 启动时不需要读 /sys/fs/selinux/policy 去改写内核策略。
#
# ⚠️ 域必须覆盖所有可能的 root 域：
#   - KernelSU / BakaSU / SukiSU 的 root 域实际叫 `ksu`（su -c id -Z 实测 u:r:ksu:s0）
#   - Magisk / APatch 沿用 `su`
#   只写 su 会导致类型存在但权限没授给真正跑 server 的域。
#
# ---- 类型定义（必须在使用之前）----
type {label}_file file_type
typeattribute {label}_file mlstrustedobject
type {label}_{mfdtype} file_type
typeattribute {label}_{mfdtype} mlstrustedobject

# ---- 磁盘文件（helper / pipe 落地）----
allow su {label}_file dir {{ search }}
allow su {label}_file file {{ open read getattr execute map }}
allow ksu {label}_file dir {{ search }}
allow ksu {label}_file file {{ open read getattr execute map }}

# ---- agent memfd（真正让 agent 起起来的那条）----
allow su {label}_{mfdtype} file {{ open read write getattr execute map }}
allow ksu {label}_{mfdtype} file {{ open read write getattr execute map }}

# ---- 降级路径（frida 读不到 policy 时不打标，memfd 继承自身域类型）----
#      B 补丁（scripts/16）在策略打不上时跳过 setfilecon，此时 memfd 的标签就是
#      调用进程的域类型，所以必须额外放开 domain -> 自身类型 的 file 权限。
allow su su file {{ open read write getattr execute map }}
allow ksu ksu file {{ open read write getattr execute map }}

# ---- Frida 原本由 policy patch 注入的通用规则（17 不再读写 policy，必须在这里补齐）----
# 官方 patch.c 的 13 条规则里只有 3 条是 frida 自定义类型，剩下这些是 $self / 系统类型
# 的通用 allow。KSU 域没有这些规则时 agent helper 无法 use fd / 走 unix socket 回连，
# 客户端只看到 "agent connection closed unexpectedly"，server stderr 是空的。
allow su su process sigchld
allow ksu ksu process sigchld
allow su su fd use
allow ksu ksu fd use
allow su su unix_stream_socket {{ connectto read write getattr getopt }}
allow ksu ksu unix_stream_socket {{ connectto read write getattr getopt }}
allow su su tcp_socket {{ read write getattr getopt }}
allow ksu ksu tcp_socket {{ read write getattr getopt }}
allow su shell_data_file dir search
allow ksu shell_data_file dir search
allow su zygote_exec file execute
allow ksu zygote_exec file execute

# ---- 目标进程域（spawn 时 agent 在 App 域，不在 su/ksu）----
# 官方 patch.c 的规则 source 是 `domain` 属性（覆盖所有域），不是某个具体域。
# 之前只写 su/ksu 时：frida-ps -a 能过（agent 在 server 自身域），但 spawn 必失败。
allow domain {label}_{mfdtype} file {{ open read write getattr execute map }}
allow domain {label}_file dir {{ search }}
allow domain {label}_file file {{ open read getattr execute map }}
# helper 的 memfd 没有 setfilecon（上游也是），保持 tmpfs 标签，目标域也要能 map
allow domain tmpfs file {{ open read write getattr execute map }}

# ---- 域专属 tmpfs 类型（memfd 的真实标签）----
# memfd_create 出来的文件标签不是通用 tmpfs，而是按创建域派生：
#   system_server -> system_server_tmpfs、zygote -> zygote_tmpfs …
# 只授权通用 tmpfs 时，这些域往 memfd 上加 PROT_EXEC 会被拒——规则带
# dontaudit，dmesg 里一条 AVC 都没有，只看到 mmap 返回 MAP_FAILED。
# 实测：system_server 域首次注入 agent 时枚举/attach 全挂，补上即可。
allow domain system_server_tmpfs file {{ open read write getattr execute map }}
allow domain system_server_startup_tmpfs file {{ open read write getattr execute map }}
allow domain zygote_tmpfs file {{ open read write getattr execute map }}
allow domain app_zygote_tmpfs file {{ open read write getattr execute map }}
allow domain webview_zygote_tmpfs file {{ open read write getattr execute map }}
allow domain surfaceflinger_tmpfs file {{ open read write getattr execute map }}
allow domain mediaserver_tmpfs file {{ open read write getattr execute map }}
allow domain audioserver_tmpfs file {{ open read write getattr execute map }}
allow domain cameraserver_tmpfs file {{ open read write getattr execute map }}
allow domain artd_tmpfs file {{ open read write getattr execute map }}

# ---- 可执行内存映射 ----
allow su su process execmem
allow ksu ksu process execmem
"""


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--identity", default="build-identity.json")
    ap.add_argument("--out", default="dist")
    ap.add_argument("--version", default="1")
    args = ap.parse_args()

    ident = json.loads(Path(args.identity).read_text(encoding="utf-8"))
    label = ident["roots"]["label"]
    mfdtype = ident["roots"].get("mfdtype") or label[:6]
    if not label.isalpha():
        raise SystemExit(f"✗ label {label!r} 非纯字母，sepolicy 类型名不允许其它字符")
    if not mfdtype.isalpha():
        raise SystemExit(f"✗ mfdtype {mfdtype!r} 非纯字母，sepolicy 类型名不允许其它字符")

    out = Path(args.out)
    mod = out / MODULE_ID
    mod.mkdir(parents=True, exist_ok=True)

    (mod / "module.prop").write_text(
        MODULE_PROP.format(id=MODULE_ID, version=args.version,
                           version_code=args.version, label=label, mfdtype=mfdtype),
        encoding="utf-8")
    (mod / "sepolicy.rule").write_text(
        RULES_TEMPLATE.format(label=label, mfdtype=mfdtype), encoding="utf-8")
    pfd = mod / "post-fs-data.sh"
    pfd.write_text(POST_FS_DATA, encoding="utf-8")
    pfd.chmod(0o755)

    # 刷机 zip：module.prop 必须在根层
    zip_path = out / f"{MODULE_ID}-{label}.zip"
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as z:
        z.write(mod / "module.prop", "module.prop")
        z.write(mod / "sepolicy.rule", "sepolicy.rule")
        info = zipfile.ZipInfo("post-fs-data.sh")
        info.external_attr = 0o755 << 16
        info.compress_type = zipfile.ZIP_DEFLATED
        z.writestr(info, POST_FS_DATA)

    # 自检：类型名必须与实际二进制的词根一致（漏改会静默失效）
    rule = (mod / "sepolicy.rule").read_text(encoding="utf-8")
    for token in (f"type {label}_file file_type",
                  f"type {label}_{mfdtype} file_type",
                  f"allow su {label}_{mfdtype} file",
                  f"allow ksu {label}_{mfdtype} file",
                  "allow domain system_server_tmpfs file",
                  "allow su su process execmem",
                  "allow ksu ksu process execmem",
                  "allow su su fd use",
                  "allow ksu ksu fd use",
                  "allow su su unix_stream_socket { connectto read write getattr getopt }",
                  "allow ksu ksu unix_stream_socket { connectto read write getattr getopt }",
                  "allow su su process sigchld",
                  "allow ksu ksu process sigchld",
                  "allow su shell_data_file dir search",
                  "allow ksu zygote_exec file execute",
                  f"allow domain {label}_{mfdtype} file",
                  f"allow domain {label}_file dir",
                  "allow domain tmpfs file"):
        if token not in rule:
            raise SystemExit(f"✗ 生成的规则缺少: {token}")

    print(f"✓ label={label}")
    print(f"✓ {mod/'module.prop'}")
    print(f"✓ {mod/'sepolicy.rule'}")
    print(f"✓ {zip_path}  ({zip_path.stat().st_size} B)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
