#!/usr/bin/env python3
"""17 · 不再读/写 SELinux policy（消除 netlink 状态副作用的根因）

背景
----
官方 frida 启动时会读 `/sys/fs/selinux/policy`，在内存里加自己的类型和规则，
再把整份 policy 写回 `/sys/fs/selinux/load`。高版本 Android 上这个"读→改→写回"
会让 NETLINK_ROUTE / NETLINK_GETNEIGH 的部分位在恢复时丢失，是一个独立于字符串、
线程名、端口的行为层特征。

本仓的 Release 已经附带 `scripts/37-gen-sepolicy.py` 生成的 KSU/APatch 模块，
开机就把 `<label>_file` / `<label>_<mfdtype>` 类型和全部 allow/execmem 规则打进
内核策略 —— frida 完全不必自己改策略。本补丁让 `frida_selinux_patch_policy()`
在最前面直接返回：

  * 不读 `/sys/fs/selinux/policy`
  * 不写 `/sys/fs/selinux/load`
  * `frida_selinux_policy_patched` 置为 TRUE（名字历史遗留，实际含义是
  *   "打标所需类型可用"），让 16 导出的 frida_selinux_{memfd,file}_context()
  *   返回 <label>_<mfdtype> / <label>_file，setfilecon 照常执行。
  *   类型与 allow 由 37 模块的 sepolicy.rule 预置。
  *
  * ⚠️ 不能让状态位保持 FALSE：那样 memfd 会停在 u:object_r:tmpfs:s0，
  *    ksu 域没有 map/execute 权限，agent 加载报
  *    dlopen failed: couldn't map "/memfd:xxx" segment 2: Permission denied
  *    （2026-12-02 真机实测，Permissive 下同一构建枚举正常）。

依赖：必须与同版 `frida_sepolicy-<label>.zip` 配对使用（类型名来自同一份
build-identity.json）。未装该模块时 setfilecon 会失败，由 16 的降级分支跳过。

用法：
  python3 scripts/17-skip-selinux-write.py src/frida-mod
  python3 scripts/17-skip-selinux-write.py src/frida-mod --check
"""
from __future__ import annotations

import argparse
import pathlib
import sys

PATCH_C = pathlib.Path("subprojects/frida-core/lib/selinux/patch.c")

OLD = """void
frida_selinux_patch_policy (void)
{
  const gchar * system_policy = "/sys/fs/selinux/policy";
"""

NEW = """void
frida_selinux_patch_policy (void)
{
  /* 类型与 allow 由同版 KSU sepolicy 模块预置；不读 policy、不回写内核策略，
   * 避免 policy 写回带来的 netlink 状态副作用。状态位置 TRUE 是为了让 16
   * 的 context 函数继续返回 <label>_<mfdtype> 完成 memfd 打标——实测该位
   * 为 FALSE 时 memfd 停在 tmpfs，Enforcing 下 agent dlopen 失败。 */
  frida_selinux_policy_patched = TRUE;
  return;

  const gchar * system_policy = "/sys/fs/selinux/policy";
"""

MARKER = "/* 类型与 allow 由同版 KSU sepolicy 模块预置"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("root", type=pathlib.Path)
    ap.add_argument("--check", action="store_true", help="只检查是否已应用")
    args = ap.parse_args()

    path = args.root / PATCH_C
    if not path.is_file():
        print(f"✗ 文件不存在: {path}", file=sys.stderr)
        return 1

    text = path.read_text(encoding="utf-8")
    applied = MARKER in text
    todo = text.count(OLD)

    if args.check:
        ok = applied and todo == 0
        print(f"  [{'已应用' if ok else '未应用'}] 跳过 policy 读写 (old={todo})")
        return 0 if ok else 1

    if applied and todo == 0:
        print("  [skip] 跳过 policy 读写 —— 已应用")
        return 0

    if todo != 1:
        print(f"✗ {PATCH_C}: 期望 1 处锚点，实际 {todo} 处（上游结构变了，本补丁必须同步改）",
              file=sys.stderr)
        return 1
    if applied:
        print("✗ 标记存在但旧锚点还在，状态异常", file=sys.stderr)
        return 1

    path.write_text(text.replace(OLD, NEW, 1), encoding="utf-8")
    print("  [ok] frida_selinux_patch_policy 开头直接返回（不读/不写 policy）")
    return 0


if __name__ == "__main__":
    sys.exit(main())
