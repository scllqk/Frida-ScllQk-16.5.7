#!/usr/bin/env python3
"""B 补丁：SELinux 打标失败不再致命（policy 读不到时降级）。

背景
----
frida 启动时读 /sys/fs/selinux/policy 把自己的 `<label>_<mfdtype>` / `<label>_file`
类型和 execmem 规则写回内核。装了任何 Zygisk 实现之后 KernelSU 会先打策略补丁，
此后该文件读取返回 EINVAL —— frida 放弃注入类型，memfd 打标打不上，agent 加载
失败，客户端只看到 `Agent connection closed unexpectedly`（没有任何诊断信息）。

本补丁做两件事：
  1. patch.c 记录策略是否真的打成功，并导出 frida_selinux_{memfd,file}_context()：
     成功时返回对应标签，失败返回 NULL。
  2. linjector.vala / pipe.vala 的四处置标改成「拿不到标签就跳过」——
     打标不再是致命路径。类型由 root 侧 KSU 模块补（scripts/legacy/37）时，
     policy 即使读不出来，setfilecon 也能成功。

⚠️ 顺序：本脚本必须在 10-source-mod.py 之后跑（10 会先把类型名换成词根，
   这里读 identity.json 生成带词根的标签，两边必须一致）。

用法: python3 scripts/legacy/16-selinux-fallback.py <frida-mod源码树> --identity build-identity.json
"""
import argparse
import json
import re
import sys
from pathlib import Path

ap = argparse.ArgumentParser()
ap.add_argument("tree")
ap.add_argument("--identity", default="build-identity.json")
args = ap.parse_args()

TREE = Path(args.tree).resolve()
CORE = TREE / "subprojects" / "frida-core"
if not CORE.is_dir():
    sys.exit(f"✗ 不是 frida 源码树: {TREE}")

LABEL = json.loads(Path(args.identity).read_text(encoding="utf-8"))["roots"]["label"]
MFDTYPE = json.loads(Path(args.identity).read_text(encoding="utf-8"))["roots"].get("mfdtype") or LABEL[:6]
MEMFD_CTX = f"u:object_r:{LABEL}_{MFDTYPE}:s0"
FILE_CTX = f"u:object_r:{LABEL}_file:s0"

applied = []


def edit(path: Path, old: str, new: str, what: str, count: int = 1):
    if not path.is_file():
        sys.exit(f"✗ [{what}] 文件不存在: {path}")
    src = path.read_text(encoding="utf-8")
    n = src.count(old)
    if n != count:
        sys.exit(f"✗ [{what}] 锚点命中 {n} 次（应为 {count}）——上游结构变了，本补丁必须同步改")
    path.write_text(src.replace(old, new, count), encoding="utf-8")
    applied.append(what)


# ── 1. patch.c：状态位 + 两个 context 查询函数 ────────────────────────────────
patch_c = CORE / "lib" / "selinux" / "patch.c"
edit(
    patch_c,
    "G_DEFINE_QUARK (frida-selinux-error-quark, frida_selinux_error)\n",
    "G_DEFINE_QUARK (frida-selinux-error-quark, frida_selinux_error)\n"
    "\n"
    "/*\n"
    " * 策略补丁是否真的写进了内核。读不到 /sys/fs/selinux/policy（例如装了\n"
    " * Zygisk 之后 KernelSU 已经改过策略）时保持 FALSE —— 此时不要给 memfd 打标，\n"
    " * 让 process 自身域的标签生效，由 root 侧的 sepolicy 模块补类型与权限。\n"
    " */\n"
    "static gboolean frida_selinux_policy_patched = FALSE;\n"
    "\n"
    "const gchar *\n"
    "frida_selinux_memfd_context (void)\n"
    "{\n"
    f'  return frida_selinux_policy_patched ? "{MEMFD_CTX}" : NULL;\n'
    "}\n"
    "\n"
    "const gchar *\n"
    "frida_selinux_file_context (void)\n"
    "{\n"
    f'  return frida_selinux_policy_patched ? "{FILE_CTX}" : NULL;\n'
    "}\n",
    "patch.c 状态位与查询函数",
)

# ── 2. patch.c：记录写回结果 ────────────────────────────────────────────────
edit(
    patch_c,
    '  if (!frida_save_policy ("/sys/fs/selinux/load", &db, &error))\n',
    '  frida_selinux_policy_patched = frida_save_policy ("/sys/fs/selinux/load", &db, &error);\n'
    "\n"
    "  if (!frida_selinux_policy_patched)\n",
    "patch.c 主路径结果记录",
)
edit(
    patch_c,
    '        success = frida_save_policy ("/sys/fs/selinux/load", &db, &error);\n',
    '        success = frida_save_policy ("/sys/fs/selinux/load", &db, &error);\n'
    "        if (success)\n"
    "          frida_selinux_policy_patched = TRUE;\n",
    "patch.c 模拟器回退路径结果记录",
)

# ── 3. 头文件 ───────────────────────────────────────────────────────────────
edit(
    CORE / "lib" / "selinux" / "frida-selinux.h",
    "void frida_selinux_patch_policy (void);\n",
    "void frida_selinux_patch_policy (void);\n"
    "const gchar * frida_selinux_memfd_context (void);\n"
    "const gchar * frida_selinux_file_context (void);\n",
    "frida-selinux.h 声明",
)

# ── 4. vapi：让 Vala 能调到这两个函数 ───────────────────────────────────────
vapi = CORE / "vapi" / "frida-selinux.vapi"
vapi.write_text(
    "[CCode (cheader_filename = \"frida-selinux.h\")]\n"
    "namespace FridaSELinux {\n"
    "\t[CCode (cname = \"frida_selinux_memfd_context\")]\n"
    "\tpublic unowned string? memfd_context ();\n"
    "\t[CCode (cname = \"frida_selinux_file_context\")]\n"
    "\tpublic unowned string? file_context ();\n"
    "}\n",
    encoding="utf-8",
)
applied.append("vapi/frida-selinux.vapi")

# ── 5. meson：把新 vapi 加进 Vala 参数 ──────────────────────────────────────
edit(
    CORE / "lib" / "selinux" / "meson.build",
    "frida_selinux_vala_args = ['--pkg=libselinux']",
    "frida_selinux_vala_args = ['--pkg=libselinux', '--pkg=frida-selinux']",
    "meson vala args",
)


# ── 5b. pipe 是独立的 Vala target，必须单独加 pkg 与链接依赖 ────────────────
#      （只改 linjector 所在的 backend 不够：pipe.vala 编译期就找不到 FridaSELinux 命名空间）
edit(
    CORE / "lib" / "pipe" / "meson.build",
    "if host_os == 'android'\n"
    "  system_deps += libselinux_dep\n"
    "  extra_vala_args += '--pkg=libselinux'\n"
    "endif\n",
    "if host_os == 'android'\n"
    "  system_deps += [libselinux_dep, frida_selinux_dep]\n"
    "  extra_vala_args += ['--pkg=libselinux', '--pkg=frida-selinux']\n"
    "endif\n",
    "pipe meson deps",
)
edit(
    CORE / "lib" / "pipe" / "meson.build",
    "pipe_dep = declare_dependency(\n"
    "  include_directories: include_directories('.'),\n"
    "  link_with: pipe,\n"
    ")\n",
    "pipe_dep = declare_dependency(\n"
    "  include_directories: include_directories('.'),\n"
    "  link_with: pipe,\n"
    "  dependencies: system_deps,\n"
    ")\n",
    "pipe dep 传播",
)

# ── 6. Vala 调用点：拿不到标签就跳过 ────────────────────────────────────────
def guard_calls(path: Path, pattern: str, fn: str, arg: str, what: str, expect: int):
    src = path.read_text(encoding="utf-8")
    rx = re.compile(pattern, re.MULTILINE)
    hits = rx.findall(src)
    if len(hits) != expect:
        sys.exit(f"✗ [{what}] 命中 {len(hits)} 处（应为 {expect}）")

    def repl(m: re.Match) -> str:
        indent = m.group(1)
        return (
            f"{indent}unowned string? ctx = FridaSELinux.{fn} ();\n"
            f"{indent}if (ctx != null)\n"
            f"{indent}\t{arg}\n"
        )

    src = rx.sub(repl, src)
    path.write_text(src, encoding="utf-8")
    applied.append(what)


linjector = CORE / "src" / "linux" / "linjector.vala"
guard_calls(
    linjector,
    r'^(\t\t)SELinux\.setfilecon \(path, "[^"]+"\);$',
    "file_context",
    "SELinux.setfilecon (path, ctx);",
    "linjector setfilecon ×2",
    2,
)
guard_calls(
    linjector,
    r'^(\t\t)SELinux\.fsetfilecon \(fd\.handle, "[^"]+"\);$',
    "memfd_context",
    "SELinux.fsetfilecon (fd.handle, ctx);",
    "linjector fsetfilecon",
    1,
)
guard_calls(
    CORE / "lib" / "pipe" / "pipe.vala",
    r'^(\t{5})SELinux\.setfilecon \(path, "[^"]+"\);$',
    "file_context",
    "SELinux.setfilecon (path, ctx);",
    "pipe.vala setfilecon",
    1,
)

print(f"✓ label={LABEL}")
for a in applied:
    print(f"  - {a}")
print("16-selinux-fallback 应用完成")
