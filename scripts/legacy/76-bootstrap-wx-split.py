#!/usr/bin/env python3
"""76: 把 helper bootstrap 区从匿名 RWX 拆成 W^X（RW 分配 -> RX 代码）。

背景
----
75 走的是 memfd 载体，但真机上 memfd 的 `PROT_EXEC` 重映射会被域策略拒掉，
代码里显式退化回 `mmap(RWX)`，所以 `/proc/pid/maps` 仍有一条 72KB 匿名 `rwxp`。
本脚本不再依赖 memfd：整块**匿名 RW** 分配，写完 bootstrapper 用远端 `mprotect`
把代码页转 `RX`，跑完后转回 `RW` 让 loader 覆盖，再由 inject() 把 loader 代码页
转 `RX`。栈（尾部 64KB）全程 `RW`。

为什么这里可以用 mprotect
------------------------
75 注释里"不能用 mprotect"针对的是**文件映射**加 PROT_EXEC（走 SELinux
`file:execmod`，neverallow）。本脚本映射是**匿名**的，加 PROT_EXEC 走 `execmem`，
与 ART JIT 同一条路径，所以合法。

失败策略
--------
mprotect 失败时退回 `mmap(MAP_FIXED, RWX)` 并重写代码 —— 注入绝不因为潜行失败
而中断；代价只是那一块重新变回 `rwxp`。

用法
----
    python3 scripts/legacy/76-bootstrap-wx-split.py src/frida-mod
    python3 scripts/legacy/76-bootstrap-wx-split.py src/frida-mod --check
"""
import sys
import pathlib
import json

MARK = "scllqk: anonymous bootstrap W^X split"
REL = "subprojects/frida-core/src/linux/scllqk-helper-backend.vala"

RCB_NAME = "BQvppnxs"


def load_identity(path):
    global RCB_NAME
    roots = json.loads(pathlib.Path(path).read_text(encoding="utf-8"))["roots"]
    RCB_NAME = "B" + roots["rcb"].capitalize()


class PatchError(RuntimeError):
    pass


def indent_of(line):
    return line[: len(line) - len(line.lstrip("\t"))]


def find(lines, text, start=0, end=None, exact=False):
    end = len(lines) if end is None else end
    hits = []
    for i in range(start, end):
        s = lines[i].rstrip("\n")
        if (s.strip() == text) if exact else (text in s):
            hits.append(i)
    return hits


def one(lines, text, start=0, end=None, exact=False, label=""):
    hits = find(lines, text, start, end, exact)
    if len(hits) != 1:
        raise PatchError("%s: 期望 1 处，实际 %d 处 (%r)" % (label or text, len(hits), text))
    return hits[0]


def block(anchor_indent, text, extra=0):
    pad = anchor_indent + "\t" * extra
    out = []
    for raw in text.strip("\n").split("\n"):
        rel = len(raw) - len(raw.lstrip("\t"))
        out.append(pad + "\t" * rel + raw.lstrip("\t") + "\n")
    return out


def apply(root, check):
    path = root / REL
    if not path.is_file():
        raise PatchError("找不到 %s（先跑 10-source-mod.py）" % path)
    src = path.read_text()

    if MARK in src:
        print("==> 76 已应用（%s）" % MARK)
        return 0
    if check:
        print("==> 76 未应用")
        return 1

    lines = src.splitlines(keepends=True)

    # 1. mprotect_offset 字段
    i = one(lines, "private static uint64 mmap_offset;", exact=True, label="mmap_offset 字段")
    lines[i + 1: i + 1] = block(indent_of(lines[i]), "private static uint64 mprotect_offset;")

    # 2. 解析 mprotect
    i = one(lines, "mmap_offset = (uint64) (uintptr) Gum.Module.find_export_by_name", label="mmap 解析")
    lines[i + 1: i + 1] = block(
        indent_of(lines[i]), 'mprotect_offset = resolve_libc_export (libc_name, "mprotect");'
    )

    # 3. bootstrap(): remote_mprotect 变量
    i = one(lines, "uint64 remote_mmap = 0;", exact=True, label="remote_mmap 声明")
    lines[i + 1: i + 1] = block(indent_of(lines[i]), "uint64 remote_mprotect = 0;")

    i = one(lines, "remote_mmap = remote_libc.base_address + mmap_offset;", exact=True, label="remote_mmap 赋值")
    lines[i + 1: i + 1] = block(
        indent_of(lines[i]), "remote_mprotect = remote_libc.base_address + mprotect_offset;"
    )

    # 4. 匿名分配从 RWX 改为 RW（仅 memfd 失败后的兜底分支）
    i = one(lines, "if (allocation_base == 0) {", exact=True, label="匿名分配分支")
    j = one(lines, "Posix.PROT_READ | Posix.PROT_WRITE | Posix.PROT_EXEC, cancellable);", start=i, end=i + 6,
            label="匿名分配 prot")
    lines[j] = lines[j].replace(
        "Posix.PROT_READ | Posix.PROT_WRITE | Posix.PROT_EXEC", "Posix.PROT_READ | Posix.PROT_WRITE"
    )

    # 5. anon_wx 局部变量
    i = one(lines, "result.allocated_stack.stack_size = stack_size;", exact=True, label="stack_size 赋值")
    lines[i + 1: i + 1] = block(indent_of(lines[i]), "bool anon_wx = false;")

    # 6. 写完 bootstrapper 后转 RX
    i = one(lines, "maybe_fixup_helper_code (allocation_base, bootstrapper_code);", exact=True,
            label="bootstrapper fixup")
    lines[i + 1: i + 1] = block(indent_of(lines[i]), """
if (!memfd_backed && remote_mprotect != 0) {
	try {
		yield protect_memory (remote_mprotect, allocation_base, bootstrapper_size,
			Posix.PROT_READ | Posix.PROT_EXEC, cancellable);
		anon_wx = true;
	} catch (GLib.Error e) {
		yield remap_anon_memory (remote_mmap, allocation_base, bootstrapper_size,
			Posix.PROT_READ | Posix.PROT_WRITE | Posix.PROT_EXEC, cancellable);
		write_memory (allocation_base, bootstrapper_code);
		maybe_fixup_helper_code (allocation_base, bootstrapper_code);
	}
}
""")

    # 7. bootstrap 跑完，代码页转回 RW 让 inject() 覆盖成 loader
    i = one(lines, "} while (status == TOO_EARLY);", exact=True, label="bootstrap 循环结束")
    lines[i + 1: i + 1] = block(indent_of(lines[i]), """
if (anon_wx) {
	yield protect_memory (remote_mprotect, allocation_base, bootstrapper_size,
		Posix.PROT_READ | Posix.PROT_WRITE, cancellable);
}
""")

    # 8. 结果字段
    i = one(lines, "result.memfd_fd = memfd_fd;", exact=True, label="result.memfd_fd")
    lines[i + 1: i + 1] = block(indent_of(lines[i]), """
result.mprotect = remote_mprotect;
result.anon_wx = anon_wx;
""")

    # 9. BootstrapResult 字段 + clone
    i = one(lines, "public uint64 memfd_fd;", exact=True, label="BootstrapResult.memfd_fd")
    lines[i + 1: i + 1] = block(indent_of(lines[i]), """
public uint64 mprotect;
public bool anon_wx;
""")
    i = one(lines, "res.memfd_backed = memfd_backed;", exact=True, label="clone memfd_backed")
    lines[i + 1: i + 1] = block(indent_of(lines[i]), """
res.mprotect = mprotect;
res.anon_wx = anon_wx;
""")

    # 10. inject(): loader 代码页转 RX
    i = one(lines, "write_memory_string (loader_base + loader_layout.fallback_address_offset, fallback_address);",
            exact=True, label="inject fallback_address")
    lines[i + 1: i + 1] = block(indent_of(lines[i]), """
if (!bootstrap_result.memfd_backed && bootstrap_result.anon_wx) {
	yield protect_memory (bootstrap_result.mprotect, loader_base, loader_layout.ctx_offset,
		Posix.PROT_READ | Posix.PROT_EXEC, cancellable);
}
""")

    # 11. 两个远端调用辅助方法
    i = one(lines, "public async void deallocate_memory (uint64 munmap_impl", label="deallocate_memory 定义")
    helper_block = ("""/* %s */
public async void remap_anon_memory (uint64 mmap_impl, uint64 address, size_t size, int prot,
		Cancellable? cancellable) throws Error, IOError {
	var builder = new BQvppnxs (mmap_impl, saved_regs);
	builder
		.add_argument (address)
		.add_argument (size)
		.add_argument (prot)
		.add_argument (Posix.MAP_PRIVATE | MAP_ANONYMOUS | Posix.MAP_FIXED)
		.add_argument (~0)
		.add_argument (0);
	RemoteCallResult res = yield builder.build (this).execute (cancellable);
	if (res.status != COMPLETED)
		throw new Error.NOT_SUPPORTED ("Unexpected crash while trying to re-map anonymous memory");
	if (res.return_value != address)
		throw new Error.NOT_SUPPORTED ("anon remap failed: want=0x%%lx got=0x%%lx len=%%lu prot=%%d".printf ((ulong) address, (ulong) res.return_value, (ulong) size, prot));
}

public async void protect_memory (uint64 mprotect_impl, uint64 address, size_t size, int prot,
		Cancellable? cancellable) throws Error, IOError {
	var builder = new BQvppnxs (mprotect_impl, saved_regs);
	builder
		.add_argument (address)
		.add_argument (size)
		.add_argument (prot);
	RemoteCallResult res = yield builder.build (this).execute (cancellable);
	if (res.status != COMPLETED)
		throw new Error.NOT_SUPPORTED ("Unexpected crash while calling mprotect");
	if ((int) res.return_value != 0)
		throw new Error.NOT_SUPPORTED ("mprotect failed: %%ld".printf ((long) res.return_value));
}

""" % MARK).replace("BQvppnxs", RCB_NAME)
    lines[i: i] = block(indent_of(lines[i]), helper_block)

    path.write_text("".join(lines))
    print("==> 76 已应用：%d 处改动" % 11)
    return 0


def main():
    if len(sys.argv) < 2:
        raise SystemExit("usage: %s <frida-mod> [--check]" % sys.argv[0])
    root = pathlib.Path(sys.argv[1])
    check = "--check" in sys.argv[2:]
    if "--identity" in sys.argv[2:]:
        load_identity(sys.argv[sys.argv.index("--identity") + 1])
    try:
        return apply(root, check)
    except PatchError as e:
        print("!! %s" % e, file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
