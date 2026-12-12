#!/usr/bin/env python3
"""75: 把 frida-core 的 helper bootstrap 区从匿名 RWX 换成 memfd + W^X。

背景
----
`IBsjcshv.bootstrap()` 给注入用的 bootstrapper/loader 申请
`max(bootstrapper_size, loader_size) + 64KiB`（实测约 72KB）的
`mmap(PROT_READ|PROT_WRITE|PROT_EXEC, MAP_PRIVATE|MAP_ANONYMOUS)`。
这是进程里最后一块匿名可执行大页，`/proc/pid/maps` 里一条 `rwxp` 就能认出来。

改法（照抄 ART 自己的 jit-cache 做法）
-------------------------------------
1. 用 `memfd_create("jit-cache")` + `ftruncate` + `mmap(MAP_SHARED, RW)`
   拿到这块内存，映射名变成 `/memfd:jit-cache`，与 ART JIT 缓存同名。
2. 需要执行时用 `mmap(MAP_SHARED|MAP_FIXED, RX)` **原地重映射**换保护。

**不能用 mprotect。** 给已有文件映射加 PROT_EXEC 走的是 SELinux
`file:execmod`，Android 全局 neverallow（本机 `frida_sepolicy` 里也只有
`execute/map`，没有 execmod）→ 必然 EACCES。mmap 带 PROT_EXEC 只查
`file:execute` + `file:map`，这两条策略已授权。ART 自己也从不 mprotect。

时序
----
  memfd RW  -> 写 bootstrapper -> 代码页 RX -> 跑 bootstrapper
            -> 代码页 RW -> 写 loader+ctx -> loader 代码页 RX
            -> 跑 loader -> close(fd)

栈始终 RW（同一映射的顶部）。

用法
----
    python3 scripts/75-bootstrap-memfd-wx.py src/frida-mod
    python3 scripts/75-bootstrap-memfd-wx.py src/frida-mod --check
"""
import sys, pathlib

MARK = "scllqk: memfd-backed helper bootstrap region"

REL = "subprojects/frida-core/src/linux/scllqk-helper-backend.vala"


def main():
    if len(sys.argv) < 2:
        raise SystemExit("usage: %s <frida-mod> [--check]" % sys.argv[0])
    root = pathlib.Path(sys.argv[1])
    check = "--check" in sys.argv[2:]

    path = root / REL
    if not path.is_file():
        raise SystemExit("找不到 %s（先跑 10-source-mod.py）" % path)

    src = path.read_text()

    if check:
        ok = True
        if MARK not in src:
            print("✗ 未打补丁：缺少标记 %r" % MARK); ok = False
        for needle in ("allocate_memory_memfd", "remap_memory", "close_memory_file"):
            if needle not in src:
                print("✗ 缺少 %s" % needle); ok = False
        if "protect_memory" in src:
            print("✗ 仍在用 mprotect 路径（protect_memory）——SELinux execmod 会拒"); ok = False
        if "\"jit-cache\"" not in src:
            print("✗ 没有 jit-cache 字面量"); ok = False
        print("✓ 75 已生效" if ok else "✗ 75 未生效")
        return 0 if ok else 1

    if MARK in src:
        print("  已打过补丁，跳过")
        return 0

    orig = src

    def sub(old, new, tag):
        nonlocal src
        n = src.count(old)
        if n != 1:
            raise SystemExit("%s: expected 1 occurrence, found %d" % (tag, n))
        src = src.replace(old, new)

    # ------------------------------------------------------------------
    # 1) 常量 + libc offset
    # ------------------------------------------------------------------
    sub(
        "\tprivate const uint64 SOCK_CLOEXEC = 0x80000;\n\n"
        "\tprivate class IBsjcshv : SeizeSession {\n",
        "\tprivate const uint64 SOCK_CLOEXEC = 0x80000;\n"
        "\n"
        "\tprivate const uint64 MFD_CLOEXEC = 0x0001;\n"
        "\n"
        "\tprivate class IBsjcshv : SeizeSession {\n",
        "mfd-const",
    )

    sub(
        "\t\tprivate static ProcMapsEntry local_libc;\n"
        "\t\tprivate static uint64 mmap_offset;\n"
        "\t\tprivate static uint64 munmap_offset;\n",
        "\t\tprivate static ProcMapsEntry local_libc;\n"
        "\t\tprivate static uint64 mmap_offset;\n"
        "\t\tprivate static uint64 munmap_offset;\n"
        "\t\tprivate static uint64 memfd_create_offset;\n"
        "\t\tprivate static uint64 ftruncate_offset;\n"
        "\t\tprivate static uint64 close_offset;\n",
        "offset-fields",
    )

    sub(
        '\t\t\tmunmap_offset = (uint64) (uintptr) Gum.Module.find_export_by_name (libc_name, "munmap") - local_libc.base_address;\n',
        '\t\t\tmunmap_offset = (uint64) (uintptr) Gum.Module.find_export_by_name (libc_name, "munmap") - local_libc.base_address;\n'
        '\t\t\tmemfd_create_offset = resolve_libc_export (libc_name, "memfd_create");\n'
        '\t\t\tftruncate_offset = resolve_libc_export (libc_name, "ftruncate");\n'
        '\t\t\tclose_offset = resolve_libc_export (libc_name, "close");\n',
        "offset-init",
    )

    sub(
        "\t\tprivate static void * rebase_pointer (uintptr local_ptr, ProcMapsEntry local_module, ProcMapsEntry remote_module) {\n",
        "\t\tprivate static uint64 resolve_libc_export (string libc_name, string symbol) {\n"
        "\t\t\tuintptr p = (uintptr) Gum.Module.find_export_by_name (libc_name, symbol);\n"
        "\t\t\tif (p == 0)\n"
        "\t\t\t\treturn 0;\n"
        "\t\t\treturn (uint64) p - local_libc.base_address;\n"
        "\t\t}\n"
        "\n"
        "\t\tprivate static void * rebase_pointer (uintptr local_ptr, ProcMapsEntry local_module, ProcMapsEntry remote_module) {\n",
        "resolve-helper",
    )

    # ------------------------------------------------------------------
    # 2) memfd 分配 + 原地重映射（不用 mprotect）
    # ------------------------------------------------------------------
    sub(
        "\t\t\tif (res.return_value == MAP_FAILED)\n"
        "\t\t\t\tthrow new Error.NOT_SUPPORTED (\"Unexpected failure while trying to allocate memory\");\n"
        "\t\t\treturn res.return_value;\n"
        "\t\t}\n",
        "\t\t\tif (res.return_value == MAP_FAILED)\n"
        "\t\t\t\tthrow new Error.NOT_SUPPORTED (\"Unexpected failure while trying to allocate memory\");\n"
        "\t\t\treturn res.return_value;\n"
        "\t\t}\n"
        "\n"
        "\t\t/* " + MARK + ".\n"
        "\t\t *\n"
        "\t\t * The bootstrap region used to be one anonymous PROT_READ|PROT_WRITE|\n"
        "\t\t * PROT_EXEC mapping, which /proc/pid/maps advertises.  Back it with\n"
        "\t\t * memfd_create(\"jit-cache\") instead so it is indistinguishable from\n"
        "\t\t * ART's own JIT code cache, and keep it W^X. */\n"
        "\t\tpublic async uint64 allocate_memory_memfd (uint64 memfd_create_impl, uint64 ftruncate_impl,\n"
        "\t\t\t\tuint64 mmap_impl, uint64 close_impl, size_t size, Cancellable? cancellable)\n"
        "\t\t\t\tthrows Error, IOError {\n"
        "\t\t\tvar create_builder = new BQvppnxs (memfd_create_impl, saved_regs);\n"
        "\t\t\tuint64 name_location;\n"
        "\t\t\tcreate_builder.reserve_stack_space (16, out name_location);\n"
        "\t\t\tcreate_builder\n"
        "\t\t\t\t.add_argument (name_location)\n"
        "\t\t\t\t.add_argument (MFD_CLOEXEC);\n"
        "\t\t\twrite_memory_string (name_location, \"jit-cache\");\n"
        "\n"
        "\t\t\tRemoteCallResult res = yield create_builder.build (this).execute (cancellable);\n"
        "\t\t\tif (res.status != COMPLETED)\n"
        "\t\t\t\tthrow new Error.NOT_SUPPORTED (\"Unexpected crash while trying to create a memory file\");\n"
        "\t\t\tuint64 fd = res.return_value;\n"
        "\t\t\tif ((int64) fd < 0)\n"
        "\t\t\t\tthrow new Error.NOT_SUPPORTED (\"Unexpected failure while trying to create a memory file\");\n"
        "\n"
        "\t\t\tvar truncate_builder = new BQvppnxs (ftruncate_impl, saved_regs);\n"
        "\t\t\ttruncate_builder\n"
        "\t\t\t\t.add_argument (fd)\n"
        "\t\t\t\t.add_argument (size);\n"
        "\t\t\tres = yield truncate_builder.build (this).execute (cancellable);\n"
        "\t\t\tif (res.status != COMPLETED || (int64) res.return_value != 0)\n"
        "\t\t\t\tthrow new Error.NOT_SUPPORTED (\"Unexpected failure while trying to size a memory file\");\n"
        "\n"
        "\t\t\tvar map_builder = new BQvppnxs (mmap_impl, saved_regs);\n"
        "\t\t\tmap_builder\n"
        "\t\t\t\t.add_argument (0)\n"
        "\t\t\t\t.add_argument (size)\n"
        "\t\t\t\t.add_argument (Posix.PROT_READ | Posix.PROT_WRITE)\n"
        "\t\t\t\t.add_argument (Posix.MAP_SHARED)\n"
        "\t\t\t\t.add_argument (fd)\n"
        "\t\t\t\t.add_argument (0);\n"
        "\t\t\tres = yield map_builder.build (this).execute (cancellable);\n"
        "\t\t\tuint64 region_base = res.return_value;\n"
        "\t\t\tif (res.status != COMPLETED || region_base == MAP_FAILED) {\n"
        "\t\t\t\tyield close_memory_file (close_impl, fd, cancellable);\n"
        "\t\t\t\tthrow new Error.NOT_SUPPORTED (\"Unexpected failure while trying to map a memory file\");\n"
        "\t\t\t}\n"
        "\n"
        "\t\t\tmemfd_fd = fd;\n"
        "\n"
        "\t\t\treturn region_base;\n"
        "\t\t}\n"
        "\n"
        "\t\tpublic async void close_memory_file (uint64 close_impl, uint64 fd, Cancellable? cancellable)\n"
        "\t\t\t\tthrows Error, IOError {\n"
        "\t\t\tif (fd == 0)\n"
        "\t\t\t\treturn;\n"
        "\t\t\tvar builder = new BQvppnxs (close_impl, saved_regs);\n"
        "\t\t\tbuilder.add_argument (fd);\n"
        "\t\t\tyield builder.build (this).execute (cancellable);\n"
        "\t\t}\n"
        "\n"
        "\t\t/* Switch protection by re-mapping the same file range in place.\n"
        "\t\t * mprotect() must not be used: adding PROT_EXEC to a file mapping is\n"
        "\t\t * checked against SELinux `file:execmod`, which Android neverallows.\n"
        "\t\t * mmap(MAP_FIXED) with PROT_EXEC only needs `file:execute`, which is\n"
        "\t\t * granted (it is what ART relies on for jit-cache). */\n"
        "\t\tpublic async void remap_memory (uint64 mmap_impl, uint64 address, size_t size, int prot,\n"
        "\t\t\t\tuint64 fd, size_t offset, Cancellable? cancellable) throws Error, IOError {\n"
        "\t\t\tvar builder = new BQvppnxs (mmap_impl, saved_regs);\n"
        "\t\t\tbuilder\n"
        "\t\t\t\t.add_argument (address)\n"
        "\t\t\t\t.add_argument (size)\n"
        "\t\t\t\t.add_argument (prot)\n"
        "\t\t\t\t.add_argument (Posix.MAP_SHARED | Posix.MAP_FIXED)\n"
        "\t\t\t\t.add_argument (fd)\n"
        "\t\t\t\t.add_argument (offset);\n"
        "\n"
        "\t\t\tRemoteCallResult res = yield builder.build (this).execute (cancellable);\n"
        "\t\t\tif (res.status != COMPLETED)\n"
        "\t\t\t\tthrow new Error.NOT_SUPPORTED (\"Unexpected crash while trying to change memory protection\");\n"
        "\t\t\tif (res.return_value != address)\n"
        "\t\t\t\tthrow new Error.NOT_SUPPORTED (\"Unexpected failure while trying to change memory protection\");\n"
        "\t\t}\n",
        "alloc-and-remap",
    )

    # ------------------------------------------------------------------
    # 3) bootstrap(): 换成 memfd，代码页只在执行期间 RX
    # ------------------------------------------------------------------
    sub(
        "\t\t\tif (remote_mmap != 0) {\n"
        "\t\t\t\tallocation_base = yield allocate_memory (remote_mmap, allocation_size,\n"
        "\t\t\t\t\tPosix.PROT_READ | Posix.PROT_WRITE | Posix.PROT_EXEC, cancellable);\n"
        "\t\t\t} else {\n",
        "\t\t\tbool memfd_backed = false;\n"
        "\t\t\tuint64 remote_memfd_create = 0;\n"
        "\t\t\tuint64 remote_ftruncate = 0;\n"
        "\t\t\tuint64 remote_close = 0;\n"
        "\t\t\tif (same_libc && memfd_create_offset != 0 && ftruncate_offset != 0 && close_offset != 0) {\n"
        "\t\t\t\tremote_memfd_create = remote_libc.base_address + memfd_create_offset;\n"
        "\t\t\t\tremote_ftruncate = remote_libc.base_address + ftruncate_offset;\n"
        "\t\t\t\tremote_close = remote_libc.base_address + close_offset;\n"
        "\t\t\t}\n"
        "\n"
        "\t\t\tif (remote_mmap != 0) {\n"
        "\t\t\t\tif (remote_memfd_create != 0) {\n"
        "\t\t\t\t\ttry {\n"
        "\t\t\t\t\t\tallocation_base = yield allocate_memory_memfd (remote_memfd_create, remote_ftruncate,\n"
        "\t\t\t\t\t\t\tremote_mmap, remote_close, allocation_size, cancellable);\n"
        "\t\t\t\t\t\tmemfd_backed = true;\n"
        "\t\t\t\t\t} catch (GLib.Error e) {\n"
        "\t\t\t\t\t\tallocation_base = 0;\n"
        "\t\t\t\t\t}\n"
        "\t\t\t\t}\n"
        "\t\t\t\tif (allocation_base == 0) {\n"
        "\t\t\t\t\tallocation_base = yield allocate_memory (remote_mmap, allocation_size,\n"
        "\t\t\t\t\t\tPosix.PROT_READ | Posix.PROT_WRITE | Posix.PROT_EXEC, cancellable);\n"
        "\t\t\t\t}\n"
        "\t\t\t} else {\n",
        "bootstrap-alloc",
    )

    sub(
        "\t\t\t\twrite_memory (allocation_base, bootstrapper_code);\n"
        "\t\t\t\tmaybe_fixup_helper_code (allocation_base, bootstrapper_code);\n"
        "\t\t\t\tuint64 code_start = allocation_base;\n"
        "\t\t\t\tuint64 code_end = code_start + bootstrapper_size;\n",
        "\t\t\t\twrite_memory (allocation_base, bootstrapper_code);\n"
        "\t\t\t\tmaybe_fixup_helper_code (allocation_base, bootstrapper_code);\n"
        "\t\t\t\tuint64 code_start = allocation_base;\n"
        "\t\t\t\tuint64 code_end = code_start + bootstrapper_size;\n"
        "\t\t\t\tif (memfd_backed) {\n"
        "\t\t\t\t\tyield remap_memory (remote_mmap, allocation_base, bootstrapper_size,\n"
        "\t\t\t\t\t\tPosix.PROT_READ | Posix.PROT_EXEC, memfd_fd, 0, cancellable);\n"
        "\t\t\t\t}\n",
        "bootstrap-rx",
    )

    sub(
        "\t\t\t\t} while (status == TOO_EARLY);\n"
        "\t\t\t} catch (GLib.Error e) {\n",
        "\t\t\t\t} while (status == TOO_EARLY);\n"
        "\n"
        "\t\t\t\tif (memfd_backed) {\n"
        "\t\t\t\t\tyield remap_memory (remote_mmap, allocation_base, bootstrapper_size,\n"
        "\t\t\t\t\t\tPosix.PROT_READ | Posix.PROT_WRITE, memfd_fd, 0, cancellable);\n"
        "\t\t\t\t}\n"
        "\t\t\t} catch (GLib.Error e) {\n",
        "bootstrap-rw-restore",
    )

    sub(
        "\t\t\treturn result;\n"
        "\t\t}\n"
        "\n"
        "\t\t[NoReturn]\n"
        "\t\tprivate static void throw_bootstrap_error",
        "\t\t\tresult.memfd_backed = memfd_backed;\n"
        "\t\t\tresult.memfd_fd = memfd_fd;\n"
        "\n"
        "\t\t\treturn result;\n"
        "\t\t}\n"
        "\n"
        "\t\t[NoReturn]\n"
        "\t\tprivate static void throw_bootstrap_error",
        "bootstrap-return",
    )

    # ------------------------------------------------------------------
    # 4) inject(): loader 代码页 RX，然后关掉 memfd
    # ------------------------------------------------------------------
    sub(
        "\t\t\t\twrite_memory_string (loader_base + loader_layout.fallback_address_offset, fallback_address);\n"
        "\n"
        "\t\t\t\treturn yield launch_loader (FROM_SCRATCH, spec, bootstrap_result, null, fallback_address, loader_layout,\n",
        "\t\t\t\twrite_memory_string (loader_base + loader_layout.fallback_address_offset, fallback_address);\n"
        "\n"
        "\t\t\t\tif (bootstrap_result.memfd_backed) {\n"
        "\t\t\t\t\tyield remap_memory ((uintptr) bootstrap_result.libc.mmap, loader_base, loader_layout.ctx_offset,\n"
        "\t\t\t\t\t\tPosix.PROT_READ | Posix.PROT_EXEC, bootstrap_result.memfd_fd, 0, cancellable);\n"
        "\t\t\t\t\tyield close_memory_file ((uintptr) bootstrap_result.libc.close, bootstrap_result.memfd_fd,\n"
        "\t\t\t\t\t\tcancellable);\n"
        "\t\t\t\t}\n"
        "\n"
        "\t\t\t\treturn yield launch_loader (FROM_SCRATCH, spec, bootstrap_result, null, fallback_address, loader_layout,\n",
        "inject-rx",
    )

    # ------------------------------------------------------------------
    # 5) BootstrapResult / 会话字段
    # ------------------------------------------------------------------
    sub(
        "\t\tpublic HelperBootstrapContext context;\n"
        "\t\tpublic HelperLibcApi libc;\n"
        "\t\tpublic AllocatedStack allocated_stack;\n",
        "\t\tpublic HelperBootstrapContext context;\n"
        "\t\tpublic HelperLibcApi libc;\n"
        "\t\tpublic AllocatedStack allocated_stack;\n"
        "\t\tpublic bool memfd_backed;\n"
        "\t\tpublic uint64 memfd_fd;\n",
        "result-fields",
    )

    sub(
        "\t\t\tres.allocated_stack = allocated_stack;\n",
        "\t\t\tres.allocated_stack = allocated_stack;\n"
        "\t\t\tres.memfd_backed = memfd_backed;\n"
        "\t\t\tres.memfd_fd = memfd_fd;\n",
        "result-clone",
    )

    sub(
        "\t\tprivate static string fallback_ld;\n",
        "\t\tprotected uint64 memfd_fd = 0;\n"
        "\n"
        "\t\tprivate static string fallback_ld;\n",
        "fd-field",
    )

    path.write_text(src)
    print("  ✓ %s 已改（%d -> %d 字节）" % (path.name, len(orig), len(src)))
    return 0


if __name__ == "__main__":
    sys.exit(main())