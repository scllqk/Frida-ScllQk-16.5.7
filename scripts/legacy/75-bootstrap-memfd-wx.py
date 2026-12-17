#!/usr/bin/env python3
"""75: 把 frida-core 的 helper bootstrap 区从匿名 RWX 换成 memfd + W^X。

背景
----
`bootstrap()` 给注入用的 bootstrapper/loader 申请
`max(bootstrapper_size, loader_size) + 64KiB`（实测约 72KB）的
`mmap(PROT_READ|PROT_WRITE|PROT_EXEC, MAP_PRIVATE|MAP_ANONYMOUS)`。
这是进程里最后一块匿名可执行大页，`/proc/pid/maps` 一条 `rwxp` 就能认出来。

改法（照抄 ART 自己的 jit-cache 做法）
-------------------------------------
1. `memfd_create("jit-cache")` + `ftruncate` + `mmap(MAP_SHARED, RW)`，
   maps 里变成 `/memfd:jit-cache`，与 ART JIT 缓存同名。
2. 需要执行时用 `mmap(MAP_SHARED|MAP_FIXED, RX)` **原地重映射**换保护。

**不能用 mprotect。** 给已有文件映射加 PROT_EXEC 走 SELinux `file:execmod`，
Android 全局 neverallow（本机 frida_sepolicy 也只有 execute/map）→ 必然
EACCES。mmap 带 PROT_EXEC 只查 `file:execute` + `file:map`，这两条已授权。
ART 自己也从不 mprotect。

时序
----
  memfd RW -> 写 bootstrapper -> 代码页 RX -> 跑 bootstrapper
           -> 代码页 RW -> 写 loader+ctx -> loader 代码页 RX -> 跑 loader -> close(fd)

栈始终 RW（同一映射的顶部）。

注意：`allocate_memory_memfd` 落在 RemoteAgent（父类），`bootstrap` 落在
InjectSession（子类），子类字段父类看不见 —— 所以 fd 通过 `uint64[] fd_out`
数组传出，不引入任何类字段。

用法
----
    python3 scripts/legacy/75-bootstrap-memfd-wx.py src/frida-mod
    python3 scripts/legacy/75-bootstrap-memfd-wx.py src/frida-mod --check
"""
import sys, pathlib, json

MARK = "scllqk: memfd-backed helper bootstrap region"
REL = "subprojects/frida-core/src/linux/scllqk-helper-backend.vala"
T = "\t"

# 类私有名由 10-source-mod.py 依 identity 随机化；旧脚本里写死的是某一版词根。
# 运行时用当前 identity 重算，避免对某次构建产物的硬编码依赖。
INJECT_NAME = "IBsjcshv"
RCB_NAME = "BQvppnxs"


def load_identity(path):
    global INJECT_NAME, RCB_NAME
    roots = json.loads(pathlib.Path(path).read_text(encoding="utf-8"))["roots"]
    INJECT_NAME = "I" + roots["inject"].capitalize()
    RCB_NAME = "B" + roots["rcb"].capitalize()


def fix_names(text):
    return text.replace("IBsjcshv", INJECT_NAME).replace("BQvppnxs", RCB_NAME)


def L(n, text=""):
    return T * n + text + "\n"


def main():
    if len(sys.argv) < 2:
        raise SystemExit("usage: %s <frida-mod> [--check]" % sys.argv[0])
    root = pathlib.Path(sys.argv[1])
    check = "--check" in sys.argv[2:]
    if "--identity" in sys.argv[2:]:
        load_identity(sys.argv[sys.argv.index("--identity") + 1])

    path = root / REL
    if not path.is_file():
        raise SystemExit("找不到 %s（先跑 10-source-mod.py）" % path)

    src = path.read_text()

    if check:
        ok = True
        if MARK not in src:
            print("✗ 未打补丁：缺少标记 %r" % MARK); ok = False
        for needle in ("allocate_memory_memfd", "remap_memory", "close_memory_file",
                       "fd_holder", "\"jit-cache\""):
            if needle not in src:
                print("✗ 缺少 %s" % needle); ok = False
        if "protect_memory" in src:
            print("✗ 仍在用 mprotect 路径（protect_memory），SELinux execmod 会拒"); ok = False
        print("✓ 75 已生效" if ok else "✗ 75 未生效")
        return 0 if ok else 1

    if MARK in src:
        print("  已打过补丁，跳过")
        return 0

    orig_len = len(src)

    def sub(old, new, tag):
        nonlocal src
        old, new = fix_names(old), fix_names(new)
        n = src.count(old)
        if n != 1:
            raise SystemExit("%s: expected 1 occurrence, found %d" % (tag, n))
        src = src.replace(old, new)

    # ------------------------------------------------------------------
    # 1) 常量 + libc offset
    # ------------------------------------------------------------------
    sub(
        L(1, "private const uint64 SOCK_CLOEXEC = 0x80000;") + "\n"
        + L(1, "private class IBsjcshv : SeizeSession {"),
        L(1, "private const uint64 SOCK_CLOEXEC = 0x80000;") + "\n"
        + L(1, "private const uint64 MFD_CLOEXEC = 0x0001;") + "\n"
        + L(1, "private class IBsjcshv : SeizeSession {"),
        "mfd-const",
    )

    sub(
        L(2, "private static ProcMapsEntry local_libc;")
        + L(2, "private static uint64 mmap_offset;")
        + L(2, "private static uint64 munmap_offset;"),
        L(2, "private static ProcMapsEntry local_libc;")
        + L(2, "private static uint64 mmap_offset;")
        + L(2, "private static uint64 munmap_offset;")
        + L(2, "private static uint64 memfd_create_offset;")
        + L(2, "private static uint64 ftruncate_offset;")
        + L(2, "private static uint64 close_offset;"),
        "offset-fields",
    )

    sub(
        L(3, 'munmap_offset = (uint64) (uintptr) Gum.Module.find_export_by_name (libc_name, "munmap") - local_libc.base_address;'),
        L(3, 'munmap_offset = (uint64) (uintptr) Gum.Module.find_export_by_name (libc_name, "munmap") - local_libc.base_address;')
        + L(3, 'memfd_create_offset = resolve_libc_export (libc_name, "memfd_create");')
        + L(3, 'ftruncate_offset = resolve_libc_export (libc_name, "ftruncate");')
        + L(3, 'close_offset = resolve_libc_export (libc_name, "close");'),
        "offset-init",
    )

    sub(
        L(2, "private static void * rebase_pointer (uintptr local_ptr, ProcMapsEntry local_module, ProcMapsEntry remote_module) {"),
        L(2, "private static uint64 resolve_libc_export (string libc_name, string symbol) {")
        + L(3, "uintptr p = (uintptr) Gum.Module.find_export_by_name (libc_name, symbol);")
        + L(3, "if (p == 0)")
        + L(4, "return 0;")
        + L(3, "return (uint64) p - local_libc.base_address;")
        + L(2, "}")
        + "\n"
        + L(2, "private static void * rebase_pointer (uintptr local_ptr, ProcMapsEntry local_module, ProcMapsEntry remote_module) {"),
        "resolve-helper",
    )

    # ------------------------------------------------------------------
    # 2) memfd 分配 + 原地重映射（不用 mprotect）
    # ------------------------------------------------------------------
    alloc_block = "".join([
        L(3, 'if (res.return_value == MAP_FAILED)'),
        L(4, 'throw new Error.NOT_SUPPORTED ("Unexpected failure while trying to allocate memory");'),
        L(3, 'return res.return_value;'),
        L(2, '}'),
        "",
        L(2, "/* " + MARK + "."),
        L(2, " *"),
        L(2, " * The bootstrap region used to be one anonymous PROT_READ|PROT_WRITE|"),
        L(2, " * PROT_EXEC mapping, which /proc/pid/maps advertises.  Back it with"),
        L(2, ' * memfd_create("jit-cache") so it is indistinguishable from ART\u2019s own'),
        L(2, " * JIT code cache, and keep it W^X. */"),
        L(2, "public async uint64 allocate_memory_memfd (uint64 memfd_create_impl, uint64 ftruncate_impl,"),
        L(4, "uint64 mmap_impl, uint64 close_impl, size_t size, uint64[] fd_out,"),
        L(4, "Cancellable? cancellable) throws Error, IOError {"),
        L(3, "var create_builder = new BQvppnxs (memfd_create_impl, saved_regs);"),
        L(3, "uint64 name_location;"),
        L(3, "create_builder.reserve_stack_space (16, out name_location);"),
        L(3, "create_builder"),
        L(4, ".add_argument (name_location)"),
        L(4, ".add_argument (MFD_CLOEXEC);"),
        L(3, 'write_memory_string (name_location, "jit-cache");'),
        "",
        L(3, "RemoteCallResult res = yield create_builder.build (this).execute (cancellable);"),
        L(3, "if (res.status != COMPLETED)"),
        L(4, 'throw new Error.NOT_SUPPORTED ("Unexpected crash while trying to create a memory file");'),
        L(3, "uint64 fd = res.return_value;"),
        L(3, "if ((int64) fd < 0)"),
        L(4, 'throw new Error.NOT_SUPPORTED ("Unexpected failure while trying to create a memory file");'),
        "",
        L(3, "var truncate_builder = new BQvppnxs (ftruncate_impl, saved_regs);"),
        L(3, "truncate_builder"),
        L(4, ".add_argument (fd)"),
        L(4, ".add_argument (size);"),
        L(3, "res = yield truncate_builder.build (this).execute (cancellable);"),
        L(3, "if (res.status != COMPLETED || (int64) res.return_value != 0)"),
        L(4, 'throw new Error.NOT_SUPPORTED ("Unexpected failure while trying to size a memory file");'),
        "",
        L(3, "var map_builder = new BQvppnxs (mmap_impl, saved_regs);"),
        L(3, "map_builder"),
        L(4, ".add_argument (0)"),
        L(4, ".add_argument (size)"),
        L(4, ".add_argument (Posix.PROT_READ | Posix.PROT_WRITE)"),
        L(4, ".add_argument (Posix.MAP_SHARED)"),
        L(4, ".add_argument (fd)"),
        L(4, ".add_argument (0);"),
        L(3, "res = yield map_builder.build (this).execute (cancellable);"),
        L(3, "uint64 region_base = res.return_value;"),
        L(3, "if (res.status != COMPLETED || region_base == MAP_FAILED) {"),
        L(4, "yield close_memory_file (close_impl, fd, cancellable);"),
        L(4, 'throw new Error.NOT_SUPPORTED ("Unexpected failure while trying to map a memory file");'),
        L(3, "}"),
        "",
        L(3, "fd_out[0] = fd;"),
        "",
        L(3, "return region_base;"),
        L(2, "}"),
        "",
        L(2, "public async void close_memory_file (uint64 close_impl, uint64 fd, Cancellable? cancellable)"),
        L(4, "throws Error, IOError {"),
        L(3, "if (fd == 0)"),
        L(4, "return;"),
        L(3, "var builder = new BQvppnxs (close_impl, saved_regs);"),
        L(3, "builder.add_argument (fd);"),
        L(3, "yield builder.build (this).execute (cancellable);"),
        L(2, "}"),
        "",
        L(2, "public async void unmap_memory (uint64 munmap_impl, uint64 address, size_t size,"),
        L(4, "Cancellable? cancellable) throws Error, IOError {"),
        L(3, "var builder = new BQvppnxs (munmap_impl, saved_regs);"),
        L(3, "builder"),
        L(4, ".add_argument (address)"),
        L(4, ".add_argument (size);"),
        L(3, "yield builder.build (this).execute (cancellable);"),
        L(2, "}"),
        "",
        L(2, "/* Switch protection by re-mapping the same file range in place."),
        L(2, " * mprotect() must not be used: adding PROT_EXEC to a file mapping is"),
        L(2, " * checked against SELinux execmod, which Android neverallows."),
        L(2, " * mmap(MAP_FIXED) with PROT_EXEC only needs file:execute, which is"),
        L(2, " * granted (it is what ART relies on for jit-cache). */"),
        L(2, "public async void remap_memory (uint64 mmap_impl, uint64 address, size_t size, int prot,"),
        L(4, "uint64 fd, size_t offset, Cancellable? cancellable) throws Error, IOError {"),
        L(3, "var builder = new BQvppnxs (mmap_impl, saved_regs);"),
        L(3, "builder"),
        L(4, ".add_argument (address)"),
        L(4, ".add_argument (size)"),
        L(4, ".add_argument (prot)"),
        L(4, ".add_argument (Posix.MAP_SHARED | Posix.MAP_FIXED)"),
        L(4, ".add_argument (fd)"),
        L(4, ".add_argument (offset);"),
        "",
        L(3, "RemoteCallResult res = yield builder.build (this).execute (cancellable);"),
        L(3, "if (res.status != COMPLETED)"),
        L(4, 'throw new Error.NOT_SUPPORTED ("Unexpected crash while trying to change memory protection");'),
        L(3, "if (res.return_value != address)"),
        L(4, 'throw new Error.NOT_SUPPORTED ("remap failed: want=0x%lx got=0x%lx len=%lu fd=%lu prot=%d".printf ((ulong) address, (ulong) res.return_value, (ulong) size, (ulong) fd, prot));'),
        L(2, "}"),
    ])

    old_alloc = (L(3, 'if (res.return_value == MAP_FAILED)')
                 + L(4, 'throw new Error.NOT_SUPPORTED ("Unexpected failure while trying to allocate memory");')
                 + L(3, 'return res.return_value;')
                 + L(2, '}'))
    sub(old_alloc, alloc_block, "alloc-and-remap")

    # ------------------------------------------------------------------
    # 3) bootstrap(): memfd 区，代码页只在执行期间 RX
    # ------------------------------------------------------------------
    sub(
        L(3, "if (remote_mmap != 0) {")
        + L(4, "allocation_base = yield allocate_memory (remote_mmap, allocation_size,")
        + L(5, "Posix.PROT_READ | Posix.PROT_WRITE | Posix.PROT_EXEC, cancellable);")
        + L(3, "} else {"),
        L(3, "bool memfd_backed = false;")
        + L(3, "uint64 memfd_fd = 0;")
        + L(3, "uint64 remote_memfd_create = 0;")
        + L(3, "uint64 remote_ftruncate = 0;")
        + L(3, "uint64 remote_close = 0;")
        + L(3, "if (same_libc && memfd_create_offset != 0 && ftruncate_offset != 0 && close_offset != 0) {")
        + L(4, "remote_memfd_create = remote_libc.base_address + memfd_create_offset;")
        + L(4, "remote_ftruncate = remote_libc.base_address + ftruncate_offset;")
        + L(4, "remote_close = remote_libc.base_address + close_offset;")
        + L(3, "}")
        + ""
        + L(3, "if (remote_mmap != 0) {")
        + L(4, "if (remote_memfd_create != 0) {")
        + L(5, "try {")
        + L(6, "uint64[] fd_holder = { 0 };")
        + L(6, "allocation_base = yield allocate_memory_memfd (remote_memfd_create, remote_ftruncate,")
        + L(7, "remote_mmap, remote_close, allocation_size, fd_holder, cancellable);")
        + L(6, "memfd_fd = fd_holder[0];")
        + L(6, "if (memfd_fd == 0)")
        + L(7, 'throw new Error.NOT_SUPPORTED ("memfd fd was not propagated");')
        + L(6, "memfd_backed = true;")
        + L(5, "} catch (GLib.Error e) {")
        + L(6, "allocation_base = 0;")
        + L(5, "}")
        + L(4, "}")
        + L(4, "if (allocation_base == 0) {")
        + L(5, "allocation_base = yield allocate_memory (remote_mmap, allocation_size,")
        + L(6, "Posix.PROT_READ | Posix.PROT_WRITE | Posix.PROT_EXEC, cancellable);")
        + L(4, "}")
        + L(3, "} else {"),
        "bootstrap-alloc",
    )

    sub(
        L(4, "write_memory (allocation_base, bootstrapper_code);")
        + L(4, "maybe_fixup_helper_code (allocation_base, bootstrapper_code);")
        + L(4, "uint64 code_start = allocation_base;")
        + L(4, "uint64 code_end = code_start + bootstrapper_size;"),
        L(4, "write_memory (allocation_base, bootstrapper_code);")
        + L(4, "maybe_fixup_helper_code (allocation_base, bootstrapper_code);")
        + L(4, "uint64 code_start = allocation_base;")
        + L(4, "uint64 code_end = code_start + bootstrapper_size;")
        + L(4, "if (memfd_backed) {")
        + L(5, "yield remap_memory (remote_mmap, allocation_base, bootstrapper_size,")
        + L(6, "Posix.PROT_READ | Posix.PROT_EXEC, memfd_fd, 0, cancellable);")
        + L(4, "}"),
        "bootstrap-rx",
    )

    sub(
        L(4, "} while (status == TOO_EARLY);") + L(3, "} catch (GLib.Error e) {"),
        L(4, "} while (status == TOO_EARLY);")
        + ""
        + L(4, "if (memfd_backed) {")
        + L(5, "yield remap_memory (remote_mmap, allocation_base, bootstrapper_size,")
        + L(6, "Posix.PROT_READ | Posix.PROT_WRITE, memfd_fd, 0, cancellable);")
        + L(4, "}")
        + L(3, "} catch (GLib.Error e) {"),
        "bootstrap-rw-restore",
    )

    sub(
        L(3, "return result;") + L(2, "}") + "\n"
        + L(2, "[NoReturn]")
        + T * 2 + "private static void throw_bootstrap_error",
        L(3, "result.memfd_backed = memfd_backed;")
        + L(3, "result.memfd_fd = memfd_fd;")
        + "\n"
        + L(3, "return result;")
        + L(2, "}")
        + ""
        + L(2, "[NoReturn]")
        + T * 2 + "private static void throw_bootstrap_error",
        "bootstrap-return",
    )

    # ------------------------------------------------------------------
    # 3b) 探测该域能否把 memfd 映射成可执行；不能就退回匿名 RWX
    # ------------------------------------------------------------------
    sub(
        L(3, "result.allocated_stack.stack_base = (void *) (allocation_base + allocation_size - stack_size);"),
        L(3, "if (memfd_backed) {")
        + L(4, "try {")
        + L(5, "yield remap_memory (remote_mmap, allocation_base, 4096,")
        + L(6, "Posix.PROT_READ | Posix.PROT_EXEC, memfd_fd, 0, cancellable);")
        + L(5, "yield remap_memory (remote_mmap, allocation_base, 4096,")
        + L(6, "Posix.PROT_READ | Posix.PROT_WRITE, memfd_fd, 0, cancellable);")
        + L(4, "} catch (GLib.Error e) {")
        + L(5, 'throw new Error.NOT_SUPPORTED ("exec-probe: base=0x%lx size=%lu fd=%lu probe=%s".printf ((ulong) allocation_base, (ulong) allocation_size, (ulong) memfd_fd, e.message));')
        + L(4, "}")
        + L(3, "}")
        + ""
        + L(3, "result.allocated_stack.stack_base = (void *) (allocation_base + allocation_size - stack_size);"),
        "bootstrap-exec-probe",
    )

    # ------------------------------------------------------------------
    # 4) inject(): loader 代码页 RX，然后关掉 memfd
    # ------------------------------------------------------------------
    sub(
        L(4, "write_memory_string (loader_base + loader_layout.fallback_address_offset, fallback_address);")
        + "\n"
        + L(4, "return yield launch_loader (FROM_SCRATCH, spec, bootstrap_result, null, fallback_address, loader_layout,"),
        L(4, "write_memory_string (loader_base + loader_layout.fallback_address_offset, fallback_address);")
        + ""
        + L(4, "if (bootstrap_result.memfd_backed) {")
        + L(5, "yield remap_memory ((uintptr) bootstrap_result.libc.mmap, loader_base, loader_layout.ctx_offset,")
        + L(6, "Posix.PROT_READ | Posix.PROT_EXEC, bootstrap_result.memfd_fd, 0, cancellable);")
        + L(5, "yield close_memory_file ((uintptr) bootstrap_result.libc.close, bootstrap_result.memfd_fd,")
        + L(6, "cancellable);")
        + L(4, "}")
        + "\n"
        + L(4, "return yield launch_loader (FROM_SCRATCH, spec, bootstrap_result, null, fallback_address, loader_layout,"),
        "inject-rx",
    )

    # ------------------------------------------------------------------
    # 5) BootstrapResult 携带 memfd 状态
    # ------------------------------------------------------------------
    sub(
        L(2, "public HelperBootstrapContext context;")
        + L(2, "public HelperLibcApi libc;")
        + L(2, "public AllocatedStack allocated_stack;"),
        L(2, "public HelperBootstrapContext context;")
        + L(2, "public HelperLibcApi libc;")
        + L(2, "public AllocatedStack allocated_stack;")
        + L(2, "public bool memfd_backed;")
        + L(2, "public uint64 memfd_fd;"),
        "result-fields",
    )

    sub(
        L(3, "res.allocated_stack = allocated_stack;"),
        L(3, "res.allocated_stack = allocated_stack;")
        + L(3, "res.memfd_backed = memfd_backed;")
        + L(3, "res.memfd_fd = memfd_fd;"),
        "result-clone",
    )

    path.write_text(src)
    print("  ✓ %s 已改（%d -> %d 字节）" % (path.name, orig_len, len(src)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
