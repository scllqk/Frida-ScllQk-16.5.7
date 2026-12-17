# 15 · Gum mprotect 收口：Java bridge 匿名可执行页改 memfd-backed

> 脚本：`scripts/79-exec-mprotect-memfd.py`
> 影响：`scllqk-server` / `scllqk-agent.so` / `scllqk-gadget.so`（Gum 共享代码）

## 为什么 75 不够

`75-memfd-exec-page-allocator.py` 只在分配阶段判断 `prot & PROT_EXEC`。但 frida-java-bridge 的代码页走的是两步：

```js
Memory.alloc(Process.pageSize);   // 匿名 RW
Memory.patchCode(...);            // gum_try_mprotect(..., RWX)
```

`Memory.alloc` 发生在 `gum/backend-posix/gummemory-posix.c:gum_allocate_page_aligned()`，
分配时 `prot = GUM_PAGE_RW`，75 的过滤条件看不到；真正变成可执行的是
`gum/backend-linux/gummemory-linux.c:gum_try_mprotect()`。这就是 `Java.perform`
后仍出现 64KB + 12KB + 2×4KB 匿名 `r-xp` 的原因。

## 补丁行为

79 在 `gum_try_mprotect()` 里加一个收口：

1. 仅当目标 `prot` 含 `PROT_EXEC` 且该范围已由 80 登记（`scl_anon_exec_is_registered`）才参与收口；
2. 命中已 remap 过的区间（`scl_anon_exec_is_remapped`）时只调用 `mprotect` 改权限，不再复制/重映射；否则
3. `memfd_create("jit-cache", MFD_CLOEXEC)` + `ftruncate`；
4. 通过临时 `MAP_SHARED` 镜像把原页内容复制进 memfd；
5. `mmap(address, size, prot, MAP_SHARED | MAP_FIXED, fd, 0)` 原地重映射并记录 remapped 区间；新分配登记时清掉重叠记录；
6. 任一步失败都回退原来的 `mprotect`，不阻塞功能。

真实 VMA 保护仍是调用方请求的值；改变的只是 backing store。文件映射加执行权限走
`mmap` 而不是 `mprotect`，避免 Android 的 `file:execmod` neverallow。失败时 stderr 打印 `SCLDIAG-79-ANON-EXEC-MEMFD`，用于产物级 marker 校验。

# 79 / 80 / 81 三个脚本分开执行

workflow、`local-build.sh`、`47-build-gadget-extra.sh` 都按顺序调用，每个都跑 `--check`：

- **79（mprotect 收口）**：`gum_try_mprotect()` 中匿名 RW 页转可执行时，复制页内容到 `memfd("jit-cache")` 并 `MAP_FIXED` 原地重映射。
- **80（JS/CModule 页范围）**：`gummemory-priv.h` 暴露登记接口；`gumquickmemory.c` / `gumv8memory.cpp` 的 `Memory.alloc` 页以及 `gumcmodule.c` 的 CModule 代码页（`base = gum_memory_allocate(...)` 后）在分配成功后登记；mprotect gate 只处理已登记范围，spawn/bootstrap 不再误伤。门禁不再读进程内 `/proc/self/maps`（proccloak 会过滤），只信任 registry。CModule 页是 Java bridge 在一次 `Java.perform` 后留下 8KB/12KB 匿名 `r-xp` 的最后来源，漏登记会残留。
- **81（libffi 收口）**：`scripts/81-libffi-exec-memfd.py` 修改 `scripts/74-libffi-memfd-wx.sh` 的 libffi code mapping 为 RW `mmap` + `mprotect` RX，并在 Gum JS core 的 `ffi_closure_alloc()` 返回后补 harden 调用，保留 data/code 别名。`81` 单独存在，避免和 79/80 的门禁混在一起调试。

## 接入位置

`build.yml` 与 `scripts/local-build.sh` 的 75/76 之后、编译之前；
`scripts/47-build-gadget-extra.sh` 的第二趟 gadget 构建也要重放，避免三件套行为分叉。

## 验收

1. 外部 root 读 `/proc/<pid>/maps`：纯 attach 与 `Java.perform` 后新增匿名 `r-xp` 为 0；
   memfd 行显示为 `r-xs`/`rw-s`，名字为 `jit-cache`；
2. `/proc/<pid>/map_files` 中 memfd 名不出现身份词根；
3. `Java.use` hook 命中、NativeCallback 正常、CModule 编译可用；
4. spawn / attach / detach 无回归、无新 tombstone、干净基线一致；
5. `strings -a /path/to/scllqk-server | grep -c SCLDIAG-79-ANON-EXEC-MEMFD` 至少 1。
