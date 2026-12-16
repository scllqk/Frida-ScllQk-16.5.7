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

1. 仅当目标 `prot` 含 `PROT_EXEC` 才参与判断；
2. 读 `/proc/self/maps`，要求目标页落在**纯匿名 VMA**（dev `00:00`、inode 0、5 字段无 pathname）；
3. `memfd_create("jit-cache", MFD_CLOEXEC)` + `ftruncate`；
4. 通过临时 `MAP_SHARED` 镜像把原页内容复制进 memfd；
5. `mmap(address, size, prot, MAP_SHARED | MAP_FIXED, fd, 0)` 原地重映射；
6. 任一步失败都回退原来的 `mprotect`，不阻塞功能。

真实 VMA 保护仍是调用方请求的值；改变的只是 backing store。文件映射加执行权限走
`mmap` 而不是 `mprotect`，避免 Android 的 `file:execmod` neverallow。失败时 stderr 打印 `SCLDIAG-79-ANON-EXEC-MEMFD`，用于产物级 marker 校验。

## 80：把 79 收窄到 JS `Memory.alloc` 页

79 实测误伤 spawn/Zymbiote：bootstrap/loader 也会 mprotect 匿名页，被 79 改成 memfd-backed 后 spawn gate 失败并导致整机重启。

`scripts/80-exec-mprotect-jsheap-scope.py` 在 79 之上加一层范围判定：

- 在 `gummemory-priv.h` 暴露 `scl_anon_exec_register()` / `scl_anon_exec_is_registered()`；
- `gumquickmemory.c` 与 `gumv8memory.cpp` 的 `Memory.alloc` 页分支在分配成功后登记页范围；
- `gum_try_mprotect()` 只有在目标页已登记、且仍是纯匿名 VMA 时才走 79 的 memfd 重映射。

79 没有被注释，memfd 重映射逻辑仍在；80 只是把触发条件从“所有匿名页”收窄为“JS 脚本显式申请过的页”。spawn/bootstrap 不经过 `Memory.alloc`，因此不会再被改 backing。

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
