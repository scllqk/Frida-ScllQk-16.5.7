#!/bin/bash
# ============================================================================
# 74: 把 libffi 的 closure 代码页从「匿名 RWX」改成「memfd 双映射」。
#
# 背景：gum 的 NativeCallback 走 libffi 的 ffi_closure_alloc，Android 上默认
# 会 mmap 一页匿名 PROT_READ|PROT_WRITE|PROT_EXEC（4KB）当 closure 池。这是
# 进程里最后一个匿名可执行页，是明确的可 grep 特征。
#
# 改法（三处，全在 src/closures.c + meson.build）：
#   1. LINUX/ANDROID 分支 `#define is_selinux_enabled() 0` -> 1
#      Android 永远开着 SELinux，dlmmap() 必须走 dlmmap_locked()：
#      代码段和 data 段分别 mmap 同一个 memfd，天然 W^X。
#   2. open_temp_exec_file_memfd() 用 syscall(SYS_memfd_create) 而不是
#      libc 包装：bionic 的 memfd_create() 只在 API 30+ 导出，本 SDK 按
#      API 21 编，用裸 syscall 才能在老设备上工作。
#   3. memfd 名 "libffi" -> "jit-cache"，与 ART 自己的 JIT 缓存同名。
#
# 为什么必须两个架构：android-arm64 目标会额外产 arm 兼容包
# (compat/arch-support.bundle)，32 位 agent/gadget 也链接 sdk-android-arm
# 里的 libffi.a。只补 arm64 会留下 32 位那份裸 RWX。
#
# 用法:
#   bash scripts/legacy/74-libffi-memfd-wx.sh            # 编译并安装到两个 SDK
#   bash scripts/legacy/74-libffi-memfd-wx.sh --check    # 只校验 SDK 里的 .a
#
# 前置: 必须先跑过 scripts/legacy/20-build-native.sh —— 它会 deploy
#       deps/sdk-android-{arm64,arm}/。本脚本不负责下载 SDK。
# 之后: 必须再跑一次 scripts/legacy/90-build-make.sh 让 gum/agent/gadget 重新链接。
# ============================================================================
set -euo pipefail
cd "$(dirname "$0")/../.."

REPO_ROOT="$PWD"
FRIDA_MOD="$REPO_ROOT/src/frida-mod"
NDK="${ANDROID_NDK_ROOT:-/home/qk/frida-build/android-ndk-r25c}"
LLVM_BIN="$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin"
WORK="$REPO_ROOT/vendor/libffi-memfd"
SRC="$WORK/src"
BUILD_ROOT="$WORK/build"
LIBCFFI_COMMIT="10bcbcc6295e559b7c952b054e7669a912d3ce06"
MESON_PY="$FRIDA_MOD/releng/meson/meson.py"

MODE="apply"
if [ "${1:-}" = "--check" ]; then MODE="check"; fi

say() { printf '\033[1m==> %s\033[0m\n' "$*"; }
die() { printf '\033[31m✗ %s\033[0m\n' "$*" >&2; exit 1; }

# ---------------------------------------------------------------------------
# --check: 只看 SDK 里的 .a，不编译
# ---------------------------------------------------------------------------
if [ "$MODE" = "check" ]; then
  rc=0
  for arch in arm64 arm; do
    a="$FRIDA_MOD/deps/sdk-android-$arch/lib/libffi.a"
    [ -f "$a" ] || { echo "✗ 缺少 $a（先跑 20-build-native.sh）"; rc=1; continue; }
    n=$("$LLVM_BIN/llvm-nm" "$a" 2>/dev/null | grep -c "open_temp_exec_file_memfd" || true)
    if [ "$n" -lt 1 ]; then echo "✗ $arch: libffi.a 里没有 memfd 路径（补丁没生效）"; rc=1; fi
    if "$LLVM_BIN/llvm-nm" -u "$a" 2>/dev/null | grep -q " U memfd_create$"; then
      echo "✗ $arch: 仍在引用 libc memfd_create（应为裸 syscall）"; rc=1
    fi
    if "$LLVM_BIN/llvm-ar" p "$a" closures.c.o 2>/dev/null | grep -aq "libffi"; then echo "✗ $arch: closures.c.o 仍残留 memfd 名 \"libffi\""; rc=1; fi
    if ! "$LLVM_BIN/llvm-ar" p "$a" tramp.c.o 2>/dev/null | grep -aq "scllqk-tramp-memfd"; then
      echo "✗ $arch: tramp.c.o 里没有 trampoline memfd 补丁标记"; rc=1;
    fi
    if ! "$LLVM_BIN/llvm-ar" p "$a" closures.c.o 2>/dev/null | grep -aq "SCLDIAG-74-CLOSURE-MEMFD"; then
      echo "✗ $arch: closures.c.o 里没有 closure memfd marker"; rc=1;
    fi
    [ "$rc" = 0 ] && echo "✓ $arch: memfd 路径就位，无 libc memfd_create 符号，trampoline 补丁已编入"
  done
  exit $rc
fi

# ---------------------------------------------------------------------------
# 0. 前置检查
# ---------------------------------------------------------------------------
[ -d "$FRIDA_MOD/deps/sdk-android-arm64" ] || die "缺 deps/sdk-android-arm64 —— 先跑 scripts/legacy/20-build-native.sh（它负责 deploy SDK）"
[ -d "$FRIDA_MOD/deps/sdk-android-arm" ]   || die "缺 deps/sdk-android-arm —— 同上（arm64 目标会附带 32 位兼容包，必需）"
[ -x "$LLVM_BIN/aarch64-linux-android21-clang" ] || die "缺 NDK clang（ANDROID_NDK_ROOT=$NDK）"
[ -x "$LLVM_BIN/armv7a-linux-androideabi21-clang" ] || die "缺 NDK armv7a clang（ANDROID_NDK_ROOT=$NDK）"
if [ -f "$MESON_PY" ]; then MESON=("python3" "$MESON_PY"); else MESON=(meson); fi

mkdir -p "$WORK"

# ---------------------------------------------------------------------------
# 1. 取 frida/libffi（固定 commit，与 SDK 里那份同源）
# ---------------------------------------------------------------------------
if [ ! -d "$SRC/.git" ]; then
  say "[1/5] clone frida/libffi"
  git clone --quiet https://github.com/frida/libffi.git "$SRC"
fi
say "[1/5] checkout $LIBCFFI_COMMIT"
git -C "$SRC" fetch --quiet origin "$LIBCFFI_COMMIT" 2>/dev/null || true
git -C "$SRC" checkout --quiet "$LIBCFFI_COMMIT"
git -C "$SRC" checkout --quiet -- src/closures.c meson.build 2>/dev/null || true

# ---------------------------------------------------------------------------
# 2. 打补丁（幂等：已含标记就跳过）
# ---------------------------------------------------------------------------
say "[2/5] patch src/closures.c + src/tramp.c + meson.build"
python3 - "$SRC" <<'PY'
import pathlib, sys
src = pathlib.Path(sys.argv[1])

# ---- closures.c -----------------------------------------------------------
p = src / "src" / "closures.c"
s = p.read_text()
if "scllqk: force the memfd W^X path" in s:
    print("  closures.c 已打过补丁，跳过")
else:
    def sub(old, new, tag):
        global s
        n = s.count(old)
        if n != 1:
            raise SystemExit("%s: expected 1 occurrence, found %d" % (tag, n))
        s = s.replace(old, new)

    # 1) Android 永远开着 SELinux -> 必须走 dlmmap_locked（memfd 双映射）
    sub(
        "#include <sys/mman.h>\n#define LACKS_SYS_MMAN_H 1\n\n#define is_selinux_enabled() 0\n",
        "#include <sys/mman.h>\n#define LACKS_SYS_MMAN_H 1\n\n"
        "/* scllqk: force the memfd W^X path.\n"
        "   Android always runs with SELinux enabled, and never allows a single\n"
        "   anonymous PROT_READ|PROT_WRITE|PROT_EXEC mapping for closures.\n"
        "   Forcing this to 1 makes dlmmap() fall through to dlmmap_locked(),\n"
        "   which maps code and data separately from a memfd.  */\n"
        "#define is_selinux_enabled() 1\n",
        "selinux",
    )

    # 2) memfd_create 走裸 syscall（API 21 没有 libc 包装）
    sub(
        "#ifdef HAVE_MEMFD_CREATE\n/* Open a temporary file name, and immediately unlink it.  */\n"
        "static int\nopen_temp_exec_file_memfd (const char *name)\n{\n  int fd;\n"
        "  fd = memfd_create (name, MFD_CLOEXEC);\n  return fd;\n}\n#endif\n",
        "#ifdef HAVE_MEMFD_CREATE\n"
        "#include <sys/syscall.h>\n"
        "#ifndef MFD_CLOEXEC\n# define MFD_CLOEXEC 0x0001U\n#endif\n"
        "/* Open an anonymous in-memory file for executable mappings.  */\n"
        "static int\nopen_temp_exec_file_memfd (const char *name)\n{\n"
        "  return syscall (SYS_memfd_create, name, MFD_CLOEXEC);\n}\n#endif\n",
        "memfd-syscall",
    )

    # 3) memfd 名与 ART 的 JIT 缓存一致
    # 3) memfd-back the closure pool itself.
    if "scllqk: memfd closure pool" not in s:
        sub(
            "#include <sys/mman.h>\n#define LACKS_SYS_MMAN_H 1\n",
            "#include <sys/mman.h>\n#include <sys/syscall.h>\n#include <stdio.h>\n#define LACKS_SYS_MMAN_H 1\n\n"
            "/* scllqk: survive gc-sections + strip */\n"
            "__attribute__((used)) const char scllqk_closure_memfd_marker[] =\n"
            "  \"SCLDIAG-74-CLOSURE-MEMFD\";\n",

            "syscall-include",
        )
        sub(
            """  /* Primary mapping is RW, but request permission to switch to PROT_EXEC later. */
  prot = PROT_READ | PROT_WRITE | PROT_MPROTECT(PROT_EXEC);
  dataseg = mmap(NULL, rounded_size, prot, MAP_ANON | MAP_PRIVATE, -1, 0);
  if (dataseg == MAP_FAILED)
    return NULL;

  /* Create secondary mapping and switch it to RX. */
  codeseg = mremap(dataseg, rounded_size, NULL, rounded_size, MAP_REMAPDUP);
  if (codeseg == MAP_FAILED) {
    munmap(dataseg, rounded_size);
    return NULL;
  }
  if (mprotect(codeseg, rounded_size, PROT_READ | PROT_EXEC) == -1) {
    munmap(codeseg, rounded_size);
    munmap(dataseg, rounded_size);
    return NULL;
  }""",
            """  /* scllqk: memfd closure pool */
  fprintf (stderr, "[SCLDIAG] 74 closure pool\n");
  prot = PROT_READ | PROT_WRITE;
  dataseg = MAP_FAILED;
  codeseg = MAP_FAILED;
#if defined(__linux__)
  {
    int scl_fd = (int) syscall (__NR_memfd_create, "jit-cache", 1);
    if (scl_fd != -1)
      {
        if (ftruncate (scl_fd, rounded_size) == 0)
          {
            dataseg = mmap (NULL, rounded_size, PROT_READ | PROT_WRITE,
                MAP_SHARED, scl_fd, 0);
            if (dataseg != MAP_FAILED)
              {
                codeseg = mmap (NULL, rounded_size,
                    PROT_READ | PROT_EXEC, MAP_SHARED, scl_fd, 0);
                if (codeseg == MAP_FAILED)
                  {
                    munmap (dataseg, rounded_size);
                    dataseg = MAP_FAILED;
                  }
              }
          }
        close (scl_fd);
      }
  }
#endif
  if (dataseg == MAP_FAILED || codeseg == MAP_FAILED)
    {
      fprintf (stderr, "[SCLDIAG] 74 closure memfd failed\n");
      return NULL;
    }""",
            "closure-pool",
        )

    sub(
        '  { open_temp_exec_file_memfd, "libffi", 0 },',
        '  { open_temp_exec_file_memfd, "jit-cache", 0 },',
        "memfd-name",
    )
    p.write_text(s)
    print("  closures.c: 3 处已改")

# ---- tramp.c -------------------------------------------------------------
# 74 原来只改 closures.c 的 dlmmap path；libffi 的静态 trampoline table 仍在
# tramp_table_map() 里用匿名 RW mmap + MAP_FIXED 建 code table，Java bridge
# 之后留下的匿名 r-xp 页就是它。必须同样 memfd 化。
p = src / "src" / "tramp.c"
t = p.read_text()
if "scllqk: memfd trampoline table" in t:
    print("  tramp.c 已打过补丁，跳过")
else:
    def tsub(old, new, tag):
        global t
        n = t.count(old)
        if n != 1:
            raise SystemExit("%s: expected 1 occurrence, found %d" % (tag, n))
        t = t.replace(old, new)

    tsub(
        "#include <fficonfig.h>\n\n#ifdef FFI_EXEC_STATIC_TRAMP\n",
        "#include <fficonfig.h>\n\n"
        "const char scllqk_trampoline_memfd_marker[] = \"scllqk-tramp-memfd\";\n\n"
        "#ifdef FFI_EXEC_STATIC_TRAMP\n",
        "tramp-marker",
    )
    tsub(
        "#ifdef __linux__\n#include <linux/limits.h>\n#include <linux/types.h>\n#endif\n",
        "#ifdef __linux__\n#include <linux/limits.h>\n#include <linux/types.h>\n"
        "#include <sys/syscall.h>\n#ifndef MFD_CLOEXEC\n"
        "# define MFD_CLOEXEC 0x0001U\n#endif\n#endif\n",
        "tramp-includes",
    )
    tsub(
        """static int
tramp_table_map (struct tramp_table *table)
{
  char *addr;

  /*
   * Create an anonymous mapping twice the map size. The top half will be used
   * for the code table. The bottom half will be used for the parameter table.
   */
  addr = mmap (NULL, tramp_globals.map_size * 2, PROT_READ | PROT_WRITE,
    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (addr == MAP_FAILED)
    return 0;

  /*
   * Replace the top half of the anonymous mapping with the code table mapping.
   */
  table->code_table = mmap (addr, tramp_globals.map_size, PROT_READ | PROT_EXEC,
    MAP_PRIVATE | MAP_FIXED, tramp_globals.fd, tramp_globals.offset);
  if (table->code_table == MAP_FAILED)
    {
      (void) munmap (addr, tramp_globals.map_size * 2);
      return 0;
    }
  table->parm_table = table->code_table + tramp_globals.map_size;
  return 1;
}
""",
        """static int
tramp_table_map (struct tramp_table *table)
{
  char *addr;

#if defined (__linux__)
  /* scllqk: memfd trampoline table. The upstream anonymous mapping leaves
   * an r-xp anonymous VMA after Java.perform; mirror the closure-pool fix by
   * backing both halves with one private memfd named like ART's jit-cache. */
  {
    int scl_fd = (int) syscall (__NR_memfd_create, "jit-cache", MFD_CLOEXEC);
    size_t scl_size = tramp_globals.map_size * 2;
    if (scl_fd != -1)
      {
        if (ftruncate (scl_fd, (off_t) scl_size) == 0 &&
            write (scl_fd, tramp_globals.text, tramp_globals.map_size) ==
                (ssize_t) tramp_globals.map_size)
          {
            addr = mmap (NULL, scl_size, PROT_READ | PROT_WRITE,
                MAP_SHARED, scl_fd, 0);
            if (addr != MAP_FAILED)
              {
                table->code_table = mmap (addr, tramp_globals.map_size,
                    PROT_READ | PROT_EXEC, MAP_SHARED | MAP_FIXED, scl_fd, 0);
                if (table->code_table != MAP_FAILED)
                  {
                    table->parm_table = table->code_table +
                        tramp_globals.map_size;
                    close (scl_fd);
                    return 1;
                  }
                (void) munmap (addr, scl_size);
              }
          }
        close (scl_fd);
      }
  }
#endif

  /* Fallback: upstream anonymous mapping. */
  addr = mmap (NULL, tramp_globals.map_size * 2, PROT_READ | PROT_WRITE,
    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (addr == MAP_FAILED)
    return 0;

  table->code_table = mmap (addr, tramp_globals.map_size, PROT_READ | PROT_EXEC,
    MAP_PRIVATE | MAP_FIXED, tramp_globals.fd, tramp_globals.offset);
  if (table->code_table == MAP_FAILED)
    {
      (void) munmap (addr, tramp_globals.map_size * 2);
      return 0;
    }
  table->parm_table = table->code_table + tramp_globals.map_size;
  return 1;
}
""",
        "tramp-table-map",
    )
    p.write_text(t)
    print("  tramp.c: memfd trampoline table 已改")

# ---- meson.build ----------------------------------------------------------
m = src / "meson.build"
s = m.read_text()
if "scllqk: force HAVE_MEMFD_CREATE" in s:
    print("  meson.build 已打过补丁，跳过")
else:
    old = """foreach f : functions
  if cc.has_function(f)
    define = 'HAVE_' + f.underscorify().to_upper()
    ffi_conf.set(define, 1)
  endif
endforeach"""
    new = """foreach f : functions
  # scllqk: force HAVE_MEMFD_CREATE on Android.  bionic only exports
  # memfd_create() from API 30 while this tree is built against API 21, so the
  # symbol probe fails; closures.c calls the raw syscall, so force it on.
  if f == 'memfd_create' and host_machine.system() == 'android'
    ffi_conf.set('HAVE_MEMFD_CREATE', 1)
  elif cc.has_function(f)
    define = 'HAVE_' + f.underscorify().to_upper()
    ffi_conf.set(define, 1)
  endif
endforeach"""
    if s.count(old) != 1:
        raise SystemExit("meson.build: anchor mismatch (%d)" % s.count(old))
    m.write_text(s.replace(old, new))
    print("  meson.build: HAVE_MEMFD_CREATE 已强制")
PY

# ---------------------------------------------------------------------------
# 3. 交叉文件（每个架构一份，最小集，只给 libffi 的 meson 用）
# ---------------------------------------------------------------------------
say "[3/5] 生成交叉文件"
write_cross() {  # $1=arch  $2=cpu_family  $3=cpu  $4=clang wrapper  $5=额外 c_args 后缀
  cat > "$WORK/cross-$1.txt" <<EOF
[binaries]
c = '$LLVM_BIN/$4'
ar = '$LLVM_BIN/llvm-ar'
strip = '$LLVM_BIN/llvm-strip'

[built-in options]
c_args = ['-DANDROID', '-fPIC', '-O2', '-ffunction-sections', '-fdata-sections', '-Wno-deprecated-declarations', '-Wno-macro-redefined'$5]
c_link_args = ['-Wl,-z,relro', '-Wl,-z,noexecstack', '-Wl,--gc-sections']

[properties]
needs_exe_wrapper = true

[host_machine]
system = 'android'
cpu_family = '$2'
cpu = '$3'
endian = 'little'
EOF
}
write_cross arm64 aarch64 aarch64 aarch64-linux-android21-clang ""
# 32 位必须关掉 LFS：NDK r25 默认 _FILE_OFFSET_BITS=64，会把 mmap 重定向成
# mmap64，而 API 21 的 32 位桩里没有这个符号 —— 链接时 undefined symbol。
write_cross arm   arm     armv7-a armv7a-linux-androideabi21-clang ", '-D_FILE_OFFSET_BITS=32'"

# ---------------------------------------------------------------------------
# 4. 两个架构分别编译
# ---------------------------------------------------------------------------
for arch in arm64 arm; do
  say "[4/5] 编译 libffi ($arch)"
  rm -rf "$BUILD_ROOT-$arch"
  "${MESON[@]}" setup "$BUILD_ROOT-$arch" "$SRC" \
    --cross-file="$WORK/cross-$arch.txt" \
    --buildtype=release --default-library=static \
    -Dexe_static_tramp=true -Dtests=false -Ddoc=false \
    -Dffi-build-versioned=false >/dev/null
  ninja -C "$BUILD_ROOT-$arch" >/dev/null
  a="$BUILD_ROOT-$arch/src/libffi.a"
  [ -f "$a" ] || die "$arch: 没有产出 libffi.a"
  [ "$(grep -c '^#define HAVE_MEMFD_CREATE' "$BUILD_ROOT-$arch/fficonfig.h" || true)" = "1" ] \
    || die "$arch: HAVE_MEMFD_CREATE 没生效"
  if "$LLVM_BIN/llvm-nm" -u "$a" | grep -q " U memfd_create$"; then
    die "$arch: 仍引用 libc memfd_create"
  fi
  printf '  %s: %s 字节\n' "$arch" "$(stat -c%s "$a")"
done

# ---------------------------------------------------------------------------
# 5. 外科式替换 SDK libffi.a 的 closures.c.o / tramp.c.o
#    不整包覆盖：整包替换会让 link 取到不同布局的 archive，之前 whole-archive
#    也没让 patched member 生效。只替换这两个 member，符号集合和 archive 布局
#    与 SDK 原件保持一致，ninja 正常链接即可。
# ---------------------------------------------------------------------------
say "[5/5] 替换 deps/sdk-android-{arm64,arm}/lib/libffi.a 的 closures.c.o / tramp.c.o"
for arch in arm64 arm; do
  dst="$FRIDA_MOD/deps/sdk-android-$arch/lib/libffi.a"
  [ -f "$dst.orig" ] || cp -a "$dst" "$dst.orig"
  patch_a="$BUILD_ROOT-$arch/src/libffi.a"
  [ -f "$patch_a" ] || die "$arch: 没有产出 $patch_a"
  tmp="$(mktemp -d)"
  (
    cd "$tmp"
    "$LLVM_BIN/llvm-ar" x "$patch_a" closures.c.o tramp.c.o
    for member in closures.c.o tramp.c.o; do
      [ -f "$member" ] || die "$arch: patched archive 缺少 $member"
    done
    cp "$dst" "$dst.new"
    "$LLVM_BIN/llvm-ar" r "$dst.new" closures.c.o tramp.c.o
    "$LLVM_BIN/llvm-ranlib" "$dst.new" 2>/dev/null || true
    mv "$dst.new" "$dst"
  )
  rm -rf "$tmp"
  printf '  ✓ %s: closures.c.o + tramp.c.o 已替换 (%s 字节)\n' "$arch" "$(stat -c%s "$dst")"
done

say "完成。必须再跑一次 scripts/legacy/90-build-make.sh 让 gum/agent/gadget 重新链接。"
bash "$REPO_ROOT/scripts/legacy/74-libffi-memfd-wx.sh" --check
