#!/usr/bin/env python3
"""把 KPM text-shadow ABI 接到 frida-java-bridge 的真实 libart 补丁上。

背景
----
`_agent(1).js` 里的 text-shadow 只覆盖它自己的 Java bridge；`scllqk-server` /
`scllqk-agent.so` / gadget 实际使用的是构建期 npm 包 `frida-java-bridge`。
本脚本在 `lib/android.js` 末尾注入一个自包含包装器，统一拦截：

  * Interceptor.attach / Interceptor.replace  (libart 函数 hook)
  * Interceptor.flush                        (补丁真正落盘后)
  * Memory.patchCode                         (bridge 直接写 libart 的路径)

顺序必须是：先保存 clean 页 -> unprotect（如果已保护）-> 执行原补丁 ->
再调用 prctl(0x45820, pc, orig) 让执行看 shadow、数据读/外部读看 clean。

只在 Linux/arm64/4K 页上启用；KPM 未加载或 ABI 返回错误时静默降级，
Java hook 功能不受影响。

用法:
  python3 scripts/50-text-shadow-java-bridge.py <frida-mod源码树>
  python3 scripts/50-text-shadow-java-bridge.py <frida-mod源码树> --check
"""
import argparse
import shutil
import subprocess
import sys
from pathlib import Path

MARK_BEGIN = "/* scllqk-text-shadow-begin */"
MARK_END = "/* scllqk-text-shadow-end */"

PRELUDE = r"""
/* scllqk-text-shadow-begin */
/*
 * KPM text-shadow for the real frida-java-bridge.
 * Keep this self-contained: android.js is CommonJS and has no imports here.
 */
(function () {
  if (Process.platform !== 'linux' || Process.arch !== 'arm64' || Process.pageSize !== 4096) {
    return;
  }
  if (globalThis.__scllqkTextShadowInstalled) {
    return;
  }
  // Never install into system_server or zygote. frida-server preloads the
  // Java bridge there, and this wrapper is only needed in the target app;
  // installing it in Android 14's system_server has caused
  // Signal Catcher/watchdog abort even when the KPM is not loaded.
  var DEBUG = false;
  try {
    DEBUG = !!globalThis.__scllqkTextShadowDebug;
  } catch (e) {}
  function debugNote(msg) {
    if (DEBUG) {
      try { console.log(msg); } catch (e) {}
    }
  }

  function readCmdline() {
    try {
      return File.readAllText('/proc/self/cmdline');
    } catch (e) {
      // Some preloaded/internal-agent runtimes do not expose File.
      // Read /proc/self/cmdline through libc instead of failing open.
      var open = new NativeFunction(Module.getExportByName(null, 'open'), 'int', ['pointer', 'int']);
      var read = new NativeFunction(Module.getExportByName(null, 'read'), 'long', ['int', 'pointer', 'ulong']);
      var close = new NativeFunction(Module.getExportByName(null, 'close'), 'int', ['int']);
      var path = Memory.allocUtf8String('/proc/self/cmdline');
      var fd = open(path, 0);
      if (fd < 0) throw e;
      try {
        var buf = Memory.alloc(256);
        var n = read(fd, buf, 255);
        if (n <= 0) throw e;
        return buf.readCString();
      } finally {
        close(fd);
      }
    }
  }

  try {
    var cmdline = readCmdline();
    if (cmdline.indexOf('system_server') !== -1 ||
        cmdline.indexOf('zygote') !== -1) {
      debugNote('skip preloaded');
      return;
    }
  } catch (e) {
    // Cannot read /proc/self/cmdline: fail closed. Installing in an
    // unknown preloaded process is worse than losing the wrapper.
    debugNote('skip unknown');
    return;
  }
  globalThis.__scllqkTextShadowInstalled = true;
  debugNote('install cmd=' + cmdline.slice(0, 64));

  var SLOT = 4096;
  var PAGE_MASK = ptr('0xfffffffffffff000');
  var prctl;
  try {
    prctl = new NativeFunction(
      Module.getExportByName(null, 'prctl'),
      'int',
      ['int', 'pointer', 'pointer', 'pointer', 'pointer']
    );
  } catch (e) {
    return;
  }

  var originals = new Map();
  var mmapPages = new Set();
  var pcs = new Map();
  var active = new Set();
  var dirty = new Set();
  var unsafePages = new Set();
  var disabled = false;
  var warned = false;

  function pageOf(a) {
    return ptr(a.toString()).and(PAGE_MASK);
  }

  function isLibart(a) {
    try {
      var m = Process.findModuleByAddress(a);
      if (m === null || !/(^|\/)lib(art|dvm)\.so$/.test(m.path)) {
        return false;
      }
      var r = Process.findRangeByAddress(a);
      return r !== null && r.protection.indexOf('x') !== -1;
    } catch (e) {
      return false;
    }
  }

  var mmapFn = null;
  var munmapFn = null;
  function ensureOriginal(page) {
    var key = page.toString();
    var buf = originals.get(key);
    if (buf !== undefined) {
      return buf;
    }
    // Memory.alloc() inside the preloaded internal agent has produced a
    // pointer that was not present in the target mm on Android 14. Use a
    // real anonymous mmap here so the clean page is always page-aligned and
    // resident before KPM's copy_user_page() walks its PTE.
    if (mmapFn === null) {
      var mmapPtr = Module.getExportByName(null, 'mmap');
      if (mmapPtr !== null) {
        mmapFn = new NativeFunction(mmapPtr, 'pointer',
          ['pointer', 'ulong', 'int', 'int', 'int', 'int64']);
      }
    }
    if (mmapFn !== null) {
      buf = mmapFn(ptr(0), SLOT, 3, 34, -1, 0);
      if (buf.isNull() || buf.equals(ptr('-1'))) {
        throw new Error('[ts] mmap clean page failed');
      }
      if (munmapFn === null) {
        var munmapPtr = Module.getExportByName(null, 'munmap');
        if (munmapPtr !== null) {
          munmapFn = new NativeFunction(munmapPtr, 'int', ['pointer', 'ulong']);
        }
      }
      mmapPages.add(key);
    } else {
      var raw = Memory.alloc(SLOT * 2);
      var off = (SLOT - (raw.toInt32() & (SLOT - 1))) & (SLOT - 1);
      buf = raw.add(off);
    }
    Memory.copy(buf, page, SLOT);
    debugNote('[ts] clean page pid=' + Process.id + ' buf=' + buf + ' range=' + (Process.findRangeByAddress(buf) ? Process.findRangeByAddress(buf).protection : 'none'));
    originals.set(key, buf);
    return buf;
  }

  function unprotectPage(page) {
    var key = page.toString();
    if (active.has(key)) {
      prctl(0x45821, page, ptr(0), ptr(0), ptr(0));
      active.delete(key);
    }
  }

  function prepare(addr, size) {
    if (disabled) {
      return;
    }
    var start = pageOf(addr);
    var span = (size === undefined || size < 1) ? 1 : size;
    var last = pageOf(ptr(addr.toString()).add(span - 1));
    for (var page = start; page.compare(last) <= 0; page = page.add(SLOT)) {
      if (!isLibart(page)) {
        continue;
      }
      ensureOriginal(page);
      unprotectPage(page);
      dirty.add(page.toString());
    }
  }

  function markUnsafeIfLiteral(addr) {
    try {
      var bytes = Memory.readByteArray(ptr(addr.toString()), 16);
      if (hasSamePageLiteral(bytes, 16)) {
        unsafePages.add(pageOf(addr).toString());
        debugNote('[ts] unsafe native literal page ' + pageOf(addr));
      }
    } catch (e) {
      // Reading the target page is best-effort; failure must not break attach.
    }
  }

  function addPc(addr) {
    if (disabled) {
      return;
    }
    var page = pageOf(addr);
    if (!isLibart(page)) {
      return;
    }
    var key = page.toString();
    ensureOriginal(page);
    var list = pcs.get(key);
    if (list === undefined) {
      list = [];
      pcs.set(key, list);
    }
    var pc = ptr(addr.toString());
    var pcKey = pc.toString();
    var found = false;
    for (var i = 0; i < list.length; i++) {
      if (list[i].toString() === pcKey) {
        found = true;
        break;
      }
    }
    if (!found) {
      list.push(pc);
    }
    dirty.add(key);
  }

  function addPcRange(addr, size) {
    if (disabled) {
      return;
    }
    var span = (size === undefined || size < 1) ? 1 : size;
    var start = pageOf(addr);
    var last = pageOf(ptr(addr.toString()).add(span - 1));
    for (var page = start; page.compare(last) <= 0; page = page.add(SLOT)) {
      addPc(page);
    }
  }

  function pageChanged(key) {
    var orig = originals.get(key);
    if (orig === undefined) {
      return true;
    }
    var before = new Uint8Array(Memory.readByteArray(orig, SLOT));
    var after = new Uint8Array(Memory.readByteArray(ptr(key), SLOT));
    if (before.length !== SLOT || after.length !== SLOT) {
      return true;
    }
    for (var i = 0; i < SLOT; i++) {
      if (before[i] !== after[i]) {
        return true;
      }
    }
    return false;
  }

  function readU32(bytes, off) {
    return (bytes[off] |
            (bytes[off + 1] << 8) |
            (bytes[off + 2] << 16) |
            (bytes[off + 3] << 24)) >>> 0;
  }

  function writeU32(bytes, off, value) {
    bytes[off] = value & 0xff;
    bytes[off + 1] = (value >>> 8) & 0xff;
    bytes[off + 2] = (value >>> 16) & 0xff;
    bytes[off + 3] = (value >>> 24) & 0xff;
  }

  function addressNumber(address) {
    if (typeof address === 'number') {
      return address;
    }
    return parseInt(address.toString(), 16);
  }

  /*
   * Frida Java bridge patch shape:
   *   ldr xN, [pc, #8]
   *   br  xN
   *   .quad trampoline
   * The literal is a data read from the target page, which is fatal under
   * KPM text-shadow.  Rewrite it to:
   *   adrp xN, target_page
   *   add  xN, xN, #offset
   *   br   xN
   *   nop
   * No data is read from the protected page.  If the target has PAC bits or
   * is outside ADRP range, leave the original patch and mark its page unsafe
   * so protectDirty() never protects it.
   */
  function rewriteLiteralRedirect(address, code, size) {
    if (size < 16) {
      return false;
    }
    var src;
    if (code instanceof ArrayBuffer) {
      src = new Uint8Array(code);
    } else if (code instanceof NativePointer) {
      src = new Uint8Array(Memory.readByteArray(code, size));
    } else {
      return false;
    }
    if (src.length < 16) {
      return false;
    }
    var ldr = readU32(src, 0);
    var br = readU32(src, 4);
    if ((ldr & 0xff000000) !== 0x58000000) {
      return false;
    }
    var rt = ldr & 31;
    var literalOffset = ((ldr >>> 5) & 0x7ffff) * 4;
    if (literalOffset + 8 > src.length) {
      return false;
    }
    if (((br & 0xfffffc1f) >>> 0) !== 0xd61f0000 ||
        ((br >>> 5) & 31) !== rt) {
      return false;
    }
    var target = readU32(src, literalOffset) +
        readU32(src, literalOffset + 4) * 4294967296;
    if (target >= 0x1000000000000) {
      return false;
    }
    var pc = addressNumber(address);
    var pcPage = Math.floor(pc / 4096) * 4096;
    var targetPage = Math.floor(target / 4096) * 4096;
    var delta = targetPage - pcPage;
    if (delta < -2147483648 || delta > 2147479552) {
      return false;
    }
    var imm = Math.floor(delta / 4096) & 0x1fffff;
    var adrp = (0x90000000 | ((imm & 3) << 29) |
        (((imm >> 2) & 0x7ffff) << 5) | rt) >>> 0;
    var add = (0x91000000 | ((target - targetPage) << 10) |
        (rt << 5) | rt) >>> 0;
    var out = new Uint8Array(src);
    writeU32(out, 0, adrp);
    writeU32(out, 4, add);
    writeU32(out, 8, (0xd61f0000 | (rt << 5)) >>> 0);
    writeU32(out, 12, 0xd503201f);
    if (code instanceof ArrayBuffer) {
      // Caller can use out.buffer directly.  This path is only used by the
      // unit harness; Memory.patchCode receives a NativePointer buffer.
    } else {
      Memory.writeByteArray(code, out.buffer);
    }
    debugNote('[ts] rewrite literal redirect with adrp');
    return true;
  }

  function hasSamePageLiteral(code, size) {
    if (size < 16) {
      return false;
    }
    var bytes;
    if (code instanceof ArrayBuffer) {
      bytes = new Uint8Array(code);
    } else if (code instanceof NativePointer) {
      try {
        bytes = new Uint8Array(Memory.readByteArray(code, size));
      } catch (e) {
        return false;
      }
    } else {
      return false;
    }
    if (bytes.length < 16) {
      return false;
    }
    var ldr = readU32(bytes, 0);
    var br = readU32(bytes, 4);
    return (ldr & 0xff000000) === 0x58000000 &&
        ((br & 0xfffffc1f) >>> 0) === 0xd61f0000;
  }

  function protectDirty() {
    if (disabled) {
      return;
    }
    try {
      dirty.forEach(function (key) {
        var page = ptr(key);
        if (unsafePages.has(key)) {
          // A patch on this page still contains a same-page ldr literal.
          // Protecting it would fault read -> original -> exec -> shadow
          // forever.  Keep the live Frida patch functional and leave KPM out.
          debugNote('[ts] skip unsafe literal page ' + key);
          dirty.delete(key);
          return;
        }
        var list = pcs.get(key);
        if (list === undefined || list.length === 0) {
          dirty.delete(key);
          return;
        }
        var changed = pageChanged(key);
        if (active.has(key) && !changed) {
          // Still protected and the page still observes the clean copy; a
          // later flush without a write must not issue another PROTECT.
          dirty.delete(key);
          return;
        }
        if (active.has(key)) {
          // pageChanged() saw the live patched page while KPM had marked it
          // active. That means KPM released the shadow after a post-protect
          // write (DORMANT); drop the stale state and re-protect from the
          // original clean page below.
          unprotectPage(page);
        }
        if (!changed) {
          // Most Java hooks only replace ArtMethod metadata, not code bytes.
          // Protecting an unchanged hot libart page makes KPM fault on every
          // read/exec and can starve the app's main thread.
          debugNote('[ts] skip unchanged page ' + key);
          dirty.delete(key);
          return;
        }
        var orig = originals.get(key);
        var ok = true;
        for (var i = 0; i < list.length; i++) {
          var r = prctl(0x45820, list[i], orig, ptr(0), ptr(0));
          if (r < 0) {
            console.log('[ts] protect failed page=' + key + ' pc=' + list[i] + ' orig=' + orig + ' ret=' + r);
            ok = false;
            break;
          }
        }
        if (ok) {
          active.add(key);
          dirty.delete(key);
          debugNote('[ts] protect ' + key + ' pcs=' + list.length);
        } else {
          disabled = true;
          if (!warned) {
            warned = true;
            console.log('[ts] unavailable');
          }
        }
      });
    } catch (e) {
      disabled = true;
      if (!warned) {
        warned = true;
        console.log('[ts] unavailable');
      }
    }
    dirty.clear();
  }

  // Do not probe 0x45822 (CLEAR) here. This prelude is evaluated in every
  // process that loads frida-java-bridge, including a preloaded system_server.
  // Calling CLEAR at module-load time invokes the kernel-side text-shadow
  // teardown path and has triggered system_server watchdog/abort on Android 14.
  // Detection is lazy: protectDirty() disables the wrapper if the first real
  // PROTECT returns an error (old/non-KPM kernel).

  // Frida 16.5 exposes `Memory` and `Interceptor` as frozen objects:
  // `Object.getOwnPropertyDescriptor(Memory, 'patchCode').writable === false`
  // and `configurable === false`. Assigning `Memory.patchCode = ...` throws
  // TypeError and made the old prelude return before installing anything.
  // The *global bindings* themselves are writable, so install thin wrapper
  // objects that delegate every property/method to the original object.
  function cloneGlobal(orig, overrides) {
    var out = {};
    var names = Object.getOwnPropertyNames(orig);
    for (var i = 0; i < names.length; i++) {
      var name = names[i];
      try {
        var v = orig[name];
        out[name] = (typeof v === 'function') ? v.bind(orig) : v;
      } catch (e) {
        // Some native-backed accessors may be unreadable; leave them out.
      }
    }
    Object.keys(overrides).forEach(function (name) {
      out[name] = overrides[name];
    });
    return out;
  }

  var originalMemory = Memory;
  var originalInterceptor = Interceptor;
  var originalPatchCode = originalMemory.patchCode.bind(originalMemory);
  var originalAttach = originalInterceptor.attach.bind(originalInterceptor);
  var originalReplace = originalInterceptor.replace.bind(originalInterceptor);
  var originalFlush = originalInterceptor.flush.bind(originalInterceptor);
  var originalDetachAll = originalInterceptor.detachAll.bind(originalInterceptor);

  var attach = originalAttach;
  var replace = originalReplace;
  var flush = originalFlush;
  var patchCode = originalPatchCode;
  var detachAll = originalDetachAll;

  var interceptorWrapper = cloneGlobal(originalInterceptor, {
    attach: function (target, callbacks, data) {
      var addr;
      try {
        addr = ptr(target.toString());
      } catch (e) {
        return attach(target, callbacks, data);
      }
      prepare(addr, 16);
      var result;
      try {
        result = attach(target, callbacks, data);
      } catch (e) {
        // The bridge refused this target (e.g. invalid/non-code address).
        // Do not leave a dirty page for a later PROTECT: KPM must only see
        // pages that were actually patched successfully.
        dirty.clear();
        throw e;
      }
      addPc(addr);
      markUnsafeIfLiteral(addr);
      return result;
    },
    replace: function (target, replacement, data) {
      var addr;
      try {
        addr = ptr(target.toString());
      } catch (e) {
        return replace(target, replacement, data);
      }
      prepare(addr, 16);
      var result;
      try {
        result = replace(target, replacement, data);
      } catch (e) {
        dirty.clear();
        throw e;
      }
      addPc(addr);
      markUnsafeIfLiteral(addr);
      return result;
    },
    flush: function () {
      var result = flush();
      protectDirty();
      return result;
    },
    detachAll: function () {
      var result = detachAll();
      try {
        active.forEach(function (key) {
          prctl(0x45821, ptr(key), ptr(0), ptr(0), ptr(0));
        });
      } catch (e) {
        // The process is going away; do not let cleanup break detach.
      }
      try {
        if (munmapFn !== null) {
          mmapPages.forEach(function (key) {
            var buf = originals.get(key);
            if (buf !== undefined) {
              munmapFn(buf, SLOT);
            }
          });
        }
      } catch (e) {
        // Best-effort cleanup; never break detachAll.
      }
      active.clear();
      dirty.clear();
      pcs.clear();
      originals.clear();
      mmapPages.clear();
      unsafePages.clear();
      return result;
    }
  });

  var memoryWrapper = cloneGlobal(originalMemory, {
    patchCode: function (address, size, code) {
      prepare(address, size);
      var replacementCode = code;
      if (typeof code === 'function') {
        replacementCode = function (codePtr) {
          var result = code(codePtr);
          try {
            if (!rewriteLiteralRedirect(address, codePtr, size) &&
                hasSamePageLiteral(codePtr, size)) {
              unsafePages.add(pageOf(address).toString());
              debugNote('[ts] unsafe literal page ' + pageOf(address));
            }
          } catch (e) {
            // The callback can be a non-standard patch writer; do not break
            // it just because the byte rewrite did not match.
          }
          return result;
        };
      }
      var result;
      try {
        result = patchCode(address, size, replacementCode);
      } catch (e) {
        // installLaunchTimeoutRemovalInstrumentation() can throw
        // "Error: invalid address" here on stock Frida as well. That is
        // harmless while KPM is absent, but calling PROTECT for an
        // unpatched page makes the kernel text-shadow path run in
        // system_server and has triggered watchdog/abort on Android 14.
        // Failed patches must not reach protectDirty(). Keep the wrapper
        // installed, but let the Java bridge continue initializing: this
        // particular hook is optional and otherwise aborts the whole bridge
        // before any real libart patch can be protected.
        if (String(e).indexOf('invalid address') !== -1) {
          debugNote('[ts] skip invalid patch ' + address);
          dirty.clear();
          return;
        }
        dirty.clear();
        throw e;
      }
      addPcRange(address, size);
      protectDirty();
      return result;
    }
  });

  globalThis.Interceptor = interceptorWrapper;
  globalThis.Memory = memoryWrapper;
  debugNote('[ts] wrapper installed');
})();
/* scllqk-text-shadow-end */
"""


def find_android_js(tree: Path):
    build = tree / "build"
    if not build.exists():
        sys.exit(f"✗ 找不到构建目录: {build}（先跑一次 20-build.sh）")
    found = sorted(build.rglob("frida-java-bridge/lib/android.js"))
    # 只保留 node_modules 里的运行时代码，避免命中源码/临时树
    found = [p for p in found if "node_modules" in p.parts]
    if not found:
        sys.exit("✗ 没找到 node_modules/frida-java-bridge/lib/android.js")
    return found


def inject_one(path: Path) -> bool:
    src = path.read_text(encoding="utf-8")
    if MARK_BEGIN in src:
        return False
    if "module.exports = {" not in src:
        sys.exit(f"✗ {path} 结构不符（没有 module.exports），拒绝注入")
    if "Memory.patchCode" not in src:
        sys.exit(f"✗ {path} 没有 Memory.patchCode，版本可能不符")
    idx = src.index("module.exports = {")
    out = src[:idx] + PRELUDE + "\n" + src[idx:]
    path.write_text(out, encoding="utf-8")
    return True


def drop_stale_runtime(files):
    """node_modules 不是 ninja 依赖；改完必须删 runtime 产物强制重编。"""
    deleted = 0
    seen = set()
    for js in files:
        # .../runtime.bundle.p/node_modules/frida-java-bridge/lib/android.js
        runtime = js.parents[3] if len(js.parents) > 3 else None
        if runtime is None or runtime.name != "runtime.bundle.p":
            continue
        gumjs = runtime.parent
        if gumjs in seen:
            continue
        seen.add(gumjs)
        for name in ("gumquickscript-runtime.h", "gumv8script-runtime.h",
                     "gumcmodule-runtime.h", "runtime.bundle"):
            for p in gumjs.rglob(name):
                p.unlink()
                deleted += 1
        for outdir in ("out-qjs", "out-v8"):
            for p in gumjs.rglob(outdir):
                if p.is_dir():
                    shutil.rmtree(p, ignore_errors=True)
                    deleted += 1
    return deleted


def check_one(path: Path):
    src = path.read_text(encoding="utf-8")
    for needle in (MARK_BEGIN, MARK_END, "0x45820", "Interceptor.attach", "Memory.patchCode"):
        if needle not in src:
            sys.exit(f"✗ {path} 缺少 {needle}")
    subprocess.run(["node", "--check", str(path)], check=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("tree", type=Path)
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()

    files = find_android_js(args.tree.resolve())
    changed = 0
    for p in files:
        if args.check:
            check_one(p)
            print(f"[ok] {p}")
        else:
            if inject_one(p):
                changed += 1
                print(f"[inject] {p}")
            else:
                print(f"[skip] {p}")
    if not args.check:
        for p in files:
            check_one(p)
        if changed:
            deleted = drop_stale_runtime(files)
            print(f"删除 runtime 中间产物 {deleted} 项 —— make 会强制重编 Java bridge")
        print(f"完成: {changed}/{len(files)} 个 android.js 注入 text-shadow 包装")
    else:
        print(f"检查完成: {len(files)} 个 android.js")


if __name__ == "__main__":
    main()
