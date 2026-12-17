#!/usr/bin/env python3
"""把 KPM text-shadow ABI 接到 frida-java-bridge 的真实 libart 补丁上。

背景
----
`_agent(1).js` 里的 text-shadow 只覆盖它自己的 Java bridge；`scllqk-server` /
`scllqk-agent.so` / gadget 实际使用的是构建期 npm 包 `frida-java-bridge`。
本脚本在 `lib/android.js` 末尾注入一个自包含包装器，统一拦截：

  * Interceptor.attach / Interceptor.replace  (libart/libc 函数 hook，写入后自动 flushDirty)
  * Interceptor.flush                        (补丁真正落盘后)
  * Memory.patchCode                         (bridge 直接写 libart 的路径)

顺序必须是：先保存 clean 页 -> unprotect（如果已保护）-> 执行原补丁 ->
再调用 prctl(0x57580006, pid, page, patched_page, 4096) 写 shadow；

只在 Linux/arm64/4K 页上启用；KPM 未加载或 ABI 返回错误时静默降级，
Java hook 功能不受影响。

用法:
  python3 scripts/legacy/50-text-shadow-java-bridge.py <frida-mod源码树>
  python3 scripts/legacy/50-text-shadow-java-bridge.py <frida-mod源码树> --check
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
 * KPM text-shadow for frida-java-bridge, direct PATCH/RELEASE ABI.
 *
 * Do NOT use PR_TEXT_SHADOW_PROTECT.  That path copies a clean page and
 * protects the whole page after Frida has already patched it.  The supported
 * model is:
 *
 *   prctl(PR_WXSHADOW_PATCH, pid, addr, buf, len)
 *   prctl(PR_WXSHADOW_RELEASE, pid, addr)
 *
 * KPM creates the shadow page, writes buf and activates it.  Before PATCH we
 * must relocate every same-page LDR literal in the page: the Frida entry
 * patch itself is exactly:
 *
 *   ldr x16, [pc,#8]
 *   br  x16
 *   .quad trampoline
 *
 * and under KPM the literal read would switch to the original view and the
 * next fetch back to the shadow view forever (livelock).
 */
(function () {
  if (Process.platform !== 'linux' || Process.arch !== 'arm64' || Process.pageSize !== 4096) {
    return;
  }
  if (globalThis.__scllqkTextShadowInstalled) {
    return;
  }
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
    debugNote('skip unknown');
    return;
  }
  globalThis.__scllqkTextShadowInstalled = true;

  var PAGE = 4096;
  var PAGE_MASK = ptr('0xfffffffffffff000');
  var PR_WXSHADOW_PATCH = 0x57580006;
  var PR_WXSHADOW_RELEASE = 0x57580008;
  var MAP_SHARED = 1;
  var MAP_PRIVATE = 2;
  var MAP_ANON = 0x20;
  var MAP_FIXED_NOREPLACE = 0x100000;
  var PROT_RWX = 7;
  var PROT_RW = 3;
  var PROT_RX = 5;

  var prctl;
  var mmapFn = null;
  var munmapFn = null;
  var mprotectFn = null;
  var memfdFn = null;
  var ftruncateFn = null;
  var closeFn = null;
  var writeFn = null;
  var memfdName = null;
  try {
    prctl = new NativeFunction(
      Module.getExportByName(null, 'prctl'),
      'int',
      ['int', 'pointer', 'pointer', 'pointer', 'pointer']
    );
    var mmapPtr = Module.getExportByName(null, 'mmap');
    if (mmapPtr !== null) {
      mmapFn = new NativeFunction(mmapPtr, 'pointer',
        ['pointer', 'ulong', 'int', 'int', 'int', 'int64']);
    }
    var munmapPtr = Module.getExportByName(null, 'munmap');
    if (munmapPtr !== null) {
      munmapFn = new NativeFunction(munmapPtr, 'int', ['pointer', 'ulong']);
    }
    var mprotectPtr = Module.findExportByName(null, 'mprotect');
    if (mprotectPtr !== null) {
      mprotectFn = new NativeFunction(mprotectPtr, 'int',
        ['pointer', 'ulong', 'int']);
    }
    var memfdPtr = Module.findExportByName(null, 'memfd_create');
    if (memfdPtr !== null) {
      memfdFn = new NativeFunction(memfdPtr, 'int', ['pointer', 'int']);
    }
    var ftruncatePtr = Module.findExportByName(null, 'ftruncate');
    if (ftruncatePtr !== null) {
      ftruncateFn = new NativeFunction(ftruncatePtr, 'int', ['int', 'int64']);
    }
    var closePtr = Module.findExportByName(null, 'close');
    if (closePtr !== null) {
      closeFn = new NativeFunction(closePtr, 'int', ['int']);
    }
    var writePtr = Module.findExportByName(null, 'write');
    if (writePtr !== null) {
      // 'int' return: an 'int64' return is an Int64 object, not a Number,
      // so comparing it against t.length would always fail.
      writeFn = new NativeFunction(writePtr, 'int', ['int', 'pointer', 'ulong']);
    }
    memfdName = Memory.allocUtf8String('jit-cache');
  } catch (e) {
    return;
  }

  var active = new Set();
  var dirty = new Set();
  var originals = new Map();
  var trampPages = [];
  var trampArenas = [];
  var disabled = false;
  var detaching = false;
  var warned = false;
  var linkerFilterCb = null;
  var linkerAgentBase = null;
  var linkerAgentPath = null;
  var linkerCallbacks = new Map();

  function pageOf(a) {
    return ptr(a.toString()).and(PAGE_MASK);
  }

  function isLibart(a) {
    try {
      var m = Process.findModuleByAddress(a);
      // libc/linker/libdl pages are included for the linker-enumeration
      // filter and for the Java bridge's libdl trampolines.  AOT-compiled
      // Java code (.oat, i.e. boot.oat) is included because
      // frida-java-bridge rewrites ArtMethod entry points there.
      if (m === null) {
        return false;
      }
      if (!/(^|\/)(lib(art|dvm|c|dl|sigchain)\.so|linker(64)?)$/.test(m.path) &&
          !/\.oat$/.test(m.path)) {
        return false;
      }
      var r = Process.findRangeByAddress(a);
      return r !== null && r.protection.indexOf('x') !== -1;
    } catch (e) {
      return false;
    }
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

  function ptrNumber(p) {
    return parseInt(p.toString(), 16);
  }

  function rememberOriginal(page) {
    var key = page.toString();
    if (!originals.has(key)) {
      var clean = null;
      // The Java bridge writes libdl/libart text from the C layer BEFORE our
      // Memory.patchCode wrapper sees it.  Reading the live page here would
      // cache the already-hooked bytes as "original", so pageIsOriginal()
      // later reports "no change" and flushDirty() skips shadow creation
      // ("skip restored original page").  Prefer the on-disk clean bytes so
      // the baseline is genuinely clean; fall back to the live page only if
      // the module/file offset cannot be resolved or the disk page cannot be
      // trusted as this module's clean image.
      // Use the SAME strict regex as isLibart() so a bare module name is not
      // silently left on the live (possibly hooked) baseline.
      try {
        var m = Process.findModuleByAddress(page);
        var diskCapable = (m !== null) &&
          (/(^|\/)(lib(art|dvm|c|dl)\.so|linker(64)?)$/.test(m.path) ||
           /\.oat$/.test(m.path));
        if (diskCapable) {
          var off = null;
          try { off = page.sub(m.base).toInt32(); } catch (e) { off = null; }
          // off===null (resolution failed) must NOT become 0: file header
          // bytes would be cached as this page's baseline.  Skip disk instead.
          if (off !== null && off >= 0) {
            var f = null;
            try {
              f = new File(m.path, 'rb');
              f.seek(off);
              var d = f.readBytes(PAGE);
              if (d !== null && d.byteLength === PAGE) {
                // Anchor check: disk must agree with the live page outside the
                // hook window.  The bridge hook lives at a small offset (e.g.
                // libdl .text +220); page head/tail are untouched.  If the head
                // and tail already differ, the on-disk file is a DIFFERENT
                // build than what is mapped (OTA/mismatched path) and must not
                // be written back into the live page.
                var live = Memory.readByteArray(page, PAGE);
                if (live !== null && live.byteLength === PAGE) {
                  var lv = new Uint8Array(live), dv = new Uint8Array(d);
                  var anchor = true;
                  for (var a = 0; a < 16; a++) {
                    if (lv[a] !== dv[a] || lv[PAGE - 1 - a] !== dv[PAGE - 1 - a]) {
                      anchor = false; break;
                    }
                  }
                  if (anchor) { clean = d; }
                  debugNote('[ts] original anchor ' + (anchor ? 'ok' : 'MISMATCH') +
                            ' ' + key + ' off=' + off);
                }
              }
            } catch (e) {
            } finally {
              if (f !== null) { try { f.close(); } catch (e2) {} }
            }
          }
        }
      } catch (e) {
      }
      try {
        if (clean !== null) {
          originals.set(key, clean);
          debugNote('[ts] original from disk ' + key);
        } else {
          originals.set(key, Memory.readByteArray(page, PAGE));
          debugNote('[ts] original from live ' + key);
        }
      } catch (e) {
      }
    }
  }

  function pageIsOriginal(page) {
    var key = page.toString();
    var orig = originals.get(key);
    if (orig === undefined) {
      return false;
    }
    var now;
    try {
      now = Memory.readByteArray(page, PAGE);
    } catch (e) {
      return false;
    }
    var a = new Uint8Array(orig);
    var b = new Uint8Array(now);
    if (a.length !== PAGE || b.length !== PAGE) {
      return false;
    }
    for (var i = 0; i < PAGE; i++) {
      if (a[i] !== b[i]) {
        return false;
      }
    }
    return true;
  }

  function kprctl(op, addr, buf, len) {
    var r = prctl(op, ptr(0), addr, buf, len);
    if (r < 0) {
      r = prctl(op, ptr(Process.id), addr, buf, len);
    }
    return r;
  }

  function releasePage(page) {
    kprctl(PR_WXSHADOW_RELEASE, page, ptr(0), ptr(0));
  }

  function restorePage(page) {
    var key = page.toString();
    var orig = originals.get(key);
    if (orig === undefined) {
      return;
    }
    try {
      Memory.writeByteArray(page, orig);
      debugNote('[ts] restored live page ' + key);
    } catch (e) {
      debugNote('[ts] restore live page failed ' + key);
    }
  }

  var TRAMP_SLOT = 32;
  var TRAMP_LIMIT = PAGE - TRAMP_SLOT;
  var TRAMP_MAGIC = 'SCLKTS01';

  function arenaDistance(arena, pc) {
    var d = ptrNumber(arena.base) - pc;
    return d < 0 ? -d : d;
  }

  function writeArenaMagic(arena) {
    var t = new Uint8Array(TRAMP_SLOT);
    for (var i = 0; i < 8; i++) {
      t[i] = TRAMP_MAGIC.charCodeAt(i);
    }
    writeU32(t, 8, arena.used);
    try {
      Memory.writeByteArray(arena.base.add(PAGE - TRAMP_SLOT), t.buffer);
    } catch (e) {
    }
  }

  function readProcMapsText() {
    var f = new File('/proc/self/maps', 'r');
    var out = '';
    try {
      while (true) {
        var chunk = f.readBytes(65536);
        var u = new Uint8Array(chunk);
        if (u.length === 0) {
          break;
        }
        var s = '';
        for (var i = 0; i < u.length; i += 4096) {
          s += String.fromCharCode.apply(null, u.subarray(i, Math.min(i + 4096, u.length)));
        }
        out += s;
      }
    } finally {
      f.close();
    }
    return out;
  }

  // Adopt trampoline arenas left by an earlier agent session in this process.
  // Frida 16 exposes no unload hook, so pages cannot be freed on detach; instead
  // a small magic header in the last slot records the high-water mark and the
  // next session appends after it.  Old trampolines may still be reached by
  // live shadow pages, so slots are never reused, only appended to.
  function adoptArenas() {
    if (trampArenas.length !== 0) {
      return;
    }
    var text = null;
    try {
      text = readProcMapsText();
    } catch (e) {
      return;
    }
    var lines = text.split('\n');
    for (var i = 0; i < lines.length; i++) {
      var l = lines[i];
      if (l.indexOf('/memfd:jit-cache') < 0) {
        continue;
      }
      var parts = l.split(/\s+/);
      if (parts.length < 2 || parts[1].indexOf('xs') < 0) {
        continue;
      }
      var span = parts[0].split('-');
      var start = parseInt(span[0], 16);
      var end = parseInt(span[1], 16);
      if (end - start !== PAGE) {
        continue;
      }
      var base = ptr(start);
      var magic;
      try {
        magic = new Uint8Array(Memory.readByteArray(base.add(PAGE - TRAMP_SLOT), 12));
      } catch (e) {
        continue;
      }
      var tag = '';
      for (var k = 0; k < 8; k++) {
        tag += String.fromCharCode(magic[k]);
      }
      if (tag !== TRAMP_MAGIC) {
        continue;
      }
      var used = magic[8] | (magic[9] << 8) | (magic[10] << 16) | (magic[11] << 24);
      if (used <= 0 || used > TRAMP_LIMIT) {
        continue;
      }
      trampArenas.push({ base: base, used: used });
      debugNote('[ts] adopted trampoline arena ' + base + ' used=' + used);
    }
  }

  function appendArena(arena, bytesFn) {
    var off = arena.used;
    if (off + TRAMP_SLOT > TRAMP_LIMIT) {
      return null;
    }
    var t = bytesFn(ptrNumber(arena.base) + off);
    if (t === null) {
      return null;
    }
    if (mprotectFn(arena.base, PAGE, PROT_RW) !== 0) {
      debugNote('[ts] arena mprotect RW failed ' + arena.base);
      return null;
    }
    var ok = true;
    try {
      Memory.writeByteArray(arena.base.add(off), t.buffer);
      arena.used = off + TRAMP_SLOT;
      writeArenaMagic(arena);
    } catch (e) {
      ok = false;
    }
    mprotectFn(arena.base, PAGE, PROT_RX);
    return ok ? arena.base.add(off) : null;
  }

  /* scllqk-77-stray-fd-sweep: Java.perform() leaves one 4 KB "/memfd:jit-cache" fd open in
   * the target (measured: fd 158, fstat st_size=4096, no owner ever closes
   * it).  A detector that readlinks its own fds sees it.  Sweep and close any
   * jit-cache fd whose file is <= 64 KB: those are our 4 KB arena/closure
   * pages, while ART's JIT code cache is tens of MB, so it is never touched.
   * Closing is safe because the mappings keep their own reference. */
  var sweepFns = null;
  function sweepStrayMemfdFds() {
    if (disabled || detaching) return;
    if (sweepFns === null) {
      var o = Module.findExportByName(null, 'opendir');
      var rd = Module.findExportByName(null, 'readdir');
      var cd = Module.findExportByName(null, 'closedir');
      var rl = Module.findExportByName(null, 'readlinkat');
      var fs = Module.findExportByName(null, 'fstat');
      if (o === null || rd === null || cd === null || rl === null ||
          fs === null || closeFn === null) return;
      sweepFns = {
        opendir: new NativeFunction(o, 'pointer', ['pointer']),
        readdir: new NativeFunction(rd, 'pointer', ['pointer']),
        closedir: new NativeFunction(cd, 'int', ['pointer']),
        readlinkat: new NativeFunction(rl, 'long',
          ['int', 'pointer', 'pointer', 'ulong']),
        fstat: new NativeFunction(fs, 'int', ['int', 'pointer'])
      };
    }
    var dir;
    try { dir = sweepFns.opendir(Memory.allocUtf8String('/proc/self/fd')); }
    catch (e) { return; }
    if (dir.isNull()) return;
    var victims = [];
    try {
      var ent;
      while ((ent = sweepFns.readdir(dir)) !== null && !ent.isNull()) {
        var name = ent.add(19).readCString();
        if (name === null || name === '.' || name === '..') continue;
        var fd = parseInt(name, 10);
        if (isNaN(fd) || fd < 0) continue;
        var buf = Memory.alloc(256);
        var n;
        try {
          n = sweepFns.readlinkat(-100,
            Memory.allocUtf8String('/proc/self/fd/' + name), buf, 255);
        } catch (e) { continue; }
        if (n <= 0) continue;
        var t = buf.readCString(n);
        if (t.indexOf('/memfd:jit-cache') < 0) continue;
        var st = Memory.alloc(128);
        if (sweepFns.fstat(fd, st) !== 0) continue;
        var size = st.add(48).readU32();  /* bionic arm64: st_size low word */
        if (size > 0 && size <= 65536) victims.push(fd);
      }
    } finally {
      try { sweepFns.closedir(dir); } catch (e) {}
    }
    victims.forEach(function (fd) {
      try { closeFn(fd); debugNote('[ts] closed stray jit-cache fd ' + fd); }
      catch (e) {}
    });
  }

  function createArena(pc, bytesFn) {
    var pageBase = Math.floor(pc / PAGE) * PAGE;
    var limit = 0x7f00000;
    var dbgMmapFail = 0, dbgOther = 0;
    for (var d = 0; d <= limit; d += 0x10000) {
      var candidates = [pageBase + d, pageBase - d];
      for (var i = 0; i < candidates.length; i++) {
        var want = candidates[i];
        if (want < 0x10000) {
          continue;
        }
        var t = bytesFn(want);
        if (t === null) {
          debugNote('[ts] bytesFn null at ' + ptr(want));
          return null;
        }
        // Anonymous RWX is denied by SELinux (execmem) in app contexts and a
        // private memfd mapping cannot gain PROT_EXEC after being written
        // (execmod), but a MAP_SHARED memfd mapped RW, written, then flipped
        // to PROT_READ|PROT_EXEC is allowed (the ART JIT pattern).
        var fd = memfdFn(memfdName, 0);
        if (fd < 0) {
          debugNote('[ts] memfd failed');
          return null;
        }
        if (ftruncateFn(fd, PAGE) !== 0) {
          closeFn(fd);
          dbgOther++;
          continue;
        }
        var p = mmapFn(ptr(want), PAGE, PROT_RW,
          MAP_SHARED | MAP_FIXED_NOREPLACE, fd, 0);
        closeFn(fd);
        if (p.isNull() || p.equals(ptr('-1'))) {
          dbgMmapFail++;
          continue;
        }
        var got = ptrNumber(p);
        if (got !== want) {
          // Kernel ignored MAP_FIXED_NOREPLACE; this address is not safe.
          if (munmapFn !== null) {
            munmapFn(p, PAGE);
          }
          dbgOther++;
          continue;
        }
        var arena = { base: p, used: TRAMP_SLOT };
        try {
          Memory.writeByteArray(p, t.buffer);
          writeArenaMagic(arena);
        } catch (e) {
          if (munmapFn !== null) {
            munmapFn(p, PAGE);
          }
          dbgOther++;
          continue;
        }
        if (mprotectFn(p, PAGE, PROT_RX) !== 0) {
          debugNote('[ts] mprotect RX failed');
          if (munmapFn !== null) {
            munmapFn(p, PAGE);
          }
          dbgOther++;
          continue;
        }
        trampArenas.push(arena);
        trampPages.push(p);
        return p;
      }
    }
    debugNote('[ts] place exhausted mmapFail=' + dbgMmapFail + ' other=' + dbgOther);
    return null;
  }

  function placeTrampoline(pc, bytesFn) {
    if (mmapFn === null || memfdFn === null || ftruncateFn === null ||
        closeFn === null || writeFn === null || mprotectFn === null) {
      debugNote('[ts] place deps mmap=' + (mmapFn !== null) + ' memfd=' + (memfdFn !== null) +
        ' ftrunc=' + (ftruncateFn !== null) + ' close=' + (closeFn !== null) +
        ' write=' + (writeFn !== null) + ' mprotect=' + (mprotectFn !== null));
      return null;
    }
    adoptArenas();
    for (var i = 0; i < trampArenas.length; i++) {
      var a = trampArenas[i];
      if (arenaDistance(a, pc) > 0x7f00000 - PAGE) {
        continue;
      }
      var slot = appendArena(a, bytesFn);
      if (slot !== null) {
        return slot;
      }
    }
    return createArena(pc, bytesFn);
  }

  function branchTo(pc, target) {
    var off = target - pc;
    if (off < -0x8000000 || off > 0x7fffffc || (off & 3) !== 0) {
      return null;
    }
    return (0x14000000 | ((off >> 2) & 0x03ffffff)) >>> 0;
  }

  function ldrLiteralSize(insn) {
    switch (insn & 0xff000000) {
      case 0x18000000: return 4;   // LDR Wt
      case 0x58000000: return 8;   // LDR Xt
      case 0x1c000000: return 4;   // LDR St
      case 0x5c000000: return 8;   // LDR Dt
      case 0x9c000000: return 16;  // LDR Qt
      default: return 0;
    }
  }

  function ldrLiteralTarget(pc, insn) {
    var imm = (insn >>> 5) & 0x7ffff;
    if ((imm & 0x40000) !== 0) {
      imm -= 0x80000;
    }
    return pc + imm * 4;
  }

  function ldrLiteralEncoding(insn, rt) {
    var opc = (insn >>> 30) & 3;
    if ((insn & 0x04000000) !== 0) {
      return ((opc << 30) | 0x1c000000 | (2 << 5) | rt) >>> 0;
    }
    return ((opc << 30) | 0x18000000 | (2 << 5) | rt) >>> 0;
  }

  function buildTrampoline(trampNum, pc, insn, target, size, pageBytes, pageBase) {
    var rt = insn & 31;
    var back = branchTo(trampNum + 4, pc + 4);
    if (back === null) {
      return null;
    }
    var t = new Uint8Array(32);
    writeU32(t, 0, ldrLiteralEncoding(insn, rt));
    writeU32(t, 4, back);
    var dataOff = target - pageBase;
    for (var i = 0; i < size; i += 4) {
      writeU32(t, 8 + i, readU32(pageBytes, dataOff + i));
    }
    return t;
  }

  function relocateSamePageLdrs(page, pageBytes) {
    var base = ptrNumber(page);
    for (var off = 0; off < PAGE; off += 4) {
      var insn = readU32(pageBytes, off);
      var size = ldrLiteralSize(insn);
      if (size === 0) {
        continue;
      }
      var pc = base + off;
      var target = ldrLiteralTarget(pc, insn);
      if (target < base || target >= base + PAGE) {
        continue;
      }
      var tramp = placeTrampoline(pc, function (trampNum) {
        return buildTrampoline(trampNum, pc, insn, target, size, pageBytes, base);
      });
      if (tramp === null) {
        debugNote('[ts] no near trampoline for ldr at ' + ptr(pc));
        return false;
      }
      var b = branchTo(pc, ptrNumber(tramp));
      if (b === null) {
        return false;
      }
      writeU32(pageBytes, off, b);
      debugNote('[ts] relocated ldr at ' + ptr(pc) + ' -> ' + tramp + ' size=' + size);
    }
    return true;
  }

  function patchPage(page) {
    var key = page.toString();
    var pageBytes;
    try {
      pageBytes = new Uint8Array(Memory.readByteArray(page, PAGE));
    } catch (e) {
      debugNote('[ts] read page failed ' + key);
      return false;
    }
    if (!relocateSamePageLdrs(page, pageBytes)) {
      debugNote('[ts] page needs relocation but no trampoline ' + key);
      return false;
    }
    var buf = Memory.alloc(PAGE);
    Memory.writeByteArray(buf, pageBytes.buffer);
    // KPM binds the shadow page to the live page.  Put the live page back to
    // the bytes Frida found before activating the shadow; doing this after
    // PATCH makes KPM mark the new shadow DORMANT (write fault).
    var mprotect = new NativeFunction(Module.findExportByName(null, "mprotect"), "int",
        ["pointer","ulong","int"]);
    var orig = originals.get(key);
    if (orig !== undefined) {
      try {
        mprotect(page, PAGE, 7);  // RWX
        Memory.writeByteArray(page, orig);
        mprotect(page, PAGE, 5);  // RX
      } catch (e) {
        debugNote('[ts] restore live page before patch failed ' + key);
      }
    }
    var r = kprctl(PR_WXSHADOW_PATCH, page, buf, ptr(PAGE));
    if (r !== 0) {
      console.log('[ts] PATCH failed page=' + key + ' ret=' + r);
      if (orig !== undefined) {
        try {
          mprotect(page, PAGE, 7);
          Memory.writeByteArray(page, pageBytes.buffer);
          mprotect(page, PAGE, 5);
        } catch (e) {
        }
      }
      return false;
    }
    active.add(key);
    debugNote('[ts] PATCH ' + key);
    return true;
  }

  function prepare(addr, size) {
    if (disabled || detaching) {
      return;
    }
    var span = (size === undefined || size < 1) ? 1 : size;
    var start = pageOf(addr);
    var last = pageOf(ptr(addr.toString()).add(span - 1));
    for (var page = start; page.compare(last) <= 0; page = page.add(PAGE)) {
      if (!isLibart(page)) {
        continue;
      }
      var key = page.toString();
      rememberOriginal(page);
      if (active.has(key)) {
        releasePage(page);
        active.delete(key);
      }
      dirty.add(key);
    }
  }

  function addPc(addr) {
    if (disabled || detaching) {
      return;
    }
    var page = pageOf(addr);
    if (!isLibart(page)) {
      return;
    }
    var key = page.toString();
    if (active.has(key)) {
      releasePage(page);
      active.delete(key);
    }
    dirty.add(key);
  }

  function addPcRange(addr, size) {
    var span = (size === undefined || size < 1) ? 1 : size;
    var start = pageOf(addr);
    var last = pageOf(ptr(addr.toString()).add(span - 1));
    for (var page = start; page.compare(last) <= 0; page = page.add(PAGE)) {
      addPc(page);
    }
  }

  function flushDirty() {
    if (disabled || detaching) {
      return;
    }
    var pages = Array.from(dirty);
    for (var i = 0; i < pages.length; i++) {
      var page = ptr(pages[i]);
      if (!isLibart(page)) {
        dirty.delete(pages[i]);
        continue;
      }
      var key = page.toString();
      if (active.has(key)) {
        // Compare against the live original view, not the active shadow view.
        releasePage(page);
        active.delete(key);
      }
      if (pageIsOriginal(page)) {
        dirty.delete(pages[i]);
        debugNote('[ts] skip restored original page ' + key);
        continue;
      }
      if (!patchPage(page)) {
        // Do not mark the whole wrapper unavailable: one page may be missing
        // near trampoline memory while other hooks are still protectable.
        dirty.delete(pages[i]);
      } else {
        dirty.delete(pages[i]);
      }
    }
  }

  function cloneGlobal(orig, overrides) {
    var out = {};
    var names = Object.getOwnPropertyNames(orig);
    for (var i = 0; i < names.length; i++) {
      var name = names[i];
      if (overrides[name] === undefined) {
        try {
          var desc = Object.getOwnPropertyDescriptor(orig, name);
          if (desc !== undefined && desc.get !== undefined) {
            (function (n) {
              Object.defineProperty(out, n, {
                enumerable: true,
                get: function () { return orig[n]; }
              });
            })(name);
          } else {
            out[name] = orig[name];
          }
        } catch (e) {
          out[name] = orig[name];
        }
      }
    }
    var keys = Object.getOwnPropertyNames(overrides);
    for (var j = 0; j < keys.length; j++) {
      out[keys[j]] = overrides[keys[j]];
    }
    return out;
  }

  function isAgentModulePath(path) {
    if (path === null || path === undefined || path.length === 0) {
      return false;
    }
    if (linkerAgentPath !== null && path === linkerAgentPath) {
      return true;
    }
    // The agent is normally loaded from /memfd:<identity> (deleted), and
    // proccloak hides it from Process.enumerateModules(), so match the memfd
    // path directly as well.
    return /(^|\/)(lib)?frida[-_]agent|scllqk[-_]agent|^\/memfd:/i.test(path);
  }

  function installLinkerEnumFilter() {
    // Only arm64/4K is supported by the text-shadow path.
    if (Process.platform !== 'linux' || Process.arch !== 'arm64' || Process.pageSize !== 4096) {
      return;
    }
    try {
      var mods = Process.enumerateModules();
      for (var i = 0; i < mods.length; i++) {
        var m = mods[i];
        var blob = (m.name || '') + ' ' + (m.path || '');
        if (/(^|\/)(lib)?frida[-_]agent|scllqk[-_]agent/i.test(blob)) {
          linkerAgentBase = m.base;
          linkerAgentPath = m.path;
          break;
        }
      }
    } catch (e) {
    }

    linkerFilterCb = new NativeCallback(function (info, size, data) {
      try {
        var namePtr = info.add(8).readPointer();
        if (!namePtr.isNull() && isAgentModulePath(namePtr.readUtf8String())) {
          return 0;
        }
        if (linkerAgentBase !== null && info.readPointer().equals(linkerAgentBase)) {
          return 0;
        }
      } catch (e) {
      }
      var key = data.toString();
      var userCb = linkerCallbacks.get(key);
      if (userCb === undefined) {
        return 0;
      }
      return userCb(info, size, data);
    }, 'int', ['pointer', 'ulong', 'pointer']);

    var names = ['dl_iterate_phdr', '__dl_iterate_phdr'];
    var installed = 0;
    for (var n = 0; n < names.length; n++) {
      var addr = null;
      try {
        addr = Module.findExportByName(null, names[n]);
      } catch (e) {
        addr = null;
      }
      if (addr === null) {
        debugNote('[le] skip missing ' + names[n]);
        continue;
      }
      try {
        Interceptor.attach(addr, {
          onEnter: function (args) {
            try {
              var userCb = new NativeFunction(args[0], 'int', ['pointer', 'ulong', 'pointer']);
              linkerCallbacks.set(args[1].toString(), userCb);
              args[0] = linkerFilterCb;
            } catch (e) {
              debugNote('[le] attach enter failed');
            }
          },
          onLeave: function (args) {
            try {
              linkerCallbacks.delete(args[1].toString());
            } catch (e) {
            }
          }
        });
        installed++;
      } catch (e) {
        debugNote('[le] attach failed ' + names[n] + ': ' + e.message);
      }
    }
    if (installed !== 0) {
      try {
        Interceptor.flush();
      } catch (e) {
      }
    }
    debugNote('[le] installed=' + installed + ' agent=' + String(linkerAgentPath));
  }

  var originalInterceptor = Interceptor;
  var interceptorWrapper = cloneGlobal(originalInterceptor, {
    attach: function (target, callbacks, data) {
      var addr;
      try {
        addr = ptr(target.toString());
      } catch (e) {
        return originalInterceptor.attach(target, callbacks, data);
      }
      prepare(addr, 16);
      var result;
      try {
        result = originalInterceptor.attach(target, callbacks, data);
      } catch (e) {
        dirty.clear();
        throw e;
      }
      addPc(addr);
      /* scllqk-flush-on-interceptor-commit */
      // Frida auto-commits the inline hook at transaction end; the wrapper
      // must flush here or a script that never calls Interceptor.flush()
      // leaves the patched .text page unshadowed and externally readable.
      flushDirty();
      return result;
    },
    replace: function (target, replacement, data) {
      var addr;
      try {
        addr = ptr(target.toString());
      } catch (e) {
        return originalInterceptor.replace(target, replacement, data);
      }
      prepare(addr, 16);
      var result;
      try {
        result = originalInterceptor.replace(target, replacement, data);
      } catch (e) {
        dirty.clear();
        throw e;
      }
      addPc(addr);
      /* scllqk-flush-on-interceptor-commit */
      flushDirty();
      return result;
    },
    flush: function () {
      var result = originalInterceptor.flush();
      flushDirty();
      return result;
    },
    detachAll: function () {
      detaching = true;
      var result = originalInterceptor.detachAll();
      function releaseAllPages() {
        try {
          active.forEach(function (key) {
            var page = ptr(key);
            releasePage(page);
            restorePage(page);
          });
        } catch (e) {
        }
        active.clear();
        dirty.clear();
        // Free the memfd trampoline pages too: they are executable mappings
        // named /memfd:jit-cache and would otherwise survive detach, both
        // leaking address space and showing up as residual exec mappings.
        try {
          for (var i = 0; i < trampPages.length; i++) {
            if (munmapFn !== null) {
              munmapFn(trampPages[i], PAGE);
            }
          }
        } catch (e) {
        }
        trampPages = [];
      }
      // Frida's detachAll can trigger a late flush after restoring the live
      // page; release once now and once after it settles so the shadow page
      // cannot survive the session with stale trampolines.
      releaseAllPages();
      try {
        setTimeout(function () {
          releaseAllPages();
          detaching = false;
        }, 250);
      } catch (e) {
        detaching = false;
      }
      return result;
    }
  });

  var originalMemory = Memory;
  var memoryWrapper = cloneGlobal(originalMemory, {
    patchCode: function (address, size, code) {
      prepare(address, size);
      var result;
      try {
        result = originalMemory.patchCode(address, size, code);
      } catch (e) {
        dirty.clear();
        throw e;
      }
      addPcRange(address, size);
      flushDirty();
      return result;
    }
  });

  globalThis.Interceptor = interceptorWrapper;
  globalThis.Memory = memoryWrapper;
  debugNote('[ts] patch wrapper installed');

  // Periodic scan for pages patched AFTER the initial C-layer scan (e.g.
  // Java bridge rewrites libdl text during Java.perform()).  The C layer's
  // g_timeout_add never fired because the GLib main loop is not running in
  // the agent, so we re-scan from the JS event loop which IS reliable.
  // Verified manually: prctl(PATCH) on libdl text page -> ndiff 8->0, no
  // crash, app survives 20s of dlopen pressure.
  try {
    setInterval(function () {
      if (disabled || detaching) return;
      try { sweepStrayMemfdFds(); } catch (e) {}
      try {
        Process.enumerateModules().forEach(function (m) {
          if (!/(^|\/)(lib(art|dvm|c|dl)\.so|linker(64)?)$/.test(m.path)) return;
          var ranges;
          try { ranges = m.enumerateRanges('r-x'); }
          catch (e) { return; }
          ranges.forEach(function (r) {
            var page = r.base;
            var key = page.toString();
            var pageBytes;
            try { pageBytes = new Uint8Array(Memory.readByteArray(page, PAGE)); }
            catch (e) { return; }
            // Fast path: compare against the cached original bytes.  Only a
            // page that changed since we last looked needs file I/O.
            var known = originals.get(key);
            if (known !== undefined) {
              var k = new Uint8Array(known);
              var same = true;
              for (var i = 0; i < PAGE; i++) {
                if (k[i] !== pageBytes[i]) { same = false; break; }
              }
              if (same) return;
            }
            var off = null;
            try { off = page.sub(m.base).toInt32(); }
            catch (e) { off = null; }
            if (off === null || off < 0) { return; }
            var diskBytes;
            try {
              var f = new File(m.path, 'rb');
              f.seek(off);
              var dr = f.readBytes(PAGE);
              f.close();
              if (dr === null || dr.byteLength !== PAGE) { return; }
              diskBytes = new Uint8Array(dr);
            } catch (e) { return; }
            var sameAsDisk = true;
            for (var j = 0; j < PAGE; j++) {
              if (diskBytes[j] !== pageBytes[j]) { sameAsDisk = false; break; }
            }
            if (sameAsDisk) {
              try { originals.set(key, pageBytes.buffer); } catch (e) {}
              return;
            }
            // Live page is patched and no longer matches the shadow source:
            // release the stale shadow, then re-shadow the new content.
            if (active.has(key)) {
              try { releasePage(page); } catch (e) {}
              active.delete(key);
            }
            try { originals.set(key, diskBytes.buffer); } catch (e) {}
            try { patchPage(page); } catch (e) { debugNote('[ts-scan] patchPage failed: ' + e); }
          });
        });
      } catch (e) { debugNote('[ts-scan] enumerate failed: ' + e); }
    }, 2000);
    debugNote('[ts] periodic scan installed (2000ms)');
    try { sweepStrayMemfdFds(); } catch (e) {}
  } catch (e) {
    debugNote('[ts] setInterval unavailable: ' + e.message);
  }

  // AOT Java code (.oat) is patched by frida-java-bridge from the C layer, so
  // neither Memory.patchCode nor the Interceptor wrapper sees it.  The only
  // reliable tell is the inline hook it installs at each ArtMethod entry:
  //   ldr x16, #8 ; br x16 ; .quad trampoline
  // i.e. the 8-byte sequence below.  Scan for it and shadow the hit pages.
  var OAT_HOOK_SIG = '50 00 00 58 00 02 1F D6';
  var oatPages = new Set();

  function scanOatHooks() {
    var mods;
    try {
      mods = Process.enumerateModules();
    } catch (e) {
      return;
    }
    for (var i = 0; i < mods.length; i++) {
      var m = mods[i];
      if (!/\.oat$/.test(m.path)) {
        continue;
      }
      var ranges;
      try {
        ranges = m.enumerateRanges('r-x');
      } catch (e) {
        continue;
      }
      for (var j = 0; j < ranges.length; j++) {
        var r = ranges[j];
        var hits;
        try {
          hits = Memory.scanSync(r.base, r.size, OAT_HOOK_SIG);
        } catch (e) {
          continue;
        }
        for (var k = 0; k < hits.length; k++) {
          var page = pageOf(hits[k].address);
          var key = page.toString();
          if (active.has(key)) {
            continue;
          }
          rememberOriginal(page);
          if (pageIsOriginal(page)) {
            // Already clean (e.g. hook removed); nothing to hide.
            continue;
          }
          debugNote('[ts-oat] hook page ' + key + ' -> shadow');
          patchPage(page);
        }
      }
    }
  }

  try {
    setInterval(function () {
      if (disabled || detaching) return;
      try { scanOatHooks(); } catch (e) { debugNote('[ts-oat] scan failed: ' + e); }
    }, 2000);
    debugNote('[ts] oat hook scan installed (2000ms)');
  } catch (e) {
  }

  try {
    installLinkerEnumFilter();
  } catch (e) {
    debugNote('[le] install failed: ' + e.message);
  }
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
    for needle in (MARK_BEGIN, MARK_END, "0x57580006", "0x57580008",
                   "globalThis.Interceptor", "patchCode: function",
                   "scllqk-flush-on-interceptor-commit"):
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
