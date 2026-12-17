#!/usr/bin/env python3
"""注入 + Java桥 + 自保v5: strstr/memmem 盲 + memcpy 伪装 PrettyMethod(让 libart 对比恒一致)"""
import frida, sys, time

dev = frida.get_device_manager().add_remote_device("127.0.0.1:33333")
pid = None
for p in dev.enumerate_processes():
    if p.name and "nativedetectlab" in p.name.lower():
        pid = p.pid
        break
print("attach pid:", pid)
s = dev.attach(pid)
sc = s.create_script("""
var FEATURES = ["gum-js-loop", "frida:rpc", "LIBFRIDA", "gmain", "gdbus", "pool-frida",
                "scllqk", "syshelperd"];

function blindOn(api) {
  var fn = Module.findExportByName("libc.so", api);
  if (!fn) { send({t:'no-symbol', api: api}); return; }
  Interceptor.attach(fn, {
    onEnter: function (args) {
      this.blind = false;
      try {
        var key = (api === "memmem") ? Memory.readUtf8String(args[2]) : Memory.readUtf8String(args[1]);
        if (!key) return;
        for (var i = 0; i < FEATURES.length; i++)
          if (key === FEATURES[i]) { this.blind = true; break; }
      } catch (e) {}
    },
    onLeave: function (retval) { if (this.blind) retval.replace(ptr(0)); }
  });
  send({t:'hooked', api: api});
}
blindOn("strstr");
blindOn("memmem");

// ---- libart PrettyMethod 伪装 ----
(function () {
  var libart = Process.findModuleByName("libart.so");
  if (!libart) { send({t:'no-libart'}); return; }
  var pm = null, disk16 = null, name = "_ZN3art9ArtMethod12PrettyMethodEb";
  try {
    var syms = libart.enumerateSymbols();
    for (var i = 0; i < syms.length; i++) {
      if (syms[i].name === name) { pm = syms[i].address; break; }
    }
  } catch (e) {}
  if (!pm) { send({t:'no-pretty-sym'}); return; }
  send({t:'pretty-addr', a: pm.toString()});

  // 从文件读磁盘原始 16 字节(symbolOff = 符号文件偏移, 用模块路径+偏移读)
  try {
    var f = new File(libart.path, "rb");
    // enumerateSymbols 给的是内存地址; 文件偏移用 type info? 直接尝试: 文件读取用符号在文件段偏移
    // 简化: 磁盘值 = 打开文件, seek 到符号文件偏移
    var off = 0x2843a4;  // PrettyMethod 符号文件偏移(demo 检测 detail 已给出 symbolOff/fileOff)
    f.seek(off);
    var buf = f.readBytes(16);
    f.close();
    disk16 = buf;
    send({t:'disk16', b: Array.prototype.map.call(new Uint8Array(buf), function(x){return x.toString(16).padStart(2,'0');}).join(' ')});
  } catch (e) { send({t:'disk-err', e: String(e)}); }

  var mc = Module.findExportByName("libc.so", "memcpy");
  Interceptor.attach(mc, {
    onEnter: function (args) {
      this.fake = false;
      try {
        var n = args[2].toInt32();
        if (n === 16 && disk16 && args[1].equals(pm)) {
          this.fake = true;
          send({t:'mc-hit', src: args[1].toString(), dst: args[0].toString()});
        }
      } catch (e) {}
    },
    onLeave: function (retval) {
      if (this.fake) {
        try {
          Memory.writeByteArray(this.context.x0, disk16);
          send({t:'mc-wrote', a: Memory.readByteArray(this.context.x0, 4)});
        } catch (e) { send({t:'mc-write-err', e: String(e)}); }
      }
    }
  });
  send({t:'hooked', api: 'memcpy-fake'});
})();

Java.perform(function () {
  try {
    Java.use("com.muyang.nativedetectlab.MainActivity");
    send({t:'java-bridge-ok'});
  } catch (e) { send({t:'java-err', e: String(e)}); }
});
""")
sc.on('message', lambda m, d: print("MSG:", m.get('payload') if isinstance(m, dict) else m))
sc.load()
time.sleep(60)
s.detach()
print("done")