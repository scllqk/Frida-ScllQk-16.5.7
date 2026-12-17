#!/usr/bin/env python3
"""魔改 frida 真机验收脚本（2026-08 小米6 / 16.5.7 实测通过，含全部期望值对照）。

用法:
    python3 scripts/legacy/40-verify-real-device.py [HOST:PORT] [PACKAGE]
    默认 HOST:PORT=127.0.0.1:33333  PACKAGE=com.android.settings
    需要先: NAME=$(python3 -c 'import json;print(json.load(open("build-identity.json"))["roots"]["helper"])')
            adb push out/scllqk-server /data/local/tmp/$NAME
            adb shell "su -c 'chmod 755 /data/local/tmp/$NAME'"
            adb shell "su -c 'nohup /data/local/tmp/$NAME -P -l 0.0.0.0:33333 &'"
            adb forward tcp:33333 tcp:33333
    客户端: conda env frida1657（版本必须 = 16.5.7）

流程（保持会话是关键，勿用 CLI -q）:
    1. spawn + attach + Native hook(open) + Java hook(currentTimeMillis) + RPC ping
    2. resume 后保持会话 60s —— 期间另开终端执行脚本末尾打印的 adb 检查命令

验收判据（v5 期望值）:
    - open() 拦截 ≥1 次且拿到真实 /data 路径；Java hook READY；RPC 返回 pong-from-agent
    - 线程名: scllqk-worker / wrkr-scllqk / scllq 在；gmain/gdbus/gum-js-loop/pool-frida 全无
      （pool-4-thread-* 是 ART/Java 自身线程池，与 frida 无关，勿误判）
    - maps: memfd:scllqk-64.so（无 -agent-64 后缀），整表 grep -i frida = 0
    - /proc/net/unix: 全部 @/scllq-<uuid>（socket 前缀补刀后），零 /frida-

坑（全部实测，详见 docs/04-verification.md）:
    - CLI `frida -q` 同步执行完直接退出 → detach → agent 卸载，线程/maps 查不到。
      必须 Python API spawn→attach→load→resume 后 sleep 保持，另开终端查
    - maps 检查 shell 用户 Permission denied → 必须 `su -c 'grep ...'`
    - spawn 失败后等 5s+ 再重试；手机 system_server 崩过必须先重启手机再验收，
      半死状态下连原始产物都随机失败（TransportError/NPE），结果不可信
    - pkill -f syshelperd 自杀（su 命令行含匹配词）→ 用精确 kill -9 <pid>
"""
import frida
import sys
import time

HOST = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1:33333"
TARGET = sys.argv[2] if len(sys.argv) > 2 else "com.android.settings"
HOLD_SECS = 60


def log(msg):
    print(f"[*] {msg}", flush=True)


def main():
    dev = frida.get_device_manager().add_remote_device(HOST)
    log(f"connected {HOST}")
    try:
        ps = dev.enumerate_processes()
        log(f"enumerate_processes OK ({len(ps)} processes)")
        if not ps:
            raise RuntimeError("empty process list")
    except Exception as e:
        log(f"FATAL enumerate_processes: {type(e).__name__}: {e}")
        sys.exit(1)

    pid = dev.spawn([TARGET])
    log(f"spawned {TARGET} pid={pid}")
    session = dev.attach(pid)

    code = r"""
'use strict';
rpc.exports = { ping: function () { return "pong-from-agent"; } };
var openPtr = Module.findExportByName(null, "open");
if (openPtr) {
  Interceptor.attach(openPtr, {
    onEnter: function (args) {
      var p = Memory.readCString(args[0]);
      if (p && p.indexOf("/data") === 0) { this.hit = true; send({ t: "open", p: p }); }
    }
  });
}
try {
  new CModule("#include <gum/gumdefs.h>\nint cmodule_probe = 1;");
  send({ t: "cmodule-ok" });
} catch (e) { send({ t: "cmodule-err", e: String(e) }); }
try {
  Java.use("java.lang.System").currentTimeMillis.implementation = function () { return 1700000000000; };
  send({ t: "java-ready" });
} catch (e) { send({ t: "java-err", e: String(e) }); }
"""

    msgs = []
    script = session.create_script(code)
    script.on("message", lambda m, d: msgs.append(m))
    script.load()
    log("script loaded, resuming")
    dev.resume(pid)

    time.sleep(6)
    opens = [m for m in msgs if m.get("type") == "send" and m["payload"].get("t") == "open"]
    cmodule_ok = any(m.get("type") == "send" and m["payload"].get("t") == "cmodule-ok" for m in msgs)
    cmodule_err = [m for m in msgs if m.get("type") == "send" and m["payload"].get("t") == "cmodule-err"]
    java_ok = any(m.get("type") == "send" and m["payload"].get("t") == "java-ready" for m in msgs)
    java_err = [m for m in msgs if m.get("type") == "send" and m["payload"].get("t") == "java-err"]
    log(f"open() 拦截 {len(opens)} 次" + (f"，示例 {opens[0]['payload']['p']}" if opens else ""))
    log(f"CModule 头文件编译: {'READY' if cmodule_ok else 'ERR ' + str(cmodule_err[0]['payload']['e'] if cmodule_err else 'no-msg')}")
    if not cmodule_ok:
        session.detach()
        sys.exit(1)
    log(f"Java hook: {'READY' if java_ok else 'ERR ' + str(java_err[0]['payload']['e'] if java_err else 'no-msg')}")
    log(f"RPC ping: {script.exports_sync.ping()}")

    log(f"=== 保持会话 {HOLD_SECS}s，另开终端执行以下检查 ===")
    log(f"  线程名: adb shell 'su -c \"for t in /proc/{pid}/task/*/comm; do cat \\$t; done\"' | sort -u")
    log(f"  期望: wrkr-scllqk/scllq 在；gmain/gdbus/gum-js-loop/pool-frida 无")
    log(f"  (scllqk-worker 特殊: 本脚本内联 Java.use → JS 线程 attach 进 ART 后 comm 被")
    log(f"   ART 改名 Thread-N,同一 tid 改名而非消失——见到 Thread-10 等属正常,不列必查)")
    log(f"  maps:  adb shell 'su -c \"grep -E memfd /proc/{pid}/maps\"'")
    log(f"  期望: memfd:<7位随机词根>（无横杠/数字/.so）；整表 grep -ci frida = 0")
    log(f"  socket: adb shell 'cat /proc/net/unix | grep -E scllq|frida'")
    log(f"  期望: 零 scllq/frida（socket 前缀已随机化）")
    log(f"  fd:    adb shell 'su -c \\\"for f in /proc/{pid}/fd/*; do readlink \\\\$f; done | grep -iE frida|gum\\\"'")
    log(f"  期望: 无输出（memfd 名已随机化，socket 已随机化）")
    log(f"  存活:  adb shell 'ps -A | grep {pid}'（应为 com.android.settings S 状态）")
    log(f"  崩溃先查: adb shell 'su -c \"ls -t /data/tombstones/ | head -3\"'")

    for i in range(HOLD_SECS):
        time.sleep(1)
        if i % 15 == 0:
            log(f"t+{i}s alive")

    session.detach()
    log("detached，验收完成")


if __name__ == "__main__":
    main()
