#!/usr/bin/env python3
"""Root-fix spawn Java.perform: flush pending VM ops without Java replacement.

frida-java-bridge 6.3.6 的 Runtime.perform() 在 app process 且 classFactory.loader
未初始化时会把回调放进 _pendingVmOps，再由 _performPendingVmOpsWhenReady()
通过 Java.use('android.app.ActivityThread').handleBindApplication /
getPackageInfo 的 implementation 替换来 flush。

在 Zymbiote spawn 路径中，脚本在 resume 之前加载；此时装上去的 Java
implementation 会静默失效，flush 永不发生。结果是：
  - 顶层 Java.perform 的回调不执行；
  - pending 队列不清空，后续 Java.perform 也全部入队但同样不执行。

这层修改把 flush 触发器换成 JS 轮询：vm.perform 里读
ActivityThread.currentApplication()，拿到 app 后初始化 classFactory 并排空
队列。整条路径没有新增 Java replacement、没有新映射/线程，隐藏面不变。

用法:
  python3 scripts/legacy/77-java-bridge-spawn-perform.py <frida-mod源码树>
  python3 scripts/legacy/77-java-bridge-spawn-perform.py <frida-mod源码树> --check
"""
import argparse
import pathlib
import re
import sys

MARKER = "scl-java-bridge-spawn-poll"

OLD_BODY = re.compile(
    r"  _performPendingVmOpsWhenReady \(\) \{\n"
    r"    this\.vm\.perform\(\(\) => \{\n"
    r"    .*?"
    r"\n  _performPendingVmOps \(\) \{",
    re.S,
)

NEW_BODY = """  _performPendingVmOpsWhenReady () {
    /* %s */
    const runtime = this;
    const deadline = Date.now() + 30000;
    const poll = () => {
      if (runtime._pendingVmOps.length === 0) {
        return;
      }
      if (Date.now() > deadline) {
        Script.nextTick(() => {
          throw new Error('Java bridge spawn pending ops timed out');
        });
        return;
      }
      try {
        runtime.vm.perform(() => {
          const factory = runtime.classFactory;
          const ActivityThread = factory.use('android.app.ActivityThread');
          const app = ActivityThread.currentApplication();
          if (app !== null) {
            initFactoryFromApplication(factory, app);
            runtime._performPendingVmOps();
          }
        });
      } catch (e) {
        // VM/app not ready yet; keep polling.
      }
      if (runtime._pendingVmOps.length > 0) {
        setTimeout(poll, 50);
      }
    };
    setTimeout(poll, 0);
  }
  _performPendingVmOps () {""" % MARKER


def targets(tree: pathlib.Path):
    build = tree.resolve() / "build"
    out = []
    main = (build / "subprojects/frida-gum/bindings/gumjs/runtime.bundle.p/"
            "node_modules/frida-java-bridge/index.js")
    if main.is_file():
        out.append(main)
    compat = build / "subprojects/frida-core/compat"
    if compat.is_dir():
        for p in compat.rglob("arch-support.bundle.p"):
            js = (p / "arm/subprojects/frida-gum/bindings/gumjs/runtime.bundle.p/"
                  "node_modules/frida-java-bridge/index.js")
            if js.is_file():
                out.append(js)
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("tree", type=pathlib.Path)
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()

    paths = targets(args.tree)
    if not paths:
        print("[warn] no frida-java-bridge/index.js found (build tree not generated yet)")
        return 0 if args.check else 1

    n = 0
    for js in paths:
        src = js.read_text(encoding="utf-8")
        if args.check:
            ok = MARKER in src and "setTimeout(poll, 50)" in src
            print(f"  [{'applied' if ok else 'missing'}] spawn pending flush {js}")
            if not ok:
                return 1
            continue
        if MARKER in src:
            print(f"  [skip] already patched {js}")
            continue
        new, count = OLD_BODY.subn(NEW_BODY, src, count=1)
        if count != 1:
            print(f"  [error] anchor not found in {js}", file=sys.stderr)
            return 1
        js.write_text(new, encoding="utf-8")
        n += 1
        print(f"  [ok] spawn pending flush patched {js}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
