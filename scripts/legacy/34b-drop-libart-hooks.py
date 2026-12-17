#!/usr/bin/env python3
"""删掉 frida-java-bridge 里的 libart hook 安装器（行为层减面）。

背景：34-patch-java-bridge.py 只做**改名**（类名/前缀），ART 里挂的 hook 安装器一个没拆。
本脚本按项删除这些安装器，逐项可独立开关，默认全删。

项（对应 gadget 仓 patches/frida-java-bridge/0001 的 E1–E7）：
  jdwp     E4 + E6 + E7  删 startJdwp 调用、class JdwpSession、startJdwp、makeJdwpOptions、
                         makeSocketPair、jdwpSessions 常量           → 零功能风险（仅 API<30 的
                         enumerateClassLoaders 兜底不再走 JDWP）
  interp   E1 + E6       删解释器 DoCall hook 注册 + 函数体
  oat      E2            删 GetOatQuickMethodHeader 内联副本扫描 + Interceptor.replace 回退
  pretty   E5            删 PrettyMethod 的 Interceptor.attach（**保留** ArtMethod 替换表）
  gc       E3            删 GC RunFlipFunction / CopyingPhase / MarkingPhase 三处 hook（风险最高）

⚠️ 两份 node_modules 都要改：主树 runtime.bundle.p 与 compat/arch-support.bundle.p/arm/。
   漏一份 → 产物里新旧并存（34 脚本注释已警告）。

⚠️ 版本锁定：frida 16.5.7 的 generate-runtime.py 里 frida-java-bridge 精确锁 6.3.6。
   本脚本按 6.3.6 的源码结构定位；版本一变就 fail loud，绝不静默跳过。

用法:
  python3 scripts/legacy/34b-drop-libart-hooks.py <frida-mod源码树> [--items jdwp,interp,oat,pretty,gc]
  python3 scripts/legacy/34b-drop-libart-hooks.py --dir <某个 node_modules 目录> [--items ...] [--dry-run]
"""
import argparse
import re
import sys
from pathlib import Path

ALL_ITEMS = ["jdwp", "interp", "oat", "pretty", "gc", "jdwpsym"]


# ---------------------------------------------------------------- 源码定位工具
def _match_brace(src: str, open_idx: int) -> int:
    """从 '{' 位置起做括号配对，忽略字符串/模板串/注释里的花括号。"""
    assert src[open_idx] == "{", "open_idx 不在 '{' 上"
    depth = 0
    i = open_idx
    n = len(src)
    while i < n:
        c = src[i]
        if c in "'\"`":
            quote = c
            i += 1
            while i < n:
                if src[i] == "\\":
                    i += 2
                    continue
                if src[i] == quote:
                    break
                i += 1
        elif c == "/" and i + 1 < n and src[i + 1] == "/":
            i = src.find("\n", i)
            if i < 0:
                break
            continue
        elif c == "/" and i + 1 < n and src[i + 1] == "*":
            end = src.find("*/", i + 2)
            if end < 0:
                break
            i = end + 1
        elif c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    raise ValueError("括号未配对")


def remove_block(src: str, decl_pattern: str, what: str) -> str:
    """删掉以 decl_pattern 开头、紧随其后第一个 {...} 结束的整块（含行尾换行）。"""
    rx = re.compile(decl_pattern, re.MULTILINE)
    hits = list(rx.finditer(src))
    if len(hits) != 1:
        raise SystemExit(f"✗ [{what}] 定位失败：{decl_pattern!r} 命中 {len(hits)} 次（应为 1）"
                         f" —— frida-java-bridge 版本可能变了，脚本必须同步改，不许静默跳过")
    start = hits[0].start()
    # pattern 停在 '{' 之前或正好包含 '{'
    brace = src.find("{", hits[0].start())
    if brace < 0 or (brace - hits[0].start()) > 400:
        raise SystemExit(f"✗ [{what}] 在声明后 400 字符内找不到 '{{'")
    end = _match_brace(src, brace)
    # 吃掉行尾换行 + 紧随的一个空行
    cut = end + 1
    nl = src.find("\n", cut)
    if nl >= 0 and src[cut:nl].strip() == "":
        cut = nl + 1
    if src[cut:cut + 1] == "\n":
        cut += 1
    return src[:start] + src[cut:]


def remove_exact(src: str, snippet: str, what: str) -> str:
    """删掉精确片段，要求恰好出现一次。"""
    n = src.count(snippet)
    if n != 1:
        raise SystemExit(f"✗ [{what}] 片段命中 {n} 次（应为 1）：{snippet.strip()[:70]!r}")
    return src.replace(snippet, "", 1)


# ---------------------------------------------------------------- 各项删除
def item_jdwp(src: str) -> str:
    """E4 + E6 + E7：JDWP 全套 + 死代码。"""
    src = remove_exact(src, "const jdwpSessions = [];\n", "jdwp/jdwpSessions 常量")
    src = remove_exact(
        src,
        "      if (!api.isJdwpStarted()) {\n"
        "        const session = startJdwp(api);\n"
        "        jdwpSessions.push(session);\n"
        "      }\n"
        "\n",
        "jdwp/startJdwp 调用点",
    )
    for decl, what in [
        (r"^class JdwpSession \{", "jdwp/class JdwpSession"),
        (r"^function startJdwp \(", "jdwp/startJdwp"),
        (r"^function makeJdwpOptions \(", "jdwp/makeJdwpOptions"),
        (r"^function makeSocketPair \(", "jdwp/makeSocketPair"),
    ]:
        src = remove_block(src, decl, what)
    return src


def item_interp(src: str) -> str:
    """E1 + E6：解释器 DoCall hook。"""
    src = remove_exact(src, "  instrumentArtMethodInvocationFromInterpreter();\n", "interp/调用点")
    return remove_block(src, r"^function instrumentArtMethodInvocationFromInterpreter \(", "interp/函数体")


def item_oat(src: str) -> str:
    """E2：GetOatQuickMethodHeader 内联副本扫描 + replace 回退。"""
    src = remove_block(src, r"^function maybeInstrumentGetOatQuickMethodHeaderInlineCopies \(",
                       "oat/扫描函数")
    block = re.search(
        r"^  if \(!maybeInstrumentGetOatQuickMethodHeaderInlineCopies\s*\(\)\) \{",
        src, re.MULTILINE)
    if block is None:
        raise SystemExit("✗ [oat/replace 回退] 未找到 if(!maybeInstrument...) 块")
    brace = src.find("{", block.start())
    end = _match_brace(src, brace)
    tail = end + 1
    while tail < len(src) and src[tail] in "\r\n":
        if src[tail] == "\n" and (tail + 1 >= len(src) or src[tail + 1] != "\n"):
            tail += 1
            break
        tail += 1
    return src[:block.start()] + src[tail:]


def item_pretty(src: str) -> str:
    """E5：PrettyMethod 的 attach（ArtMethod 替换表必须保留）。"""
    m = re.search(r"^  Interceptor\.attach\(prettyMethod\.impl, [^\n]*\n", src, re.MULTILINE)
    if m is None:
        raise SystemExit("✗ [pretty] 未找到 Interceptor.attach(prettyMethod.impl, …)")
    if "ensureArtKnowsHowToHandleReplacementMethods" not in src:
        raise SystemExit("✗ [pretty] 替换表缺失，拒绝继续（会断 Java.perform）")
    return src[:m.start()] + src[m.end():]


def item_gc(src: str) -> str:
    """E3：GC hook 整块（RunFlipFunction 分支 + CopyingPhase/MarkingPhase 的 else 分支）。

    这三个 hook 在源码里是「if (mayUseCollector(CMC)) {...} else {...}」二选一，
    只删第一个 attach 会留下 else 分支继续装 hook（实测 MarkingPhase 仍残留），
    所以必须整块连 mayUseCollector / kCollectorTypeCMC 一起删——它们只服务于这块。
    """
    m = re.search(r"^[ \t]*const mayUseCollector = ", src, re.MULTILINE)
    if m is None:
        raise SystemExit("✗ [gc] 未找到 mayUseCollector 定义")
    m_if = re.search(r"if \(mayUseCollector\(kCollectorTypeCMC\)\) \{", src[m.end():])
    if m_if is None:
        raise SystemExit("✗ [gc] 未找到 mayUseCollector 调用块")
    if_pos = m.end() + m_if.start()
    open_idx = src.index("{", if_pos)
    close_idx = _match_brace(src, open_idx)

    end = close_idx + 1
    rest = src[end:]
    m_else = re.match(r"[ \t]*else[ \t]*\{", rest)
    if m_else is not None:
        open2 = end + rest.index("{", m_else.start())
        end = _match_brace(src, open2) + 1

    nl = src.find("\n", end)
    end = nl + 1 if nl >= 0 else len(src)
    return src[:m.start()] + src[end:]


def item_jdwpsym(src: str) -> str:
    """E1b：把 ART 符号表里的 JDWP 条目与 API<30 的 JDWP deopt 分支一起删掉。

    E4 只删了 JS 侧的 JDWP *安装器*（JdwpSession/startJdwp/makeJdwpOptions），
    但符号表还留着 `art::Dbg::*` / `InternalDebuggerControlCallback::StartDebugger`，
    扫描器 grep `Jdwp` 照样命中；而且 `requestDeoptimization` 里 API<30 的分支还在
    调 `GoActive` / `RequestDeoptimization`——JDWP 会话已经不再建立，这条分支属于半截状态。

    处理方式：API<30 也走 Instrumentation 路径（与 API>=30 同一条代码），
    该路径用的 DeoptimizeEverything 从 Android 6 就有，字段偏移表覆盖 API 21–30。
    """
    # 1) variables 里的两个多行条目（gRegistry / gDebuggerActive）
    for name in ("_ZN3art3Dbg9gRegistryE", "_ZN3art3Dbg15gDebuggerActiveE"):
        m = re.search(rf"^[ \t]*{name}: function \(address\) \{{", src, re.MULTILINE)
        if m is None:
            raise SystemExit(f"✗ [jdwpsym] 未找到 variables 条目 {name}")
        open_idx = src.index("{", m.end() - 2)
        close_idx = _match_brace(src, open_idx)
        end = src.find("\n", close_idx) + 1
        src = src[:m.start()] + src[end:]

    # 2) functions 表 + optionals 数组里的单行条目
    lines = src.split("\n")
    kept = [ln for ln in lines
            if "_ZN3art3Dbg" not in ln
            and "InternalDebuggerControlCallback13StartDebuggerEv" not in ln]
    src = "\n".join(kept)

    # 3) requestDeoptimization：去掉 if (apiLevel < 30) { JDWP } else { ... } 的包装，只留 else 体
    anchor = src.index("function requestDeoptimization")
    m_if = re.search(r"if \(getAndroidApiLevel\(\) < 30\) \{", src[anchor:])
    if m_if is None:
        raise SystemExit("✗ [jdwpsym] 未找到 requestDeoptimization 的 API<30 分支")
    if_start = anchor + m_if.start()
    open_idx = src.index("{", if_start)
    close_idx = _match_brace(src, open_idx)
    rest = src[close_idx + 1:]
    m_else = re.match(r"[ \t]*else[ \t]*\{", rest)
    if m_else is None:
        raise SystemExit("✗ [jdwpsym] API<30 分支后没有 else 体，结构不符预期")
    else_open = close_idx + 1 + rest.index("{", m_else.start())
    else_close = _match_brace(src, else_open)
    body = src[else_open + 1:else_close]
    lines = body.split("\n")
    if lines and not lines[0].strip():
        lines = lines[1:]
    while lines and not lines[-1].strip():
        lines = lines[:-1]
    widths = [len(ln) - len(ln.lstrip()) for ln in lines if ln.strip()]
    common = min(widths) if widths else 0
    line_start = src.rfind("\n", 0, if_start) + 1
    indent_m = re.match(r"[ \t]*", src[line_start:])
    indent = indent_m.group(0) if indent_m is not None else ""
    body = "\n".join((indent + ln[common:]) if ln.strip() else "" for ln in lines)
    return src[:line_start] + body + "\n" + src[else_close + 1:].lstrip("\n")


ITEM_FUNCS = {
    "jdwp": item_jdwp,
    "interp": item_interp,
    "oat": item_oat,
    "pretty": item_pretty,
    "gc": item_gc,
    "jdwpsym": item_jdwpsym,
}

# 删完必须归零的串（按项）
ASSERT_GONE = {
    "jdwp": ["JdwpAdbState", "jdwpSessions", "startJdwp", "makeSocketPair"],
    "interp": ["interpreter6DoCall", "instrumentArtMethodInvocationFromInterpreter"],
    "oat": ["GetOatQuickMethodHeaderInlineCopies"],
    "pretty": ["prettyMethod.impl"],
    "gc": ["RunFlipFunction", "CopyingPhase", "MarkingPhase", "mayUseCollector", "kCollectorTypeCMC"],
    "jdwpsym": ["art::Dbg::", "JdwpAdbState", "isJdwpStarted", "isDebuggerActive", "gRegistry"],
}
# 无论删哪项都必须还在的串（防误删导致 Java 桥整体失效）
ASSERT_KEPT = ["ensureArtKnowsHowToHandleReplacementMethods", "artController"]


def patch_file(path: Path, items, dry_run: bool) -> str:
    src = path.read_text(encoding="utf-8")
    original = src
    for name in items:
        src = ITEM_FUNCS[name](src)
    for name in items:
        for token in ASSERT_GONE[name]:
            if token in src:
                left = src.count(token)
                raise SystemExit(f"✗ [{name}] 删除后仍有 {left} 处 {token!r}（{path}）")
    for token in ASSERT_KEPT:
        if token not in src:
            raise SystemExit(f"✗ 误删：{token!r} 不见了（{path}）")
    if not dry_run and src != original:
        path.write_text(src, encoding="utf-8")
    return f"{path}: -{len(original.splitlines()) - len(src.splitlines())} 行, items={','.join(items)}"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("tree", nargs="?", help="frida-mod 源码树（自动找两份 node_modules）")
    ap.add_argument("--dir", action="append", default=[], help="直接指定 node_modules 目录（可多次）")
    ap.add_argument("--items", default=",".join(ALL_ITEMS), help="逗号分隔: " + ",".join(ALL_ITEMS))
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()

    items = [s.strip() for s in args.items.split(",") if s.strip()]
    unknown = [s for s in items if s not in ITEM_FUNCS]
    if unknown:
        raise SystemExit(f"未知项: {unknown}")

    # jdwpsym 只删 ART 符号表与 API<30 deopt 分支；startJdwp() 里的
    # SetJdwpAllowed/ConfigureJdwp/StartJdwp 三处调用由 jdwp 项删除。
    # 单独选 jdwpsym 会留下这三处 art::Dbg::（node --check 能过，但运行时是半截状态），
    # 因此这里自动带上 jdwp，保证删除后 JS 自洽。
    if "jdwpsym" in items and "jdwp" not in items:
        items = ["jdwp"] + items

    targets = [Path(d) for d in args.dir]
    if args.tree:
        build = Path(args.tree).resolve() / "build"
        main_nm = build / "subprojects/frida-gum/bindings/gumjs/runtime.bundle.p/node_modules"
        if main_nm.is_dir():
            targets.append(main_nm)
        compat = build / "subprojects/frida-core/compat"
        if compat.is_dir():
            for p in compat.rglob("arch-support.bundle.p"):
                nm = (p / "arm/subprojects/frida-gum/bindings/gumjs/"
                          "runtime.bundle.p/node_modules")
                if nm.is_dir():
                    targets.append(nm)
    if not targets:
        raise SystemExit("没有找到任何 node_modules —— 先编译一次（npm install 已拉取）")

    files = []
    for nm in targets:
        js = nm / "frida-java-bridge/lib/android.js"
        if not js.is_file():
            raise SystemExit(f"✗ 缺少 {js}")
        files.append(js)

    for js in files:
        print(patch_file(js, items, args.dry_run))
    print(f"{'[dry-run] ' if args.dry_run else ''}完成：{len(files)} 份 android.js，items={','.join(items)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
