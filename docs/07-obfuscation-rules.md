# 混淆替换目标规则（用户硬性要求 + 真机实证）

## 三连拒（❌ 绝对不用）

| 方案 | 为什么拒 |
|---|---|
| leetspeak（`frida→fr1da`） | 归一化即可识别，等于白改 |
| 倒序（`Frida.Agent→tnegA.adirF`） | 反转即还原，一眼看出是混淆 |
| 常见词（`frida→cache`） | **真机枚举直接崩**（产物里 cacheDir/cached* 已有 199 处，browserify 模块 ID 撞名类问题）。A/B 二分实测：fr1da 版正常、cache 版崩 |

## ✅ 正确做法（32/33 脚本实现）

- 等长随机字母表：`qzxvjwkhmbp`（**排除 f/r/i/d/a**，杜绝任何 frida 近似）
- 固定 seed（`random.Random(20260807)`）保证可复现
- 每个目标串独立随机映射 + 三重校验：与原文不同、互不相同、原产物内 0 冲突
- 等长校验：替换后文件长度必须不变，否则中止不写入（原子性）

## 等长替换铁律（v4 轮血泪）

1. **长度禁止手数，必须程序化校验** —— `Frida/`(6 字节) 曾被手数错换 `Scllqk/`(7 字节)，
   非等长替换在旧产物上运气好没炸（位置在无害区），新产物上直接 **dynsym 错位**：
   `llvm-readelf --dyn-syms` 全空、`scllqk_agent_main`/JNI_OnLoad/SONAME 全部丢失、注入必崩
2. **产物级 patch 后必须重新 readelf 验证**：dynsym 行数（agent ≈335）/SONAME/导出符号，
   三项齐了才算 ELF 完好
3. **新编译产物 ≠ 旧产物**：同一 patch 脚本在全新编译产物上可能命中不同区域
   （browserify 模块 ID 结构/gresource 位置因编译差异不同）——
   **旧产物验证通过 ≠ 新产物安全**，每轮全新编译后必须重新走 A/B 验证链

## 类型名随机化不影响运行时（实测结论）

- 无点号 FridaXXX/GumXXX（C 侧 GType 注册名）：进程内一致即安全，真机全功能过 ✅
- 带点号 Frida.\*（vala 类 → GType 名）：单独替换实测通过 ✅（v4 崩溃是 frida:. 连带，
  见 docs/05-wire-boundary.md）
- 正则必须 `Frida\.[A-Z]`（首字母大写）—— 否则把 JS 全局 `Frida._loadJava` 也换了，
  枚举直接 `NotSupportedError: avaJdaol_ is not defined`（第一版踩过）
