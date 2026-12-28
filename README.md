# LovelyCompare

> 基于 **Rust** 与 **GPUI Kit 1.1** 构建的高性能跨平台文件、代码、文件夹、表格、结构化数据、十六进制二进制、图像对比合并以及 **代码抄袭取证 / Android APK 深度取证** 旗舰工作台。
>
> **English Summary:** LovelyCompare is a GPU-accelerated, cross-platform file, folder, text, 3-way merge, table (CSV/Excel), structured data (JSON/YAML/TOML/XML), binary/hex (`memmap2`), image, **forensic code plagiarism (`lc-plagiarism`)**, and **pure-Rust Android APK forensic comparison (`lc-apk`)** studio built with **Rust** and **GPUI Kit 1.1**, featuring **93-language universal syntax highlighting**, Tree-sitter AST semantic diff, block move detection, native Git/ZIP/TAR/SFTP virtual filesystems, and privacy-first BYOK AI assistance.

---

## 1. 核心定位与 Beyond Compare 能力对比矩阵

LovelyCompare 采用 **Precision Graphite Studio（工业精工暗色/亮色）** 与 **Warm Paper / Warm Charcoal（护眼暖纸/暖炭）** 4 套内置视觉主题，原生 GPU 120FPS 渲染，支持中英双语实时切换（`简体中文 / English`），并内置 `Ctrl+K` 浮动命令面板、贝塞尔差异连接带（Bezier Diff Ribbons）、全局差异缩略图（Minimap）以及底部当前行字符级上下叠放放大镜（Line Detail Alignment Strip）。

| 能力维度 | LovelyCompare | Beyond Compare 4/5 |
| --- | --- | --- |
| **渲染引擎与性能** | Rust 原生 + GPUI Kit 1.1 GPU 加速（120FPS），支持 `gpui-pre` / `gpui-fast` 后端切换 | 传统 CPU 桌面框架 |
| **文本差异算法** | Myers / Patience / Histogram 三算法 + CJK 感知词/字符级行内差异 + 手动行对齐 | 专有行级算法 + 手动对齐 |
| **全语言语法高亮（`lc-diff::syntax`）** | **93 种语言**（纯 Rust `syntect` 65 套 Sublime 语法 + 26 套有状态扩展词法器：Rust / TS / TSX / Kotlin / Swift / Dart / Go / Zig / Smali / TOML / Dockerfile / Protobuf / PowerShell / Vue / Svelte / SQL / Assembly 等），4 主题 WCAG AA 12 角色 `SyntaxPalette`，文本工具栏内置 93 语言实时搜索选择器，覆盖文本/三路合并/结构化 Raw/代码查重/APK 视图 | 有限基础语法规则着色，缺现代与取证语言 |
| **Tree-sitter AST 语义对比** | 原生支持 Rust / TypeScript / TSX / JavaScript / Python / Go / JSON / C 语义大纲与注释/格式化噪音过滤 | 仅基于正则语法规则，无 AST 语义解析 |
| **代码块移动检测（Move Detection）** | 原生识别剪切/重排代码块（含轻微修改的模糊移动），双栏与贝塞尔连接带独立着色 | 有限支持 |
| **三路合并（3-Way Merge）** | 自动合并 + 冲突块 `Take Left/Right/Both/Base` + 可编辑 Output 区 + `git mergetool` 兼容 + 无头 `headless-merge` | 支持桌面三路合并 |
| **文件夹对比与安全同步** | 并行目录遍历 + 时间戳/大小、流式 **BLAKE3**、规则文本三种模式 + `.gitignore`；**强制 Dry-Run 预览 + 系统回收站默认保护** | 支持文件夹同步，无原生 `.gitignore` 与 BLAKE3 |
| **虚拟文件系统（VFS）** | 统一 `VfsUri`：`file://`、`zip://`（支持安全写回重打包）、`tar://`（`.tar`/`.tar.gz`/`.tgz`）、纯 Rust `sftp://`（支持 `~/.ssh/config`）、原生 `git://`（分支/Commit/Tag/暂存区/工作区） | 支持本地、压缩包与 SFTP，无原生 Git 对象浏览 |
| **表格与结构化数据** | CSV/TSV/Excel（`.xlsx`/`.xls`/`.xlsb`/`.ods` 多 Sheet + 复合主键列对齐 + 数值容差 + 内联编辑）；JSON/YAML/TOML/XML 键序无关树形语义对比 + 显式类型变更警示 + Tree/Raw 一键切换 | 表格对比成熟，但无结构化树形语义对比与类型变更检测 |
| **十六进制二进制对比** | `memmap2` O(1) 内存零拷贝虚拟滚动 + 窗口重同步（插入/删除对齐）+ 实时多端序 **Data Inspector**（`u8..f64` LE/BE + UTF-8/UTF-16）+ 稀疏补丁编辑/撤销 | 支持 Hex 对比，无内置实时多端序解析侧栏 |
| **图片像素对比** | 7 种格式（PNG/JPEG/WebP/GIF/BMP/TIFF/ICO），4 种模式（并排、卷帘滑块、透明叠加、像素差异热力图）+ 容差调节 + **SSIM / PSNR / 差异像素占比** + EXIF 元数据对比 | 支持基础并排与容差差异图，无卷帘/SSIM/PSNR |
| **取证抄袭鉴定与批量查重（`lc-plagiarism`）** | 支持**片段 vs 语料库**、**目录批量 N×M** 与**语料库两两 N×N** 三大工作流；抗变量重命名（`$ID`/`$STR`/`$NUM`）MOSS Winnowing + Tree-sitter AST Euler-tour 结构相似度 + 非对称包含度（Containment）；双 **SHA-256 + BLAKE3** 证据链取证报告（HTML/MD/JSON/CSV） | 无代码抄袭取证与批量相似性矩阵能力 |
| **Android APK 深度取证对比（`lc-apk`）** | 100% 纯 Rust（零 OpenSSL、零 `apktool`/`aapt` 依赖）：二进制 AXML `AndroidManifest.xml` 解码（危险权限与导出组件警示）、Multi-DEX（`035..=041`）类/方法/操作码指纹差异与二次打包相似度、APK Sig Block v1/v2/v3/v3.1 + X.509 SHA-256 二次打包告警、`resources.arsc`、Native `.so` ABI 拆解与 `zip://` 一键钻取 | 仅能按普通 ZIP 压缩包查看文件，无法解析 AXML/DEX/签名 |
| **AI 辅助（BYOK 隐私优先）** | OpenAI 兼容接口（差异摘要、冲突合并建议）；编译期强制手动触发（`ManualInvocation`）+ 本地密钥脱敏（`redact_secrets`）+ 发送前脱敏预览 | 无内置 AI 能力 |
| **CLI 与报告导出** | 无头导出自包含 HTML（4 套主题）/ Markdown / JSON / CSV / Unified Patch，支持 `report`（含 APK）、`plagiarism`、`apk`、`headless-merge`、`git-setup` + Beyond Compare 参数兼容 | 支持脚本模式与报告导出 |

### 实测性能基准与测试覆盖

- **9-Crate 工作区自动化测试套件**（`RUSTFLAGS="-D warnings" cargo test --workspace`）：**168 passed, 0 failed, 0 warnings**
  - `lc-core` 19 / `lc-diff` 35（含 8 项全语言语法引擎测试）/ `lc-vfs` 13 / `lc-data` 21 / `lc-plagiarism` 19 / `lc-apk` 11 / `lc-ai` 18 / `lc-cli` 13 / `lc-app` 19
- **100,000 行文本 Diff**（`cargo test --release`，200 处分散修改/增删差异块）：
  - Myers **67.9 ms** / Histogram **70.9 ms** / Patience **74.2 ms**
- **10,000 行代码语法高亮**（Debug 实测）：
  - 有状态扩展词法器（Rust）：**~15 ms** / `syntect` 语法引擎（JSON）：**~440 ms**
- **10,000 组文件并行目录扫描**（`cargo test --release`，磁盘双侧共 20,000 文件）：
  - 时间戳 + 大小（`TimestampSize`）：**61 ms**
  - 流式 BLAKE3 校验（`BinaryBlake3`）：**538 ms**
- **大文件二进制 Hex 对比**：基于 `memmap2` 按需虚拟切片读取，O(1) 内存占用。

---

## 2. 多 Crate 工作区架构（9 Crates）

```text
LovelyCompare/
├── Cargo.toml                                # Workspace 清单与统一依赖管理（9 Crates）
├── README.md
├── docs/
│   └── gpui-kit-api.md                       # 经编译验证的 GPUI Kit 1.1 API 速查
├── scripts/
│   ├── register-windows-context-menu.ps1     # Windows 资源管理器右键菜单注册（HKCU，免管理员）
│   └── unregister-windows-context-menu.ps1   # Windows 资源管理器右键菜单卸载
└── crates/
    ├── lc-core/       # 领域模型（10 会话模式）、VfsUri、4 套主题色板与 12 角色 SyntaxPalette、中英 i18n、持久化、报告导出
    ├── lc-diff/       # Myers/Patience/Histogram、词/字符行内差异、块移动检测、手动对齐、Tree-sitter AST 语义 Diff、93 语言通用语法高亮引擎、三路合并、多编码/EOL
    ├── lc-vfs/        # VfsProvider & VfsRouter（LocalFS+回收站 / ZipFs / TarFs / 纯 Rust SftpFs / gix GitFs）、并行 BLAKE3 扫描与 Dry-Run 同步引擎
    ├── lc-data/       # Table（CSV/TSV/Excel 多 Sheet+主键+容差）、Structured（JSON/YAML/TOML/XML 树 Diff）、Hex（mmap+Data Inspector）、Image（4 模式+SSIM/PSNR+EXIF）
    ├── lc-plagiarism/ # 取证抄袭鉴定与批量相似性引擎：SHA-256+BLAKE3 证据哈希、抗重命名规范化分词、MOSS Winnowing 倒排索引、AST 结构相似度、rayon 并行矩阵与取证报告
    ├── lc-apk/        # 纯 Rust Android APK 深度取证引擎：二进制 AXML 解码、Multi-DEX 字节码/操作码指纹差异、v1/v2/v3/v3.1 X.509 签名告警、resources.arsc 与 Native .so ABI 拆解
    ├── lc-ai/         # BYOK OpenAI 兼容客户端（ureq 3 + rustls 纯 Rust TLS）、ManualInvocation 隐私守卫、redact_secrets 本地脱敏与预览
    ├── lc-cli/        # Clap CLI、Beyond Compare / git difftool / git mergetool 兼容解析、无头报告（含 APK）、plagiarism 子命令、apk 启动、无头三路合并、git-setup
    └── lc-app/        # GPUI Kit 1.1 主桌面应用（lovelycompare 二进制），集成 10 张主页会话卡片与 9 大旗舰对比/取证视图、全语言语法渲染、Dock 布局、Ctrl+K 命令面板与设置弹窗
```

| Crate | 核心职责 | 关键纯 Rust 能力 / 亮点 |
| --- | --- | --- |
| `lc-core` | 核心领域模型与视觉/本地化基石 | 10 种 `SessionKind`（含 `.apk`/`.aab`/`.xapk` 自动识别）、4 套主题 + 12 角色 WCAG AA `SyntaxPalette`、中英双语字典 |
| `lc-diff` | 文本 Diff、三路合并与全语言语法高亮 | 3 种 Diff 算法、Tree-sitter AST、块移动检测、`lc_diff::syntax`（`syntect` 65 语法 + 26 有状态扩展词法器 = 93 语言条目） |
| `lc-vfs` | 统一虚拟文件系统与目录同步 | `file://` / `zip://` / `tar://` / `sftp://` / `git://`、并行 BLAKE3、强制 Dry-Run + 回收站保护 |
| `lc-data` | 表格、结构化、十六进制与图像对比 | 多 Sheet Excel/CSV、键序无关 JSON/YAML/TOML/XML、`memmap2` Hex + Data Inspector、4 模式图像 + SSIM/PSNR/EXIF |
| `lc-plagiarism` | 取证抄袭鉴定与批量代码查重 | 抗变量重命名 `$ID`/`$STR`/`$NUM` + Winnowing + AST Euler-tour + 非对称包含度、SHA-256/BLAKE3 证据链 HTML/MD/JSON/CSV |
| `lc-apk` | Android APK 深度取证对比 | 零外部依赖解析二进制 AXML、Multi-DEX (`035..=041`)、APK Sig Block v1/v2/v3/v3.1 + X.509 证书、`resources.arsc` 与 `.so` ABI |
| `lc-ai` | BYOK 隐私优先 AI 辅助 | `ManualInvocation` 编译期防自动上传、`redact_secrets` 密钥脱敏与零网络预览 |
| `lc-cli` | 桌面入口调度与无头自动化 CLI | Beyond Compare / Git 工具兼容、`report`（文本/目录/表格/结构化/APK）、`plagiarism`、`apk`、`headless-merge`、`git-setup` |
| `lc-app` | GPUI Kit 1.1 桌面工作台 | 10 张主页卡片（2×5 均宽布局）、9 大原生 GPU 视图、共享 `syntax_render` 高亮引擎、双 Dock 与命令面板 |

### 三大新增旗舰特性速览

1. **全语言语法高亮（`lc-diff::syntax` + `lc-app::ui::syntax_render`）**
   - 内置 **93 个语言条目**（`Auto`、`Plain Text`、纯 Rust `syntect` `default-fancy` 的 65 套 Sublime 语法，以及 26 套自研有状态扩展词法器，涵盖 Rust、TypeScript/TSX/JSX、Kotlin、Swift、Dart、Go、Zig、Smali/Dalvik、TOML、Dockerfile、Protobuf、PowerShell、Vue/Svelte、Nix、HCL/Terraform、GraphQL、SCSS/Less、INI/`.env`、Assembly、CMake、Gradle、JSONC）。
   - 跨行保留多行注释与多行字符串状态（嵌套 `/* */`、`<!-- -->`、`"""..."""`、Rust `r#"..."#`、反引号模板、PowerShell `<# #>` 与 Here-String）；支持文件名（`Dockerfile`、`Makefile`、`AndroidManifest.xml`）与 Shebang（`#!/usr/bin/env python3`）自动识别。
   - 12 语义角色映射到 4 套主题经过 WCAG AA 对比度校验的 `SyntaxPalette`，与行内词/字符级 Diff 背景无冲突叠加；在 `TextDiffView`（含 93 语言实时搜索选择器与底部字符放大镜）、`MergeView`、`TableView`（Structured Raw）、`PlagiarismView` 及 `ApkView`（Manifest/Smali）中统一生效。
2. **取证抄袭鉴定与批量相似性对比（`lc-plagiarism` + `PlagiarismView`）**
   - 三大取证工作流：**代码片段查重（Snippet vs Corpus）**、**批量目录矩阵（Batch N×M，可穿透跨目录文件改名/搬移）**、**语料库两两查重（Peer N×N）**，支持目录递归（遵循 `.gitignore`）与 `.zip` 压缩包直接扫描。
   - 多信号取证算法：语言感知抗重命名规范化分词（保留关键字，将标识符/字符串/数字归一为 `$ID`/`$STR`/`$NUM`）+ MOSS 风格 Rabin-Karp Winnowing 倒排索引 + Tree-sitter AST Euler-tour 结构相似度 + 非对称包含度（`containment_left_in_right`，精准识别嵌入千行大文件中的数十行窃取代码）+ 精确匹配片段行号提取。
   - 每个分析样本均生成 **SHA-256 + BLAKE3** 加密证据摘要，支持一键导出可审计的自包含取证报告（HTML / Markdown / JSON / CSV）。
3. **Android APK 深度取证对比（`lc-apk` + `ApkView`）**
   - **100% 纯 Rust**，无需安装 Java、`apktool`、`aapt` 或 OpenSSL，直接二进制解析 `.apk` / `.aab` / `.xapk`：
     - **Manifest 与权限**：原生解码二进制 AXML（UTF-8/UTF-16LE 字符串池与全量 `Res_value`）并还原格式化 XML；高亮新增**危险权限**（如 `CAMERA`、`READ_SMS`、`SYSTEM_ALERT_WINDOW` 等）与 `exported=true` 导出组件变化。
     - **Multi-DEX 字节码**：解析全部 `classes*.dex`（`035..=041`）类/方法/字段与 `code_item` Dalvik 操作码指纹，输出类与方法级增删改以及抗混淆字符串池/字节码相似度。
     - **签名与二次打包告警**：扫描 `APK Sig Block 42`（v2/v3/v3.1）与 v1 JAR PKCS#7 提取 X.509 证书 Subject/Issuer/有效期/SHA-256 指纹，证书变更即时触发**二次打包告警（`repackaging_alert`）**。
     - **体积、资源与 Native `.so`**：7 大分类体积变化条形图、`resources.arsc` 摘要、按 ABI（`arm64-v8a`/`armeabi-v7a`/`x86_64`/`x86`）+ ELF 架构拆解 `.so` 差异，并支持直接通过 `zip://` URI 钻取对比包内任意文件。

---

## 3. 构建、测试与运行

### 环境要求

- Rust 工具链（`edition = "2024"`，已于 Windows MSVC Rust `1.100.0` 编译验证通过）
- 零 OpenSSL 原生构建依赖（网络与 SFTP 全部采用纯 Rust TLS/加密实现：`rustls`、`russh`）

### 常用命令（Windows PowerShell / 跨平台）

```powershell
# 1. 类型检查整个工作区（默认 gpui-pre 后端）
cargo check --workspace

# 2. 切换至可选 gpui-fast 后端检查或构建
cargo check -p lc-app --no-default-features --features gpui-fast
cargo build --release -p lc-app --no-default-features --features gpui-fast

# 3. 运行全工作区测试套件
cargo test --workspace

# 4. 生成 Release 正式版二进制：target\release\lovelycompare.exe
cargo build --release

# 5. 直接运行桌面端
.\target\release\lovelycompare.exe
```

---

## 4. 完整 CLI 使用指南

`lovelycompare` 二进制在初始化桌面窗口之前优先经过 `lc-cli` 调度：无头子命令直接执行并返回标准退出码，交互式命令则自动打开对应会话视图。

### 退出码约定

| 退出码 | 含义 |
| --- | --- |
| `0` | 对比完全一致 / 查重无命中 / 三路合并无冲突成功 / `git-setup` 或 `--help` 正常完成 |
| `1` | 对比发现差异（含 APK 变更或二次打包告警）/ 查重命中达到阈值的相似对 / 无头三路合并存在未解决冲突 |
| `2` | 参数错误、文件缺失、I/O 错误或外部 `git` 命令失败 |

### 4.1 交互式对比、APK 对比与三路合并

```powershell
# 启动主页（Home Launcher，10 张均宽会话卡片）
lovelycompare

# 双路径自动识别最佳对比模式（目录 / 文本 / CSV/Excel / JSON/YAML/TOML/XML / 图片 / Hex / APK / 压缩包）
lovelycompare path\to\left.rs path\to\right.rs
lovelycompare .\dir_old .\dir_new
lovelycompare sales_q1.xlsx sales_q2.xlsx
lovelycompare config_a.json config_b.json
lovelycompare before.png after.png
lovelycompare release_v1.apk release_v2.apk

# 专用 APK 交互式对比子命令
lovelycompare apk release_v1.apk release_v2.apk --left-title "Official 1.0" --right-title "Repack 1.1"

# 手动指定对比模式（auto | folder | sync | text | table | structured | hex | image | plagiarism | apk）
lovelycompare --mode hex a.dat b.dat
lovelycompare --mode sync .\src_dir .\backup_dir
lovelycompare --mode plagiarism .\project_a .\project_b

# 自定义标题与只读模式
lovelycompare --left-title "线上版本" --right-title "本地修改" --readonly a.toml b.toml

# 交互式三路合并（支持子命令、位置参数或 -l/-r/-b/-o 具名参数）
lovelycompare merge left.rs right.rs base.rs merged.rs
lovelycompare merge -l ours.rs -r theirs.rs -b ancestor.rs -o output.rs
lovelycompare --merge left.rs right.rs base.rs merged.rs
lovelycompare left.rs right.rs base.rs merged.rs
```

### 4.2 Beyond Compare / `git difftool` / `git mergetool` 兼容参数

LovelyCompare 原生兼容 Beyond Compare 常用单短横与斜杠参数（且保证 POSIX 路径如 `/tmp/a.rs` 不会被误判为开关）：

- 面板标题：`-title1` / `/title1`（左）、`-title2` / `/title2`（右）、`-title3` / `/title3`（基准）、`-title4` / `/title4`（输出）
- 只读控制：`-ro` / `/ro`（双侧只读）、`-lro` / `-ro1`（仅左侧只读）、`-rro` / `-ro2`（仅右侧只读）
- 合并输出：`-mergeoutput=<path>` / `/mergeoutput=<path>`
- 兼容空操作忽略：`-solo`、`-expandall`、`-nosplash`

```powershell
lovelycompare -solo -title1="Ours" -title2="Theirs" -ro left.rs right.rs
lovelycompare left.rs right.rs base.rs -mergeoutput=merged.rs
```

### 4.3 Git 快捷对比与一键配置（`git-diff` / `git-setup`）

```powershell
# 直接打开仓库中任意两个引用（分支 / Commit / Tag / HEAD / INDEX / WORKTREE）的对比视图
lovelycompare git-diff E:\MyRepo HEAD~1 WORKTREE
lovelycompare git-diff E:\MyRepo main feature/auth --path crates/auth

# 预览 git difftool 与 git mergetool（含 trustExitCode = true）配置命令
lovelycompare git-setup --global

# 直接写入全局 Git 配置（或去掉 --global 写入当前仓库本地配置）
lovelycompare git-setup --global --apply
lovelycompare git-setup --apply --repo E:\MyRepo --exe "E:\LovelyCompare\target\release\lovelycompare.exe"
```

### 4.4 无头报告导出（`report`）

支持在 CI/CD 或脚本中无界面运行对比并导出自包含报告：

```powershell
# 导出自包含 HTML 报告（可选主题：precision-dark | precision-light | warm-paper | warm-charcoal）
lovelycompare report old.rs new.rs --format html --theme warm-paper --algo patience --output diff_report.html

# 导出 Markdown / JSON / Unified Patch（省略 --output 时直接输出至 stdout，方便管道处理）
lovelycompare report old.rs new.rs --format md --output diff.md
lovelycompare report old.rs new.rs --format json
lovelycompare report old.rs new.rs --format patch --output changes.patch

# 文件夹对比报告（BLAKE3 精确校验；--format patch 会自动附带变更文本文件的多文件补丁）
lovelycompare report .\release_v1 .\release_v2 --mode folder --format html --output folder_diff.html

# 表格（按主键列对齐）与结构化数据（忽略键序）报告
lovelycompare report a.csv b.csv --mode table --key-column id --format md
lovelycompare report prod.json staging.json --mode structured --format json

# Android APK 深度取证报告（自动识别 .apk/.aab/.xapk 或显式 --mode apk；支持 html / md / json 与 --locale zh|en）
lovelycompare report app_v1.apk app_v2.apk --format html --theme precision-dark --locale zh --output apk_audit.html
lovelycompare report app_v1.apk app_v2.apk --mode apk --format md
lovelycompare report app_v1.apk app_v2.apk --mode apk --format json
```

### 4.5 取证抄袭鉴定与批量查重（`plagiarism`）

在终端或 CI/CD 审计流水线中无头运行三大查重工作流，存在达到阈值的命中时返回退出码 `1`，无命中返回 `0`：

```powershell
# 1. 代码片段查重（Snippet vs Corpus，--snippet 可传文件路径或原始代码字符串，--target 支持目录或 .zip）
lovelycompare plagiarism --snippet suspect.rs --target .\repo_corpus .\archive.zip --threshold 0.30 --format html --locale zh --output snippet_audit.html

# 2. 跨项目批量目录对比（Batch N×M，支持检测改名/跨目录搬移后的代码复用）
lovelycompare plagiarism .\project_left .\project_right --threshold 0.35 --format md --locale zh --output batch_report.md

# 3. 语料库两两查重（Peer N×N 矩阵，自动检测多份提交之间的互相抄袭）
lovelycompare plagiarism --peer .\submissions_dir --threshold 0.40 --format csv --output peer_matrix.csv

# 支持关闭变量重命名归一化（--no-canonical）、关闭 AST 结构分析（--no-ast）以及切换 4 套 HTML 主题
lovelycompare plagiarism --peer .\submissions_dir --no-canonical --no-ast --format json --theme warm-paper
```

### 4.6 无头三路合并（`headless-merge`）

```powershell
# 自动合并；无冲突返回退出码 0，存在冲突则写入标准 diff3 冲突标记并返回 1
lovelycompare headless-merge left.rs right.rs base.rs merged.rs

# 仅在完全无冲突时写入输出文件；若存在任何冲突则不修改目标文件并返回 1
lovelycompare headless-merge left.rs right.rs base.rs merged.rs --auto-only --algo histogram
```

---

## 5. Windows 资源管理器右键集成

提供免管理员权限的 `HKCU` 注册与卸载脚本，同时覆盖 **文件**、**文件夹** 与 **文件夹空白背景** 右键菜单（支持含空格、中文字符与磁盘根目录如 `D:\` 的路径安全转义）：

- **LovelyCompare: 设为左侧对比项**：将所选路径写入 `%APPDATA%\LovelyCompare\shell_left_pick.txt`
- **LovelyCompare: 与已选左侧项对比**：读取已选左侧项并与当前右键项一起启动 `lovelycompare.exe`

```powershell
# 注册右键菜单（默认指向仓库根目录下的 target\release\lovelycompare.exe）
.\scripts\register-windows-context-menu.ps1

# 指定自定义安装路径或先演练（不修改注册表）
.\scripts\register-windows-context-menu.ps1 -ExePath "D:\Tools\LovelyCompare\lovelycompare.exe"
.\scripts\register-windows-context-menu.ps1 -WhatIf

# 彻底卸载所有 HKCU 注册表项与临时脚本（保留用户配置与会话数据）
.\scripts\unregister-windows-context-menu.ps1
```

---

## 6. 持久化配置、BYOK AI 隐私策略与快捷键

### 6.1 本地配置目录

LovelyCompare 将所有配置持久化于系统标准配置目录（Windows 为 `%APPDATA%\LovelyCompare\`，macOS 为 `~/Library/Application Support/LovelyCompare/`，Linux 为 `$XDG_CONFIG_HOME/LovelyCompare/`）：

- `config.json`（兼容读取 `config.toml`）：主题、语言、字体、布局开关、默认对比与同步规则、AI 配置、SFTP Profile
- `sessions.json`：已保存会话书签
- `rules.json`：文件格式与词法/注释/正则重要性规则
- `history.json`：最近打开对比记录

#### 可选启动环境变量覆盖（自动化测试 / 快捷入口）

启动桌面端时可通过环境变量临时覆盖默认首屏标签页、主题与语言（不影响持久化配置文件）：

- `LOVELYCOMPARE_INITIAL_TAB`：`home` / `folder` / `sync` / `text` / `merge` / `table` / `structured` / `hex` / `image` / `plagiarism` / `apk`
- `LOVELYCOMPARE_INITIAL_THEME`：`precision-dark` / `precision-light` / `warm-paper` / `warm-charcoal`
- `LOVELYCOMPARE_INITIAL_LOCALE`：`zh-cn`（`zh`） / `en-us`（`en`）

### 6.2 BYOK AI 隐私优先保障（`lc-ai`）

- **兼容任意 OpenAI 协议服务**：支持自定义 `base_url`、模型名与超时时间（纯 Rust `ureq` + `rustls`）。
- **密钥解析优先级**：本地 `config.json` 中的 `ai.api_key` → 环境变量 `LOVELYCOMPARE_AI_KEY` → 环境变量 `OPENAI_API_KEY`。
- **严格禁止后台自动上传**：在 Rust 类型系统层面要求所有远程调用必须消耗一次性不可克隆的 `ManualInvocation` 令牌，仅在用户主动点击「AI 差异摘要」「AI 冲突建议」或「测试连接」时发起请求。
- **本地脱敏与发送前预览**：外发前自动运行 `redact_secrets` 遮蔽 API Key（OpenAI / Anthropic / GitHub / AWS / Google / Slack / GitLab / HuggingFace）、Bearer/Basic 鉴权头、JWT、PEM 私钥块/头、URL 内嵌密码与常见 `password`/`secret` 字段，同时强制校验 `max_context_bytes` 上限；支持零网络「预览脱敏请求体」核查后再决定是否发送。

### 6.3 快捷键速查

| 快捷键 | 功能 |
| --- | --- |
| `Ctrl+K` | 打开 / 聚焦浮动命令面板（模糊搜索会话、视图、主题、Git、AI 与操作） |
| `Ctrl+B` | 折叠 / 展开左侧 Dock（已保存会话 / Git 快捷对比 / AST 语义大纲） |
| `Ctrl+J` | 折叠 / 展开底部 Dock（AI 辅助解析 / 当前行字符放大镜 / 操作日志） |
| `Ctrl+,` | 打开偏好设置弹窗（外观主题、对比规则、AI BYOK、SFTP Profiles） |
| `Alt+L` | 实时切换界面语言（简体中文 ↔ English） |
| `Ctrl+N` | 新建文本对比标签页 |
| `Ctrl+Shift+F` | 新建文件夹对比标签页 |
| `Ctrl+W` | 关闭当前标签页 |
| `Ctrl+Tab` / `Ctrl+Shift+Tab` | 切换下一个 / 上一个标签页 |
| `Alt+↑` / `Alt+↓` | 跳转上一处 / 下一处差异块或合并冲突 |
| `Ctrl+S` | 保存当前编辑文档或合并输出 |
| `Ctrl+Z` / `Ctrl+Y` | 撤销 / 重做（文本、表格与 Hex 编辑） |
| `Esc` | 关闭当前浮层 / 命令面板 / 弹窗 |
| `Ctrl+Q` | 退出 LovelyCompare |

---

## License

Dual-licensed under `MIT OR Apache-2.0`.
