# LovelyCompare

> 基于 **Rust** 与 **GPUI Kit 1.1** 构建的高性能跨平台文件、代码、文件夹、表格、结构化数据、十六进制二进制与图像对比合并旗舰工作台。
>
> **English Summary:** LovelyCompare is a GPU-accelerated, cross-platform file, folder, text, 3-way merge, table (CSV/Excel), structured data (JSON/YAML/TOML/XML), binary/hex (`memmap2`), and image comparison & synchronization studio built with **Rust** and **GPUI Kit 1.1**, featuring Tree-sitter AST semantic diff, block move detection, native Git/ZIP/TAR/SFTP virtual filesystems, and privacy-first BYOK AI assistance.

---

## 1. 核心定位与 Beyond Compare 能力对比矩阵

LovelyCompare 采用 **Precision Graphite Studio（工业精工暗色/亮色）** 与 **Warm Paper / Warm Charcoal（护眼暖纸/暖炭）** 4 套内置视觉主题，原生 GPU 120FPS 渲染，支持中英双语实时切换（`简体中文 / English`），并内置 `Ctrl+K` 浮动命令面板、贝塞尔差异连接带（Bezier Diff Ribbons）、全局差异缩略图（Minimap）以及底部当前行字符级上下叠放放大镜（Line Detail Alignment Strip）。

| 能力维度 | LovelyCompare | Beyond Compare 4/5 |
| --- | --- | --- |
| **渲染引擎与性能** | Rust 原生 + GPUI Kit 1.1 GPU 加速（120FPS），支持 `gpui-pre` / `gpui-fast` 后端切换 | 传统 CPU 桌面框架 |
| **文本差异算法** | Myers / Patience / Histogram 三算法 + CJK 感知词/字符级行内差异 + 手动行对齐 | 专有行级算法 + 手动对齐 |
| **Tree-sitter AST 语义对比** | 原生支持 Rust / TypeScript / TSX / JavaScript / Python / Go / JSON / C 语义大纲与注释/格式化噪音过滤 | 仅基于正则语法规则，无 AST 语义解析 |
| **代码块移动检测（Move Detection）** | 原生识别剪切/重排代码块（含轻微修改的模糊移动），双栏与贝塞尔连接带独立着色 | 有限支持 |
| **三路合并（3-Way Merge）** | 自动合并 + 冲突块 `Take Left/Right/Both/Base` + 可编辑 Output 区 + `git mergetool` 兼容 + 无头 `headless-merge` | 支持桌面三路合并 |
| **文件夹对比与安全同步** | 并行目录遍历 + 时间戳/大小、流式 **BLAKE3**、规则文本三种模式 + `.gitignore`；**强制 Dry-Run 预览 + 系统回收站默认保护** | 支持文件夹同步，无原生 `.gitignore` 与 BLAKE3 |
| **虚拟文件系统（VFS）** | 统一 `VfsUri`：`file://`、`zip://`（支持安全写回重打包）、`tar://`（`.tar`/`.tar.gz`/`.tgz`）、纯 Rust `sftp://`（支持 `~/.ssh/config`）、原生 `git://`（分支/Commit/Tag/暂存区/工作区） | 支持本地、压缩包与 SFTP，无原生 Git 对象浏览 |
| **表格与结构化数据** | CSV/TSV/Excel（`.xlsx`/`.xls`/`.xlsb`/`.ods` 多 Sheet + 复合主键列对齐 + 数值容差 + 内联编辑）；JSON/YAML/TOML/XML 键序无关树形语义对比 + 显式类型变更警示 + Tree/Raw 一键切换 | 表格对比成熟，但无结构化树形语义对比与类型变更检测 |
| **十六进制二进制对比** | `memmap2` O(1) 内存零拷贝虚拟滚动 + 窗口重同步（插入/删除对齐）+ 实时多端序 **Data Inspector**（`u8..f64` LE/BE + UTF-8/UTF-16）+ 稀疏补丁编辑/撤销 | 支持 Hex 对比，无内置实时多端序解析侧栏 |
| **图片像素对比** | 7 种格式（PNG/JPEG/WebP/GIF/BMP/TIFF/ICO），4 种模式（并排、卷帘滑块、透明叠加、像素差异热力图）+ 容差调节 + **SSIM / PSNR / 差异像素占比** + EXIF 元数据对比 | 支持基础并排与容差差异图，无卷帘/SSIM/PSNR |
| **AI 辅助（BYOK 隐私优先）** | OpenAI 兼容接口（差异摘要、冲突合并建议）；编译期强制手动触发（`ManualInvocation`）+ 本地密钥脱敏（`redact_secrets`）+ 发送前脱敏预览 | 无内置 AI 能力 |
| **CLI 与报告导出** | 无头导出自包含 HTML（4 套主题）/ Markdown / JSON / Unified Patch + `git-setup` 一键配置 + Beyond Compare 参数兼容 | 支持脚本模式与报告导出 |

### 实测性能基准与测试覆盖（Release 验证）

- **全工作区测试套件**（`RUSTFLAGS="-D warnings" cargo test --workspace`）：**118 passed, 0 failed, 0 warnings**
  - `lc-core` 18 / `lc-diff` 27 / `lc-vfs` 13 / `lc-data` 21 / `lc-ai` 18 / `lc-cli` 10 / `lc-app` 11
- **100,000 行文本 Diff**（`cargo test --release`，200 处分散修改/增删差异块）：
  - Myers **67.9 ms** / Histogram **70.9 ms** / Patience **74.2 ms**
- **10,000 组文件并行目录扫描**（`cargo test --release`，磁盘双侧共 20,000 文件）：
  - 时间戳 + 大小（`TimestampSize`）：**61 ms**
  - 流式 BLAKE3 校验（`BinaryBlake3`）：**538 ms**
- **大文件二进制 Hex 对比**：基于 `memmap2` 按需虚拟切片读取，O(1) 内存占用。

---

## 2. 多 Crate 工作区架构

```text
LovelyCompare/
├── Cargo.toml                                # Workspace 清单与统一依赖管理
├── README.md
├── docs/
│   └── gpui-kit-api.md                       # 经编译验证的 GPUI Kit 1.1 API 速查
├── scripts/
│   ├── register-windows-context-menu.ps1     # Windows 资源管理器右键菜单注册（HKCU，免管理员）
│   └── unregister-windows-context-menu.ps1   # Windows 资源管理器右键菜单卸载
└── crates/
    ├── lc-core/   # 领域模型、VfsUri、4 套主题色板、中英 i18n、%APPDATA% 持久化、语法规则、HTML/MD/JSON/Patch 报告导出
    ├── lc-diff/   # Myers/Patience/Histogram、词/字符行内差异、块移动检测、手动对齐、Tree-sitter AST 语义 Diff、三路合并、多编码/EOL
    ├── lc-vfs/    # VfsProvider & VfsRouter（LocalFS+回收站 / ZipFs / TarFs / 纯 Rust SftpFs / gix GitFs）、并行 BLAKE3 扫描与 Dry-Run 同步引擎
    ├── lc-data/   # Table（CSV/TSV/Excel 多 Sheet+主键+容差）、Structured（JSON/YAML/TOML/XML 树 Diff）、Hex（mmap+Data Inspector）、Image（4 模式+SSIM/PSNR+EXIF）
    ├── lc-ai/     # BYOK OpenAI 兼容客户端（ureq 3 + rustls 纯 Rust TLS）、ManualInvocation 隐私守卫、redact_secrets 本地脱敏与预览
    ├── lc-cli/    # Clap CLI、Beyond Compare / git difftool / git mergetool 兼容解析、无头报告导出、无头三路合并、git-setup
    └── lc-app/    # GPUI Kit 1.1 主桌面应用（lovelycompare 二进制），集成全部 7 大旗舰视图、Dock 布局、Ctrl+K 命令面板与设置弹窗
```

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
| `0` | 对比完全一致 / 三路合并无冲突成功 / `git-setup` 或 `--help` 正常完成 |
| `1` | 对比发现差异 / 无头三路合并存在未解决冲突 |
| `2` | 参数错误、文件缺失、I/O 错误或外部 `git` 命令失败 |

### 4.1 交互式对比与三路合并

```powershell
# 启动主页（Home Launcher）
lovelycompare

# 双路径自动识别最佳对比模式（目录 / 文本 / CSV/Excel / JSON/YAML/TOML/XML / 图片 / Hex / 压缩包）
lovelycompare path\to\left.rs path\to\right.rs
lovelycompare .\dir_old .\dir_new
lovelycompare sales_q1.xlsx sales_q2.xlsx
lovelycompare config_a.json config_b.json
lovelycompare before.png after.png

# 手动指定对比模式（auto | folder | sync | text | table | structured | hex | image）
lovelycompare --mode hex a.dat b.dat
lovelycompare --mode sync .\src_dir .\backup_dir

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
```

### 4.5 无头三路合并（`headless-merge`）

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

- `LOVELYCOMPARE_INITIAL_TAB`：`home` / `folder` / `sync` / `text` / `merge` / `table` / `structured` / `hex` / `image`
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
