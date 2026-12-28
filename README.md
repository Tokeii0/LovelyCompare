<p align="center">
  <img src="assets/lovelycompare-logo-128.png" alt="LovelyCompare Mascot Logo" width="96" height="96" />
</p>

# LovelyCompare

> 基于 **Rust** 与 **GPUI Kit 1.1** 构建的 **13-Crate 旗舰级全模态对比合并与数字取证工作台**——覆盖文本代码、三路合并、文件夹/云存储/压缩包实时同步、表格与大数据（Excel/Parquet/NDJSON/SQL Dump）、结构化数据、十六进制二进制、图像像素，以及 **代码/文档抄袭鉴定、Android APK + Dalvik Smali 反汇编、SQLite 数据库、PE/ELF/Mach-O/IPA/JAR 可执行取证、Office/PDF 修订取证、音频波形与 STFT 频谱热图** 等 **14 大核心与取证会话模式**。
>
> **English Summary:** LovelyCompare is a GPU-accelerated, 100% pure-Rust (zero OpenSSL, zero external CLI deps) **13-crate** cross-platform comparison, 3-way merge, and digital forensics studio built on **GPUI Kit 1.1**. It unifies **14 session modes** across Core (Folder, Sync, Text with 93-language syntax highlighting / `Ctrl+F` Regex Find & Replace / Fold ±3 / Bookmarks & Annotations / Tree-sitter AST / Move Detection, 3-Way Merge, Table & Big Data for CSV/Excel/Parquet/NDJSON/SQL Dump, Structured JSON/YAML/TOML/XML, `memmap2` Hex, Image) and Forensics (Code + Office/PDF Plagiarism, Android APK + **256-opcode Dalvik→Smali Disassembly Diff**, SQLite Schema/Row Diff & SQL Migration Patch, PE/ELF/Mach-O/IPA/JAR Binary Forensics with Shannon Entropy Packing & IOCs, Office DOCX/PPTX/PDF Revisions & Comments, and Audio Waveform + STFT Spectrogram Heatmap), backed by extended VFS (`7z://`, `s3://` AWS SigV4, `webdav://`, `ftp://`, `sftp://`, `git://`, UNC), Real-Time Watch Mode, Git PR `base..head` semantic review, TOML automation scripting, and **100% offline local LLM presets (Ollama & LM Studio)**.

---

## 1. 核心定位与 14 大对比取证能力矩阵

LovelyCompare 采用 **Precision Graphite Studio（工业精工暗色/亮色）** 与 **Warm Paper / Warm Charcoal（护眼暖纸/暖炭）** 4 套经过 WCAG AA 对比度校验的内置视觉主题，原生 GPU 120FPS 渲染，支持中英双语实时切换（`简体中文 / English`），并内置 `Ctrl+K` 命令面板、贝塞尔差异连接带（Bezier Diff Ribbons）、全局差异缩略图（Minimap）以及底部字符级上下叠放放大镜（Line Detail Alignment Strip）。

### 1.1 核心与数据对比（Home 核心区 4×2，共 8 种模式）

| 会话模式 | 核心能力与亮点 |
| --- | --- |
| **文件夹对比（Folder Compare）** | 并行目录扫描 + 时间戳/大小、流式 **BLAKE3**、规则文本三种引擎 + `.gitignore`；支持 **实时文件监听（Watch Mode, `notify`）** 自动刷新；统一接入 `file://`、UNC `\\server\share`、`zip://`、`tar://`、`7z://`、`s3://`、`webdav://`、`ftp://`/`ftps://`、`sftp://`、`git://` |
| **文件夹同步（Folder Sync）** | 镜像 / 双向更新 / 仅新增等多策略同步；**强制 Dry-Run 预览 + 系统回收站默认保护**，零误删风险 |
| **文本对比（Text Compare）** | Myers / Patience / Histogram 三算法 + CJK 感知词/字符级行内差异；**93 种语言语法高亮** + Tree-sitter AST 语义大纲 + 代码块移动检测 + **全局 `Ctrl+F` 正则查找替换**（含 Minimap 命中刻度与单步原子撤销）+ **折叠相同上下文（Fold ±3）** + **行内书签与审阅批注**（支持导出至 HTML/MD） |
| **三路合并（3-Way Merge）** | 自动合并 + 冲突块 `Take Left/Right/Both/Base` + 可编辑 Output 区 + `git mergetool` 兼容 + 无头 `headless-merge` |
| **表格与大数据（Table & Big Data）** | CSV / TSV / Excel（`.xlsx`/`.xls`/`.xlsb`/`.ods` 多 Sheet + 复合主键 + 数值容差）+ **Apache Parquet（含可折叠 Schema 演进对比条）** + **流式 NDJSON / JSONL** + **SQL Dump（`.sql` 多表解析）** |
| **结构化数据（Structured Compare）** | JSON / YAML / TOML / XML 键序无关树形语义对比 + 显式类型变更警示 + Tree / Raw 语法高亮视图一键切换 |
| **十六进制二进制（Hex Compare）** | `memmap2` O(1) 内存零拷贝虚拟滚动 + 窗口重同步（插入/删除对齐）+ 多端序实时 **Data Inspector**（`u8..f64` LE/BE + UTF-8/UTF-16）+ 稀疏补丁编辑/撤销 |
| **图片像素对比（Image Compare）** | PNG / JPEG / WebP / GIF / BMP / TIFF / ICO；4 种视觉模式（并排、卷帘滑块、透明叠加、像素差异热力图）+ 容差调节 + **SSIM / PSNR / 差异像素占比** + EXIF 元数据对比 |

### 1.2 取证与专项分析（Home 取证区 3×2，共 6 种模式）

| 取证模式 | 后端引擎 | 核心纯 Rust 能力（零 OpenSSL / 零外部 CLI 依赖） |
| --- | --- | --- |
| **代码与文档抄袭鉴定（Plagiarism）** | `lc-plagiarism` + `lc-docs` | 支持 **Snippet vs Corpus**、**目录批量 N×M**、**语料库两两 N×N** 三大工作流；覆盖源码、目录、`.zip` 以及 **`.docx`/`.pptx`/`.pdf` 合同标书论文直接解析**；抗变量重命名（`$ID`/`$STR`/`$NUM`）Winnowing + Tree-sitter AST Euler-tour + 非对称包含度 + SHA-256/BLAKE3 证据链 |
| **Android APK + Smali 深度取证** | `lc-apk` | 二进制 AXML `AndroidManifest.xml` 解码（危险权限/导出组件警示）、Multi-DEX (`035..=041`) 类/方法/操作码指纹差异、**完整 256-Opcode Dalvik → Smali 反汇编与方法级并排语法高亮 Diff**（含分支标签与 `switch`/`array` payload）、APK Sig Block v1/v2/v3/v3.1 + X.509 二次打包告警、`resources.arsc`、Native `.so` ABI 与 `zip://` 钻取 |
| **SQLite 数据库对比（SQLite Compare）** | `lc-sqlite` | 严格只读（`SQLITE_OPEN_READ_ONLY` + `PRAGMA query_only = ON`）解析全库表/索引/触发器/视图 DDL、`freelist_count` 取证指标、单/复合主键 → `rowid` → BLAKE3 行哈希对齐、BLOB 预览，并一键生成**防注入事务级 SQL 迁移补丁脚本（`BEGIN TRANSACTION; ... COMMIT;`）** |
| **可执行 / 固件 / IPA / JAR 取证** | `lc-binary` | `goblin` 解析 **Windows PE**（节区 + 香农熵、导入/导出、ASLR/NX/CFG、Authenticode Security Directory + 纯 Rust DER X.509 SHA-256、`RT_VERSION`）、**Linux/Android ELF**（SONAME/`DT_NEEDED`/RPATH/RUNPATH、PIE/NX/RELRO/Canary）、**macOS/iOS Mach-O 与 Universal Fat**、**iOS `.ipa`**（二进制/XML `Info.plist` 隐私权限/ATS + `embedded.mobileprovision` TeamID/Entitlements + 内嵌 Mach-O）、**Java `.jar`/`.war`**（`MANIFEST.MF` + `0xCAFEBABE` JVM 版本 + `WEB-INF/lib/*.jar`）；**香农熵 `>= 7.0` 加壳告警** + ASCII/UTF-16LE **IOC（URL/IP/注册表/路径）** 提取 |
| **办公文档 PDF / Word / PPTX 对比** | `lc-docs` | 纯 Rust 解析 **DOCX**（段落/标题/表格、Word 修订跟踪 `w:ins`/`w:del` 含作者与时间、批注 `comments.xml`）、**PPTX**（按页序解析幻灯片/表格/演讲者备注）、**PDF**（`lopdf` + `Tj`/`TJ` 提取 + `/Info` 属性）；元数据篡改警示 + 词级行内差异 + 一键「送入抄袭鉴定」 |
| **音频波形、频谱与响度对比** | `lc-media` | 纯 Rust `symphonia` 解码 WAV / MP3 / FLAC / OGG / M4A；**双轨同步波形包络画布** + **STFT 频谱差异热图（`rustfft` 256×256 `RenderImage`）** + 频谱相似度 / 波形相关度 / RMS & Peak dB 差值 + 精确 `[start..end]` 差异时间段定位 + ID3 / Vorbis / FLAC / RIFF 标签对比 |

### 1.3 桌面端原生交互与 Windows 分发体验

- **全视图原生系统文件/文件夹浏览按钮**：基于非阻塞 `rfd::AsyncFileDialog`，覆盖所有对比视图的路径选择与报告另存为对话框，绝不阻塞 GPUI 渲染线程。
- **全局窗口文件拖放（Window Drag-and-Drop）**：通过 GPUI `ExternalPaths` 直接向窗口任意区域拖入 1 或 2 个文件/文件夹，自动识别格式（`.apk`/`.db`/`.exe`/`.ipa`/`.jar`/`.docx`/`.pdf`/`.wav`/`.parquet`/图片/文本/目录）并一键开启对应对比标签页。
- **零临时文件剪贴板即时对比（`Ctrl+Shift+V`）**：复制第 1 段文本按 `Ctrl+Shift+V` 捕获至左侧，复制第 2 段再按 `Ctrl+Shift+V` 立即在内存中开启文本对比。
- **内嵌多尺寸 Windows 图标与安装包**：可执行文件内置多分辨率 `assets/lovelycompare.ico`（16–256px），并提供完整的 **Inno Setup 6 安装脚本**（`installer/LovelyCompare.iss`）与自动打包/便携 ZIP 构建脚本（`scripts/build-installer.ps1`）。

---

## 2. 多 Crate 工作区架构（13 Crates）

```text
LovelyCompare/
├── Cargo.toml                                # Workspace 清单与统一依赖管理（13 Crates）
├── README.md
├── assets/
│   ├── lovelycompare.ico                     # 多尺寸原生应用与安装包图标（16–256px）
│   ├── lovelycompare-logo.png                # 高清吉祥物原图（1254×1254 RGBA）
│   └── lovelycompare-logo-128.png            # 内嵌桌面 UI 吉祥物图标（128×128 RGBA）
├── docs/
│   └── gpui-kit-api.md                       # 经编译验证的 GPUI Kit 1.1 API 速查
├── installer/
│   └── LovelyCompare.iss                     # Windows Inno Setup 6 安装包脚本（PATH / 右键菜单 / 快捷方式 / 干净卸载）
├── scripts/
│   ├── build-installer.ps1                   # 一键构建 Inno Setup 安装包或便携 ZIP + SHA-256 校验清单
│   ├── register-windows-context-menu.ps1     # Windows 资源管理器右键菜单注册（HKCU，免管理员）
│   └── unregister-windows-context-menu.ps1   # Windows 资源管理器右键菜单卸载
└── crates/
    ├── lc-core/       # 14 种 SessionKind、扩展 VfsUri、4 主题与 12 角色 SyntaxPalette、中英 i18n、持久化、报告模型
    ├── lc-diff/       # Myers/Patience/Histogram、词/字符行内差异、块移动、手动对齐、Tree-sitter AST、93 语言通用语法引擎、三路合并
    ├── lc-vfs/        # 统一 VFS（Local/UNC/ZIP/TAR/7z/S3 SigV4/WebDAV/FTP/SFTP/Git）、BLAKE3 扫描与同步、Watch 实时监听、Git PR 范围审阅
    ├── lc-data/       # 表格与大数据（CSV/Excel/Parquet/NDJSON/SQL Dump）、结构化（JSON/YAML/TOML/XML）、mmap Hex、4 模式 Image
    ├── lc-ai/         # BYOK 云端 + 100% 离线本地预设（Ollama / LM Studio）、localhost 严格守卫、本地模型自动发现、ManualInvocation 与脱敏
    ├── lc-plagiarism/ # 源码 + Office/PDF（.docx/.pptx/.pdf）抄袭取证引擎：Winnowing + AST + 非对称包含度 + SHA-256/BLAKE3 报告
    ├── lc-apk/        # 纯 Rust Android APK 取证：二进制 AXML、Multi-DEX + 256-Opcode Dalvik→Smali 反汇编 Diff、v1/v2/v3 X.509、.so ABI
    ├── lc-sqlite/     # 纯 Rust SQLite 只读取证：全库 Schema/DDL 差异、PK/rowid/RowHash 行差异、事务级防注入 SQL 迁移补丁
    ├── lc-binary/     # 纯 Rust PE/ELF/Mach-O/IPA/JAR/WAR 取证：节区香农熵加壳告警、Authenticode/ELF 缓解、Info.plist/mobileprovision、IOCs
    ├── lc-docs/       # 纯 Rust 办公文档与 PDF 取证：DOCX 修订/批注/表格、PPTX 幻灯片/备注、PDF 文本与元数据、抄袭文本桥接
    ├── lc-media/      # 纯 Rust 音频取证：WAV/MP3/FLAC/OGG 解码、同步波形包络、STFT 频谱差异热图、响度/差异段定位与标签对比
    ├── lc-cli/        # 全功能 Clap CLI：14 模式启动、Beyond Compare/Git 兼容、全格式无头 report、plagiarism、watch、script TOML 流水线
    └── lc-app/        # GPUI Kit 1.1 旗舰桌面端（lovelycompare.exe）：14 张主页卡片、全量旗舰对比/取证视图、拖放、剪贴板快比与双 Dock
```

| Crate | 核心职责 | 关键纯 Rust 技术栈与亮点 |
| --- | --- | --- |
| `lc-core` | 领域模型、主题、i18n 与 URI 契约 | 14 种 `SessionKind`（含自动格式嗅探）、扩展 `VfsScheme`（`7z`/`s3`/`webdav`/`ftp`/`sftp`/`git`）、4 套 WCAG AA 主题 + 12 角色 `SyntaxPalette` |
| `lc-diff` | 文本 Diff、三路合并与 93 语言高亮 | Myers/Patience/Histogram、Tree-sitter AST、块移动检测、`syntect` 65 语法 + 26 有状态扩展词法器 = 93 语言条目 |
| `lc-vfs` | 统一 VFS、同步、监听与 Git 审阅 | `file://`/UNC、`zip://`、`tar://`、`7z://`（`sevenz-rust2`）、`s3://`（纯 Rust AWS SigV4）、`webdav://`、`ftp://`（`suppaftp`+`rustls`）、`sftp://`、`git://`、`notify` Watch、Git `base..head` 5 类语义审阅 |
| `lc-data` | 表格/大数据、结构化、Hex 与图像 | Excel/CSV、**Apache Parquet** Schema 演进与行对比、流式 **NDJSON/JSONL**、**SQL Dump**、JSON/YAML/TOML/XML、`memmap2` Hex、SSIM/PSNR/EXIF 图像 |
| `lc-ai` | 隐私优先 BYOK 与本地离线 LLM | OpenAI 兼容云端 + **Ollama（`127.0.0.1:11434/v1`）** + **LM Studio（`127.0.0.1:1234/v1`）**；零 API Key 离线模式、严苛 localhost 守卫、`/api/tags` & `/v1/models` 模型发现、`ManualInvocation` 与 `redact_secrets` |
| `lc-plagiarism` | 代码与办公文档抄袭取证引擎 | 抗重命名规范分词 + Winnowing + AST Euler-tour + 非对称包含度；无缝摄取 `.docx`/`.pptx`/`.pdf` 与目录/ZIP，输出双哈希取证报告 |
| `lc-apk` | Android APK + Smali 深度取证 | 二进制 AXML、Multi-DEX (`035..=041`)、**全量 256-Opcode Dalvik→Smali 反汇编**、APK Sig Block v1/v2/v3/v3.1 + X.509、`resources.arsc`、Native `.so` ABI |
| `lc-sqlite` | SQLite 数据库结构与数据取证 | 只读模式、`sqlite_master` 全对象对比、PK/复合主键/`rowid`/BLAKE3 行对齐、`freelist_count`、事务级防注入 SQL 迁移补丁导出 |
| `lc-binary` | PE / ELF / Mach-O / IPA / JAR 取证 | `goblin` + `plist` + `zip`；香农熵 `>= 7.0` 加壳告警、PE Authenticode DER X.509 & `RT_VERSION`、ELF PIE/NX/RELRO/Canary、IPA `Info.plist`/`mobileprovision`、JAR `0xCAFEBABE`、ASCII/UTF-16LE IOCs |
| `lc-docs` | PDF / Word / PowerPoint 取证对比 | `lopdf` + `roxmltree` + `zip`；DOCX `w:ins`/`w:del` 修订与批注、PPTX 幻灯片与演讲备注、PDF 文本与元数据篡改检测、直通 `lc-plagiarism` |
| `lc-media` | 音频波形、频谱与响度取证 | `symphonia` + `rustfft`；512-bin 同步波形包络、256×256 STFT 频谱差异热图、RMS/Peak dB、差异时间段定位、ID3/Vorbis/FLAC/RIFF 标签 Diff |
| `lc-cli` | 桌面入口调度与无头自动化 CLI | `sqlite`/`binary`/`doc`/`audio`/`apk`/`merge`/`git-diff`/`git-setup`/`report`（全格式含 `--format sql`）/`plagiarism`/`headless-merge`/`watch`/`script` |
| `lc-app` | GPUI Kit 1.1 原生 GPU 桌面工作台 | 14 张主页卡片（Core 4×2 + Forensics 3×2）、全量原生视图、非阻塞文件选择器、拖放、剪贴板快比、Watch 开关、Git Range 与离线 AI 设置 |

---

## 3. 扩展虚拟文件系统（VFS）与自动化能力

### 3.1 统一 `VfsUri` 协议支持

| 协议 / URI 示例 | 能力说明 |
| --- | --- |
| `file:///E:/project` / `\\server\share\dir` | 本地磁盘与 Windows UNC 网络共享，默认经系统回收站安全删除 |
| `zip://E:/archive.zip!/src/main.rs` | 透明浏览、读取并支持原子安全写回重打包 |
| `tar://E:/release.tar.gz!/etc/app.conf` | 只读透明浏览 `.tar` / `.tar.gz` / `.tgz` |
| `7z://E:/backup.7z!/docs/spec.txt` | 纯 Rust `sevenz-rust2` 只读透明浏览（支持固实与非固实 `.7z` 归档） |
| `s3://my-bucket/releases/?endpoint=https://oss-cn-hangzhou.aliyuncs.com` | 纯 Rust **AWS Signature Version 4** 对象存储（兼容 AWS S3 / 阿里云 OSS / MinIO / Cloudflare R2），支持列举/读取/上传/删除/重命名 |
| `webdav://user@host/dav/path` / `davs://...` | 纯 Rust WebDAV（`ureq` + `rustls`），支持 `PROPFIND`/`GET`/`PUT`/`MKCOL`/`DELETE`/`MOVE` |
| `ftp://host/pub` / `ftps://host/secure` | 纯 Rust `suppaftp` + `rustls` 透明读写与目录同步 |
| `sftp://user@host/var/www` | 纯 Rust `russh` + `russh-sftp`（支持 `~/.ssh/config` 与密钥/代理鉴权） |
| `git://E:/repo?rev=main&path=crates/lc-core` | 原生 `gix` 读取任意分支 / Commit / Tag / `INDEX` / `WORKTREE` |

### 3.2 实时监控、Git PR 范围审阅与 TOML 自动化脚本

- **实时文件监听（Watch Mode）**：基于 `notify` + 可配置防抖（默认 300ms），在桌面 `FolderView` 工具栏一键开关，或在终端通过 `lovelycompare watch` 持续输出变更树并可自动刷新 HTML 报告。
- **Git 提交范围语义审阅（`base..head`）**：遍历 `base..head` 区间提交，将每个变更文件自动归类为 5 种语义类型：`Added`、`Removed`、`FormattingOnly`（纯空白/格式变更）、`Moved`（重命名/搬移）、`LogicModified`（实质逻辑修改）；在桌面左侧 Dock Git 面板中点击任意文件即可直接打开 `git://` 对比标签页。
- **声明式 TOML 自动化流水线（`lovelycompare script task.toml`）**：支持在单份配置文件中串联多个 `[[step]]` 步骤（`kind = "report" | "sync" | "plagiarism" | "sqlite_patch"`，同步步骤默认遵守 Dry-Run 与回收站安全策略），便于 CI/CD 与定时取证审计。

```toml
# 示例：audit_pipeline.toml
[[step]]
name = "Generate SQLite Migration Patch"
kind = "sqlite_patch"
left = "backups/prod_v1.db"
right = "backups/prod_v2.db"
output = "out/migration.sql"

[[step]]
name = "Binary Forensic Audit"
kind = "report"
mode = "binary"
left = "releases/v1/agent.exe"
right = "releases/v2/agent.exe"
format = "html"
output = "out/binary_audit.html"

[[step]]
name = "Safe Dry-Run Folder Sync"
kind = "sync"
left = "build/staging"
right = "build/deploy"
dry_run = true
```

---

## 4. 构建、打包、测试与运行

### 环境要求

- Rust 工具链（`edition = "2024"`，已在 Windows MSVC Rust `1.100.0` 编译验证）
- 零 OpenSSL 原生依赖（全部网络、SFTP、FTPS、WebDAV、S3、APK/PE 签名解析均由纯 Rust 实现）

### 构建与测试命令（Windows PowerShell / 跨平台）

```powershell
# 1. 类型检查整个 13-Crate 工作区（默认 gpui-pre 后端）
cargo check --workspace

# 2. 切换至可选 gpui-fast 后端检查或构建
cargo check -p lc-app --no-default-features --features gpui-fast
cargo build --release -p lc-app --no-default-features --features gpui-fast

# 3. 运行全工作区自动化测试套件（零警告严格模式）
$env:RUSTFLAGS="-D warnings"; cargo test --workspace

# 4. 生成 Release 正式版二进制（自动嵌入 assets\lovelycompare.ico）：target\release\lovelycompare.exe
cargo build --release -p lc-app

# 5. 构建 Windows Inno Setup 6 安装包（未安装 ISCC.exe 时自动降级生成便携 ZIP + .sha256）
.\scripts\build-installer.ps1
.\scripts\build-installer.ps1 -BuildRelease -Version 0.1.0
.\scripts\build-installer.ps1 -PortableOnly
```

### 核心引擎实测性能参考

- **100,000 行文本 Diff**（`--release`，200 处分散变更）：Myers **67.9 ms** / Histogram **70.9 ms** / Patience **74.2 ms**
- **10,000 行代码语法高亮**（Debug）：有状态扩展词法器（Rust）**~15 ms** / `syntect`（JSON）**~440 ms**
- **10,000 组文件并行目录扫描**（`--release`，双侧共 20,000 文件）：时间戳+大小 **61 ms** / 流式 BLAKE3 **538 ms**
- **大文件二进制 Hex 对比**：基于 `memmap2` 按需虚拟切片读取，O(1) 内存占用

---

## 5. 完整 CLI 使用指南

`lovelycompare` 在初始化桌面窗口之前优先经过 `lc-cli` 调度：无头子命令直接执行并返回标准退出码，交互式命令则自动打开对应桌面视图。

### 退出码约定

| 退出码 | 含义 |
| --- | --- |
| `0` | 对比完全一致 / 查重无命中 / 三路合并无冲突成功 / 脚本或 `git-setup` 正常完成 |
| `1` | 对比发现差异（含 APK 二次打包或可执行加壳告警）/ 查重命中达到阈值 / 无头三路合并存在冲突 |
| `2` | 参数错误、文件缺失、I/O 错误或外部命令失败 |

### 5.1 交互式对比与专项取证子命令

```powershell
# 启动主页（Home Launcher，14 张会话卡片：Core 4×2 + Forensics 3×2）
lovelycompare

# 双路径自动嗅探最佳对比模式（目录 / 文本 / CSV/Excel/Parquet/NDJSON/SQL / JSON/YAML/TOML/XML / 图片 / Hex / APK / SQLite / PE/ELF/Mach-O/IPA/JAR / PDF/DOCX/PPTX / Audio）
lovelycompare path\to\left.rs path\to\right.rs
lovelycompare .\dir_old .\dir_new
lovelycompare data_v1.parquet data_v2.parquet
lovelycompare app_v1.db app_v2.db
lovelycompare agent_v1.exe agent_v2.exe
lovelycompare contract_v1.docx contract_v2.docx
lovelycompare mix_v1.wav mix_v2.wav

# 专用取证交互式子命令
lovelycompare apk release_v1.apk release_v2.apk --left-title "Official 1.0" --right-title "Repack 1.1"
lovelycompare sqlite prod_v1.db prod_v2.db
lovelycompare binary libfoo_v1.so libfoo_v2.so
lovelycompare doc proposal_v1.pdf proposal_v2.pdf
lovelycompare audio master_v1.flac master_v2.flac

# 显式指定对比模式（auto | folder | sync | text | table | structured | hex | image | plagiarism | apk | sqlite | binary | doc | audio）
lovelycompare --mode hex a.dat b.dat
lovelycompare --mode sync .\src_dir .\backup_dir

# 交互式三路合并
lovelycompare merge left.rs right.rs base.rs merged.rs
lovelycompare merge -l ours.rs -r theirs.rs -b ancestor.rs -o output.rs
```

### 5.2 Beyond Compare / `git difftool` / `git mergetool` 兼容与 Git 配置

原生兼容 Beyond Compare 单短横与斜杠参数（`-title1..4`、`-ro`/`-lro`/`-rro`、`-mergeoutput=<path>`、`-solo`、`-expandall`、`-nosplash`），并保证 POSIX 路径（如 `/tmp/a.rs`）不被误判为开关：

```powershell
lovelycompare -solo -title1="Ours" -title2="Theirs" -ro left.rs right.rs
lovelycompare git-diff E:\MyRepo HEAD~1 WORKTREE --path crates/lc-binary
lovelycompare git-setup --global --apply
```

### 5.3 全格式无头报告导出（`report`）

支持全部文本、目录、表格/大数据、结构化与五大专项取证引擎，支持 `--format html|md|json|patch|sql` 与 `--theme precision-dark|precision-light|warm-paper|warm-charcoal`、`--locale zh|en`：

```powershell
# 文本 / 目录 / 表格（CSV/Excel/Parquet/NDJSON/SQL Dump） / 结构化
lovelycompare report old.rs new.rs --format html --theme warm-paper --algo patience --output diff.html
lovelycompare report old.rs new.rs --format patch --output changes.patch
lovelycompare report .\v1 .\v2 --mode folder --format html --output folder_diff.html
lovelycompare report a.parquet b.parquet --mode table --format md

# 五大数字取证无头报告（支持 --mode auto 自动嗅探或显式指定）
lovelycompare report app_v1.apk app_v2.apk --mode apk --format html --locale zh --output apk_audit.html
lovelycompare report prod_v1.db prod_v2.db --mode sqlite --format sql --output migration.sql
lovelycompare report prod_v1.db prod_v2.db --mode sqlite --format html --output sqlite_diff.html
lovelycompare report agent_v1.exe agent_v2.exe --mode binary --format html --output binary_forensics.html
lovelycompare report bid_v1.docx bid_v2.docx --mode doc --format md --output doc_diff.md
lovelycompare report clip_v1.wav clip_v2.wav --mode audio --format json --output audio_diff.json
```

### 5.4 抄袭鉴定（`plagiarism`）、实时监控（`watch`）、脚本流水线（`script`）与无头合并

```powershell
# 代码与办公文档（.docx/.pptx/.pdf）抄袭鉴定
lovelycompare plagiarism --snippet suspect.rs --target .\corpus .\archive.zip --threshold 0.30 --format html --output snippet.html
lovelycompare plagiarism .\contracts_left .\contracts_right --threshold 0.35 --format md --output docs_plagiarism.md
lovelycompare plagiarism --peer .\submissions_dir --threshold 0.40 --format csv --output peer_matrix.csv

# 实时目录监控（支持防抖毫秒数、比对模式、自动刷新 HTML 报告与最大事件数）
lovelycompare watch .\src_left .\src_right --debounce-ms 300 --mode blake3 --export-html .\live_diff.html
lovelycompare watch .\src_left .\src_right --max-events 1

# 声明式 TOML 自动化任务流水线
lovelycompare script .\audit_pipeline.toml

# 无头三路合并
lovelycompare headless-merge left.rs right.rs base.rs merged.rs --auto-only --algo histogram
```

---

## 6. Windows 资源管理器右键集成与安装包

- **Inno Setup 6 安装程序**：运行 `.\scripts\build-installer.ps1` 后生成 `dist\LovelyCompare-Setup-<ver>-x64.exe`（含安装向导选项：添加至用户 `PATH`、注册资源管理器右键对比菜单、桌面快捷方式、卸载时自动清理 `PATH` 与右键注册表项）；若未安装 `ISCC.exe` 则自动生成便携版 `dist\LovelyCompare-Portable-<ver>-x64.zip` 与 `.sha256` 校验文件。
- **独立 HKCU 右键菜单脚本（免管理员）**：

```powershell
.\scripts\register-windows-context-menu.ps1
.\scripts\register-windows-context-menu.ps1 -ExePath "D:\Tools\LovelyCompare\lovelycompare.exe" -WhatIf
.\scripts\unregister-windows-context-menu.ps1
```

---

## 7. 持久化配置、100% 离线本地 AI 预设与快捷键

### 7.1 本地配置目录与启动环境变量

配置文件位于系统标准配置目录（Windows `%APPDATA%\LovelyCompare\`、macOS `~/Library/Application Support/LovelyCompare/`、Linux `$XDG_CONFIG_HOME/LovelyCompare/`）：`config.json`、`sessions.json`、`rules.json`、`history.json`。

支持通过环境变量临时覆盖首屏标签页、主题与语言：

- `LOVELYCOMPARE_INITIAL_TAB`：`home` / `folder` / `sync` / `text` / `merge` / `table` / `structured` / `hex` / `image` / `plagiarism` / `apk` / `sqlite` / `binary` / `doc` / `audio`
- `LOVELYCOMPARE_INITIAL_THEME`：`precision-dark` / `precision-light` / `warm-paper` / `warm-charcoal`
- `LOVELYCOMPARE_INITIAL_LOCALE`：`zh-cn`（`zh`） / `en-us`（`en`）

### 7.2 隐私优先 BYOK 与 100% 离线本地大模型预设（`lc-ai`）

在偏好设置（`Ctrl+,` → `AI BYOK`）中提供三大一键预设：

1. **OpenAI 兼容云端 API**：支持自定义 `base_url`、模型名与超时时间；密钥解析顺序为 `config.json` → `LOVELYCOMPARE_AI_KEY` → `OPENAI_API_KEY`。
2. **Ollama 本地离线预设（`http://127.0.0.1:11434/v1`）**：**无需 API Key**，支持一键点击「刷新本地模型」自动查询 `/api/tags` 获取本机已安装模型列表。
3. **LM Studio 本地离线预设（`http://127.0.0.1:1234/v1`）**：**无需 API Key**，支持一键查询 OpenAI 兼容 `/v1/models` 发现本地加载模型。

安全与零泄漏保障：
- **严格本机回环守卫**：离线模式启用时，发送前强制校验目标地址必须严格为 `127.0.0.1` / `localhost` / `[::1]`（拦截 `@` userinfo 或后缀域名伪造），彻底杜绝数据意外外发至云端。
- **编译期防后台上传（`ManualInvocation`）**：所有推理请求必须由用户显式点击按钮触发。
- **本地密钥脱敏（`redact_secrets`）**：外发前自动遮蔽 API Key、Bearer/Basic 凭据、JWT、PEM 私钥、URL 密码等敏感字段，并支持零网络「预览脱敏请求体」。

### 7.3 快捷键速查

| 快捷键 | 功能 |
| --- | --- |
| `Ctrl+K` | 打开 / 聚焦浮动命令面板（模糊搜索 14 种会话、主题、Git、AI 与操作） |
| `Ctrl+F` | 打开 / 聚焦文本对比全局正则查找与替换栏 |
| `Ctrl+Shift+V` | 零临时文件剪贴板快速对比（第 1 次捕获左侧，第 2 次立即对比） |
| `Ctrl+B` | 折叠 / 展开左侧 Dock（已保存会话 / Git 快捷对比与范围审阅 / AST 大纲） |
| `Ctrl+J` | 折叠 / 展开底部 Dock（AI 辅助解析 / 当前行字符放大镜 / 操作日志） |
| `Ctrl+,` | 打开偏好设置弹窗（主题、规则、AI 云端/Ollama/LM Studio 预设、SFTP） |
| `Alt+L` | 实时切换界面语言（简体中文 ↔ English） |
| `Ctrl+N` / `Ctrl+Shift+F` | 新建文本对比 / 新建文件夹对比标签页 |
| `Ctrl+W` / `Ctrl+Tab` / `Ctrl+Shift+Tab` | 关闭 / 切换标签页 |
| `Alt+↑` / `Alt+↓` | 跳转上一处 / 下一处差异块或合并冲突 |
| `Ctrl+S` / `Ctrl+Z` / `Ctrl+Y` | 保存 / 撤销 / 重做（文本、表格与 Hex 编辑） |
| `Esc` / `Ctrl+Q` | 关闭浮层弹窗 / 退出 LovelyCompare |

---

## License

Dual-licensed under `MIT OR Apache-2.0`.
