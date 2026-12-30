<div align="center">
  <img src="assets/lovelycompare-logo-128.png" alt="LovelyCompare Logo" width="112" height="112" />
  <h1>LovelyCompare</h1>
  <p><strong>GPU 加速的纯 Rust 全模态文件、代码、归档与数字取证对比合并工作台</strong></p>
  <p>
    <strong>简体中文</strong> · <a href="README_EN.md">English</a>
  </p>
  <p>
    <img src="https://img.shields.io/badge/Rust-2024%20Edition-f74c00?style=flat-square&logo=rust&logoColor=white" alt="Rust 2024" />
    <img src="https://img.shields.io/badge/UI-GPUI%20Kit%201.1-2563eb?style=flat-square" alt="GPUI Kit 1.1" />
    <img src="https://img.shields.io/badge/Workspace-13%20Crates-0f766e?style=flat-square" alt="13 Crates" />
    <img src="https://img.shields.io/badge/Tests-327%2B%20Passing-16a34a?style=flat-square" alt="327+ Tests" />
    <img src="https://img.shields.io/badge/Binary-~44%20MB%20Single%20Exe-4f46e5?style=flat-square" alt="~44 MB Single Exe" />
    <img src="https://img.shields.io/badge/Crypto-Zero%20OpenSSL-059669?style=flat-square" alt="Zero OpenSSL" />
    <img src="https://img.shields.io/badge/License-MIT%20%2F%20Apache--2.0-64748b?style=flat-square" alt="MIT / Apache-2.0" />
  </p>
</div>

---

**LovelyCompare** 是一款基于 **Rust 2024** 与 **GPUI Kit 1.1** 从零打造的原生 GPU 桌面对比、三路合并与数字取证工作台。它将 **Beyond Compare 级的日常文件/代码/目录/表格/Hex/图像比对体验** 与 **深度数字取证分析引擎**（代码与办公文档抄袭鉴定、Android APK / 脱壳 DEX + 256-Opcode Smali 反汇编、SQLite 只读结构与行级迁移补丁、PE/ELF/Mach-O/IPA/JAR 二进制加壳与 IOC、Office/PDF 修订跟踪、音频波形与 STFT 频谱热图）统一进一个 **~44 MB 零外部依赖单一可执行文件** 中，并同时提供完整无头 CLI 与 CI/CD 报告导出。

---

## 界面实拍画廊（Visual Showcase）

<table>
  <tr>
    <td width="50%" align="center">
      <img src="docs/screenshots/01-home-light.png" alt="14-Mode Home Launcher" width="100%" /><br />
      <sub><strong>主页工作台（Precision Light）</strong>：Core 4×2 + Forensics 3×2 共 14 大会话入口与全局拖放</sub>
    </td>
    <td width="50%" align="center">
      <img src="docs/screenshots/02-text-diff-dark.png" alt="Text Diff Dark" width="100%" /><br />
      <sub><strong>文本与代码对比（Precision Dark）</strong>：93 语言高亮、贝塞尔连接带、AST 语义降噪与底部字符放大镜</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <img src="docs/screenshots/03-merge-dark.png" alt="3-Way Merge Dark" width="100%" /><br />
      <sub><strong>三路合并（Precision Dark）</strong>：虚拟化 Left / Base / Right 三栏视图、20px 差异滚动条与实时可编辑输出区</sub>
    </td>
    <td width="50%" align="center">
      <img src="docs/screenshots/04-hex-light.png" alt="Hex Compare Light" width="100%" /><br />
      <sub><strong>十六进制对比（Precision Light）</strong>：<code>memmap2</code> O(1) 零拷贝大文件视图与多端序实时 Data Inspector</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <img src="docs/screenshots/05-image-light.png" alt="Image Compare Light" width="100%" /><br />
      <sub><strong>图片像素对比（Precision Light）</strong>：直通 BGRA 渲染、并排/卷帘/叠加/热力图四模式、SSIM/PSNR 与 EXIF 对比</sub>
    </td>
    <td width="50%" align="center">
      <img src="docs/screenshots/06-binary-light.png" alt="Binary Forensics Light" width="100%" /><br />
      <sub><strong>二进制取证（Precision Light）</strong>：PE / ELF / Mach-O / IPA / JAR 节区香农熵（<code>≥ 7.0</code> 加壳告警）与 IOC</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <img src="docs/screenshots/07-apk-smali-dark.png" alt="APK and Smali Disassembly Diff Dark" width="100%" /><br />
      <sub><strong>Android APK + Smali 反汇编（Precision Dark）</strong>：Multi-DEX 类/方法指纹差异与 256-Opcode 并排 Smali Diff</sub>
    </td>
    <td width="50%" align="center">
      <img src="docs/screenshots/08-plagiarism-dark.png" alt="Plagiarism Forensics Dark" width="100%" /><br />
      <sub><strong>代码与文档抄袭鉴定（Precision Dark）</strong>：抗重命名 Winnowing + Tree-sitter AST + 高亮片段定位与双哈希证据链</sub>
    </td>
  </tr>
</table>

---

## 为什么选择 LovelyCompare？

- **120fps 原生 GPU 渲染与极致轻量化**：基于 **GPUI Kit 1.1** + **`mimalloc`** 全局内存分配器；全量 LTO Release 单一可执行文件仅 **44.16 MB（42.11 MiB）**，Windows 原生无黑框 GUI 子系统（`IMAGE_SUBSYSTEM_WINDOWS_GUI`），零 Electron、零 JVM、零 OpenSSL、零外部 CLI 依赖。
- **20px Beyond Compare 风格双轨差异全景滚动条**：所有虚拟化视图标配 **20px 宽双轨差异全景条**——**左红（仅左侧） / 右绿（仅右侧） / 通栏橙（两侧修改） / 警告刻度（加壳/冲突）**，悬停放大、点击秒跳，万行视图差异分布一目了然。
- **14 大核心与数字取证会话模式**：一站覆盖目录同步、代码三路合并、大数据表格（Excel / Parquet / NDJSON / SQL Dump）、结构化树、Hex、图像，以及抄袭鉴定、Android APK / 脱壳 DEX、SQLite、可执行/固件/IPA/JAR、Office/PDF 修订与音频 STFT 频谱。
- **通用纯 Rust 压缩包与 Docker/OCI 容器透明穿透**：原生直接浏览、对比与查重 `.tar` / `.tar.gz` / `.tar.bz2` / `.tar.xz` / `.tar.zst` / `.zip` / `.7z` / `.rar` 及单文件 `.gz` / `.bz2` / `.xz` / `.zst`；自动识别 Docker/OCI 镜像并合成虚拟 `_oci_rootfs/` 文件系统；内置 **GBK / GB18030 ZIP 中文文件名自动解码**，告别乱码。
- **93 语言语法高亮 + Tree-sitter AST**：Myers / Patience / Histogram 三算法 + CJK 感知词/字符级行内差异 + 93 种编程语言高亮 + AST 语义大纲 + 块移动检测 + 全局 `Ctrl+F` 正则查找替换 + `Fold ±3` 相同上下文折叠 + 行内书签与审阅批注。
- **强制 Dry-Run 与系统回收站防误删**：文件夹同步强制先预览差异与变更计划，删除操作默认送入系统回收站，支持流式复制与 ZIP 批量单次原子重打包。
- **100% 离线本地大模型预设（Ollama & LM Studio）**：隐私优先 BYOK 架构，支持零 API Key 连接本机 Ollama / LM Studio，开启离线模式时严格校验回环地址（仅允许 `127.0.0.1` / `localhost` / `[::1]`），编译期 `ManualInvocation` 杜绝后台偷偷上传，发送前自动脱敏密钥、JWT 与私钥。

---

## 14 大对比与取证会话模式

### 核心与数据对比（Home 核心区 4×2，共 8 种模式）

| 会话模式 | 核心能力与亮点 |
| --- | --- |
| **文件夹对比（Folder Compare）** | 并行目录扫描 + 时间戳/大小、流式 **BLAKE3**、规则文本三种引擎 + `.gitignore`；**实时文件监听（Watch Mode, `notify`）**；统一穿透本地、UNC、全格式归档/OCI、S3、WebDAV、FTP/FTPS、SFTP 与 Git |
| **文件夹同步（Folder Sync）** | 镜像 / 双向更新 / 仅新增多策略同步；**强制 Dry-Run 预览 + 系统回收站默认保护**；ZIP 目标支持批量原子重打包 |
| **文本对比（Text Compare）** | Myers / Patience / Histogram + CJK 感知行内差异；**93 语言语法高亮** + Tree-sitter AST + 块移动检测 + **`Ctrl+F` 正则查找替换**（含单步原子撤销）+ **折叠上下文（Fold ±3）** + 贝塞尔差异连接带 + 字符放大镜 + 行内书签批注 |
| **三路合并（3-Way Merge）** | 虚拟化三栏自动合并 + 冲突块 `Take Left / Right / Both / Base` + 实时可编辑 Output 区 + 原生兼容 `git mergetool` 与无头 `headless-merge` |
| **表格与大数据（Table & Big Data）** | CSV / TSV / Excel（`.xlsx`/`.xls`/`.xlsb`/`.ods` 多 Sheet + 复合主键 + 数值容差）+ **Apache Parquet（含 Schema 演进对比）** + **流式 NDJSON / JSONL** + **SQL Dump（`.sql` 多表解析与主键自动对齐）** |
| **结构化数据（Structured Compare）** | JSON / YAML / TOML / XML 键序无关树形语义对比 + 显式类型变更警示 + Tree / Raw 语法高亮一键切换 |
| **十六进制二进制（Hex Compare）** | `memmap2` O(1) 零拷贝虚拟滚动 + 窗口重同步（插入/删除对齐）+ 实时多端序 **Data Inspector**（`u8..f64` LE/BE + UTF-8/UTF-16）+ 稀疏字节补丁编辑/撤销 |
| **图片像素对比（Image Compare）** | PNG / JPEG / WebP / GIF / BMP / TIFF / ICO；零 PNG 往返直通 BGRA 渲染；并排 / 卷帘滑块 / 透明叠加 / 像素差异热力图四模式 + **SSIM / PSNR / 差异像素占比** + EXIF 元数据对比 |

### 取证与专项分析（Home 取证区 3×2，共 6 种模式）

| 取证模式 | 后端引擎 | 核心纯 Rust 能力（零 OpenSSL / 零外部 CLI） |
| --- | --- | --- |
| **代码与文档抄袭鉴定（Plagiarism）** | `lc-plagiarism` + `lc-docs` | 支持 **Snippet vs Corpus**、**目录/压缩包批量 N×M**、**语料库两两 N×N** 三大工作流；原生直扫源码、目录、`.zip`/`.tar.*`/`.7z`/`.rar`/Docker OCI 与 **`.docx`/`.pptx`/`.pdf`**；抗变量重命名（`$ID`/`$STR`/`$NUM`）Winnowing + AST Euler-tour + 非对称包含度 + SHA-256/BLAKE3 证据链 |
| **Android APK + Smali 深度取证** | `lc-apk` | 支持完整 `.apk`、独立 `classes.dex`、脱壳 DEX `.zip` 及解包目录；二进制 AXML `AndroidManifest.xml` 解码（危险权限/导出组件警示）、Multi-DEX (`035..=041`) 常量池漂移免疫指纹、**全量 256-Opcode Dalvik → Smali 惰性按需反汇编与并排语法高亮 Diff**、APK Sig Block v1/v2/v3/v3.1 + X.509 二次打包告警、`resources.arsc`、Native `.so` ABI |
| **SQLite 数据库对比（SQLite Compare）** | `lc-sqlite` | 严格只读（`SQLITE_OPEN_READ_ONLY` + `PRAGMA query_only = ON`）解析全库表/索引/触发器/视图 DDL、`freelist_count` 取证指标、单/复合主键 → `rowid` → BLAKE3 行哈希对齐、BLOB 预览，并一键生成**防注入事务级 SQL 迁移补丁脚本（`BEGIN TRANSACTION; ... COMMIT;`）** |
| **可执行 / 固件 / IPA / JAR 取证** | `lc-binary` | `goblin` 解析 **Windows PE**（节区 + 香农熵、导入/导出、ASLR/NX/CFG、Authenticode DER X.509 SHA-256、`RT_VERSION`）、**Linux/Android ELF**（SONAME/`DT_NEEDED`/RPATH/PIE/NX/RELRO/Canary）、**macOS/iOS Mach-O 与 Fat**、**iOS `.ipa`**（`Info.plist` 隐私权限/ATS + `embedded.mobileprovision` + 内嵌 Mach-O）、**Java `.jar`/`.war`**（`MANIFEST.MF` + `0xCAFEBABE` JVM 版本 + `BOOT-INF`/`WEB-INF` 依赖库）；**香农熵 `≥ 7.0` 加壳告警** + ASCII/UTF-16LE **IOC（URL/IP/注册表/路径）** |
| **办公文档 PDF / Word / PPTX 对比** | `lc-docs` | 纯 Rust 解析 **DOCX**（段落/标题/表格、Word 修订跟踪 `w:ins`/`w:del` 含作者与时间、批注 `comments.xml`）、**PPTX**（分页幻灯片/表格/演讲者备注）、**PDF**（`lopdf` 文本提取 + `/Info` 属性）；元数据篡改警示 + 词级行内差异 + 一键送入抄袭鉴定 |
| **音频波形、频谱与响度对比** | `lc-media` | 纯 Rust `symphonia` 解码 WAV / MP3 / FLAC / OGG / M4A；**双轨同步波形包络画布** + **STFT 频谱差异热图（`rustfft` 256×256 直通 BGRA）** + 频谱相似度 / 波形相关度 / RMS & Peak dB 差值 + 精确 `[start..end]` 差异时间段定位 + ID3 / Vorbis / FLAC / RIFF 标签对比 |

---

## 通用虚拟文件系统（Universal VFS）协议支持

全部协议均由 **纯 Rust** 实现，统一采用 `VfsUri` 抽象，可在文件夹对比、同步、文本对比、Hex 对比与抄袭鉴定中透明混用（如直接对比本地目录与 `tar://`、`s3://` 或 `git://` 分支）：

| 协议 / URI 示例 | 支持格式与核心能力 |
| --- | --- |
| `file:///path/to/workspace` 或 `./left` | 本地文件系统与 Windows UNC 网络共享（`\\server\share\dir`），默认系统回收站安全删除 |
| `zip:///path/to/bundle.zip!/src/main.rs` | O(1) 定位直读 `Deflated`/`Stored` 条目（零 Central Directory 重复解析）、GBK/GB18030 中文文件名自动解码、原子批量写回重打包 |
| `tar:///path/to/release.tar.gz!/etc/app.conf` | 透明只读 `.tar` / `.tar.gz` / `.tgz` / `.tar.bz2` / `.tar.xz` / `.tar.zst`；单通道流式 BLAKE3 批量哈希；Docker/OCI 镜像自动分层合成 `_oci_rootfs/` |
| `7z:///path/to/backup.7z!/docs/spec.txt` | 纯 Rust `sevenz-rust2` 透明只读（支持固实与非固实 `.7z` 归档）+ 单遍流式批量哈希 |
| `rar:///path/to/archive.rar!/src/app.py` | 纯 Rust `unrar-rs`（`crypto-rust`）透明只读 RAR4/RAR5 归档 + 单遍流式批量哈希 |
| `s3://my-bucket/releases/?endpoint=https://s3.example.com` | 纯 Rust **AWS Signature Version 4** 对象存储（兼容 AWS S3 / 阿里云 OSS / MinIO / Cloudflare R2），支持列举/读写/删除/重命名 |
| `webdav://user@host/dav/path` / `davs://...` | 纯 Rust WebDAV（`ureq` + `rustls`/`ring`），支持 `PROPFIND`/`GET`/`PUT`/`MKCOL`/`DELETE`/`MOVE` |
| `ftp://host/pub` / `ftps://host/secure` | 纯 Rust `suppaftp` + `rustls`/`ring` 透明读写与目录同步 |
| `sftp://user@host/var/www` | 纯 Rust `russh` + `russh-sftp`（支持 `~/.ssh/config`、密钥与代理鉴权，惰性初始化零启动开销） |
| `git:///path/to/repo?rev=main&path=crates/lc-core` | 原生 `gix` 零子进程读取任意分支 / Commit / Tag / `INDEX` / `WORKTREE`，支持 `base..head` 五类语义 PR 审阅 |

---

## Release 实测性能基准（Verified Benchmarks）

以下全部数据均在 Windows x64 上使用 `--release` 构建（`lto = "fat"`, `codegen-units = 1`, `opt-level = "s"` + 核心计算 Crate `opt-level = 3`, `mimalloc`）实测获得：

| 测试场景与数据集规模 | 实测耗时（Wall） | 峰值内存（Peak WS） | 技术亮点 |
| --- | ---: | ---: | --- |
| **100,000 行文本 Diff**（200 处分散变更） | **67.9 ms**（Myers）<br />70.9 ms（Histogram）<br />74.2 ms（Patience） | 极低 | 零拷贝行切片 + 并行块对齐 |
| **20,000 文件并行目录扫描**（双侧各 10,000 文件） | **61 ms**（时间+大小）<br />**538 ms**（流式 BLAKE3） | 极低 | `rayon` 并行遍历 + 256 KiB 流式缓冲 |
| **798 MB Docker/OCI `.tar` 全量 BLAKE3 对比**（12 层，22,708 文件） | **4.06 s** | **182.9 MB** | `Arc<File>` `seek_read` 零句柄风暴 + 虚拟 `_oci_rootfs/` |
| **73 MB Docker/OCI Web 镜像 `.tar` BLAKE3 对比**（3,331 文件） | **182.9 ms** | **53.3 MB** | 字节加权 LRU 索引缓存 + `walk_flat` 直出 |
| **3,000 文件 `.zip` 归档 BLAKE3 对比**（3,000 × 1 KB） | **123.6 ms** | **39.4 MB** | 直读压缩切片，消除 O(N²) Central Directory 重解析 |
| **500 文件 `.tar.gz` 压缩归档 BLAKE3 对比**（500 × 8 KB） | **88.5 ms** | **20.9 MB** | 单通道流式批量哈希（O(1) 遍解压） |
| **78 MB Spring Boot Fat JAR 二进制取证**（含 100+ 嵌入式依赖库） | **121.7 ms** | **173.1 MB** | 并行字节码解析 + `BOOT-INF`/`MANIFEST.MF` 差异 |
| **3-DEX Android 脱壳包取证**（~7,800 类 / ~117k 方法 + Smali Diff） | **350.6 ms** | **371.5 MB** | 常量池漂移免疫符号哈希 + 变更方法惰性 Smali 反汇编 |
| **压缩前端包 N×M 抄袭查重**（7.4 MB 压缩 JS/HTML，`th=0.30`，2,588 命中 + JSON 导出） | **384.3 ms** | **250.8 MB** | 倒排索引高频 DF 剪枝 + 单行片段聚拢（Top-20），彻底零 OOM |
| **Docker/OCI 容器镜像 N×M 抄袭查重**（`th=0.30`，4,051 命中 + CSV 导出） | **369.5 ms** | **257.1 MB** | 流式多层提取 + 预压缩 `.gz` 兄弟文件自动去重 |
| **大型多模块仓库精确查重**（`th=1.0 --no-ast`，13,575 命中 + CSV 导出） | **475.4 ms** | **705.0 MB** | BLAKE3 精确指纹短路 + 并行评估 |
| **单文件 Release 桌面可执行体积**（Windows x64 GUI 子系统） | — | **44.16 MB**（42.11 MiB） | 全量 Fat LTO + 统一 `ring` TLS + 精简内置图标集 |

---

## 13-Crate 工作区架构

```text
LovelyCompare/
├── Cargo.toml                                # Workspace 清单（13 Crates，Rust 2024，Fat LTO）
├── LICENSE-MIT / LICENSE-APACHE              # MIT OR Apache-2.0 双重开源许可
├── README.md / README_EN.md                  # 中英双语旗舰文档
├── assets/                                   # 吉祥物图标（128px / 原图 / 多分辨率 Windows .ico）
├── docs/
│   ├── screenshots/                          # 8 张最新界面实拍展示图
│   └── gpui-kit-api.md                       # 经编译验证的 GPUI Kit 1.1 API 速查
├── installer/
│   └── LovelyCompare.iss                     # Windows Inno Setup 6 安装包脚本
├── scripts/
│   ├── build-installer.ps1                   # 一键构建 Inno Setup 安装包或便携 ZIP + SHA-256
│   ├── register-windows-context-menu.ps1     # Windows 资源管理器右键菜单注册（HKCU，免管理员）
│   └── unregister-windows-context-menu.ps1   # Windows 资源管理器右键菜单卸载
└── crates/
    ├── lc-core/       # 14 种 SessionKind、VfsUri、4 套 WCAG AA 主题、12 角色 SyntaxPalette、中英 i18n
    ├── lc-diff/       # Myers/Patience/Histogram、行内差异、块移动、Tree-sitter AST、93 语言高亮、三路合并
    ├── lc-vfs/        # 统一纯 Rust VFS（Local/UNC/ZIP/TAR+OCI/7z/RAR/S3/WebDAV/FTP/SFTP/Git）、同步、Watch、Git PR
    ├── lc-data/       # CSV/Excel/Parquet/NDJSON/SQL Dump 表格大数据、JSON/YAML/TOML/XML、mmap Hex、4 模式 Image
    ├── lc-ai/         # BYOK 云端 + 100% 离线 Ollama / LM Studio、严格回环守卫、ManualInvocation 与密钥脱敏
    ├── lc-plagiarism/ # 源码 + 归档/OCI + Office/PDF 抄袭取证：Winnowing + AST + 非对称包含度 + 双哈希报告
    ├── lc-apk/        # Android APK / 脱壳 DEX 取证：AXML、Multi-DEX、256-Opcode Smali、v1-v3.1 X.509、.so ABI
    ├── lc-sqlite/     # 只读 SQLite 取证：全库 DDL 差异、PK/rowid/BLAKE3 行对齐、事务级防注入 SQL 迁移补丁
    ├── lc-binary/     # PE / ELF / Mach-O / IPA / JAR / WAR 取证：香农熵加壳告警、缓解措施、签名与 IOCs
    ├── lc-docs/       # PDF / DOCX / PPTX 取证：Word 修订/批注、PPTX 演讲备注、PDF 元数据与抄袭桥接
    ├── lc-media/      # 音频取证：symphonia 解码、同步波形包络、STFT 频谱差异热图、响度与标签对比
    ├── lc-cli/        # Clap CLI：14 模式启动、Beyond Compare / Git 兼容、无头 report / plagiarism / watch / script
    └── lc-app/        # GPUI Kit 1.1 原生 GPU 桌面工作台（lovelycompare.exe）：14 卡片主页、全量视图、拖放与双 Dock
```

---

## 构建、测试与 Windows 打包

### 环境要求

- **Rust 工具链**（`edition = "2024"`，推荐最新稳定版或 MSVC `1.85+`）
- **零外部系统库依赖**（无需安装 OpenSSL、7-Zip、UnRAR 或外部反编译工具）

### 编译与测试命令

```powershell
# 1. 类型检查整个 13-Crate 工作区（默认 gpui-pre 后端）
cargo check --workspace

# 2. 可选切换至 gpui-fast 后端检查或构建
cargo check -p lc-app --no-default-features --features gpui-fast
cargo build --release -p lc-app --no-default-features --features gpui-fast

# 3. 零警告严格模式运行全工作区 327+ 自动化测试
$env:RUSTFLAGS="-D warnings"; cargo test --workspace

# 4. 构建 Release 单一可执行文件（target\release\lovelycompare.exe，内置多分辨率图标）
cargo build --release -p lc-app

# 5. 构建 Windows Inno Setup 6 安装包（未安装 ISCC.exe 时自动降级生成便携 ZIP + .sha256）
.\scripts\build-installer.ps1
.\scripts\build-installer.ps1 -BuildRelease -Version 0.1.0
.\scripts\build-installer.ps1 -PortableOnly

# 6. 独立注册 / 卸载 Windows 资源管理器右键对比菜单（HKCU，免管理员权限）
.\scripts\register-windows-context-menu.ps1
.\scripts\unregister-windows-context-menu.ps1
```

> **提示（可选外部语料基准测试）**：仓库内置的全部 327+ 单元测试均采用纯内存合成样本，可在任意机器开箱通过。如需对自定义大语料目录运行集成/性能压测，可设置环境变量 `LOVELYCOMPARE_CORPUS_DIR` 指向包含 `sample.apk`/`target.apk`、`left.tar`/`right.tar`、`left.zip`/`right.zip`、`left.jar`/`right.jar`、`left.sql`/`right.sql` 的本地目录。

---

## CLI 快速参考

`lovelycompare` 同时承担桌面端与无头自动化命令行职责，遵循标准 CI/CD 退出码约定：**`0`**（一致 / 无冲突 / 无命中）、**`1`**（发现差异 / 命中阈值 / 合并冲突 / 取证风险告警）、**`2`**（参数或 I/O 错误）。

```powershell
# 启动 14 卡片主页，或传入双路径自动嗅探最佳对比模式
lovelycompare
lovelycompare ./left.rs ./right.rs
lovelycompare ./dir_old ./dir_new
lovelycompare ./releases/v1.tar.gz ./releases/v2.tar.gz
lovelycompare ./data_v1.parquet ./data_v2.parquet

# 专用取证与三路合并子命令
lovelycompare apk ./app_v1.apk ./app_v2.apk --left-title "Official 1.0" --right-title "Build 1.1"
lovelycompare sqlite ./backups/prod_v1.db ./backups/prod_v2.db
lovelycompare binary ./dist/agent_v1.exe ./dist/agent_v2.exe
lovelycompare doc ./docs/contract_v1.docx ./docs/contract_v2.docx
lovelycompare audio ./audio/master_v1.flac ./audio/master_v2.flac
lovelycompare merge ./ours.rs ./theirs.rs ./base.rs ./merged.rs

# Beyond Compare 参数兼容 & 一键配置 Git difftool / mergetool
lovelycompare -solo -title1="Ours" -title2="Theirs" -ro ./left.rs ./right.rs
lovelycompare git-diff /path/to/repo HEAD~1 WORKTREE --path crates/lc-binary
lovelycompare git-setup --global --apply

# 全格式无头取证与对比报告导出（html | md | json | patch | sql）
lovelycompare report ./old.rs ./new.rs --format html --theme warm-paper --algo patience --output diff.html
lovelycompare report ./releases/v1.tar ./releases/v2.tar --mode folder --format html --output folder_diff.html
lovelycompare report ./backups/prod_v1.db ./backups/prod_v2.db --mode sqlite --format sql --output migration.sql
lovelycompare report ./dist/agent_v1.exe ./dist/agent_v2.exe --mode binary --format html --output binary_audit.html
lovelycompare report ./app_v1.apk ./app_v2.apk --mode apk --format html --locale zh --output apk_audit.html

# 代码 / 归档 / OCI / 办公文档抄袭鉴定
lovelycompare plagiarism --snippet ./suspect.rs --target ./corpus ./archive.zip --threshold 0.30 --format html --output snippet.html
lovelycompare plagiarism ./left_bundle.tar ./right_bundle.tar --threshold 0.35 --format md --output plagiarism.md
lovelycompare plagiarism --peer ./submissions --threshold 0.40 --format csv --output peer_matrix.csv

# 实时目录监听、无头三路合并与声明式 TOML 自动化流水线
lovelycompare watch ./src_left ./src_right --debounce-ms 300 --mode blake3 --export-html ./live_diff.html
lovelycompare headless-merge ./left.rs ./right.rs ./base.rs ./merged.rs --auto-only --algo histogram
lovelycompare script ./audit_pipeline.toml
```

<details>
<summary><strong>展开查看声明式 TOML 自动化脚本示例（<code>audit_pipeline.toml</code>）</strong></summary>

```toml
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

</details>

---

## 快捷键与启动环境变量

| 快捷键 | 功能 |
| --- | --- |
| `Ctrl+K` | 打开浮动命令面板（模糊搜索 14 种会话、主题、Git、AI 与快捷操作） |
| `Ctrl+F` | 文本对比全局正则查找与替换栏（含 Minimap 命中刻度与单步撤销） |
| `Ctrl+Shift+V` | 零临时文件剪贴板即时对比（第 1 次捕获左侧，第 2 次立即打开对比） |
| `Ctrl+B` / `Ctrl+J` | 折叠或展开左侧 Dock（会话 / Git 范围审阅 / AST）与底部 Dock（AI / 放大镜 / 日志） |
| `Ctrl+,` / `Alt+L` | 打开偏好设置弹窗 / 实时切换中英双语（简体中文 ↔ English） |
| `Alt+↑` / `Alt+↓` | 跳转上一处 / 下一处差异块或合并冲突 |
| `Ctrl+N` / `Ctrl+Shift+F` | 新建文本对比 / 新建文件夹对比标签页 |
| `Ctrl+S` / `Ctrl+Z` / `Ctrl+Y` | 保存 / 撤销 / 重做（文本、表格与 Hex 编辑） |

支持通过环境变量临时覆盖首屏标签页、视觉主题与界面语言：
- `LOVELYCOMPARE_INITIAL_TAB`：`home` / `folder` / `sync` / `text` / `merge` / `table` / `structured` / `hex` / `image` / `plagiarism` / `apk` / `sqlite` / `binary` / `doc` / `audio`
- `LOVELYCOMPARE_INITIAL_THEME`：`precision-dark` / `precision-light` / `warm-paper` / `warm-charcoal`
- `LOVELYCOMPARE_INITIAL_LOCALE`：`zh-cn`（`zh`） / `en-us`（`en`）

---

## 安全、隐私与取证合规设计

- **零遥测、完全离线可用**：不内置任何统计埋点或未经授权的网络请求；全部文件解析、反汇编与查重 100% 本地完成。
- **严格只读取证保护**：SQLite 对比强制以 `SQLITE_OPEN_READ_ONLY` + `PRAGMA query_only = ON` 打开，绝不修改原始检材数据库文件（包括 WAL/SHM 副作用防护）。
- **离线 AI 安全边界**：在偏好设置（`Ctrl+,` → `AI BYOK`）中选择 **Ollama（`http://127.0.0.1:11434/v1`）** 或 **LM Studio（`http://127.0.0.1:1234/v1`）** 时，支持零 API Key 与一键刷新本地模型；离线模式下严苛校验目标主机必须为本机回环地址，外发前经 `redact_secrets` 自动脱敏敏感凭据，并支持零网络「预览脱敏请求体」。
- **纯 Rust 加密与 TLS 栈**：网络协议（S3 SigV4、WebDAV、FTPS、SFTP）与 APK/PE 证书解析全部采用纯 Rust + `ring` 实现，彻底消除 OpenSSL 供应链漏洞面。

---

## License

本项目采用 **[MIT](LICENSE-MIT)** 与 **[Apache-2.0](LICENSE-APACHE)** 双重开源许可协议，你可以根据需要任选其一使用或分发。
