<div align="center">
  <img src="assets/lovelycompare-logo-128.png" alt="LovelyCompare Logo" width="112" height="112" />
  <h1>LovelyCompare</h1>
  <p><strong>GPU-Accelerated Pure-Rust File, Code, Archive &amp; Digital Forensics Comparison Studio</strong></p>
  <p>
    <a href="README.md">简体中文</a> · <strong>English</strong>
  </p>
  <p>
    <img src="https://img.shields.io/badge/Rust-2024%20Edition-f74c00?style=flat-square&logo=rust&logoColor=white" alt="Rust 2024" />
    <img src="https://img.shields.io/badge/UI-GPUI%20Kit%201.1-2563eb?style=flat-square" alt="GPUI Kit 1.1" />
    <img src="https://img.shields.io/badge/Workspace-13%20Crates-0f766e?style=flat-square" alt="13 Crates" />
    <img src="https://img.shields.io/badge/Tests-327%2B%20Passing-16a34a?style=flat-square" alt="327+ Tests" />
    <img src="https://img.shields.io/badge/Binary-~44%20MB%20Single%20Exe-4f46e5?style=flat-square" alt="~44 MB Single Exe" />
    <img src="https://img.shields.io/badge/Crypto-Zero%20OpenSSL-059669?style=flat-square" alt="Zero OpenSSL" />
    <img src="https://img.shields.io/badge/License-MITNC-64748b?style=flat-square" alt="MITNC" />
  </p>
</div>

---

**LovelyCompare** is a native GPU-accelerated comparison, 3-way merge, and digital forensics studio built from the ground up in **100% pure Rust (2024 Edition)** on **GPUI Kit 1.1**. It brings together **Beyond Compare–class daily diffing and synchronization** (folders, archives, source code, 3-way merge, spreadsheets/Parquet/SQL dumps, structured trees, `memmap2` hex, images) and **six specialized digital forensics engines** (code & Office/PDF plagiarism, Android APK / unpacked DEX + 256-opcode Smali disassembly, read-only SQLite schema/row diff & migration patches, PE/ELF/Mach-O/IPA/JAR binary packing & IOCs, Office/PDF revisions, and audio waveforms + STFT spectrograms) inside a single **~44 MB zero-dependency native executable**, complete with a scriptable headless CLI.

---

## Visual Showcase

<table>
  <tr>
    <td width="50%" align="center">
      <img src="docs/screenshots/01-home-light.png" alt="14-Mode Home Launcher" width="100%" /><br />
      <sub><strong>14-Mode Home Launcher (Precision Light)</strong>: Core 4×2 + Forensics 3×2 cards with window-wide drag &amp; drop</sub>
    </td>
    <td width="50%" align="center">
      <img src="docs/screenshots/02-text-diff-dark.png" alt="Text Diff Dark" width="100%" /><br />
      <sub><strong>Text &amp; Code Diff (Precision Dark)</strong>: 93-language highlighting, Bezier diff ribbons, Tree-sitter AST, and Line Detail Strip</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <img src="docs/screenshots/03-merge-dark.png" alt="3-Way Merge Dark" width="100%" /><br />
      <sub><strong>Virtualized 3-Way Merge (Precision Dark)</strong>: Left / Base / Right 3-pane diff, 20px overview scrollbar, and live output editor</sub>
    </td>
    <td width="50%" align="center">
      <img src="docs/screenshots/04-hex-light.png" alt="Hex Compare Light" width="100%" /><br />
      <sub><strong>Hex Binary Diff (Precision Light)</strong>: <code>memmap2</code> O(1)-RAM virtual scrolling with live multi-endian Data Inspector</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <img src="docs/screenshots/05-image-light.png" alt="Image Compare Light" width="100%" /><br />
      <sub><strong>Pixel Image Compare (Precision Light)</strong>: Direct BGRA rendering, 4 visual modes, SSIM/PSNR stats, and EXIF diff</sub>
    </td>
    <td width="50%" align="center">
      <img src="docs/screenshots/06-binary-light.png" alt="Binary Forensics Light" width="100%" /><br />
      <sub><strong>Binary Forensics (Precision Light)</strong>: PE / ELF / Mach-O / IPA / JAR sections, Shannon entropy (<code>≥ 7.0</code> packing alerts), and IOCs</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <img src="docs/screenshots/07-apk-smali-dark.png" alt="APK and Smali Disassembly Diff Dark" width="100%" /><br />
      <sub><strong>Android APK + Smali Diff (Precision Dark)</strong>: Multi-DEX class/method fingerprinting and 256-opcode side-by-side Smali disassembly</sub>
    </td>
    <td width="50%" align="center">
      <img src="docs/screenshots/08-plagiarism-dark.png" alt="Plagiarism Forensics Dark" width="100%" /><br />
      <sub><strong>Code &amp; Document Plagiarism Forensics (Precision Dark)</strong>: Rename-resilient Winnowing + AST passages and dual-hash chain of custody</sub>
    </td>
  </tr>
</table>

---

## Why LovelyCompare?

- **120fps Native GPU Rendering & Featherweight Footprint**: Powered by **GPUI Kit 1.1** and **`mimalloc`**. Full-LTO release binary weighs just **44.16 MB (42.11 MiB)** as a single standalone GUI executable (`IMAGE_SUBSYSTEM_WINDOWS_GUI` on Windows — zero console flash), with zero Electron, zero JVM, zero OpenSSL, and zero external CLI dependencies.
- **20px Beyond Compare–Style Dual-Lane Diff Overview Scrollbar**: Every virtualized view ships with a **20px wide dual-lane diff scrollbar** — **left red (left-only) / right green (right-only) / full-width amber (modified on both sides) / alert ticks (packing or conflicts)** — with instant hover scrubbing and click-to-jump navigation.
- **14 Core + Forensics Session Modes**: Unifies everyday developer workflows (folder sync, 3-way merge, big-data tables, structured configs, hex, images) with deep forensic investigation (plagiarism, APK/DEX/Smali, read-only SQLite, executables/IPA/JAR, Office/PDF revisions, audio STFT spectrograms).
- **Universal Pure-Rust Archives & Docker/OCI Layer Synthesis**: Transparently browse, hash, diff, and scan `.tar`, `.tar.gz`, `.tar.bz2`, `.tar.xz`, `.tar.zst`, `.zip`, `.7z`, `.rar`, and single-stream `.gz`/`.bz2`/`.xz`/`.zst` files; automatically synthesize virtual `_oci_rootfs/` trees from multi-layer Docker/OCI image tarballs; automatically decode non-UTF-8 **GBK / GB18030 ZIP filenames** cleanly.
- **93-Language Syntax Highlighting + Tree-sitter AST**: Myers, Patience, and Histogram diff engines with CJK-aware inline word/char alignment, 93 syntax grammars, AST structural outline, moved-block detection, global `Ctrl+F` regex Find & Replace, `Fold ±3` unchanged context folding, and exportable bookmarks & review annotations.
- **Mandatory Dry-Run & Recycle Bin Safety**: Folder sync enforces a dry-run preview before touching disk, sends deletions to the OS Recycle Bin by default, and batches multi-entry ZIP writes into a single atomic repack.
- **100% Offline Local AI Presets (Ollama & LM Studio)**: Privacy-first BYOK architecture with zero-API-key presets for local Ollama and LM Studio, strict loopback-only enforcement (`127.0.0.1` / `localhost` / `[::1]`) in offline mode, compile-time `ManualInvocation` guards against background uploads, and automatic secret redaction before any prompt leaves the machine.

---

## 14 Session Modes Matrix

### Core & Data Comparison (Home Core Grid 4×2 — 8 Modes)

| Session Mode | Key Capabilities |
| --- | --- |
| **Folder Compare** | Parallel directory scanning with Timestamp/Size, streaming **BLAKE3**, and rule-based text engines + `.gitignore`; **Real-Time Watch Mode (`notify`)**; unified VFS across local, UNC, universal archives/OCI, S3, WebDAV, FTP/FTPS, SFTP, and Git |
| **Folder Sync** | Mirror, bidirectional update, and add-only strategies; **mandatory Dry-Run preview + OS Recycle Bin protection**; streaming copy and atomic batched ZIP repacking |
| **Text Compare** | Myers / Patience / Histogram + CJK-aware inline diffs; **93-language syntax highlighting**, Tree-sitter AST outline, move detection, **`Ctrl+F` Regex Find & Replace** with single-step atomic undo, **Fold ±3**, Bezier ribbons, Line Detail Strip, bookmarks & review annotations |
| **3-Way Merge** | Virtualized 3-pane auto-merge with per-conflict `Take Left / Right / Both / Base`, live editable output pane, native `git mergetool` compatibility, and headless `headless-merge` |
| **Table & Big Data** | CSV / TSV / Excel (`.xlsx`/`.xls`/`.xlsb`/`.ods` multi-sheet + composite primary keys + numeric tolerance), **Apache Parquet** (with schema evolution diff bar), streaming **NDJSON / JSONL**, and **SQL Dump** (`.sql` multi-table parsing & auto PK alignment) |
| **Structured Compare** | Key-order-independent semantic tree diff for JSON / YAML / TOML / XML with explicit type-change alerts and instant Tree / Raw syntax-highlighted view toggle |
| **Hex Compare** | `memmap2` O(1)-RAM zero-copy virtual scrolling, resync window alignment for insertions/deletions, live multi-endian **Data Inspector** (`u8..f64` LE/BE + UTF-8/UTF-16), and sparse byte patching with undo/redo |
| **Image Compare** | PNG / JPEG / WebP / GIF / BMP / TIFF / ICO with direct zero-roundtrip BGRA GPU upload; Side-by-Side, Wipe Slider, Opacity Blend, and Pixel Diff Heatmap modes + **SSIM / PSNR / Diff %** + EXIF metadata diff |

### Digital Forensics & Specialized Analysis (Home Forensics Grid 3×2 — 6 Modes)

| Forensics Mode | Crate Engine | 100% Pure-Rust Capabilities (Zero OpenSSL / Zero External CLIs) |
| --- | --- | --- |
| **Code & Document Plagiarism** | `lc-plagiarism` + `lc-docs` | **Snippet vs Corpus**, **Batch N×M**, and **Peer N×N Matrix** workflows; ingests source trees, `.zip`/`.tar.*`/`.7z`/`.rar`/Docker OCI images, and **`.docx`/`.pptx`/`.pdf`** documents; identifier-canonicalized (`$ID`/`$STR`/`$NUM`) Winnowing + Tree-sitter AST Euler-tour + asymmetric containment + SHA-256/BLAKE3 chain-of-custody reports |
| **Android APK + Smali Forensics** | `lc-apk` | Inspects `.apk`, standalone `classes.dex`, unpacked DEX `.zip` bundles, and unpacked folders; binary AXML `AndroidManifest.xml` decoding (dangerous permissions & exported components), constant-pool-shift-immune Multi-DEX (`035..=041`) fingerprinting, **full 256-opcode Dalvik → Smali lazy disassembly with side-by-side highlighted diff**, APK Sig Block v1/v2/v3/v3.1 + X.509 repackaging alerts, `resources.arsc`, and Native `.so` ABIs |
| **SQLite Database Forensics** | `lc-sqlite` | Strictly read-only (`SQLITE_OPEN_READ_ONLY` + `PRAGMA query_only = ON`) schema/index/trigger/view DDL comparison, `freelist_count` forensic telemetry, single/composite PK → `rowid` → BLAKE3 row alignment, BLOB previews, and **injection-safe transactional SQL migration patch export (`BEGIN TRANSACTION; ... COMMIT;`)** |
| **Executable / Firmware / IPA / JAR** | `lc-binary` | `goblin`-powered **Windows PE** (sections + Shannon entropy, imports/exports, ASLR/NX/CFG, Authenticode DER X.509 SHA-256, `RT_VERSION`), **Linux/Android ELF** (SONAME/`DT_NEEDED`/RPATH/PIE/NX/RELRO/Canary), **macOS/iOS Mach-O & Universal Fat**, **iOS `.ipa`** (`Info.plist` privacy/ATS + `embedded.mobileprovision` + embedded Mach-O), **Java `.jar`/`.war`** (`MANIFEST.MF`, `0xCAFEBABE` JVM versions, `BOOT-INF`/`WEB-INF` libs); **`≥ 7.0` Shannon entropy packing alerts** + ASCII/UTF-16LE **IOC extraction** |
| **Office PDF / Word / PPTX** | `lc-docs` | Pure-Rust **DOCX** (paragraphs/headings/tables, Word tracked changes `w:ins`/`w:del` with author & timestamps, `comments.xml`), **PPTX** (slide-ordered text/tables/speaker notes), and **PDF** (`lopdf` text extraction + `/Info` metadata); metadata tampering alerts, inline word diffs, and one-click send to Plagiarism |
| **Audio Waveform & Spectrogram** | `lc-media` | Pure-Rust `symphonia` decoding for WAV / MP3 / FLAC / OGG / M4A; **dual-track synchronized waveform envelope canvas**, **256×256 STFT spectrogram diff heatmap (`rustfft`, direct BGRA)**, spectral similarity, waveform correlation, RMS/Peak dB deltas, exact `[start..end]` divergence intervals, and ID3/Vorbis/FLAC/RIFF tag diffs |

---

## Universal VFS Protocols

All VFS backends are implemented in **pure Rust** behind a unified `VfsUri` contract and can be mixed freely across Folder Compare, Sync, Text Diff, Hex Diff, and Plagiarism scans:

| Scheme / URI Example | Formats & Capabilities |
| --- | --- |
| `file:///path/to/workspace` or `./left` | Local disk and Windows UNC network shares (`\\server\share\dir`) with Recycle Bin safe delete |
| `zip:///path/to/bundle.zip!/src/main.rs` | O(1) positioned `Deflated`/`Stored` streaming reads (no Central Directory re-parse), GBK/GB18030 filename decoding, atomic batched repacking |
| `tar:///path/to/release.tar.gz!/etc/app.conf` | `.tar`, `.tar.gz`, `.tgz`, `.tar.bz2`, `.tar.xz`, `.tar.zst`; single-pass streaming BLAKE3 batch hashing; Docker/OCI virtual `_oci_rootfs/` synthesis |
| `7z:///path/to/backup.7z!/docs/spec.txt` | Pure-Rust `sevenz-rust2` read-only browsing (solid & non-solid `.7z`) + single-pass streaming batch hashing |
| `rar:///path/to/archive.rar!/src/app.py` | Pure-Rust `unrar-rs` (`crypto-rust`) read-only RAR4/RAR5 browsing + single-pass streaming batch hashing |
| `s3://my-bucket/releases/?endpoint=https://s3.example.com` | Pure-Rust **AWS Signature Version 4** object storage (AWS S3, Aliyun OSS, MinIO, Cloudflare R2) with list/read/write/delete/move |
| `webdav://user@host/dav/path` / `davs://...` | Pure-Rust WebDAV (`ureq` + `rustls`/`ring`) supporting `PROPFIND`/`GET`/`PUT`/`MKCOL`/`DELETE`/`MOVE` |
| `ftp://host/pub` / `ftps://host/secure` | Pure-Rust `suppaftp` + `rustls`/`ring` transparent read/write & sync |
| `sftp://user@host/var/www` | Pure-Rust `russh` + `russh-sftp` (`~/.ssh/config`, key & agent auth; lazily initialized with zero startup cost) |
| `git:///path/to/repo?rev=main&path=crates/lc-core` | Native `gix` zero-subprocess access to branches, commits, tags, `INDEX`, and `WORKTREE` + 5-category `base..head` semantic PR review |

---

## Verified Release Benchmarks

Measured on Windows x64 using `--release` (`lto = "fat"`, `codegen-units = 1`, `opt-level = "s"` with `opt-level = 3` on compute crates, `mimalloc`):

| Workload & Dataset Scale | Wall Time | Peak Working Set | Key Engineering Optimization |
| --- | ---: | ---: | --- |
| **100,000-line Text Diff** (200 scattered edits) | **67.9 ms** (Myers)<br />70.9 ms (Histogram)<br />74.2 ms (Patience) | Minimal | Zero-copy line slicing & vectorized match runs |
| **20,000-file Parallel Folder Scan** (10k pairs) | **61 ms** (Size+Mtime)<br />**538 ms** (BLAKE3) | Minimal | `rayon` parallel scan + 256 KiB streaming buffer |
| **798 MB Docker/OCI `.tar` BLAKE3 Compare** (12 layers, 22,708 files) | **4.06 s** | **182.9 MB** | Shared `Arc<File>` `seek_read` (eliminates 45k handle opens) + `_oci_rootfs/` |
| **73 MB Docker/OCI Web Image `.tar` BLAKE3 Compare** (3,331 files) | **182.9 ms** | **53.3 MB** | Byte-weighted LRU archive cache + `walk_flat` fast path |
| **3,000-file `.zip` BLAKE3 Compare** (3,000 × 1 KB) | **123.6 ms** | **39.4 MB** | Direct compressed-slice streaming (eliminates O(N²) CD re-parse) |
| **500-file `.tar.gz` BLAKE3 Compare** (500 × 8 KB) | **88.5 ms** | **20.9 MB** | Single-pass sequential streaming `batch_hash_blake3` |
| **78 MB Spring Boot Fat JAR Forensics** (classes + 100+ embedded libs) | **121.7 ms** | **173.1 MB** | Parallel class/lib inspection & `MANIFEST.MF` diff |
| **3-DEX Unpacked Android Bundle Forensics** (~7,800 classes, ~117k methods) | **350.6 ms** | **371.5 MB** | Constant-pool-shift-immune symbolic hashing + lazy Smali disassembly |
| **Minified Web Bundle N×M Plagiarism** (7.4 MB JS/HTML, `th=0.30`, 2,588 matches, JSON) | **384.3 ms** | **250.8 MB** | Inverted-index DF pruning + single-line passage coalescing (0 OOM) |
| **Docker/OCI Image N×M Plagiarism** (`th=0.30`, 4,051 matches, CSV) | **369.5 ms** | **257.1 MB** | Streaming layer ingestion + pre-compressed `.gz` sibling dedup |
| **Large Multi-Module Repo Exact Scan** (`th=1.0 --no-ast`, 13,575 matches) | **475.4 ms** | **705.0 MB** | Exact BLAKE3 short-circuit + parallel scoring |
| **Standalone Release Binary Size** (Windows x64 GUI subsystem) | — | **44.16 MB** (42.11 MiB) | Fat LTO + unified `ring` TLS + trimmed icon asset pack |

---

## 13-Crate Workspace Architecture

```text
LovelyCompare/
├── Cargo.toml                                # 13-crate workspace manifest (Rust 2024, Fat LTO)
├── LICENSE                                   # MITNC custom license (MIT + Anthropic Exclusion)
├── README.md / README_EN.md                  # Bilingual documentation
├── assets/                                   # Mascot icons (128px / full-res / multi-size Windows .ico)
├── docs/
│   ├── screenshots/                          # 8 verified UI showcase screenshots
│   └── gpui-kit-api.md                       # Verified GPUI Kit 1.1 API reference
├── installer/
│   └── LovelyCompare.iss                     # Windows Inno Setup 6 installer script
├── scripts/
│   ├── build-installer.ps1                   # Build Inno Setup installer or portable ZIP + SHA-256
│   ├── register-windows-context-menu.ps1     # Windows Explorer right-click menu registration (HKCU)
│   └── unregister-windows-context-menu.ps1   # Windows Explorer right-click menu cleanup
└── crates/
    ├── lc-core/       # 14 SessionKinds, VfsUri, 4 WCAG AA themes, 12-role SyntaxPalette, zh/en i18n
    ├── lc-diff/       # Myers/Patience/Histogram, inline diff, moves, Tree-sitter AST, 93-lang syntax, 3-way merge
    ├── lc-vfs/        # Pure-Rust VFS (Local/UNC/ZIP/TAR+OCI/7z/RAR/S3/WebDAV/FTP/SFTP/Git), sync, watch, Git PR
    ├── lc-data/       # CSV/Excel/Parquet/NDJSON/SQL Dump, JSON/YAML/TOML/XML, mmap Hex, 4-mode Image
    ├── lc-ai/         # BYOK cloud + 100% offline Ollama / LM Studio, loopback guard, ManualInvocation, redaction
    ├── lc-plagiarism/ # Source + Archive/OCI + Office/PDF plagiarism: Winnowing, AST, containment, dual-hash reports
    ├── lc-apk/        # Android APK / unpacked DEX: AXML, Multi-DEX, 256-opcode Smali, v1-v3.1 X.509, .so ABI
    ├── lc-sqlite/     # Read-only SQLite: schema/DDL diff, PK/rowid/BLAKE3 rows, transactional SQL migration patches
    ├── lc-binary/     # PE / ELF / Mach-O / IPA / JAR / WAR: entropy packing alerts, mitigations, signatures, IOCs
    ├── lc-docs/       # PDF / DOCX / PPTX: Word revisions/comments, PPTX notes, PDF metadata, plagiarism bridge
    ├── lc-media/      # Audio forensics: symphonia decode, waveform envelopes, STFT heatmap, loudness & tags
    ├── lc-cli/        # Clap CLI: 14-mode launcher, Beyond Compare/Git compat, report, plagiarism, watch, script
    └── lc-app/        # GPUI Kit 1.1 native desktop studio (lovelycompare.exe): 14 cards, all views, DnD & docks
```

---

## Build, Test & Packaging

### Prerequisites

- **Rust toolchain** (`edition = "2024"`, stable or MSVC `1.85+`)
- **Zero external native libraries** (no OpenSSL, 7-Zip, UnRAR, or Java/Android SDK required)

### Commands

```powershell
# 1. Type-check all 13 workspace crates (default gpui-pre backend)
cargo check --workspace

# 2. Optional gpui-fast backend check or release build
cargo check -p lc-app --no-default-features --features gpui-fast
cargo build --release -p lc-app --no-default-features --features gpui-fast

# 3. Run the entire 327+ test suite with warnings denied
$env:RUSTFLAGS="-D warnings"; cargo test --workspace

# 4. Build standalone Release binary (target\release\lovelycompare.exe with embedded .ico)
cargo build --release -p lc-app

# 5. Build Windows Inno Setup 6 installer (automatically falls back to portable ZIP + .sha256 if ISCC.exe is absent)
.\scripts\build-installer.ps1
.\scripts\build-installer.ps1 -BuildRelease -Version 0.1.0
.\scripts\build-installer.ps1 -PortableOnly

# 6. Register / unregister Windows Explorer right-click menu (HKCU, no Administrator required)
.\scripts\register-windows-context-menu.ps1
.\scripts\unregister-windows-context-menu.ps1
```

> **Optional Corpus Benchmarks**: All 327+ default workspace tests use self-contained synthetic fixtures and pass out of the box on any machine. To run optional large-corpus integration or `#[ignore]` release benchmarks against your own files, set `LOVELYCOMPARE_CORPUS_DIR` to a directory containing `sample.apk`/`target.apk`, `left.tar`/`right.tar`, `left.zip`/`right.zip`, `left.jar`/`right.jar`, or `left.sql`/`right.sql`.

---

## CLI Quick Reference

`lovelycompare` dispatches headless CLI subcommands before opening a GUI window and uses standard CI/CD exit codes: **`0`** (equal / clean merge / no hits), **`1`** (differences found / plagiarism hits / merge conflict / forensic risk alerts), **`2`** (argument or I/O error).

```powershell
# Launch the 14-card Home screen, or pass two paths to auto-detect the best comparison mode
lovelycompare
lovelycompare ./left.rs ./right.rs
lovelycompare ./dir_old ./dir_new
lovelycompare ./releases/v1.tar.gz ./releases/v2.tar.gz
lovelycompare ./data_v1.parquet ./data_v2.parquet

# Dedicated forensics & 3-way merge subcommands
lovelycompare apk ./app_v1.apk ./app_v2.apk --left-title "Official 1.0" --right-title "Build 1.1"
lovelycompare sqlite ./backups/prod_v1.db ./backups/prod_v2.db
lovelycompare binary ./dist/agent_v1.exe ./dist/agent_v2.exe
lovelycompare doc ./docs/contract_v1.docx ./docs/contract_v2.docx
lovelycompare audio ./audio/master_v1.flac ./audio/master_v2.flac
lovelycompare merge ./ours.rs ./theirs.rs ./base.rs ./merged.rs

# Beyond Compare flag compatibility & one-command Git difftool / mergetool setup
lovelycompare -solo -title1="Ours" -title2="Theirs" -ro ./left.rs ./right.rs
lovelycompare git-diff /path/to/repo HEAD~1 WORKTREE --path crates/lc-binary
lovelycompare git-setup --global --apply

# Headless reports across all core & forensics engines (html | md | json | patch | sql)
lovelycompare report ./old.rs ./new.rs --format html --theme warm-paper --algo patience --output diff.html
lovelycompare report ./releases/v1.tar ./releases/v2.tar --mode folder --format html --output folder_diff.html
lovelycompare report ./backups/prod_v1.db ./backups/prod_v2.db --mode sqlite --format sql --output migration.sql
lovelycompare report ./dist/agent_v1.exe ./dist/agent_v2.exe --mode binary --format html --output binary_audit.html
lovelycompare report ./app_v1.apk ./app_v2.apk --mode apk --format html --locale en --output apk_audit.html

# Code, archive, OCI, and Office/PDF plagiarism detection
lovelycompare plagiarism --snippet ./suspect.rs --target ./corpus ./archive.zip --threshold 0.30 --format html --output snippet.html
lovelycompare plagiarism ./left_bundle.tar ./right_bundle.tar --threshold 0.35 --format md --output plagiarism.md
lovelycompare plagiarism --peer ./submissions --threshold 0.40 --format csv --output peer_matrix.csv

# Real-time watch mode, headless 3-way merge, and declarative TOML automation pipelines
lovelycompare watch ./src_left ./src_right --debounce-ms 300 --mode blake3 --export-html ./live_diff.html
lovelycompare headless-merge ./left.rs ./right.rs ./base.rs ./merged.rs --auto-only --algo histogram
lovelycompare script ./audit_pipeline.toml
```

<details>
<summary><strong>Example Declarative TOML Pipeline (<code>audit_pipeline.toml</code>)</strong></summary>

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

## Keyboard Shortcuts & Launch Environment Variables

| Shortcut | Action |
| --- | --- |
| `Ctrl+K` | Open floating Command Palette (fuzzy search across 14 modes, themes, Git, AI, and actions) |
| `Ctrl+F` | Open global Regex Find & Replace bar in Text Diff (with Minimap hit ticks & atomic undo) |
| `Ctrl+Shift+V` | Zero-temp-file Clipboard Quick Compare (1st press captures Left, 2nd press diffs immediately) |
| `Ctrl+B` / `Ctrl+J` | Toggle Left Dock (Sessions / Git Range Review / AST) and Bottom Dock (AI / Line Detail / Logs) |
| `Ctrl+,` / `Alt+L` | Open Preferences dialog / Live toggle interface language (简体中文 ↔ English) |
| `Alt+↑` / `Alt+↓` | Jump to previous / next diff hunk or merge conflict |
| `Ctrl+N` / `Ctrl+Shift+F` | Open a new Text Compare / Folder Compare tab |
| `Ctrl+S` / `Ctrl+Z` / `Ctrl+Y` | Save / Undo / Redo (Text, Table, and Hex editors) |

Launch-time overrides via environment variables:
- `LOVELYCOMPARE_INITIAL_TAB`: `home` / `folder` / `sync` / `text` / `merge` / `table` / `structured` / `hex` / `image` / `plagiarism` / `apk` / `sqlite` / `binary` / `doc` / `audio`
- `LOVELYCOMPARE_INITIAL_THEME`: `precision-dark` / `precision-light` / `warm-paper` / `warm-charcoal`
- `LOVELYCOMPARE_INITIAL_LOCALE`: `zh-cn` (`zh`) / `en-us` (`en`)

---

## Security & Privacy

- **Zero Telemetry, 100% Offline Capable**: No analytics, no update pings, and no unauthorized network traffic; every parser, disassembler, and plagiarism analyzer runs purely locally.
- **Forensic Read-Only Guarantees**: SQLite comparisons enforce `SQLITE_OPEN_READ_ONLY` + `PRAGMA query_only = ON`, preserving evidence integrity without mutating source databases.
- **Strict Offline AI Isolation**: Built-in **Ollama (`http://127.0.0.1:11434/v1`)** and **LM Studio (`http://127.0.0.1:1234/v1`)** presets require no API key and support one-click local model discovery. Offline mode enforces strict loopback-only host validation, `ManualInvocation` blocks background uploads at compile time, and `redact_secrets` scrubs API keys, Bearer/Basic tokens, JWTs, PEM keys, and URL credentials with a zero-network payload preview.
- **Pure-Rust Cryptography & TLS**: S3 SigV4, WebDAV, FTPS, SFTP, and APK/PE X.509 certificate verification are all built on pure Rust + `ring`, eliminating OpenSSL native dependencies.

---

## License

This project is licensed exclusively under the **[MITNC](LICENSE)** custom license (MIT + Anthropic Exclusion). See [LICENSE](LICENSE) for full terms.
