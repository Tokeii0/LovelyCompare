# LovelyCompare

A high-performance, cross-platform file, folder, text, 3-way merge, table, structured data, binary/hex, and image comparison & synchronization suite built with **Rust** and **GPUI Kit 1.1**.

## Workspace Layout

- `crates/lc-core` — Domain models, `VfsUri` parser/formatter, 4 built-in theme palettes (`Precision Dark`, `Precision Light`, `Warm Paper`, `Warm Charcoal`), Chinese/English localization (`zh-CN` / `en-US`), `%APPDATA%\LovelyCompare` persistence (`ConfigStore`), grammar & file-format rules, and HTML/Markdown/JSON/Unified Patch report exporters.
- `crates/lc-diff` — Myers/Patience/Histogram text diff, inline word/char diff, move detection, 3-way merge, Tree-sitter AST semantic diff, multi-encoding & EOL handling.
- `crates/lc-vfs` — Unified `VfsProvider` (`file://`, `zip://`, `tar://`, `sftp://`, `git://`), `.gitignore` filtering, parallel BLAKE3 scanning, and Dry-Run safe synchronization with system Recycle Bin support.
- `crates/lc-data` — Table compare (CSV/TSV/Excel with key-column matching & tolerance), structured data compare (JSON/YAML/TOML/XML), Hex/Binary mmap compare + Data Inspector, and 4-mode Image compare (Side-by-Side, Split Curtain, Onion-Skin, Pixel Diff Heatmap + SSIM/PSNR).
- `crates/lc-ai` — OpenAI-compatible BYOK assistant (manual-trigger-only privacy policy).
- `crates/lc-cli` — Clap CLI, `git difftool` / `git mergetool` compatibility, headless report generation, and `git-setup`.
- `crates/lc-app` — Desktop GUI binary (`lovelycompare`) built on `gpui-kit = "1.1"` (default `gpui-pre` backend; optional `--features gpui-fast` backend).

## Building & Testing

```powershell
# Type-check entire workspace (default gpui-pre backend)
cargo check --workspace

# Run lc-core unit tests
cargo test -p lc-core

# Build with optional gpui-fast backend
cargo check -p lc-app --no-default-features --features gpui-fast

# Release build
cargo build --release
```

See [docs/gpui-kit-api.md](docs/gpui-kit-api.md) for the verified GPUI Kit 1.1 API reference.
