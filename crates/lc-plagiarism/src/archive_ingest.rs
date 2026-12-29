//! Universal streaming multi-format archive ingestion for `lc-plagiarism`.
//!
//! Supports:
//! - ZIP-family containers (`.zip`, `.jar`, `.war`, `.ear`, `.aar`, `.apk`, `.aab`, `.xapk`,
//!   `.ipa`, `.whl`, `.nupkg`, `.xpi`, `.crx`, `.cbz`) with UTF-8 + GBK/GB18030 filename decoding
//! - TAR-family archives (`.tar`, `.tar.gz`, `.tgz`, `.tar.bz2`, `.tbz2`, `.tbz`, `.tar.xz`,
//!   `.txz`, `.tar.zst`, `.tzst`, `.tar.lzma`, `.tlz`)
//! - 7z archives (`.7z`, pure-Rust `sevenz-rust2`)
//! - RAR4 & RAR5 archives (`.rar`, pure-Rust `unrar-rs`)
//! - Single-file compressed streams (`.gz`, `.bz2`, `.xz`, `.zst`) with inner extension inference
//!   (e.g., `html/index.html.gz` -> `.html`, `html/static/js/*.js.gz` -> `.js`)
//! - Docker / OCI `.tar` archives AND extracted OCI directories (`blobs/sha256/<hex>`), streaming
//!   through multi-hundred-MB uncompressed/gzip/zstd TAR layers in constant memory without counting
//!   skipped OS binaries toward the extracted text byte cap.

use std::fs::File;
use std::io::{self, BufReader, Cursor, Read, Seek, Write};
use std::path::Path;
use std::sync::atomic::AtomicBool;

use flate2::read::MultiGzDecoder;
use lc_core::{
    is_archive_file_path, is_single_compressed_path, is_tar_family_path, is_zip_family_path,
};
use sevenz_rust2::{ArchiveReader, EntryDecision, Password};
use unrar_rs::{MemberInfo, RarArchive};
use zip::ZipArchive;

use crate::batch::{
    RawCollectedFile, check_cancelled, decode_text_bytes, is_office_doc_path, looks_binary,
    matches_extension_filter, sanitize_archive_entry_path,
};
use crate::engine::SimilarityConfig;
use crate::hash::{EvidenceDigest, compute_digest_bytes, count_lines_bytes};
use crate::tokenizer::SourceLanguage;
use crate::{PlagiarismError, PlagiarismResult};

/// Maximum cumulative **actually extracted** text/source/document bytes from a single archive tree
/// (zip-bomb protection; skipped binary blobs and container stream bytes do NOT consume this cap).
pub(crate) const MAX_ARCHIVE_TOTAL_TEXT_BYTES: u64 = 256 * 1024 * 1024;
/// Maximum nested archive recursion depth (e.g. OCI `.tar` -> layer tar -> `app.jar` -> nested `.jar`).
pub(crate) const MAX_ARCHIVE_DEPTH: usize = 4;
/// Maximum size in bytes of a nested seekable archive (`.zip`/`.jar`/`.7z`/`.rar`) buffered in memory.
const MAX_NESTED_SEEKABLE_ARCHIVE_BYTES: u64 = 128 * 1024 * 1024;
/// Maximum total entries visited per top-level archive tree (protects against entry-count bombs).
const MAX_ARCHIVE_ENTRIES: usize = 250_000;
/// Memory limit (KiB) for XZ / LZMA decoders.
const XZ_MEM_LIMIT_KB: u32 = 128 * 1024;
/// Memory limit (KiB) for 7z header + decoder models.
const SEVENZ_MEM_LIMIT_KB: usize = 256 * 1024;

/// Shared safety & zip-bomb budget threaded through an archive and all of its nested layers.
#[derive(Debug, Default)]
pub(crate) struct ArchiveBudget {
    pub extracted_text_bytes: u64,
    pub entries_visited: usize,
    pub limit_hit: bool,
}

impl ArchiveBudget {
    fn record_entry(&mut self) -> bool {
        self.entries_visited = self.entries_visited.saturating_add(1);
        if self.entries_visited > MAX_ARCHIVE_ENTRIES {
            self.limit_hit = true;
            false
        } else {
            true
        }
    }

    fn charge_text_bytes(&mut self, bytes: u64) -> bool {
        self.extracted_text_bytes = self.extracted_text_bytes.saturating_add(bytes);
        if self.extracted_text_bytes > MAX_ARCHIVE_TOTAL_TEXT_BYTES {
            self.limit_hit = true;
            false
        } else {
            true
        }
    }
}

/// Supported TAR stream compression wrappers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TarCompression {
    Plain,
    Gzip,
    Bzip2,
    Xz,
    Zstd,
    Lzma,
}

/// Supported single-file stream compression wrappers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SingleCompression {
    Gzip,
    Bzip2,
    Xz,
    Zstd,
}

impl SingleCompression {
    const fn scheme(self) -> &'static str {
        match self {
            Self::Gzip => "gz",
            Self::Bzip2 => "bz2",
            Self::Xz => "xz",
            Self::Zstd => "zst",
        }
    }
}

/// Detected archive container or single-stream compression kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ArchiveKind {
    Zip,
    Tar(TarCompression),
    SevenZ,
    Rar,
    SingleCompressed(SingleCompression),
}

/// Returns `true` if `path` matches any archive or single-compressed file format supported by
/// `lc-plagiarism` (excluding Office documents such as `.docx` / `.pptx`).
pub(crate) fn is_supported_archive_path(path: &Path) -> bool {
    if is_office_doc_path(path) {
        return false;
    }
    is_archive_file_path(path)
}

/// Returns `true` if a normalized relative path or archive entry path looks like a Docker/OCI
/// content-addressed blob (`blobs/sha256/<hex>`).
pub(crate) fn is_oci_blob_path(normalized_path: &str) -> bool {
    let lower = normalized_path.to_ascii_lowercase();
    lower.starts_with("blobs/sha256/") || lower.contains("/blobs/sha256/")
}

/// Classify archive format from its filename extension(s).
pub(crate) fn archive_kind_from_path(path: &Path) -> Option<ArchiveKind> {
    if is_office_doc_path(path) {
        return None;
    }
    if is_tar_family_path(path) {
        return Some(ArchiveKind::Tar(tar_compression_from_path(path)));
    }
    if is_single_compressed_path(path) {
        return single_compression_from_path(path).map(ArchiveKind::SingleCompressed);
    }
    if is_zip_family_path(path) {
        return Some(ArchiveKind::Zip);
    }
    let ext = path.extension()?.to_str()?;
    if ext.eq_ignore_ascii_case("7z") {
        Some(ArchiveKind::SevenZ)
    } else if ext.eq_ignore_ascii_case("rar") {
        Some(ArchiveKind::Rar)
    } else {
        None
    }
}

fn tar_compression_from_path(path: &Path) -> TarCompression {
    let name = path
        .file_name()
        .map(|s| s.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    if name.ends_with(".tar.gz") || name.ends_with(".tgz") {
        TarCompression::Gzip
    } else if name.ends_with(".tar.bz2") || name.ends_with(".tbz2") || name.ends_with(".tbz") {
        TarCompression::Bzip2
    } else if name.ends_with(".tar.xz") || name.ends_with(".txz") {
        TarCompression::Xz
    } else if name.ends_with(".tar.zst") || name.ends_with(".tzst") {
        TarCompression::Zstd
    } else if name.ends_with(".tar.lzma") || name.ends_with(".tlz") {
        TarCompression::Lzma
    } else {
        TarCompression::Plain
    }
}

fn single_compression_from_path(path: &Path) -> Option<SingleCompression> {
    let ext = path.extension()?.to_str()?;
    if ext.eq_ignore_ascii_case("gz") {
        Some(SingleCompression::Gzip)
    } else if ext.eq_ignore_ascii_case("bz2") {
        Some(SingleCompression::Bzip2)
    } else if ext.eq_ignore_ascii_case("xz") {
        Some(SingleCompression::Xz)
    } else if ext.eq_ignore_ascii_case("zst") {
        Some(SingleCompression::Zstd)
    } else {
        None
    }
}

/// Strip a single-stream compression suffix (`.gz`, `.bz2`, `.xz`, `.zst`) from `path`, returning
/// `(compression, inner_path)` when a non-empty stem remains.
pub(crate) fn strip_single_compression_ext(path: &str) -> Option<(SingleCompression, &str)> {
    let lower = path.to_ascii_lowercase();
    let (kind, suffix_len) = if lower.ends_with(".gz") {
        (SingleCompression::Gzip, 3)
    } else if lower.ends_with(".bz2") {
        (SingleCompression::Bzip2, 4)
    } else if lower.ends_with(".xz") {
        (SingleCompression::Xz, 3)
    } else if lower.ends_with(".zst") {
        (SingleCompression::Zstd, 4)
    } else {
        return None;
    };
    if path.len() <= suffix_len {
        return None;
    }
    let stripped = &path[..path.len() - suffix_len];
    if stripped.is_empty() || stripped.ends_with('/') {
        return None;
    }
    Some((kind, stripped))
}

// =============================================================================
// Magic-Byte Detection & Filename Decoding (UTF-8 + GBK/GB18030)
// =============================================================================

fn looks_like_zip(head: &[u8]) -> bool {
    head.starts_with(b"PK\x03\x04")
        || head.starts_with(b"PK\x05\x06")
        || head.starts_with(b"PK\x07\x08")
}

fn looks_like_7z(head: &[u8]) -> bool {
    head.starts_with(&[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C])
}

fn looks_like_rar(head: &[u8]) -> bool {
    head.starts_with(&[0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x01, 0x00])
        || head.starts_with(&[0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x00])
}

fn looks_like_gzip(head: &[u8]) -> bool {
    head.starts_with(&[0x1F, 0x8B])
}

fn looks_like_bzip2(head: &[u8]) -> bool {
    head.len() >= 4 && &head[..3] == b"BZh" && (b'1'..=b'9').contains(&head[3])
}

fn looks_like_xz(head: &[u8]) -> bool {
    head.starts_with(&[0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00])
}

fn looks_like_zstd(head: &[u8]) -> bool {
    head.starts_with(&[0x28, 0xB5, 0x2F, 0xFD])
}

/// Validate whether a 512-byte prefix is a POSIX USTAR, GNU TAR, PAX, or legacy V7 TAR header.
pub(crate) fn looks_like_tar_header(block: &[u8]) -> bool {
    if block.len() < 512 {
        return false;
    }
    let header = &block[..512];
    if !header.iter().any(|&b| b != 0) {
        return false;
    }

    let stored_checksum = match parse_tar_octal(&header[148..156]) {
        Some(v) => v,
        None => return false,
    };

    let mut unsigned_sum: u64 = 0;
    let mut signed_sum: i64 = 0;
    for (idx, &b) in header.iter().enumerate() {
        let effective = if (148..156).contains(&idx) { b' ' } else { b };
        unsigned_sum += u64::from(effective);
        signed_sum += i64::from(effective as i8);
    }

    let checksum_ok =
        unsigned_sum == stored_checksum || (signed_sum >= 0 && signed_sum as u64 == stored_checksum);
    if !checksum_ok {
        return false;
    }

    let has_ustar = &header[257..263] == b"ustar\0" || &header[257..263] == b"ustar ";
    if has_ustar {
        return true;
    }

    // Legacy V7 tar fallback: non-empty printable filename + valid octal size field.
    header[0] != 0
        && parse_tar_octal(&header[124..136]).is_some()
        && header[..100]
            .iter()
            .take_while(|&&b| b != 0)
            .all(|&b| b >= 0x20 || b == b'\t')
}

fn parse_tar_octal(field: &[u8]) -> Option<u64> {
    let trimmed = field
        .iter()
        .copied()
        .skip_while(|&b| b == b' ' || b == 0)
        .take_while(|&b| b != 0 && b != b' ')
        .collect::<Vec<u8>>();
    if trimmed.is_empty() {
        return None;
    }
    let mut val: u64 = 0;
    for b in trimmed {
        if !(b'0'..=b'7').contains(&b) {
            return None;
        }
        val = val.checked_mul(8)?.checked_add(u64::from(b - b'0'))?;
    }
    Some(val)
}

/// Probe a file on disk by magic bytes (without reading the whole file) to detect archive containers,
/// including extensionless Docker/OCI `blobs/sha256/*` TAR/GZIP-TAR/ZSTD-TAR layers.
pub(crate) fn detect_archive_kind_from_file(path: &Path) -> Option<ArchiveKind> {
    if is_office_doc_path(path) {
        return None;
    }
    let mut file = File::open(path).ok()?;
    let mut head = [0u8; 512];
    let n = read_up_to(&mut file, &mut head).ok()?;
    let slice = &head[..n];

    if looks_like_tar_header(slice) {
        return Some(ArchiveKind::Tar(TarCompression::Plain));
    }
    if looks_like_zip(slice) {
        return Some(ArchiveKind::Zip);
    }
    if looks_like_7z(slice) {
        return Some(ArchiveKind::SevenZ);
    }
    if looks_like_rar(slice) {
        return Some(ArchiveKind::Rar);
    }
    if looks_like_gzip(slice) {
        if compressed_file_contains_tar(path, TarCompression::Gzip) {
            return Some(ArchiveKind::Tar(TarCompression::Gzip));
        }
        return None;
    }
    if looks_like_zstd(slice) {
        if compressed_file_contains_tar(path, TarCompression::Zstd) {
            return Some(ArchiveKind::Tar(TarCompression::Zstd));
        }
        return None;
    }
    if looks_like_bzip2(slice) {
        if compressed_file_contains_tar(path, TarCompression::Bzip2) {
            return Some(ArchiveKind::Tar(TarCompression::Bzip2));
        }
        return None;
    }
    if looks_like_xz(slice) {
        if compressed_file_contains_tar(path, TarCompression::Xz) {
            return Some(ArchiveKind::Tar(TarCompression::Xz));
        }
        return None;
    }
    None
}

fn compressed_file_contains_tar(path: &Path, comp: TarCompression) -> bool {
    let Ok(file) = File::open(path) else {
        return false;
    };
    let reader = BufReader::new(file);
    let mut head = [0u8; 512];
    let n = match comp {
        TarCompression::Gzip => {
            let mut dec = MultiGzDecoder::new(reader);
            read_up_to(&mut dec, &mut head).unwrap_or(0)
        }
        TarCompression::Bzip2 => {
            let mut dec = bzip2_rs::DecoderReader::new(reader);
            read_up_to(&mut dec, &mut head).unwrap_or(0)
        }
        TarCompression::Xz => {
            let mut dec = lzma_rust2::XzReader::new_mem_limit(reader, true, XZ_MEM_LIMIT_KB);
            read_up_to(&mut dec, &mut head).unwrap_or(0)
        }
        TarCompression::Zstd => match ruzstd::decoding::StreamingDecoder::new(reader) {
            Ok(mut dec) => read_up_to(&mut dec, &mut head).unwrap_or(0),
            Err(_) => 0,
        },
        TarCompression::Plain | TarCompression::Lzma => 0,
    };
    looks_like_tar_header(&head[..n])
}

/// Decode raw archive entry filename bytes: try strict UTF-8 first, then GBK/GB18030
/// (fixing Chinese Windows ZIPs whose UTF-8 flag bit 11 is unset), then Windows-1252.
pub(crate) fn decode_archive_entry_name(raw: &[u8]) -> String {
    if let Ok(s) = std::str::from_utf8(raw) {
        return s.to_string();
    }
    let (decoded, _, had_errors) = encoding_rs::GB18030.decode(raw);
    if !had_errors {
        return decoded.into_owned();
    }
    let (fallback, _, _) = encoding_rs::WINDOWS_1252.decode(raw);
    fallback.into_owned()
}

fn read_up_to<R: Read + ?Sized>(reader: &mut R, buf: &mut [u8]) -> io::Result<usize> {
    let mut total = 0;
    while total < buf.len() {
        match reader.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(total)
}

fn leaf_name(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

fn format_entry_id(prefix: &str, archive_name: &str, clean_name: &str) -> String {
    if prefix.is_empty() {
        format!("{archive_name}!{clean_name}")
    } else {
        format!("{prefix}{clean_name}")
    }
}

fn format_nested_prefix(prefix: &str, clean_name: &str) -> String {
    if prefix.is_empty() {
        format!("{clean_name}!")
    } else {
        format!("{prefix}{clean_name}!")
    }
}

// =============================================================================
// Top-Level Public Dispatch Entry Points
// =============================================================================

/// Collect source/document files from any supported archive file on disk (detected by extension
/// first, with magic-byte fallback).
#[allow(clippy::too_many_arguments)]
pub(crate) fn collect_archive_file(
    path: &Path,
    prefix: &str,
    config: &SimilarityConfig,
    explicit_source: bool,
    out: &mut Vec<RawCollectedFile>,
    skipped: &mut Vec<String>,
    cancel: Option<&AtomicBool>,
) -> PlagiarismResult<()> {
    let Some(kind) = archive_kind_from_path(path).or_else(|| detect_archive_kind_from_file(path))
    else {
        return Err(PlagiarismError::Archive(format!(
            "{}: unsupported or unrecognized archive format",
            path.display()
        )));
    };
    collect_archive_file_with_kind(path, kind, prefix, config, explicit_source, out, skipped, cancel)
}

/// Collect source/document files from an archive file on disk whose [`ArchiveKind`] is known.
#[allow(clippy::too_many_arguments)]
pub(crate) fn collect_archive_file_with_kind(
    path: &Path,
    kind: ArchiveKind,
    prefix: &str,
    config: &SimilarityConfig,
    explicit_source: bool,
    out: &mut Vec<RawCollectedFile>,
    skipped: &mut Vec<String>,
    cancel: Option<&AtomicBool>,
) -> PlagiarismResult<()> {
    let mut budget = ArchiveBudget::default();
    match kind {
        ArchiveKind::Zip => {
            collect_zip_file_with_budget(path, prefix, config, out, skipped, cancel, 0, &mut budget)
        }
        ArchiveKind::Tar(comp) => collect_tar_file_with_budget(
            path,
            comp,
            prefix,
            config,
            out,
            skipped,
            cancel,
            0,
            &mut budget,
        ),
        ArchiveKind::SevenZ => {
            collect_7z_file_with_budget(path, prefix, config, out, skipped, cancel, 0, &mut budget)
        }
        ArchiveKind::Rar => {
            collect_rar_file_with_budget(path, prefix, config, out, skipped, cancel, 0, &mut budget)
        }
        ArchiveKind::SingleCompressed(comp) => collect_single_compressed_file_with_budget(
            path,
            comp,
            prefix,
            config,
            explicit_source,
            out,
            skipped,
            cancel,
            0,
            &mut budget,
        ),
    }
}

/// Backwards-compatible entry point for `CodeSource::ZipFile`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn collect_zip_file(
    path: &Path,
    prefix: &str,
    config: &SimilarityConfig,
    out: &mut Vec<RawCollectedFile>,
    skipped: &mut Vec<String>,
    cancel: Option<&AtomicBool>,
) -> PlagiarismResult<()> {
    let mut budget = ArchiveBudget::default();
    collect_zip_file_with_budget(path, prefix, config, out, skipped, cancel, 0, &mut budget)
}

/// Backwards-compatible entry point for `CodeSource::ZipBytes`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn collect_zip_bytes(
    archive_name: &str,
    bytes: &[u8],
    prefix: &str,
    config: &SimilarityConfig,
    out: &mut Vec<RawCollectedFile>,
    skipped: &mut Vec<String>,
    cancel: Option<&AtomicBool>,
) -> PlagiarismResult<()> {
    let mut budget = ArchiveBudget::default();
    collect_zip_bytes_with_budget(
        archive_name,
        bytes,
        prefix,
        config,
        out,
        skipped,
        cancel,
        0,
        &mut budget,
    )
}

// =============================================================================
// ZIP-Family Archives (.zip, .jar, .war, .ear, .aar, .apk, .whl, .nupkg, ...)
// =============================================================================

#[allow(clippy::too_many_arguments)]
fn collect_zip_file_with_budget(
    path: &Path,
    prefix: &str,
    config: &SimilarityConfig,
    out: &mut Vec<RawCollectedFile>,
    skipped: &mut Vec<String>,
    cancel: Option<&AtomicBool>,
    depth: usize,
    budget: &mut ArchiveBudget,
) -> PlagiarismResult<()> {
    let file = File::open(path)?;
    let reader = BufReader::new(file);
    let archive_name = path.to_string_lossy().into_owned();
    let archive = ZipArchive::new(reader)
        .map_err(|e| PlagiarismError::Archive(format!("{archive_name}: {e}")))?;
    extract_zip_archive(
        archive,
        &archive_name,
        prefix,
        config,
        out,
        skipped,
        cancel,
        depth,
        budget,
    )
}

#[allow(clippy::too_many_arguments)]
fn collect_zip_bytes_with_budget(
    archive_name: &str,
    bytes: &[u8],
    prefix: &str,
    config: &SimilarityConfig,
    out: &mut Vec<RawCollectedFile>,
    skipped: &mut Vec<String>,
    cancel: Option<&AtomicBool>,
    depth: usize,
    budget: &mut ArchiveBudget,
) -> PlagiarismResult<()> {
    let cursor = Cursor::new(bytes);
    let archive = ZipArchive::new(cursor)
        .map_err(|e| PlagiarismError::Archive(format!("{archive_name}: {e}")))?;
    extract_zip_archive(
        archive,
        archive_name,
        prefix,
        config,
        out,
        skipped,
        cancel,
        depth,
        budget,
    )
}

#[allow(clippy::too_many_arguments)]
fn extract_zip_archive<R: Read + Seek>(
    mut archive: ZipArchive<R>,
    archive_name: &str,
    prefix: &str,
    config: &SimilarityConfig,
    out: &mut Vec<RawCollectedFile>,
    skipped: &mut Vec<String>,
    cancel: Option<&AtomicBool>,
    depth: usize,
    budget: &mut ArchiveBudget,
) -> PlagiarismResult<()> {
    let entry_count = archive.len();

    for idx in 0..entry_count {
        check_cancelled(cancel)?;
        if budget.limit_hit {
            break;
        }
        if !budget.record_entry() {
            skipped.push(format!(
                "{archive_name} (archive entry count limit reached)"
            ));
            break;
        }

        let mut entry = match archive.by_index(idx) {
            Ok(e) => e,
            Err(err) => {
                skipped.push(format!("{archive_name}!#{idx} (zip entry error: {err})"));
                continue;
            }
        };

        let raw_name = decode_archive_entry_name(entry.name_raw());
        if raw_name.ends_with('/') || (entry.is_dir() && entry.size() == 0) {
            continue;
        }
        let Some(clean_name) = sanitize_archive_entry_path(&raw_name) else {
            skipped.push(format!(
                "{archive_name}!{raw_name} (rejected unsafe archive path)"
            ));
            continue;
        };

        let declared_size = entry.size();
        let entry_path = Path::new(&clean_name);

        // 1. Office / PDF documents (checked BEFORE archive sniffing since .docx/.pptx are ZIPs).
        if is_office_doc_path(entry_path) {
            if !matches_extension_filter(entry_path, config) {
                continue;
            }
            if declared_size > config.max_file_bytes {
                skipped.push(format!(
                    "{archive_name}!{clean_name} (exceeds max_file_bytes)"
                ));
                continue;
            }
            let Some(buf) = read_bounded_entry(
                &mut entry,
                config.max_file_bytes,
                declared_size,
                archive_name,
                &clean_name,
                skipped,
            ) else {
                continue;
            };
            let id = format_entry_id(prefix, archive_name, &clean_name);
            let origin = format!("zip://{archive_name}!{clean_name}");
            ingest_office_bytes(&clean_name, id, origin, &buf, out, skipped, budget);
            continue;
        }

        // 2. Single-file compressed entry (e.g., `html/index.html.gz`, `html/static/js/*.js.gz`).
        if let Some((comp, inner_path)) = strip_single_compression_ext(&clean_name)
            && !is_tar_family_path(entry_path)
        {
            handle_nested_single_compressed(
                &mut entry,
                comp,
                inner_path,
                archive_name,
                &clean_name,
                prefix,
                "zip",
                config,
                out,
                skipped,
                cancel,
                depth,
                budget,
            )?;
            continue;
        }

        // 3. Nested multi-file archive (.tar*, .zip/.jar/.war, .7z, .rar).
        if let Some(nested_kind) = archive_kind_from_path(entry_path) {
            handle_nested_archive_from_reader(
                &mut entry,
                nested_kind,
                declared_size,
                archive_name,
                &clean_name,
                prefix,
                config,
                out,
                skipped,
                cancel,
                depth,
                budget,
            )?;
            continue;
        }

        // 4. Regular source/text file.
        if !matches_extension_filter(entry_path, config) {
            continue;
        }
        if declared_size > config.max_file_bytes {
            skipped.push(format!(
                "{archive_name}!{clean_name} (exceeds max_file_bytes)"
            ));
            continue;
        }
        let Some(buf) = read_bounded_entry(
            &mut entry,
            config.max_file_bytes,
            declared_size,
            archive_name,
            &clean_name,
            skipped,
        ) else {
            continue;
        };

        let id = format_entry_id(prefix, archive_name, &clean_name);
        let origin = format!("zip://{archive_name}!{clean_name}");
        ingest_plain_bytes(&clean_name, id, origin, &buf, out, skipped, budget);
    }

    Ok(())
}

// =============================================================================
// TAR-Family Archives & Streaming Docker/OCI Layer Extraction
// =============================================================================

#[allow(clippy::too_many_arguments)]
fn collect_tar_file_with_budget(
    path: &Path,
    comp: TarCompression,
    prefix: &str,
    config: &SimilarityConfig,
    out: &mut Vec<RawCollectedFile>,
    skipped: &mut Vec<String>,
    cancel: Option<&AtomicBool>,
    depth: usize,
    budget: &mut ArchiveBudget,
) -> PlagiarismResult<()> {
    let file = File::open(path)?;
    let mut reader = BufReader::with_capacity(64 * 1024, file);
    let archive_name = path.to_string_lossy().into_owned();
    extract_tar_from_reader(
        &mut reader,
        comp,
        &archive_name,
        prefix,
        config,
        out,
        skipped,
        cancel,
        depth,
        budget,
    )
}

#[allow(clippy::too_many_arguments)]
fn extract_tar_from_reader(
    reader: &mut dyn Read,
    comp: TarCompression,
    archive_name: &str,
    prefix: &str,
    config: &SimilarityConfig,
    out: &mut Vec<RawCollectedFile>,
    skipped: &mut Vec<String>,
    cancel: Option<&AtomicBool>,
    depth: usize,
    budget: &mut ArchiveBudget,
) -> PlagiarismResult<()> {
    match comp {
        TarCompression::Plain => extract_tar_archive(
            reader,
            archive_name,
            prefix,
            config,
            out,
            skipped,
            cancel,
            depth,
            budget,
        ),
        TarCompression::Gzip => {
            let mut dec = MultiGzDecoder::new(reader);
            extract_tar_archive(
                &mut dec,
                archive_name,
                prefix,
                config,
                out,
                skipped,
                cancel,
                depth,
                budget,
            )
        }
        TarCompression::Bzip2 => {
            let mut dec = bzip2_rs::DecoderReader::new(reader);
            extract_tar_archive(
                &mut dec,
                archive_name,
                prefix,
                config,
                out,
                skipped,
                cancel,
                depth,
                budget,
            )
        }
        TarCompression::Xz => {
            let mut dec = lzma_rust2::XzReader::new_mem_limit(reader, true, XZ_MEM_LIMIT_KB);
            extract_tar_archive(
                &mut dec,
                archive_name,
                prefix,
                config,
                out,
                skipped,
                cancel,
                depth,
                budget,
            )
        }
        TarCompression::Zstd => {
            let mut dec = ruzstd::decoding::StreamingDecoder::new(reader)
                .map_err(|e| PlagiarismError::Archive(format!("{archive_name} (zstd): {e}")))?;
            extract_tar_archive(
                &mut dec,
                archive_name,
                prefix,
                config,
                out,
                skipped,
                cancel,
                depth,
                budget,
            )
        }
        TarCompression::Lzma => {
            let mut dec = lzma_rust2::LzmaReader::new_mem_limit(reader, XZ_MEM_LIMIT_KB, None)
                .map_err(|e| PlagiarismError::Archive(format!("{archive_name} (lzma): {e}")))?;
            extract_tar_archive(
                &mut dec,
                archive_name,
                prefix,
                config,
                out,
                skipped,
                cancel,
                depth,
                budget,
            )
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn extract_tar_archive(
    reader: &mut dyn Read,
    archive_name: &str,
    prefix: &str,
    config: &SimilarityConfig,
    out: &mut Vec<RawCollectedFile>,
    skipped: &mut Vec<String>,
    cancel: Option<&AtomicBool>,
    depth: usize,
    budget: &mut ArchiveBudget,
) -> PlagiarismResult<()> {
    let mut archive = tar::Archive::new(reader);
    let entries = archive
        .entries()
        .map_err(|e| PlagiarismError::Archive(format!("{archive_name}: {e}")))?;

    for entry_res in entries {
        check_cancelled(cancel)?;
        if budget.limit_hit {
            break;
        }
        if !budget.record_entry() {
            skipped.push(format!(
                "{archive_name} (archive entry count limit reached)"
            ));
            break;
        }

        let mut entry = match entry_res {
            Ok(e) => e,
            Err(err) => {
                skipped.push(format!("{archive_name} (tar entry error: {err})"));
                break;
            }
        };

        if !entry.header().entry_type().is_file() {
            continue;
        }

        let raw_name = decode_archive_entry_name(&entry.path_bytes());
        let Some(clean_name) = sanitize_archive_entry_path(&raw_name) else {
            skipped.push(format!(
                "{archive_name}!{raw_name} (rejected unsafe archive path)"
            ));
            continue;
        };

        let declared_size = entry.size();
        let entry_path = Path::new(&clean_name);

        // 1. Office / PDF documents.
        if is_office_doc_path(entry_path) {
            if !matches_extension_filter(entry_path, config) {
                continue;
            }
            if declared_size > config.max_file_bytes {
                skipped.push(format!(
                    "{archive_name}!{clean_name} (exceeds max_file_bytes)"
                ));
                continue;
            }
            let Some(buf) = read_bounded_entry(
                &mut entry,
                config.max_file_bytes,
                declared_size,
                archive_name,
                &clean_name,
                skipped,
            ) else {
                continue;
            };
            let id = format_entry_id(prefix, archive_name, &clean_name);
            let origin = format!("tar://{archive_name}!{clean_name}");
            ingest_office_bytes(&clean_name, id, origin, &buf, out, skipped, budget);
            continue;
        }

        // 2. Single-file compressed entry (e.g., `usr/share/nginx/html/index.html.gz` inside OCI layer!).
        if let Some((comp, inner_path)) = strip_single_compression_ext(&clean_name)
            && !is_tar_family_path(entry_path)
        {
            handle_nested_single_compressed(
                &mut entry,
                comp,
                inner_path,
                archive_name,
                &clean_name,
                prefix,
                "tar",
                config,
                out,
                skipped,
                cancel,
                depth,
                budget,
            )?;
            continue;
        }

        // 3. Nested archive with explicit extension (.tar*, .zip/.jar/.war, .7z, .rar).
        if let Some(nested_kind) = archive_kind_from_path(entry_path) {
            handle_nested_archive_from_reader(
                &mut entry,
                nested_kind,
                declared_size,
                archive_name,
                &clean_name,
                prefix,
                config,
                out,
                skipped,
                cancel,
                depth,
                budget,
            )?;
            continue;
        }

        // 4. Extensionless entry: Docker/OCI `blobs/sha256/<hex>` or extensionless TAR/GZIP/ZSTD layer!
        //    Peeks at most 512 bytes and chains directly into `&mut entry` for zero-copy streaming.
        if entry_path.extension().is_none() && depth < MAX_ARCHIVE_DEPTH && declared_size >= 263 {
            let probe_oci = is_oci_blob_path(&clean_name) || depth == 0;
            if probe_oci || declared_size >= 512 {
                probe_and_stream_extensionless_tar_entry(
                    &mut entry,
                    archive_name,
                    &clean_name,
                    declared_size,
                    prefix,
                    probe_oci,
                    config,
                    out,
                    skipped,
                    cancel,
                    depth,
                    budget,
                )?;
            }
            continue;
        }

        // 5. Regular matching source/text file.
        if !matches_extension_filter(entry_path, config) {
            continue;
        }
        if declared_size > config.max_file_bytes {
            skipped.push(format!(
                "{archive_name}!{clean_name} (exceeds max_file_bytes)"
            ));
            continue;
        }
        let Some(buf) = read_bounded_entry(
            &mut entry,
            config.max_file_bytes,
            declared_size,
            archive_name,
            &clean_name,
            skipped,
        ) else {
            continue;
        };

        let id = format_entry_id(prefix, archive_name, &clean_name);
        let origin = format!("tar://{archive_name}!{clean_name}");
        ingest_plain_bytes(&clean_name, id, origin, &buf, out, skipped, budget);
    }

    Ok(())
}

/// Peek up to 512 bytes of an extensionless TAR entry (such as a Docker/OCI `blobs/sha256/<hex>`
/// layer) and, if its magic bytes indicate an uncompressed TAR, GZIP-TAR, ZSTD-TAR, BZ2-TAR,
/// XZ-TAR, or ZIP container, stream directly into it without buffering large TAR layers in RAM!
#[allow(clippy::too_many_arguments)]
fn probe_and_stream_extensionless_tar_entry(
    entry: &mut dyn Read,
    archive_name: &str,
    clean_name: &str,
    declared_size: u64,
    prefix: &str,
    is_oci_candidate: bool,
    config: &SimilarityConfig,
    out: &mut Vec<RawCollectedFile>,
    skipped: &mut Vec<String>,
    cancel: Option<&AtomicBool>,
    depth: usize,
    budget: &mut ArchiveBudget,
) -> PlagiarismResult<()> {
    let mut head = [0u8; 512];
    let n = match read_up_to(entry, &mut head) {
        Ok(n) => n,
        Err(err) => {
            skipped.push(format!(
                "{archive_name}!{clean_name} (probe read error: {err})"
            ));
            return Ok(());
        }
    };
    let head_slice = &head[..n];
    let nested_name = format!("{archive_name}!{clean_name}");
    let nested_prefix = format_nested_prefix(prefix, clean_name);

    // Uncompressed TAR layer (standard Docker `docker save` / OCI uncompressed layer).
    if looks_like_tar_header(head_slice) {
        let mut chained = Cursor::new(head_slice).chain(entry);
        let res = extract_tar_archive(
            &mut chained,
            &nested_name,
            &nested_prefix,
            config,
            out,
            skipped,
            cancel,
            depth + 1,
            budget,
        );
        return propagate_cancel_or_skip(res, &nested_name, skipped);
    }

    // GZIP-compressed TAR layer (OCI `application/vnd.oci.image.layer.v1.tar+gzip`).
    if looks_like_gzip(head_slice) {
        let mut gz = MultiGzDecoder::new(Cursor::new(head_slice).chain(entry));
        let mut inner_head = [0u8; 512];
        let m = read_up_to(&mut gz, &mut inner_head).unwrap_or(0);
        if looks_like_tar_header(&inner_head[..m]) {
            let mut inner_chained = Cursor::new(&inner_head[..m]).chain(&mut gz);
            let res = extract_tar_archive(
                &mut inner_chained,
                &nested_name,
                &nested_prefix,
                config,
                out,
                skipped,
                cancel,
                depth + 1,
                budget,
            );
            return propagate_cancel_or_skip(res, &nested_name, skipped);
        }
        return Ok(());
    }

    // ZSTD-compressed OCI layer (`application/vnd.oci.image.layer.v1.tar+zstd`).
    if looks_like_zstd(head_slice) {
        let chained = Cursor::new(head_slice).chain(entry);
        if let Ok(mut zst) = ruzstd::decoding::StreamingDecoder::new(chained) {
            let mut inner_head = [0u8; 512];
            let m = read_up_to(&mut zst, &mut inner_head).unwrap_or(0);
            if looks_like_tar_header(&inner_head[..m]) {
                let mut inner_chained = Cursor::new(&inner_head[..m]).chain(&mut zst);
                let res = extract_tar_archive(
                    &mut inner_chained,
                    &nested_name,
                    &nested_prefix,
                    config,
                    out,
                    skipped,
                    cancel,
                    depth + 1,
                    budget,
                );
                return propagate_cancel_or_skip(res, &nested_name, skipped);
            }
        }
        return Ok(());
    }

    if is_oci_candidate && looks_like_bzip2(head_slice) {
        let mut bz = bzip2_rs::DecoderReader::new(Cursor::new(head_slice).chain(entry));
        let mut inner_head = [0u8; 512];
        let m = read_up_to(&mut bz, &mut inner_head).unwrap_or(0);
        if looks_like_tar_header(&inner_head[..m]) {
            let mut inner_chained = Cursor::new(&inner_head[..m]).chain(&mut bz);
            let res = extract_tar_archive(
                &mut inner_chained,
                &nested_name,
                &nested_prefix,
                config,
                out,
                skipped,
                cancel,
                depth + 1,
                budget,
            );
            return propagate_cancel_or_skip(res, &nested_name, skipped);
        }
        return Ok(());
    }

    if is_oci_candidate && looks_like_xz(head_slice) {
        let mut xz = lzma_rust2::XzReader::new_mem_limit(
            Cursor::new(head_slice).chain(entry),
            true,
            XZ_MEM_LIMIT_KB,
        );
        let mut inner_head = [0u8; 512];
        let m = read_up_to(&mut xz, &mut inner_head).unwrap_or(0);
        if looks_like_tar_header(&inner_head[..m]) {
            let mut inner_chained = Cursor::new(&inner_head[..m]).chain(&mut xz);
            let res = extract_tar_archive(
                &mut inner_chained,
                &nested_name,
                &nested_prefix,
                config,
                out,
                skipped,
                cancel,
                depth + 1,
                budget,
            );
            return propagate_cancel_or_skip(res, &nested_name, skipped);
        }
        return Ok(());
    }

    if is_oci_candidate
        && looks_like_zip(head_slice)
        && declared_size <= MAX_NESTED_SEEKABLE_ARCHIVE_BYTES
    {
        let mut buf = Vec::with_capacity((declared_size as usize).min(1024 * 1024));
        buf.extend_from_slice(head_slice);
        let remaining_cap = MAX_NESTED_SEEKABLE_ARCHIVE_BYTES
            .saturating_sub(n as u64)
            .saturating_add(1);
        if entry.take(remaining_cap).read_to_end(&mut buf).is_ok()
            && buf.len() as u64 <= MAX_NESTED_SEEKABLE_ARCHIVE_BYTES
        {
            let res = collect_zip_bytes_with_budget(
                &nested_name,
                &buf,
                &nested_prefix,
                config,
                out,
                skipped,
                cancel,
                depth + 1,
                budget,
            );
            return propagate_cancel_or_skip(res, &nested_name, skipped);
        }
    }

    Ok(())
}

// =============================================================================
// 7z Archives (sevenz-rust2)
// =============================================================================

#[allow(clippy::too_many_arguments)]
fn collect_7z_file_with_budget(
    path: &Path,
    prefix: &str,
    config: &SimilarityConfig,
    out: &mut Vec<RawCollectedFile>,
    skipped: &mut Vec<String>,
    cancel: Option<&AtomicBool>,
    depth: usize,
    budget: &mut ArchiveBudget,
) -> PlagiarismResult<()> {
    let file = File::open(path)?;
    let archive_name = path.to_string_lossy().into_owned();
    let reader = ArchiveReader::new_with_memory_limit(file, Password::empty(), SEVENZ_MEM_LIMIT_KB)
        .map_err(|e| PlagiarismError::Archive(format!("{archive_name}: {e}")))?;
    extract_7z_archive(
        reader,
        &archive_name,
        prefix,
        config,
        out,
        skipped,
        cancel,
        depth,
        budget,
    )
}

#[allow(clippy::too_many_arguments)]
fn collect_7z_bytes_with_budget(
    archive_name: &str,
    bytes: &[u8],
    prefix: &str,
    config: &SimilarityConfig,
    out: &mut Vec<RawCollectedFile>,
    skipped: &mut Vec<String>,
    cancel: Option<&AtomicBool>,
    depth: usize,
    budget: &mut ArchiveBudget,
) -> PlagiarismResult<()> {
    let cursor = Cursor::new(bytes);
    let reader =
        ArchiveReader::new_with_memory_limit(cursor, Password::empty(), SEVENZ_MEM_LIMIT_KB)
            .map_err(|e| PlagiarismError::Archive(format!("{archive_name}: {e}")))?;
    extract_7z_archive(
        reader,
        archive_name,
        prefix,
        config,
        out,
        skipped,
        cancel,
        depth,
        budget,
    )
}

#[allow(clippy::too_many_arguments)]
fn extract_7z_archive<R: Read + Seek>(
    mut reader: ArchiveReader<R>,
    archive_name: &str,
    prefix: &str,
    config: &SimilarityConfig,
    out: &mut Vec<RawCollectedFile>,
    skipped: &mut Vec<String>,
    cancel: Option<&AtomicBool>,
    depth: usize,
    budget: &mut ArchiveBudget,
) -> PlagiarismResult<()> {
    let mut cancelled = false;

    let res = reader.for_each_entries_with_decision(|entry, data_reader| {
        if check_cancelled(cancel).is_err() {
            cancelled = true;
            return Ok(EntryDecision::Stop);
        }
        if budget.limit_hit {
            return Ok(EntryDecision::Stop);
        }
        if !budget.record_entry() {
            skipped.push(format!(
                "{archive_name} (archive entry count limit reached)"
            ));
            return Ok(EntryDecision::Stop);
        }
        if entry.is_directory() || !entry.has_stream() || entry.is_anti_item() {
            return Ok(EntryDecision::Continue);
        }

        let Some(clean_name) = sanitize_archive_entry_path(entry.name()) else {
            skipped.push(format!(
                "{archive_name}!{} (rejected unsafe archive path)",
                entry.name()
            ));
            return Ok(EntryDecision::Continue);
        };

        let declared_size = entry.size();
        let entry_path = Path::new(&clean_name);

        // 1. Office / PDF documents.
        if is_office_doc_path(entry_path) {
            if !matches_extension_filter(entry_path, config) {
                return Ok(EntryDecision::Continue);
            }
            if declared_size > config.max_file_bytes {
                skipped.push(format!(
                    "{archive_name}!{clean_name} (exceeds max_file_bytes)"
                ));
                return Ok(EntryDecision::Continue);
            }
            if let Some(buf) = read_bounded_entry(
                data_reader,
                config.max_file_bytes,
                declared_size,
                archive_name,
                &clean_name,
                skipped,
            ) {
                let id = format_entry_id(prefix, archive_name, &clean_name);
                let origin = format!("7z://{archive_name}!{clean_name}");
                ingest_office_bytes(&clean_name, id, origin, &buf, out, skipped, budget);
            }
            return Ok(if budget.limit_hit {
                EntryDecision::Stop
            } else {
                EntryDecision::Continue
            });
        }

        // 2. Single-file compressed entry (.js.gz, etc.).
        if let Some((comp, inner_path)) = strip_single_compression_ext(&clean_name)
            && !is_tar_family_path(entry_path)
        {
            if let Err(PlagiarismError::Cancelled) = handle_nested_single_compressed(
                data_reader,
                comp,
                inner_path,
                archive_name,
                &clean_name,
                prefix,
                "7z",
                config,
                out,
                skipped,
                cancel,
                depth,
                budget,
            ) {
                cancelled = true;
                return Ok(EntryDecision::Stop);
            }
            return Ok(if budget.limit_hit {
                EntryDecision::Stop
            } else {
                EntryDecision::Continue
            });
        }

        // 3. Nested multi-file archive.
        if let Some(nested_kind) = archive_kind_from_path(entry_path) {
            if let Err(PlagiarismError::Cancelled) = handle_nested_archive_from_reader(
                data_reader,
                nested_kind,
                declared_size,
                archive_name,
                &clean_name,
                prefix,
                config,
                out,
                skipped,
                cancel,
                depth,
                budget,
            ) {
                cancelled = true;
                return Ok(EntryDecision::Stop);
            }
            return Ok(if budget.limit_hit {
                EntryDecision::Stop
            } else {
                EntryDecision::Continue
            });
        }

        // 4. Regular matching source/text file.
        if !matches_extension_filter(entry_path, config) {
            return Ok(EntryDecision::Continue);
        }
        if declared_size > config.max_file_bytes {
            skipped.push(format!(
                "{archive_name}!{clean_name} (exceeds max_file_bytes)"
            ));
            return Ok(EntryDecision::Continue);
        }
        if let Some(buf) = read_bounded_entry(
            data_reader,
            config.max_file_bytes,
            declared_size,
            archive_name,
            &clean_name,
            skipped,
        ) {
            let id = format_entry_id(prefix, archive_name, &clean_name);
            let origin = format!("7z://{archive_name}!{clean_name}");
            ingest_plain_bytes(&clean_name, id, origin, &buf, out, skipped, budget);
        }

        Ok(if budget.limit_hit {
            EntryDecision::Stop
        } else {
            EntryDecision::Continue
        })
    });

    if cancelled {
        return Err(PlagiarismError::Cancelled);
    }
    res.map_err(|e| PlagiarismError::Archive(format!("{archive_name}: {e}")))
}

// =============================================================================
// RAR4 & RAR5 Archives (pure-Rust unrar-rs)
// =============================================================================

struct BoundedVecWriter {
    buf: Vec<u8>,
    max_bytes: usize,
    limit_exceeded: bool,
}

impl BoundedVecWriter {
    fn new(max_bytes: u64, hint: Option<u64>) -> Self {
        let cap_max = usize::try_from(max_bytes).unwrap_or(usize::MAX);
        let init_cap = hint
            .and_then(|h| usize::try_from(h).ok())
            .unwrap_or(0)
            .min(cap_max)
            .min(64 * 1024);
        Self {
            buf: Vec::with_capacity(init_cap),
            max_bytes: cap_max,
            limit_exceeded: false,
        }
    }
}

impl Write for BoundedVecWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if self.buf.len().saturating_add(data.len()) > self.max_bytes {
            self.limit_exceeded = true;
            return Err(io::Error::other("archive entry exceeded size limit"));
        }
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
fn collect_rar_file_with_budget(
    path: &Path,
    prefix: &str,
    config: &SimilarityConfig,
    out: &mut Vec<RawCollectedFile>,
    skipped: &mut Vec<String>,
    cancel: Option<&AtomicBool>,
    depth: usize,
    budget: &mut ArchiveBudget,
) -> PlagiarismResult<()> {
    let file = File::open(path)?;
    let archive_name = path.to_string_lossy().into_owned();
    let archive = RarArchive::open(BufReader::new(file))
        .map_err(|e| PlagiarismError::Archive(format!("{archive_name}: {e}")))?;
    extract_rar_archive(
        archive,
        &archive_name,
        prefix,
        config,
        out,
        skipped,
        cancel,
        depth,
        budget,
    )
}

#[allow(clippy::too_many_arguments)]
fn collect_rar_bytes_with_budget(
    archive_name: &str,
    bytes: &[u8],
    prefix: &str,
    config: &SimilarityConfig,
    out: &mut Vec<RawCollectedFile>,
    skipped: &mut Vec<String>,
    cancel: Option<&AtomicBool>,
    depth: usize,
    budget: &mut ArchiveBudget,
) -> PlagiarismResult<()> {
    let archive = RarArchive::open(Cursor::new(bytes.to_vec()))
        .map_err(|e| PlagiarismError::Archive(format!("{archive_name}: {e}")))?;
    extract_rar_archive(
        archive,
        archive_name,
        prefix,
        config,
        out,
        skipped,
        cancel,
        depth,
        budget,
    )
}

#[allow(clippy::too_many_arguments)]
fn extract_rar_archive(
    mut archive: RarArchive,
    archive_name: &str,
    prefix: &str,
    config: &SimilarityConfig,
    out: &mut Vec<RawCollectedFile>,
    skipped: &mut Vec<String>,
    cancel: Option<&AtomicBool>,
    depth: usize,
    budget: &mut ArchiveBudget,
) -> PlagiarismResult<()> {
    let members: Vec<MemberInfo> = archive.entries().collect();

    for (idx, member) in members.into_iter().enumerate() {
        check_cancelled(cancel)?;
        if budget.limit_hit {
            break;
        }
        if !budget.record_entry() {
            skipped.push(format!(
                "{archive_name} (archive entry count limit reached)"
            ));
            break;
        }

        if member.is_directory || member.is_symlink || member.is_hardlink {
            let _ = archive.by_index(idx).and_then(|e| e.skip());
            continue;
        }

        let raw_name = match &member.raw_name_bytes {
            Some(bytes) if !bytes.is_empty() => decode_archive_entry_name(bytes),
            _ => member.name.clone(),
        };
        let Some(clean_name) = sanitize_archive_entry_path(&raw_name) else {
            skipped.push(format!(
                "{archive_name}!{raw_name} (rejected unsafe archive path)"
            ));
            let _ = archive.by_index(idx).and_then(|e| e.skip());
            continue;
        };

        if member.is_encrypted {
            skipped.push(format!(
                "{archive_name}!{clean_name} (encrypted RAR entry skipped)"
            ));
            let _ = archive.by_index(idx).and_then(|e| e.skip());
            continue;
        }

        let entry_path = Path::new(&clean_name);
        let is_office = is_office_doc_path(entry_path);
        let single_comp = if is_tar_family_path(entry_path) {
            None
        } else {
            strip_single_compression_ext(&clean_name)
        };
        let nested_kind = if single_comp.is_some() {
            None
        } else {
            archive_kind_from_path(entry_path)
        };

        // Decide whether we need this member's bytes and what size cap applies.
        let extract_limit: Option<u64> = if is_office {
            if matches_extension_filter(entry_path, config) {
                Some(config.max_file_bytes)
            } else {
                None
            }
        } else if let Some((_, inner_path)) = single_comp {
            let inner_p = Path::new(inner_path);
            let want_inner = matches_extension_filter(inner_p, config)
                || is_office_doc_path(inner_p)
                || (depth < MAX_ARCHIVE_DEPTH && archive_kind_from_path(inner_p).is_some());
            if want_inner && depth < MAX_ARCHIVE_DEPTH {
                Some(MAX_NESTED_SEEKABLE_ARCHIVE_BYTES)
            } else {
                if want_inner && depth >= MAX_ARCHIVE_DEPTH {
                    skipped.push(format!(
                        "{archive_name}!{clean_name} (max archive nesting depth exceeded)"
                    ));
                }
                None
            }
        } else if nested_kind.is_some() {
            if depth < MAX_ARCHIVE_DEPTH {
                Some(MAX_NESTED_SEEKABLE_ARCHIVE_BYTES)
            } else {
                skipped.push(format!(
                    "{archive_name}!{clean_name} (max archive nesting depth exceeded)"
                ));
                None
            }
        } else if matches_extension_filter(entry_path, config) {
            Some(config.max_file_bytes)
        } else {
            None
        };

        let Some(limit) = extract_limit else {
            let _ = archive.by_index(idx).and_then(|e| e.skip());
            continue;
        };

        if let Some(unpacked) = member.unpacked_size
            && unpacked > limit
        {
            skipped.push(format!(
                "{archive_name}!{clean_name} (exceeds size limit {limit})"
            ));
            let _ = archive.by_index(idx).and_then(|e| e.skip());
            continue;
        }

        let mut writer = BoundedVecWriter::new(limit, member.unpacked_size);
        let extract_res = archive
            .by_index(idx)
            .and_then(|entry| entry.copy_to(&mut writer));

        if let Err(err) = extract_res {
            if writer.limit_exceeded {
                skipped.push(format!(
                    "{archive_name}!{clean_name} (uncompressed size exceeds limit)"
                ));
            } else {
                skipped.push(format!("{archive_name}!{clean_name} (rar extract error: {err})"));
            }
            continue;
        }

        let buf = writer.buf;
        if is_office {
            let id = format_entry_id(prefix, archive_name, &clean_name);
            let origin = format!("rar://{archive_name}!{clean_name}");
            ingest_office_bytes(&clean_name, id, origin, &buf, out, skipped, budget);
        } else if let Some((comp, inner_path)) = single_comp {
            let mut cursor = Cursor::new(buf.as_slice());
            handle_nested_single_compressed(
                &mut cursor,
                comp,
                inner_path,
                archive_name,
                &clean_name,
                prefix,
                "rar",
                config,
                out,
                skipped,
                cancel,
                depth,
                budget,
            )?;
        } else if let Some(kind) = nested_kind {
            let mut cursor = Cursor::new(buf.as_slice());
            handle_nested_archive_from_reader(
                &mut cursor,
                kind,
                buf.len() as u64,
                archive_name,
                &clean_name,
                prefix,
                config,
                out,
                skipped,
                cancel,
                depth,
                budget,
            )?;
        } else {
            let id = format_entry_id(prefix, archive_name, &clean_name);
            let origin = format!("rar://{archive_name}!{clean_name}");
            ingest_plain_bytes(&clean_name, id, origin, &buf, out, skipped, budget);
        }
    }

    Ok(())
}

// =============================================================================
// Single-File Compressed Streams (.gz, .bz2, .xz, .zst)
// =============================================================================

#[allow(clippy::too_many_arguments)]
fn collect_single_compressed_file_with_budget(
    path: &Path,
    comp: SingleCompression,
    prefix: &str,
    config: &SimilarityConfig,
    explicit_source: bool,
    out: &mut Vec<RawCollectedFile>,
    skipped: &mut Vec<String>,
    cancel: Option<&AtomicBool>,
    depth: usize,
    budget: &mut ArchiveBudget,
) -> PlagiarismResult<()> {
    check_cancelled(cancel)?;
    let archive_name = path.to_string_lossy().into_owned();
    let file_name = path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| archive_name.clone());

    let Some((_, inner_name)) = strip_single_compression_ext(&file_name) else {
        return Ok(());
    };
    let inner_path = Path::new(inner_name);
    let inner_is_office = is_office_doc_path(inner_path);
    let inner_is_archive = archive_kind_from_path(inner_path);

    if !explicit_source
        && !inner_is_office
        && inner_is_archive.is_none()
        && !matches_extension_filter(inner_path, config)
    {
        return Ok(());
    }

    let file = File::open(path)?;
    let mut reader = BufReader::new(file);

    if let Some(nested_kind) = inner_is_archive {
        if depth >= MAX_ARCHIVE_DEPTH {
            skipped.push(format!(
                "{archive_name} (max archive nesting depth exceeded)"
            ));
            return Ok(());
        }
        let nested_prefix = if prefix.is_empty() {
            format!("{file_name}!")
        } else {
            prefix.to_string()
        };
        return decompress_and_dispatch_nested_archive(
            &mut reader,
            comp,
            nested_kind,
            &archive_name,
            inner_name,
            &nested_prefix,
            config,
            out,
            skipped,
            cancel,
            depth,
            budget,
        );
    }

    let Some(buf) = decompress_single_stream_bounded(
        &mut reader,
        comp,
        config.max_file_bytes,
        &archive_name,
        inner_name,
        skipped,
    ) else {
        return Ok(());
    };

    let id = if prefix.is_empty() {
        format!("{file_name}!{inner_name}")
    } else {
        format!("{prefix}{inner_name}")
    };
    let origin = format!("{}://{archive_name}!{inner_name}", comp.scheme());

    if inner_is_office {
        ingest_office_bytes(inner_name, id, origin, &buf, out, skipped, budget);
    } else {
        ingest_plain_bytes(inner_name, id, origin, &buf, out, skipped, budget);
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn handle_nested_single_compressed(
    reader: &mut dyn Read,
    comp: SingleCompression,
    inner_path: &str,
    archive_name: &str,
    clean_name: &str,
    prefix: &str,
    outer_scheme: &str,
    config: &SimilarityConfig,
    out: &mut Vec<RawCollectedFile>,
    skipped: &mut Vec<String>,
    cancel: Option<&AtomicBool>,
    depth: usize,
    budget: &mut ArchiveBudget,
) -> PlagiarismResult<()> {
    check_cancelled(cancel)?;
    let inner_p = Path::new(inner_path);
    let inner_is_office = is_office_doc_path(inner_p);
    let inner_is_archive = archive_kind_from_path(inner_p);

    if !inner_is_office && inner_is_archive.is_none() && !matches_extension_filter(inner_p, config) {
        return Ok(());
    }
    if depth >= MAX_ARCHIVE_DEPTH {
        skipped.push(format!(
            "{archive_name}!{clean_name} (max archive nesting depth exceeded)"
        ));
        return Ok(());
    }

    if let Some(nested_kind) = inner_is_archive {
        let nested_name = format!("{archive_name}!{clean_name}");
        let nested_prefix = format_nested_prefix(prefix, clean_name);
        let res = decompress_and_dispatch_nested_archive(
            reader,
            comp,
            nested_kind,
            &nested_name,
            inner_path,
            &nested_prefix,
            config,
            out,
            skipped,
            cancel,
            depth,
            budget,
        );
        return propagate_cancel_or_skip(res, &nested_name, skipped);
    }

    let Some(buf) = decompress_single_stream_bounded(
        reader,
        comp,
        config.max_file_bytes,
        archive_name,
        clean_name,
        skipped,
    ) else {
        return Ok(());
    };

    let inner_leaf = leaf_name(inner_path);
    let entry_id = format_entry_id(prefix, archive_name, clean_name);
    let id = format!("{entry_id}!{inner_leaf}");
    let origin = format!("{outer_scheme}://{archive_name}!{clean_name}!{inner_leaf}");

    if inner_is_office {
        ingest_office_bytes(inner_path, id, origin, &buf, out, skipped, budget);
    } else {
        ingest_plain_bytes(inner_path, id, origin, &buf, out, skipped, budget);
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn decompress_and_dispatch_nested_archive(
    reader: &mut dyn Read,
    comp: SingleCompression,
    nested_kind: ArchiveKind,
    archive_name: &str,
    inner_name: &str,
    nested_prefix: &str,
    config: &SimilarityConfig,
    out: &mut Vec<RawCollectedFile>,
    skipped: &mut Vec<String>,
    cancel: Option<&AtomicBool>,
    depth: usize,
    budget: &mut ArchiveBudget,
) -> PlagiarismResult<()> {
    match comp {
        SingleCompression::Gzip => {
            let mut dec = MultiGzDecoder::new(reader);
            handle_nested_archive_from_reader(
                &mut dec,
                nested_kind,
                0,
                archive_name,
                inner_name,
                nested_prefix,
                config,
                out,
                skipped,
                cancel,
                depth,
                budget,
            )
        }
        SingleCompression::Bzip2 => {
            let mut dec = bzip2_rs::DecoderReader::new(reader);
            handle_nested_archive_from_reader(
                &mut dec,
                nested_kind,
                0,
                archive_name,
                inner_name,
                nested_prefix,
                config,
                out,
                skipped,
                cancel,
                depth,
                budget,
            )
        }
        SingleCompression::Xz => {
            let mut dec = lzma_rust2::XzReader::new_mem_limit(reader, true, XZ_MEM_LIMIT_KB);
            handle_nested_archive_from_reader(
                &mut dec,
                nested_kind,
                0,
                archive_name,
                inner_name,
                nested_prefix,
                config,
                out,
                skipped,
                cancel,
                depth,
                budget,
            )
        }
        SingleCompression::Zstd => {
            let mut dec = ruzstd::decoding::StreamingDecoder::new(reader)
                .map_err(|e| PlagiarismError::Archive(format!("{archive_name} (zstd): {e}")))?;
            handle_nested_archive_from_reader(
                &mut dec,
                nested_kind,
                0,
                archive_name,
                inner_name,
                nested_prefix,
                config,
                out,
                skipped,
                cancel,
                depth,
                budget,
            )
        }
    }
}

fn decompress_single_stream_bounded(
    reader: &mut dyn Read,
    comp: SingleCompression,
    max_bytes: u64,
    archive_name: &str,
    entry_label: &str,
    skipped: &mut Vec<String>,
) -> Option<Vec<u8>> {
    match comp {
        SingleCompression::Gzip => {
            let mut dec = MultiGzDecoder::new(reader);
            read_bounded_entry(&mut dec, max_bytes, 0, archive_name, entry_label, skipped)
        }
        SingleCompression::Bzip2 => {
            let mut dec = bzip2_rs::DecoderReader::new(reader);
            read_bounded_entry(&mut dec, max_bytes, 0, archive_name, entry_label, skipped)
        }
        SingleCompression::Xz => {
            let mut dec = lzma_rust2::XzReader::new_mem_limit(reader, true, XZ_MEM_LIMIT_KB);
            read_bounded_entry(&mut dec, max_bytes, 0, archive_name, entry_label, skipped)
        }
        SingleCompression::Zstd => match ruzstd::decoding::StreamingDecoder::new(reader) {
            Ok(mut dec) => {
                read_bounded_entry(&mut dec, max_bytes, 0, archive_name, entry_label, skipped)
            }
            Err(err) => {
                skipped.push(format!(
                    "{archive_name}!{entry_label} (zstd init error: {err})"
                ));
                None
            }
        },
    }
}

// =============================================================================
// Shared Nested Archive & Payload Ingestion Helpers
// =============================================================================

#[allow(clippy::too_many_arguments)]
fn handle_nested_archive_from_reader(
    reader: &mut dyn Read,
    nested_kind: ArchiveKind,
    declared_size: u64,
    archive_name: &str,
    clean_name: &str,
    prefix: &str,
    config: &SimilarityConfig,
    out: &mut Vec<RawCollectedFile>,
    skipped: &mut Vec<String>,
    cancel: Option<&AtomicBool>,
    depth: usize,
    budget: &mut ArchiveBudget,
) -> PlagiarismResult<()> {
    check_cancelled(cancel)?;
    if depth >= MAX_ARCHIVE_DEPTH {
        skipped.push(format!(
            "{archive_name}!{clean_name} (max archive nesting depth exceeded)"
        ));
        return Ok(());
    }

    let nested_name = format!("{archive_name}!{clean_name}");
    let nested_prefix = format_nested_prefix(prefix, clean_name);

    match nested_kind {
        // TAR-family streams directly from `reader` with ZERO full-archive RAM buffering!
        ArchiveKind::Tar(comp) => {
            let res = extract_tar_from_reader(
                reader,
                comp,
                &nested_name,
                &nested_prefix,
                config,
                out,
                skipped,
                cancel,
                depth + 1,
                budget,
            );
            propagate_cancel_or_skip(res, &nested_name, skipped)
        }
        ArchiveKind::Zip | ArchiveKind::SevenZ | ArchiveKind::Rar => {
            if declared_size > MAX_NESTED_SEEKABLE_ARCHIVE_BYTES {
                skipped.push(format!(
                    "{nested_name} (nested archive exceeds {} MiB limit)",
                    MAX_NESTED_SEEKABLE_ARCHIVE_BYTES / (1024 * 1024)
                ));
                return Ok(());
            }
            let Some(buf) = read_bounded_entry(
                reader,
                MAX_NESTED_SEEKABLE_ARCHIVE_BYTES,
                declared_size,
                archive_name,
                clean_name,
                skipped,
            ) else {
                return Ok(());
            };
            let res = match nested_kind {
                ArchiveKind::Zip => collect_zip_bytes_with_budget(
                    &nested_name,
                    &buf,
                    &nested_prefix,
                    config,
                    out,
                    skipped,
                    cancel,
                    depth + 1,
                    budget,
                ),
                ArchiveKind::SevenZ => collect_7z_bytes_with_budget(
                    &nested_name,
                    &buf,
                    &nested_prefix,
                    config,
                    out,
                    skipped,
                    cancel,
                    depth + 1,
                    budget,
                ),
                ArchiveKind::Rar => collect_rar_bytes_with_budget(
                    &nested_name,
                    &buf,
                    &nested_prefix,
                    config,
                    out,
                    skipped,
                    cancel,
                    depth + 1,
                    budget,
                ),
                ArchiveKind::Tar(_) | ArchiveKind::SingleCompressed(_) => Ok(()),
            };
            propagate_cancel_or_skip(res, &nested_name, skipped)
        }
        ArchiveKind::SingleCompressed(comp) => {
            if let Some((_, inner_path)) = strip_single_compression_ext(clean_name) {
                handle_nested_single_compressed(
                    reader,
                    comp,
                    inner_path,
                    archive_name,
                    clean_name,
                    prefix,
                    "archive",
                    config,
                    out,
                    skipped,
                    cancel,
                    depth,
                    budget,
                )
            } else {
                Ok(())
            }
        }
    }
}

fn read_bounded_entry<R: Read + ?Sized>(
    reader: &mut R,
    max_bytes: u64,
    hint: u64,
    archive_name: &str,
    entry_label: &str,
    skipped: &mut Vec<String>,
) -> Option<Vec<u8>> {
    let cap = (hint as usize).min(max_bytes as usize).min(64 * 1024);
    let mut buf = Vec::with_capacity(cap);
    let limit = max_bytes.saturating_add(1);
    if let Err(err) = reader.take(limit).read_to_end(&mut buf) {
        skipped.push(format!("{archive_name}!{entry_label} (read error: {err})"));
        return None;
    }
    if buf.len() as u64 > max_bytes {
        skipped.push(format!(
            "{archive_name}!{entry_label} (uncompressed size exceeds max_file_bytes)"
        ));
        return None;
    }
    Some(buf)
}

fn ingest_plain_bytes(
    lang_hint_path: &str,
    id: String,
    origin: String,
    buf: &[u8],
    out: &mut Vec<RawCollectedFile>,
    skipped: &mut Vec<String>,
    budget: &mut ArchiveBudget,
) {
    if looks_binary(buf) {
        skipped.push(format!("{id} (binary skipped)"));
        return;
    }
    if !budget.charge_text_bytes(buf.len() as u64) {
        skipped.push(format!("{id} (archive cumulative text size limit reached)"));
        return;
    }
    let digest = compute_digest_bytes(buf);
    let content = decode_text_bytes(buf);
    let language = SourceLanguage::from_path(lang_hint_path);
    out.push(RawCollectedFile {
        id,
        origin,
        language,
        content,
        digest,
    });
}

fn ingest_office_bytes(
    doc_name: &str,
    id: String,
    origin: String,
    buf: &[u8],
    out: &mut Vec<RawCollectedFile>,
    skipped: &mut Vec<String>,
    budget: &mut ArchiveBudget,
) {
    let extracted = match lc_docs::extract_document_bytes(doc_name, buf) {
        Ok(doc) => doc,
        Err(err) => {
            skipped.push(format!("{id} (office/PDF extract error: {err})"));
            return;
        }
    };
    let content = extracted.plain_text_for_plagiarism();
    if content.trim().is_empty() {
        skipped.push(format!("{id} (no extractable document text)"));
        return;
    }
    if !budget.charge_text_bytes(content.len() as u64) {
        skipped.push(format!("{id} (archive cumulative text size limit reached)"));
        return;
    }
    let digest = EvidenceDigest {
        sha256: extracted.sha256,
        blake3: extracted.blake3,
        byte_len: extracted.file_size,
        line_count: count_lines_bytes(content.as_bytes()),
    };
    out.push(RawCollectedFile {
        id,
        origin,
        language: SourceLanguage::PlainText,
        content,
        digest,
    });
}

fn propagate_cancel_or_skip(
    res: PlagiarismResult<()>,
    label: &str,
    skipped: &mut Vec<String>,
) -> PlagiarismResult<()> {
    match res {
        Ok(()) => Ok(()),
        Err(PlagiarismError::Cancelled) => Err(PlagiarismError::Cancelled),
        Err(err) => {
            skipped.push(format!("{label} (nested archive error: {err})"));
            Ok(())
        }
    }
}
