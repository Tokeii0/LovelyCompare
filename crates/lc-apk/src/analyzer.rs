//! Pure-Rust APK archive analyzer extracting file digests, entry breakdown, binary
//! `AndroidManifest.xml`, multi-DEX bytecode structures, `resources.arsc`, native `.so` ELF/ABI
//! metadata, and v1/v2/v3/v3.1 signing certificates.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::{Cursor, Read};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::Digest as _;
use zip::ZipArchive;

use crate::axml::{ParsedManifest, parse_android_manifest};
use crate::dex::{DexSummary, aggregate_dex_files, parse_dex_file};
use crate::resources::{ResourcesArscSummary, parse_resources_arsc};
use crate::signature::{ApkSignatureInfo, inspect_apk_signatures};
use crate::{ApkError, ApkResult};

/// Maximum decompressed bytes read per single ZIP entry (defensive ZIP-bomb guard: 256 MiB).
const MAX_ENTRY_DECOMPRESSED_BYTES: u64 = 256 * 1024 * 1024;

/// High-level category for every file inside an Android APK/AAB archive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApkEntryCategory {
    Manifest,
    Dex,
    NativeLib,
    Resources,
    Assets,
    SignatureMeta,
    Other,
}

impl ApkEntryCategory {
    pub const ALL: [Self; 7] = [
        Self::Manifest,
        Self::Dex,
        Self::NativeLib,
        Self::Resources,
        Self::Assets,
        Self::SignatureMeta,
        Self::Other,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Manifest => "Manifest",
            Self::Dex => "DEX",
            Self::NativeLib => "Native Libs (.so)",
            Self::Resources => "Resources",
            Self::Assets => "Assets",
            Self::SignatureMeta => "Signature Meta",
            Self::Other => "Other",
        }
    }
}

/// Aggregated file count and compressed/uncompressed byte sizes for an [`ApkEntryCategory`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CategorySizeStats {
    pub file_count: usize,
    pub compressed_size: u64,
    pub uncompressed_size: u64,
}

/// Metadata and BLAKE3 digest for a single entry inside an APK archive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApkArchiveEntry {
    pub path: String,
    pub category: ApkEntryCategory,
    pub compressed_size: u64,
    pub uncompressed_size: u64,
    pub crc32: u32,
    pub compression_method: String,
    pub blake3: String,
}

/// Metadata for a native shared library (`lib/<abi>/*.so`) inside an APK.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeLibInfo {
    pub abi: String,
    pub name: String,
    pub path: String,
    pub compressed_size: u64,
    pub uncompressed_size: u64,
    pub blake3: String,
    /// Detected ELF machine/bitness description (e.g. `AArch64 (64-bit LE)`), if valid ELF header.
    pub elf_arch: Option<String>,
}

/// Complete forensic analysis snapshot for a single APK/AAB package.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApkAnalysis {
    pub file_name: String,
    pub file_path: Option<String>,
    pub file_size: u64,
    pub total_compressed_size: u64,
    pub total_uncompressed_size: u64,
    /// Lowercase 64-character SHA-256 hex digest of the raw APK file bytes.
    pub sha256: String,
    /// Lowercase 64-character BLAKE3 hex digest of the raw APK file bytes.
    pub blake3: String,
    pub entry_count: usize,
    pub entries: BTreeMap<String, ApkArchiveEntry>,
    pub category_sizes: BTreeMap<ApkEntryCategory, CategorySizeStats>,
    /// Native `.so` libraries grouped by Android ABI directory (`arm64-v8a`, `armeabi-v7a`, ...).
    pub native_libs: BTreeMap<String, Vec<NativeLibInfo>>,
    pub manifest: Option<ParsedManifest>,
    pub manifest_error: Option<String>,
    pub dex: DexSummary,
    pub resources: Option<ResourcesArscSummary>,
    pub signature: ApkSignatureInfo,
    pub warnings: Vec<String>,
}

/// Read an APK/AAB/XAPK archive, standalone `.dex` file, unpacked DEX `.zip` bundle, or
/// unpacked APK/DEX directory from disk and perform full forensic analysis.
pub fn analyze_apk_file(path: impl AsRef<Path>) -> ApkResult<ApkAnalysis> {
    let path_ref = path.as_ref();
    if path_ref.is_dir() {
        return analyze_apk_dir(path_ref);
    }
    let bytes = std::fs::read(path_ref)?;
    let name = path_ref
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("package.apk")
        .to_string();
    let mut analysis = analyze_apk_bytes(name, &bytes)?;
    analysis.file_path = Some(path_ref.to_string_lossy().into_owned());
    Ok(analysis)
}

/// Perform full forensic analysis on an in-memory APK/AAB/DEX-ZIP archive or standalone `.dex`
/// byte buffer.
pub fn analyze_apk_bytes(name: impl Into<String>, bytes: &[u8]) -> ApkResult<ApkAnalysis> {
    let file_name = name.into();
    let file_size = bytes.len() as u64;
    let sha256 = to_lower_hex(sha2::Sha256::digest(bytes).as_slice());
    let blake3 = blake3::hash(bytes).to_hex().to_string();

    if is_dex_magic(bytes) {
        return analyze_standalone_dex_bytes(file_name, bytes, sha256, blake3);
    }

    let mut archive = ZipArchive::new(Cursor::new(bytes)).map_err(|e| {
        ApkError::InvalidArchive(format!("{file_name}: failed to open ZIP/APK archive: {e}"))
    })?;

    let mut acc = ApkArtifactAccumulator::new();

    for i in 0..archive.len() {
        let mut entry = archive.by_index(i).map_err(|e| {
            ApkError::InvalidArchive(format!("{file_name}: failed to read ZIP entry #{i}: {e}"))
        })?;
        if entry.is_dir() {
            continue;
        }

        let raw_name = decode_zip_entry_name(entry.name_raw());
        let path = normalize_apk_path(&raw_name);
        if path.is_empty() {
            continue;
        }

        let compressed_size = entry.compressed_size();
        let uncompressed_size = entry.size();
        let crc32 = entry.crc32();
        let compression_method = format!("{:?}", entry.compression());

        if uncompressed_size > MAX_ENTRY_DECOMPRESSED_BYTES {
            acc.record_oversized(
                path,
                compressed_size,
                uncompressed_size,
                crc32,
                compression_method,
            );
            continue;
        }

        let mut data = Vec::with_capacity((uncompressed_size as usize).min(4 * 1024 * 1024));
        if let Err(e) = entry
            .by_ref()
            .take(MAX_ENTRY_DECOMPRESSED_BYTES)
            .read_to_end(&mut data)
        {
            acc.warnings
                .push(format!("Failed to decompress entry '{path}': {e}"));
            continue;
        }

        acc.record_entry(
            path,
            data,
            compressed_size,
            uncompressed_size,
            crc32,
            compression_method,
        );
    }

    Ok(acc.finalize(file_name, None, file_size, sha256, blake3, Some(bytes)))
}

/// Analyze a standalone Dalvik `.dex` byte buffer directly as a single-DEX [`ApkAnalysis`].
fn analyze_standalone_dex_bytes(
    file_name: String,
    bytes: &[u8],
    sha256: String,
    blake3: String,
) -> ApkResult<ApkAnalysis> {
    let file_size = bytes.len() as u64;
    let parsed_dex = parse_dex_file(&file_name, bytes)?;
    let dex = aggregate_dex_files(vec![parsed_dex]);

    let entry_path = {
        let norm = normalize_apk_path(&file_name);
        if norm.is_empty() {
            "classes.dex".to_string()
        } else {
            norm
        }
    };

    let mut category_sizes: BTreeMap<ApkEntryCategory, CategorySizeStats> = BTreeMap::new();
    for cat in ApkEntryCategory::ALL {
        category_sizes.insert(cat, CategorySizeStats::default());
    }
    if let Some(stats) = category_sizes.get_mut(&ApkEntryCategory::Dex) {
        stats.file_count = 1;
        stats.compressed_size = file_size;
        stats.uncompressed_size = file_size;
    }

    let mut entries = BTreeMap::new();
    entries.insert(
        entry_path.clone(),
        ApkArchiveEntry {
            path: entry_path,
            category: ApkEntryCategory::Dex,
            compressed_size: file_size,
            uncompressed_size: file_size,
            crc32: compute_crc32(bytes),
            compression_method: "Raw".to_string(),
            blake3: blake3.clone(),
        },
    );

    Ok(ApkAnalysis {
        file_name,
        file_path: None,
        file_size,
        total_compressed_size: file_size,
        total_uncompressed_size: file_size,
        sha256,
        blake3,
        entry_count: 1,
        entries,
        category_sizes,
        native_libs: BTreeMap::new(),
        manifest: None,
        manifest_error: None,
        dex,
        resources: None,
        signature: ApkSignatureInfo::default(),
        warnings: Vec::new(),
    })
}

/// Walk an unpacked DEX folder or unpacked APK directory and analyze all `.dex` files (plus
/// `AndroidManifest.xml`, `resources.arsc`, native `.so` libraries, and v1 signatures if present).
fn analyze_apk_dir(dir: &Path) -> ApkResult<ApkAnalysis> {
    let dir_name = dir
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| !n.is_empty())
        .unwrap_or("unpacked_apk")
        .to_string();

    let mut files: Vec<(String, PathBuf)> = Vec::new();
    let mut stack: Vec<(String, PathBuf)> = vec![(String::new(), dir.to_path_buf())];

    while let Some((rel_prefix, current_dir)) = stack.pop() {
        let read_dir = std::fs::read_dir(&current_dir)?;
        for entry_res in read_dir {
            let entry = entry_res?;
            let ft = entry.file_type()?;
            if ft.is_symlink() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            let rel = if rel_prefix.is_empty() {
                name
            } else {
                format!("{rel_prefix}/{name}")
            };
            let full_path = entry.path();
            if ft.is_dir() {
                stack.push((rel, full_path));
            } else if ft.is_file() {
                let norm = normalize_apk_path(&rel);
                if !norm.is_empty() {
                    files.push((norm, full_path));
                }
            }
        }
    }

    files.sort_by(|a, b| a.0.cmp(&b.0));

    let mut acc = ApkArtifactAccumulator::new();
    let mut dir_sha256 = sha2::Sha256::new();
    let mut dir_blake3 = blake3::Hasher::new();

    for (rel_path, full_path) in files {
        let meta = match std::fs::metadata(&full_path) {
            Ok(m) => m,
            Err(e) => {
                acc.warnings
                    .push(format!("Failed to stat '{rel_path}': {e}"));
                continue;
            }
        };
        let file_len = meta.len();

        if file_len > MAX_ENTRY_DECOMPRESSED_BYTES {
            acc.record_oversized(rel_path.clone(), file_len, file_len, 0, "File".to_string());
            dir_sha256.update(rel_path.as_bytes());
            dir_sha256.update(b"\0");
            dir_sha256.update(file_len.to_le_bytes());
            dir_blake3.update(rel_path.as_bytes());
            dir_blake3.update(b"\0");
            dir_blake3.update(&file_len.to_le_bytes());
            continue;
        }

        let data = match std::fs::read(&full_path) {
            Ok(b) => b,
            Err(e) => {
                acc.warnings
                    .push(format!("Failed to read '{rel_path}': {e}"));
                continue;
            }
        };
        let crc32 = compute_crc32(&data);
        let entry_hash = acc.record_entry(
            rel_path.clone(),
            data,
            file_len,
            file_len,
            crc32,
            "File".to_string(),
        );
        dir_sha256.update(rel_path.as_bytes());
        dir_sha256.update(b"\0");
        dir_sha256.update(file_len.to_le_bytes());
        dir_sha256.update(b"\0");
        dir_sha256.update(entry_hash.as_bytes());
        dir_sha256.update(b"\n");

        dir_blake3.update(rel_path.as_bytes());
        dir_blake3.update(b"\0");
        dir_blake3.update(&file_len.to_le_bytes());
        dir_blake3.update(b"\0");
        dir_blake3.update(entry_hash.as_bytes());
        dir_blake3.update(b"\n");
    }

    if acc.manifest_bytes.is_none() && acc.dex_blobs.is_empty() && acc.extra_dex_blobs.is_empty() {
        return Err(ApkError::InvalidArchive(format!(
            "{dir_name}: directory contains neither AndroidManifest.xml nor any .dex files"
        )));
    }

    let file_size = acc.total_uncompressed_size;
    let sha256 = to_lower_hex(dir_sha256.finalize().as_slice());
    let blake3 = dir_blake3.finalize().to_hex().to_string();

    Ok(acc.finalize(
        dir_name,
        Some(dir.to_string_lossy().into_owned()),
        file_size,
        sha256,
        blake3,
        None,
    ))
}

struct ApkArtifactAccumulator {
    entries: BTreeMap<String, ApkArchiveEntry>,
    category_sizes: BTreeMap<ApkEntryCategory, CategorySizeStats>,
    native_libs: BTreeMap<String, Vec<NativeLibInfo>>,
    manifest_bytes: Option<Vec<u8>>,
    dex_blobs: Vec<(String, Vec<u8>)>,
    extra_dex_blobs: Vec<(String, Vec<u8>)>,
    resources_bytes: Option<Vec<u8>>,
    v1_sig_files: Vec<(String, Vec<u8>)>,
    has_manifest_mf: bool,
    warnings: Vec<String>,
    total_compressed_size: u64,
    total_uncompressed_size: u64,
}

impl ApkArtifactAccumulator {
    fn new() -> Self {
        let mut category_sizes = BTreeMap::new();
        for cat in ApkEntryCategory::ALL {
            category_sizes.insert(cat, CategorySizeStats::default());
        }
        Self {
            entries: BTreeMap::new(),
            category_sizes,
            native_libs: BTreeMap::new(),
            manifest_bytes: None,
            dex_blobs: Vec::new(),
            extra_dex_blobs: Vec::new(),
            resources_bytes: None,
            v1_sig_files: Vec::new(),
            has_manifest_mf: false,
            warnings: Vec::new(),
            total_compressed_size: 0,
            total_uncompressed_size: 0,
        }
    }

    fn record_oversized(
        &mut self,
        path: String,
        compressed_size: u64,
        uncompressed_size: u64,
        crc32: u32,
        compression_method: String,
    ) {
        let category = classify_apk_entry(&path);
        self.warnings.push(format!(
            "Skipped hashing oversized entry '{path}' ({uncompressed_size} bytes)"
        ));
        if let Some(stats) = self.category_sizes.get_mut(&category) {
            stats.file_count += 1;
            stats.compressed_size = stats.compressed_size.saturating_add(compressed_size);
            stats.uncompressed_size = stats.uncompressed_size.saturating_add(uncompressed_size);
        }
        self.total_compressed_size = self.total_compressed_size.saturating_add(compressed_size);
        self.total_uncompressed_size = self
            .total_uncompressed_size
            .saturating_add(uncompressed_size);
        self.entries.insert(
            path.clone(),
            ApkArchiveEntry {
                path,
                category,
                compressed_size,
                uncompressed_size,
                crc32,
                compression_method,
                blake3: String::new(),
            },
        );
    }

    fn record_entry(
        &mut self,
        path: String,
        data: Vec<u8>,
        compressed_size: u64,
        uncompressed_size: u64,
        crc32: u32,
        compression_method: String,
    ) -> String {
        let category = classify_apk_entry(&path);
        let entry_blake3 = blake3::hash(&data).to_hex().to_string();

        if let Some(stats) = self.category_sizes.get_mut(&category) {
            stats.file_count += 1;
            stats.compressed_size = stats.compressed_size.saturating_add(compressed_size);
            stats.uncompressed_size = stats.uncompressed_size.saturating_add(uncompressed_size);
        }
        self.total_compressed_size = self.total_compressed_size.saturating_add(compressed_size);
        self.total_uncompressed_size = self
            .total_uncompressed_size
            .saturating_add(uncompressed_size);

        // Route forensic artifacts for specialized parsers
        if path == "AndroidManifest.xml"
            || (self.manifest_bytes.is_none() && path.ends_with("/AndroidManifest.xml"))
        {
            self.manifest_bytes = Some(data);
        } else if is_dex_entry(&path) {
            self.dex_blobs.push((path.clone(), data));
        } else if path.to_ascii_lowercase().ends_with(".dex") && is_dex_magic(&data) {
            self.extra_dex_blobs.push((path.clone(), data));
        } else if path == "resources.arsc"
            || (self.resources_bytes.is_none() && path.ends_with("/resources.arsc"))
        {
            self.resources_bytes = Some(data);
        } else if let Some((abi, lib_name)) = parse_native_lib_path(&path) {
            let elf_arch = detect_elf_arch(&data);
            self.native_libs
                .entry(abi.clone())
                .or_default()
                .push(NativeLibInfo {
                    abi,
                    name: lib_name,
                    path: path.clone(),
                    compressed_size,
                    uncompressed_size,
                    blake3: entry_blake3.clone(),
                    elf_arch,
                });
        } else if is_v1_sig_block_entry(&path) {
            self.v1_sig_files.push((path.clone(), data));
        } else if path.eq_ignore_ascii_case("META-INF/MANIFEST.MF") {
            self.has_manifest_mf = true;
        }

        self.entries.insert(
            path.clone(),
            ApkArchiveEntry {
                path,
                category,
                compressed_size,
                uncompressed_size,
                crc32,
                compression_method,
                blake3: entry_blake3.clone(),
            },
        );
        entry_blake3
    }

    fn finalize(
        mut self,
        file_name: String,
        file_path: Option<String>,
        file_size: u64,
        sha256: String,
        blake3: String,
        raw_archive_bytes: Option<&[u8]>,
    ) -> ApkAnalysis {
        // Sort native libs deterministically within each ABI
        for libs in self.native_libs.values_mut() {
            libs.sort_by(|a, b| a.name.cmp(&b.name));
        }

        // If no standard root/AAB `classes*.dex` entries were found (e.g. an unpacked DEX ZIP
        // with a wrapper folder or custom `.dex` filenames), promote all valid DEX blobs found.
        if self.dex_blobs.is_empty() && !self.extra_dex_blobs.is_empty() {
            for (dex_path, _) in &self.extra_dex_blobs {
                if let Some(entry) = self.entries.get_mut(dex_path)
                    && entry.category != ApkEntryCategory::Dex
                {
                    let old_cat = entry.category;
                    if let Some(old_stats) = self.category_sizes.get_mut(&old_cat) {
                        old_stats.file_count = old_stats.file_count.saturating_sub(1);
                        old_stats.compressed_size = old_stats
                            .compressed_size
                            .saturating_sub(entry.compressed_size);
                        old_stats.uncompressed_size = old_stats
                            .uncompressed_size
                            .saturating_sub(entry.uncompressed_size);
                    }
                    if let Some(dex_stats) = self.category_sizes.get_mut(&ApkEntryCategory::Dex) {
                        dex_stats.file_count += 1;
                        dex_stats.compressed_size = dex_stats
                            .compressed_size
                            .saturating_add(entry.compressed_size);
                        dex_stats.uncompressed_size = dex_stats
                            .uncompressed_size
                            .saturating_add(entry.uncompressed_size);
                    }
                    entry.category = ApkEntryCategory::Dex;
                }
            }
            self.dex_blobs = self.extra_dex_blobs;
        }

        // Parse AndroidManifest.xml (optional for unpacked DEX bundles/folders)
        let has_dex_files = !self.dex_blobs.is_empty();
        let (manifest, manifest_error) = match self.manifest_bytes {
            Some(ref raw) => match parse_android_manifest(raw) {
                Ok(m) => (Some(m), None),
                Err(e) => {
                    let msg = e.to_string();
                    self.warnings
                        .push(format!("AndroidManifest.xml parse error: {msg}"));
                    (None, Some(msg))
                }
            },
            None if has_dex_files => (None, None),
            None => (
                None,
                Some("AndroidManifest.xml not found in archive".to_string()),
            ),
        };

        // Parse all DEX files in natural order (classes.dex, classes2.dex, ..., classes10.dex)
        self.dex_blobs.sort_by_key(|a| dex_sort_key(&a.0));
        let mut parsed_dex = Vec::with_capacity(self.dex_blobs.len());
        for (dex_name, dex_data) in self.dex_blobs {
            match parse_dex_file(&dex_name, &dex_data) {
                Ok(d) => parsed_dex.push(d),
                Err(e) => self.warnings.push(format!("DEX parse error ({dex_name}): {e}")),
            }
        }
        let dex = aggregate_dex_files(parsed_dex);

        // Parse resources.arsc if present
        let resources = match self.resources_bytes {
            Some(ref raw) => match parse_resources_arsc(raw) {
                Ok(r) => Some(r),
                Err(e) => {
                    self.warnings
                        .push(format!("resources.arsc parse error: {e}"));
                    None
                }
            },
            None => None,
        };

        // Inspect v1 + v2/v3/v3.1 signatures
        self.v1_sig_files.sort_by(|a, b| a.0.cmp(&b.0));
        let signature = inspect_apk_signatures(
            raw_archive_bytes.unwrap_or(&[]),
            &self.v1_sig_files,
            self.has_manifest_mf,
        );

        let entry_count = self.entries.len();
        ApkAnalysis {
            file_name,
            file_path,
            file_size,
            total_compressed_size: self.total_compressed_size,
            total_uncompressed_size: self.total_uncompressed_size,
            sha256,
            blake3,
            entry_count,
            entries: self.entries,
            category_sizes: self.category_sizes,
            native_libs: self.native_libs,
            manifest,
            manifest_error,
            dex,
            resources,
            signature,
            warnings: self.warnings,
        }
    }
}

/// Returns `true` if `bytes` start with the Dalvik DEX magic prefix (`b"dex\n"`).
pub fn is_dex_magic(bytes: &[u8]) -> bool {
    bytes.len() >= 4 && &bytes[0..4] == b"dex\n"
}

/// Decode raw ZIP entry filename bytes, preferring strict UTF-8 and falling back to GB18030
/// (superset of GBK/CP936 used by Windows Chinese ZIP utilities).
pub(crate) fn decode_zip_entry_name(raw: &[u8]) -> String {
    if let Ok(utf8) = std::str::from_utf8(raw) {
        return utf8.to_string();
    }
    encoding_rs::GB18030.decode(raw).0.into_owned()
}

fn compute_crc32(bytes: &[u8]) -> u32 {
    let mut crc = flate2::Crc::new();
    crc.update(bytes);
    crc.sum()
}

/// Classify a normalized APK archive path into its [`ApkEntryCategory`].
pub fn classify_apk_entry(path: &str) -> ApkEntryCategory {
    if path == "AndroidManifest.xml" || path.ends_with("/AndroidManifest.xml") {
        ApkEntryCategory::Manifest
    } else if is_dex_entry(path) {
        ApkEntryCategory::Dex
    } else if parse_native_lib_path(path).is_some() {
        ApkEntryCategory::NativeLib
    } else if path == "resources.arsc"
        || path.starts_with("res/")
        || path.starts_with("base/res/")
        || path == "base/resources.pb"
    {
        ApkEntryCategory::Resources
    } else if path.starts_with("assets/") || path.starts_with("base/assets/") {
        ApkEntryCategory::Assets
    } else if path.starts_with("META-INF/") || path.starts_with("meta-inf/") {
        ApkEntryCategory::SignatureMeta
    } else {
        ApkEntryCategory::Other
    }
}

fn normalize_apk_path(raw: &str) -> String {
    raw.replace('\\', "/")
        .trim_start_matches("./")
        .trim_start_matches('/')
        .to_string()
}

fn is_dex_entry(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    if !lower.ends_with(".dex") {
        return false;
    }
    let file_name = lower.rsplit('/').next().unwrap_or(&lower);
    let in_root = !path.contains('/');
    let in_aab_dex = lower.starts_with("base/dex/");
    (in_root || in_aab_dex) && file_name.starts_with("classes")
}

fn dex_sort_key(path: &str) -> (usize, String) {
    let fname = path.rsplit('/').next().unwrap_or(path);
    let lower = fname.to_ascii_lowercase();
    let stem = lower.strip_suffix(".dex").unwrap_or(&lower);
    let idx = if let Some(num_str) = stem.strip_prefix("classes") {
        if num_str.is_empty() {
            1usize
        } else {
            num_str.parse::<usize>().unwrap_or(usize::MAX)
        }
    } else {
        usize::MAX
    };
    (idx, path.to_string())
}

fn parse_native_lib_path(path: &str) -> Option<(String, String)> {
    let trimmed = path.strip_prefix("base/").unwrap_or(path);
    let rest = trimmed.strip_prefix("lib/")?;
    let (abi, name) = rest.split_once('/')?;
    if abi.is_empty() || name.is_empty() || !name.to_ascii_lowercase().ends_with(".so") {
        return None;
    }
    Some((abi.to_string(), name.to_string()))
}

fn is_v1_sig_block_entry(path: &str) -> bool {
    let upper = path.to_ascii_uppercase();
    upper.starts_with("META-INF/")
        && (upper.ends_with(".RSA") || upper.ends_with(".DSA") || upper.ends_with(".EC"))
}

/// Inspect the 20-byte ELF header of a native `.so` shared library to report machine & bitness.
pub fn detect_elf_arch(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 20 || &bytes[0..4] != b"\x7FELF" {
        return None;
    }
    let bits = match bytes[4] {
        1 => "32-bit",
        2 => "64-bit",
        _ => "?-bit",
    };
    let endian = match bytes[5] {
        1 => "LE",
        2 => "BE",
        _ => "?",
    };
    let e_machine = match bytes[5] {
        2 => u16::from_be_bytes([bytes[18], bytes[19]]),
        _ => u16::from_le_bytes([bytes[18], bytes[19]]),
    };
    let arch = match e_machine {
        3 => "x86",
        8 => "MIPS",
        40 => "ARM",
        62 => "x86_64",
        183 => "AArch64",
        243 => "RISC-V",
        other => return Some(format!("ELF machine 0x{other:x} ({bits} {endian})")),
    };
    Some(format!("{arch} ({bits} {endian})"))
}

fn to_lower_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}
