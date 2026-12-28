//! Pure-Rust APK archive analyzer extracting file digests, entry breakdown, binary
//! `AndroidManifest.xml`, multi-DEX bytecode structures, `resources.arsc`, native `.so` ELF/ABI
//! metadata, and v1/v2/v3/v3.1 signing certificates.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::{Cursor, Read};
use std::path::Path;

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

/// Read an APK/AAB file from disk and perform full forensic analysis.
pub fn analyze_apk_file(path: impl AsRef<Path>) -> ApkResult<ApkAnalysis> {
    let path_ref = path.as_ref();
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

/// Perform full forensic analysis on an in-memory APK/AAB byte buffer.
pub fn analyze_apk_bytes(name: impl Into<String>, bytes: &[u8]) -> ApkResult<ApkAnalysis> {
    let file_name = name.into();
    let file_size = bytes.len() as u64;
    let sha256 = to_lower_hex(sha2::Sha256::digest(bytes).as_slice());
    let blake3 = blake3::hash(bytes).to_hex().to_string();

    let mut archive = ZipArchive::new(Cursor::new(bytes)).map_err(|e| {
        ApkError::InvalidArchive(format!("{file_name}: failed to open ZIP/APK archive: {e}"))
    })?;

    let mut entries: BTreeMap<String, ApkArchiveEntry> = BTreeMap::new();
    let mut category_sizes: BTreeMap<ApkEntryCategory, CategorySizeStats> = BTreeMap::new();
    for cat in ApkEntryCategory::ALL {
        category_sizes.insert(cat, CategorySizeStats::default());
    }

    let mut native_libs: BTreeMap<String, Vec<NativeLibInfo>> = BTreeMap::new();
    let mut manifest_bytes: Option<Vec<u8>> = None;
    let mut dex_blobs: Vec<(String, Vec<u8>)> = Vec::new();
    let mut resources_bytes: Option<Vec<u8>> = None;
    let mut v1_sig_files: Vec<(String, Vec<u8>)> = Vec::new();
    let mut has_manifest_mf = false;
    let mut warnings: Vec<String> = Vec::new();

    let mut total_compressed_size = 0u64;
    let mut total_uncompressed_size = 0u64;

    for i in 0..archive.len() {
        let mut entry = archive.by_index(i).map_err(|e| {
            ApkError::InvalidArchive(format!("{file_name}: failed to read ZIP entry #{i}: {e}"))
        })?;
        if entry.is_dir() {
            continue;
        }

        let raw_name = entry
            .name()
            .map(std::borrow::Cow::into_owned)
            .unwrap_or_else(|_| String::from_utf8_lossy(entry.name_raw()).into_owned());
        let path = normalize_apk_path(&raw_name);
        if path.is_empty() {
            continue;
        }

        let compressed_size = entry.compressed_size();
        let uncompressed_size = entry.size();
        let crc32 = entry.crc32();
        let compression_method = format!("{:?}", entry.compression());
        let category = classify_apk_entry(&path);

        if uncompressed_size > MAX_ENTRY_DECOMPRESSED_BYTES {
            warnings.push(format!(
                "Skipped hashing oversized entry '{path}' ({uncompressed_size} bytes)"
            ));
            let rec = ApkArchiveEntry {
                path: path.clone(),
                category,
                compressed_size,
                uncompressed_size,
                crc32,
                compression_method,
                blake3: String::new(),
            };
            if let Some(stats) = category_sizes.get_mut(&category) {
                stats.file_count += 1;
                stats.compressed_size = stats.compressed_size.saturating_add(compressed_size);
                stats.uncompressed_size = stats.uncompressed_size.saturating_add(uncompressed_size);
            }
            total_compressed_size = total_compressed_size.saturating_add(compressed_size);
            total_uncompressed_size = total_uncompressed_size.saturating_add(uncompressed_size);
            entries.insert(path, rec);
            continue;
        }

        let mut data = Vec::with_capacity((uncompressed_size as usize).min(4 * 1024 * 1024));
        if let Err(e) = entry
            .by_ref()
            .take(MAX_ENTRY_DECOMPRESSED_BYTES)
            .read_to_end(&mut data)
        {
            warnings.push(format!("Failed to decompress entry '{path}': {e}"));
            continue;
        }

        let entry_blake3 = blake3::hash(&data).to_hex().to_string();

        if let Some(stats) = category_sizes.get_mut(&category) {
            stats.file_count += 1;
            stats.compressed_size = stats.compressed_size.saturating_add(compressed_size);
            stats.uncompressed_size = stats.uncompressed_size.saturating_add(uncompressed_size);
        }
        total_compressed_size = total_compressed_size.saturating_add(compressed_size);
        total_uncompressed_size = total_uncompressed_size.saturating_add(uncompressed_size);

        // Route forensic artifacts for specialized parsers
        if path == "AndroidManifest.xml"
            || (manifest_bytes.is_none() && path.ends_with("/AndroidManifest.xml"))
        {
            manifest_bytes = Some(data);
        } else if is_dex_entry(&path) {
            dex_blobs.push((path.clone(), data));
        } else if path == "resources.arsc" {
            resources_bytes = Some(data);
        } else if let Some((abi, lib_name)) = parse_native_lib_path(&path) {
            let elf_arch = detect_elf_arch(&data);
            native_libs.entry(abi.clone()).or_default().push(NativeLibInfo {
                abi,
                name: lib_name,
                path: path.clone(),
                compressed_size,
                uncompressed_size,
                blake3: entry_blake3.clone(),
                elf_arch,
            });
        } else if is_v1_sig_block_entry(&path) {
            v1_sig_files.push((path.clone(), data));
        } else if path.eq_ignore_ascii_case("META-INF/MANIFEST.MF") {
            has_manifest_mf = true;
        }

        entries.insert(
            path.clone(),
            ApkArchiveEntry {
                path,
                category,
                compressed_size,
                uncompressed_size,
                crc32,
                compression_method,
                blake3: entry_blake3,
            },
        );
    }

    // Sort native libs deterministically within each ABI
    for libs in native_libs.values_mut() {
        libs.sort_by(|a, b| a.name.cmp(&b.name));
    }

    // Parse AndroidManifest.xml
    let (manifest, manifest_error) = match manifest_bytes {
        Some(ref raw) => match parse_android_manifest(raw) {
            Ok(m) => (Some(m), None),
            Err(e) => {
                let msg = e.to_string();
                warnings.push(format!("AndroidManifest.xml parse error: {msg}"));
                (None, Some(msg))
            }
        },
        None => (
            None,
            Some("AndroidManifest.xml not found in archive".to_string()),
        ),
    };

    // Parse all DEX files in natural order (classes.dex, classes2.dex, ..., classes10.dex)
    dex_blobs.sort_by_key(|a| dex_sort_key(&a.0));
    let mut parsed_dex = Vec::with_capacity(dex_blobs.len());
    for (dex_name, dex_data) in dex_blobs {
        match parse_dex_file(&dex_name, &dex_data) {
            Ok(d) => parsed_dex.push(d),
            Err(e) => warnings.push(format!("DEX parse error ({dex_name}): {e}")),
        }
    }
    let dex = aggregate_dex_files(parsed_dex);

    // Parse resources.arsc if present
    let resources = match resources_bytes {
        Some(ref raw) => match parse_resources_arsc(raw) {
            Ok(r) => Some(r),
            Err(e) => {
                warnings.push(format!("resources.arsc parse error: {e}"));
                None
            }
        },
        None => None,
    };

    // Inspect v1 + v2/v3/v3.1 signatures
    v1_sig_files.sort_by(|a, b| a.0.cmp(&b.0));
    let signature = inspect_apk_signatures(bytes, &v1_sig_files, has_manifest_mf);

    let entry_count = entries.len();
    Ok(ApkAnalysis {
        file_name,
        file_path: None,
        file_size,
        total_compressed_size,
        total_uncompressed_size,
        sha256,
        blake3,
        entry_count,
        entries,
        category_sizes,
        native_libs,
        manifest,
        manifest_error,
        dex,
        resources,
        signature,
        warnings,
    })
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
    let stem = fname.strip_suffix(".dex").unwrap_or(fname);
    let num_str = stem.strip_prefix("classes").unwrap_or("");
    let idx = if num_str.is_empty() {
        1usize
    } else {
        num_str.parse::<usize>().unwrap_or(usize::MAX)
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
