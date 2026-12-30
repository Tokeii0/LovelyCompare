//! Pure-Rust Java `.jar` & `.war` archive forensic parser and comparator.
//!
//! Parses `META-INF/MANIFEST.MF` (including RFC-style 72-byte line continuations), scans all
//! `.class` files verifying the `0xCAFEBABE` JVM classfile magic and extracting major/minor
//! bytecode versions, inventories embedded libraries (`WEB-INF/lib/*.jar`, `BOOT-INF/lib/*.jar`,
//! `lib/*.jar`), and computes structural diffs across classes, manifest attributes, and libraries.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Cursor, Read};

use lc_core::DiffKind;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use zip::ZipArchive;

use crate::analyzer::{ArchiveEntryInfo, blake3_hex};
use crate::strings::{StringsAccumulator, StringsConfig, StringsSummary};
use crate::{BinaryError, BinaryResult};

/// Defensive decompression limit for buffered in-memory archive entries (128 MiB).
const MAX_ENTRY_DECOMPRESSED_BYTES: u64 = 128 * 1024 * 1024;
/// Defensive streaming hash limit for non-buffered large embedded JARs/resources (512 MiB).
const MAX_STREAM_HASH_BYTES: u64 = 512 * 1024 * 1024;
/// Maximum byte slice scanned for printable strings per entry inside a JAR/WAR (2 MiB).
const MAX_STRING_SCAN_PER_ENTRY: usize = 2 * 1024 * 1024;
/// Maximum total bytes scanned for strings across an entire JAR/WAR (16 MiB).
const MAX_STRING_SCAN_TOTAL: usize = 16 * 1024 * 1024;

/// JVM `.class` file magic header (`0xCAFEBABE`).
pub const JAVA_CLASS_MAGIC: [u8; 4] = [0xCA, 0xFE, 0xBA, 0xBE];

/// Metadata for a single JVM `.class` file inside a `.jar` / `.war`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JarClassInfo {
    /// Archive entry path (e.g. `com/example/App.class`).
    pub path: String,
    /// Dot-separated JVM class name (e.g. `com.example.App`).
    pub class_name: String,
    pub valid_magic: bool,
    pub minor_version: u16,
    pub major_version: u16,
    /// Human-readable JDK bytecode target (e.g. `Java 17`, `Java 21`).
    pub jdk_version: String,
    pub uncompressed_size: u64,
    pub blake3: String,
}

/// Metadata for an embedded `.jar` library inside a `.war` / fat `.jar`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JarEmbeddedLib {
    pub path: String,
    pub file_name: String,
    pub uncompressed_size: u64,
    pub blake3: String,
}

/// Extracted Java `.jar` / `.war` structural forensic metadata.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct JarMetadata {
    pub is_war: bool,
    pub manifest_present: bool,
    pub main_class: Option<String>,
    pub implementation_title: Option<String>,
    pub implementation_version: Option<String>,
    pub implementation_vendor: Option<String>,
    pub bundle_symbolic_name: Option<String>,
    pub bundle_version: Option<String>,
    pub created_by: Option<String>,
    pub automatic_module_name: Option<String>,
    pub multi_release: bool,
    /// All parsed `META-INF/MANIFEST.MF` attributes (main + named section attributes).
    pub manifest_attributes: BTreeMap<String, String>,
    /// All `.class` files keyed by archive path.
    pub classes: BTreeMap<String, JarClassInfo>,
    /// Embedded `.jar` libraries (e.g. `WEB-INF/lib/*.jar`, `BOOT-INF/lib/*.jar`, `lib/*.jar`).
    pub embedded_libs: BTreeMap<String, JarEmbeddedLib>,
    /// Distinct JVM bytecode versions encountered across `.class` files (e.g. `["Java 17 (61.0)"]`).
    pub jvm_versions: Vec<String>,
    pub total_class_count: usize,
    pub total_entry_count: usize,
    pub signed_meta_inf: bool,
}

/// Diff entry for a single `.class` file between two JAR/WAR archives.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JarClassDiff {
    pub path: String,
    pub class_name: String,
    pub status: DiffKind,
    pub left_major: Option<u16>,
    pub right_major: Option<u16>,
    pub left_jdk: Option<String>,
    pub right_jdk: Option<String>,
    pub left_size: Option<u64>,
    pub right_size: Option<u64>,
    pub size_delta: i64,
}

/// Diff entry for a single `META-INF/MANIFEST.MF` attribute.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JarManifestAttrDiff {
    pub key: String,
    pub status: DiffKind,
    pub left_value: Option<String>,
    pub right_value: Option<String>,
}

/// Diff entry for an embedded `.jar` library inside a WAR/fat-JAR.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JarLibDiff {
    pub path: String,
    pub file_name: String,
    pub status: DiffKind,
    pub left_size: Option<u64>,
    pub right_size: Option<u64>,
    pub size_delta: i64,
}

/// Hard upper bound on identical `.class` entries retained in [`JarDiff::unchanged_classes`]
/// (exact uncapped count is always reported in [`JarDiff::unchanged_class_count`]).
pub const MAX_UNCHANGED_JAR_CLASSES: usize = 1_000;

/// Structural forensic diff between two `.jar` / `.war` archives.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct JarDiff {
    pub left_class_count: usize,
    pub right_class_count: usize,
    pub added_classes: Vec<JarClassDiff>,
    pub removed_classes: Vec<JarClassDiff>,
    pub modified_classes: Vec<JarClassDiff>,
    /// Bounded identical `.class` files present in both archives (capped at [`MAX_UNCHANGED_JAR_CLASSES`]).
    #[serde(default)]
    pub unchanged_classes: Vec<JarClassDiff>,
    pub unchanged_class_count: usize,
    pub manifest_diffs: Vec<JarManifestAttrDiff>,
    pub added_libs: Vec<JarLibDiff>,
    pub removed_libs: Vec<JarLibDiff>,
    pub modified_libs: Vec<JarLibDiff>,
    pub jvm_version_changed: bool,
}

/// Internal bundle returned from JAR/WAR ZIP analysis.
pub(crate) struct JarParsedData {
    pub metadata: JarMetadata,
    pub entries: BTreeMap<String, ArchiveEntryInfo>,
    pub strings: StringsSummary,
    pub warnings: Vec<String>,
}

/// Parse `META-INF/MANIFEST.MF` text according to the JAR Manifest specification,
/// handling CRLF/LF line endings and 72-byte continuation lines prefixed by a single space.
pub fn parse_manifest_mf(text: &str) -> BTreeMap<String, String> {
    let mut attrs = BTreeMap::new();
    let mut unfolded_lines: Vec<String> = Vec::new();

    for raw_line in text.split('\n') {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if let Some(cont) = line.strip_prefix(' ') {
            if let Some(prev) = unfolded_lines.last_mut() {
                prev.push_str(cont);
            }
        } else {
            unfolded_lines.push(line.to_string());
        }
    }

    let mut current_section: Option<String> = None;
    for line in unfolded_lines {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            current_section = None;
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim();
            let val = v.trim();
            if key.is_empty() {
                continue;
            }
            if key.eq_ignore_ascii_case("Name") {
                current_section = Some(val.to_string());
                continue;
            }
            let full_key = match &current_section {
                Some(sec) => format!("{sec}::{key}"),
                None => key.to_string(),
            };
            attrs.insert(full_key, val.to_string());
        }
    }

    attrs
}

/// Verify JVM classfile magic (`0xCAFEBABE`) and extract `(minor_version, major_version)`.
pub fn parse_classfile_version(bytes: &[u8]) -> Option<(u16, u16)> {
    if bytes.len() < 8 || bytes[0..4] != JAVA_CLASS_MAGIC {
        return None;
    }
    let minor = u16::from_be_bytes([bytes[4], bytes[5]]);
    let major = u16::from_be_bytes([bytes[6], bytes[7]]);
    Some((minor, major))
}

/// Map a JVM classfile major version number to a human-readable Java release string.
pub fn jvm_major_to_java_version(major: u16) -> String {
    match major {
        45 => "Java 1.1".to_string(),
        46 => "Java 1.2".to_string(),
        47 => "Java 1.3".to_string(),
        48 => "Java 1.4".to_string(),
        49 => "Java 5".to_string(),
        50 => "Java 6".to_string(),
        51 => "Java 7".to_string(),
        52 => "Java 8".to_string(),
        53 => "Java 9".to_string(),
        54 => "Java 10".to_string(),
        55 => "Java 11".to_string(),
        56 => "Java 12".to_string(),
        57 => "Java 13".to_string(),
        58 => "Java 14".to_string(),
        59 => "Java 15".to_string(),
        60 => "Java 16".to_string(),
        61 => "Java 17".to_string(),
        62 => "Java 18".to_string(),
        63 => "Java 19".to_string(),
        64 => "Java 20".to_string(),
        65 => "Java 21".to_string(),
        66 => "Java 22".to_string(),
        67 => "Java 23".to_string(),
        68 => "Java 24".to_string(),
        69 => "Java 25".to_string(),
        other if other > 69 => format!("Java {}", other.saturating_sub(44)),
        other => format!("JVM v{other}"),
    }
}

struct JarEntryTask {
    idx: usize,
    name: String,
    compressed_size: u64,
    uncompressed_size: u64,
    crc32: u32,
    category: &'static str,
    is_manifest: bool,
    is_class: bool,
    is_embedded_jar: bool,
    string_scan_len: usize,
}

struct JarEntryResult {
    name: String,
    compressed_size: u64,
    uncompressed_size: u64,
    crc32: u32,
    category: &'static str,
    digest: String,
    is_manifest: bool,
    is_class: bool,
    is_embedded_jar: bool,
    manifest_bytes: Option<Vec<u8>>,
    class_version: Option<(u16, u16)>,
    string_scan_bytes: Option<Vec<u8>>,
    warning: Option<String>,
}

fn process_jar_entry(
    archive: &mut ZipArchive<Cursor<&[u8]>>,
    task: &JarEntryTask,
) -> BinaryResult<JarEntryResult> {
    let mut entry = archive.by_index(task.idx).map_err(|e| {
        BinaryError::Archive(format!("failed to read JAR entry #{}: {e}", task.idx))
    })?;

    let mut manifest_bytes = None;
    let mut class_version = None;
    let mut string_scan_bytes = None;
    let mut warning = None;

    let needs_buffer = task.is_manifest || task.string_scan_len > 0;
    let digest = if needs_buffer {
        if task.uncompressed_size <= MAX_ENTRY_DECOMPRESSED_BYTES {
            let mut buf = Vec::with_capacity(task.uncompressed_size.min(4 * 1024 * 1024) as usize);
            match entry
                .by_ref()
                .take(MAX_ENTRY_DECOMPRESSED_BYTES)
                .read_to_end(&mut buf)
            {
                Ok(_) => {
                    let d = blake3_hex(&buf);
                    if task.is_class {
                        class_version = parse_classfile_version(&buf);
                    }
                    if task.is_manifest {
                        if task.string_scan_len > 0 {
                            let sl = buf.len().min(task.string_scan_len);
                            string_scan_bytes = Some(buf[..sl].to_vec());
                        }
                        manifest_bytes = Some(buf);
                    } else if task.string_scan_len > 0 {
                        let sl = buf.len().min(task.string_scan_len);
                        buf.truncate(sl);
                        string_scan_bytes = Some(buf);
                    }
                    d
                }
                Err(err) => {
                    warning = Some(format!(
                        "failed to decompress JAR entry `{}`: {err}",
                        task.name
                    ));
                    format!("crc32:{:08x}", task.crc32)
                }
            }
        } else {
            warning = Some(format!(
                "skipped oversized JAR entry `{}` ({} bytes > limit)",
                task.name, task.uncompressed_size
            ));
            format!("crc32:{:08x}", task.crc32)
        }
    } else if task.uncompressed_size <= MAX_STREAM_HASH_BYTES {
        // Stream-hash embedded JARs (`BOOT-INF/lib/*.jar`, `WEB-INF/lib/*.jar`), `.class` files
        // beyond string-scan cap (capturing only the 8-byte header), and binary resources in 64 KiB chunks.
        match stream_blake3_and_head8(&mut entry, MAX_STREAM_HASH_BYTES) {
            Ok((d, head8, head_len)) => {
                if task.is_class {
                    class_version = parse_classfile_version(&head8[..head_len]);
                }
                d
            }
            Err(err) => {
                warning = Some(format!(
                    "failed to decompress JAR entry `{}`: {err}",
                    task.name
                ));
                format!("crc32:{:08x}", task.crc32)
            }
        }
    } else {
        warning = Some(format!(
            "skipped oversized JAR entry `{}` ({} bytes > limit)",
            task.name, task.uncompressed_size
        ));
        format!("crc32:{:08x}", task.crc32)
    };

    Ok(JarEntryResult {
        name: task.name.clone(),
        compressed_size: task.compressed_size,
        uncompressed_size: task.uncompressed_size,
        crc32: task.crc32,
        category: task.category,
        digest,
        is_manifest: task.is_manifest,
        is_class: task.is_class,
        is_embedded_jar: task.is_embedded_jar,
        manifest_bytes,
        class_version,
        string_scan_bytes,
        warning,
    })
}

/// Analyze a `.jar` or `.war` ZIP archive from raw bytes, optionally reusing an already-opened
/// [`ZipArchive`] from format detection.
pub(crate) fn analyze_jar_zip_with_archive<'a>(
    file_name: &str,
    bytes: &'a [u8],
    existing_archive: Option<ZipArchive<Cursor<&'a [u8]>>>,
    strings_config: &StringsConfig,
) -> BinaryResult<JarParsedData> {
    let mut archive = match existing_archive {
        Some(a) => a,
        None => ZipArchive::new(Cursor::new(bytes))
            .map_err(|e| BinaryError::Archive(format!("failed to open JAR/WAR archive: {e}")))?,
    };

    let mut metadata = JarMetadata {
        is_war: file_name.to_ascii_lowercase().ends_with(".war"),
        ..JarMetadata::default()
    };

    let entry_count = archive.len();
    let mut tasks = Vec::with_capacity(entry_count);
    let mut budgeted_string_bytes = 0usize;

    // Pass 1: fast central-directory metadata scan (zero decompression) to plan parallel tasks.
    for idx in 0..entry_count {
        let entry = archive
            .by_index_raw(idx)
            .map_err(|e| BinaryError::Archive(format!("failed to read JAR entry #{idx}: {e}")))?;
        let name = decode_zip_entry_name(entry.name_raw());
        if entry.is_dir() || name.ends_with('/') {
            continue;
        }
        let compressed_size = entry.compressed_size();
        let uncompressed_size = entry.size();
        let crc32 = entry.crc32();

        if name.starts_with("WEB-INF/") {
            metadata.is_war = true;
        }

        let category = classify_jar_entry(&name);
        if category == "signature" {
            metadata.signed_meta_inf = true;
        }

        let is_manifest = name.eq_ignore_ascii_case("META-INF/MANIFEST.MF");
        let is_class = name.ends_with(".class");
        let is_embedded_jar = is_embedded_jar_path(&name);
        let should_scan = is_class
            || is_manifest
            || name.ends_with(".xml")
            || name.ends_with(".properties")
            || name.ends_with(".yml")
            || name.ends_with(".yaml")
            || name.ends_with(".json");

        let string_scan_len = if should_scan
            && uncompressed_size <= MAX_ENTRY_DECOMPRESSED_BYTES
            && budgeted_string_bytes < MAX_STRING_SCAN_TOTAL
        {
            let remaining = MAX_STRING_SCAN_TOTAL.saturating_sub(budgeted_string_bytes);
            let planned = (uncompressed_size as usize)
                .min(MAX_STRING_SCAN_PER_ENTRY)
                .min(remaining);
            budgeted_string_bytes = budgeted_string_bytes.saturating_add(planned);
            planned
        } else {
            0
        };

        tasks.push(JarEntryTask {
            idx,
            name,
            compressed_size,
            uncompressed_size,
            crc32,
            category,
            is_manifest,
            is_class,
            is_embedded_jar,
            string_scan_len,
        });
    }

    // Pass 2: decompress & BLAKE3-hash entries in parallel across cores via per-thread ZipArchive.
    let results: Vec<JarEntryResult> = if tasks.len() >= 8 {
        tasks
            .par_iter()
            .map_init(
                || ZipArchive::new(Cursor::new(bytes)),
                |archive_res, task| match archive_res {
                    Ok(local_archive) => process_jar_entry(local_archive, task),
                    Err(e) => Err(BinaryError::Archive(format!(
                        "failed to open worker JAR archive: {e}"
                    ))),
                },
            )
            .collect::<BinaryResult<Vec<_>>>()?
    } else {
        tasks
            .iter()
            .map(|task| process_jar_entry(&mut archive, task))
            .collect::<BinaryResult<Vec<_>>>()?
    };

    // Pass 3: deterministic reduction into JarMetadata, entries, and a single StringsAccumulator.
    let mut entries = BTreeMap::new();
    let mut warnings = Vec::new();
    let mut strings_acc = StringsAccumulator::new(strings_config);
    let mut version_set = BTreeSet::new();

    for res in results {
        if let Some(w) = res.warning {
            warnings.push(w);
        }

        if res.is_embedded_jar {
            let lib_file_name = res.name.rsplit('/').next().unwrap_or(&res.name).to_string();
            metadata.embedded_libs.insert(
                res.name.clone(),
                JarEmbeddedLib {
                    path: res.name.clone(),
                    file_name: lib_file_name,
                    uncompressed_size: res.uncompressed_size,
                    blake3: res.digest.clone(),
                },
            );
        }

        if res.is_manifest
            && let Some(ref data) = res.manifest_bytes
        {
            metadata.manifest_present = true;
            let text = String::from_utf8_lossy(data);
            let attrs = parse_manifest_mf(&text);
            metadata.main_class = lookup_manifest_ci(&attrs, "Main-Class");
            metadata.implementation_title = lookup_manifest_ci(&attrs, "Implementation-Title");
            metadata.implementation_version =
                lookup_manifest_ci(&attrs, "Implementation-Version");
            metadata.implementation_vendor = lookup_manifest_ci(&attrs, "Implementation-Vendor");
            metadata.bundle_symbolic_name = lookup_manifest_ci(&attrs, "Bundle-SymbolicName");
            metadata.bundle_version = lookup_manifest_ci(&attrs, "Bundle-Version");
            metadata.created_by = lookup_manifest_ci(&attrs, "Created-By")
                .or_else(|| lookup_manifest_ci(&attrs, "Build-Jdk"));
            metadata.automatic_module_name = lookup_manifest_ci(&attrs, "Automatic-Module-Name");
            metadata.multi_release = lookup_manifest_ci(&attrs, "Multi-Release")
                .is_some_and(|v| v.eq_ignore_ascii_case("true"));
            metadata.manifest_attributes = attrs;
        }

        if res.is_class {
            let (valid_magic, minor_version, major_version, jdk_version) = match res.class_version {
                Some((minor, major)) => {
                    let jdk = jvm_major_to_java_version(major);
                    version_set.insert(format!("{jdk} ({major}.{minor})"));
                    (true, minor, major, jdk)
                }
                None => (false, 0, 0, "Invalid".to_string()),
            };
            let class_name = path_to_java_class_name(&res.name);
            metadata.classes.insert(
                res.name.clone(),
                JarClassInfo {
                    path: res.name.clone(),
                    class_name,
                    valid_magic,
                    minor_version,
                    major_version,
                    jdk_version,
                    uncompressed_size: res.uncompressed_size,
                    blake3: res.digest.clone(),
                },
            );
        }

        if let Some(ref scan_buf) = res.string_scan_bytes
            && !strings_acc.is_full()
        {
            strings_acc.push_bytes(scan_buf);
        }

        entries.insert(
            res.name.clone(),
            ArchiveEntryInfo {
                path: res.name,
                category: res.category.to_string(),
                compressed_size: res.compressed_size,
                uncompressed_size: res.uncompressed_size,
                crc32: res.crc32,
                blake3: res.digest,
            },
        );
    }

    metadata.jvm_versions = version_set.into_iter().collect();
    metadata.total_class_count = metadata.classes.len();
    metadata.total_entry_count = entries.len();

    Ok(JarParsedData {
        metadata,
        entries,
        strings: strings_acc.finalize(),
        warnings,
    })
}

/// Compute structural diff between two analyzed `.jar` / `.war` packages.
pub fn diff_jar(left: &JarMetadata, right: &JarMetadata) -> JarDiff {
    let mut added_classes = Vec::new();
    let mut removed_classes = Vec::new();
    let mut modified_classes = Vec::new();
    let mut unchanged_classes = Vec::new();
    let mut unchanged_class_count = 0usize;

    for (path, r_cls) in &right.classes {
        match left.classes.get(path) {
            None => added_classes.push(JarClassDiff {
                path: path.clone(),
                class_name: r_cls.class_name.clone(),
                status: DiffKind::Added,
                left_major: None,
                right_major: Some(r_cls.major_version),
                left_jdk: None,
                right_jdk: Some(r_cls.jdk_version.clone()),
                left_size: None,
                right_size: Some(r_cls.uncompressed_size),
                size_delta: r_cls.uncompressed_size as i64,
            }),
            Some(l_cls) => {
                if l_cls.blake3 == r_cls.blake3
                    && l_cls.major_version == r_cls.major_version
                    && l_cls.minor_version == r_cls.minor_version
                {
                    unchanged_class_count += 1;
                    if unchanged_classes.len() < MAX_UNCHANGED_JAR_CLASSES {
                        unchanged_classes.push(JarClassDiff {
                            path: path.clone(),
                            class_name: r_cls.class_name.clone(),
                            status: DiffKind::Unchanged,
                            left_major: Some(l_cls.major_version),
                            right_major: Some(r_cls.major_version),
                            left_jdk: Some(l_cls.jdk_version.clone()),
                            right_jdk: Some(r_cls.jdk_version.clone()),
                            left_size: Some(l_cls.uncompressed_size),
                            right_size: Some(r_cls.uncompressed_size),
                            size_delta: 0,
                        });
                    }
                } else {
                    modified_classes.push(JarClassDiff {
                        path: path.clone(),
                        class_name: r_cls.class_name.clone(),
                        status: DiffKind::Modified,
                        left_major: Some(l_cls.major_version),
                        right_major: Some(r_cls.major_version),
                        left_jdk: Some(l_cls.jdk_version.clone()),
                        right_jdk: Some(r_cls.jdk_version.clone()),
                        left_size: Some(l_cls.uncompressed_size),
                        right_size: Some(r_cls.uncompressed_size),
                        size_delta: r_cls.uncompressed_size as i64 - l_cls.uncompressed_size as i64,
                    });
                }
            }
        }
    }

    for (path, l_cls) in &left.classes {
        if !right.classes.contains_key(path) {
            removed_classes.push(JarClassDiff {
                path: path.clone(),
                class_name: l_cls.class_name.clone(),
                status: DiffKind::Removed,
                left_major: Some(l_cls.major_version),
                right_major: None,
                left_jdk: Some(l_cls.jdk_version.clone()),
                right_jdk: None,
                left_size: Some(l_cls.uncompressed_size),
                right_size: None,
                size_delta: -(l_cls.uncompressed_size as i64),
            });
        }
    }

    // Manifest attributes diff
    let mut manifest_diffs = Vec::new();
    let mut all_keys = std::collections::BTreeSet::new();
    all_keys.extend(left.manifest_attributes.keys().cloned());
    all_keys.extend(right.manifest_attributes.keys().cloned());
    for key in all_keys {
        let lv = left.manifest_attributes.get(&key).cloned();
        let rv = right.manifest_attributes.get(&key).cloned();
        let status = match (&lv, &rv) {
            (None, Some(_)) => DiffKind::Added,
            (Some(_), None) => DiffKind::Removed,
            (Some(a), Some(b)) if a != b => DiffKind::Modified,
            _ => continue,
        };
        manifest_diffs.push(JarManifestAttrDiff {
            key,
            status,
            left_value: lv,
            right_value: rv,
        });
    }

    // Embedded library diff
    let mut added_libs = Vec::new();
    let mut removed_libs = Vec::new();
    let mut modified_libs = Vec::new();

    for (path, r_lib) in &right.embedded_libs {
        match left.embedded_libs.get(path) {
            None => added_libs.push(JarLibDiff {
                path: path.clone(),
                file_name: r_lib.file_name.clone(),
                status: DiffKind::Added,
                left_size: None,
                right_size: Some(r_lib.uncompressed_size),
                size_delta: r_lib.uncompressed_size as i64,
            }),
            Some(l_lib) if l_lib.blake3 != r_lib.blake3 => modified_libs.push(JarLibDiff {
                path: path.clone(),
                file_name: r_lib.file_name.clone(),
                status: DiffKind::Modified,
                left_size: Some(l_lib.uncompressed_size),
                right_size: Some(r_lib.uncompressed_size),
                size_delta: r_lib.uncompressed_size as i64 - l_lib.uncompressed_size as i64,
            }),
            Some(_) => {}
        }
    }
    for (path, l_lib) in &left.embedded_libs {
        if !right.embedded_libs.contains_key(path) {
            removed_libs.push(JarLibDiff {
                path: path.clone(),
                file_name: l_lib.file_name.clone(),
                status: DiffKind::Removed,
                left_size: Some(l_lib.uncompressed_size),
                right_size: None,
                size_delta: -(l_lib.uncompressed_size as i64),
            });
        }
    }

    JarDiff {
        left_class_count: left.total_class_count,
        right_class_count: right.total_class_count,
        added_classes,
        removed_classes,
        modified_classes,
        unchanged_classes,
        unchanged_class_count,
        manifest_diffs,
        added_libs,
        removed_libs,
        modified_libs,
        jvm_version_changed: left.jvm_versions != right.jvm_versions,
    }
}

fn classify_jar_entry(name: &str) -> &'static str {
    let lower = name.to_ascii_lowercase();
    if lower == "meta-inf/manifest.mf" {
        "manifest"
    } else if lower.starts_with("meta-inf/")
        && (lower.ends_with(".sf")
            || lower.ends_with(".rsa")
            || lower.ends_with(".dsa")
            || lower.ends_with(".ec"))
    {
        "signature"
    } else if lower.ends_with(".class") {
        "class"
    } else if is_embedded_jar_path(&lower) {
        "embedded_lib"
    } else if lower.starts_with("meta-inf/") {
        "meta_inf"
    } else if lower.starts_with("web-inf/") {
        "web_inf"
    } else {
        "resource"
    }
}

fn is_embedded_jar_path(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.ends_with(".jar")
        && (lower.starts_with("web-inf/lib/")
            || lower.starts_with("boot-inf/lib/")
            || lower.starts_with("lib/")
            || lower.contains("/lib/"))
}

fn path_to_java_class_name(path: &str) -> String {
    let stripped = path
        .strip_prefix("WEB-INF/classes/")
        .or_else(|| path.strip_prefix("BOOT-INF/classes/"))
        .unwrap_or(path);
    let stripped = stripped.strip_suffix(".class").unwrap_or(stripped);
    stripped.replace('/', ".")
}

fn lookup_manifest_ci(attrs: &BTreeMap<String, String>, key: &str) -> Option<String> {
    if let Some(v) = attrs.get(key) {
        return Some(v.clone());
    }
    attrs
        .iter()
        .find(|(k, _)| !k.contains("::") && k.eq_ignore_ascii_case(key))
        .map(|(_, v)| v.clone())
}

pub(crate) fn decode_zip_entry_name(raw: &[u8]) -> String {
    if let Ok(utf8) = std::str::from_utf8(raw) {
        return utf8.to_string();
    }
    encoding_rs::GB18030.decode(raw).0.into_owned()
}

fn stream_blake3_and_head8(
    reader: &mut impl Read,
    max_bytes: u64,
) -> std::io::Result<(String, [u8; 8], usize)> {
    let mut hasher = blake3::Hasher::new();
    let mut limited = reader.take(max_bytes);
    let mut buf = [0u8; 64 * 1024];
    let mut head = [0u8; 8];
    let mut head_len = 0usize;
    loop {
        let n = limited.read(&mut buf)?;
        if n == 0 {
            break;
        }
        if head_len < 8 {
            let take = (8 - head_len).min(n);
            head[head_len..head_len + take].copy_from_slice(&buf[..take]);
            head_len += take;
        }
        hasher.update(&buf[..n]);
    }
    Ok((hasher.finalize().to_hex().to_string(), head, head_len))
}
