//! Multi-format pure-Rust binary forensic analyzer for PE, ELF, Mach-O (single & universal fat),
//! iOS `.ipa`, and Java `.jar` / `.war` artifacts.
//!
//! Zero OpenSSL, zero external CLI dependencies, and zero non-test `.unwrap()`/`.expect()`/`panic!`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs::File;
use std::io::Cursor;
use std::path::Path;

use goblin::elf::{Elf, dynamic as elf_dyn, header as elf_hdr, program_header as elf_ph, section_header as elf_sh, sym as elf_sym};
use goblin::mach::{Mach, MachO, SingleArch, constants::cputype, header as mach_hdr, load_command::CommandVariant};
use goblin::pe::{PE, dll_characteristic as pe_dll, header as pe_hdr, options as pe_opts, section_table as pe_sec, subsystem as pe_sub};
use serde::{Deserialize, Serialize};
use sha2::Digest as _;
use zip::ZipArchive;

use crate::ipa::{IpaMetadata, analyze_ipa_zip_with_archive};
use crate::jar::{JarMetadata, analyze_jar_zip_with_archive};
use crate::strings::{StringsConfig, StringsSummary, extract_strings};
use crate::{BinaryError, BinaryResult};

/// Shannon entropy threshold (`0.0..=8.0` bits/byte) above which a section or file is flagged
/// as high-entropy / likely packed, compressed, or encrypted.
pub const HIGH_ENTROPY_THRESHOLD: f64 = 7.0;

/// Detected binary executable or package container format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BinaryFormat {
    Pe,
    Elf,
    MachO,
    Ipa,
    Jar,
    War,
    Unknown,
}

impl BinaryFormat {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pe => "Windows PE",
            Self::Elf => "ELF",
            Self::MachO => "Mach-O",
            Self::Ipa => "iOS IPA",
            Self::Jar => "Java JAR",
            Self::War => "Java WAR",
            Self::Unknown => "Raw / Unknown Binary",
        }
    }
}

/// Unified section / segment metadata across PE, ELF, and Mach-O executables.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SectionInfo {
    pub name: String,
    pub virtual_address: u64,
    pub virtual_size: u64,
    pub raw_offset: u64,
    pub raw_size: u64,
    pub characteristics: u64,
    /// Human-readable permission/type flags (e.g. `"R-X"`, `"RW-"`, `"R--"`).
    pub flags: String,
    /// Shannon entropy in `0.0..=8.0` bits per byte.
    pub entropy: f64,
    /// `true` when `entropy >= 7.0` (`HIGH_ENTROPY_THRESHOLD`).
    pub high_entropy_packed: bool,
}

/// Imported symbol paired with its declaring library (DLL / dylib / ELF dynamic table).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ImportEntry {
    pub library: String,
    pub symbol: String,
}

/// Exported or defined symbol summary.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct SymbolInfo {
    pub name: String,
    pub address: u64,
    pub kind: String,
}

/// Inventory entry for archive-based packages (`.ipa`, `.jar`, `.war`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveEntryInfo {
    pub path: String,
    pub category: String,
    pub compressed_size: u64,
    pub uncompressed_size: u64,
    pub crc32: u32,
    pub blake3: String,
}

/// Extracted X.509 certificate summary from a PE Authenticode Security Directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeCertificateSummary {
    /// Lowercase 64-char SHA-256 hex digest of the raw DER X.509 certificate bytes.
    pub sha256: String,
    /// Best-effort extracted Common Name / Organization from X.509 subject attributes, if present.
    pub subject_hint: Option<String>,
    pub der_len: usize,
}

/// PE Authenticode Security Directory (`IMAGE_DIRECTORY_ENTRY_SECURITY`) metadata.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeSecurityInfo {
    pub security_directory_present: bool,
    pub security_directory_offset: Option<u32>,
    pub security_directory_size: u32,
    pub win_cert_count: usize,
    pub win_cert_types: Vec<String>,
    /// Extracted embedded X.509 certificate SHA-256 digests and subject hints.
    pub certificates: Vec<PeCertificateSummary>,
    /// PE `DllCharacteristics` security hardening flags.
    pub aslr: bool,
    pub high_entropy_va: bool,
    pub dep_nx: bool,
    pub cfg: bool,
    pub no_seh: bool,
    pub force_integrity: bool,
}

/// PE `RT_VERSION` (`VS_FIXEDFILEINFO` + `StringFileInfo`) metadata.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeVersionInfo {
    pub file_version: Option<String>,
    pub product_version: Option<String>,
    pub file_flags: u32,
    pub file_os: u32,
    pub file_type: u32,
    pub strings: BTreeMap<String, String>,
}

/// Windows PE32 / PE32+ forensic metadata.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeMetadata {
    pub is_64bit: bool,
    pub is_dll: bool,
    pub machine: String,
    pub subsystem: String,
    pub entry_point: u64,
    pub image_base: u64,
    pub timestamp: u32,
    pub characteristics: u16,
    pub dll_characteristics: u16,
    /// Imported functions grouped by DLL name.
    pub imports_by_dll: BTreeMap<String, Vec<String>>,
    pub security: PeSecurityInfo,
    pub version_info: Option<PeVersionInfo>,
}

/// ELF RELRO (Relocation Read-Only) mitigation level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RelroLevel {
    None,
    Partial,
    Full,
}

impl RelroLevel {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "None",
            Self::Partial => "Partial RELRO",
            Self::Full => "Full RELRO",
        }
    }
}

/// ELF binary exploit-mitigation posture.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ElfMitigations {
    pub pie: bool,
    pub nx: bool,
    pub relro: RelroLevel,
    pub stack_canary: bool,
    pub fortify_source: bool,
    pub stripped: bool,
}

/// Linux / Android ELF32 / ELF64 forensic metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ElfMetadata {
    pub is_64bit: bool,
    pub endianness: String,
    pub elf_type: String,
    pub machine: String,
    pub entry_point: u64,
    pub interpreter: Option<String>,
    pub soname: Option<String>,
    pub needed_libs: Vec<String>,
    pub rpath: Vec<String>,
    pub runpath: Vec<String>,
    pub dynamic_symbol_count: usize,
    pub static_symbol_count: usize,
    pub mitigations: ElfMitigations,
}

/// Per-architecture slice summary inside a Mach-O or Universal Fat binary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MachOArchSlice {
    pub arch: String,
    pub is_64bit: bool,
    pub file_type: String,
    pub entry_point: u64,
    pub pie: bool,
    pub has_code_signature: bool,
    pub is_encrypted: bool,
    pub linked_dylibs: Vec<String>,
    pub rpaths: Vec<String>,
}

/// macOS / iOS Mach-O (single or universal fat) forensic metadata.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MachOMetadata {
    pub is_fat: bool,
    pub architectures: Vec<String>,
    pub file_type: String,
    pub entry_point: u64,
    pub pie: bool,
    pub has_code_signature: bool,
    pub is_encrypted: bool,
    pub linked_dylibs: Vec<String>,
    pub rpaths: Vec<String>,
    pub slices: Vec<MachOArchSlice>,
}

/// Complete unified forensic analysis result for a single binary or package artifact.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BinaryAnalysis {
    pub file_name: String,
    pub file_path: Option<String>,
    pub file_size: u64,
    /// Lowercase 64-char SHA-256 hex digest of raw file bytes.
    pub sha256: String,
    /// Lowercase 64-char BLAKE3 hex digest of raw file bytes.
    pub blake3: String,
    pub format: BinaryFormat,
    /// Normalized CPU architecture summary (e.g. `["x86_64"]`, `["arm64", "x86_64"]`, `["JVM"]`).
    pub architectures: Vec<String>,
    /// Overall Shannon entropy of the entire file in `0.0..=8.0`.
    pub overall_entropy: f64,
    /// `true` when overall entropy or any executable section meets/exceeds `7.0`.
    pub high_entropy_packed: bool,
    pub sections: Vec<SectionInfo>,
    /// Normalized dependency list (PE DLLs, ELF `DT_NEEDED`, Mach-O dylibs, JAR embedded libs).
    pub dependencies: Vec<String>,
    pub imports: Vec<ImportEntry>,
    pub exports: Vec<SymbolInfo>,
    pub pe: Option<PeMetadata>,
    pub elf: Option<ElfMetadata>,
    pub macho: Option<MachOMetadata>,
    pub ipa: Option<IpaMetadata>,
    pub jar: Option<JarMetadata>,
    /// Archive entries for container formats (`.ipa`, `.jar`, `.war`).
    pub archive_entries: BTreeMap<String, ArchiveEntryInfo>,
    pub strings: StringsSummary,
    pub warnings: Vec<String>,
}

/// Internal parsed Mach-O output shared with `ipa.rs`.
pub(crate) struct MachOParsedPart {
    pub architectures: Vec<String>,
    pub metadata: MachOMetadata,
    pub sections: Vec<SectionInfo>,
    pub dependencies: Vec<String>,
    pub imports: Vec<ImportEntry>,
    pub exports: Vec<SymbolInfo>,
    pub warnings: Vec<String>,
}

/// Compute Shannon entropy in bits per byte (`0.0..=8.0`) over `bytes`.
///
/// Uses a 4-way unrolled byte histogram to avoid CPU store-to-load forwarding stalls on
/// zero-padded executable sections.
pub fn shannon_entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut c0 = [0u64; 256];
    let mut c1 = [0u64; 256];
    let mut c2 = [0u64; 256];
    let mut c3 = [0u64; 256];

    let (chunks, rem) = bytes.as_chunks::<4>();
    for &[b0, b1, b2, b3] in chunks {
        c0[usize::from(b0)] += 1;
        c1[usize::from(b1)] += 1;
        c2[usize::from(b2)] += 1;
        c3[usize::from(b3)] += 1;
    }
    for &b in rem {
        c0[usize::from(b)] += 1;
    }

    let len = bytes.len() as f64;
    let mut entropy = 0.0f64;
    for i in 0..256 {
        let c = c0[i] + c1[i] + c2[i] + c3[i];
        if c > 0 {
            let p = c as f64 / len;
            entropy -= p * p.log2();
        }
    }
    entropy.clamp(0.0, 8.0)
}

/// Compute lowercase hexadecimal SHA-256 digest of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = sha2::Sha256::digest(bytes);
    let mut hex = String::with_capacity(64);
    for b in digest {
        let _ = write!(hex, "{b:02x}");
    }
    hex
}

/// Compute lowercase hexadecimal BLAKE3 digest of `bytes` (multi-threaded via rayon for >= 128 KiB).
pub fn blake3_hex(bytes: &[u8]) -> String {
    const PARALLEL_THRESHOLD: usize = 128 * 1024;
    if bytes.len() >= PARALLEL_THRESHOLD {
        let mut hasher = blake3::Hasher::new();
        hasher.update_rayon(bytes);
        hasher.finalize().to_hex().to_string()
    } else {
        blake3::hash(bytes).to_hex().to_string()
    }
}

/// Read a binary or package file from disk and perform full multi-format forensic analysis.
///
/// Uses memory-mapped I/O (`memmap2::Mmap`) when available, falling back cleanly to `std::fs::read`.
pub fn analyze_binary_file(path: impl AsRef<Path>) -> BinaryResult<BinaryAnalysis> {
    let path_ref = path.as_ref();
    let file_name = path_ref
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("binary")
        .to_string();

    let file = File::open(path_ref)?;
    let meta = file.metadata()?;
    let mut analysis = if meta.len() == 0 {
        analyze_binary_bytes(&file_name, &[])?
    } else if let Ok(mmap) = unsafe { memmap2::Mmap::map(&file) } {
        // SAFETY: Read-only mapping held exclusively for this synchronous analysis call.
        analyze_binary_bytes(&file_name, &mmap)?
    } else {
        let bytes = std::fs::read(path_ref)?;
        analyze_binary_bytes(&file_name, &bytes)?
    };
    analysis.file_path = Some(path_ref.display().to_string());
    Ok(analysis)
}

/// Auto-detect format and analyze raw binary/package bytes using default string extraction settings.
pub fn analyze_binary_bytes(file_name: &str, bytes: &[u8]) -> BinaryResult<BinaryAnalysis> {
    analyze_binary_bytes_with_config(file_name, bytes, &StringsConfig::default())
}

/// Auto-detect format and analyze raw binary/package bytes with custom [`StringsConfig`].
pub fn analyze_binary_bytes_with_config(
    file_name: &str,
    bytes: &[u8],
    strings_config: &StringsConfig,
) -> BinaryResult<BinaryAnalysis> {
    if bytes.is_empty() {
        return Err(BinaryError::InvalidFormat(
            "empty binary input (0 bytes)".into(),
        ));
    }

    let file_size = bytes.len() as u64;

    // Detect format first (opening any ZIP archive ONCE so JAR/WAR/IPA do not re-parse central dir).
    let (detected, opened_zip) = detect_format_with_zip(file_name, bytes);
    let is_zip_package = matches!(
        detected,
        BinaryFormat::Jar | BinaryFormat::War | BinaryFormat::Ipa
    );

    // Compute SHA-256, BLAKE3 (parallelized on large buffers), and Shannon entropy (skipped for
    // compressed ZIP containers JAR/WAR/IPA where whole-archive entropy is always ~7.99 and unused).
    const PARALLEL_HASH_THRESHOLD: usize = 128 * 1024;
    let (sha256, blake3, overall_entropy) = if bytes.len() >= PARALLEL_HASH_THRESHOLD {
        if is_zip_package {
            let (s, b) = rayon::join(|| sha256_hex(bytes), || blake3_hex(bytes));
            (s, b, 0.0)
        } else {
            let ((s, b), e) = rayon::join(
                || rayon::join(|| sha256_hex(bytes), || blake3_hex(bytes)),
                || shannon_entropy(bytes),
            );
            (s, b, e)
        }
    } else if is_zip_package {
        (sha256_hex(bytes), blake3_hex(bytes), 0.0)
    } else {
        (sha256_hex(bytes), blake3_hex(bytes), shannon_entropy(bytes))
    };

    match detected {
        BinaryFormat::Pe => analyze_pe(
            file_name,
            bytes,
            sha256,
            blake3,
            overall_entropy,
            strings_config,
        ),
        BinaryFormat::Elf => analyze_elf(
            file_name,
            bytes,
            sha256,
            blake3,
            overall_entropy,
            strings_config,
        ),
        BinaryFormat::MachO => {
            let parsed = analyze_macho_bytes(bytes)?;
            let strings = extract_strings(bytes, strings_config);
            let high_entropy_packed = overall_entropy >= HIGH_ENTROPY_THRESHOLD
                || parsed.sections.iter().any(|s| s.high_entropy_packed);
            Ok(BinaryAnalysis {
                file_name: file_name.to_string(),
                file_path: None,
                file_size,
                sha256,
                blake3,
                format: BinaryFormat::MachO,
                architectures: parsed.architectures,
                overall_entropy,
                high_entropy_packed,
                sections: parsed.sections,
                dependencies: parsed.dependencies,
                imports: parsed.imports,
                exports: parsed.exports,
                pe: None,
                elf: None,
                macho: Some(parsed.metadata),
                ipa: None,
                jar: None,
                archive_entries: BTreeMap::new(),
                strings,
                warnings: parsed.warnings,
            })
        }
        BinaryFormat::Ipa => {
            let parsed = analyze_ipa_zip_with_archive(bytes, opened_zip, strings_config)?;
            let high_entropy_packed = parsed.sections.iter().any(|s| s.high_entropy_packed);
            let architectures = if parsed.architectures.is_empty() {
                vec!["iOS".to_string()]
            } else {
                parsed.architectures
            };
            Ok(BinaryAnalysis {
                file_name: file_name.to_string(),
                file_path: None,
                file_size,
                sha256,
                blake3,
                format: BinaryFormat::Ipa,
                architectures,
                overall_entropy,
                high_entropy_packed,
                sections: parsed.sections,
                dependencies: parsed.dependencies,
                imports: parsed.imports,
                exports: parsed.exports,
                pe: None,
                elf: None,
                macho: parsed.macho,
                ipa: Some(parsed.metadata),
                jar: None,
                archive_entries: parsed.entries,
                strings: parsed.strings,
                warnings: parsed.warnings,
            })
        }
        BinaryFormat::Jar | BinaryFormat::War => {
            let parsed = analyze_jar_zip_with_archive(file_name, bytes, opened_zip, strings_config)?;
            let format = if parsed.metadata.is_war {
                BinaryFormat::War
            } else {
                BinaryFormat::Jar
            };
            let dependencies: Vec<String> = parsed
                .metadata
                .embedded_libs
                .values()
                .map(|l| l.file_name.clone())
                .collect();
            let architectures = if parsed.metadata.jvm_versions.is_empty() {
                vec!["JVM".to_string()]
            } else {
                parsed.metadata.jvm_versions.clone()
            };
            let exports: Vec<SymbolInfo> = parsed
                .metadata
                .classes
                .values()
                .map(|c| SymbolInfo {
                    name: c.class_name.clone(),
                    address: u64::from(c.major_version),
                    kind: c.jdk_version.clone(),
                })
                .collect();
            Ok(BinaryAnalysis {
                file_name: file_name.to_string(),
                file_path: None,
                file_size,
                sha256,
                blake3,
                format,
                architectures,
                overall_entropy,
                high_entropy_packed: false,
                sections: Vec::new(),
                dependencies,
                imports: Vec::new(),
                exports,
                pe: None,
                elf: None,
                macho: None,
                ipa: None,
                jar: Some(parsed.metadata),
                archive_entries: parsed.entries,
                strings: parsed.strings,
                warnings: parsed.warnings,
            })
        }
        BinaryFormat::Unknown => {
            let strings = extract_strings(bytes, strings_config);
            Ok(BinaryAnalysis {
                file_name: file_name.to_string(),
                file_path: None,
                file_size,
                sha256,
                blake3,
                format: BinaryFormat::Unknown,
                architectures: vec!["Unknown".to_string()],
                overall_entropy,
                high_entropy_packed: overall_entropy >= HIGH_ENTROPY_THRESHOLD,
                sections: Vec::new(),
                dependencies: Vec::new(),
                imports: Vec::new(),
                exports: Vec::new(),
                pe: None,
                elf: None,
                macho: None,
                ipa: None,
                jar: None,
                archive_entries: BTreeMap::new(),
                strings,
                warnings: vec![
                    "unrecognized binary header; analyzed as raw firmware/blob (digests, entropy, strings)".into(),
                ],
            })
        }
    }
}

/// Auto-detect binary/package format from magic bytes and (for ZIP archives) internal layout.
pub fn detect_format(file_name: &str, bytes: &[u8]) -> BinaryFormat {
    detect_format_with_zip(file_name, bytes).0
}

fn detect_format_with_zip<'a>(
    file_name: &str,
    bytes: &'a [u8],
) -> (BinaryFormat, Option<ZipArchive<Cursor<&'a [u8]>>>) {
    if bytes.len() >= 4 {
        // ELF magic: 0x7F 'E' 'L' 'F'
        if &bytes[0..4] == b"\x7fELF" {
            return (BinaryFormat::Elf, None);
        }
        // ZIP archive (PK\x03\x04, PK\x05\x06, PK\x07\x08) -> distinguish IPA / WAR / JAR
        if &bytes[0..2] == b"PK" && matches!(bytes[2..4], [0x03, 0x04] | [0x05, 0x06] | [0x07, 0x08])
        {
            return detect_zip_package_format_with_archive(file_name, bytes);
        }
        // Mach-O single & Universal Fat magics
        let be_magic = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        if matches!(
            be_magic,
            0xFEED_FACE | 0xCEFA_EDFE | 0xFEED_FACF | 0xCFFA_EDFE
        ) {
            return (BinaryFormat::MachO, None);
        }
        if be_magic == 0xCAFE_BABE && bytes.len() >= 8 {
            // Disambiguate Mach-O Universal Fat (`nfat_arch` small, typically 1..=20) vs Java `.class`
            // (bytes 6..8 = major version >= 45).
            let second_u32 = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
            if (1..=32).contains(&second_u32) {
                return (BinaryFormat::MachO, None);
            }
        }
    }

    // Windows PE: starts with "MZ"
    if bytes.len() >= 2 && &bytes[0..2] == b"MZ" {
        return (BinaryFormat::Pe, None);
    }

    (BinaryFormat::Unknown, None)
}

fn detect_zip_package_format_with_archive<'a>(
    file_name: &str,
    bytes: &'a [u8],
) -> (BinaryFormat, Option<ZipArchive<Cursor<&'a [u8]>>>) {
    let lower = file_name.to_ascii_lowercase();
    if let Ok(archive) = ZipArchive::new(Cursor::new(bytes)) {
        let mut has_ipa_payload = false;
        let mut has_web_inf = false;
        let mut has_jar_markers = false;

        for name_res in archive.file_names() {
            let Ok(name) = name_res else {
                continue;
            };
            if name.starts_with("Payload/") && name.contains(".app/") {
                has_ipa_payload = true;
                break;
            }
            if name.starts_with("WEB-INF/") {
                has_web_inf = true;
            }
            if name.eq_ignore_ascii_case("META-INF/MANIFEST.MF") || name.ends_with(".class") {
                has_jar_markers = true;
            }
        }

        if has_ipa_payload {
            return (BinaryFormat::Ipa, Some(archive));
        }
        if has_web_inf || lower.ends_with(".war") {
            return (BinaryFormat::War, Some(archive));
        }
        if has_jar_markers || lower.ends_with(".jar") {
            return (BinaryFormat::Jar, Some(archive));
        }
    }

    let fmt = if lower.ends_with(".ipa") {
        BinaryFormat::Ipa
    } else if lower.ends_with(".war") {
        BinaryFormat::War
    } else if lower.ends_with(".jar") {
        BinaryFormat::Jar
    } else {
        BinaryFormat::Unknown
    };
    (fmt, None)
}

// ============================================================================
// Windows PE Analyzer (goblin::pe::PE + pure-Rust Authenticode & RT_VERSION)
// ============================================================================

fn analyze_pe(
    file_name: &str,
    bytes: &[u8],
    sha256: String,
    blake3: String,
    overall_entropy: f64,
    strings_config: &StringsConfig,
) -> BinaryResult<BinaryAnalysis> {
    let mut warnings = Vec::new();
    let pe = match PE::parse(bytes) {
        Ok(pe) => pe,
        Err(first_err) => {
            // Retry without attribute-certificate strict parsing in case a PE has a malformed
            // Authenticode tail; we still inspect the Security Directory safely ourselves below.
            let relaxed = pe_opts::ParseOptions {
                parse_attribute_certificates: false,
                ..pe_opts::ParseOptions::default()
            };
            match PE::parse_with_opts(bytes, &relaxed) {
                Ok(pe) => {
                    warnings.push(format!(
                        "PE attribute certificate strict parse skipped ({first_err}); falling back to direct Security Directory scan"
                    ));
                    pe
                }
                Err(err) => {
                    return Err(BinaryError::InvalidFormat(format!(
                        "invalid Windows PE binary: {err}"
                    )));
                }
            }
        }
    };

    let machine = pe_machine_name(pe.header.coff_header.machine).to_string();
    let (subsystem, dll_characteristics) = match pe.header.optional_header {
        Some(opt) => (
            pe_subsystem_name(opt.windows_fields.subsystem).to_string(),
            opt.windows_fields.dll_characteristics,
        ),
        None => ("Unknown".to_string(), 0),
    };

    // Sections + Shannon entropy (strictly bounds-checked slice)
    let mut sections = Vec::with_capacity(pe.sections.len());
    for sec in &pe.sections {
        let name = sec
            .name()
            .map(ToString::to_string)
            .unwrap_or_else(|_| String::from_utf8_lossy(&sec.name).trim_end_matches('\0').to_string());
        let start = sec.pointer_to_raw_data as usize;
        let raw_len = sec.size_of_raw_data as usize;
        let sec_slice = start
            .checked_add(raw_len)
            .and_then(|end| bytes.get(start..end))
            .unwrap_or(&[]);
        let entropy = shannon_entropy(sec_slice);
        sections.push(SectionInfo {
            name,
            virtual_address: u64::from(sec.virtual_address),
            virtual_size: u64::from(sec.virtual_size),
            raw_offset: u64::from(sec.pointer_to_raw_data),
            raw_size: u64::from(sec.size_of_raw_data),
            characteristics: u64::from(sec.characteristics),
            flags: pe_section_flags(sec.characteristics),
            entropy,
            high_entropy_packed: entropy >= HIGH_ENTROPY_THRESHOLD,
        });
    }

    // Imports grouped by DLL
    let mut imports_by_dll: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for lib in &pe.libraries {
        imports_by_dll.entry((*lib).to_string()).or_default();
    }
    for imp in &pe.imports {
        let dll = imp.dll.to_string();
        let sym = imp.name.to_string();
        imports_by_dll.entry(dll).or_default().insert(sym);
    }

    let dependencies: Vec<String> = imports_by_dll.keys().cloned().collect();
    let mut imports = Vec::new();
    let mut imports_by_dll_vec = BTreeMap::new();
    for (dll, syms) in imports_by_dll {
        let vec_syms: Vec<String> = syms.into_iter().collect();
        for sym in &vec_syms {
            imports.push(ImportEntry {
                library: dll.clone(),
                symbol: sym.clone(),
            });
        }
        imports_by_dll_vec.insert(dll, vec_syms);
    }

    // Exports
    let mut exports: Vec<SymbolInfo> = pe
        .exports
        .iter()
        .enumerate()
        .map(|(i, exp)| SymbolInfo {
            name: exp
                .name
                .map(ToString::to_string)
                .unwrap_or_else(|| format!("ordinal#{i}")),
            address: exp.rva as u64,
            kind: if exp.reexport.is_some() {
                "reexport".to_string()
            } else {
                "export".to_string()
            },
        })
        .collect();
    exports.sort();

    // Authenticode Security Directory + embedded X.509 cert SHA-256 extraction
    let security = extract_pe_security(&pe, bytes, dll_characteristics);

    // PE Version Resource (`VS_FIXEDFILEINFO` + `StringFileInfo`)
    let version_info = extract_pe_version_info(&pe, bytes);

    let pe_meta = PeMetadata {
        is_64bit: pe.is_64,
        is_dll: pe.is_lib,
        machine: machine.clone(),
        subsystem,
        entry_point: pe.entry as u64,
        image_base: pe.image_base as u64,
        timestamp: pe.header.coff_header.time_date_stamp,
        characteristics: pe.header.coff_header.characteristics,
        dll_characteristics,
        imports_by_dll: imports_by_dll_vec,
        security,
        version_info,
    };

    let strings = extract_strings(bytes, strings_config);
    let high_entropy_packed = overall_entropy >= HIGH_ENTROPY_THRESHOLD
        || sections.iter().any(|s| s.high_entropy_packed);

    Ok(BinaryAnalysis {
        file_name: file_name.to_string(),
        file_path: None,
        file_size: bytes.len() as u64,
        sha256,
        blake3,
        format: BinaryFormat::Pe,
        architectures: vec![machine],
        overall_entropy,
        high_entropy_packed,
        sections,
        dependencies,
        imports,
        exports,
        pe: Some(pe_meta),
        elf: None,
        macho: None,
        ipa: None,
        jar: None,
        archive_entries: BTreeMap::new(),
        strings,
        warnings,
    })
}

fn pe_machine_name(machine: u16) -> &'static str {
    match machine {
        pe_hdr::COFF_MACHINE_X86 => "x86",
        pe_hdr::COFF_MACHINE_X86_64 => "x64",
        pe_hdr::COFF_MACHINE_ARM64 => "ARM64",
        pe_hdr::COFF_MACHINE_ARM | pe_hdr::COFF_MACHINE_ARMNT => "ARM",
        pe_hdr::COFF_MACHINE_RISCV64 => "RISC-V 64",
        pe_hdr::COFF_MACHINE_RISCV32 => "RISC-V 32",
        _ => "Unknown",
    }
}

fn pe_subsystem_name(sub: u16) -> &'static str {
    match sub {
        pe_sub::IMAGE_SUBSYSTEM_NATIVE => "Native",
        pe_sub::IMAGE_SUBSYSTEM_WINDOWS_GUI => "Windows GUI",
        pe_sub::IMAGE_SUBSYSTEM_WINDOWS_CUI => "Windows CUI",
        pe_sub::IMAGE_SUBSYSTEM_POSIX_CUI => "POSIX CUI",
        pe_sub::IMAGE_SUBSYSTEM_WINDOWS_CE_GUI => "Windows CE GUI",
        pe_sub::IMAGE_SUBSYSTEM_EFI_APPLICATION => "EFI Application",
        pe_sub::IMAGE_SUBSYSTEM_EFI_BOOT_SERVICE_DRIVER => "EFI Boot Driver",
        pe_sub::IMAGE_SUBSYSTEM_EFI_RUNTIME_DRIVER => "EFI Runtime Driver",
        pe_sub::IMAGE_SUBSYSTEM_EFI_ROM => "EFI ROM",
        pe_sub::IMAGE_SUBSYSTEM_XBOX => "Xbox",
        pe_sub::IMAGE_SUBSYSTEM_WINDOWS_BOOT_APPLICATION => "Windows Boot Application",
        _ => "Other",
    }
}

fn pe_section_flags(c: u32) -> String {
    let r = if c & pe_sec::IMAGE_SCN_MEM_READ != 0 { 'R' } else { '-' };
    let w = if c & pe_sec::IMAGE_SCN_MEM_WRITE != 0 { 'W' } else { '-' };
    let x = if c & pe_sec::IMAGE_SCN_MEM_EXECUTE != 0 { 'X' } else { '-' };
    format!("{r}{w}{x}")
}

fn extract_pe_security(pe: &PE<'_>, bytes: &[u8], dll_chars: u16) -> PeSecurityInfo {
    let mut info = PeSecurityInfo {
        aslr: dll_chars & pe_dll::IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE != 0,
        high_entropy_va: dll_chars & pe_dll::IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA != 0,
        dep_nx: dll_chars & pe_dll::IMAGE_DLLCHARACTERISTICS_NX_COMPAT != 0,
        cfg: dll_chars & pe_dll::IMAGE_DLLCHARACTERISTICS_GUARD_CF != 0,
        no_seh: dll_chars & pe_dll::IMAGE_DLLCHARACTERISTICS_NO_SEH != 0,
        force_integrity: dll_chars & pe_dll::IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY != 0,
        ..PeSecurityInfo::default()
    };

    let cert_dir = pe
        .header
        .optional_header
        .and_then(|opt| opt.data_directories.get_certificate_table().copied());

    let Some(dd) = cert_dir else {
        return info;
    };
    if dd.virtual_address == 0 || dd.size == 0 {
        return info;
    }

    info.security_directory_present = true;
    info.security_directory_offset = Some(dd.virtual_address);
    info.security_directory_size = dd.size;

    let mut seen_sha256 = BTreeSet::new();
    let mut cert_types = BTreeSet::new();

    if !pe.certificates.is_empty() {
        info.win_cert_count = pe.certificates.len();
        for attr_cert in &pe.certificates {
            cert_types.insert(format!("{:?}", attr_cert.certificate_type));
            extract_x509_summaries(
                attr_cert.certificate,
                &mut info.certificates,
                &mut seen_sha256,
            );
        }
    } else {
        // Direct fallback parsing of WIN_CERTIFICATE records from raw Security Directory bytes
        let table_start = dd.virtual_address as usize;
        let table_end = table_start.saturating_add(dd.size as usize).min(bytes.len());
        let mut cursor = table_start;
        while cursor.saturating_add(8) <= table_end {
            let Some(hdr) = bytes.get(cursor..cursor + 8) else {
                break;
            };
            let dw_length = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
            let w_cert_type = u16::from_le_bytes([hdr[6], hdr[7]]);
            if dw_length < 8 {
                break;
            }
            let payload_end = cursor.saturating_add(dw_length).min(table_end);
            let payload = bytes.get(cursor + 8..payload_end).unwrap_or(&[]);
            info.win_cert_count += 1;
            let type_label = match w_cert_type {
                0x0001 => "X509",
                0x0002 => "PkcsSignedData",
                0x0003 => "Reserved1",
                0x0004 => "TsStackSigned",
                _ => "Unknown",
            };
            cert_types.insert(type_label.to_string());
            extract_x509_summaries(payload, &mut info.certificates, &mut seen_sha256);
            // Advance 8-byte aligned
            let next = (payload_end.saturating_add(7)) & !7;
            if next <= cursor {
                break;
            }
            cursor = next;
        }
    }

    info.win_cert_types = cert_types.into_iter().collect();
    info
}

/// Pure-Rust bounds-checked ASN.1 DER extractor for X.509 certificates embedded directly or
/// inside a PKCS#7 / CMS `SignedData` container (`1.2.840.113549.1.7.2`).
fn extract_x509_summaries(
    blob: &[u8],
    out: &mut Vec<PeCertificateSummary>,
    seen: &mut BTreeSet<String>,
) {
    // 1. Try PKCS#7 ContentInfo -> SignedData -> [0] certificates
    if let Some((tag, content, _)) = parse_der_tlv(blob)
        && tag == 0x30
    {
        if let Some(certs) = extract_pkcs7_signed_data_certs(content) {
            for cert_der in certs {
                push_x509_cert(cert_der, out, seen);
            }
            if !out.is_empty() {
                return;
            }
        }
        // 2. Otherwise check if `blob` itself is a direct DER X.509 Certificate
        // (`SEQUENCE { tbsCertificate SEQUENCE, signatureAlgorithm SEQUENCE, signatureValue BIT STRING }`)
        if looks_like_x509_certificate(blob) {
            push_x509_cert(blob, out, seen);
        }
    }
}

fn push_x509_cert(
    cert_der: &[u8],
    out: &mut Vec<PeCertificateSummary>,
    seen: &mut BTreeSet<String>,
) {
    let digest = sha256_hex(cert_der);
    if seen.insert(digest.clone()) {
        out.push(PeCertificateSummary {
            sha256: digest,
            subject_hint: extract_x509_cn_or_org_hint(cert_der),
            der_len: cert_der.len(),
        });
    }
}

fn extract_pkcs7_signed_data_certs(content_info_body: &[u8]) -> Option<Vec<&[u8]>> {
    // OID 1.2.840.113549.1.7.2 DER encoding: 06 09 2A 86 48 86 F7 0D 01 07 02
    const PKCS7_SIGNED_DATA_OID: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02];
    let (oid_tag, oid_val, rest) = parse_der_tlv(content_info_body)?;
    if oid_tag != 0x06 || oid_val != PKCS7_SIGNED_DATA_OID {
        return None;
    }
    let (ctx0_tag, ctx0_body, _) = parse_der_tlv(rest)?;
    if ctx0_tag != 0xA0 {
        return None;
    }
    let (sd_tag, mut sd_body, _) = parse_der_tlv(ctx0_body)?;
    if sd_tag != 0x30 {
        return None;
    }
    // Walk fields inside SignedData looking for [0] IMPLICIT certificates (tag 0xA0)
    let mut certs = Vec::new();
    while !sd_body.is_empty() {
        let (field_tag, field_val, next) = parse_der_tlv(sd_body)?;
        if field_tag == 0xA0 {
            let mut cert_cursor = field_val;
            while !cert_cursor.is_empty() {
                let before = cert_cursor;
                let Some((c_tag, _, c_next)) = parse_der_tlv(cert_cursor) else {
                    break;
                };
                let consumed = before.len().saturating_sub(c_next.len());
                if c_tag == 0x30
                    && consumed > 0
                    && let Some(full_cert) = before.get(..consumed)
                {
                    certs.push(full_cert);
                }
                cert_cursor = c_next;
            }
            break;
        }
        sd_body = next;
    }
    Some(certs)
}

fn looks_like_x509_certificate(der: &[u8]) -> bool {
    let Some((tag, body, _)) = parse_der_tlv(der) else {
        return false;
    };
    if tag != 0x30 {
        return false;
    }
    let Some((t1, _, r1)) = parse_der_tlv(body) else {
        return false;
    };
    let Some((t2, _, r2)) = parse_der_tlv(r1) else {
        return false;
    };
    let Some((t3, _, _)) = parse_der_tlv(r2) else {
        return false;
    };
    t1 == 0x30 && t2 == 0x30 && t3 == 0x03
}

/// Best-effort scan for Common Name (`2.5.4.3`) / Organization (`2.5.4.10`) UTF-8/PrintableString
/// attributes inside an X.509 DER certificate.
fn extract_x509_cn_or_org_hint(der: &[u8]) -> Option<String> {
    // OID 2.5.4.3 (CN): 06 03 55 04 03; OID 2.5.4.10 (O): 06 03 55 04 0A
    let mut cn_values = Vec::new();
    let mut i = 0usize;
    while i.saturating_add(7) < der.len() {
        if der[i] == 0x06 && der[i + 1] == 0x03 && der[i + 2] == 0x55 && der[i + 3] == 0x04 {
            let attr_type = der[i + 4];
            if (attr_type == 0x03 || attr_type == 0x0A)
                && let Some((str_tag, str_bytes, _)) = parse_der_tlv(&der[i + 5..])
                && matches!(str_tag, 0x0C | 0x13 | 0x16 | 0x14)
                && let Ok(text) = std::str::from_utf8(str_bytes)
            {
                let label = if attr_type == 0x03 { "CN" } else { "O" };
                cn_values.push(format!("{label}={text}"));
            }
        }
        i += 1;
    }
    if cn_values.is_empty() {
        None
    } else {
        // Keep the last couple of RDNs (in X.509 Subject follows Issuer)
        let start = cn_values.len().saturating_sub(2);
        Some(cn_values[start..].join(", "))
    }
}

/// Parse a single DER TLV returning `(tag, value_slice, remaining_slice)`.
fn parse_der_tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let &tag = input.first()?;
    let &len_byte = input.get(1)?;
    let (len, header_len) = if len_byte & 0x80 == 0 {
        (usize::from(len_byte), 2usize)
    } else {
        let count = usize::from(len_byte & 0x7F);
        if count == 0 || count > 4 {
            return None;
        }
        let len_bytes = input.get(2..2 + count)?;
        let mut val = 0usize;
        for &b in len_bytes {
            val = val.checked_shl(8)?.checked_add(usize::from(b))?;
        }
        (val, 2 + count)
    };
    let end = header_len.checked_add(len)?;
    let value = input.get(header_len..end)?;
    let rest = input.get(end..)?;
    Some((tag, value, rest))
}

/// Extract `VS_FIXEDFILEINFO` and UTF-16LE `StringFileInfo` key-value pairs from a PE binary's
/// `RT_VERSION` (`16`) resource directory entry.
fn extract_pe_version_info(pe: &PE<'_>, bytes: &[u8]) -> Option<PeVersionInfo> {
    let rsrc_dd = pe
        .header
        .optional_header
        .and_then(|opt| opt.data_directories.get_resource_table().copied())?;
    if rsrc_dd.virtual_address == 0 || rsrc_dd.size == 0 {
        return None;
    }
    let rsrc_file_off = pe_rva_to_offset(pe, rsrc_dd.virtual_address)?;
    let rsrc_slice = bytes.get(
        rsrc_file_off
            ..rsrc_file_off
                .saturating_add(rsrc_dd.size as usize)
                .min(bytes.len()),
    )?;

    // Walk Level 1 (Type) -> find ID == 16 (RT_VERSION) -> Level 2 (ID) -> Level 3 (Lang) -> DataEntry
    let payload_slice = find_pe_rt_version_payload(pe, bytes, rsrc_slice).unwrap_or(rsrc_slice);
    parse_vs_version_info_blob(payload_slice)
}

fn pe_rva_to_offset(pe: &PE<'_>, rva: u32) -> Option<usize> {
    for sec in &pe.sections {
        let span = sec.virtual_size.max(sec.size_of_raw_data);
        let end = sec.virtual_address.checked_add(span)?;
        if rva >= sec.virtual_address && rva < end {
            let delta = rva - sec.virtual_address;
            return sec.pointer_to_raw_data.checked_add(delta).map(|v| v as usize);
        }
    }
    None
}

fn find_pe_rt_version_payload<'a>(
    pe: &PE<'_>,
    full_bytes: &'a [u8],
    rsrc_slice: &'a [u8],
) -> Option<&'a [u8]> {
    const RT_VERSION: u32 = 16;
    let level2_off = find_resource_dir_child(rsrc_slice, 0, Some(RT_VERSION))?;
    let level3_off = find_resource_dir_child(rsrc_slice, level2_off, None)?;
    let data_entry_off = find_resource_dir_data_entry(rsrc_slice, level3_off)?;

    let entry_bytes = rsrc_slice.get(data_entry_off..data_entry_off.checked_add(16)?)?;
    let data_rva = u32::from_le_bytes([
        entry_bytes[0],
        entry_bytes[1],
        entry_bytes[2],
        entry_bytes[3],
    ]);
    let data_size = u32::from_le_bytes([
        entry_bytes[4],
        entry_bytes[5],
        entry_bytes[6],
        entry_bytes[7],
    ]) as usize;
    let file_off = pe_rva_to_offset(pe, data_rva)?;
    full_bytes.get(file_off..file_off.checked_add(data_size)?)
}

fn find_resource_dir_child(rsrc: &[u8], dir_off: usize, target_id: Option<u32>) -> Option<usize> {
    let hdr = rsrc.get(dir_off..dir_off.checked_add(16)?)?;
    let num_named = u16::from_le_bytes([hdr[12], hdr[13]]) as usize;
    let num_id = u16::from_le_bytes([hdr[14], hdr[15]]) as usize;
    let total = num_named.saturating_add(num_id).min(256);
    let entries_start = dir_off.checked_add(16)?;
    for idx in 0..total {
        let e_off = entries_start.checked_add(idx.checked_mul(8)?)?;
        let e = rsrc.get(e_off..e_off.checked_add(8)?)?;
        let name_or_id = u32::from_le_bytes([e[0], e[1], e[2], e[3]]);
        let offset_to_data = u32::from_le_bytes([e[4], e[5], e[6], e[7]]);
        if let Some(wanted) = target_id
            && name_or_id != wanted
        {
            continue;
        }
        if offset_to_data & 0x8000_0000 != 0 {
            return Some((offset_to_data & 0x7FFF_FFFF) as usize);
        }
    }
    None
}

fn find_resource_dir_data_entry(rsrc: &[u8], dir_off: usize) -> Option<usize> {
    let hdr = rsrc.get(dir_off..dir_off.checked_add(16)?)?;
    let num_named = u16::from_le_bytes([hdr[12], hdr[13]]) as usize;
    let num_id = u16::from_le_bytes([hdr[14], hdr[15]]) as usize;
    let total = num_named.saturating_add(num_id).min(256);
    let entries_start = dir_off.checked_add(16)?;
    for idx in 0..total {
        let e_off = entries_start.checked_add(idx.checked_mul(8)?)?;
        let e = rsrc.get(e_off..e_off.checked_add(8)?)?;
        let offset_to_data = u32::from_le_bytes([e[4], e[5], e[6], e[7]]);
        if offset_to_data & 0x8000_0000 == 0 {
            return Some(offset_to_data as usize);
        }
    }
    None
}

fn parse_vs_version_info_blob(blob: &[u8]) -> Option<PeVersionInfo> {
    const VS_FFI_SIG: [u8; 4] = [0xBD, 0x04, 0xEF, 0xFE]; // 0xFEEF04BD LE
    let pos = blob.windows(4).position(|w| w == VS_FFI_SIG)?;
    let ffi = blob.get(pos..pos.checked_add(52)?)?;

    let read_u32 = |off: usize| -> u32 {
        u32::from_le_bytes([ffi[off], ffi[off + 1], ffi[off + 2], ffi[off + 3]])
    };
    let fv_ms = read_u32(8);
    let fv_ls = read_u32(12);
    let pv_ms = read_u32(16);
    let pv_ls = read_u32(20);
    let file_flags = read_u32(28);
    let file_os = read_u32(32);
    let file_type = read_u32(36);

    let file_version = format!(
        "{}.{}.{}.{}",
        fv_ms >> 16,
        fv_ms & 0xFFFF,
        fv_ls >> 16,
        fv_ls & 0xFFFF
    );
    let product_version = format!(
        "{}.{}.{}.{}",
        pv_ms >> 16,
        pv_ms & 0xFFFF,
        pv_ls >> 16,
        pv_ls & 0xFFFF
    );

    // Restrict version-string scan to a 4-byte-aligned ±16 KiB window around VS_FFI_SIG so
    // fallback `.rsrc` scans never sweep multi-megabyte icon/resource sections 10× linearly.
    let window_start = pos.saturating_sub(16 * 1024) & !3;
    let window_end = pos.saturating_add(16 * 1024).min(blob.len());
    let strings = scan_pe_version_strings(&blob[window_start..window_end]);

    Some(PeVersionInfo {
        file_version: Some(file_version),
        product_version: Some(product_version),
        file_flags,
        file_os,
        file_type,
        strings,
    })
}

fn scan_pe_version_strings(blob: &[u8]) -> BTreeMap<String, String> {
    const KNOWN_KEYS: &[&str] = &[
        "CompanyName",
        "FileDescription",
        "FileVersion",
        "InternalName",
        "LegalCopyright",
        "LegalTrademarks",
        "OriginalFilename",
        "ProductName",
        "ProductVersion",
        "Comments",
    ];

    let mut out = BTreeMap::new();
    for &key in KNOWN_KEYS {
        let mut needle = Vec::with_capacity((key.len() + 1) * 2);
        for b in key.bytes() {
            needle.push(b);
            needle.push(0);
        }
        needle.push(0);
        needle.push(0);

        if let Some(pos) = blob.windows(needle.len()).position(|w| w == needle.as_slice()) {
            // In a Windows `String` resource structure, value starts after key NUL + 4-byte alignment
            let mut val_off = pos + needle.len();
            // Align to 4-byte boundary relative to start of blob
            val_off = (val_off + 3) & !3;
            // Skip any extra NUL padding words if key wasn't aligned to 4 bytes
            while val_off + 1 < blob.len() && blob[val_off] == 0 && blob[val_off + 1] == 0 {
                val_off += 2;
                if val_off > pos + needle.len() + 4 {
                    break;
                }
            }
            if let Some(val_str) = read_utf16le_cstring(blob, val_off, 256)
                && !val_str.is_empty()
            {
                out.insert(key.to_string(), val_str);
            }
        }
    }
    out
}

fn read_utf16le_cstring(bytes: &[u8], start: usize, max_units: usize) -> Option<String> {
    let mut units = Vec::new();
    let mut idx = start;
    while idx + 1 < bytes.len() && units.len() < max_units {
        let u = u16::from_le_bytes([bytes[idx], bytes[idx + 1]]);
        if u == 0 {
            break;
        }
        if u < 0x20 && u != 0x09 {
            return None;
        }
        units.push(u);
        idx += 2;
    }
    String::from_utf16(&units).ok()
}

// ============================================================================
// Linux / Android ELF Analyzer (goblin::elf::Elf + security mitigations)
// ============================================================================

fn analyze_elf(
    file_name: &str,
    bytes: &[u8],
    sha256: String,
    blake3: String,
    overall_entropy: f64,
    strings_config: &StringsConfig,
) -> BinaryResult<BinaryAnalysis> {
    let elf = Elf::parse(bytes)
        .map_err(|e| BinaryError::InvalidFormat(format!("invalid ELF binary: {e}")))?;

    let machine = elf_machine_name(elf.header.e_machine).to_string();
    let elf_type = elf_type_name(elf.header.e_type).to_string();
    let endianness = if elf.little_endian {
        "Little-Endian".to_string()
    } else {
        "Big-Endian".to_string()
    };

    // Sections + Shannon entropy
    let mut sections = Vec::new();
    for sh in &elf.section_headers {
        let name = elf
            .shdr_strtab
            .get_at(sh.sh_name)
            .unwrap_or("")
            .to_string();
        if sh.sh_type == elf_sh::SHT_NULL && name.is_empty() {
            continue;
        }
        let is_nobits = sh.sh_type == elf_sh::SHT_NOBITS;
        let raw_size = if is_nobits { 0 } else { sh.sh_size };
        let sec_slice = if is_nobits {
            &[]
        } else {
            let start = sh.sh_offset as usize;
            let len = sh.sh_size as usize;
            start
                .checked_add(len)
                .and_then(|end| bytes.get(start..end))
                .unwrap_or(&[])
        };
        let entropy = shannon_entropy(sec_slice);
        sections.push(SectionInfo {
            name: if name.is_empty() {
                format!("<unnamed@{:#x}>", sh.sh_offset)
            } else {
                name
            },
            virtual_address: sh.sh_addr,
            virtual_size: sh.sh_size,
            raw_offset: sh.sh_offset,
            raw_size,
            characteristics: sh.sh_flags,
            flags: elf_section_flags(sh.sh_flags),
            entropy,
            high_entropy_packed: entropy >= HIGH_ENTROPY_THRESHOLD,
        });
    }

    // Dynamic & static symbols -> imports, exports, and canary/fortify heuristics
    let mut import_set: BTreeSet<String> = BTreeSet::new();
    let mut export_map: BTreeMap<String, SymbolInfo> = BTreeMap::new();
    let mut has_canary = false;
    let mut has_fortify = false;

    let mut inspect_sym = |sym: &goblin::elf::Sym, name: &str| {
        if name.is_empty() {
            return;
        }
        if matches!(
            name,
            "__stack_chk_fail"
                | "__stack_chk_fail_local"
                | "__stack_chk_guard"
                | "__intel_security_cookie"
        ) {
            has_canary = true;
        }
        if name.ends_with("_chk") && name.starts_with("__") {
            has_fortify = true;
        }
        if sym.st_shndx == elf_sh::SHN_UNDEF as usize {
            import_set.insert(name.to_string());
        } else {
            let bind = sym.st_bind();
            if bind == elf_sym::STB_GLOBAL || bind == elf_sym::STB_WEAK {
                export_map.entry(name.to_string()).or_insert_with(|| SymbolInfo {
                    name: name.to_string(),
                    address: sym.st_value,
                    kind: elf_sym_type_name(sym.st_type()).to_string(),
                });
            }
        }
    };

    for sym in &elf.dynsyms {
        if let Some(name) = elf.dynstrtab.get_at(sym.st_name) {
            inspect_sym(&sym, name);
        }
    }
    for sym in &elf.syms {
        if let Some(name) = elf.strtab.get_at(sym.st_name) {
            inspect_sym(&sym, name);
        }
    }

    // Security mitigations: PIE, NX, RELRO, Stack Canary, Fortify, Stripped
    let mut has_gnu_stack = false;
    let mut gnu_stack_exec = false;
    let mut has_gnu_relro = false;
    for ph in &elf.program_headers {
        if ph.p_type == elf_ph::PT_GNU_STACK {
            has_gnu_stack = true;
            if ph.p_flags & elf_ph::PF_X != 0 {
                gnu_stack_exec = true;
            }
        } else if ph.p_type == elf_ph::PT_GNU_RELRO {
            has_gnu_relro = true;
        }
    }

    let mut has_bind_now = false;
    let mut has_df1_pie = false;
    if let Some(ref dyn_sec) = elf.dynamic {
        for d in &dyn_sec.dyns {
            match d.d_tag {
                elf_dyn::DT_BIND_NOW => has_bind_now = true,
                elf_dyn::DT_FLAGS => {
                    if d.d_val & elf_dyn::DF_BIND_NOW != 0 {
                        has_bind_now = true;
                    }
                }
                elf_dyn::DT_FLAGS_1 => {
                    if d.d_val & elf_dyn::DF_1_NOW != 0 {
                        has_bind_now = true;
                    }
                    // DF_1_PIE = 0x0800_0000
                    if d.d_val & 0x0800_0000 != 0 {
                        has_df1_pie = true;
                    }
                }
                _ => {}
            }
        }
    }

    let pie = elf.header.e_type == elf_hdr::ET_DYN || has_df1_pie;
    let nx = has_gnu_stack && !gnu_stack_exec;
    let relro = if !has_gnu_relro {
        RelroLevel::None
    } else if has_bind_now {
        RelroLevel::Full
    } else {
        RelroLevel::Partial
    };

    let needed_libs: Vec<String> = elf.libraries.iter().map(|s| (*s).to_string()).collect();
    let rpath: Vec<String> = elf.rpaths.iter().map(|s| (*s).to_string()).collect();
    let runpath: Vec<String> = elf.runpaths.iter().map(|s| (*s).to_string()).collect();

    let imports: Vec<ImportEntry> = import_set
        .into_iter()
        .map(|symbol| ImportEntry {
            library: "dynsym".to_string(),
            symbol,
        })
        .collect();
    let exports: Vec<SymbolInfo> = export_map.into_values().collect();

    let elf_meta = ElfMetadata {
        is_64bit: elf.is_64,
        endianness,
        elf_type,
        machine: machine.clone(),
        entry_point: elf.entry,
        interpreter: elf.interpreter.map(ToString::to_string),
        soname: elf.soname.map(ToString::to_string),
        needed_libs: needed_libs.clone(),
        rpath,
        runpath,
        dynamic_symbol_count: elf.dynsyms.len(),
        static_symbol_count: elf.syms.len(),
        mitigations: ElfMitigations {
            pie,
            nx,
            relro,
            stack_canary: has_canary,
            fortify_source: has_fortify,
            stripped: elf.syms.is_empty(),
        },
    };

    let strings = extract_strings(bytes, strings_config);
    let high_entropy_packed = overall_entropy >= HIGH_ENTROPY_THRESHOLD
        || sections.iter().any(|s| s.high_entropy_packed);

    Ok(BinaryAnalysis {
        file_name: file_name.to_string(),
        file_path: None,
        file_size: bytes.len() as u64,
        sha256,
        blake3,
        format: BinaryFormat::Elf,
        architectures: vec![machine],
        overall_entropy,
        high_entropy_packed,
        sections,
        dependencies: needed_libs,
        imports,
        exports,
        pe: None,
        elf: Some(elf_meta),
        macho: None,
        ipa: None,
        jar: None,
        archive_entries: BTreeMap::new(),
        strings,
        warnings: Vec::new(),
    })
}

fn elf_machine_name(m: u16) -> &'static str {
    match m {
        elf_hdr::EM_386 => "x86",
        elf_hdr::EM_X86_64 => "x86_64",
        elf_hdr::EM_ARM => "ARM",
        elf_hdr::EM_AARCH64 => "AArch64",
        elf_hdr::EM_RISCV => "RISC-V",
        elf_hdr::EM_MIPS => "MIPS",
        elf_hdr::EM_PPC => "PowerPC",
        elf_hdr::EM_PPC64 => "PowerPC64",
        elf_hdr::EM_S390 => "s390x",
        _ => "Other",
    }
}

fn elf_type_name(t: u16) -> &'static str {
    match t {
        elf_hdr::ET_REL => "ET_REL (Relocatable)",
        elf_hdr::ET_EXEC => "ET_EXEC (Executable)",
        elf_hdr::ET_DYN => "ET_DYN (Shared/PIE)",
        elf_hdr::ET_CORE => "ET_CORE (Core Dump)",
        _ => "ET_OTHER",
    }
}

fn elf_section_flags(flags: u64) -> String {
    let r = if flags & u64::from(elf_sh::SHF_ALLOC) != 0 { 'R' } else { '-' };
    let w = if flags & u64::from(elf_sh::SHF_WRITE) != 0 { 'W' } else { '-' };
    let x = if flags & u64::from(elf_sh::SHF_EXECINSTR) != 0 { 'X' } else { '-' };
    format!("{r}{w}{x}")
}

fn elf_sym_type_name(st: u8) -> &'static str {
    match st {
        elf_sym::STT_FUNC => "FUNC",
        elf_sym::STT_OBJECT => "OBJECT",
        elf_sym::STT_SECTION => "SECTION",
        elf_sym::STT_FILE => "FILE",
        elf_sym::STT_TLS => "TLS",
        _ => "NOTYPE",
    }
}

// ============================================================================
// macOS / iOS Mach-O Analyzer (goblin::mach::Mach — single & universal fat)
// ============================================================================

pub(crate) fn analyze_macho_bytes(bytes: &[u8]) -> BinaryResult<MachOParsedPart> {
    let mach = Mach::parse_lossy(bytes)
        .map_err(|e| BinaryError::InvalidFormat(format!("invalid Mach-O binary: {e}")))?;

    let mut architectures = Vec::new();
    let mut slices = Vec::new();
    let mut sections = Vec::new();
    let mut dylib_set = BTreeSet::new();
    let mut rpath_set = BTreeSet::new();
    let mut import_set = BTreeSet::new();
    let mut export_map: BTreeMap<String, SymbolInfo> = BTreeMap::new();
    let mut warnings = Vec::new();
    let is_fat;

    match mach {
        Mach::Binary(macho) => {
            is_fat = false;
            collect_macho_slice(
                &macho,
                bytes,
                None,
                &mut architectures,
                &mut slices,
                &mut sections,
                &mut dylib_set,
                &mut rpath_set,
                &mut import_set,
                &mut export_map,
                &mut warnings,
            );
        }
        Mach::Fat(fat) => {
            is_fat = true;
            let arches = fat.arches().map_err(|e| {
                BinaryError::InvalidFormat(format!("invalid Universal Fat Mach-O header: {e}"))
            })?;
            for (idx, arch) in arches.iter().enumerate() {
                let arch_label = macho_cpu_name(arch.cputype).to_string();
                let start = arch.offset as usize;
                let end = start.saturating_add(arch.size as usize);
                let slice_bytes = bytes.get(start..end).unwrap_or(&[]);
                match fat.get(idx) {
                    Ok(SingleArch::MachO(macho)) => {
                        collect_macho_slice(
                            &macho,
                            slice_bytes,
                            Some(&arch_label),
                            &mut architectures,
                            &mut slices,
                            &mut sections,
                            &mut dylib_set,
                            &mut rpath_set,
                            &mut import_set,
                            &mut export_map,
                            &mut warnings,
                        );
                    }
                    Ok(SingleArch::Archive(_)) => {
                        architectures.push(format!("{arch_label} (static archive)"));
                    }
                    Err(err) => {
                        warnings.push(format!(
                            "failed to parse fat Mach-O slice #{idx} ({arch_label}): {err}"
                        ));
                    }
                }
            }
        }
    }

    let primary = slices.first();
    let linked_dylibs: Vec<String> = dylib_set.into_iter().collect();
    let rpaths: Vec<String> = rpath_set.into_iter().collect();

    let metadata = MachOMetadata {
        is_fat,
        architectures: architectures.clone(),
        file_type: primary
            .map(|s| s.file_type.clone())
            .unwrap_or_else(|| "Unknown".to_string()),
        entry_point: primary.map(|s| s.entry_point).unwrap_or(0),
        pie: slices.iter().any(|s| s.pie),
        has_code_signature: slices.iter().any(|s| s.has_code_signature),
        is_encrypted: slices.iter().any(|s| s.is_encrypted),
        linked_dylibs: linked_dylibs.clone(),
        rpaths,
        slices,
    };

    Ok(MachOParsedPart {
        architectures,
        metadata,
        sections,
        dependencies: linked_dylibs,
        imports: import_set.into_iter().collect(),
        exports: export_map.into_values().collect(),
        warnings,
    })
}

#[allow(clippy::too_many_arguments)]
fn collect_macho_slice(
    macho: &MachO<'_>,
    slice_bytes: &[u8],
    arch_prefix: Option<&str>,
    architectures: &mut Vec<String>,
    slices: &mut Vec<MachOArchSlice>,
    sections: &mut Vec<SectionInfo>,
    dylib_set: &mut BTreeSet<String>,
    rpath_set: &mut BTreeSet<String>,
    import_set: &mut BTreeSet<ImportEntry>,
    export_map: &mut BTreeMap<String, SymbolInfo>,
    warnings: &mut Vec<String>,
) {
    let arch = macho_cpu_name(macho.header.cputype).to_string();
    if !architectures.contains(&arch) {
        architectures.push(arch.clone());
    }

    let file_type = macho_filetype_name(macho.header.filetype).to_string();
    let pie = macho.header.flags & mach_hdr::MH_PIE != 0;

    let mut has_code_signature = false;
    let mut is_encrypted = false;
    for lc in &macho.load_commands {
        match lc.command {
            CommandVariant::CodeSignature(_) => has_code_signature = true,
            CommandVariant::EncryptionInfo32(enc) if enc.cryptid != 0 => {
                is_encrypted = true;
            }
            CommandVariant::EncryptionInfo64(enc) if enc.cryptid != 0 => {
                is_encrypted = true;
            }
            _ => {}
        }
    }

    let mut slice_dylibs = Vec::new();
    for &lib in &macho.libs {
        if lib != "self" && !lib.is_empty() {
            slice_dylibs.push(lib.to_string());
            dylib_set.insert(lib.to_string());
        }
    }
    let mut slice_rpaths = Vec::new();
    for &rp in &macho.rpaths {
        if !rp.is_empty() {
            slice_rpaths.push(rp.to_string());
            rpath_set.insert(rp.to_string());
        }
    }

    // Segments & Sections + Shannon entropy
    for seg in &macho.segments {
        let seg_name = seg.name().unwrap_or("__SEG");
        let seg_flags = macho_prot_flags(seg.initprot);
        let seg_sections = match seg.sections() {
            Ok(s) => s,
            Err(err) => {
                warnings.push(format!("failed to read Mach-O sections in {seg_name}: {err}"));
                continue;
            }
        };

        if seg_sections.is_empty() && seg.filesize > 0 {
            let start = seg.fileoff as usize;
            let len = seg.filesize as usize;
            let data = start
                .checked_add(len)
                .and_then(|end| slice_bytes.get(start..end))
                .unwrap_or(&[]);
            let entropy = shannon_entropy(data);
            let full_name = match arch_prefix {
                Some(p) => format!("{p}:{seg_name}"),
                None => seg_name.to_string(),
            };
            sections.push(SectionInfo {
                name: full_name,
                virtual_address: seg.vmaddr,
                virtual_size: seg.vmsize,
                raw_offset: seg.fileoff,
                raw_size: seg.filesize,
                characteristics: u64::from(seg.flags),
                flags: seg_flags.clone(),
                entropy,
                high_entropy_packed: entropy >= HIGH_ENTROPY_THRESHOLD,
            });
            continue;
        }

        for (sect, sect_data) in seg_sections {
            let sname = sect.name().unwrap_or("__sect");
            let base_name = format!("{seg_name},{sname}");
            let full_name = match arch_prefix {
                Some(p) => format!("{p}:{base_name}"),
                None => base_name,
            };
            let entropy = shannon_entropy(sect_data);
            sections.push(SectionInfo {
                name: full_name,
                virtual_address: sect.addr,
                virtual_size: sect.size,
                raw_offset: u64::from(sect.offset),
                raw_size: sect_data.len() as u64,
                characteristics: u64::from(sect.flags),
                flags: seg_flags.clone(),
                entropy,
                high_entropy_packed: entropy >= HIGH_ENTROPY_THRESHOLD,
            });
        }
    }

    // Exports (dyld export trie)
    if let Ok(exps) = macho.exports() {
        for exp in exps {
            if !exp.name.is_empty() {
                export_map.entry(exp.name.clone()).or_insert_with(|| SymbolInfo {
                    name: exp.name,
                    address: exp.offset,
                    kind: "export".to_string(),
                });
            }
        }
    }

    // Imports (dyld bind opcodes)
    if let Ok(imps) = macho.imports() {
        for imp in imps {
            if !imp.name.is_empty() {
                import_set.insert(ImportEntry {
                    library: imp.dylib.to_string(),
                    symbol: imp.name.to_string(),
                });
            }
        }
    }

    // Symbol table (`LC_SYMTAB`) fallback / supplement for exported & undefined symbols
    for (name, nlist) in macho.symbols().flatten() {
        if name.is_empty() {
            continue;
        }
        if nlist.is_undefined() {
            import_set.insert(ImportEntry {
                library: "symtab".to_string(),
                symbol: name.to_string(),
            });
        } else if nlist.is_global() {
            export_map.entry(name.to_string()).or_insert_with(|| SymbolInfo {
                name: name.to_string(),
                address: nlist.n_value,
                kind: "symbol".to_string(),
            });
        }
    }

    slices.push(MachOArchSlice {
        arch,
        is_64bit: macho.is_64,
        file_type,
        entry_point: macho.entry,
        pie,
        has_code_signature,
        is_encrypted,
        linked_dylibs: slice_dylibs,
        rpaths: slice_rpaths,
    });
}

fn macho_cpu_name(cpu: u32) -> &'static str {
    match cpu {
        cputype::CPU_TYPE_X86 => "x86",
        cputype::CPU_TYPE_X86_64 => "x86_64",
        cputype::CPU_TYPE_ARM => "arm",
        cputype::CPU_TYPE_ARM64 => "arm64",
        cputype::CPU_TYPE_ARM64_32 => "arm64_32",
        cputype::CPU_TYPE_POWERPC => "ppc",
        cputype::CPU_TYPE_POWERPC64 => "ppc64",
        _ => "unknown",
    }
}

fn macho_filetype_name(ft: u32) -> &'static str {
    match ft {
        mach_hdr::MH_OBJECT => "MH_OBJECT",
        mach_hdr::MH_EXECUTE => "MH_EXECUTE",
        mach_hdr::MH_DYLIB => "MH_DYLIB",
        mach_hdr::MH_DYLINKER => "MH_DYLINKER",
        mach_hdr::MH_BUNDLE => "MH_BUNDLE",
        mach_hdr::MH_DSYM => "MH_DSYM",
        mach_hdr::MH_KEXT_BUNDLE => "MH_KEXT_BUNDLE",
        _ => "MH_OTHER",
    }
}

fn macho_prot_flags(prot: u32) -> String {
    let r = if prot & 0x1 != 0 { 'R' } else { '-' };
    let w = if prot & 0x2 != 0 { 'W' } else { '-' };
    let x = if prot & 0x4 != 0 { 'X' } else { '-' };
    format!("{r}{w}{x}")
}
