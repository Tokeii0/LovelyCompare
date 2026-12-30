//! Pure-Rust Executable, Firmware, iOS IPA & Java JAR/WAR Forensic Comparison Engine for
//! LovelyCompare.
//!
//! Capabilities (zero OpenSSL, zero external CLI dependencies, zero non-test `.unwrap()`):
//! - **Multi-format binary analysis ([`analyzer`])**: Windows PE32/PE32+ (sections + Shannon
//!   entropy, imports/exports, Authenticode Security Directory + embedded X.509 SHA-256,
//!   `RT_VERSION` `VS_FIXEDFILEINFO` / `StringFileInfo`), Linux/Android ELF32/ELF64 (SONAME,
//!   `DT_NEEDED`, RPATH/RUNPATH, sections + entropy, dynamic/static symbols, PIE/NX/RELRO/Canary
//!   mitigations), macOS/iOS Mach-O & Universal Fat binaries (archs, segments/sections + entropy,
//!   linked dylibs, exports/imports).
//! - **iOS `.ipa` package analyzer ([`ipa`])**: `Payload/*.app/Info.plist` (binary & XML),
//!   `embedded.mobileprovision` (TeamID, AppID, Entitlements, ExpirationDate, ProvisionedDevices),
//!   embedded Mach-O executable inspection, and full archive inventory.
//! - **Java `.jar` / `.war` analyzer ([`jar`])**: `META-INF/MANIFEST.MF`, `0xCAFEBABE` `.class`
//!   JVM major/minor version scanning, embedded libraries (`WEB-INF/lib/*.jar`), and structural diffs.
//! - **Printable strings & forensic IOC engine ([`strings`])**: bounded ASCII & UTF-16LE extractor
//!   highlighting URLs, IPv4 addresses, Windows Registry keys, and sensitive file paths.
//! - **Comparison & forensic verdict ([`diff`])**, self-contained **HTML5 / Markdown / JSON
//!   report exporters ([`report`])**, and realistic built-in **demo fixture builders ([`demo`])**.

pub mod analyzer;
pub mod demo;
pub mod diff;
pub mod ipa;
pub mod jar;
pub mod report;
pub mod strings;

use thiserror::Error;

/// Crate identifier marker for workspace checks and view wiring.
pub const CRATE_NAME: &str = "lc-binary";

/// Errors produced by the binary executable & package analysis engine.
#[derive(Debug, Error)]
pub enum BinaryError {
    #[error("I/O error while reading binary artifact: {0}")]
    Io(#[from] std::io::Error),

    #[error("invalid or unsupported binary format: {0}")]
    InvalidFormat(String),

    #[error("binary archive inspection error: {0}")]
    Archive(String),

    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("core domain error: {0}")]
    Core(#[from] lc_core::CoreError),
}

/// Convenience result alias for `lc-binary` operations.
pub type BinaryResult<T> = Result<T, BinaryError>;

// Ergonomic crate-root re-exports for CLI & GUI (`BinaryView`) consumers.
pub use analyzer::{
    ArchiveEntryInfo, BinaryAnalysis, BinaryFormat, ElfMetadata, ElfMitigations,
    HIGH_ENTROPY_THRESHOLD, ImportEntry, MachOArchSlice, MachOMetadata, PeCertificateSummary,
    PeMetadata, PeSecurityInfo, PeVersionInfo, RelroLevel, SectionInfo, SymbolInfo,
    analyze_binary_bytes, analyze_binary_bytes_with_config, analyze_binary_file, blake3_hex,
    detect_format, sha256_hex, shannon_entropy,
};
pub use demo::{
    build_demo_elf_pair, build_demo_ipa_pair, build_demo_jar_pair, build_demo_pe_pair,
    build_synthetic_arm64_macho,
};
pub use diff::{
    ArchiveEntriesDiff, ArchiveEntryDiff, BinaryCompareReport, BinaryForensicVerdict,
    ForensicRiskLevel, FormatMetadataDiff, ImportsDiff, MAX_SHARED_SYMBOLS, MetadataDiffRow,
    SectionDiff, SymbolsDiff, compare_binary_analyses, compare_binary_bytes, compare_binary_files,
};
pub use ipa::{
    IpaDiff, IpaInfoPlist, IpaKeyValueDiff, IpaMetadata, MobileProvisionInfo, diff_ipa,
    parse_info_plist, parse_mobileprovision,
};
pub use jar::{
    JAVA_CLASS_MAGIC, JarClassDiff, JarClassInfo, JarDiff, JarEmbeddedLib, JarLibDiff,
    JarManifestAttrDiff, JarMetadata, MAX_UNCHANGED_JAR_CLASSES, diff_jar,
    jvm_major_to_java_version, parse_classfile_version, parse_manifest_mf,
};
pub use report::{export_binary_html, export_binary_json, export_binary_markdown};
pub use strings::{
    ExtractedString, IocKind, MAX_SHARED_STRINGS, StringEncoding, StringsAccumulator,
    StringsConfig, StringsDiff, StringsSummary, classify_ioc, diff_strings, extract_strings,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crate_marker_and_error_display() {
        assert_eq!(CRATE_NAME, "lc-binary");
        let err = BinaryError::InvalidFormat("unknown magic".into());
        assert!(err.to_string().contains("unknown magic"));
    }
}
