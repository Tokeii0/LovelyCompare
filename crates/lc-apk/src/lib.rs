//! Pure-Rust Android APK/AAB/XAPK forensic comparison engine:
//!
//! - Binary `AndroidManifest.xml` (AXML) decoder with UTF-8/UTF-16LE string pools, typed
//!   `Res_value` decoding, dangerous permission classification, component extraction, and plain
//!   UTF-8 XML fallback ([`axml`]).
//! - Multi-DEX (`classes*.dex`, `035`..=`041`) structural parser, Dalvik opcode fingerprint
//!   extractor, String/Opcode similarity comparator ([`dex`]), and full pure-Rust Dalvik bytecode
//!   -> Smali disassembler & method-level diff engine ([`smali`]).
//! - Pure-Rust APK Signing Block (`APK Sig Block 42` v2/v3/v3.1) + v1 JAR PKCS#7 & X.509 DER
//!   certificate forensic inspector with repackaging alert detection ([`signature`]).
//! - `resources.arsc` summary parser ([`resources`]), Native `.so` ELF/ABI analyzer ([`analyzer`]),
//!   full APK comparator ([`diff`]), self-contained HTML/Markdown/JSON report exporters ([`report`]),
//!   and realistic binary demo APK generator ([`demo`]).

pub mod analyzer;
pub mod axml;
pub mod demo;
pub mod dex;
pub mod diff;
pub mod report;
pub mod resources;
pub mod signature;
pub mod smali;

use thiserror::Error;

/// Crate identifier marker for workspace checks.
pub const CRATE_NAME: &str = "lc-apk";

/// Errors produced by the Android APK forensic parser and comparator.
#[derive(Debug, Error)]
pub enum ApkError {
    #[error("I/O error while reading APK package: {0}")]
    Io(#[from] std::io::Error),

    #[error("invalid or unsupported APK archive: {0}")]
    InvalidArchive(String),

    #[error("invalid AndroidManifest.xml / AXML structure: {0}")]
    InvalidManifest(String),

    #[error("invalid DEX bytecode structure: {0}")]
    InvalidDex(String),

    #[error("invalid APK signature or X.509 certificate: {0}")]
    InvalidSignature(String),

    #[error("invalid resources.arsc table: {0}")]
    InvalidResources(String),

    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("core domain error: {0}")]
    Core(#[from] lc_core::CoreError),
}

/// Convenience result alias for `lc-apk` operations.
pub type ApkResult<T> = Result<T, ApkError>;

// Ergonomic crate-root re-exports for CLI & GUI (`ApkView`) consumers.
pub use analyzer::{
    ApkAnalysis, ApkArchiveEntry, ApkEntryCategory, CategorySizeStats, NativeLibInfo,
    analyze_apk_bytes, analyze_apk_file, classify_apk_entry, detect_elf_arch, is_dex_magic,
};
pub use axml::{
    AxmlBuildAttr, AxmlBuildElement, AxmlBuildValue, ComponentKind, ManifestComponent,
    ManifestPermission, ParsedManifest, encode_axml, is_dangerous_permission,
    parse_android_manifest,
};
pub use demo::build_demo_apk_pair;
pub use dex::{
    DexBuildClass, DexBuildField, DexBuildMethod, DexClassDiff, DexClassInfo, DexDiff,
    DexExternalRefs, DexFieldInfo, DexFileSummary, DexIndexMap, DexMethodDiff, DexMethodInfo,
    DexMethodModification, DexSummary, MAX_UNCHANGED_DEX_CLASSES, ParsedDexFile,
    aggregate_dex_files, build_dex_bytes, build_dex_bytes_with_refs, compute_dex_index_map,
    diff_dex_summaries, format_dex_descriptor, parse_dex_file,
};
pub use diff::{
    AbiDelta, ApkCompareReport, ApkEntryDiff, ApkForensicVerdict, CategoryDelta, ComponentDiff,
    EntryDiffSummary, ManifestDiff, NativeLibDiff, NativeLibEntryDiff, ResourcesDiff,
    compare_apk_analyses, compare_apk_bytes, compare_apk_files,
};
pub use report::{export_apk_html, export_apk_json, export_apk_markdown};
pub use resources::{
    ResourcePackageInfo, ResourcesArscSummary, build_resources_arsc, parse_resources_arsc,
};
pub use signature::{
    APK_SIG_BLOCK_MAGIC, APK_SIG_SCHEME_V2_ID, APK_SIG_SCHEME_V3_1_ID, APK_SIG_SCHEME_V3_ID,
    ApkCertificateInfo, ApkSignatureInfo, SignatureDiff, SignatureDiffStatus, build_der_x509_cert,
    diff_signatures, extract_pkcs7_certificates, inject_apk_signing_block, inspect_apk_signatures,
    parse_x509_certificate, wrap_pkcs7_signed_data,
};
pub use smali::{
    DexFieldRef, DexMethodRef, DexTables, InsnFormat, OpcodeSpec, RefKind, SmaliDiffLine,
    SmaliMethodInput, diff_smali_text, disassemble_insns, disassemble_method, escape_smali_string,
    format_access_flags, instruction_width_units, opcode_spec,
};
