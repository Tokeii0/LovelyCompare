//! Structural binary & package comparison engine and forensic risk verdict synthesizer.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::Path;

use chrono::{DateTime, Utc};
use lc_core::DiffKind;
use serde::{Deserialize, Serialize};

use crate::BinaryResult;
use crate::analyzer::{
    BinaryAnalysis, HIGH_ENTROPY_THRESHOLD, ImportEntry, RelroLevel, SectionInfo, SymbolInfo,
    analyze_binary_bytes, analyze_binary_file,
};
use crate::ipa::{IpaDiff, diff_ipa};
use crate::jar::{JarDiff, diff_jar};
use crate::strings::{StringsDiff, diff_strings};

/// Overall forensic risk classification assigned to a binary comparison.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ForensicRiskLevel {
    Identical,
    Low,
    Medium,
    High,
    Critical,
}

impl ForensicRiskLevel {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Identical => "Identical",
            Self::Low => "Low",
            Self::Medium => "Medium",
            Self::High => "High",
            Self::Critical => "Critical",
        }
    }
}

/// Diff row comparing a single executable section / segment between left and right artifacts.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SectionDiff {
    pub name: String,
    pub status: DiffKind,
    pub left_raw_size: Option<u64>,
    pub right_raw_size: Option<u64>,
    pub raw_size_delta: i64,
    pub left_virtual_size: Option<u64>,
    pub right_virtual_size: Option<u64>,
    pub virtual_size_delta: i64,
    pub left_entropy: Option<f64>,
    pub right_entropy: Option<f64>,
    pub entropy_delta: f64,
    /// `true` when right-side section crosses into high-entropy packed territory (`>= 7.0`).
    pub packing_alert: bool,
    pub flags_changed: bool,
    pub left_flags: Option<String>,
    pub right_flags: Option<String>,
}

/// Hard upper bound on identical imports/exports retained in [`ImportsDiff::shared_imports`] and
/// [`SymbolsDiff::shared_exports`] (exact uncapped totals are always kept in
/// `shared_import_count` / `shared_export_count`).
pub const MAX_SHARED_SYMBOLS: usize = 1_000;

/// Diff of library dependencies (`DLLs`, `DT_NEEDED`, linked dylibs, embedded JARs) and imported symbols.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportsDiff {
    pub added_dependencies: Vec<String>,
    pub removed_dependencies: Vec<String>,
    pub shared_dependencies: Vec<String>,
    pub added_imports: Vec<ImportEntry>,
    pub removed_imports: Vec<ImportEntry>,
    /// Bounded identical imported symbols present on both sides (capped at [`MAX_SHARED_SYMBOLS`]).
    #[serde(default)]
    pub shared_imports: Vec<ImportEntry>,
    pub shared_import_count: usize,
}

/// Diff of exported symbols and combined symbol Jaccard similarity.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SymbolsDiff {
    pub added_exports: Vec<SymbolInfo>,
    pub removed_exports: Vec<SymbolInfo>,
    /// Bounded identical exported symbols present on both sides (capped at [`MAX_SHARED_SYMBOLS`]).
    #[serde(default)]
    pub shared_exports: Vec<SymbolInfo>,
    pub shared_export_count: usize,
    /// Combined symbol (exports + imports) Jaccard similarity in `0.0..=1.0`.
    pub jaccard_similarity: f64,
}

/// Single key/value metadata comparison row (PE security/version, ELF mitigations, Mach-O/IPA/JAR).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetadataDiffRow {
    pub category: String,
    pub key: String,
    pub left: String,
    pub right: String,
    pub status: DiffKind,
    pub security_relevant: bool,
}

/// Format-specific metadata comparison bundle.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FormatMetadataDiff {
    pub format_changed: bool,
    pub architecture_changed: bool,
    pub metadata_rows: Vec<MetadataDiffRow>,
    pub ipa_diff: Option<IpaDiff>,
    pub jar_diff: Option<JarDiff>,
}

/// Single entry diff inside an archive-based package (`.ipa`, `.jar`, `.war`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveEntryDiff {
    pub path: String,
    pub category: String,
    pub status: DiffKind,
    pub left_size: Option<u64>,
    pub right_size: Option<u64>,
    pub size_delta: i64,
}

/// Summary + per-entry diff for archive-based packages.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveEntriesDiff {
    pub added: usize,
    pub removed: usize,
    pub modified: usize,
    pub unchanged: usize,
    pub entries: Vec<ArchiveEntryDiff>,
}

/// High-level forensic verdict synthesizing entropy/packing alerts, security regressions, IOCs,
/// and symbol/string Jaccard similarity.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BinaryForensicVerdict {
    pub risk_level: ForensicRiskLevel,
    pub identical_bytes: bool,
    pub packing_alerts: Vec<String>,
    pub security_regressions: Vec<String>,
    pub risk_flags: Vec<String>,
    pub symbol_jaccard: f64,
    pub string_jaccard: f64,
    pub overall_similarity: f64,
    pub summary: String,
}

/// Complete binary & package forensic comparison report.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BinaryCompareReport {
    pub generated_at: DateTime<Utc>,
    pub left: BinaryAnalysis,
    pub right: BinaryAnalysis,
    pub size_delta: i64,
    pub overall_entropy_delta: f64,
    pub section_diffs: Vec<SectionDiff>,
    pub imports_diff: ImportsDiff,
    pub symbols_diff: SymbolsDiff,
    pub metadata_diff: FormatMetadataDiff,
    pub archive_diff: Option<ArchiveEntriesDiff>,
    pub strings_diff: StringsDiff,
    pub verdict: BinaryForensicVerdict,
}

/// Read and forensically compare two binary or package files on disk.
pub fn compare_binary_files(
    left: impl AsRef<Path>,
    right: impl AsRef<Path>,
) -> BinaryResult<BinaryCompareReport> {
    let left_ref = left.as_ref();
    let right_ref = right.as_ref();
    let (left_res, right_res) = rayon::join(
        || analyze_binary_file(left_ref),
        || analyze_binary_file(right_ref),
    );
    Ok(compare_binary_analyses(left_res?, right_res?))
}

/// Forensically compare two binary or package byte buffers in memory.
pub fn compare_binary_bytes(
    left_name: &str,
    left_bytes: &[u8],
    right_name: &str,
    right_bytes: &[u8],
) -> BinaryResult<BinaryCompareReport> {
    let (left_res, right_res) = rayon::join(
        || analyze_binary_bytes(left_name, left_bytes),
        || analyze_binary_bytes(right_name, right_bytes),
    );
    Ok(compare_binary_analyses(left_res?, right_res?))
}

/// Compare two already-analyzed [`BinaryAnalysis`] snapshots into a [`BinaryCompareReport`].
pub fn compare_binary_analyses(
    left: BinaryAnalysis,
    right: BinaryAnalysis,
) -> BinaryCompareReport {
    let size_delta = right.file_size as i64 - left.file_size as i64;
    let overall_entropy_delta = right.overall_entropy - left.overall_entropy;
    let identical_bytes = left.sha256 == right.sha256 && left.blake3 == right.blake3;

    let section_diffs = diff_sections(&left.sections, &right.sections);
    let imports_diff = diff_imports(&left, &right);
    let symbols_diff = diff_symbols(&left, &right);
    let metadata_diff = diff_format_metadata(&left, &right);
    let archive_diff = diff_archive_entries(&left, &right);
    let strings_diff = diff_strings(&left.strings, &right.strings);

    let verdict = synthesize_verdict(
        &left,
        &right,
        identical_bytes,
        &section_diffs,
        &imports_diff,
        &symbols_diff,
        &metadata_diff,
        &strings_diff,
    );

    BinaryCompareReport {
        generated_at: Utc::now(),
        left,
        right,
        size_delta,
        overall_entropy_delta,
        section_diffs,
        imports_diff,
        symbols_diff,
        metadata_diff,
        archive_diff,
        strings_diff,
        verdict,
    }
}

fn diff_sections(left: &[SectionInfo], right: &[SectionInfo]) -> Vec<SectionDiff> {
    let l_map = index_sections(left);
    let r_map = index_sections(right);

    let mut all_names = BTreeSet::new();
    all_names.extend(l_map.keys().cloned());
    all_names.extend(r_map.keys().cloned());

    let mut out = Vec::with_capacity(all_names.len());
    for name in all_names {
        match (l_map.get(&name), r_map.get(&name)) {
            (None, Some(r)) => {
                out.push(SectionDiff {
                    name,
                    status: DiffKind::Added,
                    left_raw_size: None,
                    right_raw_size: Some(r.raw_size),
                    raw_size_delta: r.raw_size as i64,
                    left_virtual_size: None,
                    right_virtual_size: Some(r.virtual_size),
                    virtual_size_delta: r.virtual_size as i64,
                    left_entropy: None,
                    right_entropy: Some(r.entropy),
                    entropy_delta: r.entropy,
                    packing_alert: r.high_entropy_packed,
                    flags_changed: true,
                    left_flags: None,
                    right_flags: Some(r.flags.clone()),
                });
            }
            (Some(l), None) => {
                out.push(SectionDiff {
                    name,
                    status: DiffKind::Removed,
                    left_raw_size: Some(l.raw_size),
                    right_raw_size: None,
                    raw_size_delta: -(l.raw_size as i64),
                    left_virtual_size: Some(l.virtual_size),
                    right_virtual_size: None,
                    virtual_size_delta: -(l.virtual_size as i64),
                    left_entropy: Some(l.entropy),
                    right_entropy: None,
                    entropy_delta: -l.entropy,
                    packing_alert: false,
                    flags_changed: true,
                    left_flags: Some(l.flags.clone()),
                    right_flags: None,
                });
            }
            (Some(l), Some(r)) => {
                let raw_delta = r.raw_size as i64 - l.raw_size as i64;
                let virt_delta = r.virtual_size as i64 - l.virtual_size as i64;
                let ent_delta = r.entropy - l.entropy;
                let flags_changed = l.flags != r.flags;
                let changed = raw_delta != 0
                    || virt_delta != 0
                    || ent_delta.abs() > 0.005
                    || flags_changed;
                let packing_alert = r.high_entropy_packed
                    && (!l.high_entropy_packed || ent_delta >= 0.5);
                out.push(SectionDiff {
                    name,
                    status: if changed {
                        DiffKind::Modified
                    } else {
                        DiffKind::Unchanged
                    },
                    left_raw_size: Some(l.raw_size),
                    right_raw_size: Some(r.raw_size),
                    raw_size_delta: raw_delta,
                    left_virtual_size: Some(l.virtual_size),
                    right_virtual_size: Some(r.virtual_size),
                    virtual_size_delta: virt_delta,
                    left_entropy: Some(l.entropy),
                    right_entropy: Some(r.entropy),
                    entropy_delta: ent_delta,
                    packing_alert,
                    flags_changed,
                    left_flags: Some(l.flags.clone()),
                    right_flags: Some(r.flags.clone()),
                });
            }
            (None, None) => {}
        }
    }
    out
}

fn index_sections(sections: &[SectionInfo]) -> BTreeMap<String, &SectionInfo> {
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    let mut map = BTreeMap::new();
    for s in sections {
        let seen = counts.entry(s.name.as_str()).or_insert(0);
        let key = if *seen == 0 {
            s.name.clone()
        } else {
            format!("{}#{}", s.name, *seen)
        };
        *seen += 1;
        map.insert(key, s);
    }
    map
}

fn diff_imports(left: &BinaryAnalysis, right: &BinaryAnalysis) -> ImportsDiff {
    let l_deps: BTreeSet<&str> = left.dependencies.iter().map(String::as_str).collect();
    let r_deps: BTreeSet<&str> = right.dependencies.iter().map(String::as_str).collect();

    let added_dependencies: Vec<String> = r_deps
        .difference(&l_deps)
        .map(|s| (*s).to_string())
        .collect();
    let removed_dependencies: Vec<String> = l_deps
        .difference(&r_deps)
        .map(|s| (*s).to_string())
        .collect();
    let shared_dependencies: Vec<String> = l_deps
        .intersection(&r_deps)
        .map(|s| (*s).to_string())
        .collect();

    let l_imps: BTreeSet<&ImportEntry> = left.imports.iter().collect();
    let r_imps: BTreeSet<&ImportEntry> = right.imports.iter().collect();

    let added_imports: Vec<ImportEntry> = r_imps.difference(&l_imps).map(|e| (*e).clone()).collect();
    let removed_imports: Vec<ImportEntry> =
        l_imps.difference(&r_imps).map(|e| (*e).clone()).collect();
    let mut shared_imports = Vec::new();
    let mut shared_import_count = 0usize;
    for entry in l_imps.intersection(&r_imps) {
        shared_import_count += 1;
        if shared_imports.len() < MAX_SHARED_SYMBOLS {
            shared_imports.push((*entry).clone());
        }
    }

    ImportsDiff {
        added_dependencies,
        removed_dependencies,
        shared_dependencies,
        added_imports,
        removed_imports,
        shared_imports,
        shared_import_count,
    }
}

fn diff_symbols(left: &BinaryAnalysis, right: &BinaryAnalysis) -> SymbolsDiff {
    let l_exp: BTreeMap<&str, &SymbolInfo> =
        left.exports.iter().map(|s| (s.name.as_str(), s)).collect();
    let r_exp: BTreeMap<&str, &SymbolInfo> =
        right.exports.iter().map(|s| (s.name.as_str(), s)).collect();

    let mut added_exports = Vec::new();
    let mut removed_exports = Vec::new();
    let mut shared_exports = Vec::new();
    let mut shared_export_count = 0usize;

    for (name, sym) in &r_exp {
        if l_exp.contains_key(name) {
            shared_export_count += 1;
            if shared_exports.len() < MAX_SHARED_SYMBOLS {
                shared_exports.push((*sym).clone());
            }
        } else {
            added_exports.push((*sym).clone());
        }
    }
    for (name, sym) in &l_exp {
        if !r_exp.contains_key(name) {
            removed_exports.push((*sym).clone());
        }
    }

    // Combined symbol Jaccard across exports + imports (plus dependencies when symbol tables are empty)
    // using borrowed zero-allocation composite keys.
    #[derive(Hash, PartialEq, Eq)]
    enum SymbolKey<'a> {
        Export(&'a str),
        Import(&'a str, &'a str),
        Dep(&'a str),
    }

    let mut l_all: HashSet<SymbolKey<'_>> =
        HashSet::with_capacity(left.exports.len() + left.imports.len());
    let mut r_all: HashSet<SymbolKey<'_>> =
        HashSet::with_capacity(right.exports.len() + right.imports.len());
    for s in &left.exports {
        l_all.insert(SymbolKey::Export(s.name.as_str()));
    }
    for s in &right.exports {
        r_all.insert(SymbolKey::Export(s.name.as_str()));
    }
    for i in &left.imports {
        l_all.insert(SymbolKey::Import(i.library.as_str(), i.symbol.as_str()));
    }
    for i in &right.imports {
        r_all.insert(SymbolKey::Import(i.library.as_str(), i.symbol.as_str()));
    }
    if l_all.is_empty() && r_all.is_empty() {
        for d in &left.dependencies {
            l_all.insert(SymbolKey::Dep(d.as_str()));
        }
        for d in &right.dependencies {
            r_all.insert(SymbolKey::Dep(d.as_str()));
        }
    }

    let shared_all = if l_all.len() <= r_all.len() {
        l_all.iter().filter(|k| r_all.contains(*k)).count()
    } else {
        r_all.iter().filter(|k| l_all.contains(*k)).count()
    };
    let union_all = l_all.len() + r_all.len() - shared_all;
    let jaccard_similarity = if union_all == 0 {
        1.0
    } else {
        shared_all as f64 / union_all as f64
    };

    SymbolsDiff {
        added_exports,
        removed_exports,
        shared_exports,
        shared_export_count,
        jaccard_similarity,
    }
}

fn diff_format_metadata(left: &BinaryAnalysis, right: &BinaryAnalysis) -> FormatMetadataDiff {
    let format_changed = left.format != right.format;
    let architecture_changed = left.architectures != right.architectures;
    let mut rows = Vec::new();

    push_row(
        &mut rows,
        "General",
        "Format",
        left.format.as_str(),
        right.format.as_str(),
        format_changed,
    );
    push_row(
        &mut rows,
        "General",
        "Architectures",
        &join_or_dash(&left.architectures),
        &join_or_dash(&right.architectures),
        architecture_changed,
    );

    // PE Metadata
    if left.pe.is_some() || right.pe.is_some() {
        let lp = left.pe.as_ref();
        let rp = right.pe.as_ref();
        push_row(
            &mut rows,
            "PE",
            "Subsystem",
            lp.map(|p| p.subsystem.as_str()).unwrap_or("-"),
            rp.map(|p| p.subsystem.as_str()).unwrap_or("-"),
            false,
        );
        push_row(
            &mut rows,
            "PE",
            "Entry Point",
            &lp.map(|p| format!("{:#x}", p.entry_point))
                .unwrap_or_else(|| "-".into()),
            &rp.map(|p| format!("{:#x}", p.entry_point))
                .unwrap_or_else(|| "-".into()),
            false,
        );
        push_row(
            &mut rows,
            "PE Security",
            "ASLR / DEP-NX / CFG",
            &lp.map(|p| {
                format!(
                    "ASLR={} NX={} CFG={}",
                    p.security.aslr, p.security.dep_nx, p.security.cfg
                )
            })
            .unwrap_or_else(|| "-".into()),
            &rp.map(|p| {
                format!(
                    "ASLR={} NX={} CFG={}",
                    p.security.aslr, p.security.dep_nx, p.security.cfg
                )
            })
            .unwrap_or_else(|| "-".into()),
            true,
        );
        push_row(
            &mut rows,
            "PE Security",
            "Authenticode Security Directory",
            &lp.map(|p| {
                if p.security.security_directory_present {
                    format!("Present ({} bytes)", p.security.security_directory_size)
                } else {
                    "Absent".to_string()
                }
            })
            .unwrap_or_else(|| "-".into()),
            &rp.map(|p| {
                if p.security.security_directory_present {
                    format!("Present ({} bytes)", p.security.security_directory_size)
                } else {
                    "Absent".to_string()
                }
            })
            .unwrap_or_else(|| "-".into()),
            true,
        );
        let l_certs = lp
            .map(|p| {
                p.security
                    .certificates
                    .iter()
                    .map(|c| c.sha256.clone())
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        let r_certs = rp
            .map(|p| {
                p.security
                    .certificates
                    .iter()
                    .map(|c| c.sha256.clone())
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        if !l_certs.is_empty() || !r_certs.is_empty() {
            push_row(
                &mut rows,
                "PE Security",
                "Authenticode X.509 SHA-256",
                &join_or_dash(&l_certs),
                &join_or_dash(&r_certs),
                true,
            );
        }
        let l_fv = lp
            .and_then(|p| p.version_info.as_ref())
            .and_then(|v| v.file_version.as_deref())
            .unwrap_or("-");
        let r_fv = rp
            .and_then(|p| p.version_info.as_ref())
            .and_then(|v| v.file_version.as_deref())
            .unwrap_or("-");
        if l_fv != "-" || r_fv != "-" {
            push_row(&mut rows, "PE Version", "FileVersion", l_fv, r_fv, false);
        }
        let l_pv = lp
            .and_then(|p| p.version_info.as_ref())
            .and_then(|v| v.product_version.as_deref())
            .unwrap_or("-");
        let r_pv = rp
            .and_then(|p| p.version_info.as_ref())
            .and_then(|v| v.product_version.as_deref())
            .unwrap_or("-");
        if l_pv != "-" || r_pv != "-" {
            push_row(&mut rows, "PE Version", "ProductVersion", l_pv, r_pv, false);
        }
        let mut ver_keys = BTreeSet::new();
        if let Some(v) = lp.and_then(|p| p.version_info.as_ref()) {
            ver_keys.extend(v.strings.keys().cloned());
        }
        if let Some(v) = rp.and_then(|p| p.version_info.as_ref()) {
            ver_keys.extend(v.strings.keys().cloned());
        }
        for k in ver_keys {
            let lv = lp
                .and_then(|p| p.version_info.as_ref())
                .and_then(|v| v.strings.get(&k))
                .map(String::as_str)
                .unwrap_or("-");
            let rv = rp
                .and_then(|p| p.version_info.as_ref())
                .and_then(|v| v.strings.get(&k))
                .map(String::as_str)
                .unwrap_or("-");
            push_row(&mut rows, "PE Version", &k, lv, rv, false);
        }
    }

    // ELF Metadata
    if left.elf.is_some() || right.elf.is_some() {
        let le = left.elf.as_ref();
        let re = right.elf.as_ref();
        push_row(
            &mut rows,
            "ELF",
            "Type / Class",
            &le.map(|e| format!("{} ({}-bit {})", e.elf_type, if e.is_64bit { 64 } else { 32 }, e.endianness))
                .unwrap_or_else(|| "-".into()),
            &re.map(|e| format!("{} ({}-bit {})", e.elf_type, if e.is_64bit { 64 } else { 32 }, e.endianness))
                .unwrap_or_else(|| "-".into()),
            false,
        );
        push_row(
            &mut rows,
            "ELF",
            "SONAME",
            le.and_then(|e| e.soname.as_deref()).unwrap_or("-"),
            re.and_then(|e| e.soname.as_deref()).unwrap_or("-"),
            false,
        );
        push_row(
            &mut rows,
            "ELF",
            "RPATH / RUNPATH",
            &le.map(|e| format!("RPATH=[{}] RUNPATH=[{}]", e.rpath.join(":"), e.runpath.join(":")))
                .unwrap_or_else(|| "-".into()),
            &re.map(|e| format!("RPATH=[{}] RUNPATH=[{}]", e.rpath.join(":"), e.runpath.join(":")))
                .unwrap_or_else(|| "-".into()),
            true,
        );
        push_row(
            &mut rows,
            "ELF Security",
            "PIE",
            &le.map(|e| e.mitigations.pie.to_string()).unwrap_or_else(|| "-".into()),
            &re.map(|e| e.mitigations.pie.to_string()).unwrap_or_else(|| "-".into()),
            true,
        );
        push_row(
            &mut rows,
            "ELF Security",
            "NX (Non-Executable Stack)",
            &le.map(|e| e.mitigations.nx.to_string()).unwrap_or_else(|| "-".into()),
            &re.map(|e| e.mitigations.nx.to_string()).unwrap_or_else(|| "-".into()),
            true,
        );
        push_row(
            &mut rows,
            "ELF Security",
            "RELRO",
            le.map(|e| e.mitigations.relro.as_str()).unwrap_or("-"),
            re.map(|e| e.mitigations.relro.as_str()).unwrap_or("-"),
            true,
        );
        push_row(
            &mut rows,
            "ELF Security",
            "Stack Canary",
            &le.map(|e| e.mitigations.stack_canary.to_string())
                .unwrap_or_else(|| "-".into()),
            &re.map(|e| e.mitigations.stack_canary.to_string())
                .unwrap_or_else(|| "-".into()),
            true,
        );
        push_row(
            &mut rows,
            "ELF Security",
            "Stripped",
            &le.map(|e| e.mitigations.stripped.to_string())
                .unwrap_or_else(|| "-".into()),
            &re.map(|e| e.mitigations.stripped.to_string())
                .unwrap_or_else(|| "-".into()),
            false,
        );
    }

    // Mach-O Metadata (standalone or embedded inside IPA)
    if left.macho.is_some() || right.macho.is_some() {
        let lm = left.macho.as_ref();
        let rm = right.macho.as_ref();
        push_row(
            &mut rows,
            "Mach-O",
            "File Type / Universal Fat",
            &lm.map(|m| format!("{} (fat={})", m.file_type, m.is_fat))
                .unwrap_or_else(|| "-".into()),
            &rm.map(|m| format!("{} (fat={})", m.file_type, m.is_fat))
                .unwrap_or_else(|| "-".into()),
            false,
        );
        push_row(
            &mut rows,
            "Mach-O Security",
            "PIE / CodeSig / Encrypted",
            &lm.map(|m| {
                format!(
                    "PIE={} CodeSig={} Encrypted={}",
                    m.pie, m.has_code_signature, m.is_encrypted
                )
            })
            .unwrap_or_else(|| "-".into()),
            &rm.map(|m| {
                format!(
                    "PIE={} CodeSig={} Encrypted={}",
                    m.pie, m.has_code_signature, m.is_encrypted
                )
            })
            .unwrap_or_else(|| "-".into()),
            true,
        );
    }

    // iOS IPA Metadata
    let ipa_diff = match (&left.ipa, &right.ipa) {
        (Some(li), Some(ri)) => {
            let lp = li.info_plist.as_ref();
            let rp = ri.info_plist.as_ref();
            let lm = li.mobile_provision.as_ref();
            let rm = ri.mobile_provision.as_ref();

            push_row(
                &mut rows,
                "IPA Info.plist",
                "CFBundleIdentifier",
                lp.and_then(|p| p.bundle_identifier.as_deref()).unwrap_or("-"),
                rp.and_then(|p| p.bundle_identifier.as_deref()).unwrap_or("-"),
                true,
            );
            push_row(
                &mut rows,
                "IPA Info.plist",
                "Version (Short / Build)",
                &format!(
                    "{} ({})",
                    lp.and_then(|p| p.short_version.as_deref()).unwrap_or("-"),
                    lp.and_then(|p| p.bundle_version.as_deref()).unwrap_or("-")
                ),
                &format!(
                    "{} ({})",
                    rp.and_then(|p| p.short_version.as_deref()).unwrap_or("-"),
                    rp.and_then(|p| p.bundle_version.as_deref()).unwrap_or("-")
                ),
                false,
            );
            push_row(
                &mut rows,
                "IPA Info.plist",
                "MinimumOSVersion",
                lp.and_then(|p| p.minimum_os_version.as_deref()).unwrap_or("-"),
                rp.and_then(|p| p.minimum_os_version.as_deref()).unwrap_or("-"),
                false,
            );
            push_row(
                &mut rows,
                "IPA Security",
                "ATS NSAllowsArbitraryLoads",
                &lp.map(|p| p.ats_allows_arbitrary_loads.to_string())
                    .unwrap_or_else(|| "-".into()),
                &rp.map(|p| p.ats_allows_arbitrary_loads.to_string())
                    .unwrap_or_else(|| "-".into()),
                true,
            );
            push_row(
                &mut rows,
                "IPA Provisioning",
                "TeamIdentifier",
                &lm.map(|m| join_or_dash(&m.team_identifiers))
                    .unwrap_or_else(|| "-".into()),
                &rm.map(|m| join_or_dash(&m.team_identifiers))
                    .unwrap_or_else(|| "-".into()),
                true,
            );
            push_row(
                &mut rows,
                "IPA Provisioning",
                "Application ID",
                lm.and_then(|m| m.application_identifier.as_deref())
                    .unwrap_or("-"),
                rm.and_then(|m| m.application_identifier.as_deref())
                    .unwrap_or("-"),
                true,
            );
            push_row(
                &mut rows,
                "IPA Provisioning",
                "ExpirationDate",
                lm.and_then(|m| m.expiration_date.as_deref()).unwrap_or("-"),
                rm.and_then(|m| m.expiration_date.as_deref()).unwrap_or("-"),
                false,
            );
            push_row(
                &mut rows,
                "IPA Provisioning",
                "ProvisionedDevices Count",
                &lm.map(|m| m.provisioned_devices_count.to_string())
                    .unwrap_or_else(|| "-".into()),
                &rm.map(|m| m.provisioned_devices_count.to_string())
                    .unwrap_or_else(|| "-".into()),
                false,
            );
            push_row(
                &mut rows,
                "IPA Security",
                "Entitlements get-task-allow",
                &lm.and_then(|m| m.get_task_allow)
                    .map(|b| b.to_string())
                    .unwrap_or_else(|| "-".into()),
                &rm.and_then(|m| m.get_task_allow)
                    .map(|b| b.to_string())
                    .unwrap_or_else(|| "-".into()),
                true,
            );

            Some(diff_ipa(li, ri))
        }
        _ => None,
    };

    // Java JAR / WAR Metadata
    let jar_diff = match (&left.jar, &right.jar) {
        (Some(lj), Some(rj)) => {
            push_row(
                &mut rows,
                "JAR Manifest",
                "Main-Class",
                lj.main_class.as_deref().unwrap_or("-"),
                rj.main_class.as_deref().unwrap_or("-"),
                false,
            );
            push_row(
                &mut rows,
                "JAR Manifest",
                "Implementation-Version",
                lj.implementation_version.as_deref().unwrap_or("-"),
                rj.implementation_version.as_deref().unwrap_or("-"),
                false,
            );
            push_row(
                &mut rows,
                "JAR Manifest",
                "Bundle-SymbolicName",
                lj.bundle_symbolic_name.as_deref().unwrap_or("-"),
                rj.bundle_symbolic_name.as_deref().unwrap_or("-"),
                false,
            );
            push_row(
                &mut rows,
                "JAR Bytecode",
                "JVM Classfile Versions",
                &join_or_dash(&lj.jvm_versions),
                &join_or_dash(&rj.jvm_versions),
                false,
            );
            push_row(
                &mut rows,
                "JAR Bytecode",
                "Total .class Files",
                &lj.total_class_count.to_string(),
                &rj.total_class_count.to_string(),
                false,
            );
            Some(diff_jar(lj, rj))
        }
        _ => None,
    };

    FormatMetadataDiff {
        format_changed,
        architecture_changed,
        metadata_rows: rows,
        ipa_diff,
        jar_diff,
    }
}

fn diff_archive_entries(
    left: &BinaryAnalysis,
    right: &BinaryAnalysis,
) -> Option<ArchiveEntriesDiff> {
    if left.archive_entries.is_empty() && right.archive_entries.is_empty() {
        return None;
    }
    let mut keys = BTreeSet::new();
    keys.extend(left.archive_entries.keys().cloned());
    keys.extend(right.archive_entries.keys().cloned());

    let mut diff = ArchiveEntriesDiff::default();
    for path in keys {
        match (
            left.archive_entries.get(&path),
            right.archive_entries.get(&path),
        ) {
            (None, Some(r)) => {
                diff.added += 1;
                diff.entries.push(ArchiveEntryDiff {
                    path,
                    category: r.category.clone(),
                    status: DiffKind::Added,
                    left_size: None,
                    right_size: Some(r.uncompressed_size),
                    size_delta: r.uncompressed_size as i64,
                });
            }
            (Some(l), None) => {
                diff.removed += 1;
                diff.entries.push(ArchiveEntryDiff {
                    path,
                    category: l.category.clone(),
                    status: DiffKind::Removed,
                    left_size: Some(l.uncompressed_size),
                    right_size: None,
                    size_delta: -(l.uncompressed_size as i64),
                });
            }
            (Some(l), Some(r)) => {
                let status = if l.blake3 == r.blake3 && l.uncompressed_size == r.uncompressed_size {
                    diff.unchanged += 1;
                    DiffKind::Unchanged
                } else {
                    diff.modified += 1;
                    DiffKind::Modified
                };
                diff.entries.push(ArchiveEntryDiff {
                    path,
                    category: r.category.clone(),
                    status,
                    left_size: Some(l.uncompressed_size),
                    right_size: Some(r.uncompressed_size),
                    size_delta: r.uncompressed_size as i64 - l.uncompressed_size as i64,
                });
            }
            (None, None) => {}
        }
    }
    Some(diff)
}

#[allow(clippy::too_many_arguments)]
fn synthesize_verdict(
    left: &BinaryAnalysis,
    right: &BinaryAnalysis,
    identical_bytes: bool,
    section_diffs: &[SectionDiff],
    imports_diff: &ImportsDiff,
    symbols_diff: &SymbolsDiff,
    metadata_diff: &FormatMetadataDiff,
    strings_diff: &StringsDiff,
) -> BinaryForensicVerdict {
    if identical_bytes {
        return BinaryForensicVerdict {
            risk_level: ForensicRiskLevel::Identical,
            identical_bytes: true,
            packing_alerts: Vec::new(),
            security_regressions: Vec::new(),
            risk_flags: Vec::new(),
            symbol_jaccard: 1.0,
            string_jaccard: 1.0,
            overall_similarity: 1.0,
            summary: format!(
                "Bit-for-bit identical {} artifacts (SHA-256 match).",
                left.format.as_str()
            ),
        };
    }

    let mut packing_alerts = Vec::new();
    let mut security_regressions = Vec::new();
    let mut risk_flags = Vec::new();

    // 1. High-entropy / packing alerts
    for sec in section_diffs {
        if sec.packing_alert {
            let ent = sec.right_entropy.unwrap_or(0.0);
            let msg = format!(
                "High-entropy packed section `{}` detected (entropy {:.2} >= {:.1}, delta {:+.2})",
                sec.name, ent, HIGH_ENTROPY_THRESHOLD, sec.entropy_delta
            );
            packing_alerts.push(msg.clone());
            risk_flags.push(msg);
        }
    }
    if !matches!(
        right.format,
        crate::analyzer::BinaryFormat::Ipa
            | crate::analyzer::BinaryFormat::Jar
            | crate::analyzer::BinaryFormat::War
    ) && right.overall_entropy >= HIGH_ENTROPY_THRESHOLD
        && left.overall_entropy < HIGH_ENTROPY_THRESHOLD
    {
        let msg = format!(
            "Overall binary entropy crossed packing threshold ({:.2} -> {:.2})",
            left.overall_entropy, right.overall_entropy
        );
        packing_alerts.push(msg.clone());
        risk_flags.push(msg);
    }

    // 2. Format-specific security regressions
    if let (Some(lp), Some(rp)) = (&left.pe, &right.pe) {
        if lp.security.security_directory_present && !rp.security.security_directory_present {
            security_regressions
                .push("PE Authenticode Security Directory was stripped/removed".into());
        } else if lp.security.security_directory_present && rp.security.security_directory_present {
            let l_fps: BTreeSet<&str> = lp
                .security
                .certificates
                .iter()
                .map(|c| c.sha256.as_str())
                .collect();
            let r_fps: BTreeSet<&str> = rp
                .security
                .certificates
                .iter()
                .map(|c| c.sha256.as_str())
                .collect();
            if l_fps != r_fps {
                security_regressions
                    .push("PE Authenticode signing certificate SHA-256 fingerprint changed".into());
            }
        }
        if lp.security.aslr && !rp.security.aslr {
            security_regressions.push("PE ASLR (DYNAMIC_BASE) mitigation disabled".into());
        }
        if lp.security.dep_nx && !rp.security.dep_nx {
            security_regressions.push("PE DEP/NX (NX_COMPAT) mitigation disabled".into());
        }
        if lp.security.cfg && !rp.security.cfg {
            security_regressions.push("PE Control Flow Guard (GUARD_CF) disabled".into());
        }
    }

    if let (Some(le), Some(re)) = (&left.elf, &right.elf) {
        if le.mitigations.pie && !re.mitigations.pie {
            security_regressions.push("ELF PIE mitigation disabled".into());
        }
        if le.mitigations.nx && !re.mitigations.nx {
            security_regressions
                .push("ELF NX stack protection weakened (PT_GNU_STACK executable or missing)".into());
        }
        if relro_rank(re.mitigations.relro) < relro_rank(le.mitigations.relro) {
            security_regressions.push(format!(
                "ELF RELRO downgraded ({} -> {})",
                le.mitigations.relro.as_str(),
                re.mitigations.relro.as_str()
            ));
        }
        if le.mitigations.stack_canary && !re.mitigations.stack_canary {
            security_regressions.push("ELF Stack Canary (__stack_chk_fail) removed".into());
        }
        for rp in re.rpath.iter().chain(re.runpath.iter()) {
            if !le.rpath.contains(rp)
                && !le.runpath.contains(rp)
                && (rp.starts_with("/tmp") || rp == "." || rp.contains(":."))
            {
                security_regressions.push(format!(
                    "ELF added potentially unsafe dynamic search path `{rp}`"
                ));
            }
        }
    }

    if let (Some(lm), Some(rm)) = (&left.macho, &right.macho) {
        if lm.has_code_signature && !rm.has_code_signature {
            security_regressions.push("Mach-O LC_CODE_SIGNATURE removed".into());
        }
        if lm.pie && !rm.pie {
            security_regressions.push("Mach-O MH_PIE flag disabled".into());
        }
    }

    if let Some(ref ipa) = metadata_diff.ipa_diff {
        if ipa.team_id_changed {
            security_regressions
                .push("iOS IPA provisioning TeamIdentifier changed (re-signing alert)".into());
        }
        if ipa.ats_weakened {
            security_regressions.push(
                "iOS App Transport Security weakened (NSAllowsArbitraryLoads enabled)".into(),
            );
        }
        if ipa.get_task_allow_enabled {
            security_regressions.push(
                "iOS Entitlement `get-task-allow` enabled (debuggable provisioning profile)".into(),
            );
        }
        let added_perms: Vec<&str> = ipa
            .permission_diffs
            .iter()
            .filter(|d| d.status == DiffKind::Added)
            .map(|d| d.key.as_str())
            .collect();
        if !added_perms.is_empty() {
            security_regressions.push(format!(
                "iOS IPA added {} privacy permission(s): {}",
                added_perms.len(),
                added_perms.join(", ")
            ));
        }
    }

    risk_flags.extend(security_regressions.iter().cloned());

    // 3. Added forensic IOC strings
    if !strings_diff.added_iocs.is_empty() {
        risk_flags.push(format!(
            "{} new forensic IOC string(s) introduced (URLs/IPs/Registry/Paths)",
            strings_diff.added_iocs.len()
        ));
    }
    if !imports_diff.added_dependencies.is_empty() {
        risk_flags.push(format!(
            "{} new library dependency(s) added: {}",
            imports_diff.added_dependencies.len(),
            imports_diff
                .added_dependencies
                .iter()
                .take(5)
                .cloned()
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    if metadata_diff.format_changed {
        risk_flags.push(format!(
            "Binary format changed ({} -> {})",
            left.format.as_str(),
            right.format.as_str()
        ));
    }
    if metadata_diff.architecture_changed {
        risk_flags.push(format!(
            "Target architecture changed ({} -> {})",
            join_or_dash(&left.architectures),
            join_or_dash(&right.architectures)
        ));
    }

    let risk_level = if (!packing_alerts.is_empty()
        && (!security_regressions.is_empty() || !strings_diff.added_iocs.is_empty()))
        || security_regressions.len() >= 2
    {
        ForensicRiskLevel::Critical
    } else if !packing_alerts.is_empty()
        || !security_regressions.is_empty()
        || strings_diff.added_iocs.len() >= 2
    {
        ForensicRiskLevel::High
    } else if !strings_diff.added_iocs.is_empty()
        || !imports_diff.added_dependencies.is_empty()
        || metadata_diff.format_changed
        || metadata_diff.architecture_changed
    {
        ForensicRiskLevel::Medium
    } else {
        ForensicRiskLevel::Low
    };

    let symbol_jaccard = symbols_diff.jaccard_similarity;
    let string_jaccard = strings_diff.jaccard_similarity;
    let overall_similarity = (0.55 * symbol_jaccard + 0.45 * string_jaccard).clamp(0.0, 1.0);

    let summary = format!(
        "{} risk ({}) — {} packing alert(s), {} security regression(s), {} added IOC(s); symbol Jaccard {:.1}%, string Jaccard {:.1}%.",
        risk_level.as_str(),
        right.format.as_str(),
        packing_alerts.len(),
        security_regressions.len(),
        strings_diff.added_iocs.len(),
        symbol_jaccard * 100.0,
        string_jaccard * 100.0,
    );

    BinaryForensicVerdict {
        risk_level,
        identical_bytes: false,
        packing_alerts,
        security_regressions,
        risk_flags,
        symbol_jaccard,
        string_jaccard,
        overall_similarity,
        summary,
    }
}

fn relro_rank(level: RelroLevel) -> u8 {
    match level {
        RelroLevel::None => 0,
        RelroLevel::Partial => 1,
        RelroLevel::Full => 2,
    }
}

fn push_row(
    rows: &mut Vec<MetadataDiffRow>,
    category: &str,
    key: &str,
    left: &str,
    right: &str,
    security_relevant: bool,
) {
    let status = if left == right {
        DiffKind::Unchanged
    } else if left == "-" {
        DiffKind::Added
    } else if right == "-" {
        DiffKind::Removed
    } else {
        DiffKind::Modified
    };
    rows.push(MetadataDiffRow {
        category: category.to_string(),
        key: key.to_string(),
        left: left.to_string(),
        right: right.to_string(),
        status,
        security_relevant,
    });
}

fn join_or_dash(items: &[String]) -> String {
    if items.is_empty() {
        "-".to_string()
    } else {
        items.join(", ")
    }
}
