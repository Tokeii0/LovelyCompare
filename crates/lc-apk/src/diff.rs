//! Full forensic comparison between two analyzed Android APK packages (Manifest, Permissions,
//! Components, Multi-DEX classes/methods/similarity, Native `.so` ABIs, `resources.arsc`,
//! Signing Certificates/Repackaging Alert, and complete ZIP Archive entry diffs).

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use chrono::{DateTime, Utc};
use lc_core::DiffKind;
use serde::{Deserialize, Serialize};

use crate::ApkResult;
use crate::analyzer::{
    ApkAnalysis, ApkEntryCategory, NativeLibInfo, analyze_apk_bytes, analyze_apk_file,
};
use crate::axml::{ComponentKind, ManifestComponent, ManifestPermission, ParsedManifest};
use crate::dex::{DexDiff, DexMethodDiff, diff_dex_summaries};
use crate::signature::{SignatureDiff, diff_signatures};

/// Size and file-count delta for a single [`ApkEntryCategory`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CategoryDelta {
    pub category: ApkEntryCategory,
    pub left_count: usize,
    pub right_count: usize,
    pub left_compressed: u64,
    pub right_compressed: u64,
    pub compressed_delta: i64,
    pub left_uncompressed: u64,
    pub right_uncompressed: u64,
    pub uncompressed_delta: i64,
}

/// Detailed change record for a component present in both manifests whose attributes changed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComponentDiff {
    pub kind: ComponentKind,
    pub name: String,
    pub left_exported: Option<bool>,
    pub right_exported: Option<bool>,
    pub left_permission: Option<String>,
    pub right_permission: Option<String>,
    pub added_intent_actions: Vec<String>,
    pub removed_intent_actions: Vec<String>,
}

/// Structured diff of `AndroidManifest.xml` metadata, permissions, and components.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestDiff {
    pub package_changed: bool,
    pub version_code_changed: bool,
    pub version_name_changed: bool,
    pub min_sdk_changed: bool,
    pub target_sdk_changed: bool,
    pub compile_sdk_changed: bool,
    pub debuggable_changed: bool,
    pub allow_backup_changed: bool,
    pub uses_cleartext_changed: bool,
    pub added_permissions: Vec<ManifestPermission>,
    pub removed_permissions: Vec<ManifestPermission>,
    pub unchanged_permissions: Vec<ManifestPermission>,
    pub new_dangerous_permissions: Vec<ManifestPermission>,
    pub added_components: Vec<ManifestComponent>,
    pub removed_components: Vec<ManifestComponent>,
    pub modified_components: Vec<ComponentDiff>,
    pub unchanged_component_count: usize,
    /// Components newly added or changed to become exported in the right APK.
    pub new_exported_components: Vec<ManifestComponent>,
}

/// Per-ABI aggregate size and library-count delta (`arm64-v8a`, `armeabi-v7a`, `x86_64`, ...).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AbiDelta {
    pub abi: String,
    pub left_lib_count: usize,
    pub right_lib_count: usize,
    pub left_uncompressed: u64,
    pub right_uncompressed: u64,
    pub uncompressed_delta: i64,
    pub status: DiffKind,
}

/// Per-shared-library delta for a native `.so` under a specific ABI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeLibEntryDiff {
    pub abi: String,
    pub name: String,
    pub path: String,
    pub status: DiffKind,
    pub left_size: Option<u64>,
    pub right_size: Option<u64>,
    pub size_delta: i64,
    pub left_blake3: Option<String>,
    pub right_blake3: Option<String>,
    pub elf_arch: Option<String>,
}

/// Complete native `.so` library and ABI comparison.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeLibDiff {
    pub left_abis: Vec<String>,
    pub right_abis: Vec<String>,
    pub added_abis: Vec<String>,
    pub removed_abis: Vec<String>,
    pub abi_summaries: Vec<AbiDelta>,
    pub entries: Vec<NativeLibEntryDiff>,
}

/// High-level delta of `resources.arsc` metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourcesDiff {
    pub left_size: u64,
    pub right_size: u64,
    pub size_delta: i64,
    pub left_string_count: usize,
    pub right_string_count: usize,
    pub string_count_delta: i64,
    pub left_package_count: u32,
    pub right_package_count: u32,
    pub left_type_configs: usize,
    pub right_type_configs: usize,
}

/// Diff record for a single archive entry inside the APK ZIP container.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApkEntryDiff {
    pub path: String,
    pub category: ApkEntryCategory,
    pub status: DiffKind,
    pub left_compressed: Option<u64>,
    pub right_compressed: Option<u64>,
    pub left_uncompressed: Option<u64>,
    pub right_uncompressed: Option<u64>,
    pub size_delta: i64,
    pub left_blake3: Option<String>,
    pub right_blake3: Option<String>,
}

/// Aggregate counts of archive entry changes.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntryDiffSummary {
    pub total: usize,
    pub unchanged: usize,
    pub added: usize,
    pub removed: usize,
    pub modified: usize,
}

/// High-level forensic verdict highlighting repackaging & security-regression indicators.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ApkForensicVerdict {
    pub repackaging_alert: bool,
    pub dex_similarity: f64,
    pub entry_similarity: f64,
    pub risk_flags: Vec<String>,
}

/// Complete Android APK forensic comparison report.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ApkCompareReport {
    pub generated_at: DateTime<Utc>,
    pub left: ApkAnalysis,
    pub right: ApkAnalysis,
    pub size_delta: i64,
    pub compressed_size_delta: i64,
    pub uncompressed_size_delta: i64,
    pub category_deltas: Vec<CategoryDelta>,
    pub manifest_diff: ManifestDiff,
    pub dex_diff: DexDiff,
    pub signature_diff: SignatureDiff,
    pub native_lib_diff: NativeLibDiff,
    pub resources_diff: Option<ResourcesDiff>,
    pub entries: Vec<ApkEntryDiff>,
    pub entry_summary: EntryDiffSummary,
    pub forensic_verdict: ApkForensicVerdict,
}

impl ApkCompareReport {
    /// Return all method-level DEX/Smali diffs across added, removed, and modified classes.
    pub fn method_smali_diffs(&self) -> &[DexMethodDiff] {
        &self.dex_diff.method_diffs
    }

    /// Look up a method-level Smali diff by class name (e.g. `"com.lovelycompare.demo.ApiClient"`)
    /// and method name or full method key (e.g. `"fetchConfig"` or `"fetchConfig() -> java.lang.String"`).
    pub fn find_method_smali_diff(
        &self,
        class_name: &str,
        method_name_or_key: &str,
    ) -> Option<&DexMethodDiff> {
        self.dex_diff.method_diffs.iter().find(|m| {
            m.class_name == class_name
                && (m.method_key == method_name_or_key
                    || m.method_key
                        .split_once('(')
                        .is_some_and(|(name, _)| name == method_name_or_key))
        })
    }
}

/// Compare two APK files on disk and produce an [`ApkCompareReport`].
pub fn compare_apk_files(
    left: impl AsRef<Path>,
    right: impl AsRef<Path>,
) -> ApkResult<ApkCompareReport> {
    let left_ref = left.as_ref();
    let right_ref = right.as_ref();
    let (left_res, right_res) = rayon::join(
        || analyze_apk_file(left_ref),
        || analyze_apk_file(right_ref),
    );
    Ok(compare_apk_analyses(left_res?, right_res?))
}

/// Compare two in-memory APK buffers and produce an [`ApkCompareReport`].
pub fn compare_apk_bytes(
    left_name: impl Into<String>,
    left_bytes: &[u8],
    right_name: impl Into<String>,
    right_bytes: &[u8],
) -> ApkResult<ApkCompareReport> {
    let left_name = left_name.into();
    let right_name = right_name.into();
    let (left_res, right_res) = rayon::join(
        || analyze_apk_bytes(left_name, left_bytes),
        || analyze_apk_bytes(right_name, right_bytes),
    );
    Ok(compare_apk_analyses(left_res?, right_res?))
}

/// Compare two pre-analyzed [`ApkAnalysis`] structures into an [`ApkCompareReport`].
pub fn compare_apk_analyses(left: ApkAnalysis, right: ApkAnalysis) -> ApkCompareReport {
    let size_delta = right.file_size as i64 - left.file_size as i64;
    let compressed_size_delta =
        right.total_compressed_size as i64 - left.total_compressed_size as i64;
    let uncompressed_size_delta =
        right.total_uncompressed_size as i64 - left.total_uncompressed_size as i64;

    let category_deltas: Vec<CategoryDelta> = ApkEntryCategory::ALL
        .iter()
        .map(|&cat| {
            let l = left.category_sizes.get(&cat).cloned().unwrap_or_default();
            let r = right.category_sizes.get(&cat).cloned().unwrap_or_default();
            CategoryDelta {
                category: cat,
                left_count: l.file_count,
                right_count: r.file_count,
                left_compressed: l.compressed_size,
                right_compressed: r.compressed_size,
                compressed_delta: r.compressed_size as i64 - l.compressed_size as i64,
                left_uncompressed: l.uncompressed_size,
                right_uncompressed: r.uncompressed_size,
                uncompressed_delta: r.uncompressed_size as i64 - l.uncompressed_size as i64,
            }
        })
        .collect();

    let manifest_diff = diff_manifests(left.manifest.as_ref(), right.manifest.as_ref());
    let dex_diff = diff_dex_summaries(&left.dex, &right.dex);
    let signature_diff = diff_signatures(&left.signature, &right.signature);
    let native_lib_diff = diff_native_libs(&left.native_libs, &right.native_libs);
    let resources_diff = diff_resources(&left, &right);
    let (entries, entry_summary) = diff_archive_entries(&left, &right);

    let entry_similarity = if entry_summary.total == 0 {
        1.0
    } else {
        entry_summary.unchanged as f64 / entry_summary.total as f64
    };

    let forensic_verdict = build_forensic_verdict(
        &left,
        &right,
        &manifest_diff,
        &dex_diff,
        &signature_diff,
        &native_lib_diff,
        entry_similarity,
    );

    ApkCompareReport {
        generated_at: Utc::now(),
        left,
        right,
        size_delta,
        compressed_size_delta,
        uncompressed_size_delta,
        category_deltas,
        manifest_diff,
        dex_diff,
        signature_diff,
        native_lib_diff,
        resources_diff,
        entries,
        entry_summary,
        forensic_verdict,
    }
}

fn diff_manifests(left: Option<&ParsedManifest>, right: Option<&ParsedManifest>) -> ManifestDiff {
    let mut diff = ManifestDiff::default();

    if let (Some(l), Some(r)) = (left, right) {
        diff.package_changed = l.package != r.package;
        diff.version_code_changed = l.version_code != r.version_code;
        diff.version_name_changed = l.version_name != r.version_name;
        diff.min_sdk_changed = l.min_sdk != r.min_sdk;
        diff.target_sdk_changed = l.target_sdk != r.target_sdk;
        diff.compile_sdk_changed = l.compile_sdk != r.compile_sdk;
        diff.debuggable_changed = l.debuggable != r.debuggable;
        diff.allow_backup_changed = l.allow_backup != r.allow_backup;
        diff.uses_cleartext_changed = l.uses_cleartext_traffic != r.uses_cleartext_traffic;
    }

    let l_perms: BTreeMap<&str, &ManifestPermission> = left
        .map(|m| m.permissions.iter().map(|p| (p.name.as_str(), p)).collect())
        .unwrap_or_default();
    let r_perms: BTreeMap<&str, &ManifestPermission> = right
        .map(|m| m.permissions.iter().map(|p| (p.name.as_str(), p)).collect())
        .unwrap_or_default();

    for (name, &rp) in &r_perms {
        if l_perms.contains_key(name) {
            diff.unchanged_permissions.push(rp.clone());
        } else {
            diff.added_permissions.push(rp.clone());
            if rp.dangerous {
                diff.new_dangerous_permissions.push(rp.clone());
            }
        }
    }
    for (name, &lp) in &l_perms {
        if !r_perms.contains_key(name) {
            diff.removed_permissions.push(lp.clone());
        }
    }

    let l_comps: BTreeMap<(ComponentKind, &str), &ManifestComponent> = left
        .map(|m| {
            m.components
                .iter()
                .map(|c| ((c.kind, c.name.as_str()), c))
                .collect()
        })
        .unwrap_or_default();
    let r_comps: BTreeMap<(ComponentKind, &str), &ManifestComponent> = right
        .map(|m| {
            m.components
                .iter()
                .map(|c| ((c.kind, c.name.as_str()), c))
                .collect()
        })
        .unwrap_or_default();

    for (key, &rc) in &r_comps {
        match l_comps.get(key) {
            None => {
                diff.added_components.push(rc.clone());
                if rc.is_effectively_exported() {
                    diff.new_exported_components.push(rc.clone());
                }
            }
            Some(&lc) => {
                let l_acts: BTreeSet<&str> =
                    lc.intent_actions.iter().map(String::as_str).collect();
                let r_acts: BTreeSet<&str> =
                    rc.intent_actions.iter().map(String::as_str).collect();
                let added_acts: Vec<String> = r_acts
                    .difference(&l_acts)
                    .map(|s| (*s).to_string())
                    .collect();
                let removed_acts: Vec<String> = l_acts
                    .difference(&r_acts)
                    .map(|s| (*s).to_string())
                    .collect();

                if lc.exported == rc.exported
                    && lc.permission == rc.permission
                    && added_acts.is_empty()
                    && removed_acts.is_empty()
                {
                    diff.unchanged_component_count += 1;
                } else {
                    if !lc.is_effectively_exported() && rc.is_effectively_exported() {
                        diff.new_exported_components.push(rc.clone());
                    }
                    diff.modified_components.push(ComponentDiff {
                        kind: rc.kind,
                        name: rc.name.clone(),
                        left_exported: lc.exported,
                        right_exported: rc.exported,
                        left_permission: lc.permission.clone(),
                        right_permission: rc.permission.clone(),
                        added_intent_actions: added_acts,
                        removed_intent_actions: removed_acts,
                    });
                }
            }
        }
    }

    for (key, &lc) in &l_comps {
        if !r_comps.contains_key(key) {
            diff.removed_components.push(lc.clone());
        }
    }

    diff
}

fn diff_native_libs(
    left: &BTreeMap<String, Vec<NativeLibInfo>>,
    right: &BTreeMap<String, Vec<NativeLibInfo>>,
) -> NativeLibDiff {
    let left_abis: Vec<String> = left.keys().cloned().collect();
    let right_abis: Vec<String> = right.keys().cloned().collect();
    let l_set: BTreeSet<&str> = left.keys().map(String::as_str).collect();
    let r_set: BTreeSet<&str> = right.keys().map(String::as_str).collect();

    let added_abis: Vec<String> = r_set
        .difference(&l_set)
        .map(|s| (*s).to_string())
        .collect();
    let removed_abis: Vec<String> = l_set
        .difference(&r_set)
        .map(|s| (*s).to_string())
        .collect();

    let all_abis: BTreeSet<&str> = l_set.union(&r_set).copied().collect();
    let mut abi_summaries = Vec::with_capacity(all_abis.len());
    let mut entries = Vec::new();

    for abi in all_abis {
        let l_list = left.get(abi).map(Vec::as_slice).unwrap_or(&[]);
        let r_list = right.get(abi).map(Vec::as_slice).unwrap_or(&[]);
        let l_bytes: u64 = l_list.iter().map(|x| x.uncompressed_size).sum();
        let r_bytes: u64 = r_list.iter().map(|x| x.uncompressed_size).sum();

        let l_map: BTreeMap<&str, &NativeLibInfo> =
            l_list.iter().map(|x| (x.name.as_str(), x)).collect();
        let r_map: BTreeMap<&str, &NativeLibInfo> =
            r_list.iter().map(|x| (x.name.as_str(), x)).collect();
        let all_names: BTreeSet<&str> = l_map
            .keys()
            .chain(r_map.keys())
            .copied()
            .collect();

        let mut any_diff = false;
        for lib_name in all_names {
            match (l_map.get(lib_name), r_map.get(lib_name)) {
                (None, Some(r)) => {
                    any_diff = true;
                    entries.push(NativeLibEntryDiff {
                        abi: abi.to_string(),
                        name: lib_name.to_string(),
                        path: r.path.clone(),
                        status: DiffKind::Added,
                        left_size: None,
                        right_size: Some(r.uncompressed_size),
                        size_delta: r.uncompressed_size as i64,
                        left_blake3: None,
                        right_blake3: Some(r.blake3.clone()),
                        elf_arch: r.elf_arch.clone(),
                    });
                }
                (Some(l), None) => {
                    any_diff = true;
                    entries.push(NativeLibEntryDiff {
                        abi: abi.to_string(),
                        name: lib_name.to_string(),
                        path: l.path.clone(),
                        status: DiffKind::Removed,
                        left_size: Some(l.uncompressed_size),
                        right_size: None,
                        size_delta: -(l.uncompressed_size as i64),
                        left_blake3: Some(l.blake3.clone()),
                        right_blake3: None,
                        elf_arch: l.elf_arch.clone(),
                    });
                }
                (Some(l), Some(r)) => {
                    let status = if l.blake3 == r.blake3 {
                        DiffKind::Unchanged
                    } else {
                        any_diff = true;
                        DiffKind::Modified
                    };
                    entries.push(NativeLibEntryDiff {
                        abi: abi.to_string(),
                        name: lib_name.to_string(),
                        path: r.path.clone(),
                        status,
                        left_size: Some(l.uncompressed_size),
                        right_size: Some(r.uncompressed_size),
                        size_delta: r.uncompressed_size as i64 - l.uncompressed_size as i64,
                        left_blake3: Some(l.blake3.clone()),
                        right_blake3: Some(r.blake3.clone()),
                        elf_arch: r.elf_arch.clone().or_else(|| l.elf_arch.clone()),
                    });
                }
                (None, None) => {}
            }
        }

        let abi_status = match (l_list.is_empty(), r_list.is_empty()) {
            (true, false) => DiffKind::Added,
            (false, true) => DiffKind::Removed,
            _ if any_diff => DiffKind::Modified,
            _ => DiffKind::Unchanged,
        };

        abi_summaries.push(AbiDelta {
            abi: abi.to_string(),
            left_lib_count: l_list.len(),
            right_lib_count: r_list.len(),
            left_uncompressed: l_bytes,
            right_uncompressed: r_bytes,
            uncompressed_delta: r_bytes as i64 - l_bytes as i64,
            status: abi_status,
        });
    }

    NativeLibDiff {
        left_abis,
        right_abis,
        added_abis,
        removed_abis,
        abi_summaries,
        entries,
    }
}

fn diff_resources(left: &ApkAnalysis, right: &ApkAnalysis) -> Option<ResourcesDiff> {
    if left.resources.is_none() && right.resources.is_none() {
        return None;
    }
    let l_sz = left.resources.as_ref().map(|r| r.file_size).unwrap_or(0);
    let r_sz = right.resources.as_ref().map(|r| r.file_size).unwrap_or(0);
    let l_str = left
        .resources
        .as_ref()
        .map(|r| r.string_pool_count)
        .unwrap_or(0);
    let r_str = right
        .resources
        .as_ref()
        .map(|r| r.string_pool_count)
        .unwrap_or(0);
    let l_pkg = left
        .resources
        .as_ref()
        .map(|r| r.package_count)
        .unwrap_or(0);
    let r_pkg = right
        .resources
        .as_ref()
        .map(|r| r.package_count)
        .unwrap_or(0);
    let l_cfg = left
        .resources
        .as_ref()
        .map(|r| r.total_type_configs)
        .unwrap_or(0);
    let r_cfg = right
        .resources
        .as_ref()
        .map(|r| r.total_type_configs)
        .unwrap_or(0);

    Some(ResourcesDiff {
        left_size: l_sz,
        right_size: r_sz,
        size_delta: r_sz as i64 - l_sz as i64,
        left_string_count: l_str,
        right_string_count: r_str,
        string_count_delta: r_str as i64 - l_str as i64,
        left_package_count: l_pkg,
        right_package_count: r_pkg,
        left_type_configs: l_cfg,
        right_type_configs: r_cfg,
    })
}

fn diff_archive_entries(
    left: &ApkAnalysis,
    right: &ApkAnalysis,
) -> (Vec<ApkEntryDiff>, EntryDiffSummary) {
    let mut all_paths: BTreeSet<&str> = BTreeSet::new();
    for p in left.entries.keys() {
        all_paths.insert(p.as_str());
    }
    for p in right.entries.keys() {
        all_paths.insert(p.as_str());
    }

    let mut entries = Vec::with_capacity(all_paths.len());
    let mut summary = EntryDiffSummary {
        total: all_paths.len(),
        ..EntryDiffSummary::default()
    };

    for path in all_paths {
        match (left.entries.get(path), right.entries.get(path)) {
            (None, Some(r)) => {
                summary.added += 1;
                entries.push(ApkEntryDiff {
                    path: path.to_string(),
                    category: r.category,
                    status: DiffKind::Added,
                    left_compressed: None,
                    right_compressed: Some(r.compressed_size),
                    left_uncompressed: None,
                    right_uncompressed: Some(r.uncompressed_size),
                    size_delta: r.uncompressed_size as i64,
                    left_blake3: None,
                    right_blake3: Some(r.blake3.clone()),
                });
            }
            (Some(l), None) => {
                summary.removed += 1;
                entries.push(ApkEntryDiff {
                    path: path.to_string(),
                    category: l.category,
                    status: DiffKind::Removed,
                    left_compressed: Some(l.compressed_size),
                    right_compressed: None,
                    left_uncompressed: Some(l.uncompressed_size),
                    right_uncompressed: None,
                    size_delta: -(l.uncompressed_size as i64),
                    left_blake3: Some(l.blake3.clone()),
                    right_blake3: None,
                });
            }
            (Some(l), Some(r)) => {
                let identical = l.blake3 == r.blake3 && l.uncompressed_size == r.uncompressed_size;
                let status = if identical {
                    summary.unchanged += 1;
                    DiffKind::Unchanged
                } else {
                    summary.modified += 1;
                    DiffKind::Modified
                };
                entries.push(ApkEntryDiff {
                    path: path.to_string(),
                    category: r.category,
                    status,
                    left_compressed: Some(l.compressed_size),
                    right_compressed: Some(r.compressed_size),
                    left_uncompressed: Some(l.uncompressed_size),
                    right_uncompressed: Some(r.uncompressed_size),
                    size_delta: r.uncompressed_size as i64 - l.uncompressed_size as i64,
                    left_blake3: Some(l.blake3.clone()),
                    right_blake3: Some(r.blake3.clone()),
                });
            }
            (None, None) => {}
        }
    }

    (entries, summary)
}

fn build_forensic_verdict(
    left: &ApkAnalysis,
    right: &ApkAnalysis,
    manifest_diff: &ManifestDiff,
    dex_diff: &DexDiff,
    signature_diff: &SignatureDiff,
    native_lib_diff: &NativeLibDiff,
    entry_similarity: f64,
) -> ApkForensicVerdict {
    let mut risk_flags = Vec::new();

    if signature_diff.repackaging_alert {
        risk_flags.push(format!(
            "REPACKAGING_ALERT: signature status {:?} (signing certificates differ)",
            signature_diff.status
        ));
    }
    if manifest_diff.debuggable_changed
        && right.manifest.as_ref().and_then(|m| m.debuggable) == Some(true)
    {
        risk_flags.push("DEBUGGABLE_ENABLED: android:debuggable changed to true".to_string());
    }
    if !manifest_diff.new_dangerous_permissions.is_empty() {
        let names: Vec<&str> = manifest_diff
            .new_dangerous_permissions
            .iter()
            .map(|p| p.name.as_str())
            .collect();
        risk_flags.push(format!(
            "NEW_DANGEROUS_PERMISSIONS ({}): {}",
            names.len(),
            names.join(", ")
        ));
    }
    if !manifest_diff.new_exported_components.is_empty() {
        let names: Vec<&str> = manifest_diff
            .new_exported_components
            .iter()
            .map(|c| c.name.as_str())
            .collect();
        risk_flags.push(format!(
            "NEW_EXPORTED_COMPONENTS ({}): {}",
            names.len(),
            names.join(", ")
        ));
    }
    if !native_lib_diff.removed_abis.is_empty() {
        risk_flags.push(format!(
            "DROPPED_NATIVE_ABIS: {}",
            native_lib_diff.removed_abis.join(", ")
        ));
    }
    if manifest_diff.package_changed {
        let l_pkg = left
            .manifest
            .as_ref()
            .map(|m| m.package.as_str())
            .unwrap_or("-");
        let r_pkg = right
            .manifest
            .as_ref()
            .map(|m| m.package.as_str())
            .unwrap_or("-");
        risk_flags.push(format!("PACKAGE_RENAMED: {l_pkg} -> {r_pkg}"));
    }

    ApkForensicVerdict {
        repackaging_alert: signature_diff.repackaging_alert,
        dex_similarity: dex_diff.dex_similarity,
        entry_similarity,
        risk_flags,
    }
}
