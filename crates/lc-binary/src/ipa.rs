//! Pure-Rust iOS `.ipa` archive forensic parser and comparator.
//!
//! Unzips `Payload/*.app/`, decodes binary or XML `Info.plist` via the `plist` crate, parses
//! `embedded.mobileprovision` (extracting TeamID, AppID, Entitlements, ExpirationDate,
//! ProvisionedDevices count, and DeveloperCertificates SHA-256), analyzes the main Mach-O
//! executable inside the `.app` bundle, and inventories all archive entries.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Cursor, Read};

use lc_core::DiffKind;
use plist::Value as PlistValue;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use zip::ZipArchive;

use crate::analyzer::{
    ArchiveEntryInfo, ImportEntry, MachOMetadata, SectionInfo, SymbolInfo, analyze_macho_bytes,
    blake3_hex, sha256_hex,
};
use crate::strings::{StringsAccumulator, StringsConfig, StringsSummary};
use crate::{BinaryError, BinaryResult};

/// Defensive decompression cap per individual IPA entry (128 MiB).
const MAX_ENTRY_DECOMPRESSED_BYTES: u64 = 128 * 1024 * 1024;
/// Defensive streaming hash limit for large non-buffered IPA resources (512 MiB).
const MAX_STREAM_HASH_BYTES: u64 = 512 * 1024 * 1024;
/// Maximum bytes scanned for strings from non-Mach-O metadata files inside an IPA.
const MAX_META_STRING_BYTES: usize = 4 * 1024 * 1024;

/// Parsed iOS `Info.plist` forensic metadata.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpaInfoPlist {
    pub bundle_identifier: Option<String>,
    pub bundle_name: Option<String>,
    pub display_name: Option<String>,
    pub short_version: Option<String>,
    pub bundle_version: Option<String>,
    pub executable_name: Option<String>,
    pub minimum_os_version: Option<String>,
    pub platform_name: Option<String>,
    pub sdk_name: Option<String>,
    pub supported_platforms: Vec<String>,
    /// All `NS*UsageDescription` privacy permission keys mapped to their user-facing prompts.
    pub privacy_permissions: BTreeMap<String, String>,
    /// Flattened `NSAppTransportSecurity` settings.
    pub ats_settings: BTreeMap<String, String>,
    /// True when `NSAppTransportSecurity.NSAllowsArbitraryLoads == true`.
    pub ats_allows_arbitrary_loads: bool,
    /// Registered custom URL schemes from `CFBundleURLTypes[*].CFBundleURLSchemes`.
    pub url_schemes: Vec<String>,
    /// Top-level scalar properties stringified for general diff inspection.
    pub properties: BTreeMap<String, String>,
}

/// Parsed iOS `embedded.mobileprovision` profile forensic metadata.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileProvisionInfo {
    pub name: Option<String>,
    pub app_id_name: Option<String>,
    pub team_name: Option<String>,
    pub team_identifiers: Vec<String>,
    pub application_identifier: Option<String>,
    pub uuid: Option<String>,
    pub creation_date: Option<String>,
    pub expiration_date: Option<String>,
    pub provisions_all_devices: bool,
    pub provisioned_devices_count: usize,
    /// Flattened `Entitlements` dictionary (key -> formatted value).
    pub entitlements: BTreeMap<String, String>,
    /// True if `Entitlements["get-task-allow"] == true` (debuggable / non-AppStore profile).
    pub get_task_allow: Option<bool>,
    /// `Entitlements["aps-environment"]` (`development` / `production`).
    pub aps_environment: Option<String>,
    /// SHA-256 hex digests of raw DER certificates inside `DeveloperCertificates`.
    pub developer_cert_sha256: Vec<String>,
}

/// Complete extracted iOS `.ipa` forensic metadata.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpaMetadata {
    /// App bundle prefix inside the IPA (e.g. `Payload/MyApp.app`).
    pub app_bundle_dir: Option<String>,
    pub main_binary_path: Option<String>,
    pub info_plist: Option<IpaInfoPlist>,
    pub mobile_provision: Option<MobileProvisionInfo>,
    /// Embedded `.framework` and `.dylib` paths found inside the `.app` bundle.
    pub embedded_frameworks: Vec<String>,
    pub has_code_signature: bool,
    pub total_entry_count: usize,
}

/// Key/value diff item for IPA permissions, entitlements, or Info.plist properties.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpaKeyValueDiff {
    pub key: String,
    pub status: DiffKind,
    pub left_value: Option<String>,
    pub right_value: Option<String>,
}

/// Structural forensic diff between two `.ipa` archives.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpaDiff {
    pub bundle_id_changed: bool,
    pub version_changed: bool,
    pub min_os_changed: bool,
    pub ats_weakened: bool,
    pub team_id_changed: bool,
    pub get_task_allow_enabled: bool,
    pub permission_diffs: Vec<IpaKeyValueDiff>,
    pub entitlement_diffs: Vec<IpaKeyValueDiff>,
    pub ats_diffs: Vec<IpaKeyValueDiff>,
    pub added_url_schemes: Vec<String>,
    pub removed_url_schemes: Vec<String>,
    pub added_frameworks: Vec<String>,
    pub removed_frameworks: Vec<String>,
    pub provisioned_devices_delta: i64,
}

/// Internal bundle returned from IPA ZIP analysis.
pub(crate) struct IpaParsedData {
    pub metadata: IpaMetadata,
    pub architectures: Vec<String>,
    pub macho: Option<MachOMetadata>,
    pub sections: Vec<SectionInfo>,
    pub dependencies: Vec<String>,
    pub imports: Vec<ImportEntry>,
    pub exports: Vec<SymbolInfo>,
    pub entries: BTreeMap<String, ArchiveEntryInfo>,
    pub strings: StringsSummary,
    pub warnings: Vec<String>,
}

/// Parse an iOS `Info.plist` (binary `bplist00` or XML) into [`IpaInfoPlist`].
pub fn parse_info_plist(bytes: &[u8]) -> BinaryResult<IpaInfoPlist> {
    let val = PlistValue::from_reader(Cursor::new(bytes))
        .map_err(|e| BinaryError::InvalidFormat(format!("failed to parse Info.plist: {e}")))?;
    let dict = val
        .as_dictionary()
        .ok_or_else(|| BinaryError::InvalidFormat("Info.plist root is not a dictionary".into()))?;

    let mut info = IpaInfoPlist {
        bundle_identifier: dict_string(dict, "CFBundleIdentifier"),
        bundle_name: dict_string(dict, "CFBundleName"),
        display_name: dict_string(dict, "CFBundleDisplayName"),
        short_version: dict_string(dict, "CFBundleShortVersionString"),
        bundle_version: dict_string(dict, "CFBundleVersion"),
        executable_name: dict_string(dict, "CFBundleExecutable"),
        minimum_os_version: dict_string(dict, "MinimumOSVersion"),
        platform_name: dict_string(dict, "DTPlatformName"),
        sdk_name: dict_string(dict, "DTSDKName"),
        supported_platforms: dict_string_array(dict, "CFBundleSupportedPlatforms"),
        ..IpaInfoPlist::default()
    };

    // Privacy usage descriptions (`NS*UsageDescription`) + top-level scalar properties
    for (k, v) in dict {
        if k.starts_with("NS") && k.ends_with("UsageDescription") {
            info.privacy_permissions
                .insert(k.clone(), format_plist_value(v));
        }
        match v {
            PlistValue::String(_)
            | PlistValue::Boolean(_)
            | PlistValue::Integer(_)
            | PlistValue::Real(_)
            | PlistValue::Date(_) => {
                info.properties.insert(k.clone(), format_plist_value(v));
            }
            _ => {}
        }
    }

    // NSAppTransportSecurity (ATS)
    if let Some(ats) = dict.get("NSAppTransportSecurity").and_then(PlistValue::as_dictionary) {
        info.ats_allows_arbitrary_loads = ats
            .get("NSAllowsArbitraryLoads")
            .and_then(PlistValue::as_boolean)
            .unwrap_or(false);
        flatten_plist_dict("", ats, &mut info.ats_settings);
    }

    // CFBundleURLTypes -> CFBundleURLSchemes
    let mut schemes = BTreeSet::new();
    if let Some(url_types) = dict.get("CFBundleURLTypes").and_then(PlistValue::as_array) {
        for item in url_types {
            if let Some(item_dict) = item.as_dictionary() {
                for s in dict_string_array(item_dict, "CFBundleURLSchemes") {
                    schemes.insert(s);
                }
            }
        }
    }
    info.url_schemes = schemes.into_iter().collect();

    Ok(info)
}

/// Parse an iOS `embedded.mobileprovision` file (CMS/PKCS#7 wrapper containing an XML plist,
/// or a plain XML/binary plist directly) into [`MobileProvisionInfo`].
pub fn parse_mobileprovision(bytes: &[u8]) -> BinaryResult<MobileProvisionInfo> {
    let plist_slice = extract_embedded_xml_plist(bytes).unwrap_or(bytes);
    let val = PlistValue::from_reader(Cursor::new(plist_slice)).map_err(|e| {
        BinaryError::InvalidFormat(format!("failed to parse embedded.mobileprovision plist: {e}"))
    })?;
    let dict = val.as_dictionary().ok_or_else(|| {
        BinaryError::InvalidFormat("embedded.mobileprovision root is not a dictionary".into())
    })?;

    let mut prov = MobileProvisionInfo {
        name: dict_string(dict, "Name"),
        app_id_name: dict_string(dict, "AppIDName"),
        team_name: dict_string(dict, "TeamName"),
        team_identifiers: dict_string_array(dict, "TeamIdentifier"),
        uuid: dict_string(dict, "UUID"),
        creation_date: dict
            .get("CreationDate")
            .and_then(PlistValue::as_date)
            .map(|d| d.to_xml_format()),
        expiration_date: dict
            .get("ExpirationDate")
            .and_then(PlistValue::as_date)
            .map(|d| d.to_xml_format()),
        provisions_all_devices: dict
            .get("ProvisionsAllDevices")
            .and_then(PlistValue::as_boolean)
            .unwrap_or(false),
        provisioned_devices_count: dict
            .get("ProvisionedDevices")
            .and_then(PlistValue::as_array)
            .map(Vec::len)
            .unwrap_or(0),
        ..MobileProvisionInfo::default()
    };

    if let Some(ent) = dict.get("Entitlements").and_then(PlistValue::as_dictionary) {
        prov.application_identifier = dict_string(ent, "application-identifier");
        prov.get_task_allow = ent.get("get-task-allow").and_then(PlistValue::as_boolean);
        prov.aps_environment = dict_string(ent, "aps-environment");
        for (k, v) in ent {
            prov.entitlements.insert(k.clone(), format_plist_value(v));
        }
    }

    if let Some(certs) = dict
        .get("DeveloperCertificates")
        .and_then(PlistValue::as_array)
    {
        for cert in certs {
            if let Some(der) = cert.as_data() {
                prov.developer_cert_sha256.push(sha256_hex(der));
            }
        }
    }

    Ok(prov)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum IpaEntryRole {
    InfoPlist,
    MobileProvision,
    TopLevelCandidate,
    StreamOnly,
}

struct IpaEntryTask {
    idx: usize,
    name: String,
    compressed_size: u64,
    uncompressed_size: u64,
    crc32: u32,
    category: &'static str,
    role: IpaEntryRole,
}

struct IpaEntryResult {
    name: String,
    compressed_size: u64,
    uncompressed_size: u64,
    crc32: u32,
    category: &'static str,
    role: IpaEntryRole,
    digest: String,
    buffered: Option<Vec<u8>>,
    warning: Option<String>,
}

fn stream_hash_ipa_entry(
    reader: &mut impl Read,
    max_bytes: u64,
    initial_prefix: &[u8],
) -> std::io::Result<String> {
    let mut hasher = blake3::Hasher::new();
    if !initial_prefix.is_empty() {
        hasher.update(initial_prefix);
    }
    let remaining = max_bytes.saturating_sub(initial_prefix.len() as u64);
    let mut limited = reader.take(remaining);
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = limited.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize().to_hex().to_string())
}

fn process_ipa_entry(
    archive: &mut ZipArchive<Cursor<&[u8]>>,
    task: &IpaEntryTask,
) -> BinaryResult<IpaEntryResult> {
    let mut entry = archive.by_index(task.idx).map_err(|e| {
        BinaryError::Archive(format!("failed to read IPA entry #{}: {e}", task.idx))
    })?;

    let mut buffered = None;
    let mut warning = None;

    let digest = match task.role {
        IpaEntryRole::InfoPlist | IpaEntryRole::MobileProvision => {
            if task.uncompressed_size <= MAX_ENTRY_DECOMPRESSED_BYTES {
                let mut buf =
                    Vec::with_capacity(task.uncompressed_size.min(4 * 1024 * 1024) as usize);
                match entry
                    .by_ref()
                    .take(MAX_ENTRY_DECOMPRESSED_BYTES)
                    .read_to_end(&mut buf)
                {
                    Ok(_) => {
                        let d = blake3_hex(&buf);
                        buffered = Some(buf);
                        d
                    }
                    Err(err) => {
                        warning = Some(format!(
                            "failed to decompress IPA entry `{}`: {err}",
                            task.name
                        ));
                        format!("crc32:{:08x}", task.crc32)
                    }
                }
            } else {
                warning = Some(format!(
                    "skipped oversized IPA entry `{}` ({} bytes > limit)",
                    task.name, task.uncompressed_size
                ));
                format!("crc32:{:08x}", task.crc32)
            }
        }
        IpaEntryRole::TopLevelCandidate => {
            if task.uncompressed_size <= MAX_ENTRY_DECOMPRESSED_BYTES {
                // Peek first 4 bytes so non-Mach-O top-level assets (PNG/plist/car) stream-hash in O(1) RAM.
                let mut head = [0u8; 4];
                let mut head_len = 0usize;
                let mut read_err = None;
                while head_len < 4 {
                    match entry.read(&mut head[head_len..]) {
                        Ok(0) => break,
                        Ok(n) => head_len += n,
                        Err(err) => {
                            read_err = Some(err);
                            break;
                        }
                    }
                }
                if let Some(err) = read_err {
                    warning = Some(format!(
                        "failed to decompress IPA entry `{}`: {err}",
                        task.name
                    ));
                    format!("crc32:{:08x}", task.crc32)
                } else if looks_like_macho_magic(&head[..head_len]) {
                    let mut buf =
                        Vec::with_capacity(task.uncompressed_size.min(16 * 1024 * 1024) as usize);
                    buf.extend_from_slice(&head[..head_len]);
                    let rem_cap = MAX_ENTRY_DECOMPRESSED_BYTES.saturating_sub(head_len as u64);
                    match entry.by_ref().take(rem_cap).read_to_end(&mut buf) {
                        Ok(_) => {
                            let d = blake3_hex(&buf);
                            buffered = Some(buf);
                            d
                        }
                        Err(err) => {
                            warning = Some(format!(
                                "failed to decompress IPA entry `{}`: {err}",
                                task.name
                            ));
                            format!("crc32:{:08x}", task.crc32)
                        }
                    }
                } else {
                    match stream_hash_ipa_entry(
                        &mut entry,
                        MAX_STREAM_HASH_BYTES,
                        &head[..head_len],
                    ) {
                        Ok(d) => d,
                        Err(err) => {
                            warning = Some(format!(
                                "failed to decompress IPA entry `{}`: {err}",
                                task.name
                            ));
                            format!("crc32:{:08x}", task.crc32)
                        }
                    }
                }
            } else {
                warning = Some(format!(
                    "skipped oversized IPA entry `{}` ({} bytes > limit)",
                    task.name, task.uncompressed_size
                ));
                format!("crc32:{:08x}", task.crc32)
            }
        }
        IpaEntryRole::StreamOnly => {
            if task.uncompressed_size <= MAX_STREAM_HASH_BYTES {
                match stream_hash_ipa_entry(&mut entry, MAX_STREAM_HASH_BYTES, &[]) {
                    Ok(d) => d,
                    Err(err) => {
                        warning = Some(format!(
                            "failed to decompress IPA entry `{}`: {err}",
                            task.name
                        ));
                        format!("crc32:{:08x}", task.crc32)
                    }
                }
            } else {
                warning = Some(format!(
                    "skipped oversized IPA entry `{}` ({} bytes > limit)",
                    task.name, task.uncompressed_size
                ));
                format!("crc32:{:08x}", task.crc32)
            }
        }
    };

    Ok(IpaEntryResult {
        name: task.name.clone(),
        compressed_size: task.compressed_size,
        uncompressed_size: task.uncompressed_size,
        crc32: task.crc32,
        category: task.category,
        role: task.role,
        digest,
        buffered,
        warning,
    })
}

/// Analyze an iOS `.ipa` ZIP archive from raw bytes, optionally reusing an already-opened
/// [`ZipArchive`] from format detection.
pub(crate) fn analyze_ipa_zip_with_archive<'a>(
    bytes: &'a [u8],
    existing_archive: Option<ZipArchive<Cursor<&'a [u8]>>>,
    strings_config: &StringsConfig,
) -> BinaryResult<IpaParsedData> {
    let mut archive = match existing_archive {
        Some(a) => a,
        None => ZipArchive::new(Cursor::new(bytes))
            .map_err(|e| BinaryError::Archive(format!("failed to open IPA archive: {e}")))?,
    };

    let mut metadata = IpaMetadata::default();
    let mut frameworks_set = BTreeSet::new();

    // Pass 1: discover `Payload/<App>.app` directory and plan per-entry tasks from central dir.
    let entry_count = archive.len();
    let mut app_bundle_dir: Option<String> = None;
    let mut raw_entries: Vec<(usize, String, u64, u64, u32)> = Vec::with_capacity(entry_count);

    for idx in 0..entry_count {
        let entry = archive
            .by_index_raw(idx)
            .map_err(|e| BinaryError::Archive(format!("failed to read IPA entry #{idx}: {e}")))?;
        let name = crate::jar::decode_zip_entry_name(entry.name_raw());

        if app_bundle_dir.is_none()
            && let Some(dir) = detect_app_bundle_dir(&name)
        {
            app_bundle_dir = Some(dir);
        }

        if entry.is_dir() || name.ends_with('/') {
            continue;
        }
        raw_entries.push((
            idx,
            name,
            entry.compressed_size(),
            entry.size(),
            entry.crc32(),
        ));
    }

    let expected_info = app_bundle_dir
        .as_ref()
        .map(|b| format!("{b}/Info.plist"));
    let expected_prov = app_bundle_dir
        .as_ref()
        .map(|b| format!("{b}/embedded.mobileprovision"));
    let bundle_prefix = app_bundle_dir.as_ref().map(|b| format!("{b}/"));

    let mut tasks = Vec::with_capacity(raw_entries.len());
    for (idx, name, compressed_size, uncompressed_size, crc32) in raw_entries {
        let mut role = IpaEntryRole::StreamOnly;
        if let Some(ref prefix) = bundle_prefix
            && let Some(rel) = name.strip_prefix(prefix)
        {
            if rel.starts_with("_CodeSignature/") {
                metadata.has_code_signature = true;
            }
            if let Some(fw) = extract_framework_name(rel) {
                frameworks_set.insert(fw);
            }
            if expected_info.as_deref() == Some(name.as_str()) {
                role = IpaEntryRole::InfoPlist;
            } else if expected_prov.as_deref() == Some(name.as_str()) {
                role = IpaEntryRole::MobileProvision;
            } else if !rel.contains('/') {
                role = IpaEntryRole::TopLevelCandidate;
            }
        }
        let category = classify_ipa_entry(&name);
        tasks.push(IpaEntryTask {
            idx,
            name,
            compressed_size,
            uncompressed_size,
            crc32,
            category,
            role,
        });
    }

    // Pass 2: stream-hash non-metadata entries and buffer only Info.plist / mobileprovision / Mach-O.
    let results: Vec<IpaEntryResult> = if tasks.len() >= 8 {
        tasks
            .par_iter()
            .map_init(
                || ZipArchive::new(Cursor::new(bytes)),
                |archive_res, task| match archive_res {
                    Ok(local_archive) => process_ipa_entry(local_archive, task),
                    Err(e) => Err(BinaryError::Archive(format!(
                        "failed to open worker IPA archive: {e}"
                    ))),
                },
            )
            .collect::<BinaryResult<Vec<_>>>()?
    } else {
        tasks
            .iter()
            .map(|task| process_ipa_entry(&mut archive, task))
            .collect::<BinaryResult<Vec<_>>>()?
    };

    // Pass 3: collect entries, metadata payloads, and accumulate strings ONCE.
    let mut entries = BTreeMap::new();
    let mut warnings = Vec::new();
    let mut strings_acc = StringsAccumulator::new(strings_config);
    let mut info_plist_bytes: Option<Vec<u8>> = None;
    let mut mobileprovision_bytes: Option<Vec<u8>> = None;
    let mut candidate_binaries: BTreeMap<String, Vec<u8>> = BTreeMap::new();

    for res in results {
        if let Some(w) = res.warning {
            warnings.push(w);
        }
        if let Some(data) = res.buffered {
            match res.role {
                IpaEntryRole::InfoPlist => {
                    let scan_len = data.len().min(MAX_META_STRING_BYTES);
                    strings_acc.push_bytes(&data[..scan_len]);
                    info_plist_bytes = Some(data);
                }
                IpaEntryRole::MobileProvision => {
                    let scan_len = data.len().min(MAX_META_STRING_BYTES);
                    strings_acc.push_bytes(&data[..scan_len]);
                    mobileprovision_bytes = Some(data);
                }
                IpaEntryRole::TopLevelCandidate => {
                    candidate_binaries.insert(res.name.clone(), data);
                }
                IpaEntryRole::StreamOnly => {}
            }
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

    metadata.app_bundle_dir = app_bundle_dir.clone();
    metadata.embedded_frameworks = frameworks_set.into_iter().collect();
    metadata.total_entry_count = entries.len();

    if let Some(ref raw_plist) = info_plist_bytes {
        match parse_info_plist(raw_plist) {
            Ok(parsed) => metadata.info_plist = Some(parsed),
            Err(err) => warnings.push(err.to_string()),
        }
    } else {
        warnings.push("Info.plist not found inside Payload/*.app/".to_string());
    }

    if let Some(ref raw_prov) = mobileprovision_bytes {
        match parse_mobileprovision(raw_prov) {
            Ok(parsed) => metadata.mobile_provision = Some(parsed),
            Err(err) => warnings.push(err.to_string()),
        }
    }

    // Locate the main Mach-O executable using CFBundleExecutable (or fallback to bundle stem / first Mach-O).
    let preferred_path = app_bundle_dir.as_ref().and_then(|bundle| {
        metadata
            .info_plist
            .as_ref()
            .and_then(|p| p.executable_name.as_ref())
            .map(|exe| format!("{bundle}/{exe}"))
    });

    let selected_binary: Option<(String, Vec<u8>)> = preferred_path
        .as_ref()
        .and_then(|p| candidate_binaries.remove_entry(p))
        .or_else(|| {
            // Fallback: match `<App>` from `Payload/<App>.app`
            let stem_path = app_bundle_dir.as_ref().and_then(|bundle| {
                let app_dir = bundle.rsplit('/').next()?;
                let stem = app_dir.strip_suffix(".app")?;
                Some(format!("{bundle}/{stem}"))
            });
            stem_path.and_then(|p| candidate_binaries.remove_entry(&p))
        })
        .or_else(|| candidate_binaries.into_iter().next());

    let mut architectures = Vec::new();
    let mut macho = None;
    let mut sections = Vec::new();
    let mut dependencies = Vec::new();
    let mut imports = Vec::new();
    let mut exports = Vec::new();

    if let Some((bin_path, bin_bytes)) = selected_binary {
        metadata.main_binary_path = Some(bin_path.clone());
        strings_acc.push_bytes(&bin_bytes);
        match analyze_macho_bytes(&bin_bytes) {
            Ok(parsed) => {
                architectures = parsed.architectures;
                macho = Some(parsed.metadata);
                sections = parsed.sections;
                dependencies = parsed.dependencies;
                imports = parsed.imports;
                exports = parsed.exports;
                warnings.extend(parsed.warnings);
            }
            Err(err) => {
                warnings.push(format!(
                    "failed to parse main Mach-O binary `{bin_path}` inside IPA: {err}"
                ));
            }
        }
    }

    Ok(IpaParsedData {
        metadata,
        architectures,
        macho,
        sections,
        dependencies,
        imports,
        exports,
        entries,
        strings: strings_acc.finalize(),
        warnings,
    })
}

/// Compute structural forensic diff between two analyzed `.ipa` packages.
pub fn diff_ipa(left: &IpaMetadata, right: &IpaMetadata) -> IpaDiff {
    let lp = left.info_plist.as_ref();
    let rp = right.info_plist.as_ref();
    let lm = left.mobile_provision.as_ref();
    let rm = right.mobile_provision.as_ref();

    let bundle_id_changed = lp.and_then(|p| p.bundle_identifier.as_deref())
        != rp.and_then(|p| p.bundle_identifier.as_deref());
    let version_changed = (
        lp.and_then(|p| p.short_version.as_deref()),
        lp.and_then(|p| p.bundle_version.as_deref()),
    ) != (
        rp.and_then(|p| p.short_version.as_deref()),
        rp.and_then(|p| p.bundle_version.as_deref()),
    );
    let min_os_changed = lp.and_then(|p| p.minimum_os_version.as_deref())
        != rp.and_then(|p| p.minimum_os_version.as_deref());

    let l_ats_open = lp.is_some_and(|p| p.ats_allows_arbitrary_loads);
    let r_ats_open = rp.is_some_and(|p| p.ats_allows_arbitrary_loads);
    let ats_weakened = !l_ats_open && r_ats_open;

    let l_teams = lm.map(|m| m.team_identifiers.as_slice()).unwrap_or(&[]);
    let r_teams = rm.map(|m| m.team_identifiers.as_slice()).unwrap_or(&[]);
    let team_id_changed = l_teams != r_teams;

    let l_gta = lm.and_then(|m| m.get_task_allow).unwrap_or(false);
    let r_gta = rm.and_then(|m| m.get_task_allow).unwrap_or(false);
    let get_task_allow_enabled = !l_gta && r_gta;

    let empty_map = BTreeMap::new();
    let permission_diffs = diff_string_maps(
        lp.map(|p| &p.privacy_permissions).unwrap_or(&empty_map),
        rp.map(|p| &p.privacy_permissions).unwrap_or(&empty_map),
    );
    let entitlement_diffs = diff_string_maps(
        lm.map(|m| &m.entitlements).unwrap_or(&empty_map),
        rm.map(|m| &m.entitlements).unwrap_or(&empty_map),
    );
    let ats_diffs = diff_string_maps(
        lp.map(|p| &p.ats_settings).unwrap_or(&empty_map),
        rp.map(|p| &p.ats_settings).unwrap_or(&empty_map),
    );

    let l_schemes: BTreeSet<&str> = lp
        .map(|p| p.url_schemes.iter().map(String::as_str).collect())
        .unwrap_or_default();
    let r_schemes: BTreeSet<&str> = rp
        .map(|p| p.url_schemes.iter().map(String::as_str).collect())
        .unwrap_or_default();
    let added_url_schemes = r_schemes
        .difference(&l_schemes)
        .map(|s| (*s).to_string())
        .collect();
    let removed_url_schemes = l_schemes
        .difference(&r_schemes)
        .map(|s| (*s).to_string())
        .collect();

    let l_fw: BTreeSet<&str> = left.embedded_frameworks.iter().map(String::as_str).collect();
    let r_fw: BTreeSet<&str> = right
        .embedded_frameworks
        .iter()
        .map(String::as_str)
        .collect();
    let added_frameworks = r_fw.difference(&l_fw).map(|s| (*s).to_string()).collect();
    let removed_frameworks = l_fw.difference(&r_fw).map(|s| (*s).to_string()).collect();

    let l_dev = lm.map(|m| m.provisioned_devices_count as i64).unwrap_or(0);
    let r_dev = rm.map(|m| m.provisioned_devices_count as i64).unwrap_or(0);

    IpaDiff {
        bundle_id_changed,
        version_changed,
        min_os_changed,
        ats_weakened,
        team_id_changed,
        get_task_allow_enabled,
        permission_diffs,
        entitlement_diffs,
        ats_diffs,
        added_url_schemes,
        removed_url_schemes,
        added_frameworks,
        removed_frameworks,
        provisioned_devices_delta: r_dev - l_dev,
    }
}

fn diff_string_maps(
    left: &BTreeMap<String, String>,
    right: &BTreeMap<String, String>,
) -> Vec<IpaKeyValueDiff> {
    let mut keys = BTreeSet::new();
    keys.extend(left.keys().cloned());
    keys.extend(right.keys().cloned());

    let mut out = Vec::new();
    for key in keys {
        let lv = left.get(&key).cloned();
        let rv = right.get(&key).cloned();
        let status = match (&lv, &rv) {
            (None, Some(_)) => DiffKind::Added,
            (Some(_), None) => DiffKind::Removed,
            (Some(a), Some(b)) if a != b => DiffKind::Modified,
            _ => continue,
        };
        out.push(IpaKeyValueDiff {
            key,
            status,
            left_value: lv,
            right_value: rv,
        });
    }
    out
}

fn detect_app_bundle_dir(path: &str) -> Option<String> {
    let rest = path.strip_prefix("Payload/")?;
    let first = rest.split('/').next()?;
    if first.ends_with(".app") {
        Some(format!("Payload/{first}"))
    } else {
        None
    }
}

fn extract_framework_name(rel_in_app: &str) -> Option<String> {
    let rest = rel_in_app.strip_prefix("Frameworks/")?;
    let top = rest.split('/').next()?;
    if top.ends_with(".framework") || top.ends_with(".dylib") {
        Some(top.to_string())
    } else {
        None
    }
}

fn classify_ipa_entry(name: &str) -> &'static str {
    let lower = name.to_ascii_lowercase();
    if lower.ends_with("/info.plist") {
        "info_plist"
    } else if lower.ends_with("/embedded.mobileprovision") {
        "mobileprovision"
    } else if lower.contains("/_codesignature/") {
        "code_signature"
    } else if lower.contains("/frameworks/") {
        "framework"
    } else if lower.ends_with(".plist") {
        "plist"
    } else if lower.ends_with(".nib")
        || lower.ends_with(".storyboardc")
        || lower.ends_with(".car")
        || lower.ends_with(".png")
    {
        "asset"
    } else {
        "bundle_file"
    }
}

fn looks_like_macho_magic(data: &[u8]) -> bool {
    if data.len() < 4 {
        return false;
    }
    let m = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
    matches!(
        m,
        0xFEED_FACE | 0xCEFA_EDFE | 0xFEED_FACF | 0xCFFA_EDFE | 0xCAFE_BABE | 0xBEBA_FECA
    )
}

fn extract_embedded_xml_plist(bytes: &[u8]) -> Option<&[u8]> {
    let start = find_subslice(bytes, b"<?xml").or_else(|| find_subslice(bytes, b"<plist"))?;
    let end_tag = b"</plist>";
    let rel_end = find_subslice(&bytes[start..], end_tag)?;
    let end = start.checked_add(rel_end)?.checked_add(end_tag.len())?;
    bytes.get(start..end)
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn dict_string(dict: &plist::Dictionary, key: &str) -> Option<String> {
    dict.get(key).and_then(|v| match v {
        PlistValue::String(s) => Some(s.clone()),
        PlistValue::Integer(i) => Some(i.to_string()),
        PlistValue::Boolean(b) => Some(b.to_string()),
        _ => None,
    })
}

fn dict_string_array(dict: &plist::Dictionary, key: &str) -> Vec<String> {
    dict.get(key)
        .and_then(PlistValue::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_string().map(ToString::to_string))
                .collect()
        })
        .unwrap_or_default()
}

fn flatten_plist_dict(prefix: &str, dict: &plist::Dictionary, out: &mut BTreeMap<String, String>) {
    for (k, v) in dict {
        let full = if prefix.is_empty() {
            k.clone()
        } else {
            format!("{prefix}.{k}")
        };
        if let Some(sub) = v.as_dictionary() {
            flatten_plist_dict(&full, sub, out);
        } else {
            out.insert(full, format_plist_value(v));
        }
    }
}

fn format_plist_value(val: &PlistValue) -> String {
    match val {
        PlistValue::String(s) => s.clone(),
        PlistValue::Boolean(b) => b.to_string(),
        PlistValue::Integer(i) => i.to_string(),
        PlistValue::Real(f) => format!("{f}"),
        PlistValue::Date(d) => d.to_xml_format(),
        PlistValue::Data(bytes) => format!("<data {} bytes>", bytes.len()),
        PlistValue::Array(arr) => {
            let parts: Vec<String> = arr.iter().map(format_plist_value).collect();
            format!("[{}]", parts.join(", "))
        }
        PlistValue::Dictionary(d) => {
            let parts: Vec<String> = d
                .iter()
                .map(|(k, v)| format!("{k}={}", format_plist_value(v)))
                .collect();
            format!("{{{}}}", parts.join(", "))
        }
        PlistValue::Uid(u) => format!("uid({})", u.get()),
        _ => "<unknown>".to_string(),
    }
}
