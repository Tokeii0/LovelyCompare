//! Pure-Rust printable ASCII & UTF-16LE string extraction, forensic IOC classification,
//! and bounded set-diff engine for executable and package forensics.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

/// Configuration controlling printable string extraction bounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct StringsConfig {
    /// Minimum character length for a printable run to be retained (default: `6`).
    pub min_length: usize,
    /// Maximum length retained per individual string (prevents giant binary blobs from dominating output).
    pub max_string_length: usize,
    /// Hard upper bound on unique strings stored per binary artifact (default: `20_000`).
    pub max_strings: usize,
    /// Whether to scan UTF-16LE printable strings in addition to ASCII (default: `true`).
    pub extract_utf16le: bool,
}

impl Default for StringsConfig {
    fn default() -> Self {
        Self {
            min_length: 6,
            max_string_length: 512,
            max_strings: 20_000,
            extract_utf16le: true,
        }
    }
}

/// Text encoding under which an extracted printable string was discovered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StringEncoding {
    Ascii,
    Utf16Le,
}

impl StringEncoding {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ascii => "ASCII",
            Self::Utf16Le => "UTF-16LE",
        }
    }
}

/// High-value forensic Indicator of Compromise (IOC) classification for extracted strings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IocKind {
    Url,
    IpAddress,
    RegistryKey,
    FilePath,
}

impl IocKind {
    pub const ALL: [Self; 4] = [
        Self::Url,
        Self::IpAddress,
        Self::RegistryKey,
        Self::FilePath,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Url => "URL",
            Self::IpAddress => "IP Address",
            Self::RegistryKey => "Registry Key",
            Self::FilePath => "File Path",
        }
    }
}

/// Single deduplicated extracted string with its detected encoding and optional IOC classification.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ExtractedString {
    pub value: String,
    pub encoding: StringEncoding,
    pub ioc_kind: Option<IocKind>,
}

/// Summary of printable strings & forensic IOCs extracted from a single binary artifact.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StringsSummary {
    pub min_length: usize,
    pub total_unique: usize,
    pub ascii_count: usize,
    pub utf16le_count: usize,
    pub truncated: bool,
    pub entries: Vec<ExtractedString>,
    /// Grouped IOC strings keyed by [`IocKind`].
    pub iocs: BTreeMap<IocKind, Vec<String>>,
}

impl StringsSummary {
    /// Total count of classified forensic IOC strings.
    pub fn ioc_count(&self) -> usize {
        self.iocs.values().map(Vec::len).sum()
    }

    /// Merge additional bytes' strings into this summary while preserving bounded capacity.
    pub fn merge_bytes(&mut self, bytes: &[u8], config: &StringsConfig) {
        let extra = extract_strings(bytes, config);
        if extra.entries.is_empty() {
            return;
        }
        let mut by_value: BTreeMap<String, ExtractedString> = self
            .entries
            .drain(..)
            .map(|e| (e.value.clone(), e))
            .collect();
        let cap = config.max_strings.max(1);
        for item in extra.entries {
            if by_value.contains_key(&item.value) {
                continue;
            }
            if by_value.len() >= cap {
                self.truncated = true;
                break;
            }
            by_value.insert(item.value.clone(), item);
        }
        if extra.truncated {
            self.truncated = true;
        }
        *self = finalize_summary(by_value, config.min_length.max(1), self.truncated);
    }
}

/// Hard upper bound on identical strings retained in [`StringsDiff::shared`] /
/// [`StringsDiff::shared_iocs`] to keep forensic reports bounded on large binaries
/// (exact uncapped totals are always reported in [`StringsDiff::shared_count`]).
pub const MAX_SHARED_STRINGS: usize = 1_000;

/// Diff of extracted printable strings and forensic IOCs between left and right artifacts.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct StringsDiff {
    pub left_count: usize,
    pub right_count: usize,
    pub shared_count: usize,
    pub added: Vec<ExtractedString>,
    pub removed: Vec<ExtractedString>,
    /// Bounded identical strings present in both artifacts (IOCs prioritized first,
    /// capped at [`MAX_SHARED_STRINGS`]; exact total is in `shared_count`).
    #[serde(default)]
    pub shared: Vec<ExtractedString>,
    pub added_iocs: Vec<ExtractedString>,
    pub removed_iocs: Vec<ExtractedString>,
    /// Bounded identical forensic IOC strings present in both artifacts
    /// (capped at [`MAX_SHARED_STRINGS`]).
    #[serde(default)]
    pub shared_iocs: Vec<ExtractedString>,
    /// Jaccard similarity (`|A ∩ B| / |A ∪ B|`) in `0.0..=1.0` (`1.0` when both sides have 0 strings).
    pub jaccard_similarity: f64,
}

/// Extract printable ASCII and (optionally) UTF-16LE strings from `bytes` with bounded caps and
/// automatic forensic IOC classification.
pub fn extract_strings(bytes: &[u8], config: &StringsConfig) -> StringsSummary {
    let min_len = config.min_length.max(1);
    let max_str_len = config.max_string_length.max(min_len);
    let max_strings = config.max_strings.max(1);

    let mut by_value: BTreeMap<String, ExtractedString> = BTreeMap::new();
    let mut non_ioc_count = 0usize;
    let non_ioc_cap = if max_strings >= 20 {
        max_strings.saturating_sub((max_strings / 10).min(2_000))
    } else {
        max_strings
    };
    let mut truncated = false;

    // 1. ASCII pass
    let mut run = String::new();
    for &b in bytes {
        if is_printable_ascii(b) {
            if run.len() < max_str_len {
                run.push(b as char);
            }
        } else {
            if run.len() >= min_len
                && !insert_string(
                    &mut by_value,
                    &mut non_ioc_count,
                    &run,
                    StringEncoding::Ascii,
                    max_strings,
                    non_ioc_cap,
                )
            {
                truncated = true;
            }
            run.clear();
        }
    }
    if run.len() >= min_len
        && !insert_string(
            &mut by_value,
            &mut non_ioc_count,
            &run,
            StringEncoding::Ascii,
            max_strings,
            non_ioc_cap,
        )
    {
        truncated = true;
    }

    // 2. UTF-16LE pass (check both even and odd byte alignments)
    if config.extract_utf16le && bytes.len() >= min_len.saturating_mul(2) {
        for parity in 0..=1 {
            let mut u16_run = String::new();
            let mut idx = parity;
            while idx + 1 < bytes.len() {
                let lo = bytes[idx];
                let hi = bytes[idx + 1];
                if hi == 0 && is_printable_ascii(lo) {
                    if u16_run.len() < max_str_len {
                        u16_run.push(lo as char);
                    }
                } else {
                    if u16_run.len() >= min_len
                        && !insert_string(
                            &mut by_value,
                            &mut non_ioc_count,
                            &u16_run,
                            StringEncoding::Utf16Le,
                            max_strings,
                            non_ioc_cap,
                        )
                    {
                        truncated = true;
                    }
                    u16_run.clear();
                }
                idx += 2;
            }
            if u16_run.len() >= min_len
                && !insert_string(
                    &mut by_value,
                    &mut non_ioc_count,
                    &u16_run,
                    StringEncoding::Utf16Le,
                    max_strings,
                    non_ioc_cap,
                )
            {
                truncated = true;
            }
        }
    }

    finalize_summary(by_value, min_len, truncated)
}

/// Compute Added / Removed strings, Added / Removed forensic IOCs, and Jaccard similarity.
pub fn diff_strings(left: &StringsSummary, right: &StringsSummary) -> StringsDiff {
    let left_map: BTreeMap<&str, &ExtractedString> = left
        .entries
        .iter()
        .map(|e| (e.value.as_str(), e))
        .collect();
    let right_map: BTreeMap<&str, &ExtractedString> = right
        .entries
        .iter()
        .map(|e| (e.value.as_str(), e))
        .collect();

    let mut added = Vec::new();
    let mut removed = Vec::new();
    let mut added_iocs = Vec::new();
    let mut removed_iocs = Vec::new();
    let mut shared_iocs = Vec::new();
    let mut shared_non_iocs = Vec::new();
    let mut shared_count = 0usize;

    for (val, entry) in &right_map {
        if left_map.contains_key(val) {
            shared_count += 1;
            if entry.ioc_kind.is_some() {
                if shared_iocs.len() < MAX_SHARED_STRINGS {
                    shared_iocs.push((*entry).clone());
                }
            } else if shared_non_iocs.len() < MAX_SHARED_STRINGS {
                shared_non_iocs.push((*entry).clone());
            }
        } else {
            added.push((*entry).clone());
            if entry.ioc_kind.is_some() {
                added_iocs.push((*entry).clone());
            }
        }
    }

    for (val, entry) in &left_map {
        if !right_map.contains_key(val) {
            removed.push((*entry).clone());
            if entry.ioc_kind.is_some() {
                removed_iocs.push((*entry).clone());
            }
        }
    }

    // Prioritize forensic IOCs at the front of `shared`, then fill up to `MAX_SHARED_STRINGS`.
    let mut shared =
        Vec::with_capacity((shared_iocs.len() + shared_non_iocs.len()).min(MAX_SHARED_STRINGS));
    shared.extend(shared_iocs.iter().cloned());
    let remaining = MAX_SHARED_STRINGS.saturating_sub(shared.len());
    shared.extend(shared_non_iocs.into_iter().take(remaining));

    let union_count = left_map.len() + right_map.len() - shared_count;
    let jaccard_similarity = if union_count == 0 {
        1.0
    } else {
        shared_count as f64 / union_count as f64
    };

    StringsDiff {
        left_count: left_map.len(),
        right_count: right_map.len(),
        shared_count,
        added,
        removed,
        shared,
        added_iocs,
        removed_iocs,
        shared_iocs,
        jaccard_similarity,
    }
}

/// Classify a printable string as a forensic Indicator of Compromise (URL, IPv4, Registry key,
/// or File path), returning `None` for ordinary strings.
pub fn classify_ioc(raw: &str) -> Option<IocKind> {
    let trimmed = raw.trim();
    if trimmed.len() < 4 {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();

    // 1. URLs (highest priority so `https://1.2.3.4/a` classifies as URL)
    if has_url_scheme(&lower) {
        return Some(IocKind::Url);
    }

    // 2. Windows Registry keys
    if is_registry_key(&lower) {
        return Some(IocKind::RegistryKey);
    }

    // 3. IPv4 addresses (standalone or host:port / embedded token)
    if contains_ipv4(trimmed) {
        return Some(IocKind::IpAddress);
    }

    // 4. File paths (Windows drive/UNC/env-var paths or Unix system/sensitive paths)
    if is_file_path(trimmed, &lower) {
        return Some(IocKind::FilePath);
    }

    None
}

fn is_printable_ascii(b: u8) -> bool {
    (0x20..=0x7E).contains(&b)
}

fn insert_string(
    by_value: &mut BTreeMap<String, ExtractedString>,
    non_ioc_count: &mut usize,
    raw: &str,
    encoding: StringEncoding,
    max_strings: usize,
    non_ioc_cap: usize,
) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return true;
    }
    if by_value.contains_key(trimmed) {
        return true;
    }
    let ioc_kind = classify_ioc(trimmed);
    if by_value.len() >= max_strings {
        return false;
    }
    if ioc_kind.is_none() {
        if *non_ioc_count >= non_ioc_cap {
            return false;
        }
        *non_ioc_count += 1;
    }
    by_value.insert(
        trimmed.to_string(),
        ExtractedString {
            value: trimmed.to_string(),
            encoding,
            ioc_kind,
        },
    );
    true
}

fn finalize_summary(
    by_value: BTreeMap<String, ExtractedString>,
    min_length: usize,
    truncated: bool,
) -> StringsSummary {
    let mut ascii_count = 0usize;
    let mut utf16le_count = 0usize;
    let mut iocs_sets: BTreeMap<IocKind, BTreeSet<String>> = BTreeMap::new();
    let mut entries = Vec::with_capacity(by_value.len());

    for (_, item) in by_value {
        match item.encoding {
            StringEncoding::Ascii => ascii_count += 1,
            StringEncoding::Utf16Le => utf16le_count += 1,
        }
        if let Some(kind) = item.ioc_kind {
            iocs_sets.entry(kind).or_default().insert(item.value.clone());
        }
        entries.push(item);
    }

    let iocs: BTreeMap<IocKind, Vec<String>> = iocs_sets
        .into_iter()
        .map(|(k, set)| (k, set.into_iter().collect()))
        .collect();

    StringsSummary {
        min_length,
        total_unique: entries.len(),
        ascii_count,
        utf16le_count,
        truncated,
        entries,
        iocs,
    }
}

fn has_url_scheme(lower: &str) -> bool {
    const SCHEMES: &[&str] = &[
        "https://",
        "http://",
        "ftp://",
        "ftps://",
        "ws://",
        "wss://",
        "s3://",
        "ldap://",
        "ldaps://",
    ];
    for scheme in SCHEMES {
        if let Some(pos) = lower.find(scheme) {
            let after = &lower[pos + scheme.len()..];
            if after.chars().next().is_some_and(|c| c.is_ascii_alphanumeric()) {
                return true;
            }
        }
    }
    false
}

fn is_registry_key(lower: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "hkey_local_machine\\",
        "hkey_current_user\\",
        "hkey_classes_root\\",
        "hkey_users\\",
        "hkey_current_config\\",
        "hklm\\",
        "hkcu\\",
        "hkcr\\",
        "hku\\",
        "\\registry\\machine\\",
        "\\registry\\user\\",
        "software\\microsoft\\windows\\",
        "system\\currentcontrolset\\",
    ];
    PREFIXES.iter().any(|p| lower.contains(p))
}

fn contains_ipv4(s: &str) -> bool {
    let bytes = s.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    while i < len {
        if bytes[i].is_ascii_digit() {
            // Ensure preceding char is not alphanumeric or '.' (avoids version numbers like v1.2.3.4 or 1.2.3.4.5)
            let prev_ok = i == 0
                || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'.');
            if prev_ok
                && let Some(end) = parse_ipv4_at(bytes, i)
            {
                let next_ok = end == len
                    || !(bytes[end].is_ascii_alphanumeric() || bytes[end] == b'.');
                if next_ok {
                    let candidate = &s[i..end];
                    if candidate != "0.0.0.0" {
                        return true;
                    }
                }
                i = end;
                continue;
            }
        }
        i += 1;
    }
    false
}

fn parse_ipv4_at(bytes: &[u8], start: usize) -> Option<usize> {
    let mut pos = start;
    for part in 0..4 {
        let digit_start = pos;
        let mut val: u16 = 0;
        let mut digits = 0usize;
        while pos < bytes.len() && bytes[pos].is_ascii_digit() && digits < 3 {
            val = val * 10 + u16::from(bytes[pos] - b'0');
            pos += 1;
            digits += 1;
        }
        if digits == 0 || val > 255 {
            return None;
        }
        // Reject leading zero octets like `01` unless exact `0`
        if digits > 1 && bytes[digit_start] == b'0' {
            return None;
        }
        if part < 3 {
            if pos >= bytes.len() || bytes[pos] != b'.' {
                return None;
            }
            pos += 1;
        }
    }
    Some(pos)
}

fn is_file_path(raw: &str, lower: &str) -> bool {
    // Windows drive paths like `C:\Windows\System32\cmd.exe`
    let b = raw.as_bytes();
    if b.len() >= 5 && b[0].is_ascii_alphabetic() && b[1] == b':' && (b[2] == b'\\' || b[2] == b'/') {
        return true;
    }
    // Windows UNC / NT device / environment paths
    if lower.starts_with("\\\\?\\")
        || lower.starts_with("\\\\.\\")
        || lower.starts_with("%appdata%\\")
        || lower.starts_with("%localappdata%\\")
        || lower.starts_with("%temp%\\")
        || lower.starts_with("%systemroot%\\")
        || lower.starts_with("%userprofile%\\")
    {
        return true;
    }
    // Unix / macOS / Android system & sensitive paths
    const UNIX_PREFIXES: &[&str] = &[
        "/etc/",
        "/bin/",
        "/sbin/",
        "/usr/",
        "/var/",
        "/tmp/",
        "/proc/",
        "/dev/",
        "/root/",
        "/home/",
        "/opt/",
        "/lib/",
        "/lib64/",
        "/system/",
        "/library/",
        "/private/",
        "/data/local/",
        "/applications/",
    ];
    if UNIX_PREFIXES.iter().any(|p| lower.starts_with(p)) && raw.len() >= 6 {
        return !raw.contains(' ');
    }
    false
}
