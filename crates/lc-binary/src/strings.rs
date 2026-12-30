//! Pure-Rust printable ASCII & UTF-16LE string extraction, forensic IOC classification,
//! and bounded set-diff engine for executable and package forensics.

use std::collections::{BTreeMap, HashMap};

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
        let mut acc = StringsAccumulator::from_summary(std::mem::take(self), config);
        acc.push_bytes(bytes);
        *self = acc.finalize();
    }
}

/// Incremental bounded string & forensic IOC accumulator avoiding repeated $O(N \times 20\text{k})$
/// re-sorting and cloning when scanning multi-entry archives (`.jar`, `.war`, `.ipa`).
#[derive(Debug)]
pub struct StringsAccumulator {
    by_value: HashMap<String, ExtractedString>,
    non_ioc_count: usize,
    min_len: usize,
    max_str_len: usize,
    max_strings: usize,
    non_ioc_cap: usize,
    extract_utf16le: bool,
    truncated: bool,
}

impl StringsAccumulator {
    /// Create a fresh accumulator using `config`.
    pub fn new(config: &StringsConfig) -> Self {
        let min_len = config.min_length.max(1);
        let max_str_len = config.max_string_length.max(min_len);
        let max_strings = config.max_strings.max(1);
        let non_ioc_cap = if max_strings >= 20 {
            max_strings.saturating_sub((max_strings / 10).min(2_000))
        } else {
            max_strings
        };
        Self {
            by_value: HashMap::with_capacity(max_strings.min(4_096)),
            non_ioc_count: 0,
            min_len,
            max_str_len,
            max_strings,
            non_ioc_cap,
            extract_utf16le: config.extract_utf16le,
            truncated: false,
        }
    }

    fn from_summary(summary: StringsSummary, config: &StringsConfig) -> Self {
        let mut acc = Self::new(config);
        acc.truncated = summary.truncated;
        for item in summary.entries {
            if acc.by_value.len() >= acc.max_strings {
                acc.truncated = true;
                break;
            }
            if !acc.by_value.contains_key(&item.value) {
                if item.ioc_kind.is_none() {
                    acc.non_ioc_count += 1;
                }
                acc.by_value.insert(item.value.clone(), item);
            }
        }
        acc
    }

    /// Returns `true` when the hard `max_strings` capacity has been reached.
    #[inline]
    pub fn is_full(&self) -> bool {
        self.by_value.len() >= self.max_strings
    }

    /// Extract printable ASCII and (optionally) UTF-16LE strings from `bytes` into this accumulator,
    /// halting immediately if `max_strings` is reached.
    pub fn push_bytes(&mut self, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        if self.by_value.len() >= self.max_strings {
            self.truncated = true;
            return;
        }

        // 1. Zero-copy slice-based ASCII pass
        let len = bytes.len();
        let mut i = 0usize;
        while i < len {
            if is_printable_ascii(bytes[i]) {
                let start = i;
                i += 1;
                while i < len && is_printable_ascii(bytes[i]) {
                    i += 1;
                }
                let run_len = (i - start).min(self.max_str_len);
                if run_len >= self.min_len {
                    // SAFETY: all bytes in `start..start + run_len` satisfy `0x20..=0x7E` (valid ASCII UTF-8).
                    let run_str = std::str::from_utf8(&bytes[start..start + run_len]).unwrap_or("");
                    if !self.insert_candidate(run_str, StringEncoding::Ascii) {
                        self.truncated = true;
                        if self.by_value.len() >= self.max_strings {
                            return;
                        }
                    }
                }
            } else {
                i += 1;
            }
        }

        // 2. UTF-16LE pass (both even and odd byte alignments)
        if self.extract_utf16le
            && self.by_value.len() < self.max_strings
            && bytes.len() >= self.min_len.saturating_mul(2)
        {
            let mut u16_run = String::with_capacity(self.max_str_len.min(256));
            for parity in 0..=1 {
                u16_run.clear();
                let mut idx = parity;
                while idx + 1 < bytes.len() {
                    let lo = bytes[idx];
                    let hi = bytes[idx + 1];
                    if hi == 0 && is_printable_ascii(lo) {
                        if u16_run.len() < self.max_str_len {
                            u16_run.push(lo as char);
                        }
                    } else {
                        if u16_run.len() >= self.min_len
                            && !self.insert_candidate(&u16_run, StringEncoding::Utf16Le)
                        {
                            self.truncated = true;
                            if self.by_value.len() >= self.max_strings {
                                return;
                            }
                        }
                        u16_run.clear();
                    }
                    idx += 2;
                }
                if u16_run.len() >= self.min_len
                    && !self.insert_candidate(&u16_run, StringEncoding::Utf16Le)
                {
                    self.truncated = true;
                    if self.by_value.len() >= self.max_strings {
                        return;
                    }
                }
            }
        }
    }

    #[inline]
    fn insert_candidate(&mut self, raw: &str, encoding: StringEncoding) -> bool {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return true;
        }
        // Check hard cap FIRST before any map lookup or IOC classification.
        if self.by_value.len() >= self.max_strings {
            return false;
        }
        // Fast reject when non-IOC budget is already full: skip strings that lack any IOC trigger byte.
        let non_ioc_full = self.non_ioc_count >= self.non_ioc_cap;
        if non_ioc_full && !might_be_ioc(trimmed.as_bytes()) {
            return false;
        }
        if self.by_value.contains_key(trimmed) {
            return true;
        }
        let ioc_kind = classify_ioc(trimmed);
        if ioc_kind.is_none() {
            if non_ioc_full {
                return false;
            }
            self.non_ioc_count += 1;
        }
        let owned = trimmed.to_string();
        self.by_value.insert(
            owned.clone(),
            ExtractedString {
                value: owned,
                encoding,
                ioc_kind,
            },
        );
        true
    }

    /// Finalize accumulated strings ONCE into a deterministically sorted [`StringsSummary`].
    pub fn finalize(self) -> StringsSummary {
        let mut entries: Vec<ExtractedString> = self.by_value.into_values().collect();
        entries.sort_unstable_by(|a, b| a.value.cmp(&b.value));

        let mut ascii_count = 0usize;
        let mut utf16le_count = 0usize;
        let mut iocs: BTreeMap<IocKind, Vec<String>> = BTreeMap::new();

        for item in &entries {
            match item.encoding {
                StringEncoding::Ascii => ascii_count += 1,
                StringEncoding::Utf16Le => utf16le_count += 1,
            }
            if let Some(kind) = item.ioc_kind {
                iocs.entry(kind).or_default().push(item.value.clone());
            }
        }

        StringsSummary {
            min_length: self.min_len,
            total_unique: entries.len(),
            ascii_count,
            utf16le_count,
            truncated: self.truncated,
            entries,
            iocs,
        }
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
    let mut acc = StringsAccumulator::new(config);
    acc.push_bytes(bytes);
    acc.finalize()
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
///
/// Zero heap allocations: uses a single-pass byte feature pre-filter and ASCII case-insensitive
/// byte matching instead of allocating `to_ascii_lowercase()`.
pub fn classify_ioc(raw: &str) -> Option<IocKind> {
    let trimmed = raw.trim();
    let bytes = trimmed.as_bytes();
    if bytes.len() < 4 {
        return None;
    }

    let mut has_colon = false;
    let mut has_backslash = false;
    let mut has_dot = false;
    let mut has_slash = false;
    let mut has_digit = false;
    for &b in bytes {
        match b {
            b':' => has_colon = true,
            b'\\' => has_backslash = true,
            b'.' => has_dot = true,
            b'/' => has_slash = true,
            b'0'..=b'9' => has_digit = true,
            _ => {}
        }
    }

    if !(has_colon || has_backslash || has_dot || has_slash) {
        return None;
    }

    // 1. URLs (highest priority so `https://1.2.3.4/a` classifies as URL)
    if has_colon && has_slash && has_url_scheme_bytes(bytes) {
        return Some(IocKind::Url);
    }

    // 2. Windows Registry keys
    if has_backslash && is_registry_key_bytes(bytes) {
        return Some(IocKind::RegistryKey);
    }

    // 3. IPv4 addresses (standalone or host:port / embedded token)
    if has_dot && has_digit && contains_ipv4(trimmed) {
        return Some(IocKind::IpAddress);
    }

    // 4. File paths (Windows drive/UNC/env-var paths or Unix system/sensitive paths)
    if (has_backslash || has_slash) && is_file_path_bytes(bytes) {
        return Some(IocKind::FilePath);
    }

    None
}

#[inline]
fn might_be_ioc(bytes: &[u8]) -> bool {
    bytes.len() >= 4
        && bytes
            .iter()
            .any(|&b| matches!(b, b':' | b'\\' | b'.' | b'/'))
}

#[inline]
fn is_printable_ascii(b: u8) -> bool {
    (0x20..=0x7E).contains(&b)
}

#[inline]
fn starts_with_ascii_ci(haystack: &[u8], lower_prefix: &[u8]) -> bool {
    haystack.len() >= lower_prefix.len()
        && haystack[..lower_prefix.len()].eq_ignore_ascii_case(lower_prefix)
}

#[inline]
fn contains_ascii_ci(haystack: &[u8], lower_needle: &[u8]) -> bool {
    if lower_needle.is_empty() || lower_needle.len() > haystack.len() {
        return false;
    }
    let first_lo = lower_needle[0];
    let first_hi = first_lo.to_ascii_uppercase();
    let end = haystack.len() - lower_needle.len();
    for i in 0..=end {
        let b = haystack[i];
        if (b == first_lo || b == first_hi)
            && haystack[i..i + lower_needle.len()].eq_ignore_ascii_case(lower_needle)
        {
            return true;
        }
    }
    false
}

fn has_url_scheme_bytes(bytes: &[u8]) -> bool {
    const SCHEMES: &[&[u8]] = &[
        b"https", b"http", b"ftp", b"ftps", b"ws", b"wss", b"s3", b"ldap", b"ldaps",
    ];
    if bytes.len() < 6 {
        return false;
    }
    for i in 2..bytes.len().saturating_sub(3) {
        if bytes[i] == b':' && bytes[i + 1] == b'/' && bytes[i + 2] == b'/' {
            if !bytes[i + 3].is_ascii_alphanumeric() {
                continue;
            }
            for &scheme in SCHEMES {
                if i >= scheme.len()
                    && bytes[i - scheme.len()..i].eq_ignore_ascii_case(scheme)
                {
                    return true;
                }
            }
        }
    }
    false
}

fn is_registry_key_bytes(bytes: &[u8]) -> bool {
    const PREFIXES: &[&[u8]] = &[
        b"hkey_local_machine\\",
        b"hkey_current_user\\",
        b"hkey_classes_root\\",
        b"hkey_users\\",
        b"hkey_current_config\\",
        b"hklm\\",
        b"hkcu\\",
        b"hkcr\\",
        b"hku\\",
        b"\\registry\\machine\\",
        b"\\registry\\user\\",
        b"software\\microsoft\\windows\\",
        b"system\\currentcontrolset\\",
    ];
    PREFIXES.iter().any(|p| contains_ascii_ci(bytes, p))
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

fn is_file_path_bytes(b: &[u8]) -> bool {
    // Windows drive paths like `C:\Windows\System32\cmd.exe`
    if b.len() >= 5 && b[0].is_ascii_alphabetic() && b[1] == b':' && (b[2] == b'\\' || b[2] == b'/') {
        return true;
    }
    // Windows UNC / NT device / environment paths
    if b[0] == b'\\'
        && (starts_with_ascii_ci(b, b"\\\\?\\") || starts_with_ascii_ci(b, b"\\\\.\\"))
    {
        return true;
    }
    if b[0] == b'%'
        && (starts_with_ascii_ci(b, b"%appdata%\\")
            || starts_with_ascii_ci(b, b"%localappdata%\\")
            || starts_with_ascii_ci(b, b"%temp%\\")
            || starts_with_ascii_ci(b, b"%systemroot%\\")
            || starts_with_ascii_ci(b, b"%userprofile%\\"))
    {
        return true;
    }
    // Unix / macOS / Android system & sensitive paths
    if b[0] == b'/' && b.len() >= 6 {
        const UNIX_PREFIXES: &[&[u8]] = &[
            b"/etc/",
            b"/bin/",
            b"/sbin/",
            b"/usr/",
            b"/var/",
            b"/tmp/",
            b"/proc/",
            b"/dev/",
            b"/root/",
            b"/home/",
            b"/opt/",
            b"/lib/",
            b"/lib64/",
            b"/system/",
            b"/library/",
            b"/private/",
            b"/data/local/",
            b"/applications/",
        ];
        if UNIX_PREFIXES.iter().any(|p| starts_with_ascii_ci(b, p)) {
            return !b.contains(&b' ');
        }
    }
    false
}
