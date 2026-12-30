//! Pure-Rust Multi-DEX (`classes*.dex`) structural parser, Dalvik opcode fingerprint extractor,
//! forensic similarity comparator (String-Pool Jaccard + Opcode Multiset Jaccard), and DEX 035
//! binary builder for tests and interactive demos.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Write as _;
use std::sync::Arc;

use lc_core::DiffKind;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use sha1::Digest as _;

use crate::smali::{
    DexSymbolResolver, SmaliMethodInput, disassemble_method_with, escape_smali_string_into,
    hash_insns_opcodes_and_symbolic, instruction_width_units,
};
use crate::{ApkError, ApkResult};

const ENDIAN_CONSTANT: u32 = 0x1234_5678;
const REVERSE_ENDIAN_CONSTANT: u32 = 0x7856_3412;
const NO_INDEX: u32 = 0xFFFF_FFFF;

/// Parsed header and structural counts of a single `classes*.dex` file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DexFileSummary {
    pub file_name: String,
    pub version: String,
    pub file_size: u32,
    pub checksum: u32,
    pub checksum_valid: bool,
    pub sha1_signature: String,
    pub signature_valid: bool,
    pub string_count: usize,
    pub type_count: usize,
    pub proto_count: usize,
    pub field_count: usize,
    pub method_count: usize,
    pub class_count: usize,
}

/// Structural information about a Dalvik field declared on a class.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DexFieldInfo {
    pub name: String,
    pub field_type: String,
    pub access_flags: u32,
    pub is_static: bool,
}

/// Transparent wrapper whose contents are skipped during serde and ignored in `PartialEq`/`Eq`
/// so internal lazy-disassembly caches never affect JSON round-trip equality.
#[derive(Debug, Clone, Default)]
pub(crate) struct IgnoredInEq<T>(pub(crate) T);

impl<T> PartialEq for IgnoredInEq<T> {
    fn eq(&self, _other: &Self) -> bool {
        true
    }
}

impl<T> Eq for IgnoredInEq<T> {}

/// Compact pointer to a method's `code_item` inside an owning `LazyDexStore` for on-demand
/// Smali disassembly of only the ~1–3% added/removed/modified methods.
#[derive(Debug, Clone, Copy)]
pub(crate) struct LazyMethodCode {
    pub(crate) dex_idx: usize,
    pub(crate) code_off: u32,
    pub(crate) method_idx: u32,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct IndexedFieldId {
    pub(crate) class_idx: u16,
    pub(crate) type_idx: u16,
    pub(crate) name_idx: u32,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct IndexedMethodId {
    pub(crate) class_idx: u16,
    pub(crate) proto_idx: u16,
    pub(crate) name_idx: u32,
}

/// Compact zero-clone DEX reference tables indexing into `strings`/`type_string_idxs`/`proto_raw`
/// by integer IDs instead of duplicating hundreds of thousands of `String`s.
#[derive(Debug, Clone)]
pub(crate) struct IndexedDexTables {
    pub(crate) strings: Vec<String>,
    pub(crate) type_string_idxs: Vec<u32>,
    pub(crate) proto_raw: Vec<String>,
    pub(crate) fields: Vec<IndexedFieldId>,
    pub(crate) methods: Vec<IndexedMethodId>,
}

/// Borrowed view used during `parse_dex_file` before `strings` is moved into `ParsedDexFile`.
struct IndexedDexTablesRef<'a> {
    strings: &'a [String],
    type_string_idxs: &'a [u32],
    proto_raw: &'a [String],
    fields: &'a [IndexedFieldId],
    methods: &'a [IndexedMethodId],
}

impl IndexedDexTablesRef<'_> {
    #[inline]
    fn type_desc(&self, type_idx: usize) -> Option<&str> {
        let s_idx = *self.type_string_idxs.get(type_idx)? as usize;
        self.strings.get(s_idx).map(String::as_str)
    }

    #[inline]
    fn str_at(&self, str_idx: usize) -> Option<&str> {
        self.strings.get(str_idx).map(String::as_str)
    }
}

impl IndexedDexTables {
    #[inline]
    fn as_ref(&self) -> IndexedDexTablesRef<'_> {
        IndexedDexTablesRef {
            strings: &self.strings,
            type_string_idxs: &self.type_string_idxs,
            proto_raw: &self.proto_raw,
            fields: &self.fields,
            methods: &self.methods,
        }
    }
}

impl DexSymbolResolver for IndexedDexTablesRef<'_> {
    fn write_string(&self, out: &mut String, idx: usize) {
        match self.str_at(idx) {
            Some(s) => {
                out.push('"');
                escape_smali_string_into(s, out);
                out.push('"');
            }
            None => {
                let _ = write!(out, "string@{idx} # out-of-bounds");
            }
        }
    }

    fn write_type(&self, out: &mut String, idx: usize) {
        match self.type_desc(idx) {
            Some(t) if !t.is_empty() => out.push_str(t),
            _ => {
                let _ = write!(out, "type@{idx}");
            }
        }
    }

    fn write_proto(&self, out: &mut String, idx: usize) {
        match self.proto_raw.get(idx) {
            Some(p) if !p.is_empty() => out.push_str(p),
            _ => {
                let _ = write!(out, "proto@{idx}");
            }
        }
    }

    fn write_field(&self, out: &mut String, idx: usize) {
        match self.fields.get(idx) {
            Some(f) => {
                match self.type_desc(usize::from(f.class_idx)) {
                    Some(c) if !c.is_empty() => out.push_str(c),
                    _ => {
                        let _ = write!(out, "type@{}", f.class_idx);
                    }
                }
                out.push_str("->");
                if let Some(name) = self.str_at(f.name_idx as usize) {
                    out.push_str(name);
                }
                out.push(':');
                match self.type_desc(usize::from(f.type_idx)) {
                    Some(t) if !t.is_empty() => out.push_str(t),
                    _ => {
                        let _ = write!(out, "type@{}", f.type_idx);
                    }
                }
            }
            None => {
                let _ = write!(out, "field@{idx}");
            }
        }
    }

    fn write_method(&self, out: &mut String, idx: usize) {
        match self.methods.get(idx) {
            Some(m) => {
                match self.type_desc(usize::from(m.class_idx)) {
                    Some(c) if !c.is_empty() => out.push_str(c),
                    _ => {
                        let _ = write!(out, "type@{}", m.class_idx);
                    }
                }
                out.push_str("->");
                if let Some(name) = self.str_at(m.name_idx as usize) {
                    out.push_str(name);
                }
                match self.proto_raw.get(usize::from(m.proto_idx)) {
                    Some(p) if !p.is_empty() => out.push_str(p),
                    _ => out.push_str("()V"),
                }
            }
            None => {
                let _ = write!(out, "method@{idx}");
            }
        }
    }

    fn hash_string(&self, hasher: &mut blake3::Hasher, idx: usize) {
        match self.str_at(idx) {
            Some(s) => {
                hasher.update(&[0x11]);
                hasher.update(s.as_bytes());
                hasher.update(&[0x00]);
            }
            None => {
                hasher.update(&[0x21]);
                hasher.update(&(idx as u64).to_le_bytes());
            }
        }
    }

    fn hash_type(&self, hasher: &mut blake3::Hasher, idx: usize) {
        match self.type_desc(idx) {
            Some(t) if !t.is_empty() => {
                hasher.update(&[0x12]);
                hasher.update(t.as_bytes());
                hasher.update(&[0x00]);
            }
            _ => {
                hasher.update(&[0x22]);
                hasher.update(&(idx as u64).to_le_bytes());
            }
        }
    }

    fn hash_proto(&self, hasher: &mut blake3::Hasher, idx: usize) {
        match self.proto_raw.get(idx) {
            Some(p) if !p.is_empty() => {
                hasher.update(&[0x15]);
                hasher.update(p.as_bytes());
                hasher.update(&[0x00]);
            }
            _ => {
                hasher.update(&[0x25]);
                hasher.update(&(idx as u64).to_le_bytes());
            }
        }
    }

    fn hash_field(&self, hasher: &mut blake3::Hasher, idx: usize) {
        match self.fields.get(idx) {
            Some(f) => {
                hasher.update(&[0x13]);
                match self.type_desc(usize::from(f.class_idx)) {
                    Some(c) if !c.is_empty() => {
                        hasher.update(c.as_bytes());
                    }
                    _ => {
                        hasher.update(&[0xFE]);
                        hasher.update(&f.class_idx.to_le_bytes());
                    }
                }
                hasher.update(&[0x00]);
                if let Some(name) = self.str_at(f.name_idx as usize) {
                    hasher.update(name.as_bytes());
                }
                hasher.update(&[0x00]);
                match self.type_desc(usize::from(f.type_idx)) {
                    Some(t) if !t.is_empty() => {
                        hasher.update(t.as_bytes());
                    }
                    _ => {
                        hasher.update(&[0xFE]);
                        hasher.update(&f.type_idx.to_le_bytes());
                    }
                }
                hasher.update(&[0x00]);
            }
            None => {
                hasher.update(&[0x23]);
                hasher.update(&(idx as u64).to_le_bytes());
            }
        }
    }

    fn hash_method(&self, hasher: &mut blake3::Hasher, idx: usize) {
        match self.methods.get(idx) {
            Some(m) => {
                hasher.update(&[0x14]);
                match self.type_desc(usize::from(m.class_idx)) {
                    Some(c) if !c.is_empty() => {
                        hasher.update(c.as_bytes());
                    }
                    _ => {
                        hasher.update(&[0xFE]);
                        hasher.update(&m.class_idx.to_le_bytes());
                    }
                }
                hasher.update(&[0x00]);
                if let Some(name) = self.str_at(m.name_idx as usize) {
                    hasher.update(name.as_bytes());
                }
                hasher.update(&[0x00]);
                match self.proto_raw.get(usize::from(m.proto_idx)) {
                    Some(p) if !p.is_empty() => {
                        hasher.update(p.as_bytes());
                    }
                    _ => {
                        hasher.update(b"()V");
                    }
                }
                hasher.update(&[0x00]);
            }
            None => {
                hasher.update(&[0x24]);
                hasher.update(&(idx as u64).to_le_bytes());
            }
        }
    }
}

impl DexSymbolResolver for IndexedDexTables {
    fn write_string(&self, out: &mut String, idx: usize) {
        self.as_ref().write_string(out, idx);
    }
    fn write_type(&self, out: &mut String, idx: usize) {
        self.as_ref().write_type(out, idx);
    }
    fn write_proto(&self, out: &mut String, idx: usize) {
        self.as_ref().write_proto(out, idx);
    }
    fn write_field(&self, out: &mut String, idx: usize) {
        self.as_ref().write_field(out, idx);
    }
    fn write_method(&self, out: &mut String, idx: usize) {
        self.as_ref().write_method(out, idx);
    }
    fn hash_string(&self, hasher: &mut blake3::Hasher, idx: usize) {
        self.as_ref().hash_string(hasher, idx);
    }
    fn hash_type(&self, hasher: &mut blake3::Hasher, idx: usize) {
        self.as_ref().hash_type(hasher, idx);
    }
    fn hash_proto(&self, hasher: &mut blake3::Hasher, idx: usize) {
        self.as_ref().hash_proto(hasher, idx);
    }
    fn hash_field(&self, hasher: &mut blake3::Hasher, idx: usize) {
        self.as_ref().hash_field(hasher, idx);
    }
    fn hash_method(&self, hasher: &mut blake3::Hasher, idx: usize) {
        self.as_ref().hash_method(hasher, idx);
    }
}

/// Retained raw DEX bytes & compact indexed tables allowing lazy on-demand Smali disassembly
/// during `diff_dex_summaries` without keeping 100k+ eager Smali strings in memory.
#[derive(Debug, Clone)]
pub(crate) struct LazyDexStore {
    pub(crate) bytes: Arc<Vec<u8>>,
    pub(crate) endian: DexEndian,
    pub(crate) tables: IndexedDexTables,
}

#[derive(Debug, Clone)]
pub(crate) struct LazyDexSeed {
    pub(crate) bytes: Arc<Vec<u8>>,
    pub(crate) endian: DexEndian,
    pub(crate) type_string_idxs: Vec<u32>,
    pub(crate) proto_raw: Vec<String>,
    pub(crate) fields: Vec<IndexedFieldId>,
    pub(crate) methods: Vec<IndexedMethodId>,
    pub(crate) string_hashes: Vec<u64>,
}

/// Structural information and bytecode fingerprints for a Dalvik method.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DexMethodInfo {
    pub name: String,
    /// Human-readable signature, e.g. `(java.lang.String, int) -> boolean`.
    pub signature: String,
    pub access_flags: u32,
    pub is_direct: bool,
    pub registers_size: u16,
    /// Number of 16-bit Dalvik code units (`code_item.insns_size`), `0` for abstract/native.
    pub insns_size: u32,
    /// BLAKE3 hex digest of the raw Dalvik `insns` bytes (exact method modification detection).
    pub bytecode_hash: Option<String>,
    /// BLAKE3 hex digest of the extracted Dalvik instruction opcode stream (obfuscation-resistant).
    pub opcode_hash: Option<String>,
    /// Authentic Smali disassembly of this method's Dalvik bytecode (`None` during initial parse;
    /// lazily materialized for added/removed/modified methods in [`diff_dex_summaries`]).
    #[serde(default)]
    pub smali: Option<String>,
    /// Zero-alloc resolved symbolic bytecode BLAKE3 digest (immune to DEX pool index renumbering).
    #[serde(skip)]
    pub(crate) symbolic_hash: IgnoredInEq<Option<[u8; 32]>>,
    /// Compact offset into owning [`DexSummary`]'s lazy DEX store for on-demand Smali disassembly.
    #[serde(skip)]
    pub(crate) lazy_code: IgnoredInEq<Option<LazyMethodCode>>,
}

impl DexMethodInfo {
    /// Canonical key uniquely identifying a method within its declaring class (`name + signature`).
    pub fn key(&self) -> String {
        format!("{}{}", self.name, self.signature)
    }
}

/// Structural information about a Dalvik class parsed from a DEX `class_def_item`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DexClassInfo {
    pub name: String,
    pub descriptor: String,
    pub superclass: Option<String>,
    pub interfaces: Vec<String>,
    pub source_file: Option<String>,
    pub access_flags: u32,
    pub dex_file: String,
    pub fields: Vec<DexFieldInfo>,
    pub methods: Vec<DexMethodInfo>,
}

/// Aggregated multi-DEX structural summary across all `classes*.dex` files in an APK.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DexSummary {
    pub dex_files: Vec<DexFileSummary>,
    pub dex_count: usize,
    pub total_classes: usize,
    pub total_methods: usize,
    pub total_fields: usize,
    pub total_strings: usize,
    pub classes: BTreeMap<String, DexClassInfo>,
    /// Deterministic bounded sample of interesting strings from DEX string pools for UI inspection.
    pub string_pool_sample: Vec<String>,
    /// Compact 64-bit truncated BLAKE3 hashes of all unique non-empty strings across all DEX files.
    pub unique_string_hashes: BTreeSet<u64>,
    /// Multiset of method opcode BLAKE3 fingerprints (`opcode_hash -> occurrence count`).
    pub opcode_fingerprint_counts: BTreeMap<String, u32>,
    /// Retained DEX bytes & compact indexed tables for lazy Smali disassembly during diffing.
    #[serde(skip)]
    pub(crate) lazy_stores: IgnoredInEq<Vec<Arc<LazyDexStore>>>,
}

/// Method-level modification details within a modified DEX class.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DexMethodModification {
    pub method_key: String,
    pub left_insns_size: u32,
    pub right_insns_size: u32,
    pub bytecode_changed: bool,
    pub opcode_changed: bool,
    pub access_flags_changed: bool,
    /// Disassembled Smali of the method in the left APK (`None` if abstract/native).
    #[serde(default)]
    pub left_smali: Option<String>,
    /// Disassembled Smali of the method in the right APK (`None` if abstract/native).
    #[serde(default)]
    pub right_smali: Option<String>,
}

/// Method-level diff entry carrying left/right Smali disassemblies for added, removed, and
/// modified methods across all DEX classes (consumed by `ApkView` and HTML/Markdown reports).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DexMethodDiff {
    pub class_name: String,
    pub method_key: String,
    pub status: DiffKind,
    pub left_insns_size: Option<u32>,
    pub right_insns_size: Option<u32>,
    pub bytecode_changed: bool,
    pub opcode_changed: bool,
    pub access_flags_changed: bool,
    #[serde(default)]
    pub left_smali: Option<String>,
    #[serde(default)]
    pub right_smali: Option<String>,
}

/// Per-class delta between left and right DEX aggregations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DexClassDiff {
    pub class_name: String,
    pub superclass_changed: bool,
    pub left_superclass: Option<String>,
    pub right_superclass: Option<String>,
    pub added_methods: Vec<String>,
    pub removed_methods: Vec<String>,
    pub modified_methods: Vec<DexMethodModification>,
    pub added_fields: Vec<String>,
    pub removed_fields: Vec<String>,
}

/// Hard upper bound on identical DEX class names retained in [`DexDiff::unchanged_classes`]
/// (exact uncapped total is always kept in [`DexDiff::unchanged_class_count`]).
pub const MAX_UNCHANGED_DEX_CLASSES: usize = 1_000;

/// Forensic DEX comparison summary including structural deltas and repackaging similarity scores.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DexDiff {
    pub left_dex_count: usize,
    pub right_dex_count: usize,
    pub left_class_count: usize,
    pub right_class_count: usize,
    pub left_method_count: usize,
    pub right_method_count: usize,
    pub left_field_count: usize,
    pub right_field_count: usize,
    pub left_string_count: usize,
    pub right_string_count: usize,
    pub added_classes: Vec<String>,
    pub removed_classes: Vec<String>,
    pub modified_classes: Vec<DexClassDiff>,
    /// Bounded identical DEX class names present on both sides (capped at [`MAX_UNCHANGED_DEX_CLASSES`]).
    #[serde(default)]
    pub unchanged_classes: Vec<String>,
    pub unchanged_class_count: usize,
    pub added_methods_total: usize,
    pub removed_methods_total: usize,
    pub modified_methods_total: usize,
    /// Composite forensic DEX similarity in `[0.0, 1.0]`.
    pub dex_similarity: f64,
    /// DEX unique string-pool Jaccard similarity in `[0.0, 1.0]`.
    pub string_similarity: f64,
    /// Obfuscation-resistant Dalvik opcode fingerprint multiset Jaccard similarity in `[0.0, 1.0]`.
    pub opcode_similarity: f64,
    /// Class-name Jaccard similarity in `[0.0, 1.0]`.
    pub class_similarity: f64,
    /// Method-level Smali diffs across all added, removed, and modified classes.
    #[serde(default)]
    pub method_diffs: Vec<DexMethodDiff>,
}

/// Internal parsed result for a single DEX file before multi-DEX aggregation.
#[derive(Debug, Clone)]
pub struct ParsedDexFile {
    pub summary: DexFileSummary,
    pub classes: Vec<DexClassInfo>,
    pub strings: Vec<String>,
    pub(crate) lazy_seed: Option<LazyDexSeed>,
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum DexEndian {
    Little,
    Big,
}

impl DexEndian {
    fn read_u16(self, buf: &[u8], off: usize) -> ApkResult<u16> {
        let s = buf
            .get(off..off + 2)
            .ok_or_else(|| ApkError::InvalidDex(format!("EOF reading u16 at 0x{off:x}")))?;
        Ok(match self {
            Self::Little => u16::from_le_bytes([s[0], s[1]]),
            Self::Big => u16::from_be_bytes([s[0], s[1]]),
        })
    }

    fn read_u32(self, buf: &[u8], off: usize) -> ApkResult<u32> {
        let s = buf
            .get(off..off + 4)
            .ok_or_else(|| ApkError::InvalidDex(format!("EOF reading u32 at 0x{off:x}")))?;
        Ok(match self {
            Self::Little => u32::from_le_bytes([s[0], s[1], s[2], s[3]]),
            Self::Big => u32::from_be_bytes([s[0], s[1], s[2], s[3]]),
        })
    }
}

/// Convert a Dalvik/JVM type descriptor into a human-readable type name.
///
/// Examples:
/// - `Lcom/foo/Bar;` -> `com.foo.Bar`
/// - `[I` -> `int[]`
/// - `[[Ljava/lang/String;` -> `java.lang.String[][]`
/// - `V` -> `void`
pub fn format_dex_descriptor(desc: &str) -> String {
    let bytes = desc.as_bytes();
    let mut dims = 0usize;
    while dims < bytes.len() && bytes[dims] == b'[' {
        dims += 1;
    }
    let rest = &desc[dims..];
    let base = if let Some(inner) = rest.strip_prefix('L').and_then(|s| s.strip_suffix(';')) {
        inner.replace('/', ".")
    } else {
        match rest {
            "V" => "void".to_string(),
            "Z" => "boolean".to_string(),
            "B" => "byte".to_string(),
            "S" => "short".to_string(),
            "C" => "char".to_string(),
            "I" => "int".to_string(),
            "J" => "long".to_string(),
            "F" => "float".to_string(),
            "D" => "double".to_string(),
            other => other.to_string(),
        }
    };
    if dims == 0 {
        base
    } else {
        let mut out = String::with_capacity(base.len() + dims * 2);
        out.push_str(&base);
        for _ in 0..dims {
            out.push_str("[]");
        }
        out
    }
}

/// Parse a single DEX binary (`dex\n035\0` .. `dex\n041\0`).
pub fn parse_dex_file(file_name: impl Into<String>, bytes: &[u8]) -> ApkResult<ParsedDexFile> {
    parse_dex_file_owned(file_name, bytes.to_vec())
}

/// Zero-copy owned-buffer variant of [`parse_dex_file`] used by the APK analyzer so raw DEX bytes
/// can be retained inside `Arc<Vec<u8>>` for lazy Smali disassembly without an extra copy.
pub(crate) fn parse_dex_file_owned(
    file_name: impl Into<String>,
    raw_bytes: Vec<u8>,
) -> ApkResult<ParsedDexFile> {
    let file_name = file_name.into();
    let bytes: &[u8] = &raw_bytes;
    if bytes.len() < 112 {
        return Err(ApkError::InvalidDex(format!(
            "{file_name}: DEX file too short ({} bytes, minimum 112)",
            bytes.len()
        )));
    }
    if &bytes[0..4] != b"dex\n" || bytes[7] != 0 {
        return Err(ApkError::InvalidDex(format!(
            "{file_name}: invalid DEX magic header"
        )));
    }
    let version = std::str::from_utf8(&bytes[4..7])
        .map_err(|_| ApkError::InvalidDex(format!("{file_name}: non-UTF8 DEX version")))?
        .to_string();
    let ver_num: u32 = version.parse().map_err(|_| {
        ApkError::InvalidDex(format!("{file_name}: invalid DEX version '{version}'"))
    })?;
    if !(35..=41).contains(&ver_num) {
        return Err(ApkError::InvalidDex(format!(
            "{file_name}: unsupported DEX version '{version}' (supported: 035..=041)"
        )));
    }

    let raw_endian = u32::from_le_bytes([bytes[40], bytes[41], bytes[42], bytes[43]]);
    let endian = match raw_endian {
        ENDIAN_CONSTANT => DexEndian::Little,
        REVERSE_ENDIAN_CONSTANT => DexEndian::Big,
        other => {
            return Err(ApkError::InvalidDex(format!(
                "{file_name}: unsupported DEX endian_tag 0x{other:08x}"
            )));
        }
    };

    let checksum = endian.read_u32(bytes, 8)?;
    let stored_sha1 = &bytes[12..32];

    // Run chunked Adler32 checksum and SHA-1 signature validation concurrently on large DEX files.
    let (computed_adler, computed_sha1) = if bytes.len() >= 128 * 1024 {
        rayon::join(
            || adler32(&bytes[12..]),
            || sha1::Sha1::digest(&bytes[32..]),
        )
    } else {
        (adler32(&bytes[12..]), sha1::Sha1::digest(&bytes[32..]))
    };
    let checksum_valid = checksum == computed_adler;
    let signature_valid = stored_sha1 == computed_sha1.as_slice();
    let sha1_signature = to_lower_hex(stored_sha1);

    let file_size = endian.read_u32(bytes, 32)?;
    let string_ids_size = endian.read_u32(bytes, 56)? as usize;
    let string_ids_off = endian.read_u32(bytes, 60)? as usize;
    let type_ids_size = endian.read_u32(bytes, 64)? as usize;
    let type_ids_off = endian.read_u32(bytes, 68)? as usize;
    let proto_ids_size = endian.read_u32(bytes, 72)? as usize;
    let proto_ids_off = endian.read_u32(bytes, 76)? as usize;
    let field_ids_size = endian.read_u32(bytes, 80)? as usize;
    let field_ids_off = endian.read_u32(bytes, 84)? as usize;
    let method_ids_size = endian.read_u32(bytes, 88)? as usize;
    let method_ids_off = endian.read_u32(bytes, 92)? as usize;
    let class_defs_size = endian.read_u32(bytes, 96)? as usize;
    let class_defs_off = endian.read_u32(bytes, 100)? as usize;

    // 1. Decode string_ids (MUTF-8 with zero-copy ASCII fast-path)
    let mut strings = Vec::with_capacity(string_ids_size.min(131_072));
    for i in 0..string_ids_size {
        let entry_off = checked_table_off(string_ids_off, i, 4, bytes.len(), "string_ids")?;
        let str_data_off = endian.read_u32(bytes, entry_off)? as usize;
        if str_data_off >= bytes.len() {
            strings.push(String::new());
            continue;
        }
        strings.push(decode_mutf8_string_data(bytes, str_data_off)?);
    }

    // 2. Decode type_ids as u32 string indices (zero String clones!) + formatted pretty cache
    let mut type_string_idxs = Vec::with_capacity(type_ids_size.min(65_536));
    let mut type_pretty = Vec::with_capacity(type_ids_size.min(65_536));
    for i in 0..type_ids_size {
        let entry_off = checked_table_off(type_ids_off, i, 4, bytes.len(), "type_ids")?;
        let desc_idx = endian.read_u32(bytes, entry_off)?;
        type_string_idxs.push(desc_idx);
        let desc = strings
            .get(desc_idx as usize)
            .map(String::as_str)
            .unwrap_or("");
        type_pretty.push(format_dex_descriptor(desc));
    }

    // 3. Decode proto_ids (pretty human signature and raw Dalvik descriptor, computed once per proto)
    let mut proto_pretty = Vec::with_capacity(proto_ids_size.min(65_536));
    let mut proto_raw = Vec::with_capacity(proto_ids_size.min(65_536));
    for i in 0..proto_ids_size {
        let entry_off = checked_table_off(proto_ids_off, i, 12, bytes.len(), "proto_ids")?;
        let return_type_idx = endian.read_u32(bytes, entry_off + 4)? as usize;
        let params_off = endian.read_u32(bytes, entry_off + 8)? as usize;
        let raw_return_type = type_string_idxs
            .get(return_type_idx)
            .and_then(|&si| strings.get(si as usize))
            .map(String::as_str)
            .unwrap_or("V");
        let pretty_return = type_pretty
            .get(return_type_idx)
            .map(String::as_str)
            .unwrap_or("void");

        let mut pretty_sig = String::with_capacity(32);
        let mut raw_sig = String::with_capacity(32);
        pretty_sig.push('(');
        raw_sig.push('(');
        if params_off != 0 && params_off + 4 <= bytes.len() {
            let count = endian.read_u32(bytes, params_off)? as usize;
            for k in 0..count {
                let Some(pos) = params_off
                    .checked_add(4)
                    .and_then(|base| base.checked_add(k * 2))
                else {
                    break;
                };
                if pos + 2 > bytes.len() {
                    break;
                }
                let t_idx = endian.read_u16(bytes, pos)? as usize;
                if let Some(&s_idx) = type_string_idxs.get(t_idx)
                    && let Some(raw_d) = strings.get(s_idx as usize)
                {
                    if k > 0 {
                        pretty_sig.push_str(", ");
                    }
                    if let Some(p_d) = type_pretty.get(t_idx) {
                        pretty_sig.push_str(p_d);
                    }
                    raw_sig.push_str(raw_d);
                }
            }
        }
        pretty_sig.push_str(") -> ");
        pretty_sig.push_str(pretty_return);
        raw_sig.push(')');
        raw_sig.push_str(raw_return_type);
        proto_pretty.push(pretty_sig);
        proto_raw.push(raw_sig);
    }

    // 4. Decode field_ids as compact 8-byte index records (zero String cloning!)
    let mut fields = Vec::with_capacity(field_ids_size.min(65_536));
    for i in 0..field_ids_size {
        let entry_off = checked_table_off(field_ids_off, i, 8, bytes.len(), "field_ids")?;
        let class_idx = endian.read_u16(bytes, entry_off)?;
        let type_idx = endian.read_u16(bytes, entry_off + 2)?;
        let name_idx = endian.read_u32(bytes, entry_off + 4)?;
        fields.push(IndexedFieldId {
            class_idx,
            type_idx,
            name_idx,
        });
    }

    // 5. Decode method_ids as compact 8-byte index records (zero String cloning!)
    let mut methods = Vec::with_capacity(method_ids_size.min(131_072));
    for i in 0..method_ids_size {
        let entry_off = checked_table_off(method_ids_off, i, 8, bytes.len(), "method_ids")?;
        let class_idx = endian.read_u16(bytes, entry_off)?;
        let proto_idx = endian.read_u16(bytes, entry_off + 2)?;
        let name_idx = endian.read_u32(bytes, entry_off + 4)?;
        methods.push(IndexedMethodId {
            class_idx,
            proto_idx,
            name_idx,
        });
    }

    let tables_ref = IndexedDexTablesRef {
        strings: &strings,
        type_string_idxs: &type_string_idxs,
        proto_raw: &proto_raw,
        fields: &fields,
        methods: &methods,
    };

    // 6. Decode class_defs + class_data_item + code_item (zero eager Smali, parallel across classes!)
    // Also compute 64-bit unique string hashes concurrently on multi-core CPUs.
    let parse_one_class = |i: usize| -> ApkResult<DexClassInfo> {
        let entry_off = checked_table_off(class_defs_off, i, 32, bytes.len(), "class_defs")?;
        let class_idx = endian.read_u32(bytes, entry_off)? as usize;
        let access_flags = endian.read_u32(bytes, entry_off + 4)?;
        let superclass_idx = endian.read_u32(bytes, entry_off + 8)?;
        let interfaces_off = endian.read_u32(bytes, entry_off + 12)? as usize;
        let source_file_idx = endian.read_u32(bytes, entry_off + 16)?;
        let class_data_off = endian.read_u32(bytes, entry_off + 24)? as usize;

        let descriptor = tables_ref.type_desc(class_idx).unwrap_or("").to_string();
        let name = type_pretty
            .get(class_idx)
            .cloned()
            .unwrap_or_else(|| format_dex_descriptor(&descriptor));
        let superclass = if superclass_idx == NO_INDEX {
            None
        } else {
            type_pretty.get(superclass_idx as usize).cloned()
        };
        let interfaces = if interfaces_off == 0 || interfaces_off + 4 > bytes.len() {
            Vec::new()
        } else {
            let count = endian.read_u32(bytes, interfaces_off)? as usize;
            let mut ifaces = Vec::with_capacity(count.min(4096));
            for k in 0..count {
                let Some(pos) = interfaces_off
                    .checked_add(4)
                    .and_then(|base| base.checked_add(k * 2))
                else {
                    break;
                };
                if pos + 2 > bytes.len() {
                    break;
                }
                let t_idx = endian.read_u16(bytes, pos)? as usize;
                if let Some(p_d) = type_pretty.get(t_idx) {
                    ifaces.push(p_d.clone());
                }
            }
            ifaces
        };
        let source_file = if source_file_idx == NO_INDEX {
            None
        } else {
            strings.get(source_file_idx as usize).cloned()
        };

        let mut class_fields = Vec::new();
        let mut class_methods = Vec::new();

        if class_data_off != 0 && class_data_off < bytes.len() {
            let mut cursor = class_data_off;
            let static_fields_size = read_uleb128(bytes, &mut cursor)? as usize;
            let instance_fields_size = read_uleb128(bytes, &mut cursor)? as usize;
            let direct_methods_size = read_uleb128(bytes, &mut cursor)? as usize;
            let virtual_methods_size = read_uleb128(bytes, &mut cursor)? as usize;

            class_fields.reserve((static_fields_size + instance_fields_size).min(4096));
            class_methods.reserve((direct_methods_size + virtual_methods_size).min(4096));

            let mut field_idx = 0u32;
            for _ in 0..static_fields_size {
                let diff = read_uleb128(bytes, &mut cursor)?;
                let f_flags = read_uleb128(bytes, &mut cursor)?;
                field_idx = field_idx.wrapping_add(diff);
                if let Some(rf) = fields.get(field_idx as usize) {
                    class_fields.push(DexFieldInfo {
                        name: strings
                            .get(rf.name_idx as usize)
                            .cloned()
                            .unwrap_or_default(),
                        field_type: type_pretty
                            .get(usize::from(rf.type_idx))
                            .cloned()
                            .unwrap_or_else(|| "?".to_string()),
                        access_flags: f_flags,
                        is_static: true,
                    });
                }
            }

            field_idx = 0;
            for _ in 0..instance_fields_size {
                let diff = read_uleb128(bytes, &mut cursor)?;
                let f_flags = read_uleb128(bytes, &mut cursor)?;
                field_idx = field_idx.wrapping_add(diff);
                if let Some(rf) = fields.get(field_idx as usize) {
                    class_fields.push(DexFieldInfo {
                        name: strings
                            .get(rf.name_idx as usize)
                            .cloned()
                            .unwrap_or_default(),
                        field_type: type_pretty
                            .get(usize::from(rf.type_idx))
                            .cloned()
                            .unwrap_or_else(|| "?".to_string()),
                        access_flags: f_flags,
                        is_static: false,
                    });
                }
            }

            for (count, is_direct) in [
                (direct_methods_size, true),
                (virtual_methods_size, false),
            ] {
                let mut method_idx = 0u32;
                for _ in 0..count {
                    let diff = read_uleb128(bytes, &mut cursor)?;
                    let m_flags = read_uleb128(bytes, &mut cursor)?;
                    let code_off = read_uleb128(bytes, &mut cursor)?;
                    method_idx = method_idx.wrapping_add(diff);

                    let code_off_usize = code_off as usize;
                    let parsed_code = if code_off_usize != 0 && code_off_usize + 16 <= bytes.len() {
                        Some(parse_code_item_fast(bytes, code_off_usize, endian, &tables_ref)?)
                    } else {
                        None
                    };

                    if let Some(rm) = methods.get(method_idx as usize) {
                        let (
                            registers_size,
                            insns_size,
                            bytecode_hash,
                            opcode_hash,
                            symbolic_hash,
                            lazy_code,
                        ) = match parsed_code {
                            Some(code) => {
                                let lazy = if code.insns_size > 0 {
                                    Some(LazyMethodCode {
                                        dex_idx: 0,
                                        code_off,
                                        method_idx,
                                    })
                                } else {
                                    None
                                };
                                (
                                    code.registers_size,
                                    code.insns_size,
                                    code.bytecode_hash,
                                    code.opcode_hash,
                                    code.symbolic_hash,
                                    lazy,
                                )
                            }
                            None => (0, 0, None, None, None, None),
                        };

                        class_methods.push(DexMethodInfo {
                            name: strings
                                .get(rm.name_idx as usize)
                                .cloned()
                                .unwrap_or_default(),
                            signature: proto_pretty
                                .get(usize::from(rm.proto_idx))
                                .cloned()
                                .unwrap_or_else(|| "() -> void".to_string()),
                            access_flags: m_flags,
                            is_direct,
                            registers_size,
                            insns_size,
                            bytecode_hash,
                            opcode_hash,
                            smali: None,
                            symbolic_hash: IgnoredInEq(symbolic_hash),
                            lazy_code: IgnoredInEq(lazy_code),
                        });
                    }
                }
            }
        }

        Ok(DexClassInfo {
            name,
            descriptor,
            superclass,
            interfaces,
            source_file,
            access_flags,
            dex_file: file_name.clone(),
            fields: class_fields,
            methods: class_methods,
        })
    };

    let compute_string_hashes = || -> Vec<u64> {
        if strings.len() >= 1024 {
            strings
                .par_iter()
                .filter(|s| !s.is_empty())
                .map(|s| hash_string_64(s))
                .collect()
        } else {
            strings
                .iter()
                .filter(|s| !s.is_empty())
                .map(|s| hash_string_64(s))
                .collect()
        }
    };

    let (classes_res, string_hashes) = if class_defs_size >= 64 {
        rayon::join(
            || {
                (0..class_defs_size)
                    .into_par_iter()
                    .map(parse_one_class)
                    .collect::<ApkResult<Vec<_>>>()
            },
            compute_string_hashes,
        )
    } else {
        let mut classes = Vec::with_capacity(class_defs_size);
        for i in 0..class_defs_size {
            classes.push(parse_one_class(i)?);
        }
        (Ok(classes), compute_string_hashes())
    };
    let classes = classes_res?;

    let summary = DexFileSummary {
        file_name,
        version,
        file_size,
        checksum,
        checksum_valid,
        sha1_signature,
        signature_valid,
        string_count: string_ids_size,
        type_count: type_ids_size,
        proto_count: proto_ids_size,
        field_count: field_ids_size,
        method_count: method_ids_size,
        class_count: class_defs_size,
    };

    let lazy_seed = LazyDexSeed {
        bytes: Arc::new(raw_bytes),
        endian,
        type_string_idxs,
        proto_raw,
        fields,
        methods,
        string_hashes,
    };

    Ok(ParsedDexFile {
        summary,
        classes,
        strings,
        lazy_seed: Some(lazy_seed),
    })
}

/// Aggregate multiple parsed DEX files (`classes.dex`, `classes2.dex`, ...) into one [`DexSummary`].
pub fn aggregate_dex_files(parsed_files: Vec<ParsedDexFile>) -> DexSummary {
    let mut summary = DexSummary::default();
    let mut sample_seen = BTreeSet::new();

    for dex in parsed_files {
        summary.total_strings += dex.summary.string_count;
        summary.total_fields += dex.summary.field_count;
        summary.dex_files.push(dex.summary);

        // Collect bounded string sample borrowing `&str` (no move yet so `dex.strings` moves zero-copy into LazyDexStore).
        if summary.string_pool_sample.len() < 256 {
            for s in &dex.strings {
                if summary.string_pool_sample.len() >= 256 {
                    break;
                }
                if s.len() >= 4
                    && s.len() <= 160
                    && !s.starts_with('L')
                    && !s.starts_with('[')
                    && sample_seen.insert(s.clone())
                {
                    summary.string_pool_sample.push(s.clone());
                }
            }
        }

        let store_idx = summary.lazy_stores.0.len();
        if let Some(seed) = dex.lazy_seed {
            for h in seed.string_hashes {
                summary.unique_string_hashes.insert(h);
            }
            let store = Arc::new(LazyDexStore {
                bytes: seed.bytes,
                endian: seed.endian,
                tables: IndexedDexTables {
                    strings: dex.strings,
                    type_string_idxs: seed.type_string_idxs,
                    proto_raw: seed.proto_raw,
                    fields: seed.fields,
                    methods: seed.methods,
                },
            });
            summary.lazy_stores.0.push(store);
        } else {
            for s in &dex.strings {
                if !s.is_empty() {
                    summary.unique_string_hashes.insert(hash_string_64(s));
                }
            }
        }

        for mut cls in dex.classes {
            for m in &mut cls.methods {
                if let Some(ref mut lazy) = m.lazy_code.0 {
                    lazy.dex_idx = store_idx;
                }
                if let Some(ref op_hash) = m.opcode_hash {
                    *summary
                        .opcode_fingerprint_counts
                        .entry(op_hash.clone())
                        .or_insert(0) += 1;
                }
            }
            summary.total_methods += cls.methods.len();
            summary.classes.insert(cls.name.clone(), cls);
        }
    }

    summary.dex_count = summary.dex_files.len();
    summary.total_classes = summary.classes.len();
    summary
}

/// Disassemble a single method's Smali lazily on demand from its owning `LazyDexStore`
/// (or reuse an already-materialized `method.smali` if present, e.g. from JSON deserialization).
fn resolve_method_smali(
    method: &DexMethodInfo,
    stores: &[Arc<LazyDexStore>],
) -> Option<String> {
    if method.smali.is_some() {
        return method.smali.clone();
    }
    let lazy = method.lazy_code.0?;
    let store = stores.get(lazy.dex_idx)?;
    let bytes: &[u8] = &store.bytes;
    let code_off = lazy.code_off as usize;
    if code_off + 16 > bytes.len() {
        return None;
    }
    let registers_size = store.endian.read_u16(bytes, code_off).ok()?;
    let ins_size = store.endian.read_u16(bytes, code_off + 2).ok()?;
    let outs_size = store.endian.read_u16(bytes, code_off + 4).ok()?;
    let insns_size = store.endian.read_u32(bytes, code_off + 12).ok()? as usize;
    if insns_size == 0 {
        return None;
    }
    let insns_start = code_off + 16;
    let insns_end = insns_start.checked_add(insns_size.checked_mul(2)?)?;
    let raw_insns = bytes.get(insns_start..insns_end)?;

    let mut insns = Vec::with_capacity(insns_size);
    for &[b0, b1] in raw_insns.as_chunks::<2>().0 {
        let unit = match store.endian {
            DexEndian::Little => u16::from_le_bytes([b0, b1]),
            DexEndian::Big => u16::from_be_bytes([b0, b1]),
        };
        insns.push(unit);
    }

    let proto_descriptor = store
        .tables
        .methods
        .get(lazy.method_idx as usize)
        .and_then(|rm| store.tables.proto_raw.get(usize::from(rm.proto_idx)))
        .map(String::as_str)
        .unwrap_or("()V");

    Some(disassemble_method_with(
        &SmaliMethodInput {
            name: &method.name,
            proto_descriptor,
            access_flags: method.access_flags,
            registers_size,
            ins_size,
            outs_size,
            insns: &insns,
        },
        &store.tables,
    ))
}

struct LazySmaliJob<'a> {
    method_diff_idx: usize,
    mod_slot: Option<(usize, usize)>,
    left: Option<&'a DexMethodInfo>,
    right: Option<&'a DexMethodInfo>,
}

/// Compare two aggregated [`DexSummary`] trees and compute structural deltas + similarity metrics.
///
/// Uses zero-alloc resolved symbolic bytecode BLAKE3 hashes to detect changed methods without
/// disassembling unchanged methods, then lazily disassembles ONLY the added/removed/modified
/// methods in parallel via `rayon`.
pub fn diff_dex_summaries(left: &DexSummary, right: &DexSummary) -> DexDiff {
    let mut added_classes = Vec::new();
    let mut removed_classes = Vec::new();
    let mut modified_classes = Vec::new();
    let mut unchanged_classes = Vec::new();
    let mut method_diffs = Vec::new();
    let mut smali_jobs: Vec<LazySmaliJob<'_>> = Vec::new();
    let mut unchanged_class_count = 0usize;

    let mut added_methods_total = 0usize;
    let mut removed_methods_total = 0usize;
    let mut modified_methods_total = 0usize;

    let mut all_class_names: BTreeSet<&str> = BTreeSet::new();
    for k in left.classes.keys() {
        all_class_names.insert(k.as_str());
    }
    for k in right.classes.keys() {
        all_class_names.insert(k.as_str());
    }

    for class_name in all_class_names {
        match (left.classes.get(class_name), right.classes.get(class_name)) {
            (None, Some(r_cls)) => {
                added_classes.push(class_name.to_string());
                added_methods_total += r_cls.methods.len();
                let mut r_methods: Vec<(String, &DexMethodInfo)> =
                    r_cls.methods.iter().map(|m| (m.key(), m)).collect();
                r_methods.sort_by(|a, b| a.0.cmp(&b.0));
                for (k, rm) in r_methods {
                    let md_idx = method_diffs.len();
                    method_diffs.push(DexMethodDiff {
                        class_name: class_name.to_string(),
                        method_key: k,
                        status: DiffKind::Added,
                        left_insns_size: None,
                        right_insns_size: Some(rm.insns_size),
                        bytecode_changed: true,
                        opcode_changed: true,
                        access_flags_changed: false,
                        left_smali: None,
                        right_smali: None,
                    });
                    smali_jobs.push(LazySmaliJob {
                        method_diff_idx: md_idx,
                        mod_slot: None,
                        left: None,
                        right: Some(rm),
                    });
                }
            }
            (Some(l_cls), None) => {
                removed_classes.push(class_name.to_string());
                removed_methods_total += l_cls.methods.len();
                let mut l_methods: Vec<(String, &DexMethodInfo)> =
                    l_cls.methods.iter().map(|m| (m.key(), m)).collect();
                l_methods.sort_by(|a, b| a.0.cmp(&b.0));
                for (k, lm) in l_methods {
                    let md_idx = method_diffs.len();
                    method_diffs.push(DexMethodDiff {
                        class_name: class_name.to_string(),
                        method_key: k,
                        status: DiffKind::Removed,
                        left_insns_size: Some(lm.insns_size),
                        right_insns_size: None,
                        bytecode_changed: true,
                        opcode_changed: true,
                        access_flags_changed: false,
                        left_smali: None,
                        right_smali: None,
                    });
                    smali_jobs.push(LazySmaliJob {
                        method_diff_idx: md_idx,
                        mod_slot: None,
                        left: Some(lm),
                        right: None,
                    });
                }
            }
            (Some(l_cls), Some(r_cls)) => {
                let l_methods: BTreeMap<String, &DexMethodInfo> =
                    l_cls.methods.iter().map(|m| (m.key(), m)).collect();
                let r_methods: BTreeMap<String, &DexMethodInfo> =
                    r_cls.methods.iter().map(|m| (m.key(), m)).collect();

                let mut added_m = Vec::new();
                let mut removed_m = Vec::new();
                let mut modified_m = Vec::new();
                let mut pending_mod_jobs: Vec<(usize, usize, &DexMethodInfo, &DexMethodInfo)> =
                    Vec::new();

                for (k, rm) in &r_methods {
                    match l_methods.get(k) {
                        None => {
                            added_m.push(k.clone());
                            let md_idx = method_diffs.len();
                            method_diffs.push(DexMethodDiff {
                                class_name: class_name.to_string(),
                                method_key: k.clone(),
                                status: DiffKind::Added,
                                left_insns_size: None,
                                right_insns_size: Some(rm.insns_size),
                                bytecode_changed: true,
                                opcode_changed: true,
                                access_flags_changed: false,
                                left_smali: None,
                                right_smali: None,
                            });
                            smali_jobs.push(LazySmaliJob {
                                method_diff_idx: md_idx,
                                mod_slot: None,
                                left: None,
                                right: Some(rm),
                            });
                        }
                        Some(lm) => {
                            let bytecode_changed = match (lm.symbolic_hash.0, rm.symbolic_hash.0) {
                                // Fast path: compare resolved symbolic bytecode BLAKE3 digests
                                // (ignores DEX constant-pool index renumbering with zero Smali allocs).
                                (Some(lh), Some(rh)) => {
                                    lh != rh || lm.insns_size != rm.insns_size
                                }
                                (Some(_), None) | (None, Some(_)) => true,
                                (None, None) => match (&lm.smali, &rm.smali) {
                                    (Some(ls), Some(rs)) => {
                                        ls != rs || lm.insns_size != rm.insns_size
                                    }
                                    _ => {
                                        lm.bytecode_hash != rm.bytecode_hash
                                            || lm.insns_size != rm.insns_size
                                            || lm.smali != rm.smali
                                    }
                                },
                            };
                            let opcode_changed = lm.opcode_hash != rm.opcode_hash;
                            let access_flags_changed = lm.access_flags != rm.access_flags;
                            if bytecode_changed || opcode_changed || access_flags_changed {
                                let mm_idx = modified_m.len();
                                modified_m.push(DexMethodModification {
                                    method_key: k.clone(),
                                    left_insns_size: lm.insns_size,
                                    right_insns_size: rm.insns_size,
                                    bytecode_changed,
                                    opcode_changed,
                                    access_flags_changed,
                                    left_smali: None,
                                    right_smali: None,
                                });
                                let md_idx = method_diffs.len();
                                method_diffs.push(DexMethodDiff {
                                    class_name: class_name.to_string(),
                                    method_key: k.clone(),
                                    status: DiffKind::Modified,
                                    left_insns_size: Some(lm.insns_size),
                                    right_insns_size: Some(rm.insns_size),
                                    bytecode_changed,
                                    opcode_changed,
                                    access_flags_changed,
                                    left_smali: None,
                                    right_smali: None,
                                });
                                pending_mod_jobs.push((md_idx, mm_idx, lm, rm));
                            }
                        }
                    }
                }
                for (k, lm) in &l_methods {
                    if !r_methods.contains_key(k) {
                        removed_m.push(k.clone());
                        let md_idx = method_diffs.len();
                        method_diffs.push(DexMethodDiff {
                            class_name: class_name.to_string(),
                            method_key: k.clone(),
                            status: DiffKind::Removed,
                            left_insns_size: Some(lm.insns_size),
                            right_insns_size: None,
                            bytecode_changed: true,
                            opcode_changed: true,
                            access_flags_changed: false,
                            left_smali: None,
                            right_smali: None,
                        });
                        smali_jobs.push(LazySmaliJob {
                            method_diff_idx: md_idx,
                            mod_slot: None,
                            left: Some(lm),
                            right: None,
                        });
                    }
                }

                let l_fields: BTreeSet<String> = l_cls
                    .fields
                    .iter()
                    .map(|f| format!("{}: {}", f.name, f.field_type))
                    .collect();
                let r_fields: BTreeSet<String> = r_cls
                    .fields
                    .iter()
                    .map(|f| format!("{}: {}", f.name, f.field_type))
                    .collect();

                let added_f: Vec<String> = r_fields.difference(&l_fields).cloned().collect();
                let removed_f: Vec<String> = l_fields.difference(&r_fields).cloned().collect();
                let superclass_changed = l_cls.superclass != r_cls.superclass;

                if added_m.is_empty()
                    && removed_m.is_empty()
                    && modified_m.is_empty()
                    && added_f.is_empty()
                    && removed_f.is_empty()
                    && !superclass_changed
                {
                    unchanged_class_count += 1;
                    if unchanged_classes.len() < MAX_UNCHANGED_DEX_CLASSES {
                        unchanged_classes.push(class_name.to_string());
                    }
                } else {
                    added_methods_total += added_m.len();
                    removed_methods_total += removed_m.len();
                    modified_methods_total += modified_m.len();
                    let mc_idx = modified_classes.len();
                    for (md_idx, mm_idx, lm, rm) in pending_mod_jobs {
                        smali_jobs.push(LazySmaliJob {
                            method_diff_idx: md_idx,
                            mod_slot: Some((mc_idx, mm_idx)),
                            left: Some(lm),
                            right: Some(rm),
                        });
                    }
                    modified_classes.push(DexClassDiff {
                        class_name: class_name.to_string(),
                        superclass_changed,
                        left_superclass: l_cls.superclass.clone(),
                        right_superclass: r_cls.superclass.clone(),
                        added_methods: added_m,
                        removed_methods: removed_m,
                        modified_methods: modified_m,
                        added_fields: added_f,
                        removed_fields: removed_f,
                    });
                }
            }
            (None, None) => {}
        }
    }

    // Lazily disassemble ONLY the ~1–3% added/removed/modified methods in parallel via rayon.
    if !smali_jobs.is_empty() {
        let left_stores = &left.lazy_stores.0;
        let right_stores = &right.lazy_stores.0;
        let resolved: Vec<(Option<String>, Option<String>)> = if smali_jobs.len() >= 8 {
            smali_jobs
                .par_iter()
                .map(|job| {
                    let ls = job.left.and_then(|m| resolve_method_smali(m, left_stores));
                    let rs = job.right.and_then(|m| resolve_method_smali(m, right_stores));
                    (ls, rs)
                })
                .collect()
        } else {
            smali_jobs
                .iter()
                .map(|job| {
                    let ls = job.left.and_then(|m| resolve_method_smali(m, left_stores));
                    let rs = job.right.and_then(|m| resolve_method_smali(m, right_stores));
                    (ls, rs)
                })
                .collect()
        };

        for (job, (ls, rs)) in smali_jobs.into_iter().zip(resolved) {
            if let Some((mc_idx, mm_idx)) = job.mod_slot {
                let mm = &mut modified_classes[mc_idx].modified_methods[mm_idx];
                mm.left_smali = ls.clone();
                mm.right_smali = rs.clone();
            }
            let md = &mut method_diffs[job.method_diff_idx];
            md.left_smali = ls;
            md.right_smali = rs;
        }
    }

    let string_similarity = jaccard_u64_sets(&left.unique_string_hashes, &right.unique_string_hashes);
    let opcode_similarity = multiset_jaccard(
        &left.opcode_fingerprint_counts,
        &right.opcode_fingerprint_counts,
    );
    let class_similarity = jaccard_key_sets(&left.classes, &right.classes);

    let has_opcodes =
        !left.opcode_fingerprint_counts.is_empty() || !right.opcode_fingerprint_counts.is_empty();
    let dex_similarity = if has_opcodes {
        0.50 * opcode_similarity + 0.30 * string_similarity + 0.20 * class_similarity
    } else {
        0.60 * string_similarity + 0.40 * class_similarity
    };

    DexDiff {
        left_dex_count: left.dex_count,
        right_dex_count: right.dex_count,
        left_class_count: left.total_classes,
        right_class_count: right.total_classes,
        left_method_count: left.total_methods,
        right_method_count: right.total_methods,
        left_field_count: left.total_fields,
        right_field_count: right.total_fields,
        left_string_count: left.total_strings,
        right_string_count: right.total_strings,
        added_classes,
        removed_classes,
        modified_classes,
        unchanged_classes,
        unchanged_class_count,
        added_methods_total,
        removed_methods_total,
        modified_methods_total,
        dex_similarity,
        string_similarity,
        opcode_similarity,
        class_similarity,
        method_diffs,
    }
}

struct ParsedCodeFast {
    registers_size: u16,
    insns_size: u32,
    bytecode_hash: Option<String>,
    opcode_hash: Option<String>,
    symbolic_hash: Option<[u8; 32]>,
}

fn parse_code_item_fast(
    bytes: &[u8],
    code_off: usize,
    endian: DexEndian,
    tables: &IndexedDexTablesRef<'_>,
) -> ApkResult<ParsedCodeFast> {
    let registers_size = endian.read_u16(bytes, code_off)?;
    let ins_size = endian.read_u16(bytes, code_off + 2)?;
    let insns_size = endian.read_u32(bytes, code_off + 12)?;
    if insns_size == 0 {
        return Ok(ParsedCodeFast {
            registers_size,
            insns_size: 0,
            bytecode_hash: None,
            opcode_hash: None,
            symbolic_hash: None,
        });
    }
    let insns_start = code_off + 16;
    let byte_len = (insns_size as usize)
        .checked_mul(2)
        .ok_or_else(|| ApkError::InvalidDex("code_item insns_size overflow".into()))?;
    let insns_end = insns_start
        .checked_add(byte_len)
        .ok_or_else(|| ApkError::InvalidDex("code_item insns end overflow".into()))?;
    if insns_end > bytes.len() {
        return Err(ApkError::InvalidDex(format!(
            "code_item at 0x{code_off:x} truncated (need {insns_end}, file len {})",
            bytes.len()
        )));
    }
    let raw_insns = &bytes[insns_start..insns_end];
    let bytecode_hash = blake3::hash(raw_insns).to_hex().to_string();
    let little_endian = matches!(endian, DexEndian::Little);
    let (opcode_hash, symbolic_hash) =
        hash_insns_opcodes_and_symbolic(raw_insns, little_endian, registers_size, ins_size, tables);

    Ok(ParsedCodeFast {
        registers_size,
        insns_size,
        bytecode_hash: Some(bytecode_hash),
        opcode_hash: Some(opcode_hash),
        symbolic_hash: Some(symbolic_hash),
    })
}

fn checked_table_off(
    table_off: usize,
    index: usize,
    elem_size: usize,
    file_len: usize,
    table_name: &str,
) -> ApkResult<usize> {
    let off = index
        .checked_mul(elem_size)
        .and_then(|d| table_off.checked_add(d))
        .ok_or_else(|| ApkError::InvalidDex(format!("{table_name} offset overflow")))?;
    let end = off
        .checked_add(elem_size)
        .ok_or_else(|| ApkError::InvalidDex(format!("{table_name} entry end overflow")))?;
    if end > file_len {
        return Err(ApkError::InvalidDex(format!(
            "{table_name}[{index}] exceeds DEX file length ({end} > {file_len})"
        )));
    }
    Ok(off)
}

fn read_uleb128(bytes: &[u8], cursor: &mut usize) -> ApkResult<u32> {
    let mut result = 0u32;
    let mut shift = 0u32;
    for _ in 0..5 {
        let b = *bytes
            .get(*cursor)
            .ok_or_else(|| ApkError::InvalidDex(format!("EOF reading ULEB128 at {}", *cursor)))?;
        *cursor += 1;
        result |= u32::from(b & 0x7F) << shift;
        if (b & 0x80) == 0 {
            return Ok(result);
        }
        shift += 7;
    }
    Err(ApkError::InvalidDex("ULEB128 exceeded 5 bytes".into()))
}

fn decode_mutf8_string_data(bytes: &[u8], start: usize) -> ApkResult<String> {
    let mut pos = start;
    let utf16_len = read_uleb128(bytes, &mut pos)? as usize;

    // Fast path for pure-ASCII DEX strings (~99% of string_ids): zero UTF-16 intermediate Vec.
    let ascii_start = pos;
    let mut scan = pos;
    let mut pure_ascii = true;
    while scan < bytes.len() {
        let b = bytes[scan];
        if b == 0 {
            break;
        }
        if b >= 0x80 {
            pure_ascii = false;
            break;
        }
        scan += 1;
    }
    if pure_ascii {
        return Ok(std::str::from_utf8(&bytes[ascii_start..scan])
            .unwrap_or("")
            .to_owned());
    }

    let mut units = Vec::with_capacity(utf16_len.min(65_536));
    while pos < bytes.len() {
        let a = bytes[pos];
        if a == 0 {
            break;
        }
        pos += 1;
        if a < 0x80 {
            units.push(u16::from(a));
        } else if (a & 0xE0) == 0xC0 {
            if pos >= bytes.len() {
                break;
            }
            let b = bytes[pos];
            pos += 1;
            let code_unit = (u16::from(a & 0x1F) << 6) | u16::from(b & 0x3F);
            units.push(code_unit);
        } else if (a & 0xF0) == 0xE0 {
            if pos + 1 >= bytes.len() {
                break;
            }
            let b = bytes[pos];
            let c = bytes[pos + 1];
            pos += 2;
            let code_unit = (u16::from(a & 0x0F) << 12)
                | (u16::from(b & 0x3F) << 6)
                | u16::from(c & 0x3F);
            units.push(code_unit);
        } else {
            // Defensive replacement for non-MUTF8 byte sequences.
            units.push(0xFFFD);
        }
    }

    Ok(String::from_utf16_lossy(&units))
}

fn adler32(data: &[u8]) -> u32 {
    const MOD_ADLER: u32 = 65_521;
    // Largest n such that 255*n*(n+1)/2 + (n+1)*(MOD_ADLER-1) <= u32::MAX (standard zlib NMAX).
    const NMAX: usize = 5_552;
    let mut a: u32 = 1;
    let mut b: u32 = 0;
    for chunk in data.chunks(NMAX) {
        for &byte in chunk {
            a += u32::from(byte);
            b += a;
        }
        a %= MOD_ADLER;
        b %= MOD_ADLER;
    }
    (b << 16) | a
}

fn to_lower_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn hash_string_64(s: &str) -> u64 {
    let h = blake3::hash(s.as_bytes());
    let b = h.as_bytes();
    u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
}

fn jaccard_u64_sets(a: &BTreeSet<u64>, b: &BTreeSet<u64>) -> f64 {
    if a.is_empty() && b.is_empty() {
        return 1.0;
    }
    let inter = a.intersection(b).count();
    let union = a.len() + b.len() - inter;
    if union == 0 {
        1.0
    } else {
        inter as f64 / union as f64
    }
}

fn jaccard_key_sets<V>(a: &BTreeMap<String, V>, b: &BTreeMap<String, V>) -> f64 {
    if a.is_empty() && b.is_empty() {
        return 1.0;
    }
    let inter = a.keys().filter(|k| b.contains_key(*k)).count();
    let union = a.len() + b.len() - inter;
    if union == 0 {
        1.0
    } else {
        inter as f64 / union as f64
    }
}

fn multiset_jaccard(a: &BTreeMap<String, u32>, b: &BTreeMap<String, u32>) -> f64 {
    if a.is_empty() && b.is_empty() {
        return 1.0;
    }
    let mut inter: u64 = 0;
    let mut union: u64 = 0;
    for (k, &ca) in a {
        let cb = b.get(k).copied().unwrap_or(0);
        inter += u64::from(ca.min(cb));
        union += u64::from(ca.max(cb));
    }
    for (k, &cb) in b {
        if !a.contains_key(k) {
            union += u64::from(cb);
        }
    }
    if union == 0 {
        1.0
    } else {
        inter as f64 / union as f64
    }
}

// ============================================================================
// Pure-Rust Spec-Compliant DEX 035 Binary Builder (for demos & unit tests)
// ============================================================================

/// Field specification for [`build_dex_bytes`].
#[derive(Debug, Clone)]
pub struct DexBuildField {
    pub name: String,
    pub type_descriptor: String,
    pub access_flags: u32,
    pub is_static: bool,
}

/// Method specification for [`build_dex_bytes`].
#[derive(Debug, Clone)]
pub struct DexBuildMethod {
    pub name: String,
    pub return_descriptor: String,
    pub param_descriptors: Vec<String>,
    pub access_flags: u32,
    pub is_direct: bool,
    pub registers_size: u16,
    /// Raw Dalvik 16-bit code units (empty for abstract/native methods).
    pub insns: Vec<u16>,
}

/// Class specification for [`build_dex_bytes`].
#[derive(Debug, Clone)]
pub struct DexBuildClass {
    pub descriptor: String,
    pub superclass_descriptor: Option<String>,
    pub source_file: Option<String>,
    pub access_flags: u32,
    pub fields: Vec<DexBuildField>,
    pub methods: Vec<DexBuildMethod>,
}

/// External strings, types, fields, and methods referenced by Dalvik bytecode in
/// [`build_dex_bytes_with_refs`] (e.g. Android framework or JDK classes not defined in this DEX).
#[derive(Debug, Clone, Default)]
pub struct DexExternalRefs {
    pub extra_strings: Vec<String>,
    pub extra_types: Vec<String>,
    /// External `(class_descriptor, field_name, type_descriptor)` entries.
    pub extra_fields: Vec<(String, String, String)>,
    /// External `(class_descriptor, method_name, return_descriptor, param_descriptors)` entries.
    pub extra_methods: Vec<(String, String, String, Vec<String>)>,
}

/// Deterministic lookup map of sorted DEX `string_ids`, `type_ids`, `proto_ids`, `field_ids`,
/// and `method_ids` indices computed by [`compute_dex_index_map`].
#[derive(Debug, Clone)]
pub struct DexIndexMap {
    strings: Vec<String>,
    string_idx: HashMap<String, u32>,
    types: Vec<String>,
    type_idx: HashMap<String, u32>,
    protos: Vec<(String, String, Vec<String>)>,
    proto_idx: HashMap<(String, Vec<String>), u32>,
    field_list: Vec<(u16, u16, u32)>,
    field_idx_map: HashMap<(u16, u16, u32), u32>,
    method_list: Vec<(u16, u16, u32)>,
    method_idx_map: HashMap<(u16, u16, u32), u32>,
}

impl DexIndexMap {
    /// Look up the 0-based `string_ids` index of a string literal.
    pub fn string(&self, s: &str) -> Option<u32> {
        self.string_idx.get(s).copied()
    }

    /// Look up the 0-based `type_ids` index of a raw Dalvik type descriptor (e.g. `Ljava/lang/String;`).
    pub fn type_id(&self, desc: &str) -> Option<u32> {
        self.type_idx.get(desc).copied()
    }

    /// Look up the 0-based `field_ids` index of `(class_desc, field_name, type_desc)`.
    pub fn field(&self, class_desc: &str, name: &str, type_desc: &str) -> Option<u32> {
        let c = self.type_idx.get(class_desc).copied()? as u16;
        let t = self.type_idx.get(type_desc).copied()? as u16;
        let n = self.string_idx.get(name).copied()?;
        self.field_idx_map.get(&(c, t, n)).copied()
    }

    /// Look up the 0-based `method_ids` index of `(class_desc, method_name, return_desc, param_descs)`.
    pub fn method(
        &self,
        class_desc: &str,
        name: &str,
        return_desc: &str,
        param_descs: &[&str],
    ) -> Option<u32> {
        let c = self.type_idx.get(class_desc).copied()? as u16;
        let params: Vec<String> = param_descs.iter().map(|s| (*s).to_string()).collect();
        let p = self
            .proto_idx
            .get(&(return_desc.to_string(), params))
            .copied()? as u16;
        let n = self.string_idx.get(name).copied()?;
        self.method_idx_map.get(&(c, p, n)).copied()
    }
}

/// Precompute the exact sorted DEX ID tables for `classes` + `refs` so callers can assemble
/// Dalvik bytecode instructions referencing exact `string@`, `type@`, `field@`, and `method@`
/// indices before calling [`build_dex_bytes_with_refs`].
pub fn compute_dex_index_map(classes: &[DexBuildClass], refs: &DexExternalRefs) -> DexIndexMap {
    let mut string_set: BTreeSet<String> = BTreeSet::new();
    let mut type_set: BTreeSet<String> = BTreeSet::new();
    let mut proto_set: BTreeSet<(String, String, Vec<String>)> = BTreeSet::new();

    for s in &refs.extra_strings {
        string_set.insert(s.clone());
    }
    for t in &refs.extra_types {
        string_set.insert(t.clone());
        type_set.insert(t.clone());
    }
    for (cls, name, ty) in &refs.extra_fields {
        string_set.insert(cls.clone());
        type_set.insert(cls.clone());
        string_set.insert(name.clone());
        string_set.insert(ty.clone());
        type_set.insert(ty.clone());
    }
    for (cls, name, ret, params) in &refs.extra_methods {
        string_set.insert(cls.clone());
        type_set.insert(cls.clone());
        string_set.insert(name.clone());
        string_set.insert(ret.clone());
        type_set.insert(ret.clone());
        let mut shorty = String::new();
        shorty.push(descriptor_to_shorty(ret));
        for p in params {
            string_set.insert(p.clone());
            type_set.insert(p.clone());
            shorty.push(descriptor_to_shorty(p));
        }
        string_set.insert(shorty.clone());
        proto_set.insert((shorty, ret.clone(), params.clone()));
    }

    for cls in classes {
        string_set.insert(cls.descriptor.clone());
        type_set.insert(cls.descriptor.clone());
        if let Some(ref sup) = cls.superclass_descriptor {
            string_set.insert(sup.clone());
            type_set.insert(sup.clone());
        }
        if let Some(ref src) = cls.source_file {
            string_set.insert(src.clone());
        }
        for f in &cls.fields {
            string_set.insert(f.name.clone());
            string_set.insert(f.type_descriptor.clone());
            type_set.insert(f.type_descriptor.clone());
        }
        for m in &cls.methods {
            string_set.insert(m.name.clone());
            string_set.insert(m.return_descriptor.clone());
            type_set.insert(m.return_descriptor.clone());
            let mut shorty = String::new();
            shorty.push(descriptor_to_shorty(&m.return_descriptor));
            for p in &m.param_descriptors {
                string_set.insert(p.clone());
                type_set.insert(p.clone());
                shorty.push(descriptor_to_shorty(p));
            }
            string_set.insert(shorty.clone());
            proto_set.insert((shorty, m.return_descriptor.clone(), m.param_descriptors.clone()));
        }
    }

    let strings: Vec<String> = string_set.into_iter().collect();
    let string_idx: HashMap<String, u32> = strings
        .iter()
        .enumerate()
        .map(|(i, s)| (s.clone(), i as u32))
        .collect();

    let types: Vec<String> = type_set.into_iter().collect();
    let type_idx: HashMap<String, u32> = types
        .iter()
        .enumerate()
        .map(|(i, s)| (s.clone(), i as u32))
        .collect();

    let protos: Vec<(String, String, Vec<String>)> = proto_set.into_iter().collect();
    let proto_idx: HashMap<(String, Vec<String>), u32> = protos
        .iter()
        .enumerate()
        .map(|(i, (_, ret, params))| ((ret.clone(), params.clone()), i as u32))
        .collect();

    let mut field_entries: BTreeSet<(u16, u16, u32)> = BTreeSet::new();
    let mut method_entries: BTreeSet<(u16, u16, u32)> = BTreeSet::new();

    for (cls, name, ty) in &refs.extra_fields {
        let c_idx = type_idx.get(cls).copied().unwrap_or(0) as u16;
        let t_idx = type_idx.get(ty).copied().unwrap_or(0) as u16;
        let n_idx = string_idx.get(name).copied().unwrap_or(0);
        field_entries.insert((c_idx, t_idx, n_idx));
    }
    for (cls, name, ret, params) in &refs.extra_methods {
        let c_idx = type_idx.get(cls).copied().unwrap_or(0) as u16;
        let p_idx = proto_idx
            .get(&(ret.clone(), params.clone()))
            .copied()
            .unwrap_or(0) as u16;
        let n_idx = string_idx.get(name).copied().unwrap_or(0);
        method_entries.insert((c_idx, p_idx, n_idx));
    }

    for cls in classes {
        let c_idx = type_idx.get(&cls.descriptor).copied().unwrap_or(0) as u16;
        for f in &cls.fields {
            let t_idx = type_idx.get(&f.type_descriptor).copied().unwrap_or(0) as u16;
            let n_idx = string_idx.get(&f.name).copied().unwrap_or(0);
            field_entries.insert((c_idx, t_idx, n_idx));
        }
        for m in &cls.methods {
            let p_idx = proto_idx
                .get(&(m.return_descriptor.clone(), m.param_descriptors.clone()))
                .copied()
                .unwrap_or(0) as u16;
            let n_idx = string_idx.get(&m.name).copied().unwrap_or(0);
            method_entries.insert((c_idx, p_idx, n_idx));
        }
    }

    let field_list: Vec<(u16, u16, u32)> = field_entries.into_iter().collect();
    let field_idx_map: HashMap<(u16, u16, u32), u32> = field_list
        .iter()
        .enumerate()
        .map(|(i, &k)| (k, i as u32))
        .collect();

    let method_list: Vec<(u16, u16, u32)> = method_entries.into_iter().collect();
    let method_idx_map: HashMap<(u16, u16, u32), u32> = method_list
        .iter()
        .enumerate()
        .map(|(i, &k)| (k, i as u32))
        .collect();

    DexIndexMap {
        strings,
        string_idx,
        types,
        type_idx,
        protos,
        proto_idx,
        field_list,
        field_idx_map,
        method_list,
        method_idx_map,
    }
}

/// Build a 100% spec-compliant `dex\n035\0` binary with valid Adler32 checksum, SHA-1 signature,
/// sorted string/type/proto/field/method tables, `class_defs`, `class_data_item`, and `code_item`s.
pub fn build_dex_bytes(classes: &[DexBuildClass], extra_strings: &[&str]) -> Vec<u8> {
    let refs = DexExternalRefs {
        extra_strings: extra_strings.iter().map(|s| (*s).to_string()).collect(),
        ..DexExternalRefs::default()
    };
    build_dex_bytes_with_refs(classes, &refs)
}

/// Build a spec-compliant `dex\n035\0` binary including external framework/library types, fields,
/// and methods so Dalvik instructions resolve cleanly against real DEX tables.
pub fn build_dex_bytes_with_refs(classes: &[DexBuildClass], refs: &DexExternalRefs) -> Vec<u8> {
    let idx = compute_dex_index_map(classes, refs);
    let strings = &idx.strings;
    let string_idx = &idx.string_idx;
    let types = &idx.types;
    let type_idx = &idx.type_idx;
    let protos = &idx.protos;
    let proto_idx = &idx.proto_idx;
    let field_list = &idx.field_list;
    let field_idx_map = &idx.field_idx_map;
    let method_list = &idx.method_list;
    let method_idx_map = &idx.method_idx_map;

    // Layout fixed header + ID tables first, then append data section.
    let header_size = 112usize;
    let string_ids_off = if strings.is_empty() { 0 } else { header_size };
    let mut cursor = header_size + strings.len() * 4;
    let type_ids_off = if types.is_empty() { 0 } else { cursor };
    cursor += types.len() * 4;
    let proto_ids_off = if protos.is_empty() { 0 } else { cursor };
    cursor += protos.len() * 12;
    let field_ids_off = if field_list.is_empty() { 0 } else { cursor };
    cursor += field_list.len() * 8;
    let method_ids_off = if method_list.is_empty() { 0 } else { cursor };
    cursor += method_list.len() * 8;
    let class_defs_off = if classes.is_empty() { 0 } else { cursor };
    cursor += classes.len() * 32;

    let data_off = cursor;
    let mut data = Vec::new();

    // 1. Write proto parameter type_lists (4-byte aligned)
    let mut proto_param_offs: Vec<u32> = Vec::with_capacity(protos.len());
    for (_, _, params) in protos {
        if params.is_empty() {
            proto_param_offs.push(0);
        } else {
            align4(&mut data);
            proto_param_offs.push((data_off + data.len()) as u32);
            data.extend_from_slice(&(params.len() as u32).to_le_bytes());
            for p in params {
                let t = type_idx.get(p).copied().unwrap_or(0) as u16;
                data.extend_from_slice(&t.to_le_bytes());
            }
        }
    }

    // 2. Write string_data_items
    let mut string_data_offs: Vec<u32> = Vec::with_capacity(strings.len());
    for s in strings {
        string_data_offs.push((data_off + data.len()) as u32);
        let utf16_len = s.encode_utf16().count() as u32;
        write_uleb128(&mut data, utf16_len);
        encode_mutf8_into(s, &mut data);
        data.push(0);
    }

    // 3. Write code_items & class_data_items for each class
    let mut class_data_offs: Vec<u32> = Vec::with_capacity(classes.len());
    for cls in classes {
        let c_idx = type_idx.get(&cls.descriptor).copied().unwrap_or(0) as u16;
        let mut static_f: Vec<(u32, u32)> = Vec::new();
        let mut inst_f: Vec<(u32, u32)> = Vec::new();
        for f in &cls.fields {
            let t_idx = type_idx.get(&f.type_descriptor).copied().unwrap_or(0) as u16;
            let n_idx = string_idx.get(&f.name).copied().unwrap_or(0);
            let f_id = field_idx_map
                .get(&(c_idx, t_idx, n_idx))
                .copied()
                .unwrap_or(0);
            if f.is_static {
                static_f.push((f_id, f.access_flags));
            } else {
                inst_f.push((f_id, f.access_flags));
            }
        }
        static_f.sort_by_key(|&(id, _)| id);
        inst_f.sort_by_key(|&(id, _)| id);

        let mut direct_m: Vec<(u32, u32, u32)> = Vec::new();
        let mut virtual_m: Vec<(u32, u32, u32)> = Vec::new();
        for m in &cls.methods {
            let p_idx = proto_idx
                .get(&(m.return_descriptor.clone(), m.param_descriptors.clone()))
                .copied()
                .unwrap_or(0) as u16;
            let n_idx = string_idx.get(&m.name).copied().unwrap_or(0);
            let m_id = method_idx_map
                .get(&(c_idx, p_idx, n_idx))
                .copied()
                .unwrap_or(0);

            let code_off = if m.insns.is_empty() {
                0u32
            } else {
                align4(&mut data);
                let off = (data_off + data.len()) as u32;
                let is_static = (m.access_flags & 0x0008) != 0;
                let param_words: u16 = m
                    .param_descriptors
                    .iter()
                    .map(|d| if d == "J" || d == "D" { 2u16 } else { 1u16 })
                    .sum();
                let ins_size = param_words + u16::from(!is_static);
                let outs_size = compute_outs_size(&m.insns);
                data.extend_from_slice(&m.registers_size.max(ins_size).to_le_bytes());
                data.extend_from_slice(&ins_size.to_le_bytes());
                data.extend_from_slice(&outs_size.to_le_bytes());
                data.extend_from_slice(&0u16.to_le_bytes()); // tries_size
                data.extend_from_slice(&0u32.to_le_bytes()); // debug_info_off
                data.extend_from_slice(&(m.insns.len() as u32).to_le_bytes());
                for &unit in &m.insns {
                    data.extend_from_slice(&unit.to_le_bytes());
                }
                off
            };

            if m.is_direct {
                direct_m.push((m_id, m.access_flags, code_off));
            } else {
                virtual_m.push((m_id, m.access_flags, code_off));
            }
        }
        direct_m.sort_by_key(|&(id, _, _)| id);
        virtual_m.sort_by_key(|&(id, _, _)| id);

        if static_f.is_empty()
            && inst_f.is_empty()
            && direct_m.is_empty()
            && virtual_m.is_empty()
        {
            class_data_offs.push(0);
        } else {
            class_data_offs.push((data_off + data.len()) as u32);
            write_uleb128(&mut data, static_f.len() as u32);
            write_uleb128(&mut data, inst_f.len() as u32);
            write_uleb128(&mut data, direct_m.len() as u32);
            write_uleb128(&mut data, virtual_m.len() as u32);

            let mut prev = 0u32;
            for (id, flags) in static_f {
                write_uleb128(&mut data, id - prev);
                write_uleb128(&mut data, flags);
                prev = id;
            }
            prev = 0;
            for (id, flags) in inst_f {
                write_uleb128(&mut data, id - prev);
                write_uleb128(&mut data, flags);
                prev = id;
            }
            for list in [direct_m, virtual_m] {
                let mut m_prev = 0u32;
                for (id, flags, code_off) in list {
                    write_uleb128(&mut data, id - m_prev);
                    write_uleb128(&mut data, flags);
                    write_uleb128(&mut data, code_off);
                    m_prev = id;
                }
            }
        }
    }
    align4(&mut data);

    let file_size = (data_off + data.len()) as u32;
    let data_size = data.len() as u32;

    let mut out = Vec::with_capacity(file_size as usize);
    out.extend_from_slice(b"dex\n035\0");
    out.extend_from_slice(&0u32.to_le_bytes()); // checksum placeholder [8..12]
    out.extend_from_slice(&[0u8; 20]); // SHA-1 placeholder [12..32]
    out.extend_from_slice(&file_size.to_le_bytes());
    out.extend_from_slice(&(header_size as u32).to_le_bytes());
    out.extend_from_slice(&ENDIAN_CONSTANT.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // link_size
    out.extend_from_slice(&0u32.to_le_bytes()); // link_off
    out.extend_from_slice(&0u32.to_le_bytes()); // map_off
    out.extend_from_slice(&(strings.len() as u32).to_le_bytes());
    out.extend_from_slice(&(string_ids_off as u32).to_le_bytes());
    out.extend_from_slice(&(types.len() as u32).to_le_bytes());
    out.extend_from_slice(&(type_ids_off as u32).to_le_bytes());
    out.extend_from_slice(&(protos.len() as u32).to_le_bytes());
    out.extend_from_slice(&(proto_ids_off as u32).to_le_bytes());
    out.extend_from_slice(&(field_list.len() as u32).to_le_bytes());
    out.extend_from_slice(&(field_ids_off as u32).to_le_bytes());
    out.extend_from_slice(&(method_list.len() as u32).to_le_bytes());
    out.extend_from_slice(&(method_ids_off as u32).to_le_bytes());
    out.extend_from_slice(&(classes.len() as u32).to_le_bytes());
    out.extend_from_slice(&(class_defs_off as u32).to_le_bytes());
    out.extend_from_slice(&data_size.to_le_bytes());
    out.extend_from_slice(&(data_off as u32).to_le_bytes());

    // string_ids
    for off in string_data_offs {
        out.extend_from_slice(&off.to_le_bytes());
    }
    // type_ids
    for t in types {
        let idx_val = string_idx.get(t).copied().unwrap_or(0);
        out.extend_from_slice(&idx_val.to_le_bytes());
    }
    // proto_ids
    for (i, (shorty, ret, _)) in protos.iter().enumerate() {
        let s_idx = string_idx.get(shorty).copied().unwrap_or(0);
        let r_idx = type_idx.get(ret).copied().unwrap_or(0);
        out.extend_from_slice(&s_idx.to_le_bytes());
        out.extend_from_slice(&r_idx.to_le_bytes());
        out.extend_from_slice(&proto_param_offs[i].to_le_bytes());
    }
    // field_ids
    for &(c, t, n) in field_list {
        out.extend_from_slice(&c.to_le_bytes());
        out.extend_from_slice(&t.to_le_bytes());
        out.extend_from_slice(&n.to_le_bytes());
    }
    // method_ids
    for &(c, p, n) in method_list {
        out.extend_from_slice(&c.to_le_bytes());
        out.extend_from_slice(&p.to_le_bytes());
        out.extend_from_slice(&n.to_le_bytes());
    }
    // class_defs
    for (i, cls) in classes.iter().enumerate() {
        let c_idx = type_idx.get(&cls.descriptor).copied().unwrap_or(0);
        let sup_idx = cls
            .superclass_descriptor
            .as_deref()
            .and_then(|s| type_idx.get(s).copied())
            .unwrap_or(NO_INDEX);
        let src_idx = cls
            .source_file
            .as_deref()
            .and_then(|s| string_idx.get(s).copied())
            .unwrap_or(NO_INDEX);
        out.extend_from_slice(&c_idx.to_le_bytes());
        out.extend_from_slice(&cls.access_flags.to_le_bytes());
        out.extend_from_slice(&sup_idx.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes()); // interfaces_off
        out.extend_from_slice(&src_idx.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes()); // annotations_off
        out.extend_from_slice(&class_data_offs[i].to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes()); // static_values_off
    }
    out.extend_from_slice(&data);

    // Patch SHA-1 signature ([12..32]) over [32..]
    let sha1_digest = sha1::Sha1::digest(&out[32..]);
    out[12..32].copy_from_slice(sha1_digest.as_slice());

    // Patch Adler32 checksum ([8..12]) over [12..]
    let cksum = adler32(&out[12..]);
    out[8..12].copy_from_slice(&cksum.to_le_bytes());

    out
}

fn compute_outs_size(insns: &[u16]) -> u16 {
    let mut max_outs = 0u16;
    let mut pc = 0usize;
    while pc < insns.len() {
        let u0 = insns[pc];
        let op = (u0 & 0x00FF) as u8;
        if op == 0x00 {
            match u0 {
                0x0100 if pc + 1 < insns.len() => {
                    let size = usize::from(insns[pc + 1]);
                    pc = pc.saturating_add(4usize.saturating_add(size.saturating_mul(2)).max(1));
                    continue;
                }
                0x0200 if pc + 1 < insns.len() => {
                    let size = usize::from(insns[pc + 1]);
                    pc = pc.saturating_add(2usize.saturating_add(size.saturating_mul(4)).max(1));
                    continue;
                }
                0x0300 if pc + 3 < insns.len() => {
                    let elem_width = usize::from(insns[pc + 1]);
                    let count = usize::from(insns[pc + 2]) | (usize::from(insns[pc + 3]) << 16);
                    let payload_units = elem_width.saturating_mul(count).saturating_add(1) / 2;
                    pc = pc.saturating_add(4usize.saturating_add(payload_units).max(1));
                    continue;
                }
                _ => {}
            }
        }
        match op {
            0x6e..=0x72 | 0xfa | 0xfc => {
                max_outs = max_outs.max((u0 >> 12) & 0x0F);
            }
            0x74..=0x78 | 0xfb | 0xfd => {
                max_outs = max_outs.max((u0 >> 8) & 0xFF);
            }
            _ => {}
        }
        pc += instruction_width_units(op);
    }
    max_outs
}

fn descriptor_to_shorty(desc: &str) -> char {
    match desc.as_bytes().first().copied() {
        Some(b'[') | Some(b'L') => 'L',
        Some(b) => b as char,
        None => 'V',
    }
}

fn write_uleb128(out: &mut Vec<u8>, mut value: u32) {
    loop {
        let mut byte = (value & 0x7F) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if value == 0 {
            break;
        }
    }
}

fn encode_mutf8_into(s: &str, out: &mut Vec<u8>) {
    for unit in s.encode_utf16() {
        if unit != 0 && unit <= 0x007F {
            out.push(unit as u8);
        } else if unit <= 0x07FF {
            out.push(0xC0 | ((unit >> 6) as u8));
            out.push(0x80 | ((unit & 0x3F) as u8));
        } else {
            out.push(0xE0 | ((unit >> 12) as u8));
            out.push(0x80 | (((unit >> 6) & 0x3F) as u8));
            out.push(0x80 | ((unit & 0x3F) as u8));
        }
    }
}

fn align4(buf: &mut Vec<u8>) {
    while !buf.len().is_multiple_of(4) {
        buf.push(0);
    }
}
