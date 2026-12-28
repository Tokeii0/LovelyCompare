//! Structured Tree Diff Engine for JSON, YAML, TOML, and XML.
//!
//! Features:
//! - Unified [`StructuredValue`] AST preserving original source key ordering across all 4 formats
//! - Key-order-insensitive object/map diff with exact counting of ignored key-order-only differences
//! - Array alignment by key field (`id` / `name` / `key`, configurable) or LCS fallback
//! - Explicit **Type Change** flagging (e.g., `"30"` string vs `30` number)
//! - Hierarchical [`StructuredDiffNode`] tree + flattened virtualized rows with dotted paths
//! - Pretty-printed raw text output for Tree ↔ Raw mode toggle

use std::collections::{HashMap, VecDeque};
use std::fmt::Write as _;
use std::path::Path;

use lc_core::{DiffKind, ReportSection};
use serde::de::{self, MapAccess, SeqAccess, Visitor};
use serde::ser::{SerializeMap, SerializeSeq};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::error::{DataError, DataResult};

/// Supported structured document formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StructuredFormat {
    Json,
    Yaml,
    Toml,
    Xml,
}

impl StructuredFormat {
    /// Detect structured format from a file extension (case-insensitive).
    pub fn from_extension(ext: &str) -> Option<Self> {
        match ext.trim_start_matches('.').to_ascii_lowercase().as_str() {
            "json" | "jsonc" => Some(Self::Json),
            "yaml" | "yml" => Some(Self::Yaml),
            "toml" => Some(Self::Toml),
            "xml" | "svg" | "xhtml" | "plist" | "csproj" | "pom" => Some(Self::Xml),
            _ => None,
        }
    }

    /// Detect structured format from a file path's extension.
    pub fn from_path(path: &Path) -> Option<Self> {
        path.extension()
            .and_then(|e| e.to_str())
            .and_then(Self::from_extension)
    }
}

/// Semantic value type category used for explicit Type Change detection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StructuredValueType {
    Null,
    Bool,
    Number,
    String,
    Array,
    Object,
}

impl StructuredValueType {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Null => "null",
            Self::Bool => "boolean",
            Self::Number => "number",
            Self::String => "string",
            Self::Array => "array",
            Self::Object => "object",
        }
    }
}

/// Unified format-agnostic structured value model preserving original object key order.
#[derive(Debug, Clone, PartialEq)]
pub enum StructuredValue {
    Null,
    Bool(bool),
    Integer(i64),
    Float(f64),
    String(String),
    Array(Vec<StructuredValue>),
    Object(Vec<(String, StructuredValue)>),
}

impl StructuredValue {
    /// Return the semantic type category of this value.
    pub const fn value_type(&self) -> StructuredValueType {
        match self {
            Self::Null => StructuredValueType::Null,
            Self::Bool(_) => StructuredValueType::Bool,
            Self::Integer(_) | Self::Float(_) => StructuredValueType::Number,
            Self::String(_) => StructuredValueType::String,
            Self::Array(_) => StructuredValueType::Array,
            Self::Object(_) => StructuredValueType::Object,
        }
    }

    /// Return a compact display preview string suitable for UI tree rows.
    pub fn preview(&self) -> String {
        match self {
            Self::Null => "null".into(),
            Self::Bool(b) => b.to_string(),
            Self::Integer(i) => i.to_string(),
            Self::Float(f) => f.to_string(),
            Self::String(s) => format!("\"{s}\""),
            Self::Array(items) => format!("[{} items]", items.len()),
            Self::Object(entries) => format!("{{{} keys}}", entries.len()),
        }
    }

    /// Extract a scalar string representation if this value is a scalar (used for array key matching).
    pub fn as_scalar_key(&self) -> Option<String> {
        match self {
            Self::String(s) => Some(s.clone()),
            Self::Integer(i) => Some(i.to_string()),
            Self::Float(f) => Some(f.to_string()),
            Self::Bool(b) => Some(b.to_string()),
            _ => None,
        }
    }

    /// Extract numeric value as `f64` if this value is an integer or finite float.
    pub fn as_f64(&self) -> Option<f64> {
        match self {
            Self::Integer(i) => Some(*i as f64),
            Self::Float(f) if f.is_finite() => Some(*f),
            _ => None,
        }
    }

    /// Look up a field inside an `Object` by key name.
    pub fn get_field(&self, key: &str) -> Option<&StructuredValue> {
        match self {
            Self::Object(entries) => entries.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }
}

impl Serialize for StructuredValue {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Null => serializer.serialize_unit(),
            Self::Bool(b) => serializer.serialize_bool(*b),
            Self::Integer(i) => serializer.serialize_i64(*i),
            Self::Float(f) => serializer.serialize_f64(*f),
            Self::String(s) => serializer.serialize_str(s),
            Self::Array(items) => {
                let mut seq = serializer.serialize_seq(Some(items.len()))?;
                for item in items {
                    seq.serialize_element(item)?;
                }
                seq.end()
            }
            Self::Object(entries) => {
                let mut map = serializer.serialize_map(Some(entries.len()))?;
                for (k, v) in entries {
                    map.serialize_entry(k, v)?;
                }
                map.end()
            }
        }
    }
}

/// Helper key type allowing YAML maps with non-string keys (integers, bools, etc.) to deserialize cleanly.
struct AnyKey(String);

impl<'de> Deserialize<'de> for AnyKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct KeyVisitor;

        impl<'de> Visitor<'de> for KeyVisitor {
            type Value = AnyKey;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a scalar map key")
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(AnyKey(v.to_string()))
            }

            fn visit_string<E: de::Error>(self, v: String) -> Result<Self::Value, E> {
                Ok(AnyKey(v))
            }

            fn visit_bool<E: de::Error>(self, v: bool) -> Result<Self::Value, E> {
                Ok(AnyKey(v.to_string()))
            }

            fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
                Ok(AnyKey(v.to_string()))
            }

            fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
                Ok(AnyKey(v.to_string()))
            }

            fn visit_f64<E: de::Error>(self, v: f64) -> Result<Self::Value, E> {
                Ok(AnyKey(v.to_string()))
            }

            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(AnyKey("null".into()))
            }
        }

        deserializer.deserialize_any(KeyVisitor)
    }
}

impl<'de> Deserialize<'de> for StructuredValue {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ValueVisitor;

        impl<'de> Visitor<'de> for ValueVisitor {
            type Value = StructuredValue;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("any JSON, YAML, or TOML value")
            }

            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(StructuredValue::Null)
            }

            fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(StructuredValue::Null)
            }

            fn visit_some<D: Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
                Deserialize::deserialize(d)
            }

            fn visit_bool<E: de::Error>(self, v: bool) -> Result<Self::Value, E> {
                Ok(StructuredValue::Bool(v))
            }

            fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
                Ok(StructuredValue::Integer(v))
            }

            fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
                if let Ok(i) = i64::try_from(v) {
                    Ok(StructuredValue::Integer(i))
                } else {
                    Ok(StructuredValue::Float(v as f64))
                }
            }

            fn visit_f64<E: de::Error>(self, v: f64) -> Result<Self::Value, E> {
                Ok(StructuredValue::Float(v))
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(StructuredValue::String(v.to_string()))
            }

            fn visit_string<E: de::Error>(self, v: String) -> Result<Self::Value, E> {
                Ok(StructuredValue::String(v))
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut items = Vec::with_capacity(seq.size_hint().unwrap_or(0));
                while let Some(elem) = seq.next_element()? {
                    items.push(elem);
                }
                Ok(StructuredValue::Array(items))
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut entries = Vec::with_capacity(map.size_hint().unwrap_or(0));
                while let Some((AnyKey(k), v)) = map.next_entry::<AnyKey, StructuredValue>()? {
                    entries.push((k, v));
                }
                // Unwrap TOML's internal datetime wrapper struct into a clean String value.
                if entries.len() == 1 && entries[0].0 == "$__toml_private_datetime"
                    && let StructuredValue::String(dt) = &entries[0].1
                {
                    return Ok(StructuredValue::String(dt.clone()));
                }
                Ok(StructuredValue::Object(entries))
            }
        }

        deserializer.deserialize_any(ValueVisitor)
    }
}

/// Parse a structured document string of the specified format into [`StructuredValue`].
pub fn parse_structured(input: &str, format: StructuredFormat) -> DataResult<StructuredValue> {
    let trimmed = input.strip_prefix('\u{feff}').unwrap_or(input);
    match format {
        StructuredFormat::Json => Ok(serde_json::from_str(trimmed)?),
        StructuredFormat::Yaml => Ok(serde_yaml_ng::from_str(trimmed)?),
        StructuredFormat::Toml => Ok(toml::from_str(trimmed)?),
        StructuredFormat::Xml => parse_xml_to_structured(trimmed),
    }
}

fn parse_xml_to_structured(input: &str) -> DataResult<StructuredValue> {
    let doc = roxmltree::Document::parse(input)?;
    let root = doc.root_element();
    let root_name = qualified_tag_name(root);
    let root_val = xml_element_to_value(root);
    Ok(StructuredValue::Object(vec![(root_name, root_val)]))
}

fn qualified_tag_name(node: roxmltree::Node<'_, '_>) -> String {
    node.tag_name().name().to_string()
}

fn xml_element_to_value(elem: roxmltree::Node<'_, '_>) -> StructuredValue {
    let mut entries: Vec<(String, StructuredValue)> = Vec::new();

    for attr in elem.attributes() {
        entries.push((
            format!("@{}", attr.name()),
            StructuredValue::String(attr.value().to_string()),
        ));
    }

    let mut child_elements: Vec<(String, StructuredValue)> = Vec::new();
    let mut text_parts: Vec<String> = Vec::new();

    for child in elem.children() {
        if child.is_element() {
            child_elements.push((qualified_tag_name(child), xml_element_to_value(child)));
        } else if child.is_text()
            && let Some(t) = child.text()
        {
            let trimmed = t.trim();
            if !trimmed.is_empty() {
                text_parts.push(trimmed.to_string());
            }
        }
    }

    let combined_text = text_parts.join(" ");

    // Pure scalar text element (or empty element without attributes/children)
    if entries.is_empty() && child_elements.is_empty() {
        return StructuredValue::String(combined_text);
    }

    // Group repeated sibling tag names into Arrays while preserving first-seen order.
    let mut tag_order: Vec<String> = Vec::new();
    let mut grouped: HashMap<String, Vec<StructuredValue>> = HashMap::new();
    for (tag, val) in child_elements {
        if !grouped.contains_key(&tag) {
            tag_order.push(tag.clone());
        }
        grouped.entry(tag).or_default().push(val);
    }

    for tag in tag_order {
        if let Some(mut list) = grouped.remove(&tag) {
            if list.len() == 1 {
                entries.push((tag, list.pop().unwrap_or(StructuredValue::Null)));
            } else {
                entries.push((tag, StructuredValue::Array(list)));
            }
        }
    }

    if !combined_text.is_empty() {
        entries.push(("#text".into(), StructuredValue::String(combined_text)));
    }

    StructuredValue::Object(entries)
}

/// Format a [`StructuredValue`] into pretty-printed text for Tree ↔ Raw mode toggle.
pub fn format_pretty(value: &StructuredValue, format: StructuredFormat) -> DataResult<String> {
    match format {
        StructuredFormat::Json => Ok(serde_json::to_string_pretty(value)?),
        StructuredFormat::Yaml => Ok(serde_yaml_ng::to_string(value)?),
        StructuredFormat::Toml => match toml::to_string_pretty(value) {
            Ok(s) => Ok(s),
            Err(_) => Ok(format_toml_fallback(value)),
        },
        StructuredFormat::Xml => Ok(format_xml_pretty(value)),
    }
}

fn format_toml_fallback(value: &StructuredValue) -> String {
    let mut out = String::new();
    write_toml_table(&mut out, value, &[]);
    out
}

fn write_toml_table(out: &mut String, value: &StructuredValue, prefix: &[String]) {
    if let StructuredValue::Object(entries) = value {
        if !prefix.is_empty() {
            let _ = writeln!(out, "[{}]", prefix.join("."));
        }
        let mut sub_tables: Vec<(&str, &StructuredValue)> = Vec::new();
        for (k, v) in entries {
            match v {
                StructuredValue::Object(_) => sub_tables.push((k.as_str(), v)),
                StructuredValue::Null => {
                    let _ = writeln!(out, "# {k} = null");
                }
                _ => {
                    let _ = writeln!(out, "{k} = {}", format_toml_inline(v));
                }
            }
        }
        for (k, v) in sub_tables {
            if !out.is_empty() && !out.ends_with("\n\n") {
                out.push('\n');
            }
            let mut next_prefix = prefix.to_vec();
            next_prefix.push(k.to_string());
            write_toml_table(out, v, &next_prefix);
        }
    } else {
        let _ = writeln!(out, "value = {}", format_toml_inline(value));
    }
}

fn format_toml_inline(v: &StructuredValue) -> String {
    match v {
        StructuredValue::Null => "\"null\"".into(),
        StructuredValue::Bool(b) => b.to_string(),
        StructuredValue::Integer(i) => i.to_string(),
        StructuredValue::Float(f) => f.to_string(),
        StructuredValue::String(s) => serde_json::to_string(s).unwrap_or_else(|_| format!("\"{s}\"")),
        StructuredValue::Array(items) => {
            let parts: Vec<String> = items.iter().map(format_toml_inline).collect();
            format!("[{}]", parts.join(", "))
        }
        StructuredValue::Object(entries) => {
            let parts: Vec<String> = entries
                .iter()
                .map(|(k, val)| format!("{k} = {}", format_toml_inline(val)))
                .collect();
            format!("{{ {} }}", parts.join(", "))
        }
    }
}

fn format_xml_pretty(value: &StructuredValue) -> String {
    let mut out = String::from("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    match value {
        StructuredValue::Object(entries) if entries.len() == 1 => {
            write_xml_node(&mut out, &entries[0].0, &entries[0].1, 0);
        }
        _ => {
            write_xml_node(&mut out, "root", value, 0);
        }
    }
    out
}

fn write_xml_node(out: &mut String, tag: &str, value: &StructuredValue, indent: usize) {
    let pad = "  ".repeat(indent);
    match value {
        StructuredValue::Null => {
            let _ = writeln!(out, "{pad}<{tag}/>");
        }
        StructuredValue::Bool(b) => {
            let _ = writeln!(out, "{pad}<{tag}>{b}</{tag}>");
        }
        StructuredValue::Integer(i) => {
            let _ = writeln!(out, "{pad}<{tag}>{i}</{tag}>");
        }
        StructuredValue::Float(f) => {
            let _ = writeln!(out, "{pad}<{tag}>{f}</{tag}>");
        }
        StructuredValue::String(s) => {
            if s.is_empty() {
                let _ = writeln!(out, "{pad}<{tag}/>");
            } else {
                let _ = writeln!(out, "{pad}<{tag}>{}</{tag}>", escape_xml_text(s));
            }
        }
        StructuredValue::Array(items) => {
            for item in items {
                write_xml_node(out, tag, item, indent);
            }
        }
        StructuredValue::Object(entries) => {
            let mut attrs = Vec::new();
            let mut children = Vec::new();
            let mut text = None;

            for (k, v) in entries {
                if let Some(attr_name) = k.strip_prefix('@') {
                    attrs.push((attr_name, v.as_scalar_key().unwrap_or_default()));
                } else if k == "#text" {
                    text = v.as_scalar_key();
                } else {
                    children.push((k.as_str(), v));
                }
            }

            let _ = write!(out, "{pad}<{tag}");
            for (ak, av) in &attrs {
                let _ = write!(out, " {ak}=\"{}\"", escape_xml_attr(av));
            }

            if children.is_empty() {
                match text {
                    Some(t) if !t.is_empty() => {
                        let _ = writeln!(out, ">{}</{tag}>", escape_xml_text(&t));
                    }
                    _ => {
                        let _ = writeln!(out, "/>");
                    }
                }
            } else {
                let _ = writeln!(out, ">");
                if let Some(t) = text
                    && !t.is_empty()
                {
                    let _ = writeln!(out, "{}  {}", pad, escape_xml_text(&t));
                }
                for (ck, cv) in children {
                    write_xml_node(out, ck, cv, indent + 1);
                }
                let _ = writeln!(out, "{pad}</{tag}>");
            }
        }
    }
}

fn escape_xml_text(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn escape_xml_attr(s: &str) -> String {
    escape_xml_text(s)
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

/// Options governing structured tree diffing.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct StructuredDiffOptions {
    /// Ignore object/map key ordering differences (while still counting them in `stats.ignored_key_order_diffs`).
    pub ignore_key_order: bool,
    /// Candidate field names used to align arrays of objects by identity (checked in priority order).
    pub array_key_fields: Vec<String>,
    /// Use LCS alignment for arrays when no identity key field applies.
    pub use_array_lcs: bool,
    /// Optional numeric float comparison tolerance.
    pub float_tolerance: Option<f64>,
    /// Ignore case when comparing string values.
    pub ignore_case_strings: bool,
}

impl Default for StructuredDiffOptions {
    fn default() -> Self {
        Self {
            ignore_key_order: true,
            array_key_fields: vec![
                "id".into(),
                "name".into(),
                "key".into(),
                "@id".into(),
                "@name".into(),
                "@key".into(),
            ],
            use_array_lcs: true,
            float_tolerance: None,
            ignore_case_strings: false,
        }
    }
}

/// Diff status of a node in the structured tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StructuredNodeStatus {
    Equal,
    Added,
    Removed,
    Modified,
    /// Value types changed across sides (e.g. `"30"` string vs `30` number).
    TypeChanged,
}

impl StructuredNodeStatus {
    pub const fn to_diff_kind(self) -> DiffKind {
        match self {
            Self::Equal => DiffKind::Unchanged,
            Self::Added => DiffKind::Added,
            Self::Removed => DiffKind::Removed,
            Self::Modified | Self::TypeChanged => DiffKind::Modified,
        }
    }
}

/// Hierarchical diff tree node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StructuredDiffNode {
    pub key: String,
    /// Dotted path from root (e.g. `database.pool.max_connections` or `users[id=42].role`).
    pub path: String,
    pub depth: usize,
    pub status: StructuredNodeStatus,
    pub left_type: Option<StructuredValueType>,
    pub right_type: Option<StructuredValueType>,
    pub left_value: Option<String>,
    pub right_value: Option<String>,
    /// True if this object node had keys in a different order across left and right.
    pub key_order_changed: bool,
    pub children: Vec<StructuredDiffNode>,
}

/// Flattened row representation for virtualized UI tree lists.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlatStructuredRow {
    pub path: String,
    pub key: String,
    pub depth: usize,
    pub has_children: bool,
    pub status: StructuredNodeStatus,
    pub left_type: Option<StructuredValueType>,
    pub right_type: Option<StructuredValueType>,
    pub left_preview: Option<String>,
    pub right_preview: Option<String>,
    pub key_order_changed: bool,
}

/// Summary statistics for a structured tree diff.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StructuredDiffStats {
    pub total_nodes: usize,
    pub equal_nodes: usize,
    pub added_nodes: usize,
    pub removed_nodes: usize,
    pub modified_nodes: usize,
    pub type_changed_nodes: usize,
    /// Number of key-order-only differences detected and ignored because `ignore_key_order` was enabled.
    pub ignored_key_order_diffs: usize,
}

/// Complete output of comparing two structured documents.
#[derive(Debug, Clone, PartialEq)]
pub struct StructuredDiffResult {
    pub format: StructuredFormat,
    pub root: StructuredDiffNode,
    pub flat_rows: Vec<FlatStructuredRow>,
    pub stats: StructuredDiffStats,
    /// Pretty-printed raw left document for Tree ↔ Raw toggle.
    pub left_pretty: String,
    /// Pretty-printed raw right document for Tree ↔ Raw toggle.
    pub right_pretty: String,
    pub left_value: StructuredValue,
    pub right_value: StructuredValue,
}

impl StructuredDiffResult {
    /// Convert flattened rows into a `lc_core::ReportSection::KeyValueDiff`.
    pub fn to_report_section(&self, heading: impl Into<String>) -> ReportSection {
        let rows = self
            .flat_rows
            .iter()
            .filter(|r| !r.path.is_empty())
            .map(|r| {
                (
                    r.path.clone(),
                    r.left_preview.clone().unwrap_or_default(),
                    r.right_preview.clone().unwrap_or_default(),
                    r.status.to_diff_kind(),
                )
            })
            .collect();
        ReportSection::KeyValueDiff {
            heading: heading.into(),
            rows,
        }
    }
}

/// Parse and compare two structured strings of the same format.
pub fn compare_structured_str(
    left: &str,
    right: &str,
    format: StructuredFormat,
    options: &StructuredDiffOptions,
) -> DataResult<StructuredDiffResult> {
    let left_val = parse_structured(left, format)?;
    let right_val = parse_structured(right, format)?;
    compare_structured_values(&left_val, &right_val, format, options)
}

/// Load, auto-detect format, parse, and compare two structured files from disk.
pub fn compare_structured_files(
    left_path: impl AsRef<Path>,
    right_path: impl AsRef<Path>,
    options: &StructuredDiffOptions,
) -> DataResult<StructuredDiffResult> {
    let lp = left_path.as_ref();
    let rp = right_path.as_ref();

    let left_fmt = StructuredFormat::from_path(lp)
        .or_else(|| StructuredFormat::from_path(rp))
        .ok_or_else(|| {
            DataError::UnsupportedFormat(format!(
                "cannot infer structured format for '{}' / '{}'",
                lp.display(),
                rp.display()
            ))
        })?;
    let right_fmt = StructuredFormat::from_path(rp).unwrap_or(left_fmt);

    let left_text = std::fs::read_to_string(lp).map_err(|e| DataError::io_path(lp, e))?;
    let right_text = std::fs::read_to_string(rp).map_err(|e| DataError::io_path(rp, e))?;

    let left_val = parse_structured(&left_text, left_fmt)?;
    let right_val = parse_structured(&right_text, right_fmt)?;
    compare_structured_values(&left_val, &right_val, left_fmt, options)
}

/// Compare two already-parsed [`StructuredValue`] trees.
pub fn compare_structured_values(
    left: &StructuredValue,
    right: &StructuredValue,
    format: StructuredFormat,
    options: &StructuredDiffOptions,
) -> DataResult<StructuredDiffResult> {
    let mut stats = StructuredDiffStats::default();
    let root = diff_values("(root)", "", 0, left, right, options, &mut stats);

    let mut flat_rows = Vec::new();
    flatten_tree(&root, &mut flat_rows);

    let left_pretty = format_pretty(left, format)?;
    let right_pretty = format_pretty(right, format)?;

    Ok(StructuredDiffResult {
        format,
        root,
        flat_rows,
        stats,
        left_pretty,
        right_pretty,
        left_value: left.clone(),
        right_value: right.clone(),
    })
}

fn diff_values(
    key: &str,
    path: &str,
    depth: usize,
    left: &StructuredValue,
    right: &StructuredValue,
    options: &StructuredDiffOptions,
    stats: &mut StructuredDiffStats,
) -> StructuredDiffNode {
    let lt = left.value_type();
    let rt = right.value_type();

    // Explicit Type Change detection (e.g. String("30") vs Integer(30))
    if lt != rt {
        stats.total_nodes += 1;
        stats.type_changed_nodes += 1;
        return StructuredDiffNode {
            key: key.to_string(),
            path: path.to_string(),
            depth,
            status: StructuredNodeStatus::TypeChanged,
            left_type: Some(lt),
            right_type: Some(rt),
            left_value: Some(left.preview()),
            right_value: Some(right.preview()),
            key_order_changed: false,
            children: Vec::new(),
        };
    }

    match (left, right) {
        (StructuredValue::Object(l_entries), StructuredValue::Object(r_entries)) => {
            diff_objects(key, path, depth, l_entries, r_entries, options, stats)
        }
        (StructuredValue::Array(l_items), StructuredValue::Array(r_items)) => {
            diff_arrays(key, path, depth, l_items, r_items, options, stats)
        }
        _ => {
            let eq = scalars_equal(left, right, options);
            let status = if eq {
                stats.equal_nodes += 1;
                StructuredNodeStatus::Equal
            } else {
                stats.modified_nodes += 1;
                StructuredNodeStatus::Modified
            };
            stats.total_nodes += 1;
            StructuredDiffNode {
                key: key.to_string(),
                path: path.to_string(),
                depth,
                status,
                left_type: Some(lt),
                right_type: Some(rt),
                left_value: Some(left.preview()),
                right_value: Some(right.preview()),
                key_order_changed: false,
                children: Vec::new(),
            }
        }
    }
}

fn diff_objects(
    key: &str,
    path: &str,
    depth: usize,
    l_entries: &[(String, StructuredValue)],
    r_entries: &[(String, StructuredValue)],
    options: &StructuredDiffOptions,
    stats: &mut StructuredDiffStats,
) -> StructuredDiffNode {
    let mut right_map: HashMap<&str, &StructuredValue> = HashMap::with_capacity(r_entries.len());
    for (rk, rv) in r_entries {
        right_map.insert(rk.as_str(), rv);
    }

    let mut left_keys_set: HashMap<&str, usize> = HashMap::with_capacity(l_entries.len());
    for (idx, (lk, _)) in l_entries.iter().enumerate() {
        left_keys_set.insert(lk.as_str(), idx);
    }

    // Measure key-order differences across shared keys.
    let left_common: Vec<&str> = l_entries
        .iter()
        .map(|(k, _)| k.as_str())
        .filter(|k| right_map.contains_key(k))
        .collect();
    let right_common: Vec<&str> = r_entries
        .iter()
        .map(|(k, _)| k.as_str())
        .filter(|k| left_keys_set.contains_key(k))
        .collect();

    let key_order_changed = left_common != right_common;
    let reordered_count = if key_order_changed {
        let lcs = str_slice_lcs_len(&left_common, &right_common);
        left_common.len().saturating_sub(lcs).max(1)
    } else {
        0
    };

    if key_order_changed && options.ignore_key_order {
        stats.ignored_key_order_diffs += reordered_count;
    }

    let mut children = Vec::with_capacity(l_entries.len() + r_entries.len());
    let mut any_child_diff = false;

    for (lk, lv) in l_entries {
        let child_path = join_dotted_path(path, lk);
        if let Some(rv) = right_map.get(lk.as_str()) {
            let child = diff_values(lk, &child_path, depth + 1, lv, rv, options, stats);
            if child.status != StructuredNodeStatus::Equal {
                any_child_diff = true;
            }
            children.push(child);
        } else {
            any_child_diff = true;
            children.push(build_subtree_status(
                lk,
                &child_path,
                depth + 1,
                lv,
                StructuredNodeStatus::Removed,
                stats,
            ));
        }
    }

    for (rk, rv) in r_entries {
        if !left_keys_set.contains_key(rk.as_str()) {
            any_child_diff = true;
            let child_path = join_dotted_path(path, rk);
            children.push(build_subtree_status(
                rk,
                &child_path,
                depth + 1,
                rv,
                StructuredNodeStatus::Added,
                stats,
            ));
        }
    }

    let status = if any_child_diff || (key_order_changed && !options.ignore_key_order) {
        stats.modified_nodes += 1;
        StructuredNodeStatus::Modified
    } else {
        stats.equal_nodes += 1;
        StructuredNodeStatus::Equal
    };
    stats.total_nodes += 1;

    StructuredDiffNode {
        key: key.to_string(),
        path: path.to_string(),
        depth,
        status,
        left_type: Some(StructuredValueType::Object),
        right_type: Some(StructuredValueType::Object),
        left_value: Some(format!("{{{} keys}}", l_entries.len())),
        right_value: Some(format!("{{{} keys}}", r_entries.len())),
        key_order_changed,
        children,
    }
}

fn diff_arrays(
    key: &str,
    path: &str,
    depth: usize,
    l_items: &[StructuredValue],
    r_items: &[StructuredValue],
    options: &StructuredDiffOptions,
    stats: &mut StructuredDiffStats,
) -> StructuredDiffNode {
    let mut children = Vec::new();
    let mut any_child_diff = false;

    if let Some(id_field) = detect_array_key_field(l_items, r_items, &options.array_key_fields) {
        let mut right_queues: HashMap<String, VecDeque<(usize, &StructuredValue)>> = HashMap::new();
        for (ri, item) in r_items.iter().enumerate() {
            if let Some(kv) = item.get_field(&id_field).and_then(StructuredValue::as_scalar_key) {
                right_queues.entry(kv).or_default().push_back((ri, item));
            }
        }

        let mut matched_right = vec![false; r_items.len()];
        let mut left_steps: Vec<(String, usize, Option<(usize, &StructuredValue)>)> =
            Vec::with_capacity(l_items.len());

        for (li, l_item) in l_items.iter().enumerate() {
            let key_label = l_item
                .get_field(&id_field)
                .and_then(StructuredValue::as_scalar_key)
                .unwrap_or_else(|| li.to_string());
            let matched = right_queues
                .get_mut(&key_label)
                .and_then(VecDeque::pop_front);
            if let Some((ri, _)) = matched {
                matched_right[ri] = true;
            }
            left_steps.push((key_label, li, matched));
        }

        let mut next_r = 0usize;
        for (key_label, li, matched) in left_steps {
            if let Some((anchor_r, r_item)) = matched {
                while next_r < anchor_r {
                    if !matched_right[next_r] {
                        let r_label = r_items[next_r]
                            .get_field(&id_field)
                            .and_then(StructuredValue::as_scalar_key)
                            .unwrap_or_else(|| next_r.to_string());
                        let seg = format!("[{id_field}={r_label}]");
                        let cpath = join_array_path(path, &seg);
                        any_child_diff = true;
                        children.push(build_subtree_status(
                            &seg,
                            &cpath,
                            depth + 1,
                            &r_items[next_r],
                            StructuredNodeStatus::Added,
                            stats,
                        ));
                        matched_right[next_r] = true;
                    }
                    next_r += 1;
                }
                if next_r == anchor_r {
                    next_r += 1;
                }

                let seg = format!("[{id_field}={key_label}]");
                let cpath = join_array_path(path, &seg);
                let child = diff_values(
                    &seg,
                    &cpath,
                    depth + 1,
                    &l_items[li],
                    r_item,
                    options,
                    stats,
                );
                if child.status != StructuredNodeStatus::Equal {
                    any_child_diff = true;
                }
                children.push(child);
            } else {
                let seg = format!("[{id_field}={key_label}]");
                let cpath = join_array_path(path, &seg);
                any_child_diff = true;
                children.push(build_subtree_status(
                    &seg,
                    &cpath,
                    depth + 1,
                    &l_items[li],
                    StructuredNodeStatus::Removed,
                    stats,
                ));
            }
        }

        while next_r < r_items.len() {
            if !matched_right[next_r] {
                let r_label = r_items[next_r]
                    .get_field(&id_field)
                    .and_then(StructuredValue::as_scalar_key)
                    .unwrap_or_else(|| next_r.to_string());
                let seg = format!("[{id_field}={r_label}]");
                let cpath = join_array_path(path, &seg);
                any_child_diff = true;
                children.push(build_subtree_status(
                    &seg,
                    &cpath,
                    depth + 1,
                    &r_items[next_r],
                    StructuredNodeStatus::Added,
                    stats,
                ));
                matched_right[next_r] = true;
            }
            next_r += 1;
        }
    } else if options.use_array_lcs && l_items.len().saturating_mul(r_items.len()) <= 250_000 {
        let pairs = align_array_lcs(l_items, r_items, options);
        for (idx, (li_opt, ri_opt)) in pairs.into_iter().enumerate() {
            let seg = format!("[{idx}]");
            let cpath = join_array_path(path, &seg);
            match (li_opt, ri_opt) {
                (Some(li), Some(ri)) => {
                    let child = diff_values(
                        &seg,
                        &cpath,
                        depth + 1,
                        &l_items[li],
                        &r_items[ri],
                        options,
                        stats,
                    );
                    if child.status != StructuredNodeStatus::Equal {
                        any_child_diff = true;
                    }
                    children.push(child);
                }
                (Some(li), None) => {
                    any_child_diff = true;
                    children.push(build_subtree_status(
                        &seg,
                        &cpath,
                        depth + 1,
                        &l_items[li],
                        StructuredNodeStatus::Removed,
                        stats,
                    ));
                }
                (None, Some(ri)) => {
                    any_child_diff = true;
                    children.push(build_subtree_status(
                        &seg,
                        &cpath,
                        depth + 1,
                        &r_items[ri],
                        StructuredNodeStatus::Added,
                        stats,
                    ));
                }
                (None, None) => {}
            }
        }
    } else {
        let max_len = l_items.len().max(r_items.len());
        for idx in 0..max_len {
            let seg = format!("[{idx}]");
            let cpath = join_array_path(path, &seg);
            match (l_items.get(idx), r_items.get(idx)) {
                (Some(lv), Some(rv)) => {
                    let child = diff_values(&seg, &cpath, depth + 1, lv, rv, options, stats);
                    if child.status != StructuredNodeStatus::Equal {
                        any_child_diff = true;
                    }
                    children.push(child);
                }
                (Some(lv), None) => {
                    any_child_diff = true;
                    children.push(build_subtree_status(
                        &seg,
                        &cpath,
                        depth + 1,
                        lv,
                        StructuredNodeStatus::Removed,
                        stats,
                    ));
                }
                (None, Some(rv)) => {
                    any_child_diff = true;
                    children.push(build_subtree_status(
                        &seg,
                        &cpath,
                        depth + 1,
                        rv,
                        StructuredNodeStatus::Added,
                        stats,
                    ));
                }
                (None, None) => {}
            }
        }
    }

    let status = if any_child_diff {
        stats.modified_nodes += 1;
        StructuredNodeStatus::Modified
    } else {
        stats.equal_nodes += 1;
        StructuredNodeStatus::Equal
    };
    stats.total_nodes += 1;

    StructuredDiffNode {
        key: key.to_string(),
        path: path.to_string(),
        depth,
        status,
        left_type: Some(StructuredValueType::Array),
        right_type: Some(StructuredValueType::Array),
        left_value: Some(format!("[{} items]", l_items.len())),
        right_value: Some(format!("[{} items]", r_items.len())),
        key_order_changed: false,
        children,
    }
}

fn build_subtree_status(
    key: &str,
    path: &str,
    depth: usize,
    val: &StructuredValue,
    status: StructuredNodeStatus,
    stats: &mut StructuredDiffStats,
) -> StructuredDiffNode {
    let mut children = Vec::new();
    match val {
        StructuredValue::Object(entries) => {
            for (k, v) in entries {
                let cpath = join_dotted_path(path, k);
                children.push(build_subtree_status(k, &cpath, depth + 1, v, status, stats));
            }
        }
        StructuredValue::Array(items) => {
            for (i, v) in items.iter().enumerate() {
                let seg = format!("[{i}]");
                let cpath = join_array_path(path, &seg);
                children.push(build_subtree_status(&seg, &cpath, depth + 1, v, status, stats));
            }
        }
        _ => {}
    }

    stats.total_nodes += 1;
    match status {
        StructuredNodeStatus::Added => stats.added_nodes += 1,
        StructuredNodeStatus::Removed => stats.removed_nodes += 1,
        StructuredNodeStatus::Modified => stats.modified_nodes += 1,
        StructuredNodeStatus::TypeChanged => stats.type_changed_nodes += 1,
        StructuredNodeStatus::Equal => stats.equal_nodes += 1,
    }

    let vt = val.value_type();
    let preview = val.preview();
    let (left_type, right_type, left_value, right_value) = match status {
        StructuredNodeStatus::Removed => (Some(vt), None, Some(preview), None),
        StructuredNodeStatus::Added => (None, Some(vt), None, Some(preview)),
        _ => (Some(vt), Some(vt), Some(preview.clone()), Some(preview)),
    };

    StructuredDiffNode {
        key: key.to_string(),
        path: path.to_string(),
        depth,
        status,
        left_type,
        right_type,
        left_value,
        right_value,
        key_order_changed: false,
        children,
    }
}

fn detect_array_key_field(
    left: &[StructuredValue],
    right: &[StructuredValue],
    candidates: &[String],
) -> Option<String> {
    if left.is_empty() && right.is_empty() {
        return None;
    }

    let all_objects = left
        .iter()
        .chain(right.iter())
        .all(|v| matches!(v, StructuredValue::Object(_)));
    if !all_objects {
        return None;
    }

    for candidate in candidates {
        let left_has_all = left
            .iter()
            .all(|v| v.get_field(candidate).and_then(StructuredValue::as_scalar_key).is_some());
        let right_has_all = right
            .iter()
            .all(|v| v.get_field(candidate).and_then(StructuredValue::as_scalar_key).is_some());
        if left_has_all && right_has_all {
            return Some(candidate.clone());
        }
    }

    None
}

fn align_array_lcs(
    left: &[StructuredValue],
    right: &[StructuredValue],
    options: &StructuredDiffOptions,
) -> Vec<(Option<usize>, Option<usize>)> {
    let m = left.len();
    let n = right.len();
    let mut dp = vec![vec![0u32; n + 1]; m + 1];

    for i in (0..m).rev() {
        for j in (0..n).rev() {
            if values_deep_equal(&left[i], &right[j], options) {
                dp[i][j] = dp[i + 1][j + 1] + 1;
            } else {
                dp[i][j] = dp[i + 1][j].max(dp[i][j + 1]);
            }
        }
    }

    let mut anchors = Vec::new();
    let (mut i, mut j) = (0, 0);
    while i < m && j < n {
        if values_deep_equal(&left[i], &right[j], options) {
            anchors.push((i, j));
            i += 1;
            j += 1;
        } else if dp[i + 1][j] >= dp[i][j + 1] {
            i += 1;
        } else {
            j += 1;
        }
    }

    let mut pairs = Vec::with_capacity(m.max(n));
    let (mut cur_l, mut cur_r) = (0, 0);
    for (al, ar) in anchors {
        emit_array_gap(cur_l..al, cur_r..ar, &mut pairs);
        pairs.push((Some(al), Some(ar)));
        cur_l = al + 1;
        cur_r = ar + 1;
    }
    emit_array_gap(cur_l..m, cur_r..n, &mut pairs);
    pairs
}

fn emit_array_gap(
    l_range: std::ops::Range<usize>,
    r_range: std::ops::Range<usize>,
    out: &mut Vec<(Option<usize>, Option<usize>)>,
) {
    let l_len = l_range.end.saturating_sub(l_range.start);
    let r_len = r_range.end.saturating_sub(r_range.start);
    let paired = l_len.min(r_len);
    for k in 0..paired {
        out.push((Some(l_range.start + k), Some(r_range.start + k)));
    }
    for k in paired..l_len {
        out.push((Some(l_range.start + k), None));
    }
    for k in paired..r_len {
        out.push((None, Some(r_range.start + k)));
    }
}

fn values_deep_equal(
    left: &StructuredValue,
    right: &StructuredValue,
    options: &StructuredDiffOptions,
) -> bool {
    if left.value_type() != right.value_type() {
        return false;
    }
    match (left, right) {
        (StructuredValue::Object(l), StructuredValue::Object(r)) => {
            if l.len() != r.len() {
                return false;
            }
            if !options.ignore_key_order {
                l.iter()
                    .zip(r.iter())
                    .all(|((lk, lv), (rk, rv))| lk == rk && values_deep_equal(lv, rv, options))
            } else {
                let rmap: HashMap<&str, &StructuredValue> =
                    r.iter().map(|(k, v)| (k.as_str(), v)).collect();
                l.iter().all(|(lk, lv)| {
                    rmap.get(lk.as_str())
                        .is_some_and(|rv| values_deep_equal(lv, rv, options))
                })
            }
        }
        (StructuredValue::Array(l), StructuredValue::Array(r)) => {
            l.len() == r.len()
                && l.iter()
                    .zip(r.iter())
                    .all(|(lv, rv)| values_deep_equal(lv, rv, options))
        }
        _ => scalars_equal(left, right, options),
    }
}

fn scalars_equal(
    left: &StructuredValue,
    right: &StructuredValue,
    options: &StructuredDiffOptions,
) -> bool {
    match (left, right) {
        (StructuredValue::Null, StructuredValue::Null) => true,
        (StructuredValue::Bool(a), StructuredValue::Bool(b)) => a == b,
        (StructuredValue::Integer(a), StructuredValue::Integer(b)) => {
            if let Some(tol) = options.float_tolerance {
                ((*a as f64) - (*b as f64)).abs() <= tol.abs()
            } else {
                a == b
            }
        }
        (StructuredValue::Integer(_), StructuredValue::Float(_))
        | (StructuredValue::Float(_), StructuredValue::Integer(_))
        | (StructuredValue::Float(_), StructuredValue::Float(_)) => {
            match (left.as_f64(), right.as_f64()) {
                (Some(a), Some(b)) => {
                    if let Some(tol) = options.float_tolerance {
                        (a - b).abs() <= tol.abs()
                    } else {
                        a == b
                    }
                }
                _ => false,
            }
        }
        (StructuredValue::String(a), StructuredValue::String(b)) => {
            if options.ignore_case_strings {
                a.to_lowercase() == b.to_lowercase()
            } else {
                a == b
            }
        }
        _ => false,
    }
}

fn str_slice_lcs_len(a: &[&str], b: &[&str]) -> usize {
    let m = a.len();
    let n = b.len();
    let mut prev = vec![0usize; n + 1];
    let mut curr = vec![0usize; n + 1];
    for i in (0..m).rev() {
        for j in (0..n).rev() {
            curr[j] = if a[i] == b[j] {
                prev[j + 1] + 1
            } else {
                prev[j].max(curr[j + 1])
            };
        }
        std::mem::swap(&mut prev, &mut curr);
        curr.fill(0);
    }
    prev[0]
}

fn join_dotted_path(parent: &str, key: &str) -> String {
    if parent.is_empty() {
        key.to_string()
    } else {
        format!("{parent}.{key}")
    }
}

fn join_array_path(parent: &str, segment: &str) -> String {
    if parent.is_empty() {
        segment.to_string()
    } else {
        format!("{parent}{segment}")
    }
}

fn flatten_tree(node: &StructuredDiffNode, out: &mut Vec<FlatStructuredRow>) {
    out.push(FlatStructuredRow {
        path: node.path.clone(),
        key: node.key.clone(),
        depth: node.depth,
        has_children: !node.children.is_empty(),
        status: node.status,
        left_type: node.left_type,
        right_type: node.right_type,
        left_preview: node.left_value.clone(),
        right_preview: node.right_value.clone(),
        key_order_changed: node.key_order_changed,
    });
    for child in &node.children {
        flatten_tree(child, out);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_key_order_insensitive_type_change_and_dotted_paths() {
        let left = r#"{
            "database": {
                "host": "localhost",
                "pool": {
                    "min_connections": 2,
                    "max_connections": "30"
                }
            },
            "version": 1
        }"#;

        let right = r#"{
            "version": 1,
            "database": {
                "pool": {
                    "max_connections": 30,
                    "min_connections": 2
                },
                "host": "localhost"
            }
        }"#;

        let res = compare_structured_str(
            left,
            right,
            StructuredFormat::Json,
            &StructuredDiffOptions::default(),
        )
        .unwrap();

        // Ignored key-order differences across root, database, and pool!
        assert!(res.stats.ignored_key_order_diffs >= 3);
        assert_eq!(res.stats.type_changed_nodes, 1);

        let max_conn = res
            .flat_rows
            .iter()
            .find(|r| r.path == "database.pool.max_connections")
            .unwrap();
        assert_eq!(max_conn.status, StructuredNodeStatus::TypeChanged);
        assert_eq!(max_conn.left_type, Some(StructuredValueType::String));
        assert_eq!(max_conn.right_type, Some(StructuredValueType::Number));

        let min_conn = res
            .flat_rows
            .iter()
            .find(|r| r.path == "database.pool.min_connections")
            .unwrap();
        assert_eq!(min_conn.status, StructuredNodeStatus::Equal);

        // Pretty raw output ready for Tree <-> Raw toggle
        assert!(res.left_pretty.contains("\"max_connections\": \"30\""));
        assert!(res.right_pretty.contains("\"max_connections\": 30"));
    }

    #[test]
    fn yaml_array_id_matching_and_added_removed_items() {
        let left = r#"
services:
  - id: auth
    replicas: 2
    tls: true
  - id: billing
    replicas: 1
    tls: true
  - id: legacy
    replicas: 1
"#;
        let right = r#"
services:
  - id: billing
    replicas: 3
    tls: true
  - id: auth
    replicas: 2
    tls: true
  - id: search
    replicas: 2
"#;

        let res = compare_structured_str(
            left,
            right,
            StructuredFormat::Yaml,
            &StructuredDiffOptions::default(),
        )
        .unwrap();

        let auth_node = res
            .flat_rows
            .iter()
            .find(|r| r.path == "services[id=auth]")
            .unwrap();
        assert_eq!(auth_node.status, StructuredNodeStatus::Equal);

        let billing_replicas = res
            .flat_rows
            .iter()
            .find(|r| r.path == "services[id=billing].replicas")
            .unwrap();
        assert_eq!(billing_replicas.status, StructuredNodeStatus::Modified);

        let legacy_node = res
            .flat_rows
            .iter()
            .find(|r| r.path == "services[id=legacy]")
            .unwrap();
        assert_eq!(legacy_node.status, StructuredNodeStatus::Removed);

        let search_node = res
            .flat_rows
            .iter()
            .find(|r| r.path == "services[id=search]")
            .unwrap();
        assert_eq!(search_node.status, StructuredNodeStatus::Added);
    }

    #[test]
    fn toml_key_order_and_type_change_diff() {
        let left = r#"
[server]
host = "127.0.0.1"
port = 8080
debug = false
"#;
        let right = r#"
[server]
debug = "false"
port = 8080
host = "127.0.0.1"
"#;

        let res = compare_structured_str(
            left,
            right,
            StructuredFormat::Toml,
            &StructuredDiffOptions::default(),
        )
        .unwrap();

        assert!(res.stats.ignored_key_order_diffs >= 1);
        let debug_row = res
            .flat_rows
            .iter()
            .find(|r| r.path == "server.debug")
            .unwrap();
        assert_eq!(debug_row.status, StructuredNodeStatus::TypeChanged);
        assert_eq!(debug_row.left_type, Some(StructuredValueType::Bool));
        assert_eq!(debug_row.right_type, Some(StructuredValueType::String));

        let port_row = res
            .flat_rows
            .iter()
            .find(|r| r.path == "server.port")
            .unwrap();
        assert_eq!(port_row.status, StructuredNodeStatus::Equal);
        assert!(res.left_pretty.contains("port = 8080"));
    }

    #[test]
    fn xml_attributes_repeated_elements_and_pretty_output() {
        let left = r#"
<config env="prod">
  <database host="db1" port="5432">
    <pool>16</pool>
  </database>
  <server name="alpha">10.0.0.1</server>
  <server name="beta">10.0.0.2</server>
</config>
"#;
        let right = r#"
<config env="prod">
  <server name="beta">10.0.0.2</server>
  <server name="alpha">10.0.0.9</server>
  <database port="5432" host="db1">
    <pool>32</pool>
  </database>
</config>
"#;

        let res = compare_structured_str(
            left,
            right,
            StructuredFormat::Xml,
            &StructuredDiffOptions::default(),
        )
        .unwrap();

        // Key order in <config> and attributes in <database> reordered, ignored!
        assert!(res.stats.ignored_key_order_diffs >= 2);

        let pool_row = res
            .flat_rows
            .iter()
            .find(|r| r.path == "config.database.pool")
            .unwrap();
        assert_eq!(pool_row.status, StructuredNodeStatus::Modified);

        // XML repeated <server> elements have `@name` attribute; verify array alignment with `@name`
        let mut opts = StructuredDiffOptions::default();
        opts.array_key_fields.insert(0, "@name".into());
        let res_by_attr =
            compare_structured_str(left, right, StructuredFormat::Xml, &opts).unwrap();
        let beta = res_by_attr
            .flat_rows
            .iter()
            .find(|r| r.path == "config.server[@name=beta]")
            .unwrap();
        assert_eq!(beta.status, StructuredNodeStatus::Equal);

        let alpha_text = res_by_attr
            .flat_rows
            .iter()
            .find(|r| r.path == "config.server[@name=alpha].#text")
            .unwrap();
        assert_eq!(alpha_text.status, StructuredNodeStatus::Modified);

        assert!(res.left_pretty.contains("<config env=\"prod\">"));
    }

    #[test]
    fn key_order_sensitive_mode_flags_reorder() {
        let left = r#"{"a": 1, "b": 2}"#;
        let right = r#"{"b": 2, "a": 1}"#;
        let opts = StructuredDiffOptions {
            ignore_key_order: false,
            ..Default::default()
        };
        let res = compare_structured_str(left, right, StructuredFormat::Json, &opts).unwrap();
        assert_eq!(res.root.status, StructuredNodeStatus::Modified);
        assert!(res.root.key_order_changed);
        assert_eq!(res.stats.ignored_key_order_diffs, 0);
    }

    #[test]
    fn primitive_array_lcs_and_cross_format_file_compare_and_errors() {
        // Primitive array LCS aligns insertions without marking trailing elements as changed
        let left = r#"{"tags": ["alpha", "beta", "gamma"]}"#;
        let right = r#"{"tags": ["alpha", "inserted", "beta", "gamma"]}"#;
        let res = compare_structured_str(
            left,
            right,
            StructuredFormat::Json,
            &StructuredDiffOptions::default(),
        )
        .unwrap();
        let added_count = res
            .flat_rows
            .iter()
            .filter(|r| r.path.starts_with("tags[") && r.status == StructuredNodeStatus::Added)
            .count();
        let equal_count = res
            .flat_rows
            .iter()
            .filter(|r| r.path.starts_with("tags[") && r.status == StructuredNodeStatus::Equal)
            .count();
        assert_eq!(added_count, 1);
        assert_eq!(equal_count, 3);

        // Cross-format file comparison (JSON vs YAML representing identical structure)
        let dir = tempfile::tempdir().unwrap();
        let json_path = dir.path().join("cfg.json");
        let yaml_path = dir.path().join("cfg.yaml");
        std::fs::write(&json_path, r#"{"port": 9000, "enabled": true}"#).unwrap();
        std::fs::write(&yaml_path, "enabled: true\nport: 9000\n").unwrap();

        let cross = compare_structured_files(
            &json_path,
            &yaml_path,
            &StructuredDiffOptions::default(),
        )
        .unwrap();
        assert_eq!(cross.root.status, StructuredNodeStatus::Equal);
        assert!(cross.stats.ignored_key_order_diffs >= 1);
        assert!(matches!(
            cross.to_report_section("Config"),
            ReportSection::KeyValueDiff { .. }
        ));

        // Corrupt inputs return Err cleanly without panicking
        assert!(parse_structured("{bad json", StructuredFormat::Json).is_err());
        assert!(parse_structured("<unclosed>", StructuredFormat::Xml).is_err());
        assert!(parse_structured("= invalid toml", StructuredFormat::Toml).is_err());
    }
}
