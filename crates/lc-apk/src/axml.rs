//! Pure-Rust Android Binary XML (`AndroidManifest.xml` / AXML) decoder with plain-text UTF-8 XML
//! fallback, typed `Res_value` decoding, dangerous permission classification, component extraction,
//! pretty-printed XML synthesis, and spec-compliant binary AXML encoding for tests/demos.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};

use crate::{ApkError, ApkResult};

// Android ResChunk_header types (`frameworks/base/libs/androidfw/include/androidfw/ResourceTypes.h`)
pub(crate) const RES_STRING_POOL_TYPE: u16 = 0x0001;
pub(crate) const RES_TABLE_TYPE: u16 = 0x0002;
pub(crate) const RES_XML_TYPE: u16 = 0x0003;
pub(crate) const RES_XML_START_NAMESPACE_TYPE: u16 = 0x0100;
pub(crate) const RES_XML_END_NAMESPACE_TYPE: u16 = 0x0101;
pub(crate) const RES_XML_START_ELEMENT_TYPE: u16 = 0x0102;
pub(crate) const RES_XML_END_ELEMENT_TYPE: u16 = 0x0103;
pub(crate) const RES_XML_CDATA_TYPE: u16 = 0x0104;
pub(crate) const RES_XML_RESOURCE_MAP_TYPE: u16 = 0x0180;

pub(crate) const UTF8_FLAG: u32 = 1 << 8;
const NO_INDEX: u32 = 0xFFFF_FFFF;
pub const ANDROID_NS_URI: &str = "http://schemas.android.com/apk/res/android";

// Res_value data types
pub const TYPE_NULL: u8 = 0x00;
pub const TYPE_REFERENCE: u8 = 0x01;
pub const TYPE_ATTRIBUTE: u8 = 0x02;
pub const TYPE_STRING: u8 = 0x03;
pub const TYPE_FLOAT: u8 = 0x04;
pub const TYPE_DIMENSION: u8 = 0x05;
pub const TYPE_FRACTION: u8 = 0x06;
pub const TYPE_DYNAMIC_REFERENCE: u8 = 0x07;
pub const TYPE_DYNAMIC_ATTRIBUTE: u8 = 0x08;
pub const TYPE_INT_DEC: u8 = 0x10;
pub const TYPE_INT_HEX: u8 = 0x11;
pub const TYPE_INT_BOOLEAN: u8 = 0x12;
pub const TYPE_INT_COLOR_ARGB8: u8 = 0x1c;
pub const TYPE_INT_COLOR_RGB8: u8 = 0x1d;
pub const TYPE_INT_COLOR_ARGB4: u8 = 0x1e;
pub const TYPE_INT_COLOR_RGB4: u8 = 0x1f;

/// Android manifest component category (`activity`, `service`, `receiver`, `provider`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ComponentKind {
    Activity,
    Service,
    Receiver,
    Provider,
}

impl ComponentKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Activity => "activity",
            Self::Service => "service",
            Self::Receiver => "receiver",
            Self::Provider => "provider",
        }
    }
}

/// A permission requested or declared in `AndroidManifest.xml`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ManifestPermission {
    pub name: String,
    pub dangerous: bool,
    #[serde(default)]
    pub max_sdk_version: Option<u32>,
}

/// An Android component (`activity`, `service`, `receiver`, `provider`) declared in `<application>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestComponent {
    pub kind: ComponentKind,
    pub name: String,
    pub exported: Option<bool>,
    pub permission: Option<String>,
    pub intent_actions: Vec<String>,
}

impl ManifestComponent {
    /// Returns `true` if this component is explicitly exported (`exported="true"`) or implicitly
    /// exported on pre-Android 12 targets due to declaring at least one `<intent-filter>` action
    /// without `exported="false"`.
    pub fn is_effectively_exported(&self) -> bool {
        match self.exported {
            Some(v) => v,
            None => !self.intent_actions.is_empty(),
        }
    }
}

/// High-level structured Android manifest extracted from binary AXML or plain UTF-8 XML.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedManifest {
    pub package: String,
    pub version_code: Option<i64>,
    pub version_name: Option<String>,
    pub min_sdk: Option<u32>,
    pub target_sdk: Option<u32>,
    pub compile_sdk: Option<u32>,
    pub debuggable: Option<bool>,
    pub allow_backup: Option<bool>,
    #[serde(default)]
    pub uses_cleartext_traffic: Option<bool>,
    #[serde(default)]
    pub application_label: Option<String>,
    #[serde(default)]
    pub application_class: Option<String>,
    pub permissions: Vec<ManifestPermission>,
    pub components: Vec<ManifestComponent>,
    pub pretty_xml: String,
    /// `true` if parsed from binary AXML; `false` if parsed via plain UTF-8 XML fallback.
    pub is_binary_axml: bool,
}

/// Decoded Android resource string pool (`RES_STRING_POOL_TYPE`).
#[derive(Debug, Clone)]
pub(crate) struct StringPool {
    pub strings: Vec<String>,
    #[allow(dead_code)]
    pub is_utf8: bool,
}

impl StringPool {
    pub(crate) fn get(&self, index: u32) -> Option<&str> {
        if index == NO_INDEX {
            return None;
        }
        self.strings.get(index as usize).map(String::as_str)
    }
}

/// Internal DOM representation shared between binary AXML and plain UTF-8 XML paths.
#[derive(Debug, Clone)]
struct XmlAttr {
    ns_uri: Option<String>,
    ns_prefix: Option<String>,
    name: String,
    value: String,
    int_value: Option<i64>,
    bool_value: Option<bool>,
}

#[derive(Debug, Clone)]
struct XmlElement {
    ns_prefix: Option<String>,
    name: String,
    xmlns_decls: Vec<(String, String)>,
    attrs: Vec<XmlAttr>,
    children: Vec<XmlNode>,
}

#[derive(Debug, Clone)]
enum XmlNode {
    Element(XmlElement),
    Text(String),
}

/// Determine whether an Android permission name is classified as dangerous or high-risk sensitive.
///
/// Covers all Android runtime `dangerous` permission groups (contacts, camera, microphone,
/// location, phone/call log, SMS/MMS, storage/media, calendar, sensors, nearby devices,
/// notifications) as well as special high-risk permissions commonly abused in repackaged/malicious
/// APKs (`SYSTEM_ALERT_WINDOW`, `REQUEST_INSTALL_PACKAGES`, `BIND_ACCESSIBILITY_SERVICE`, etc.).
pub fn is_dangerous_permission(name: &str) -> bool {
    let short = name
        .rsplit('.')
        .next()
        .unwrap_or(name)
        .trim()
        .to_ascii_uppercase();

    matches!(
        short.as_str(),
        // Contacts
        "READ_CONTACTS"
            | "WRITE_CONTACTS"
            | "GET_ACCOUNTS"
            // Camera
            | "CAMERA"
            // Microphone
            | "RECORD_AUDIO"
            // Location
            | "ACCESS_FINE_LOCATION"
            | "ACCESS_COARSE_LOCATION"
            | "ACCESS_BACKGROUND_LOCATION"
            | "ACCESS_MEDIA_LOCATION"
            // Phone & Call Log
            | "READ_PHONE_STATE"
            | "READ_PHONE_NUMBERS"
            | "CALL_PHONE"
            | "ANSWER_PHONE_CALLS"
            | "READ_CALL_LOG"
            | "WRITE_CALL_LOG"
            | "ADD_VOICEMAIL"
            | "USE_SIP"
            | "PROCESS_OUTGOING_CALLS"
            | "ACCEPT_HANDOVER"
            // SMS / MMS
            | "SEND_SMS"
            | "RECEIVE_SMS"
            | "READ_SMS"
            | "RECEIVE_WAP_PUSH"
            | "RECEIVE_MMS"
            // Storage & Media
            | "READ_EXTERNAL_STORAGE"
            | "WRITE_EXTERNAL_STORAGE"
            | "MANAGE_EXTERNAL_STORAGE"
            | "READ_MEDIA_IMAGES"
            | "READ_MEDIA_VIDEO"
            | "READ_MEDIA_AUDIO"
            // Calendar
            | "READ_CALENDAR"
            | "WRITE_CALENDAR"
            // Sensors & Activity
            | "BODY_SENSORS"
            | "BODY_SENSORS_BACKGROUND"
            | "ACTIVITY_RECOGNITION"
            // Nearby / Bluetooth
            | "BLUETOOTH_SCAN"
            | "BLUETOOTH_CONNECT"
            | "BLUETOOTH_ADVERTISE"
            | "NEARBY_WIFI_DEVICES"
            | "UWB_RANGING"
            // Notifications (Android 13+)
            | "POST_NOTIFICATIONS"
            // Special / High-risk forensic permissions
            | "SYSTEM_ALERT_WINDOW"
            | "REQUEST_INSTALL_PACKAGES"
            | "REQUEST_DELETE_PACKAGES"
            | "BIND_ACCESSIBILITY_SERVICE"
            | "BIND_DEVICE_ADMIN"
            | "BIND_NOTIFICATION_LISTENER_SERVICE"
            | "WRITE_SETTINGS"
            | "PACKAGE_USAGE_STATS"
            | "QUERY_ALL_PACKAGES"
            | "INSTALL_PACKAGES"
            | "DELETE_PACKAGES"
            | "READ_LOGS"
            | "WRITE_SECURE_SETTINGS"
    )
}

/// Parse an `AndroidManifest.xml` buffer (binary AXML or plain UTF-8 XML fallback).
pub fn parse_android_manifest(bytes: &[u8]) -> ApkResult<ParsedManifest> {
    if bytes.len() >= 8 && read_u16_le(bytes, 0)? == RES_XML_TYPE {
        let root = parse_binary_axml_dom(bytes)?;
        return Ok(extract_manifest_from_dom(&root, true));
    }

    // Graceful plain UTF-8 XML fallback (strip optional UTF-8 BOM).
    let stripped = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    if let Ok(text) = std::str::from_utf8(stripped) {
        let trimmed = text.trim_start();
        if trimmed.starts_with('<') {
            let root = parse_plain_xml_dom(trimmed)?;
            return Ok(extract_manifest_from_dom(&root, false));
        }
    }

    Err(ApkError::InvalidManifest(
        "AndroidManifest.xml is neither valid binary AXML (0x0003) nor plain UTF-8 XML".into(),
    ))
}

/// Parse an Android `RES_STRING_POOL_TYPE` (`0x0001`) chunk (both UTF-8 and UTF-16LE encodings).
pub(crate) fn parse_string_pool(chunk: &[u8]) -> ApkResult<StringPool> {
    if chunk.len() < 28 {
        return Err(ApkError::InvalidManifest(format!(
            "string pool chunk truncated: {} bytes",
            chunk.len()
        )));
    }
    let chunk_type = read_u16_le(chunk, 0)?;
    if chunk_type != RES_STRING_POOL_TYPE {
        return Err(ApkError::InvalidManifest(format!(
            "expected string pool chunk 0x0001, found 0x{chunk_type:04x}"
        )));
    }
    let header_size = read_u16_le(chunk, 2)? as usize;
    let string_count = read_u32_le(chunk, 8)? as usize;
    let flags = read_u32_le(chunk, 16)?;
    let strings_start = read_u32_le(chunk, 20)? as usize;
    let is_utf8 = (flags & UTF8_FLAG) != 0;

    if header_size < 28 || header_size > chunk.len() {
        return Err(ApkError::InvalidManifest(format!(
            "invalid string pool header_size {header_size} (chunk len {})",
            chunk.len()
        )));
    }

    let offsets_bytes = string_count
        .checked_mul(4)
        .ok_or_else(|| ApkError::InvalidManifest("string pool count overflow".into()))?;
    let offsets_end = header_size
        .checked_add(offsets_bytes)
        .ok_or_else(|| ApkError::InvalidManifest("string pool offset table overflow".into()))?;
    if offsets_end > chunk.len() {
        return Err(ApkError::InvalidManifest(format!(
            "string pool offset table exceeds chunk size ({offsets_end} > {})",
            chunk.len()
        )));
    }

    let mut strings = Vec::with_capacity(string_count.min(65_536));
    for i in 0..string_count {
        let rel_off = read_u32_le(chunk, header_size + i * 4)? as usize;
        let abs_off = strings_start.checked_add(rel_off).ok_or_else(|| {
            ApkError::InvalidManifest(format!("string pool offset overflow at index {i}"))
        })?;
        if abs_off >= chunk.len() {
            strings.push(String::new());
            continue;
        }
        let decoded = if is_utf8 {
            decode_pool_utf8(chunk, abs_off)?
        } else {
            decode_pool_utf16le(chunk, abs_off)?
        };
        strings.push(decoded);
    }

    Ok(StringPool { strings, is_utf8 })
}

/// Compact summary of a `RES_STRING_POOL_TYPE` chunk decoding at most `max_samples` non-empty
/// strings instead of materializing 50k–200k+ entries in `resources.arsc`.
pub(crate) struct StringPoolSummary {
    pub(crate) string_count: usize,
    pub(crate) is_utf8: bool,
    pub(crate) sample_strings: Vec<String>,
}

/// Parse only the header count, encoding flag, and up to `max_samples` non-empty sample strings
/// from an Android `RES_STRING_POOL_TYPE` (`0x0001`) chunk.
pub(crate) fn parse_string_pool_summary(
    chunk: &[u8],
    max_samples: usize,
) -> ApkResult<StringPoolSummary> {
    if chunk.len() < 28 {
        return Err(ApkError::InvalidManifest(format!(
            "string pool chunk truncated: {} bytes",
            chunk.len()
        )));
    }
    let chunk_type = read_u16_le(chunk, 0)?;
    if chunk_type != RES_STRING_POOL_TYPE {
        return Err(ApkError::InvalidManifest(format!(
            "expected string pool chunk 0x0001, found 0x{chunk_type:04x}"
        )));
    }
    let header_size = read_u16_le(chunk, 2)? as usize;
    let string_count = read_u32_le(chunk, 8)? as usize;
    let flags = read_u32_le(chunk, 16)?;
    let strings_start = read_u32_le(chunk, 20)? as usize;
    let is_utf8 = (flags & UTF8_FLAG) != 0;

    if header_size < 28 || header_size > chunk.len() {
        return Err(ApkError::InvalidManifest(format!(
            "invalid string pool header_size {header_size} (chunk len {})",
            chunk.len()
        )));
    }

    let offsets_bytes = string_count
        .checked_mul(4)
        .ok_or_else(|| ApkError::InvalidManifest("string pool count overflow".into()))?;
    let offsets_end = header_size
        .checked_add(offsets_bytes)
        .ok_or_else(|| ApkError::InvalidManifest("string pool offset table overflow".into()))?;
    if offsets_end > chunk.len() {
        return Err(ApkError::InvalidManifest(format!(
            "string pool offset table exceeds chunk size ({offsets_end} > {})",
            chunk.len()
        )));
    }

    let mut sample_strings = Vec::with_capacity(max_samples.min(string_count));
    for i in 0..string_count {
        if sample_strings.len() >= max_samples {
            break;
        }
        let rel_off = read_u32_le(chunk, header_size + i * 4)? as usize;
        let abs_off = strings_start.checked_add(rel_off).ok_or_else(|| {
            ApkError::InvalidManifest(format!("string pool offset overflow at index {i}"))
        })?;
        if abs_off >= chunk.len() {
            continue;
        }
        let decoded = if is_utf8 {
            decode_pool_utf8(chunk, abs_off)?
        } else {
            decode_pool_utf16le(chunk, abs_off)?
        };
        if !decoded.trim().is_empty() {
            sample_strings.push(decoded);
        }
    }

    Ok(StringPoolSummary {
        string_count,
        is_utf8,
        sample_strings,
    })
}

fn decode_pool_utf8(data: &[u8], start: usize) -> ApkResult<String> {
    let mut pos = start;
    // 1. UTF-16 code unit length (1 or 2 bytes)
    let b0 = *data
        .get(pos)
        .ok_or_else(|| ApkError::InvalidManifest("truncated UTF-8 string pool char len".into()))?;
    pos += 1;
    if (b0 & 0x80) != 0 {
        if pos >= data.len() {
            return Err(ApkError::InvalidManifest(
                "truncated 2-byte UTF-8 string pool char len".into(),
            ));
        }
        pos += 1;
    }

    // 2. UTF-8 byte length (1 or 2 bytes)
    let l0 = *data
        .get(pos)
        .ok_or_else(|| ApkError::InvalidManifest("truncated UTF-8 string pool byte len".into()))?;
    pos += 1;
    let byte_len = if (l0 & 0x80) != 0 {
        let l1 = *data.get(pos).ok_or_else(|| {
            ApkError::InvalidManifest("truncated 2-byte UTF-8 string pool byte len".into())
        })?;
        pos += 1;
        (((l0 & 0x7F) as usize) << 8) | (l1 as usize)
    } else {
        l0 as usize
    };

    let end = pos
        .checked_add(byte_len)
        .ok_or_else(|| ApkError::InvalidManifest("UTF-8 string length overflow".into()))?;
    let clamped_end = end.min(data.len());
    let slice = &data[pos..clamped_end];
    Ok(String::from_utf8_lossy(slice).into_owned())
}

fn decode_pool_utf16le(data: &[u8], start: usize) -> ApkResult<String> {
    let mut pos = start;
    let u0 = read_u16_le(data, pos)?;
    pos += 2;
    let char_len = if (u0 & 0x8000) != 0 {
        let u1 = read_u16_le(data, pos)?;
        pos += 2;
        (((u0 & 0x7FFF) as usize) << 16) | (u1 as usize)
    } else {
        u0 as usize
    };

    let byte_len = char_len
        .checked_mul(2)
        .ok_or_else(|| ApkError::InvalidManifest("UTF-16 string length overflow".into()))?;
    let end = pos
        .checked_add(byte_len)
        .ok_or_else(|| ApkError::InvalidManifest("UTF-16 string end overflow".into()))?;
    let clamped_end = end.min(data.len());
    let avail_units = (clamped_end - pos) / 2;
    let mut units = Vec::with_capacity(avail_units);
    for i in 0..avail_units {
        units.push(read_u16_le(data, pos + i * 2)?);
    }
    Ok(String::from_utf16_lossy(&units))
}

fn parse_binary_axml_dom(bytes: &[u8]) -> ApkResult<XmlElement> {
    if bytes.len() < 8 {
        return Err(ApkError::InvalidManifest("AXML buffer shorter than 8 bytes".into()));
    }
    let root_type = read_u16_le(bytes, 0)?;
    let root_header_size = read_u16_le(bytes, 2)? as usize;
    let root_chunk_size = read_u32_le(bytes, 4)? as usize;
    if root_type != RES_XML_TYPE {
        return Err(ApkError::InvalidManifest(format!(
            "unexpected AXML root type 0x{root_type:04x}"
        )));
    }
    if root_header_size < 8 || root_header_size > bytes.len() {
        return Err(ApkError::InvalidManifest(format!(
            "invalid AXML root header size {root_header_size}"
        )));
    }
    let limit = root_chunk_size.min(bytes.len());
    let mut offset = root_header_size;

    let mut string_pool = StringPool {
        strings: Vec::new(),
        is_utf8: false,
    };
    let mut resource_map: Vec<u32> = Vec::new();
    let mut ns_stack: Vec<(String, String)> = Vec::new(); // (uri, prefix)
    let mut pending_xmlns: Vec<(String, String)> = Vec::new(); // (prefix, uri)
    let mut element_stack: Vec<XmlElement> = Vec::new();
    let mut completed_root: Option<XmlElement> = None;

    while offset + 8 <= limit {
        let chunk_type = read_u16_le(bytes, offset)?;
        let header_size = read_u16_le(bytes, offset + 2)? as usize;
        let chunk_size = read_u32_le(bytes, offset + 4)? as usize;
        if chunk_size < 8 {
            return Err(ApkError::InvalidManifest(format!(
                "AXML chunk at offset {offset} has invalid size {chunk_size}"
            )));
        }
        let chunk_end = offset
            .checked_add(chunk_size)
            .ok_or_else(|| ApkError::InvalidManifest("AXML chunk size overflow".into()))?;
        if chunk_end > limit {
            break;
        }
        let chunk = &bytes[offset..chunk_end];
        if header_size > chunk.len() {
            return Err(ApkError::InvalidManifest(format!(
                "AXML chunk header_size {header_size} exceeds chunk_size {chunk_size}"
            )));
        }

        match chunk_type {
            RES_STRING_POOL_TYPE => {
                string_pool = parse_string_pool(chunk)?;
            }
            RES_XML_RESOURCE_MAP_TYPE => {
                let payload = &chunk[header_size..];
                let count = payload.len() / 4;
                resource_map.clear();
                resource_map.reserve(count);
                for i in 0..count {
                    resource_map.push(read_u32_le(payload, i * 4)?);
                }
            }
            RES_XML_START_NAMESPACE_TYPE => {
                if header_size + 8 <= chunk.len() {
                    let prefix_idx = read_u32_le(chunk, header_size)?;
                    let uri_idx = read_u32_le(chunk, header_size + 4)?;
                    let prefix = string_pool.get(prefix_idx).unwrap_or("").to_string();
                    let uri = string_pool.get(uri_idx).unwrap_or("").to_string();
                    ns_stack.push((uri.clone(), prefix.clone()));
                    pending_xmlns.push((prefix, uri));
                }
            }
            RES_XML_END_NAMESPACE_TYPE => {
                if header_size + 8 <= chunk.len() {
                    let prefix_idx = read_u32_le(chunk, header_size)?;
                    let uri_idx = read_u32_le(chunk, header_size + 4)?;
                    let prefix = string_pool.get(prefix_idx).unwrap_or("");
                    let uri = string_pool.get(uri_idx).unwrap_or("");
                    if let Some(pos) = ns_stack
                        .iter()
                        .rposition(|(u, p)| u == uri && p == prefix)
                    {
                        ns_stack.remove(pos);
                    }
                }
            }
            RES_XML_START_ELEMENT_TYPE => {
                if header_size + 20 > chunk.len() {
                    return Err(ApkError::InvalidManifest(
                        "truncated RES_XML_START_ELEMENT_TYPE chunk".into(),
                    ));
                }
                let ext = &chunk[header_size..];
                let elem_ns_idx = read_u32_le(ext, 0)?;
                let elem_name_idx = read_u32_le(ext, 4)?;
                let attr_start = read_u16_le(ext, 8)? as usize;
                let attr_size = read_u16_le(ext, 10)? as usize;
                let attr_count = read_u16_le(ext, 12)? as usize;

                let elem_ns_uri = string_pool.get(elem_ns_idx).filter(|s| !s.is_empty());
                let elem_ns_prefix = elem_ns_uri.and_then(|u| lookup_ns_prefix(&ns_stack, u));
                let elem_name = string_pool
                    .get(elem_name_idx)
                    .unwrap_or("unknown")
                    .to_string();

                let mut attrs = Vec::with_capacity(attr_count);
                let step = attr_size.max(20);
                for i in 0..attr_count {
                    let a_off = attr_start.saturating_add(i.saturating_mul(step));
                    if a_off + 20 > ext.len() {
                        break;
                    }
                    let a_ns_idx = read_u32_le(ext, a_off)?;
                    let a_name_idx = read_u32_le(ext, a_off + 4)?;
                    let a_raw_val_idx = read_u32_le(ext, a_off + 8)?;
                    let val_type = ext[a_off + 15];
                    let val_data = read_u32_le(ext, a_off + 16)?;

                    let mut attr_name = string_pool
                        .get(a_name_idx)
                        .unwrap_or("")
                        .to_string();
                    let res_id = resource_map.get(a_name_idx as usize).copied();
                    if attr_name.is_empty()
                        && let Some(id) = res_id
                    {
                        if let Some(known) = android_attr_name_from_res_id(id) {
                            attr_name = known.to_string();
                        } else {
                            attr_name = format!("attr_0x{id:08x}");
                        }
                    }

                    let a_ns_uri = string_pool
                        .get(a_ns_idx)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string)
                        .or_else(|| {
                            res_id
                                .filter(|id| (*id >> 24) == 0x01)
                                .map(|_| ANDROID_NS_URI.to_string())
                        });
                    let a_ns_prefix = a_ns_uri
                        .as_deref()
                        .and_then(|u| lookup_ns_prefix(&ns_stack, u))
                        .or_else(|| {
                            a_ns_uri
                                .as_deref()
                                .filter(|u| *u == ANDROID_NS_URI)
                                .map(|_| "android".to_string())
                        });

                    let raw_str = string_pool.get(a_raw_val_idx);
                    let (value, int_value, bool_value) =
                        decode_res_value(val_type, val_data, raw_str, &string_pool);

                    attrs.push(XmlAttr {
                        ns_uri: a_ns_uri,
                        ns_prefix: a_ns_prefix,
                        name: attr_name,
                        value,
                        int_value,
                        bool_value,
                    });
                }

                let elem = XmlElement {
                    ns_prefix: elem_ns_prefix,
                    name: elem_name,
                    xmlns_decls: std::mem::take(&mut pending_xmlns),
                    attrs,
                    children: Vec::new(),
                };
                element_stack.push(elem);
            }
            RES_XML_END_ELEMENT_TYPE => {
                if let Some(finished) = element_stack.pop() {
                    if let Some(parent) = element_stack.last_mut() {
                        parent.children.push(XmlNode::Element(finished));
                    } else {
                        completed_root = Some(finished);
                    }
                }
            }
            RES_XML_CDATA_TYPE if header_size + 12 <= chunk.len() => {
                let data_idx = read_u32_le(chunk, header_size)?;
                let val_type = chunk[header_size + 7];
                let val_data = read_u32_le(chunk, header_size + 8)?;
                let text = if let Some(s) = string_pool.get(data_idx) {
                    s.to_string()
                } else {
                    decode_res_value(val_type, val_data, None, &string_pool).0
                };
                if let Some(parent) = element_stack.last_mut() {
                    parent.children.push(XmlNode::Text(text));
                }
            }
            _ => {
                // Skip unknown chunk cleanly by chunk_size.
            }
        }

        offset = chunk_end;
    }

    // Close any unclosed elements gracefully (defensive against malformed APKs).
    while let Some(elem) = element_stack.pop() {
        if let Some(parent) = element_stack.last_mut() {
            parent.children.push(XmlNode::Element(elem));
        } else if completed_root.is_none() {
            completed_root = Some(elem);
        }
    }

    completed_root.ok_or_else(|| {
        ApkError::InvalidManifest("AXML stream contained no root XML element".into())
    })
}

fn lookup_ns_prefix(stack: &[(String, String)], uri: &str) -> Option<String> {
    stack
        .iter()
        .rev()
        .find(|(u, _)| u == uri)
        .map(|(_, p)| p.clone())
        .filter(|p| !p.is_empty())
}

/// Decode a typed Android `Res_value` into `(display_string, optional_i64, optional_bool)`.
pub(crate) fn decode_res_value(
    data_type: u8,
    data: u32,
    raw_str: Option<&str>,
    string_pool: &StringPool,
) -> (String, Option<i64>, Option<bool>) {
    match data_type {
        TYPE_NULL => {
            if data == 1 {
                ("@empty".to_string(), None, None)
            } else {
                ("@null".to_string(), None, None)
            }
        }
        TYPE_REFERENCE | TYPE_DYNAMIC_REFERENCE => {
            if data == 0 {
                ("@null".to_string(), Some(0), None)
            } else {
                (format!("@0x{data:08x}"), Some(i64::from(data)), None)
            }
        }
        TYPE_ATTRIBUTE | TYPE_DYNAMIC_ATTRIBUTE => {
            (format!("?0x{data:08x}"), Some(i64::from(data)), None)
        }
        TYPE_STRING => {
            let s = string_pool
                .get(data)
                .or(raw_str)
                .unwrap_or("")
                .to_string();
            let parsed_int = parse_int_like(&s);
            let parsed_bool = parse_bool_like(&s);
            (s, parsed_int, parsed_bool)
        }
        TYPE_FLOAT => {
            let f = f32::from_bits(data);
            (format_clean_float(f64::from(f)), None, None)
        }
        TYPE_DIMENSION => {
            let val = decode_complex_fixed(data);
            let unit = match data & 0x0F {
                0 => "px",
                1 => "dp",
                2 => "sp",
                3 => "pt",
                4 => "in",
                5 => "mm",
                _ => "px",
            };
            (format!("{}{unit}", format_clean_float(val)), None, None)
        }
        TYPE_FRACTION => {
            let val = decode_complex_fixed(data) * 100.0;
            let unit = match data & 0x0F {
                0 => "%",
                1 => "%p",
                _ => "%",
            };
            (format!("{}{unit}", format_clean_float(val)), None, None)
        }
        TYPE_INT_DEC => {
            let signed = data as i32;
            (signed.to_string(), Some(i64::from(signed)), None)
        }
        TYPE_INT_HEX => (format!("0x{data:x}"), Some(i64::from(data)), None),
        TYPE_INT_BOOLEAN => {
            let b = data != 0;
            (
                if b { "true" } else { "false" }.to_string(),
                Some(i64::from(b)),
                Some(b),
            )
        }
        TYPE_INT_COLOR_ARGB8 => (format!("#{data:08x}"), Some(i64::from(data)), None),
        TYPE_INT_COLOR_RGB8 => (
            format!("#{:06x}", data & 0x00FF_FFFF),
            Some(i64::from(data)),
            None,
        ),
        TYPE_INT_COLOR_ARGB4 => (format!("#{data:08x}"), Some(i64::from(data)), None),
        TYPE_INT_COLOR_RGB4 => (
            format!("#{:06x}", data & 0x00FF_FFFF),
            Some(i64::from(data)),
            None,
        ),
        _ => {
            if let Some(raw) = raw_str {
                (raw.to_string(), parse_int_like(raw), parse_bool_like(raw))
            } else {
                (format!("0x{data:08x}"), Some(i64::from(data)), None)
            }
        }
    }
}

fn decode_complex_fixed(data: u32) -> f64 {
    let mantissa = (data as i32) >> 8;
    let radix = (data >> 4) & 0x03;
    let divisor = match radix {
        0 => 1.0,
        1 => 128.0,
        2 => 32_768.0,
        3 => 8_388_608.0,
        _ => 1.0,
    };
    f64::from(mantissa) / divisor
}

fn format_clean_float(v: f64) -> String {
    if !v.is_finite() {
        return v.to_string();
    }
    let rounded = (v * 10_000.0).round() / 10_000.0;
    if (rounded.fract()).abs() < 1e-6 {
        format!("{}", rounded as i64)
    } else {
        let s = format!("{rounded:.4}");
        s.trim_end_matches('0').trim_end_matches('.').to_string()
    }
}

fn android_attr_name_from_res_id(res_id: u32) -> Option<&'static str> {
    match res_id {
        0x0101_0001 => Some("label"),
        0x0101_0002 => Some("icon"),
        0x0101_0003 => Some("name"),
        0x0101_0006 => Some("permission"),
        0x0101_000e => Some("enabled"),
        0x0101_000f => Some("debuggable"),
        0x0101_0010 => Some("exported"),
        0x0101_0018 => Some("authorities"),
        0x0101_020c => Some("minSdkVersion"),
        0x0101_021b => Some("versionCode"),
        0x0101_021c => Some("versionName"),
        0x0101_0270 => Some("targetSdkVersion"),
        0x0101_0271 => Some("maxSdkVersion"),
        0x0101_0280 => Some("allowBackup"),
        0x0101_04ec => Some("usesCleartextTraffic"),
        0x0101_0572 => Some("compileSdkVersion"),
        0x0101_0573 => Some("compileSdkVersionCodename"),
        0x0101_0576 => Some("versionCodeMajor"),
        _ => None,
    }
}

fn parse_plain_xml_dom(xml: &str) -> ApkResult<XmlElement> {
    let doc = roxmltree::Document::parse(xml)
        .map_err(|e| ApkError::InvalidManifest(format!("plain XML parse failed: {e}")))?;
    let root_node = doc.root_element();
    Ok(convert_roxml_element(root_node, true))
}

fn convert_roxml_element(node: roxmltree::Node<'_, '_>, is_root: bool) -> XmlElement {
    let mut ns_uri_to_prefix: HashMap<&str, &str> = HashMap::new();
    let mut xmlns_decls = Vec::new();
    for ns in node.namespaces() {
        let prefix = ns.name().unwrap_or("");
        ns_uri_to_prefix.insert(ns.uri(), prefix);
        if is_root {
            xmlns_decls.push((prefix.to_string(), ns.uri().to_string()));
        }
    }

    let ns_prefix = node
        .tag_name()
        .namespace()
        .and_then(|u| ns_uri_to_prefix.get(u).copied())
        .filter(|p| !p.is_empty())
        .map(str::to_string);

    let mut attrs = Vec::new();
    for attr in node.attributes() {
        let a_ns_uri = attr.namespace().map(str::to_string);
        let a_ns_prefix = attr
            .namespace()
            .and_then(|u| {
                ns_uri_to_prefix.get(u).copied().or_else(|| {
                    if u == ANDROID_NS_URI {
                        Some("android")
                    } else {
                        None
                    }
                })
            })
            .filter(|p| !p.is_empty())
            .map(str::to_string);
        let val = attr.value().to_string();
        attrs.push(XmlAttr {
            ns_uri: a_ns_uri,
            ns_prefix: a_ns_prefix,
            name: attr.name().to_string(),
            int_value: parse_int_like(&val),
            bool_value: parse_bool_like(&val),
            value: val,
        });
    }

    let mut children = Vec::new();
    for child in node.children() {
        if child.is_element() {
            children.push(XmlNode::Element(convert_roxml_element(child, false)));
        } else if child.is_text()
            && let Some(t) = child.text()
            && !t.trim().is_empty()
        {
            children.push(XmlNode::Text(t.to_string()));
        }
    }

    XmlElement {
        ns_prefix,
        name: node.tag_name().name().to_string(),
        xmlns_decls,
        attrs,
        children,
    }
}

fn parse_int_like(s: &str) -> Option<i64> {
    let trimmed = s.trim();
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        i64::from_str_radix(hex, 16).ok()
    } else {
        trimmed.parse::<i64>().ok()
    }
}

fn parse_bool_like(s: &str) -> Option<bool> {
    match s.trim().to_ascii_lowercase().as_str() {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    }
}

fn find_attr<'a>(elem: &'a XmlElement, local_name: &str) -> Option<&'a XmlAttr> {
    // Prefer android-namespaced attribute when present, otherwise match local name.
    elem.attrs
        .iter()
        .find(|a| a.name == local_name && a.ns_uri.as_deref() == Some(ANDROID_NS_URI))
        .or_else(|| elem.attrs.iter().find(|a| a.name == local_name))
}

fn resolve_component_name(package: &str, raw_name: &str) -> String {
    let trimmed = raw_name.trim();
    if trimmed.is_empty() || package.is_empty() {
        return trimmed.to_string();
    }
    if trimmed.starts_with('.') {
        format!("{package}{trimmed}")
    } else if !trimmed.contains('.') {
        format!("{package}.{trimmed}")
    } else {
        trimmed.to_string()
    }
}

fn extract_manifest_from_dom(root: &XmlElement, is_binary_axml: bool) -> ParsedManifest {
    let package = find_attr(root, "package")
        .map(|a| a.value.clone())
        .unwrap_or_default();

    let version_code_low = find_attr(root, "versionCode").and_then(|a| a.int_value);
    let version_code_major = find_attr(root, "versionCodeMajor").and_then(|a| a.int_value);
    let version_code = match (version_code_major, version_code_low) {
        (Some(hi), Some(lo)) => Some((hi << 32) | (lo & 0xFFFF_FFFF)),
        (None, Some(lo)) => Some(lo),
        (Some(hi), None) => Some(hi << 32),
        (None, None) => None,
    };

    let version_name = find_attr(root, "versionName")
        .map(|a| a.value.clone())
        .filter(|s| !s.is_empty());

    let mut compile_sdk = find_attr(root, "compileSdkVersion")
        .or_else(|| find_attr(root, "platformBuildVersionCode"))
        .and_then(|a| a.int_value)
        .and_then(|v| u32::try_from(v).ok());

    let mut min_sdk = None;
    let mut target_sdk = None;
    let mut debuggable = None;
    let mut allow_backup = None;
    let mut uses_cleartext_traffic = None;
    let mut application_label = None;
    let mut application_class = None;

    let mut permissions_map: BTreeMap<String, ManifestPermission> = BTreeMap::new();
    let mut components: Vec<ManifestComponent> = Vec::new();

    for node in &root.children {
        let XmlNode::Element(child) = node else {
            continue;
        };
        match child.name.as_str() {
            "uses-sdk" => {
                if let Some(v) = find_attr(child, "minSdkVersion")
                    .and_then(|a| a.int_value)
                    .and_then(|v| u32::try_from(v).ok())
                {
                    min_sdk = Some(v);
                }
                if let Some(v) = find_attr(child, "targetSdkVersion")
                    .and_then(|a| a.int_value)
                    .and_then(|v| u32::try_from(v).ok())
                {
                    target_sdk = Some(v);
                }
                if compile_sdk.is_none() {
                    compile_sdk = find_attr(child, "compileSdkVersion")
                        .and_then(|a| a.int_value)
                        .and_then(|v| u32::try_from(v).ok());
                }
            }
            "uses-permission" | "uses-permission-sdk-23" => {
                if let Some(name_attr) = find_attr(child, "name") {
                    let perm_name = name_attr.value.trim().to_string();
                    if !perm_name.is_empty() {
                        let max_sdk_version = find_attr(child, "maxSdkVersion")
                            .and_then(|a| a.int_value)
                            .and_then(|v| u32::try_from(v).ok());
                        let dangerous = is_dangerous_permission(&perm_name);
                        permissions_map.entry(perm_name.clone()).or_insert(ManifestPermission {
                            name: perm_name,
                            dangerous,
                            max_sdk_version,
                        });
                    }
                }
            }
            "application" => {
                debuggable = find_attr(child, "debuggable").and_then(|a| a.bool_value);
                allow_backup = find_attr(child, "allowBackup").and_then(|a| a.bool_value);
                uses_cleartext_traffic =
                    find_attr(child, "usesCleartextTraffic").and_then(|a| a.bool_value);
                application_label = find_attr(child, "label")
                    .map(|a| a.value.clone())
                    .filter(|s| !s.is_empty());
                application_class = find_attr(child, "name")
                    .map(|a| resolve_component_name(&package, &a.value))
                    .filter(|s| !s.is_empty());

                for app_child in &child.children {
                    let XmlNode::Element(comp_el) = app_child else {
                        continue;
                    };
                    let kind = match comp_el.name.as_str() {
                        "activity" | "activity-alias" => ComponentKind::Activity,
                        "service" => ComponentKind::Service,
                        "receiver" => ComponentKind::Receiver,
                        "provider" => ComponentKind::Provider,
                        _ => continue,
                    };
                    let raw_name = find_attr(comp_el, "name")
                        .map(|a| a.value.as_str())
                        .unwrap_or("");
                    let name = resolve_component_name(&package, raw_name);
                    let exported = find_attr(comp_el, "exported").and_then(|a| a.bool_value);
                    let permission = find_attr(comp_el, "permission")
                        .map(|a| a.value.clone())
                        .filter(|s| !s.is_empty());

                    let mut actions_set = BTreeSet::new();
                    for sub in &comp_el.children {
                        if let XmlNode::Element(filter) = sub
                            && filter.name == "intent-filter"
                        {
                            for fchild in &filter.children {
                                if let XmlNode::Element(act) = fchild
                                    && act.name == "action"
                                    && let Some(a) = find_attr(act, "name")
                                    && !a.value.trim().is_empty()
                                {
                                    actions_set.insert(a.value.trim().to_string());
                                }
                            }
                        }
                    }

                    components.push(ManifestComponent {
                        kind,
                        name,
                        exported,
                        permission,
                        intent_actions: actions_set.into_iter().collect(),
                    });
                }
            }
            _ => {}
        }
    }

    let pretty_xml = render_pretty_xml(root);

    ParsedManifest {
        package,
        version_code,
        version_name,
        min_sdk,
        target_sdk,
        compile_sdk,
        debuggable,
        allow_backup,
        uses_cleartext_traffic,
        application_label,
        application_class,
        permissions: permissions_map.into_values().collect(),
        components,
        pretty_xml,
        is_binary_axml,
    }
}

fn render_pretty_xml(root: &XmlElement) -> String {
    let mut out = String::with_capacity(2048);
    out.push_str("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n");
    write_element_indented(&mut out, root, 0);
    out
}

fn write_element_indented(out: &mut String, elem: &XmlElement, depth: usize) {
    for _ in 0..depth {
        out.push_str("  ");
    }
    out.push('<');
    if let Some(prefix) = &elem.ns_prefix {
        let _ = write!(out, "{prefix}:");
    }
    out.push_str(&elem.name);

    for (prefix, uri) in &elem.xmlns_decls {
        if prefix.is_empty() {
            let _ = write!(out, " xmlns=\"{}\"", escape_xml_attr(uri));
        } else {
            let _ = write!(out, " xmlns:{prefix}=\"{}\"", escape_xml_attr(uri));
        }
    }

    for attr in &elem.attrs {
        out.push(' ');
        if let Some(prefix) = &attr.ns_prefix {
            let _ = write!(out, "{prefix}:");
        }
        let _ = write!(out, "{}=\"{}\"", attr.name, escape_xml_attr(&attr.value));
    }

    if elem.children.is_empty() {
        out.push_str(" />\n");
        return;
    }

    // Inline text-only element when single short text child.
    if elem.children.len() == 1
        && let XmlNode::Text(text) = &elem.children[0]
    {
        let _ = write!(out, ">{}</", escape_xml_text(text));
        if let Some(prefix) = &elem.ns_prefix {
            let _ = write!(out, "{prefix}:");
        }
        let _ = writeln!(out, "{}>", elem.name);
        return;
    }

    out.push_str(">\n");
    for child in &elem.children {
        match child {
            XmlNode::Element(sub) => write_element_indented(out, sub, depth + 1),
            XmlNode::Text(text) => {
                for _ in 0..=depth {
                    out.push_str("  ");
                }
                let _ = writeln!(out, "{}", escape_xml_text(text));
            }
        }
    }

    for _ in 0..depth {
        out.push_str("  ");
    }
    out.push_str("</");
    if let Some(prefix) = &elem.ns_prefix {
        let _ = write!(out, "{prefix}:");
    }
    let _ = writeln!(out, "{}>", elem.name);
}

fn escape_xml_attr(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            other => out.push(other),
        }
    }
    out
}

fn escape_xml_text(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            other => out.push(other),
        }
    }
    out
}

fn read_u16_le(buf: &[u8], off: usize) -> ApkResult<u16> {
    let slice = buf
        .get(off..off + 2)
        .ok_or_else(|| ApkError::InvalidManifest(format!("unexpected EOF reading u16 at {off}")))?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32_le(buf: &[u8], off: usize) -> ApkResult<u32> {
    let slice = buf
        .get(off..off + 4)
        .ok_or_else(|| ApkError::InvalidManifest(format!("unexpected EOF reading u32 at {off}")))?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

// ============================================================================
// Pure-Rust Binary AXML Encoder (for spec-compliant demo APKs & unit tests)
// ============================================================================

/// Typed attribute value for building valid Android Binary XML (`Res_value`).
#[derive(Debug, Clone)]
pub enum AxmlBuildValue {
    String(String),
    IntDec(i32),
    IntHex(u32),
    Bool(bool),
    Reference(u32),
    Float(f32),
    Dimension(u32),
    Fraction(u32),
    ColorArgb8(u32),
}

/// Attribute definition for [`AxmlBuildElement`].
#[derive(Debug, Clone)]
pub struct AxmlBuildAttr {
    pub android_ns: bool,
    pub name: String,
    pub res_id: Option<u32>,
    pub value: AxmlBuildValue,
}

impl AxmlBuildAttr {
    pub fn plain_str(name: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            android_ns: false,
            name: name.into(),
            res_id: None,
            value: AxmlBuildValue::String(value.into()),
        }
    }

    pub fn android_str(name: impl Into<String>, res_id: u32, value: impl Into<String>) -> Self {
        Self {
            android_ns: true,
            name: name.into(),
            res_id: Some(res_id),
            value: AxmlBuildValue::String(value.into()),
        }
    }

    pub fn android_int(name: impl Into<String>, res_id: u32, value: i32) -> Self {
        Self {
            android_ns: true,
            name: name.into(),
            res_id: Some(res_id),
            value: AxmlBuildValue::IntDec(value),
        }
    }

    pub fn android_bool(name: impl Into<String>, res_id: u32, value: bool) -> Self {
        Self {
            android_ns: true,
            name: name.into(),
            res_id: Some(res_id),
            value: AxmlBuildValue::Bool(value),
        }
    }
}

/// XML element definition for encoding into binary AXML via [`encode_axml`].
#[derive(Debug, Clone)]
pub struct AxmlBuildElement {
    pub name: String,
    pub attrs: Vec<AxmlBuildAttr>,
    pub children: Vec<AxmlBuildElement>,
    pub cdata: Option<String>,
}

impl AxmlBuildElement {
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            attrs: Vec::new(),
            children: Vec::new(),
            cdata: None,
        }
    }

    pub fn attr(mut self, attr: AxmlBuildAttr) -> Self {
        self.attrs.push(attr);
        self
    }

    pub fn child(mut self, child: AxmlBuildElement) -> Self {
        self.children.push(child);
        self
    }

    pub fn with_cdata(mut self, text: impl Into<String>) -> Self {
        self.cdata = Some(text.into());
        self
    }
}

struct StringPoolBuilder {
    // Strings that have an Android resource ID come first so the resource map aligns 1:1.
    res_entries: Vec<(String, u32)>,
    plain_entries: Vec<String>,
    index_map: HashMap<String, u32>,
}

impl StringPoolBuilder {
    fn new() -> Self {
        Self {
            res_entries: Vec::new(),
            plain_entries: Vec::new(),
            index_map: HashMap::new(),
        }
    }

    fn collect_res_ids(&mut self, elem: &AxmlBuildElement) {
        for attr in &elem.attrs {
            if let Some(res_id) = attr.res_id
                && !self.res_entries.iter().any(|(n, _)| n == &attr.name)
            {
                self.res_entries.push((attr.name.clone(), res_id));
            }
        }
        for c in &elem.children {
            self.collect_res_ids(c);
        }
    }

    fn finalize_res_indices(&mut self) {
        for (idx, (name, _)) in self.res_entries.iter().enumerate() {
            self.index_map.insert(name.clone(), idx as u32);
        }
    }

    fn intern(&mut self, s: &str) -> u32 {
        if let Some(&idx) = self.index_map.get(s) {
            return idx;
        }
        let idx = (self.res_entries.len() + self.plain_entries.len()) as u32;
        self.plain_entries.push(s.to_string());
        self.index_map.insert(s.to_string(), idx);
        idx
    }

    fn all_strings(&self) -> Vec<&str> {
        self.res_entries
            .iter()
            .map(|(s, _)| s.as_str())
            .chain(self.plain_entries.iter().map(String::as_str))
            .collect()
    }

    fn res_ids(&self) -> Vec<u32> {
        self.res_entries.iter().map(|(_, id)| *id).collect()
    }
}

/// Encode an [`AxmlBuildElement`] tree into a spec-compliant Android Binary XML (`RES_XML_TYPE`)
/// buffer using either a UTF-8 (`utf8_strings = true`) or UTF-16LE (`utf8_strings = false`)
/// string pool.
pub fn encode_axml(root: &AxmlBuildElement, utf8_strings: bool) -> Vec<u8> {
    let mut pool = StringPoolBuilder::new();
    pool.collect_res_ids(root);
    pool.finalize_res_indices();

    let ns_prefix_idx = pool.intern("android");
    let ns_uri_idx = pool.intern(ANDROID_NS_URI);

    fn intern_tree(pool: &mut StringPoolBuilder, elem: &AxmlBuildElement) {
        pool.intern(&elem.name);
        for attr in &elem.attrs {
            pool.intern(&attr.name);
            if let AxmlBuildValue::String(ref s) = attr.value {
                pool.intern(s);
            }
        }
        if let Some(ref text) = elem.cdata {
            pool.intern(text);
        }
        for c in &elem.children {
            intern_tree(pool, c);
        }
    }
    intern_tree(&mut pool, root);

    let sp_chunk = encode_string_pool_chunk(&pool.all_strings(), utf8_strings);
    let res_ids = pool.res_ids();
    let res_map_chunk = if res_ids.is_empty() {
        Vec::new()
    } else {
        let mut buf = Vec::with_capacity(8 + res_ids.len() * 4);
        buf.extend_from_slice(&RES_XML_RESOURCE_MAP_TYPE.to_le_bytes());
        buf.extend_from_slice(&8u16.to_le_bytes());
        buf.extend_from_slice(&((8 + res_ids.len() * 4) as u32).to_le_bytes());
        for id in res_ids {
            buf.extend_from_slice(&id.to_le_bytes());
        }
        buf
    };

    let mut body = Vec::new();
    body.extend_from_slice(&sp_chunk);
    body.extend_from_slice(&res_map_chunk);

    // START_NAMESPACE
    write_xml_ns_chunk(
        &mut body,
        RES_XML_START_NAMESPACE_TYPE,
        1,
        ns_prefix_idx,
        ns_uri_idx,
    );

    let mut line_no = 2u32;
    encode_element_chunks(&mut body, root, &pool, ns_uri_idx, &mut line_no);

    // END_NAMESPACE
    write_xml_ns_chunk(
        &mut body,
        RES_XML_END_NAMESPACE_TYPE,
        line_no,
        ns_prefix_idx,
        ns_uri_idx,
    );

    let total_size = (8 + body.len()) as u32;
    let mut out = Vec::with_capacity(total_size as usize);
    out.extend_from_slice(&RES_XML_TYPE.to_le_bytes());
    out.extend_from_slice(&8u16.to_le_bytes());
    out.extend_from_slice(&total_size.to_le_bytes());
    out.extend_from_slice(&body);
    out
}

pub(crate) fn encode_string_pool_chunk(strings: &[&str], utf8_strings: bool) -> Vec<u8> {
    let mut offsets: Vec<u32> = Vec::with_capacity(strings.len());
    let mut blob: Vec<u8> = Vec::new();

    for &s in strings {
        offsets.push(blob.len() as u32);
        if utf8_strings {
            let utf16_len = s.encode_utf16().count();
            write_utf8_pool_len(&mut blob, utf16_len);
            write_utf8_pool_len(&mut blob, s.len());
            blob.extend_from_slice(s.as_bytes());
            blob.push(0);
        } else {
            let units: Vec<u16> = s.encode_utf16().collect();
            let char_len = units.len();
            if char_len > 0x7FFF {
                let hi = ((char_len >> 16) as u16) | 0x8000;
                let lo = (char_len & 0xFFFF) as u16;
                blob.extend_from_slice(&hi.to_le_bytes());
                blob.extend_from_slice(&lo.to_le_bytes());
            } else {
                blob.extend_from_slice(&(char_len as u16).to_le_bytes());
            }
            for u in units {
                blob.extend_from_slice(&u.to_le_bytes());
            }
            blob.extend_from_slice(&0u16.to_le_bytes());
        }
    }
    while !blob.len().is_multiple_of(4) {
        blob.push(0);
    }

    let header_size = 28u16;
    let strings_start = (header_size as usize + offsets.len() * 4) as u32;
    let chunk_size = strings_start + blob.len() as u32;
    let flags = if utf8_strings { UTF8_FLAG } else { 0 };

    let mut out = Vec::with_capacity(chunk_size as usize);
    out.extend_from_slice(&RES_STRING_POOL_TYPE.to_le_bytes());
    out.extend_from_slice(&header_size.to_le_bytes());
    out.extend_from_slice(&chunk_size.to_le_bytes());
    out.extend_from_slice(&(strings.len() as u32).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // style_count
    out.extend_from_slice(&flags.to_le_bytes());
    out.extend_from_slice(&strings_start.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // styles_start
    for off in offsets {
        out.extend_from_slice(&off.to_le_bytes());
    }
    out.extend_from_slice(&blob);
    out
}

fn write_utf8_pool_len(out: &mut Vec<u8>, len: usize) {
    if len > 0x7F {
        out.push((((len >> 8) & 0x7F) as u8) | 0x80);
        out.push((len & 0xFF) as u8);
    } else {
        out.push(len as u8);
    }
}

fn write_xml_ns_chunk(
    out: &mut Vec<u8>,
    chunk_type: u16,
    line_no: u32,
    prefix_idx: u32,
    uri_idx: u32,
) {
    out.extend_from_slice(&chunk_type.to_le_bytes());
    out.extend_from_slice(&16u16.to_le_bytes());
    out.extend_from_slice(&24u32.to_le_bytes());
    out.extend_from_slice(&line_no.to_le_bytes());
    out.extend_from_slice(&NO_INDEX.to_le_bytes());
    out.extend_from_slice(&prefix_idx.to_le_bytes());
    out.extend_from_slice(&uri_idx.to_le_bytes());
}

fn encode_element_chunks(
    out: &mut Vec<u8>,
    elem: &AxmlBuildElement,
    pool: &StringPoolBuilder,
    ns_uri_idx: u32,
    line_no: &mut u32,
) {
    let elem_name_idx = pool.index_map.get(&elem.name).copied().unwrap_or(0);
    let attr_count = elem.attrs.len();
    let chunk_size = (16 + 20 + attr_count * 20) as u32;

    // START_ELEMENT
    out.extend_from_slice(&RES_XML_START_ELEMENT_TYPE.to_le_bytes());
    out.extend_from_slice(&16u16.to_le_bytes());
    out.extend_from_slice(&chunk_size.to_le_bytes());
    out.extend_from_slice(&line_no.to_le_bytes());
    out.extend_from_slice(&NO_INDEX.to_le_bytes());

    out.extend_from_slice(&NO_INDEX.to_le_bytes()); // ns
    out.extend_from_slice(&elem_name_idx.to_le_bytes());
    out.extend_from_slice(&20u16.to_le_bytes()); // attributeStart
    out.extend_from_slice(&20u16.to_le_bytes()); // attributeSize
    out.extend_from_slice(&(attr_count as u16).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // idIndex
    out.extend_from_slice(&0u16.to_le_bytes()); // classIndex
    out.extend_from_slice(&0u16.to_le_bytes()); // styleIndex

    for attr in &elem.attrs {
        let a_ns = if attr.android_ns { ns_uri_idx } else { NO_INDEX };
        let a_name = pool.index_map.get(&attr.name).copied().unwrap_or(0);
        let (raw_val, data_type, data) = match &attr.value {
            AxmlBuildValue::String(s) => {
                let s_idx = pool.index_map.get(s).copied().unwrap_or(0);
                (s_idx, TYPE_STRING, s_idx)
            }
            AxmlBuildValue::IntDec(v) => (NO_INDEX, TYPE_INT_DEC, *v as u32),
            AxmlBuildValue::IntHex(v) => (NO_INDEX, TYPE_INT_HEX, *v),
            AxmlBuildValue::Bool(b) => (NO_INDEX, TYPE_INT_BOOLEAN, if *b { 0xFFFF_FFFF } else { 0 }),
            AxmlBuildValue::Reference(r) => (NO_INDEX, TYPE_REFERENCE, *r),
            AxmlBuildValue::Float(f) => (NO_INDEX, TYPE_FLOAT, f.to_bits()),
            AxmlBuildValue::Dimension(d) => (NO_INDEX, TYPE_DIMENSION, *d),
            AxmlBuildValue::Fraction(f) => (NO_INDEX, TYPE_FRACTION, *f),
            AxmlBuildValue::ColorArgb8(c) => (NO_INDEX, TYPE_INT_COLOR_ARGB8, *c),
        };

        out.extend_from_slice(&a_ns.to_le_bytes());
        out.extend_from_slice(&a_name.to_le_bytes());
        out.extend_from_slice(&raw_val.to_le_bytes());
        out.extend_from_slice(&8u16.to_le_bytes()); // Res_value.size
        out.push(0); // res0
        out.push(data_type);
        out.extend_from_slice(&data.to_le_bytes());
    }
    *line_no += 1;

    if let Some(ref cdata) = elem.cdata {
        let s_idx = pool.index_map.get(cdata).copied().unwrap_or(0);
        out.extend_from_slice(&RES_XML_CDATA_TYPE.to_le_bytes());
        out.extend_from_slice(&16u16.to_le_bytes());
        out.extend_from_slice(&28u32.to_le_bytes());
        out.extend_from_slice(&line_no.to_le_bytes());
        out.extend_from_slice(&NO_INDEX.to_le_bytes());
        out.extend_from_slice(&s_idx.to_le_bytes());
        out.extend_from_slice(&8u16.to_le_bytes());
        out.push(0);
        out.push(TYPE_STRING);
        out.extend_from_slice(&s_idx.to_le_bytes());
        *line_no += 1;
    }

    for child in &elem.children {
        encode_element_chunks(out, child, pool, ns_uri_idx, line_no);
    }

    // END_ELEMENT
    out.extend_from_slice(&RES_XML_END_ELEMENT_TYPE.to_le_bytes());
    out.extend_from_slice(&16u16.to_le_bytes());
    out.extend_from_slice(&24u32.to_le_bytes());
    out.extend_from_slice(&line_no.to_le_bytes());
    out.extend_from_slice(&NO_INDEX.to_le_bytes());
    out.extend_from_slice(&NO_INDEX.to_le_bytes()); // ns
    out.extend_from_slice(&elem_name_idx.to_le_bytes());
    *line_no += 1;
}
