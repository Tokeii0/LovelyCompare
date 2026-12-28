//! Pure-Rust Android `resources.arsc` (`RES_TABLE_TYPE`) forensic header, global string-pool,
//! and package table summary parser.

use serde::{Deserialize, Serialize};

use crate::axml::{
    RES_STRING_POOL_TYPE, RES_TABLE_TYPE, encode_string_pool_chunk, parse_string_pool,
};
use crate::{ApkError, ApkResult};

const RES_TABLE_PACKAGE_TYPE: u16 = 0x0200;
const RES_TABLE_TYPE_TYPE: u16 = 0x0201;
const RES_TABLE_TYPE_SPEC_TYPE: u16 = 0x0202;

/// Summary of a resource package block (`RES_TABLE_PACKAGE_TYPE`) inside `resources.arsc`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourcePackageInfo {
    pub id: u32,
    pub name: String,
    pub type_spec_count: usize,
    pub type_config_count: usize,
}

/// High-level forensic summary of `resources.arsc`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourcesArscSummary {
    pub file_size: u64,
    pub package_count: u32,
    pub packages: Vec<ResourcePackageInfo>,
    pub string_pool_count: usize,
    pub string_pool_utf8: bool,
    pub total_type_specs: usize,
    pub total_type_configs: usize,
    pub sample_strings: Vec<String>,
}

/// Parse an Android `resources.arsc` binary table into a [`ResourcesArscSummary`].
pub fn parse_resources_arsc(bytes: &[u8]) -> ApkResult<ResourcesArscSummary> {
    if bytes.len() < 12 {
        return Err(ApkError::InvalidResources(format!(
            "resources.arsc truncated: {} bytes",
            bytes.len()
        )));
    }
    let chunk_type = read_u16_le(bytes, 0)?;
    if chunk_type != RES_TABLE_TYPE {
        return Err(ApkError::InvalidResources(format!(
            "expected RES_TABLE_TYPE (0x0002), found 0x{chunk_type:04x}"
        )));
    }
    let header_size = read_u16_le(bytes, 2)? as usize;
    let chunk_size = read_u32_le(bytes, 4)? as usize;
    let package_count = read_u32_le(bytes, 8)?;

    if header_size < 12 || header_size > bytes.len() {
        return Err(ApkError::InvalidResources(format!(
            "invalid resources.arsc header size {header_size}"
        )));
    }

    let limit = chunk_size.min(bytes.len());
    let mut offset = header_size;

    let mut string_pool_count = 0usize;
    let mut string_pool_utf8 = false;
    let mut sample_strings = Vec::new();
    let mut packages = Vec::new();
    let mut total_type_specs = 0usize;
    let mut total_type_configs = 0usize;

    while offset + 8 <= limit {
        let sub_type = read_u16_le(bytes, offset)?;
        let sub_header_size = read_u16_le(bytes, offset + 2)? as usize;
        let sub_size = read_u32_le(bytes, offset + 4)? as usize;
        if sub_size < 8 {
            break;
        }
        let Some(sub_end) = offset.checked_add(sub_size) else {
            break;
        };
        if sub_end > limit {
            break;
        }
        let sub_chunk = &bytes[offset..sub_end];

        match sub_type {
            RES_STRING_POOL_TYPE if string_pool_count == 0 => {
                let pool = parse_string_pool(sub_chunk)?;
                string_pool_count = pool.strings.len();
                string_pool_utf8 = pool.is_utf8;
                sample_strings = pool
                    .strings
                    .into_iter()
                    .filter(|s| !s.trim().is_empty())
                    .take(64)
                    .collect();
            }
            RES_TABLE_PACKAGE_TYPE => {
                if let Some(pkg) = parse_package_chunk(sub_chunk, sub_header_size) {
                    total_type_specs += pkg.type_spec_count;
                    total_type_configs += pkg.type_config_count;
                    packages.push(pkg);
                }
            }
            _ => {}
        }

        offset = sub_end;
    }

    Ok(ResourcesArscSummary {
        file_size: bytes.len() as u64,
        package_count,
        packages,
        string_pool_count,
        string_pool_utf8,
        total_type_specs,
        total_type_configs,
        sample_strings,
    })
}

fn parse_package_chunk(chunk: &[u8], header_size: usize) -> Option<ResourcePackageInfo> {
    // ResTable_package header: 8 (ResChunk) + 4 (id) + 256 (name UTF-16LE[128]) = 268 minimum.
    if chunk.len() < 268 || header_size > chunk.len() {
        return None;
    }
    let id = read_u32_le(chunk, 8).ok()?;
    let mut name_units = Vec::with_capacity(128);
    for i in 0..128 {
        let u = read_u16_le(chunk, 12 + i * 2).ok()?;
        if u == 0 {
            break;
        }
        name_units.push(u);
    }
    let name = String::from_utf16_lossy(&name_units);

    let mut type_spec_count = 0usize;
    let mut type_config_count = 0usize;
    let mut off = header_size;
    while off + 8 <= chunk.len() {
        let Ok(t) = read_u16_le(chunk, off) else {
            break;
        };
        let Ok(sz) = read_u32_le(chunk, off + 4) else {
            break;
        };
        let sz = sz as usize;
        if sz < 8 {
            break;
        }
        let Some(next) = off.checked_add(sz) else {
            break;
        };
        if next > chunk.len() {
            break;
        }
        match t {
            RES_TABLE_TYPE_SPEC_TYPE => type_spec_count += 1,
            RES_TABLE_TYPE_TYPE => type_config_count += 1,
            _ => {}
        }
        off = next;
    }

    Some(ResourcePackageInfo {
        id,
        name,
        type_spec_count,
        type_config_count,
    })
}

/// Build a minimal spec-valid `resources.arsc` table for demo APKs and unit tests.
pub fn build_resources_arsc(
    package_name: &str,
    global_strings: &[&str],
    utf8_strings: bool,
) -> Vec<u8> {
    let sp = encode_string_pool_chunk(global_strings, utf8_strings);

    // Build a valid ResTable_package chunk (288-byte header + empty type/key string pools + 1 type_spec).
    let type_sp = encode_string_pool_chunk(&["string", "drawable"], utf8_strings);
    let key_sp = encode_string_pool_chunk(&["app_name", "ic_launcher"], utf8_strings);

    let pkg_header_size = 288u16;
    let type_strings_off = pkg_header_size as u32;
    let key_strings_off = type_strings_off + type_sp.len() as u32;

    // Minimal RES_TABLE_TYPE_SPEC_TYPE chunk (16-byte header + 1 u32 entry flag = 20 bytes)
    let mut type_spec = Vec::with_capacity(20);
    type_spec.extend_from_slice(&RES_TABLE_TYPE_SPEC_TYPE.to_le_bytes());
    type_spec.extend_from_slice(&16u16.to_le_bytes());
    type_spec.extend_from_slice(&20u32.to_le_bytes());
    type_spec.push(1); // id
    type_spec.push(0); // res0
    type_spec.extend_from_slice(&0u16.to_le_bytes()); // res1
    type_spec.extend_from_slice(&1u32.to_le_bytes()); // entryCount
    type_spec.extend_from_slice(&0u32.to_le_bytes()); // config flags

    let pkg_size =
        pkg_header_size as u32 + type_sp.len() as u32 + key_sp.len() as u32 + type_spec.len() as u32;
    let mut pkg = Vec::with_capacity(pkg_size as usize);
    pkg.extend_from_slice(&RES_TABLE_PACKAGE_TYPE.to_le_bytes());
    pkg.extend_from_slice(&pkg_header_size.to_le_bytes());
    pkg.extend_from_slice(&pkg_size.to_le_bytes());
    pkg.extend_from_slice(&0x7Fu32.to_le_bytes()); // app package id 0x7f
    let mut name_utf16: Vec<u16> = package_name.encode_utf16().take(127).collect();
    name_utf16.resize(128, 0);
    for u in name_utf16 {
        pkg.extend_from_slice(&u.to_le_bytes());
    }
    pkg.extend_from_slice(&type_strings_off.to_le_bytes());
    pkg.extend_from_slice(&2u32.to_le_bytes()); // lastPublicType
    pkg.extend_from_slice(&key_strings_off.to_le_bytes());
    pkg.extend_from_slice(&2u32.to_le_bytes()); // lastPublicKey
    pkg.extend_from_slice(&0u32.to_le_bytes()); // typeIdOffset
    pkg.extend_from_slice(&type_sp);
    pkg.extend_from_slice(&key_sp);
    pkg.extend_from_slice(&type_spec);

    let total_size = 12u32 + sp.len() as u32 + pkg.len() as u32;
    let mut out = Vec::with_capacity(total_size as usize);
    out.extend_from_slice(&RES_TABLE_TYPE.to_le_bytes());
    out.extend_from_slice(&12u16.to_le_bytes());
    out.extend_from_slice(&total_size.to_le_bytes());
    out.extend_from_slice(&1u32.to_le_bytes()); // package_count
    out.extend_from_slice(&sp);
    out.extend_from_slice(&pkg);
    out
}

fn read_u16_le(buf: &[u8], off: usize) -> ApkResult<u16> {
    let s = buf
        .get(off..off + 2)
        .ok_or_else(|| ApkError::InvalidResources(format!("EOF reading u16 at {off}")))?;
    Ok(u16::from_le_bytes([s[0], s[1]]))
}

fn read_u32_le(buf: &[u8], off: usize) -> ApkResult<u32> {
    let s = buf
        .get(off..off + 4)
        .ok_or_else(|| ApkError::InvalidResources(format!("EOF reading u32 at {off}")))?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}
