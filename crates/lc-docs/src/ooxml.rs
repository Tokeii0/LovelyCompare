//! Shared pure-Rust OOXML ZIP container, XML namespace-agnostic helpers, forensic hashing,
//! and `docProps/core.xml` + `docProps/app.xml` metadata extraction used by both DOCX and PPTX.

use std::fmt::Write as _;
use std::io::{Cursor, Read};

use roxmltree::Node;
use sha2::Digest as _;
use zip::ZipArchive;

use crate::model::DocMetadata;
use crate::{DocsError, DocsResult};

/// Defensive ZIP-bomb cap per single XML part (64 MiB uncompressed).
pub const MAX_XML_PART_BYTES: u64 = 64 * 1024 * 1024;

/// Compute lowercase hex `(sha256, blake3)` cryptographic digests for chain-of-custody verification.
pub fn compute_hashes(bytes: &[u8]) -> (String, String) {
    let sha_bytes = sha2::Sha256::digest(bytes);
    let mut sha256 = String::with_capacity(64);
    for b in sha_bytes {
        let _ = write!(sha256, "{b:02x}");
    }
    let blake3 = blake3::hash(bytes).to_hex().to_string();
    (sha256, blake3)
}

/// Open an OOXML ZIP container from raw bytes.
pub fn open_ooxml_zip(bytes: &[u8]) -> DocsResult<ZipArchive<Cursor<&[u8]>>> {
    ZipArchive::new(Cursor::new(bytes))
        .map_err(|e| DocsError::InvalidDocument(format!("invalid OOXML ZIP archive: {e}")))
}

/// Read an optional UTF-8 XML entry from a ZIP archive (case-insensitive fallback lookup),
/// enforcing [`MAX_XML_PART_BYTES`] to guard against ZIP bombs.
pub fn read_zip_text_optional(
    archive: &mut ZipArchive<Cursor<&[u8]>>,
    target_path: &str,
) -> DocsResult<Option<String>> {
    let normalized = target_path.trim_start_matches('/');
    let matched_name = if archive.by_name(normalized).is_ok() {
        Some(normalized.to_string())
    } else {
        let lower_target = normalized.to_ascii_lowercase();
        archive
            .file_names()
            .flatten()
            .find(|n| n.trim_start_matches('/').to_ascii_lowercase() == lower_target)
            .map(|n| n.into_owned())
    };

    let Some(entry_name) = matched_name else {
        return Ok(None);
    };

    let entry = archive
        .by_name(&entry_name)
        .map_err(|e| DocsError::Parse(format!("failed to open ZIP entry '{entry_name}': {e}")))?;

    let mut limited = entry.take(MAX_XML_PART_BYTES + 1);
    let mut buf = Vec::new();
    limited
        .read_to_end(&mut buf)
        .map_err(|e| DocsError::Parse(format!("failed to read ZIP entry '{entry_name}': {e}")))?;

    if buf.len() as u64 > MAX_XML_PART_BYTES {
        return Err(DocsError::InvalidDocument(format!(
            "OOXML part '{entry_name}' exceeds maximum safe uncompressed limit ({MAX_XML_PART_BYTES} bytes)"
        )));
    }

    let raw = String::from_utf8(buf)
        .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned());
    let cleaned = raw.strip_prefix('\u{feff}').unwrap_or(&raw).to_string();
    Ok(Some(cleaned))
}

/// Check whether an XML element node matches `local_name` regardless of namespace prefix.
pub fn has_tag(node: Node<'_, '_>, local_name: &str) -> bool {
    node.is_element() && node.tag_name().name() == local_name
}

/// Read an attribute by its local name regardless of XML namespace prefix (e.g., `w:author` -> `"author"`).
pub fn attr_local<'a>(node: Node<'a, 'a>, local_name: &str) -> Option<&'a str> {
    node.attributes()
        .find(|a| a.name() == local_name)
        .map(|a| a.value())
}

/// Extract normalized forensic metadata from `docProps/core.xml` and `docProps/app.xml`.
pub fn parse_ooxml_metadata(
    archive: &mut ZipArchive<Cursor<&[u8]>>,
    warnings: &mut Vec<String>,
) -> DocsResult<DocMetadata> {
    let mut meta = DocMetadata::default();

    if let Some(core_xml) = read_zip_text_optional(archive, "docProps/core.xml")? {
        match roxmltree::Document::parse(&core_xml) {
            Ok(doc) => {
                for node in doc.descendants().filter(|n| n.is_element()) {
                    let Some(val) = node.text().map(str::trim).filter(|s| !s.is_empty()) else {
                        continue;
                    };
                    match node.tag_name().name() {
                        "title" => meta.title = Some(val.to_string()),
                        "subject" => meta.subject = Some(val.to_string()),
                        "creator" => meta.creator = Some(val.to_string()),
                        "keywords" => meta.keywords = Some(val.to_string()),
                        "description" => meta.description = Some(val.to_string()),
                        "lastModifiedBy" => meta.last_modified_by = Some(val.to_string()),
                        "revision" => meta.revision = Some(val.to_string()),
                        "created" => meta.created = Some(val.to_string()),
                        "modified" => meta.modified = Some(val.to_string()),
                        "category" => {
                            meta.extra.insert("Category".to_string(), val.to_string());
                        }
                        "contentStatus" => {
                            meta.extra
                                .insert("Content Status".to_string(), val.to_string());
                        }
                        _ => {}
                    }
                }
            }
            Err(err) => warnings.push(format!("failed to parse docProps/core.xml: {err}")),
        }
    }

    if let Some(app_xml) = read_zip_text_optional(archive, "docProps/app.xml")? {
        match roxmltree::Document::parse(&app_xml) {
            Ok(doc) => {
                for node in doc.descendants().filter(|n| n.is_element()) {
                    let Some(val) = node.text().map(str::trim).filter(|s| !s.is_empty()) else {
                        continue;
                    };
                    match node.tag_name().name() {
                        "Application" => meta.application = Some(val.to_string()),
                        "AppVersion" => meta.app_version = Some(val.to_string()),
                        "Pages" => {
                            if let Ok(p) = val.parse::<u32>() {
                                meta.pages = Some(p);
                            }
                        }
                        "Slides" => {
                            if let Ok(s) = val.parse::<u32>() {
                                if meta.pages.is_none() {
                                    meta.pages = Some(s);
                                }
                                meta.extra.insert("Slides".to_string(), s.to_string());
                            }
                        }
                        "Words" => {
                            if let Ok(w) = val.parse::<u32>() {
                                meta.words = Some(w);
                            }
                        }
                        "Paragraphs" => {
                            meta.extra.insert("Paragraphs".to_string(), val.to_string());
                        }
                        "Company" => {
                            meta.extra.insert("Company".to_string(), val.to_string());
                        }
                        "Template" => {
                            meta.extra.insert("Template".to_string(), val.to_string());
                        }
                        "TotalTime" => {
                            meta.extra
                                .insert("Editing Minutes".to_string(), val.to_string());
                        }
                        _ => {}
                    }
                }
            }
            Err(err) => warnings.push(format!("failed to parse docProps/app.xml: {err}")),
        }
    }

    Ok(meta)
}

/// Escape text safely for XML attribute and element bodies.
pub fn escape_xml(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c => out.push(c),
        }
    }
    out
}
