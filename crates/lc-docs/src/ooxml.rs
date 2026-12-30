//! Shared pure-Rust OOXML ZIP container, XML namespace-agnostic helpers, forensic hashing,
//! and `docProps/core.xml` + `docProps/app.xml` metadata extraction used by both DOCX and PPTX.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::fs::File;
use std::io::{Cursor, Read};
use std::path::Path;

use roxmltree::Node;
use sha2::Digest as _;
use zip::ZipArchive;

use crate::model::DocMetadata;
use crate::{DocsError, DocsResult};

/// Defensive ZIP-bomb cap per single XML part (64 MiB uncompressed).
pub const MAX_XML_PART_BYTES: u64 = 64 * 1024 * 1024;

/// Threshold above which cryptographic hashing uses parallel SHA-256 + multi-threaded BLAKE3.
const PARALLEL_HASH_THRESHOLD: usize = 128 * 1024;

/// Read a document file via memory mapping when possible, falling back to `std::fs::read`
/// for empty or unmappable files.
pub(crate) fn with_mapped_file<T>(
    path: &Path,
    f: impl FnOnce(&[u8]) -> DocsResult<T>,
) -> DocsResult<T> {
    let file = File::open(path)?;
    let meta = file.metadata()?;
    if meta.len() == 0 {
        return f(&[]);
    }
    // SAFETY: File is opened read-only for the duration of this synchronous parse;
    // on failure (e.g. non-regular file or OS limit) we fall back cleanly to `std::fs::read`.
    if let Ok(mmap) = unsafe { memmap2::Mmap::map(&file) } {
        return f(&mmap);
    }
    let bytes = std::fs::read(path)?;
    f(&bytes)
}

/// Compute lowercase hex `(sha256, blake3)` cryptographic digests for chain-of-custody verification.
pub fn compute_hashes(bytes: &[u8]) -> (String, String) {
    let compute_sha256 = || {
        let sha_bytes = sha2::Sha256::digest(bytes);
        let mut sha256 = String::with_capacity(64);
        for b in sha_bytes {
            let _ = write!(sha256, "{b:02x}");
        }
        sha256
    };
    let compute_blake3 = || {
        if bytes.len() >= PARALLEL_HASH_THRESHOLD {
            let mut hasher = blake3::Hasher::new();
            hasher.update_rayon(bytes);
            hasher.finalize().to_hex().to_string()
        } else {
            blake3::hash(bytes).to_hex().to_string()
        }
    };

    if bytes.len() >= PARALLEL_HASH_THRESHOLD {
        rayon::join(compute_sha256, compute_blake3)
    } else {
        (compute_sha256(), compute_blake3())
    }
}

/// Open an OOXML ZIP container from raw bytes.
pub fn open_ooxml_zip(bytes: &[u8]) -> DocsResult<ZipArchive<Cursor<&[u8]>>> {
    ZipArchive::new(Cursor::new(bytes))
        .map_err(|e| DocsError::InvalidDocument(format!("invalid OOXML ZIP archive: {e}")))
}

/// Pre-built case-insensitive ZIP entry name -> entry index lookup table avoiding
/// repeated $O(E)$ archive scans when probing optional OOXML parts (e.g. PPTX slide notes).
pub(crate) struct OoxmlZipIndex {
    lower_to_index: HashMap<String, usize>,
}

impl OoxmlZipIndex {
    pub(crate) fn build(archive: &ZipArchive<Cursor<&[u8]>>) -> Self {
        let len = archive.len();
        let mut lower_to_index = HashMap::with_capacity(len);
        for idx in 0..len {
            if let Some(Ok(raw_name)) = archive.name_for_index(idx) {
                let normalized = raw_name.trim_start_matches('/').to_ascii_lowercase();
                lower_to_index.entry(normalized).or_insert(idx);
            }
        }
        Self { lower_to_index }
    }

    pub(crate) fn get_index(&self, target_path: &str) -> Option<usize> {
        let normalized = target_path.trim_start_matches('/');
        if normalized.bytes().all(|b| !b.is_ascii_uppercase()) {
            self.lower_to_index.get(normalized).copied()
        } else {
            let lower = normalized.to_ascii_lowercase();
            self.lower_to_index.get(&lower).copied()
        }
    }

    pub(crate) fn iter_lower_names(&self) -> impl Iterator<Item = (&str, usize)> {
        self.lower_to_index.iter().map(|(k, &v)| (k.as_str(), v))
    }
}

fn read_zip_entry_text_by_index(
    archive: &mut ZipArchive<Cursor<&[u8]>>,
    idx: usize,
    label: &str,
) -> DocsResult<String> {
    let entry = archive
        .by_index(idx)
        .map_err(|e| DocsError::Parse(format!("failed to open ZIP entry '{label}': {e}")))?;

    let hint = entry.size().min(MAX_XML_PART_BYTES + 1) as usize;
    let mut limited = entry.take(MAX_XML_PART_BYTES + 1);
    let mut buf = Vec::with_capacity(hint);
    limited
        .read_to_end(&mut buf)
        .map_err(|e| DocsError::Parse(format!("failed to read ZIP entry '{label}': {e}")))?;

    if buf.len() as u64 > MAX_XML_PART_BYTES {
        return Err(DocsError::InvalidDocument(format!(
            "OOXML part '{label}' exceeds maximum safe uncompressed limit ({MAX_XML_PART_BYTES} bytes)"
        )));
    }

    let mut raw = String::from_utf8(buf)
        .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned());
    if raw.starts_with('\u{feff}') {
        raw.drain(..3);
    }
    Ok(raw)
}

/// Read an optional UTF-8 XML entry from an OOXML archive using a pre-built [`OoxmlZipIndex`]
/// in $O(1)$ lookup time (zero archive scans on missing parts and zero full-string BOM clone).
pub(crate) fn read_zip_text_indexed(
    archive: &mut ZipArchive<Cursor<&[u8]>>,
    index: &OoxmlZipIndex,
    target_path: &str,
) -> DocsResult<Option<String>> {
    let Some(idx) = index.get_index(target_path) else {
        return Ok(None);
    };
    read_zip_entry_text_by_index(archive, idx, target_path).map(Some)
}

/// Read an optional UTF-8 XML entry from a ZIP archive (case-insensitive fallback lookup),
/// enforcing [`MAX_XML_PART_BYTES`] to guard against ZIP bombs.
pub fn read_zip_text_optional(
    archive: &mut ZipArchive<Cursor<&[u8]>>,
    target_path: &str,
) -> DocsResult<Option<String>> {
    let normalized = target_path.trim_start_matches('/');
    let matched_idx = if let Some(idx) = archive.index_for_name(normalized) {
        Some(idx)
    } else {
        let lower_target = normalized.to_ascii_lowercase();
        (0..archive.len()).find(|&idx| {
            archive
                .name_for_index(idx)
                .and_then(Result::ok)
                .is_some_and(|n| n.trim_start_matches('/').eq_ignore_ascii_case(&lower_target))
        })
    };

    let Some(idx) = matched_idx else {
        return Ok(None);
    };
    read_zip_entry_text_by_index(archive, idx, normalized).map(Some)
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
    let index = OoxmlZipIndex::build(archive);
    parse_ooxml_metadata_indexed(archive, &index, warnings)
}

/// Indexed variant of [`parse_ooxml_metadata`] reusing a pre-built [`OoxmlZipIndex`].
pub(crate) fn parse_ooxml_metadata_indexed(
    archive: &mut ZipArchive<Cursor<&[u8]>>,
    index: &OoxmlZipIndex,
    warnings: &mut Vec<String>,
) -> DocsResult<DocMetadata> {
    let mut meta = DocMetadata::default();

    if let Some(core_xml) = read_zip_text_indexed(archive, index, "docProps/core.xml")? {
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

    if let Some(app_xml) = read_zip_text_indexed(archive, index, "docProps/app.xml")? {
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
