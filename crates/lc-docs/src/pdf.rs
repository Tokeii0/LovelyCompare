//! Pure-Rust PDF (`.pdf`) forensic extractor built on `lopdf`.
//!
//! Extracts page count, per-page text (via `lopdf::Document::extract_text` plus a clean
//! content-stream `Tj`/`TJ`/`'`/`"` fallback parser so both synthetic and production PDFs
//! extract cleanly), and `/Info` dictionary forensic metadata (`Title`, `Author`, `Subject`,
//! `Keywords`, `Creator`, `Producer`, `CreationDate`, `ModDate`, PDF version, encryption flag).

use std::collections::HashMap;
use std::path::Path;

use lopdf::content::Content;
use lopdf::{Dictionary, Document, Encoding, Object, ObjectId};
use rayon::prelude::*;

use crate::model::{
    DocBlock, DocBlockKind, DocFormat, DocMetadata, DocOutlineEntry, DocPage, ExtractedDocument,
    count_words,
};
use crate::ooxml::{compute_hashes, with_mapped_file};
use crate::{DocsError, DocsResult};

/// Read and extract a PDF file from disk.
pub fn extract_pdf_file(path: impl AsRef<Path>) -> DocsResult<ExtractedDocument> {
    let path_ref = path.as_ref();
    let file_name = path_ref
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("document.pdf")
        .to_string();
    let mut doc = with_mapped_file(path_ref, |bytes| extract_pdf_bytes(&file_name, bytes))?;
    doc.file_path = Some(path_ref.to_string_lossy().into_owned());
    Ok(doc)
}

/// Extract pages, per-page text, and `/Info` forensic metadata from raw PDF bytes.
pub fn extract_pdf_bytes(file_name: &str, bytes: &[u8]) -> DocsResult<ExtractedDocument> {
    let (sha256, blake3) = compute_hashes(bytes);
    let mut warnings = Vec::new();

    let header_window = &bytes[..bytes.len().min(1024)];
    if !header_window.windows(4).any(|w| w == b"%PDF") {
        return Err(DocsError::InvalidDocument(format!(
            "file '{file_name}' is missing the %PDF header signature"
        )));
    }

    let pdf = Document::load_mem(bytes)
        .map_err(|e| DocsError::Parse(format!("failed to parse PDF '{file_name}': {e}")))?;

    let encrypted = pdf.is_encrypted();
    let page_map = pdf.get_pages();
    let mut metadata = extract_pdf_metadata(&pdf, page_map.len() as u32, encrypted);

    let page_entries: Vec<(u32, ObjectId)> = page_map.into_iter().collect();

    // Extract pages directly from the already-resolved `ObjectId`s (eliminating `lopdf::extract_text`'s
    // O(P^2) repeated `get_pages()` tree traversal) with per-thread font-encoding caching and
    // parallel execution on multi-page PDFs.
    let extracted_pages: Vec<(u32, String, Option<String>)> = if page_entries.len() >= 4 {
        page_entries
            .par_iter()
            .map_init(HashMap::new, |font_cache, &(page_num, page_id)| {
                extract_single_page(&pdf, page_num, page_id, font_cache)
            })
            .collect()
    } else {
        let mut font_cache = HashMap::new();
        page_entries
            .iter()
            .map(|&(page_num, page_id)| extract_single_page(&pdf, page_num, page_id, &mut font_cache))
            .collect()
    };

    let mut pages = Vec::with_capacity(extracted_pages.len());
    let mut blocks = Vec::with_capacity(extracted_pages.len());
    let mut outline = Vec::with_capacity(extracted_pages.len());

    for (page_num, text, warning) in extracted_pages {
        if let Some(w) = warning {
            warnings.push(w);
        }

        let label = format!("Page {page_num}");
        let block_index = blocks.len();
        let outline_title = first_non_empty_line(&text)
            .map(|l| truncate_label(l, 72))
            .map(|snippet| format!("Page {page_num}: {snippet}"))
            .unwrap_or_else(|| label.clone());

        outline.push(DocOutlineEntry {
            block_index,
            level: 1,
            title: outline_title,
        });

        pages.push(DocPage {
            number: page_num,
            text: text.clone(),
        });

        blocks.push(DocBlock {
            index: block_index,
            kind: DocBlockKind::Page,
            heading_level: None,
            style: Some(label.clone()),
            label: Some(label),
            text,
            table: None,
            notes: None,
        });
    }

    if metadata.pages.is_none() {
        metadata.pages = Some(pages.len() as u32);
    }

    let mut word_count = 0usize;
    let mut char_count = 0usize;
    for block in &blocks {
        word_count += count_words(&block.text);
        char_count += block.text.chars().count();
    }

    Ok(ExtractedDocument {
        file_name: file_name.to_string(),
        file_path: None,
        format: DocFormat::Pdf,
        file_size: bytes.len() as u64,
        sha256,
        blake3,
        metadata,
        blocks,
        tables: Vec::new(),
        slides: Vec::new(),
        pages,
        tracked_changes: Vec::new(),
        comments: Vec::new(),
        outline,
        word_count,
        char_count,
        warnings,
    })
}

fn extract_pdf_metadata(pdf: &Document, page_count: u32, encrypted: bool) -> DocMetadata {
    let mut meta = DocMetadata {
        pages: Some(page_count),
        pdf_version: Some(pdf.version.clone()),
        encrypted,
        ..DocMetadata::default()
    };

    let info_dict: Option<&Dictionary> = match pdf.trailer.get(b"Info") {
        Ok(Object::Reference(id)) => pdf.get_dictionary(*id).ok(),
        Ok(Object::Dictionary(dict)) => Some(dict),
        _ => None,
    };

    let Some(dict) = info_dict else {
        return meta;
    };

    for (key_bytes, obj) in dict.iter() {
        let key = String::from_utf8_lossy(key_bytes).into_owned();
        let resolved = match obj {
            Object::Reference(id) => pdf.get_object(*id).ok(),
            other => Some(other),
        };
        let Some(val) = resolved.and_then(pdf_object_to_string) else {
            continue;
        };
        let trimmed = val.trim();
        if trimmed.is_empty() {
            continue;
        }
        match key.as_str() {
            "Title" => meta.title = Some(trimmed.to_string()),
            "Author" => meta.creator = Some(trimmed.to_string()),
            "Subject" => meta.subject = Some(trimmed.to_string()),
            "Keywords" => meta.keywords = Some(trimmed.to_string()),
            "Creator" => meta.application = Some(trimmed.to_string()),
            "Producer" => meta.producer = Some(trimmed.to_string()),
            "CreationDate" => meta.created = Some(trimmed.to_string()),
            "ModDate" => meta.modified = Some(trimmed.to_string()),
            other => {
                meta.extra.insert(other.to_string(), trimmed.to_string());
            }
        }
    }

    meta
}

fn pdf_object_to_string(obj: &Object) -> Option<String> {
    match obj {
        Object::String(bytes, _) => Some(decode_pdf_string(bytes)),
        Object::Name(bytes) => Some(String::from_utf8_lossy(bytes).into_owned()),
        Object::Integer(i) => Some(i.to_string()),
        Object::Real(r) => Some(r.to_string()),
        Object::Boolean(b) => Some(b.to_string()),
        _ => None,
    }
}

/// Decode PDF literal/hex string bytes supporting UTF-16BE BOM, UTF-16LE BOM, UTF-8, and
/// PDFDocEncoding / ISO-8859-1 fallback.
pub(crate) fn decode_pdf_string(bytes: &[u8]) -> String {
    if bytes.len() >= 2 && bytes[0] == 0xFE && bytes[1] == 0xFF {
        let units: Vec<u16> = bytes[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&c| u16::from_be_bytes(c))
            .collect();
        return String::from_utf16_lossy(&units);
    }
    if bytes.len() >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE {
        let units: Vec<u16> = bytes[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&c| u16::from_le_bytes(c))
            .collect();
        return String::from_utf16_lossy(&units);
    }
    if bytes.len() >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF {
        return String::from_utf8_lossy(&bytes[3..]).into_owned();
    }
    if let Ok(s) = std::str::from_utf8(bytes) {
        return s.to_string();
    }
    bytes.iter().map(|&b| pdf_doc_encoding_char(b)).collect()
}

fn pdf_doc_encoding_char(b: u8) -> char {
    match b {
        0x80 => '\u{2022}',
        0x81 => '\u{2020}',
        0x82 => '\u{2021}',
        0x83 => '\u{2026}',
        0x84 => '\u{2014}',
        0x85 => '\u{2013}',
        0x86 => '\u{0192}',
        0x87 => '\u{2044}',
        0x88 => '\u{2039}',
        0x89 => '\u{203A}',
        0x8A => '\u{2212}',
        0x8B => '\u{2030}',
        0x8C => '\u{201E}',
        0x8D => '\u{201C}',
        0x8E => '\u{201D}',
        0x8F => '\u{2018}',
        0x90 => '\u{2019}',
        0x91 => '\u{201A}',
        0x92 => '\u{2122}',
        0x95 => '\u{0141}',
        0x96 => '\u{0152}',
        0x97 => '\u{0160}',
        0x98 => '\u{0178}',
        0x99 => '\u{017D}',
        0x9C => '\u{0153}',
        0x9D => '\u{0161}',
        0x9E => '\u{017E}',
        0xA0 => '\u{20AC}',
        other => other as char,
    }
}

/// Clean fallback text extractor parsing page `/Contents` streams (`Tj`, `TJ`, `'`, `"`, `T*`,
/// `Td`, `TD`, `Tm`) when `lopdf::Document::extract_text` returns empty or errors.
fn extract_page_text_fallback(pdf: &Document, page_id: ObjectId) -> DocsResult<String> {
    let raw_content = match pdf.get_page_content(page_id) {
        Ok(bytes) => bytes,
        Err(_) => collect_raw_page_streams(pdf, page_id)?,
    };

    if raw_content.is_empty() {
        return Ok(String::new());
    }

    if let Ok(decoded) = Content::decode(&raw_content) {
        let mut out = String::new();
        let mut last_tm_y: Option<f32> = None;

        for op in &decoded.operations {
            match op.operator.as_str() {
                "BT" => {
                    if !out.is_empty() && !out.ends_with('\n') {
                        out.push('\n');
                    }
                    last_tm_y = None;
                }
                "ET" => {
                    if !out.is_empty() && !out.ends_with('\n') {
                        out.push('\n');
                    }
                }
                "T*" => {
                    if !out.is_empty() && !out.ends_with('\n') {
                        out.push('\n');
                    }
                }
                "Td" | "TD" => {
                    let dy = op.operands.get(1).and_then(object_as_f32).unwrap_or(0.0);
                    if dy.abs() > 0.5 && !out.is_empty() && !out.ends_with('\n') {
                        out.push('\n');
                    } else if !out.is_empty()
                        && !out.ends_with(' ')
                        && !out.ends_with('\n')
                    {
                        out.push(' ');
                    }
                }
                "Tm" => {
                    if let Some(y) = op.operands.get(5).and_then(object_as_f32) {
                        if let Some(prev_y) = last_tm_y {
                            if (y - prev_y).abs() > 1.0 && !out.is_empty() && !out.ends_with('\n') {
                                out.push('\n');
                            } else if !out.is_empty()
                                && !out.ends_with(' ')
                                && !out.ends_with('\n')
                            {
                                out.push(' ');
                            }
                        }
                        last_tm_y = Some(y);
                    }
                }
                "Tj" => {
                    if let Some(Object::String(bytes, _)) = op.operands.first() {
                        out.push_str(&decode_pdf_string(bytes));
                    }
                }
                "'" => {
                    if !out.is_empty() && !out.ends_with('\n') {
                        out.push('\n');
                    }
                    if let Some(Object::String(bytes, _)) = op.operands.first() {
                        out.push_str(&decode_pdf_string(bytes));
                    }
                }
                "\"" => {
                    if !out.is_empty() && !out.ends_with('\n') {
                        out.push('\n');
                    }
                    if let Some(Object::String(bytes, _)) = op.operands.get(2) {
                        out.push_str(&decode_pdf_string(bytes));
                    }
                }
                "TJ" => {
                    if let Some(Object::Array(items)) = op.operands.first() {
                        for item in items {
                            match item {
                                Object::String(bytes, _) => {
                                    out.push_str(&decode_pdf_string(bytes));
                                }
                                Object::Integer(n)
                                    if *n <= -120 && !out.ends_with(' ') && !out.ends_with('\n') =>
                                {
                                    out.push(' ');
                                }
                                Object::Real(r)
                                    if *r <= -120.0
                                        && !out.ends_with(' ')
                                        && !out.ends_with('\n') =>
                                {
                                    out.push(' ');
                                }
                                _ => {}
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        return Ok(out);
    }

    // Raw stream token scanner fallback if Content::decode rejects non-standard syntax.
    Ok(scan_raw_pdf_text_operators(&raw_content))
}

fn collect_raw_page_streams(pdf: &Document, page_id: ObjectId) -> DocsResult<Vec<u8>> {
    let page_dict = pdf
        .get_dictionary(page_id)
        .map_err(|e| DocsError::Parse(format!("missing page dictionary {page_id:?}: {e}")))?;

    let Ok(contents) = page_dict.get(b"Contents") else {
        return Ok(Vec::new());
    };

    let mut combined = Vec::new();
    match contents {
        Object::Reference(id) => append_stream_bytes(pdf, *id, &mut combined),
        Object::Array(items) => {
            for item in items {
                if let Object::Reference(id) = item {
                    append_stream_bytes(pdf, *id, &mut combined);
                    combined.push(b'\n');
                }
            }
        }
        Object::Stream(stream) => {
            if let Ok(decompressed) = stream.decompressed_content() {
                combined.extend_from_slice(&decompressed);
            } else {
                combined.extend_from_slice(&stream.content);
            }
        }
        _ => {}
    }

    Ok(combined)
}

fn append_stream_bytes(pdf: &Document, id: ObjectId, out: &mut Vec<u8>) {
    if let Ok(Object::Stream(stream)) = pdf.get_object(id) {
        if let Ok(decompressed) = stream.decompressed_content() {
            out.extend_from_slice(&decompressed);
        } else {
            out.extend_from_slice(&stream.content);
        }
    }
}

fn object_as_f32(obj: &Object) -> Option<f32> {
    match obj {
        Object::Integer(i) => Some(*i as f32),
        Object::Real(r) => Some(*r),
        _ => None,
    }
}

/// Minimal byte-level fallback scanner for uncompressed `(...) Tj` / `[...] TJ` operators.
fn scan_raw_pdf_text_operators(stream: &[u8]) -> String {
    let mut out = String::new();
    let mut i = 0usize;
    while i < stream.len() {
        if stream[i] == b'(' {
            let (decoded, next_i) = parse_pdf_literal_string(stream, i);
            i = next_i;
            let after = skip_ws(stream, i);
            let is_text_op = stream[after..].starts_with(b"Tj")
                || stream[after..].starts_with(b"'")
                || stream[after..].starts_with(b"\"");
            if is_text_op && !decoded.is_empty() {
                if !out.is_empty() && !out.ends_with('\n') && !out.ends_with(' ') {
                    out.push(' ');
                }
                out.push_str(&decoded);
            }
        } else if stream[i] == b'[' {
            let mut j = i + 1;
            let mut chunk = String::new();
            while j < stream.len() && stream[j] != b']' {
                if stream[j] == b'(' {
                    let (s, next_j) = parse_pdf_literal_string(stream, j);
                    chunk.push_str(&s);
                    j = next_j;
                } else {
                    j += 1;
                }
            }
            if j < stream.len() && stream[j] == b']' {
                let after = skip_ws(stream, j + 1);
                if stream[after..].starts_with(b"TJ") && !chunk.is_empty() {
                    if !out.is_empty() && !out.ends_with('\n') && !out.ends_with(' ') {
                        out.push(' ');
                    }
                    out.push_str(&chunk);
                }
                i = j + 1;
            } else {
                i += 1;
            }
        } else {
            i += 1;
        }
    }
    out
}

fn parse_pdf_literal_string(stream: &[u8], start: usize) -> (String, usize) {
    let mut raw = Vec::new();
    let mut i = start + 1;
    let mut depth = 1usize;
    while i < stream.len() && depth > 0 {
        let b = stream[i];
        if b == b'\\' && i + 1 < stream.len() {
            i += 1;
            let esc = stream[i];
            match esc {
                b'n' => raw.push(b'\n'),
                b'r' => raw.push(b'\r'),
                b't' => raw.push(b'\t'),
                b'(' | b')' | b'\\' => raw.push(esc),
                _ => raw.push(esc),
            }
            i += 1;
        } else if b == b'(' {
            depth += 1;
            raw.push(b);
            i += 1;
        } else if b == b')' {
            depth -= 1;
            if depth > 0 {
                raw.push(b);
            }
            i += 1;
        } else {
            raw.push(b);
            i += 1;
        }
    }
    (decode_pdf_string(&raw), i)
}

fn skip_ws(stream: &[u8], mut i: usize) -> usize {
    while i < stream.len() && stream[i].is_ascii_whitespace() {
        i += 1;
    }
    i
}

/// Direct page text extraction using the pre-resolved `page_id` and a per-thread cache of
/// decoded font encodings (avoiding `lopdf::Document::extract_text`'s $O(P^2)$ `get_pages()` calls).
fn extract_single_page<'a>(
    pdf: &'a Document,
    page_num: u32,
    page_id: ObjectId,
    font_cache: &mut HashMap<usize, Option<Encoding<'a>>>,
) -> (u32, String, Option<String>) {
    let primary = extract_page_text_direct(pdf, page_id, font_cache)
        .ok()
        .map(|s| normalize_pdf_text(&s))
        .filter(|s| !s.is_empty());

    match primary {
        Some(txt) => (page_num, txt, None),
        None => match extract_page_text_fallback(pdf, page_id) {
            Ok(txt) => (page_num, normalize_pdf_text(&txt), None),
            Err(err) => (
                page_num,
                String::new(),
                Some(format!("page {page_num} text extraction fallback failed: {err}")),
            ),
        },
    }
}

fn collect_encoded_text(
    text: &mut String,
    encoding: &Encoding<'_>,
    operands: &[Object],
) -> lopdf::Result<()> {
    for operand in operands {
        match operand {
            Object::String(bytes, _) => {
                text.push_str(&Document::decode_text(encoding, bytes)?);
            }
            Object::Array(arr) => {
                collect_encoded_text(text, encoding, arr)?;
                text.push(' ');
            }
            Object::Integer(i) if *i < -100 => {
                text.push(' ');
            }
            _ => {}
        }
    }
    Ok(())
}

fn extract_page_text_direct<'a>(
    pdf: &'a Document,
    page_id: ObjectId,
    font_cache: &mut HashMap<usize, Option<Encoding<'a>>>,
) -> lopdf::Result<String> {
    let fonts = pdf.get_page_fonts(page_id)?;
    let mut page_font_ptrs: HashMap<Vec<u8>, usize> = HashMap::with_capacity(fonts.len());
    for (name, font_dict) in fonts {
        let ptr = (font_dict as *const Dictionary) as usize;
        font_cache
            .entry(ptr)
            .or_insert_with(|| font_dict.get_font_encoding(pdf).ok());
        page_font_ptrs.insert(name, ptr);
    }

    let content_data = pdf.get_page_content(page_id)?;
    let content = Content::decode(&content_data)?;

    let mut out = String::new();
    let mut current_font_ptr: Option<usize> = None;

    for op in &content.operations {
        match op.operator.as_str() {
            "Tf" => {
                current_font_ptr = op
                    .operands
                    .first()
                    .and_then(|o| o.as_name().ok())
                    .and_then(|name| page_font_ptrs.get(name).copied());
            }
            "Tj" | "TJ" => {
                if let Some(enc) = current_font_ptr
                    .and_then(|ptr| font_cache.get(&ptr))
                    .and_then(|opt| opt.as_ref())
                {
                    collect_encoded_text(&mut out, enc, &op.operands)?;
                }
            }
            "ET" if !out.ends_with('\n') => {
                out.push('\n');
            }
            _ => {}
        }
    }

    Ok(out)
}

fn normalize_pdf_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for line in raw.split(['\n', '\r']) {
        let trimmed = line.trim();
        if !trimmed.is_empty() {
            if !out.is_empty() {
                out.push('\n');
            }
            out.push_str(trimmed);
        }
    }
    out
}

fn first_non_empty_line(text: &str) -> Option<&str> {
    text.lines().map(str::trim).find(|l| !l.is_empty())
}

fn truncate_label(s: &str, max_chars: usize) -> String {
    let mut out = String::new();
    for (i, ch) in s.chars().enumerate() {
        if i >= max_chars {
            out.push_str("...");
            break;
        }
        out.push(ch);
    }
    out
}
