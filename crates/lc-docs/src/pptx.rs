//! Pure-Rust Microsoft PowerPoint (`.pptx`) OOXML forensic extractor.
//!
//! Parses `ppt/slides/slideN.xml` (sorted strictly numerically by slide number),
//! extracts slide titles, text runs, grouped shapes, embedded tables, speaker notes
//! (`ppt/notesSlides/notesSlideN.xml` via slide relationships or numeric fallback),
//! and `docProps/{core,app}.xml` forensic metadata.

use std::io::Cursor;
use std::path::Path;

use roxmltree::Node;
use zip::ZipArchive;

use crate::model::{
    DocBlock, DocBlockKind, DocFormat, DocOutlineEntry, DocSlide, DocTable, ExtractedDocument,
    count_words,
};
use crate::ooxml::{
    attr_local, compute_hashes, has_tag, open_ooxml_zip, parse_ooxml_metadata,
    read_zip_text_optional,
};
use crate::{DocsError, DocsResult};

/// Read and extract a PowerPoint `.pptx` file from disk.
pub fn extract_pptx_file(path: impl AsRef<Path>) -> DocsResult<ExtractedDocument> {
    let path_ref = path.as_ref();
    let bytes = std::fs::read(path_ref)?;
    let file_name = path_ref
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("presentation.pptx")
        .to_string();
    let mut doc = extract_pptx_bytes(&file_name, &bytes)?;
    doc.file_path = Some(path_ref.to_string_lossy().into_owned());
    Ok(doc)
}

/// Extract numerically ordered slides, speaker notes, tables, and forensic metadata from `.pptx` bytes.
pub fn extract_pptx_bytes(file_name: &str, bytes: &[u8]) -> DocsResult<ExtractedDocument> {
    let (sha256, blake3) = compute_hashes(bytes);
    let mut archive = open_ooxml_zip(bytes)?;
    let mut warnings = Vec::new();

    let mut slide_entries: Vec<(u32, String)> = Vec::new();
    let mut has_presentation_xml = false;
    for name in archive.file_names().flatten() {
        let normalized = name.trim_start_matches('/');
        let lower = normalized.to_ascii_lowercase();
        if lower == "ppt/presentation.xml" {
            has_presentation_xml = true;
        }
        if let Some(num) = parse_slide_number(&lower) {
            slide_entries.push((num, normalized.to_string()));
        }
    }

    if slide_entries.is_empty() && !has_presentation_xml {
        return Err(DocsError::InvalidDocument(format!(
            "PPTX archive '{file_name}' contains neither ppt/presentation.xml nor ppt/slides/slideN.xml"
        )));
    }

    // Strict numerical ordering so slide2.xml precedes slide10.xml.
    slide_entries.sort_by_key(|(num, _)| *num);

    let mut metadata = parse_ooxml_metadata(&mut archive, &mut warnings)?;
    let mut slides = Vec::with_capacity(slide_entries.len());
    let mut blocks = Vec::with_capacity(slide_entries.len());
    let mut tables = Vec::new();
    let mut outline = Vec::with_capacity(slide_entries.len());

    for (slide_num, slide_path) in slide_entries {
        let Some(slide_xml) = read_zip_text_optional(&mut archive, &slide_path)? else {
            warnings.push(format!("could not read slide part '{slide_path}'"));
            continue;
        };

        let (title, body_paragraphs, slide_tables) = parse_slide_xml(&slide_xml, slide_num)?;
        let notes = resolve_and_parse_notes(&mut archive, slide_num, &mut warnings)?;

        let slide = DocSlide {
            number: slide_num,
            title: title.clone(),
            body_paragraphs,
            tables: slide_tables.clone(),
            notes: notes.clone(),
        };

        let label = match &slide.title {
            Some(t) if !t.trim().is_empty() => format!("Slide {}: {}", slide.number, t.trim()),
            _ => format!("Slide {}", slide.number),
        };

        let block_index = blocks.len();
        outline.push(DocOutlineEntry {
            block_index,
            level: 1,
            title: label.clone(),
        });

        let combined = slide.combined_text();
        tables.extend(slide_tables);
        blocks.push(DocBlock {
            index: block_index,
            kind: DocBlockKind::Slide,
            heading_level: None,
            style: Some(format!("Slide {}", slide.number)),
            label: Some(label),
            text: combined,
            table: None,
            notes,
        });
        slides.push(slide);
    }

    if metadata.pages.is_none() && !slides.is_empty() {
        metadata.pages = Some(slides.len() as u32);
    }

    let mut word_count = 0usize;
    let mut char_count = 0usize;
    for block in &blocks {
        word_count += count_words(&block.text);
        char_count += block.text.chars().count();
        if let Some(notes) = &block.notes {
            word_count += count_words(notes);
            char_count += notes.chars().count();
        }
    }

    Ok(ExtractedDocument {
        file_name: file_name.to_string(),
        file_path: None,
        format: DocFormat::Pptx,
        file_size: bytes.len() as u64,
        sha256,
        blake3,
        metadata,
        blocks,
        tables,
        slides,
        pages: Vec::new(),
        tracked_changes: Vec::new(),
        comments: Vec::new(),
        outline,
        word_count,
        char_count,
        warnings,
    })
}

fn parse_slide_number(lower_path: &str) -> Option<u32> {
    let rest = lower_path.strip_prefix("ppt/slides/slide")?;
    let digits = rest.strip_suffix(".xml")?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse::<u32>().ok()
}

fn parse_slide_xml(
    slide_xml: &str,
    slide_num: u32,
) -> DocsResult<(Option<String>, Vec<String>, Vec<DocTable>)> {
    let doc = roxmltree::Document::parse(slide_xml)
        .map_err(|e| DocsError::Parse(format!("failed to parse slide {slide_num} XML: {e}")))?;

    let mut title: Option<String> = None;
    let mut body_paragraphs = Vec::new();
    let mut tables = Vec::new();

    if let Some(sp_tree) = doc.descendants().find(|n| has_tag(*n, "spTree")) {
        walk_shape_tree(sp_tree, &mut title, &mut body_paragraphs, &mut tables);
    } else {
        // Fallback: extract any <a:p> paragraphs in document order.
        for p in doc.descendants().filter(|n| has_tag(*n, "p")) {
            let line = extract_drawingml_paragraph(p);
            if !line.is_empty() {
                body_paragraphs.push(line);
            }
        }
    }

    Ok((title, body_paragraphs, tables))
}

fn walk_shape_tree(
    container: Node<'_, '_>,
    title: &mut Option<String>,
    body_paragraphs: &mut Vec<String>,
    tables: &mut Vec<DocTable>,
) {
    for child in container.children().filter(|n| n.is_element()) {
        match child.tag_name().name() {
            "sp" => {
                let is_title = is_title_shape(child);
                let is_slide_num = is_placeholder_type(child, &["sldNum", "dt", "ftr"]);
                if is_slide_num {
                    continue;
                }
                let mut shape_paras = Vec::new();
                if let Some(tx_body) = child.children().find(|n| has_tag(*n, "txBody")) {
                    for p in tx_body.children().filter(|n| has_tag(*n, "p")) {
                        let txt = extract_drawingml_paragraph(p);
                        if !txt.is_empty() {
                            shape_paras.push(txt);
                        }
                    }
                }
                if shape_paras.is_empty() {
                    continue;
                }
                if is_title && title.is_none() {
                    *title = Some(shape_paras.join(" "));
                } else {
                    body_paragraphs.extend(shape_paras);
                }
            }
            "grpSp" => {
                walk_shape_tree(child, title, body_paragraphs, tables);
            }
            "graphicFrame" => {
                for tbl in child.descendants().filter(|n| has_tag(*n, "tbl")) {
                    let parsed = parse_drawingml_table(tbl);
                    if !parsed.rows.is_empty() {
                        tables.push(parsed);
                    }
                }
            }
            _ => {}
        }
    }
}

fn is_title_shape(sp: Node<'_, '_>) -> bool {
    if is_placeholder_type(sp, &["title", "ctrTitle"]) {
        return true;
    }
    if let Some(nv_sp_pr) = sp.children().find(|n| has_tag(*n, "nvSpPr"))
        && let Some(c_nv_pr) = nv_sp_pr.children().find(|n| has_tag(*n, "cNvPr"))
        && let Some(name) = attr_local(c_nv_pr, "name")
        && name.to_ascii_lowercase().starts_with("title")
    {
        return true;
    }
    false
}

fn is_placeholder_type(sp: Node<'_, '_>, types: &[&str]) -> bool {
    if let Some(nv_sp_pr) = sp.children().find(|n| has_tag(*n, "nvSpPr"))
        && let Some(nv_pr) = nv_sp_pr.children().find(|n| has_tag(*n, "nvPr"))
        && let Some(ph) = nv_pr.children().find(|n| has_tag(*n, "ph"))
        && let Some(ph_type) = attr_local(ph, "type")
    {
        return types.iter().any(|t| ph_type.eq_ignore_ascii_case(t));
    }
    false
}

fn extract_drawingml_paragraph(p: Node<'_, '_>) -> String {
    let mut out = String::new();
    for child in p.children().filter(|n| n.is_element()) {
        match child.tag_name().name() {
            "r" | "fld" => {
                for sub in child.children().filter(|n| n.is_element()) {
                    if sub.tag_name().name() == "t"
                        && let Some(t) = sub.text()
                    {
                        out.push_str(t);
                    }
                }
            }
            "br" => out.push('\n'),
            _ => {}
        }
    }
    out.trim().to_string()
}

fn parse_drawingml_table(tbl: Node<'_, '_>) -> DocTable {
    let mut rows = Vec::new();
    for tr in tbl.children().filter(|n| has_tag(*n, "tr")) {
        let mut cells = Vec::new();
        for tc in tr.children().filter(|n| has_tag(*n, "tc")) {
            let mut cell_lines = Vec::new();
            for p in tc.descendants().filter(|n| has_tag(*n, "p")) {
                let txt = extract_drawingml_paragraph(p);
                if !txt.is_empty() {
                    cell_lines.push(txt);
                }
            }
            cells.push(cell_lines.join("\n"));
        }
        if !cells.is_empty() {
            rows.push(cells);
        }
    }
    DocTable { rows }
}

fn resolve_and_parse_notes(
    archive: &mut ZipArchive<Cursor<&[u8]>>,
    slide_num: u32,
    warnings: &mut Vec<String>,
) -> DocsResult<Option<String>> {
    // 1. Check slide relationships (`ppt/slides/_rels/slideN.xml.rels`) for explicit notesSlide target.
    let rels_path = format!("ppt/slides/_rels/slide{slide_num}.xml.rels");
    let mut notes_path: Option<String> = None;
    if let Some(rels_xml) = read_zip_text_optional(archive, &rels_path)?
        && let Ok(rels_doc) = roxmltree::Document::parse(&rels_xml)
    {
        for rel in rels_doc
            .descendants()
            .filter(|n| has_tag(*n, "Relationship"))
        {
            let is_notes = attr_local(rel, "Type")
                .map(|t| t.ends_with("/notesSlide"))
                .unwrap_or(false);
            if is_notes && let Some(target) = attr_local(rel, "Target") {
                notes_path = Some(resolve_ppt_rel_target("ppt/slides", target));
                break;
            }
        }
    }

    // 2. Fall back to direct `ppt/notesSlides/notesSlideN.xml`.
    let candidate = notes_path.unwrap_or_else(|| format!("ppt/notesSlides/notesSlide{slide_num}.xml"));
    let Some(notes_xml) = read_zip_text_optional(archive, &candidate)? else {
        return Ok(None);
    };

    let doc = match roxmltree::Document::parse(&notes_xml) {
        Ok(d) => d,
        Err(err) => {
            warnings.push(format!("failed to parse speaker notes '{candidate}': {err}"));
            return Ok(None);
        }
    };

    let mut lines = Vec::new();
    for sp in doc.descendants().filter(|n| has_tag(*n, "sp")) {
        if is_placeholder_type(sp, &["sldNum", "sldImg", "hdr", "ftr", "dt"]) {
            continue;
        }
        if let Some(tx_body) = sp.children().find(|n| has_tag(*n, "txBody")) {
            for p in tx_body.children().filter(|n| has_tag(*n, "p")) {
                let txt = extract_drawingml_paragraph(p);
                if !txt.is_empty() {
                    lines.push(txt);
                }
            }
        }
    }

    if lines.is_empty() {
        Ok(None)
    } else {
        Ok(Some(lines.join("\n")))
    }
}

fn resolve_ppt_rel_target(base_dir: &str, target: &str) -> String {
    if let Some(stripped) = target.strip_prefix('/') {
        return stripped.to_string();
    }
    let mut parts: Vec<&str> = base_dir.split('/').filter(|s| !s.is_empty()).collect();
    for seg in target.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                let _ = parts.pop();
            }
            other => parts.push(other),
        }
    }
    parts.join("/")
}
