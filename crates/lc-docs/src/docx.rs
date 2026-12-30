//! Pure-Rust Microsoft Word (`.docx`) OOXML forensic extractor.
//!
//! Parses `word/document.xml` (ordered headings, paragraphs, embedded tables, and
//! Tracked Changes `w:ins` / `w:del` with author & timestamp), `word/comments.xml`,
//! and `docProps/core.xml` + `docProps/app.xml` forensic metadata directly from the
//! OOXML ZIP container with zero external CLI dependencies.

use std::path::Path;

use roxmltree::Node;

use crate::model::{
    DocBlock, DocBlockKind, DocComment, DocFormat, DocOutlineEntry, DocTable, ExtractedDocument,
    RevisionKind, TrackedChange, count_words,
};
use crate::ooxml::{
    OoxmlZipIndex, attr_local, compute_hashes, has_tag, open_ooxml_zip,
    parse_ooxml_metadata_indexed, read_zip_text_indexed, with_mapped_file,
};
use crate::{DocsError, DocsResult};

/// Read and extract a Word `.docx` file from disk.
pub fn extract_docx_file(path: impl AsRef<Path>) -> DocsResult<ExtractedDocument> {
    let path_ref = path.as_ref();
    let file_name = path_ref
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("document.docx")
        .to_string();
    let mut doc = with_mapped_file(path_ref, |bytes| extract_docx_bytes(&file_name, bytes))?;
    doc.file_path = Some(path_ref.to_string_lossy().into_owned());
    Ok(doc)
}

/// Extract structure, tables, tracked changes, comments, and forensic metadata from `.docx` bytes.
pub fn extract_docx_bytes(file_name: &str, bytes: &[u8]) -> DocsResult<ExtractedDocument> {
    let (sha256, blake3) = compute_hashes(bytes);
    let mut archive = open_ooxml_zip(bytes)?;
    let zip_index = OoxmlZipIndex::build(&archive);
    let mut warnings = Vec::new();

    let Some(document_xml) = read_zip_text_indexed(&mut archive, &zip_index, "word/document.xml")? else {
        return Err(DocsError::InvalidDocument(format!(
            "DOCX archive '{file_name}' is missing required part 'word/document.xml'"
        )));
    };

    let metadata = parse_ooxml_metadata_indexed(&mut archive, &zip_index, &mut warnings)?;
    let comments = parse_comments_part(&mut archive, &zip_index, &mut warnings)?;

    let xml_doc = roxmltree::Document::parse(&document_xml)
        .map_err(|e| DocsError::Parse(format!("failed to parse word/document.xml: {e}")))?;

    let mut blocks = Vec::new();
    let mut tables = Vec::new();
    let mut tracked_changes = Vec::new();
    let mut outline = Vec::new();

    if let Some(body) = xml_doc.descendants().find(|n| has_tag(*n, "body")) {
        walk_body_container(
            body,
            &mut blocks,
            &mut tables,
            &mut tracked_changes,
            &mut outline,
        );
    } else {
        warnings.push("word/document.xml has no <w:body> element".to_string());
    }

    let (word_count, char_count) = compute_block_stats(&blocks);

    Ok(ExtractedDocument {
        file_name: file_name.to_string(),
        file_path: None,
        format: DocFormat::Docx,
        file_size: bytes.len() as u64,
        sha256,
        blake3,
        metadata,
        blocks,
        tables,
        slides: Vec::new(),
        pages: Vec::new(),
        tracked_changes,
        comments,
        outline,
        word_count,
        char_count,
        warnings,
    })
}

fn walk_body_container(
    container: Node<'_, '_>,
    blocks: &mut Vec<DocBlock>,
    tables: &mut Vec<DocTable>,
    tracked_changes: &mut Vec<TrackedChange>,
    outline: &mut Vec<DocOutlineEntry>,
) {
    for child in container.children().filter(|n| n.is_element()) {
        match child.tag_name().name() {
            "p" => {
                let next_block_idx = blocks.len();
                let parsed = parse_paragraph(child, Some(next_block_idx), tracked_changes);
                if !parsed.text.trim().is_empty() {
                    let kind = if parsed.heading_level.is_some() {
                        DocBlockKind::Heading
                    } else {
                        DocBlockKind::Paragraph
                    };
                    let label = match parsed.heading_level {
                        Some(lvl) => Some(format!("Heading {lvl}")),
                        None => parsed.style.clone(),
                    };
                    if let Some(lvl) = parsed.heading_level {
                        outline.push(DocOutlineEntry {
                            block_index: next_block_idx,
                            level: lvl,
                            title: parsed.text.trim().to_string(),
                        });
                    }
                    blocks.push(DocBlock {
                        index: next_block_idx,
                        kind,
                        heading_level: parsed.heading_level,
                        style: parsed.style,
                        label,
                        text: parsed.text.trim().to_string(),
                        table: None,
                        notes: None,
                    });
                }
            }
            "tbl" => {
                let next_block_idx = blocks.len();
                let table = parse_table(child, Some(next_block_idx), tracked_changes);
                if !table.rows.is_empty() {
                    let table_num = tables.len() + 1;
                    let label = format!(
                        "Table {} ({}x{})",
                        table_num,
                        table.row_count(),
                        table.col_count()
                    );
                    let display = table.to_display_text();
                    tables.push(table.clone());
                    blocks.push(DocBlock {
                        index: next_block_idx,
                        kind: DocBlockKind::Table,
                        heading_level: None,
                        style: Some("Table".to_string()),
                        label: Some(label),
                        text: display,
                        table: Some(table),
                        notes: None,
                    });
                }
            }
            "sdt" => {
                if let Some(content) = child.children().find(|n| has_tag(*n, "sdtContent")) {
                    walk_body_container(content, blocks, tables, tracked_changes, outline);
                }
            }
            _ => {}
        }
    }
}

struct ParsedParagraph {
    style: Option<String>,
    heading_level: Option<u8>,
    text: String,
}

fn parse_paragraph(
    p_node: Node<'_, '_>,
    block_index: Option<usize>,
    tracked_changes: &mut Vec<TrackedChange>,
) -> ParsedParagraph {
    let mut style: Option<String> = None;
    let mut outline_lvl: Option<u8> = None;

    if let Some(ppr) = p_node.children().find(|n| has_tag(*n, "pPr")) {
        for prop in ppr.children().filter(|n| n.is_element()) {
            match prop.tag_name().name() {
                "pStyle" => {
                    if let Some(val) = attr_local(prop, "val") {
                        style = Some(val.to_string());
                    }
                }
                "outlineLvl" => {
                    if let Some(val) = attr_local(prop, "val")
                        && let Ok(lvl) = val.parse::<u8>()
                        && lvl < 9
                    {
                        outline_lvl = Some(lvl + 1);
                    }
                }
                _ => {}
            }
        }
    }

    let heading_level = style
        .as_deref()
        .and_then(infer_heading_level_from_style)
        .or(outline_lvl);

    let mut text = String::new();
    collect_inline_nodes(p_node, &mut text, block_index, tracked_changes);

    ParsedParagraph {
        style,
        heading_level,
        text,
    }
}

fn infer_heading_level_from_style(style: &str) -> Option<u8> {
    let trimmed = style.trim();
    let lower = trimmed.to_ascii_lowercase();
    if lower == "title" {
        return Some(1);
    }
    if lower == "subtitle" {
        return Some(2);
    }
    if let Some(rest) = lower.strip_prefix("heading") {
        let digits = rest.trim();
        if let Ok(lvl) = digits.parse::<u8>()
            && (1..=9).contains(&lvl)
        {
            return Some(lvl);
        }
    }
    // Common Chinese Word built-in style IDs (e.g., "1", "2" only when explicit; "标题 1" -> 1).
    if let Some(rest) = trimmed.strip_prefix("标题") {
        let digits = rest.trim();
        if let Ok(lvl) = digits.parse::<u8>()
            && (1..=9).contains(&lvl)
        {
            return Some(lvl);
        }
    }
    None
}

fn collect_inline_nodes(
    parent: Node<'_, '_>,
    visible_out: &mut String,
    block_index: Option<usize>,
    tracked_changes: &mut Vec<TrackedChange>,
) {
    for child in parent.children().filter(|n| n.is_element()) {
        match child.tag_name().name() {
            "pPr" | "rPr" | "bookmarkStart" | "bookmarkEnd" | "commentRangeStart"
            | "commentRangeEnd" | "commentReference" | "proofErr" => {}
            "r" => {
                collect_run_visible_text(child, visible_out);
            }
            "ins" => {
                let mut ins_text = String::new();
                collect_revision_text(child, false, &mut ins_text);
                if !ins_text.is_empty() {
                    visible_out.push_str(&ins_text);
                    tracked_changes.push(TrackedChange {
                        id: attr_local(child, "id").map(str::to_string),
                        kind: RevisionKind::Insertion,
                        author: attr_local(child, "author").map(str::to_string),
                        date: attr_local(child, "date").map(str::to_string),
                        text: ins_text,
                        block_index,
                    });
                }
            }
            "del" => {
                let mut del_text = String::new();
                collect_revision_text(child, true, &mut del_text);
                if !del_text.is_empty() {
                    tracked_changes.push(TrackedChange {
                        id: attr_local(child, "id").map(str::to_string),
                        kind: RevisionKind::Deletion,
                        author: attr_local(child, "author").map(str::to_string),
                        date: attr_local(child, "date").map(str::to_string),
                        text: del_text,
                        block_index,
                    });
                }
            }
            "hyperlink" | "smartTag" | "fldSimple" | "sdtContent" => {
                collect_inline_nodes(child, visible_out, block_index, tracked_changes);
            }
            "sdt" => {
                if let Some(content) = child.children().find(|n| has_tag(*n, "sdtContent")) {
                    collect_inline_nodes(content, visible_out, block_index, tracked_changes);
                }
            }
            _ => {}
        }
    }
}

fn collect_run_visible_text(run: Node<'_, '_>, out: &mut String) {
    for child in run.children().filter(|n| n.is_element()) {
        match child.tag_name().name() {
            "t" => {
                if let Some(t) = child.text() {
                    out.push_str(t);
                }
            }
            "tab" => out.push('\t'),
            "br" | "cr" => out.push('\n'),
            "noBreakHyphen" => out.push('-'),
            "softHyphen" => {}
            _ => {}
        }
    }
}

fn collect_revision_text(node: Node<'_, '_>, is_deletion: bool, out: &mut String) {
    for desc in node.descendants().filter(|n| n.is_element()) {
        match desc.tag_name().name() {
            "delText" if is_deletion => {
                if let Some(t) = desc.text() {
                    out.push_str(t);
                }
            }
            "t" if !is_deletion => {
                if let Some(t) = desc.text() {
                    out.push_str(t);
                }
            }
            "tab" => out.push('\t'),
            "br" | "cr" => out.push('\n'),
            _ => {}
        }
    }
    // Fallback: some third-party DOCX writers put <w:t> inside <w:del>.
    if is_deletion && out.is_empty() {
        for desc in node.descendants().filter(|n| has_tag(*n, "t")) {
            if let Some(t) = desc.text() {
                out.push_str(t);
            }
        }
    }
}

fn parse_table(
    tbl_node: Node<'_, '_>,
    block_index: Option<usize>,
    tracked_changes: &mut Vec<TrackedChange>,
) -> DocTable {
    let mut rows = Vec::new();
    for tr in tbl_node.children().filter(|n| has_tag(*n, "tr")) {
        let mut cells = Vec::new();
        for tc in tr.children().filter(|n| has_tag(*n, "tc")) {
            let mut cell_paragraphs = Vec::new();
            for p in tc.children().filter(|n| has_tag(*n, "p")) {
                let parsed = parse_paragraph(p, block_index, tracked_changes);
                let trimmed = parsed.text.trim();
                if !trimmed.is_empty() {
                    cell_paragraphs.push(trimmed.to_string());
                }
            }
            cells.push(cell_paragraphs.join("\n"));
        }
        if !cells.is_empty() {
            rows.push(cells);
        }
    }
    DocTable { rows }
}

fn parse_comments_part(
    archive: &mut zip::ZipArchive<std::io::Cursor<&[u8]>>,
    zip_index: &OoxmlZipIndex,
    warnings: &mut Vec<String>,
) -> DocsResult<Vec<DocComment>> {
    let Some(comments_xml) = read_zip_text_indexed(archive, zip_index, "word/comments.xml")? else {
        return Ok(Vec::new());
    };

    let xml_doc = match roxmltree::Document::parse(&comments_xml) {
        Ok(doc) => doc,
        Err(err) => {
            warnings.push(format!("failed to parse word/comments.xml: {err}"));
            return Ok(Vec::new());
        }
    };

    let mut comments = Vec::new();
    for c_node in xml_doc.descendants().filter(|n| has_tag(*n, "comment")) {
        let id = attr_local(c_node, "id").unwrap_or("").to_string();
        let author = attr_local(c_node, "author").map(str::to_string);
        let initials = attr_local(c_node, "initials").map(str::to_string);
        let date = attr_local(c_node, "date").map(str::to_string);

        let mut paragraphs = Vec::new();
        for p in c_node.children().filter(|n| has_tag(*n, "p")) {
            let mut text = String::new();
            let mut ignored_revs = Vec::new();
            collect_inline_nodes(p, &mut text, None, &mut ignored_revs);
            let trimmed = text.trim();
            if !trimmed.is_empty() {
                paragraphs.push(trimmed.to_string());
            }
        }
        let text = paragraphs.join("\n");
        comments.push(DocComment {
            id,
            author,
            initials,
            date,
            text,
        });
    }

    Ok(comments)
}

fn compute_block_stats(blocks: &[DocBlock]) -> (usize, usize) {
    let mut words = 0usize;
    let mut chars = 0usize;
    for b in blocks {
        words += count_words(&b.text);
        chars += b.text.chars().count();
    }
    (words, chars)
}
