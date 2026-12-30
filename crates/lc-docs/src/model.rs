//! Unified domain models for extracted office documents (`.docx`, `.pptx`, `.pdf`) and
//! forensic metadata, structured content blocks, tracked changes, and reviewer comments.

use std::collections::BTreeMap;
use std::io::Cursor;

use serde::{Deserialize, Serialize};
use zip::ZipArchive;

use crate::{DocsError, DocsResult};

/// Supported office and portable document formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DocFormat {
    Docx,
    Pptx,
    Pdf,
}

impl DocFormat {
    /// Human-readable short display label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Docx => "DOCX",
            Self::Pptx => "PPTX",
            Self::Pdf => "PDF",
        }
    }

    /// Canonical lowercase file extension without leading dot.
    pub const fn extension(self) -> &'static str {
        match self {
            Self::Docx => "docx",
            Self::Pptx => "pptx",
            Self::Pdf => "pdf",
        }
    }

    /// Detect document format from magic bytes (`%PDF`, `PK` ZIP interior) and file extension.
    pub fn detect(file_name: &str, bytes: &[u8]) -> DocsResult<Self> {
        // 1. PDF magic header (%PDF within the first 1024 bytes per ISO 32000-1 §7.5.2).
        let header_window = &bytes[..bytes.len().min(1024)];
        if header_window.windows(4).any(|w| w == b"%PDF") {
            return Ok(Self::Pdf);
        }

        // 2. ZIP magic header (PK\x03\x04, PK\x05\x06, or PK\x07\x08) -> inspect OOXML structure.
        if bytes.len() >= 4
            && bytes[0] == b'P'
            && bytes[1] == b'K'
            && matches!((bytes[2], bytes[3]), (3, 4) | (5, 6) | (7, 8))
        {
            if let Ok(archive) = ZipArchive::new(Cursor::new(bytes)) {
                let mut has_word = false;
                let mut has_ppt = false;
                for name in archive.file_names().flatten() {
                    let lower = name.to_ascii_lowercase();
                    if lower == "word/document.xml" || lower.starts_with("word/") {
                        has_word = true;
                        break;
                    }
                    if lower == "ppt/presentation.xml" || lower.starts_with("ppt/slides/") {
                        has_ppt = true;
                        break;
                    }
                }
                if has_word {
                    return Ok(Self::Docx);
                }
                if has_ppt {
                    return Ok(Self::Pptx);
                }
            }
            if let Some(ext_fmt) = Self::from_extension(file_name)
                && matches!(ext_fmt, Self::Docx | Self::Pptx)
            {
                return Ok(ext_fmt);
            }
            return Err(DocsError::InvalidDocument(format!(
                "ZIP archive '{file_name}' is neither a valid DOCX nor PPTX package"
            )));
        }

        // 3. Fallback to extension when magic bytes are non-standard.
        if let Some(ext_fmt) = Self::from_extension(file_name) {
            return Ok(ext_fmt);
        }

        Err(DocsError::InvalidDocument(format!(
            "unrecognized document format for '{file_name}' (expected DOCX, PPTX, or PDF)"
        )))
    }

    /// Detect format strictly by file extension, if recognized.
    pub fn from_extension(file_name: &str) -> Option<Self> {
        let lower = file_name.to_ascii_lowercase();
        if lower.ends_with(".docx") || lower.ends_with(".docm") {
            Some(Self::Docx)
        } else if lower.ends_with(".pptx") || lower.ends_with(".pptm") {
            Some(Self::Pptx)
        } else if lower.ends_with(".pdf") {
            Some(Self::Pdf)
        } else {
            None
        }
    }
}

/// Forensic document metadata normalized across DOCX/PPTX (`docProps/core.xml`, `app.xml`)
/// and PDF (`/Info` dictionary + header).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DocMetadata {
    pub title: Option<String>,
    pub subject: Option<String>,
    /// Author / `dc:creator` (OOXML) or `/Author` (PDF).
    pub creator: Option<String>,
    /// `cp:lastModifiedBy` (OOXML).
    pub last_modified_by: Option<String>,
    pub keywords: Option<String>,
    pub description: Option<String>,
    /// Creation timestamp (`dcterms:created` or PDF `/CreationDate`).
    pub created: Option<String>,
    /// Last-modified timestamp (`dcterms:modified` or PDF `/ModDate`).
    pub modified: Option<String>,
    /// Document revision counter (`cp:revision`).
    pub revision: Option<String>,
    /// Authoring software (`app:Application` or PDF `/Creator`).
    pub application: Option<String>,
    /// Authoring software version (`app:AppVersion`).
    pub app_version: Option<String>,
    /// PDF generator / post-processor (`/Producer`).
    pub producer: Option<String>,
    /// Page or slide count reported in document metadata / structure.
    pub pages: Option<u32>,
    /// Word count reported in `docProps/app.xml`.
    pub words: Option<u32>,
    /// PDF header version (e.g., `"1.7"`).
    pub pdf_version: Option<String>,
    /// Whether the document is marked as encrypted.
    pub encrypted: bool,
    /// Additional non-standard or format-specific forensic properties.
    pub extra: BTreeMap<String, String>,
}

impl DocMetadata {
    /// Forensic metadata keys whose modification warrants a tampering highlight in diff reports.
    pub fn is_forensic_key(key: &str) -> bool {
        matches!(
            key,
            "Author"
                | "Last Modified By"
                | "Created"
                | "Modified"
                | "Revision"
                | "Application"
                | "App Version"
                | "Producer"
                | "PDF Version"
                | "Encrypted"
        )
    }

    /// Return ordered canonical `(key, value)` pairs for deterministic metadata diffing and display.
    pub fn to_ordered_entries(&self) -> Vec<(String, String)> {
        let mut entries = Vec::with_capacity(16 + self.extra.len());
        fn push_opt(entries: &mut Vec<(String, String)>, k: &str, v: &Option<String>) {
            if let Some(val) = v
                && !val.trim().is_empty()
            {
                entries.push((k.to_string(), val.clone()));
            }
        }

        push_opt(&mut entries, "Title", &self.title);
        push_opt(&mut entries, "Author", &self.creator);
        push_opt(&mut entries, "Last Modified By", &self.last_modified_by);
        push_opt(&mut entries, "Subject", &self.subject);
        push_opt(&mut entries, "Keywords", &self.keywords);
        push_opt(&mut entries, "Description", &self.description);
        push_opt(&mut entries, "Created", &self.created);
        push_opt(&mut entries, "Modified", &self.modified);
        push_opt(&mut entries, "Revision", &self.revision);
        push_opt(&mut entries, "Application", &self.application);
        push_opt(&mut entries, "App Version", &self.app_version);
        push_opt(&mut entries, "Producer", &self.producer);
        if let Some(pages) = self.pages {
            entries.push(("Pages".to_string(), pages.to_string()));
        }
        if let Some(words) = self.words {
            entries.push(("Words".to_string(), words.to_string()));
        }
        push_opt(&mut entries, "PDF Version", &self.pdf_version);
        if self.pdf_version.is_some() || self.encrypted {
            entries.push((
                "Encrypted".to_string(),
                if self.encrypted { "true" } else { "false" }.to_string(),
            ));
        }

        for (k, v) in &self.extra {
            if !v.trim().is_empty() {
                entries.push((k.clone(), v.clone()));
            }
        }
        entries
    }
}

/// Structural classification of a content block inside an extracted document.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DocBlockKind {
    Paragraph,
    Heading,
    Table,
    Slide,
    Page,
}

impl DocBlockKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Paragraph => "Paragraph",
            Self::Heading => "Heading",
            Self::Table => "Table",
            Self::Slide => "Slide",
            Self::Page => "Page",
        }
    }
}

/// Embedded table extracted from a DOCX (`<w:tbl>`) or PPTX (`<a:tbl>`) document.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DocTable {
    pub rows: Vec<Vec<String>>,
}

impl DocTable {
    /// Number of rows in this table.
    pub fn row_count(&self) -> usize {
        self.rows.len()
    }

    /// Maximum column count across all rows.
    pub fn col_count(&self) -> usize {
        self.rows.iter().map(Vec::len).max().unwrap_or(0)
    }

    /// Format the table as deterministic, pipe-delimited tabular text for diffing and reports.
    pub fn to_display_text(&self) -> String {
        self.rows
            .iter()
            .map(|row| {
                row.iter()
                    .map(|cell| {
                        cell.lines()
                            .map(str::trim)
                            .filter(|l| !l.is_empty())
                            .collect::<Vec<_>>()
                            .join(" ")
                    })
                    .collect::<Vec<_>>()
                    .join(" | ")
            })
            .collect::<Vec<_>>()
            .join("\n")
    }
}

/// Single ordered structural block inside an [`ExtractedDocument`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DocBlock {
    pub index: usize,
    pub kind: DocBlockKind,
    /// Heading outline level (`1..=9`) when `kind == DocBlockKind::Heading`.
    pub heading_level: Option<u8>,
    /// Style or structural tag (e.g., `"Heading1"`, `"Normal"`, `"Table"`, `"Slide 1"`, `"Page 1"`).
    pub style: Option<String>,
    /// Short human-readable label (e.g., `"Slide 2: Revenue"`, `"Page 1"`, `"Table 1 (4x4)"`).
    pub label: Option<String>,
    /// Canonical visible text of this block.
    pub text: String,
    /// Structured grid when `kind == DocBlockKind::Table`.
    pub table: Option<DocTable>,
    /// Speaker notes attached to a slide when `kind == DocBlockKind::Slide`.
    pub notes: Option<String>,
}

/// Type of Word OOXML tracked change (`<w:ins>` vs `<w:del>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RevisionKind {
    Insertion,
    Deletion,
}

impl RevisionKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Insertion => "Insertion (w:ins)",
            Self::Deletion => "Deletion (w:del)",
        }
    }
}

/// Forensic record of a Word Tracked Change (`<w:ins>` or `<w:del>`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TrackedChange {
    pub id: Option<String>,
    pub kind: RevisionKind,
    pub author: Option<String>,
    pub date: Option<String>,
    pub text: String,
    /// Index of the owning [`DocBlock`] where this revision appeared, if any.
    pub block_index: Option<usize>,
}

/// Reviewer comment extracted from `word/comments.xml`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DocComment {
    pub id: String,
    pub author: Option<String>,
    pub initials: Option<String>,
    pub date: Option<String>,
    pub text: String,
}

/// Structured PowerPoint slide representation (`ppt/slides/slideN.xml` + `notesSlideN.xml`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DocSlide {
    pub number: u32,
    pub title: Option<String>,
    pub body_paragraphs: Vec<String>,
    pub tables: Vec<DocTable>,
    pub notes: Option<String>,
}

impl DocSlide {
    /// Combine title, body paragraphs, and slide tables into canonical slide text.
    pub fn combined_text(&self) -> String {
        let mut parts = Vec::new();
        if let Some(title) = &self.title
            && !title.trim().is_empty()
        {
            parts.push(title.trim().to_string());
        }
        for p in &self.body_paragraphs {
            if !p.trim().is_empty() {
                parts.push(p.trim().to_string());
            }
        }
        for t in &self.tables {
            let txt = t.to_display_text();
            if !txt.trim().is_empty() {
                parts.push(txt);
            }
        }
        parts.join("\n")
    }
}

/// Structured PDF page representation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DocPage {
    pub number: u32,
    pub text: String,
}

/// Outline entry (headings for DOCX, slide titles for PPTX, page anchors for PDF).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DocOutlineEntry {
    pub block_index: usize,
    pub level: u8,
    pub title: String,
}

/// Complete forensic extraction result for a single DOCX, PPTX, or PDF document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtractedDocument {
    pub file_name: String,
    pub file_path: Option<String>,
    pub format: DocFormat,
    pub file_size: u64,
    /// Lowercase 64-character SHA-256 hex digest of raw document bytes.
    pub sha256: String,
    /// Lowercase 64-character BLAKE3 hex digest of raw document bytes.
    pub blake3: String,
    pub metadata: DocMetadata,
    pub blocks: Vec<DocBlock>,
    pub tables: Vec<DocTable>,
    pub slides: Vec<DocSlide>,
    pub pages: Vec<DocPage>,
    pub tracked_changes: Vec<TrackedChange>,
    pub comments: Vec<DocComment>,
    pub outline: Vec<DocOutlineEntry>,
    pub word_count: usize,
    pub char_count: usize,
    pub warnings: Vec<String>,
}

impl ExtractedDocument {
    /// Produce clean concatenated normalized plain text suitable for downstream forensic
    /// plagiarism detection (`lc-plagiarism`) and full-text search.
    pub fn plain_text_for_plagiarism(&self) -> String {
        let mut segments = Vec::with_capacity(self.blocks.len() + self.slides.len());
        for block in &self.blocks {
            let normalized = normalize_text_for_plagiarism(&block.text);
            if !normalized.is_empty() {
                segments.push(normalized);
            }
            if let Some(notes) = &block.notes {
                let norm_notes = normalize_text_for_plagiarism(notes);
                if !norm_notes.is_empty() {
                    segments.push(norm_notes);
                }
            }
        }
        segments.join("\n\n")
    }
}

/// Normalize extracted text into clean, deterministic lines for plagiarism fingerprinting.
pub fn normalize_text_for_plagiarism(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for line in raw.split(['\n', '\r']) {
        let mut line_has_token = false;
        for token in line.split_whitespace() {
            if !line_has_token {
                if !out.is_empty() {
                    out.push('\n');
                }
                line_has_token = true;
            } else {
                out.push(' ');
            }
            out.push_str(token);
        }
    }
    out
}

/// Count words across Latin/alphanumeric tokens and individual CJK ideographs.
pub fn count_words(text: &str) -> usize {
    let mut count = 0usize;
    let mut in_word = false;
    for ch in text.chars() {
        if is_cjk(ch) {
            if in_word {
                count += 1;
                in_word = false;
            }
            count += 1;
        } else if ch.is_alphanumeric() || ch == '_' || ch == '\'' {
            in_word = true;
        } else if in_word {
            count += 1;
            in_word = false;
        }
    }
    if in_word {
        count += 1;
    }
    count
}

fn is_cjk(ch: char) -> bool {
    matches!(
        ch as u32,
        0x3040..=0x30FF
            | 0x3400..=0x4DBF
            | 0x4E00..=0x9FFF
            | 0xF900..=0xFAFF
            | 0xAC00..=0xD7AF
    )
}
