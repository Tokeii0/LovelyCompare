//! Pure-Rust Office & PDF forensic document comparison engine for LovelyCompare.
//!
//! Capabilities (zero external LibreOffice / `pdftotext` CLI dependencies):
//! - **Word `.docx` forensic extractor** ([`docx`]): ordered headings, paragraphs, embedded
//!   tables, Word Tracked Changes (`w:ins` / `w:del` with author & date), reviewer comments
//!   (`word/comments.xml`), and `docProps/{core,app}.xml` metadata.
//! - **PowerPoint `.pptx` forensic extractor** ([`pptx`]): numerically ordered slides
//!   (`slideN.xml`), titles, text runs, tables, speaker notes (`notesSlideN.xml`), and metadata.
//! - **PDF `.pdf` forensic extractor** ([`pdf`]): per-page text extraction (`lopdf` + clean
//!   content-stream `Tj`/`TJ` fallback) and `/Info` dictionary provenance metadata.
//! - **Unified document comparator** ([`diff`]): magic-byte/extension auto-detection, SHA-256 &
//!   BLAKE3 chain-of-custody, forensic metadata tampering table, structured block diff with
//!   word-level inline spans (`lc_diff::diff_inline_words`), tracked-change & comment diffs,
//!   and `plain_text_for_plagiarism()` handoff for `lc-plagiarism`.
//! - **Report exporters & built-in demos** ([`report`], [`demo`]): themed localized HTML5,
//!   GitHub-Flavored Markdown, deterministic JSON, and valid `.docx`/`.pptx`/`.pdf` demo pairs.

pub mod demo;
pub mod diff;
pub mod docx;
pub mod model;
pub mod ooxml;
pub mod pdf;
pub mod pptx;
pub mod report;

use thiserror::Error;

/// Crate identifier marker for workspace checks and view wiring.
pub const CRATE_NAME: &str = "lc-docs";

/// Errors produced by the office document comparison engine.
#[derive(Debug, Error)]
pub enum DocsError {
    #[error("I/O error while reading document: {0}")]
    Io(#[from] std::io::Error),

    #[error("invalid or unsupported document format: {0}")]
    InvalidDocument(String),

    #[error("document parse error: {0}")]
    Parse(String),

    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("core domain error: {0}")]
    Core(#[from] lc_core::CoreError),
}

/// Convenience result alias for `lc-docs` operations.
pub type DocsResult<T> = Result<T, DocsError>;

// Ergonomic crate-root re-exports for GUI (`DocView`), CLI, and plagiarism bridge consumers.
pub use demo::{
    PdfBuildSpec, PptxSlideInput, build_demo_docx_pair, build_demo_pdf_pair, build_demo_pptx_pair,
    build_pdf_bytes, build_pptx_zip,
};
pub use diff::{
    CommentsDiff, DocBlockDiff, DocBlockStatus, DocCompareReport, DocCompareSummary,
    DocMetadataDiff, TrackedChangesDiff, compare_document_bytes, compare_document_files,
    compare_documents, extract_document_bytes, extract_document_file,
};
pub use docx::{extract_docx_bytes, extract_docx_file};
pub use model::{
    DocBlock, DocBlockKind, DocComment, DocFormat, DocMetadata, DocOutlineEntry, DocPage, DocSlide,
    DocTable, ExtractedDocument, RevisionKind, TrackedChange, count_words,
    normalize_text_for_plagiarism,
};
pub use pdf::{extract_pdf_bytes, extract_pdf_file};
pub use pptx::{extract_pptx_bytes, extract_pptx_file};
pub use report::{export_doc_html, export_doc_json, export_doc_markdown};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crate_marker_and_error_display() {
        assert_eq!(CRATE_NAME, "lc-docs");
        let err = DocsError::InvalidDocument("missing PDF trailer".into());
        assert!(err.to_string().contains("missing PDF trailer"));
    }
}
