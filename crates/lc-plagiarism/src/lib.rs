//! Forensic code plagiarism detection, rename-resistant canonical tokenization,
//! MOSS-style Winnowing fingerprinting, Tree-sitter AST structural similarity,
//! parallel batch corpus workflows, and chain-of-custody report exporters for LovelyCompare.

mod archive_ingest;
pub mod ast_sim;
pub mod batch;
pub mod engine;
pub mod hash;
pub mod passages;
pub mod report;
pub mod tokenizer;
pub mod winnow;

use thiserror::Error;

/// Crate identifier marker for workspace checks.
pub const CRATE_NAME: &str = "lc-plagiarism";

/// Engine version string embedded in forensic reports.
pub const ENGINE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Errors produced by the forensic plagiarism analysis engine.
#[derive(Debug, Error)]
pub enum PlagiarismError {
    #[error("I/O error while reading source input: {0}")]
    Io(#[from] std::io::Error),

    #[error("invalid analysis input: {0}")]
    InvalidInput(String),

    #[error("archive extraction error: {0}")]
    Archive(String),

    #[error("report serialization error: {0}")]
    Serialization(#[from] serde_json::Error),

    #[error("analysis cancelled by caller")]
    Cancelled,

    #[error("core domain error: {0}")]
    Core(#[from] lc_core::CoreError),
}

/// Convenience result alias for `lc-plagiarism` operations.
pub type PlagiarismResult<T> = Result<T, PlagiarismError>;

pub use ast_sim::{
    AstProfile, AstSimilarity, AstSubtreeMatch, AstSubtreeSignature, build_ast_profile,
    compare_ast_profiles, find_similar_ast_subtrees,
};
pub use batch::{
    AnalyzedFileEvidence, BatchMode, BatchSimilarityReport, CodeSource, ProgressCallback,
    RiskSummary, ScanPhase, ScanProgress, compare_batch_directories, compare_corpus_all_pairs,
    group_matches_by_left, scan_snippet_against_corpus,
};
pub use engine::{
    PairSimilarityMatch, PlagiarismRisk, PreparedDocument, ScoringMode, SimilarityBreakdown,
    SimilarityConfig, compare_code_pair, compare_prepared, compare_snippet_to_code,
};
pub use hash::{
    EvidenceDigest, compute_digest_bytes, compute_digest_file, compute_digest_str,
    verify_digest_bytes,
};
pub use passages::{
    LineSignatureProfile, LineSimilarityStats, MatchKind, MatchedPassage, PassageExtraction,
    build_line_signature_profile, compare_line_profiles, extract_matched_passages,
};
pub use report::{
    export_forensic_csv, export_forensic_html, export_forensic_json, export_forensic_markdown,
    write_forensic_json,
};
pub use tokenizer::{
    CANON_IDENT, CANON_NUMBER, CANON_STRING, SourceLanguage, SourceToken, TokenKind,
    TokenizerOptions, is_keyword, tokenize,
};
pub use winnow::{
    Fingerprint, IndexQueryScratch, InvertedIndex, WinnowProfile, WinnowSimilarity,
    compare_sorted_hash_sets, compare_winnow_profiles, compute_kgram_hashes_from_strs,
    rolling_kgram_hashes, winnow_tokens,
};
