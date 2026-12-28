//! Production text diff, inline word/character diff, block move detection, manual alignment,
//! rules & grammar classification, Tree-sitter AST semantic diff, 3-way merge, live-editable
//! documents, and multi-encoding / EOL conversion engine for LovelyCompare.

pub mod algorithms;
pub mod ast_diff;
pub mod document;
pub mod encoding;
pub mod error;
pub mod inline;
pub mod merge;
pub mod moves;
pub mod rules;
pub mod syntax;
pub mod text_diff;

pub use lc_core::{
    ComparisonRules, DiffAlgorithmKind, DiffKind, EolPolicy, FileFormatRule, GrammarElementKind,
    GrammarRule,
};

pub use algorithms::{DiffOp, diff_slices, intern_pair};
pub use ast_diff::{
    AstDiffOptions, AstDiffResult, AstDiffStats, AstLanguage, AstOutline, AstOutlineNode,
    AstSymbol, FlatOutlineItem, SemanticDeltaKind, SymbolKind, ast_diff, ast_diff_for_path,
    parse_symbols,
};
pub use document::{
    DiffSide, EditableTextDoc, copy_hunk_left_to_right, copy_hunk_right_to_left, delete_hunk,
};
pub use encoding::{
    DecodedText, LineEnding, LineSlice, TextEncoding, convert_line_endings, decode_bytes,
    detect_encoding, detect_line_ending, encode_text, encode_text_lossy, join_lines,
    split_lines_content, split_lines_with_eol,
};
pub use error::{DiffError, Result};
pub use inline::{
    AlignedCharCell, InlineDiff, InlineSpan, InlineTag, LineDetailStrip, build_line_detail_strip,
    diff_inline_chars, diff_inline_words,
};
pub use merge::{
    ConflictRegion, MergeOrigin, MergeRegion, MergeResult, MergeStats, ResolveChoice,
    merge_three_way, merge_three_way_with_algorithm,
};
pub use moves::{MoveDetectionConfig, MoveId, MovedBlock, detect_moves};
pub use rules::{DiffImportance, GrammarSpan, RuleEngine};
pub use syntax::{
    ExtendedLanguage, LanguageInfo, SyntaxRole, SyntaxSpan, detect_language,
    highlight_document_for_path, highlight_lines, highlight_text, supported_languages,
};
pub use text_diff::{
    AlignedRow, DiffHunk, DiffOptions, DiffResult, DiffStats, ManualAlignment, diff_text,
    diff_text_default, diff_text_with_algorithm,
};

/// Crate identifier marker.
pub const CRATE_NAME: &str = "lc-diff";
