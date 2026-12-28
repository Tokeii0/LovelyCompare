use thiserror::Error;

/// Errors returned by operations in `lc-diff`.
#[derive(Debug, Error)]
pub enum DiffError {
    #[error("invalid grammar regex '{pattern}': {source}")]
    InvalidRegex {
        pattern: String,
        #[source]
        source: regex::Error,
    },

    #[error("invalid manual alignment anchor: {reason}")]
    InvalidAnchor { reason: String },

    #[error("line range {start}..{end} is out of bounds for document with {line_count} lines")]
    InvalidLineRange {
        start: usize,
        end: usize,
        line_count: usize,
    },

    #[error("text contains characters that cannot be represented in encoding {encoding}")]
    EncodingUnmappable { encoding: &'static str },

    #[error("unsupported AST language '{0}'")]
    UnsupportedLanguage(String),

    #[error("failed to parse AST for {language}: {reason}")]
    AstParseFailed { language: String, reason: String },

    #[error("merge conflict id {0} not found")]
    ConflictNotFound(usize),

    #[error("cannot render clean merge output while {0} conflict(s) remain unresolved")]
    UnresolvedConflicts(usize),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, DiffError>;
