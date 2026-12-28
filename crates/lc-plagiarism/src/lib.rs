//! Forensic code plagiarism detection, identifier canonicalization, AST structural
//! fingerprinting, and batch similarity matrix engine for LovelyCompare.

use thiserror::Error;

/// Crate identifier marker for workspace checks.
pub const CRATE_NAME: &str = "lc-plagiarism";

/// Errors produced by the forensic plagiarism analysis engine.
#[derive(Debug, Error)]
pub enum PlagiarismError {
    #[error("I/O error while reading source input: {0}")]
    Io(#[from] std::io::Error),

    #[error("invalid analysis input: {0}")]
    InvalidInput(String),

    #[error("core domain error: {0}")]
    Core(#[from] lc_core::CoreError),
}

/// Convenience result alias for `lc-plagiarism` operations.
pub type PlagiarismResult<T> = Result<T, PlagiarismError>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crate_skeleton_smoke() {
        assert_eq!(CRATE_NAME, "lc-plagiarism");
        let err = PlagiarismError::InvalidInput("empty corpus".into());
        assert!(err.to_string().contains("empty corpus"));
    }
}
