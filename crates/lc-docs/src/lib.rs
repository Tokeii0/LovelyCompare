//! Office document (PDF, DOCX, PPTX) structural, metadata, and text comparison engine
//! for LovelyCompare.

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
