//! Binary executable & archive package (PE/ELF/Mach-O/IPA/JAR/WAR) structural forensics
//! comparison engine for LovelyCompare.

use thiserror::Error;

/// Crate identifier marker for workspace checks and view wiring.
pub const CRATE_NAME: &str = "lc-binary";

/// Errors produced by the binary executable & package analysis engine.
#[derive(Debug, Error)]
pub enum BinaryError {
    #[error("I/O error while reading binary artifact: {0}")]
    Io(#[from] std::io::Error),

    #[error("invalid or unsupported binary format: {0}")]
    InvalidFormat(String),

    #[error("binary archive inspection error: {0}")]
    Archive(String),

    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("core domain error: {0}")]
    Core(#[from] lc_core::CoreError),
}

/// Convenience result alias for `lc-binary` operations.
pub type BinaryResult<T> = Result<T, BinaryError>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crate_marker_and_error_display() {
        assert_eq!(CRATE_NAME, "lc-binary");
        let err = BinaryError::InvalidFormat("unknown magic".into());
        assert!(err.to_string().contains("unknown magic"));
    }
}
