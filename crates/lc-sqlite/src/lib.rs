//! SQLite database schema, table/row comparison, and migration SQL generation engine
//! for LovelyCompare.

use thiserror::Error;

/// Crate identifier marker for workspace checks and view wiring.
pub const CRATE_NAME: &str = "lc-sqlite";

/// Errors produced by the SQLite comparison engine.
#[derive(Debug, Error)]
pub enum SqliteError {
    #[error("I/O error while reading SQLite database: {0}")]
    Io(#[from] std::io::Error),

    #[error("invalid or unsupported SQLite database: {0}")]
    InvalidDatabase(String),

    #[error("SQLite query or schema error: {0}")]
    Query(String),

    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("core domain error: {0}")]
    Core(#[from] lc_core::CoreError),
}

/// Convenience result alias for `lc-sqlite` operations.
pub type SqliteResult<T> = Result<T, SqliteError>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crate_marker_and_error_display() {
        assert_eq!(CRATE_NAME, "lc-sqlite");
        let err = SqliteError::InvalidDatabase("corrupt header".into());
        assert!(err.to_string().contains("corrupt header"));
    }
}
