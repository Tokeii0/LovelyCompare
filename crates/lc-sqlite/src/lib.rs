//! SQLite forensic database schema inspector, primary-key-aligned row data comparator,
//! transactional SQL migration patch generator, and self-contained HTML/Markdown/JSON report
//! exporter for LovelyCompare.

pub mod data_diff;
pub mod demo;
pub mod export;
pub mod schema;

use thiserror::Error;

/// Crate identifier marker for workspace checks and view wiring.
pub const CRATE_NAME: &str = "lc-sqlite";

/// Errors produced by the SQLite forensic comparison engine.
#[derive(Debug, Error)]
pub enum SqliteError {
    #[error("I/O error while reading SQLite database: {0}")]
    Io(#[from] std::io::Error),

    #[error("invalid or unsupported SQLite database: {0}")]
    InvalidDatabase(String),

    #[error("SQLite query or schema error: {0}")]
    Query(String),

    #[error("SQLite engine error: {0}")]
    Sqlite(#[from] rusqlite::Error),

    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("core domain error: {0}")]
    Core(#[from] lc_core::CoreError),
}

/// Convenience result alias for `lc-sqlite` operations.
pub type SqliteResult<T> = Result<T, SqliteError>;

// Ergonomic crate-root re-exports for CLI & GUI (`SqliteView`) consumers.
pub use data_diff::{
    CellDiff, CompareOptions, DataDiffSummary, KeyStrategy, RowDiff, RowDiffStatus, SqlCellValue,
    SqliteCompareReport, TableDataDiff, compare_connections, compare_sqlite_bytes,
    compare_sqlite_files, diff_table_data, serialize_connection_bytes,
};
pub use demo::{build_demo_sqlite_pair, compare_demo_sqlite};
pub use export::{
    export_sql_migration_patch, export_sqlite_html, export_sqlite_json, export_sqlite_markdown,
    quote_sql_literal, quote_sql_text,
};
pub use schema::{
    ColumnDiff, ColumnDiffStatus, ColumnSchema, DatabaseMetadata, DatabaseSchema,
    ForeignKeySchema, IndexSchema, ObjectDiff, SQLITE_HEADER_MAGIC, SchemaDiff, SchemaDiffSummary,
    SchemaObjectKind, SchemaObjectStatus, TableSchema, TableSchemaDiff, TriggerSchema, ViewSchema,
    compute_digests, compute_file_digests, diff_schemas, inspect_metadata, inspect_schema,
    open_in_memory, open_readonly, quote_ident, validate_sqlite_bytes,
};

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
