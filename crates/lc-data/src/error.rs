use std::path::PathBuf;

use thiserror::Error;

/// Unified error type for all `lc-data` comparison engines.
#[derive(Debug, Error)]
pub enum DataError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("I/O error at '{path}': {source}")]
    IoPath {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("CSV error: {0}")]
    Csv(#[from] csv::Error),

    #[error("Spreadsheet error: {0}")]
    Spreadsheet(String),

    #[error("Sheet not found: {0}")]
    SheetNotFound(String),

    #[error("Index out of bounds: {0}")]
    IndexOutOfBounds(String),

    #[error("JSON parse/serialize error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("YAML parse/serialize error: {0}")]
    Yaml(#[from] serde_yaml_ng::Error),

    #[error("TOML parse error: {0}")]
    TomlDe(#[from] toml::de::Error),

    #[error("TOML serialize error: {0}")]
    TomlSer(#[from] toml::ser::Error),

    #[error("XML parse error: {0}")]
    Xml(#[from] roxmltree::Error),

    #[error("Unsupported or unknown format: {0}")]
    UnsupportedFormat(String),

    #[error("Invalid hex pattern: {0}")]
    InvalidHexPattern(String),

    #[error("Hex edit error: {0}")]
    HexError(String),

    #[error("Image decode/encode error: {0}")]
    Image(#[from] image::ImageError),

    #[error("Invalid image buffer: {0}")]
    InvalidImageBuffer(String),

    #[error("NDJSON/JSONL error: {0}")]
    Ndjson(String),

    #[error("SQL dump parse error: {0}")]
    SqlDump(String),

    #[error("Parquet error: {0}")]
    Parquet(String),

    #[error("Invalid operation: {0}")]
    InvalidOperation(String),
}

/// Convenience result alias for `lc-data`.
pub type DataResult<T> = Result<T, DataError>;

impl DataError {
    pub(crate) fn io_path(path: impl Into<PathBuf>, source: std::io::Error) -> Self {
        Self::IoPath {
            path: path.into(),
            source,
        }
    }
}
