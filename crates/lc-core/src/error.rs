use std::path::PathBuf;
use thiserror::Error;

/// Core domain, URI, persistence, and export errors.
#[derive(Debug, Error)]
pub enum CoreError {
    #[error("invalid VFS URI '{input}': {reason}")]
    InvalidVfsUri { input: String, reason: String },

    #[error("unsupported VFS scheme '{0}'")]
    UnsupportedScheme(String),

    #[error("unable to resolve OS standard configuration directory")]
    ConfigDirUnavailable,

    #[error("I/O error at {path:?}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("TOML serialization error: {0}")]
    TomlSerialize(#[from] toml::ser::Error),

    #[error("TOML deserialization error: {0}")]
    TomlDeserialize(#[from] toml::de::Error),

    #[error("invalid hex color '{0}'")]
    InvalidColor(String),
}

pub type CoreResult<T> = Result<T, CoreError>;
