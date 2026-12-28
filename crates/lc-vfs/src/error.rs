use std::io;

use lc_core::{CoreError, VfsScheme};
use thiserror::Error;

/// Unified error type across all VFS providers, folder scanning, and sync operations.
#[derive(Debug, Error)]
pub enum VfsError {
    #[error(transparent)]
    Core(#[from] CoreError),

    #[error("I/O error on '{path}': {source}")]
    Io {
        path: String,
        #[source]
        source: io::Error,
    },

    #[error("path not found: {0}")]
    NotFound(String),

    #[error("not a directory: {0}")]
    NotADirectory(String),

    #[error("not a regular file: {0}")]
    NotAFile(String),

    #[error("path already exists: {0}")]
    AlreadyExists(String),

    #[error("read-only filesystem or resource: {0}")]
    ReadOnly(String),

    #[error("operation '{operation}' is not supported by {scheme}:// provider")]
    Unsupported {
        scheme: VfsScheme,
        operation: &'static str,
    },

    #[error("invalid VFS URI for provider: {0}")]
    InvalidUri(String),

    #[error("archive error: {0}")]
    Archive(String),

    #[error("recycle bin / trash error: {0}")]
    Trash(String),

    #[error("SFTP error: {0}")]
    Sftp(String),

    #[error("SSH authentication failed: {0}")]
    SshAuth(String),

    #[error("Git repository error: {0}")]
    Git(String),

    #[error("WebDAV error: {0}")]
    WebDav(String),

    #[error("S3 / object storage error: {0}")]
    S3(String),

    #[error("FTP / FTPS error: {0}")]
    Ftp(String),

    #[error("filesystem watch error: {0}")]
    Watch(String),

    #[error("filter configuration error: {0}")]
    Filter(String),

    #[error("operation cancelled")]
    Cancelled,

    #[error("sync safety check failed: {0}")]
    SyncSafetyViolation(String),

    #[error("sync conflict on '{0}'")]
    Conflict(String),
}

impl VfsError {
    /// Convert a standard I/O error into the most specific [`VfsError`] variant.
    pub fn from_io(path: impl Into<String>, source: io::Error) -> Self {
        let path = path.into();
        match source.kind() {
            io::ErrorKind::NotFound => Self::NotFound(path),
            io::ErrorKind::AlreadyExists => Self::AlreadyExists(path),
            _ => Self::Io { path, source },
        }
    }
}

pub type VfsResult<T> = Result<T, VfsError>;
