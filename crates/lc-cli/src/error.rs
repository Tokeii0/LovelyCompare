//! Error types and standard process exit codes for `lc-cli`.

use std::path::PathBuf;

use thiserror::Error;

/// Exit code when files are identical, merge succeeded cleanly, or setup completed without errors.
pub const EXIT_OK: i32 = 0;

/// Exit code when comparison found differences or a 3-way merge has unresolved conflicts.
pub const EXIT_DIFFERENCES: i32 = 1;

/// Exit code on invalid CLI arguments, missing files, I/O errors, or external command failures.
pub const EXIT_ERROR: i32 = 2;

/// Convenient result alias for `lc-cli` operations.
pub type CliResult<T> = Result<T, CliError>;

/// Errors returned by CLI argument parsing, headless comparison/merge, or `git-setup`.
#[derive(Debug, Error)]
pub enum CliError {
    #[error("{0}")]
    Usage(String),

    #[error("invalid path or VFS URI '{input}': {reason}")]
    InvalidUri { input: String, reason: String },

    #[error("I/O error at '{}': {source}", path.display())]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("I/O error writing output stream: {0}")]
    OutputIo(#[source] std::io::Error),

    #[error("core error: {0}")]
    Core(#[from] lc_core::CoreError),

    #[error("diff error: {0}")]
    Diff(#[from] lc_diff::DiffError),

    #[error("VFS error: {0}")]
    Vfs(#[from] lc_vfs::VfsError),

    #[error("data engine error: {0}")]
    Data(#[from] lc_data::DataError),

    #[error("plagiarism engine error: {0}")]
    Plagiarism(#[from] lc_plagiarism::PlagiarismError),

    #[error("APK forensic engine error: {0}")]
    Apk(#[from] lc_apk::ApkError),

    #[error("SQLite forensic engine error: {0}")]
    Sqlite(#[from] lc_sqlite::SqliteError),

    #[error("binary forensic engine error: {0}")]
    Binary(#[from] lc_binary::BinaryError),

    #[error("document forensic engine error: {0}")]
    Docs(#[from] lc_docs::DocsError),

    #[error("audio forensic engine error: {0}")]
    Media(#[from] lc_media::MediaError),

    #[error("automation script error: {0}")]
    Script(String),

    #[error("git command failed ({command}): {detail}")]
    GitCommandFailed { command: String, detail: String },
}
