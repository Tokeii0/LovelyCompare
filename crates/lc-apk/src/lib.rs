//! Android APK/AAB/XAPK forensic comparison engine (AXML manifest, DEX bytecode classes/methods,
//! native `.so` ABI breakdown, APK signing certificates, and repackaging detection).

use thiserror::Error;

/// Crate identifier marker for workspace checks.
pub const CRATE_NAME: &str = "lc-apk";

/// Errors produced by the Android APK forensic parser and comparator.
#[derive(Debug, Error)]
pub enum ApkError {
    #[error("I/O error while reading APK package: {0}")]
    Io(#[from] std::io::Error),

    #[error("invalid or unsupported APK structure: {0}")]
    InvalidArchive(String),

    #[error("core domain error: {0}")]
    Core(#[from] lc_core::CoreError),
}

/// Convenience result alias for `lc-apk` operations.
pub type ApkResult<T> = Result<T, ApkError>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crate_skeleton_smoke() {
        assert_eq!(CRATE_NAME, "lc-apk");
        let err = ApkError::InvalidArchive("missing AndroidManifest.xml".into());
        assert!(err.to_string().contains("AndroidManifest.xml"));
    }
}
