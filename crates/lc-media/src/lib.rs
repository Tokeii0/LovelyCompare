//! Audio waveform, spectral FFT, loudness, and metadata comparison engine
//! for LovelyCompare.

use thiserror::Error;

/// Crate identifier marker for workspace checks and view wiring.
pub const CRATE_NAME: &str = "lc-media";

/// Errors produced by the audio comparison engine.
#[derive(Debug, Error)]
pub enum MediaError {
    #[error("I/O error while reading audio file: {0}")]
    Io(#[from] std::io::Error),

    #[error("invalid or unsupported audio format: {0}")]
    InvalidAudio(String),

    #[error("audio decode error: {0}")]
    Decode(String),

    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("core domain error: {0}")]
    Core(#[from] lc_core::CoreError),
}

/// Convenience result alias for `lc-media` operations.
pub type MediaResult<T> = Result<T, MediaError>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crate_marker_and_error_display() {
        assert_eq!(CRATE_NAME, "lc-media");
        let err = MediaError::InvalidAudio("bad RIFF header".into());
        assert!(err.to_string().contains("bad RIFF header"));
    }
}
