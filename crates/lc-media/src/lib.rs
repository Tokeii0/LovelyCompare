//! Pure-Rust Audio Waveform, STFT Spectrogram Heatmap, Acoustic Fingerprint, Loudness,
//! and Metadata Tag Comparison Engine for LovelyCompare.
//!
//! - [`decoder`]: Multi-format WAV, MP3, FLAC, and OGG/Vorbis decoding via `symphonia` into
//!   normalized mono-mix `f32` PCM (`-1.0..=1.0`), cryptographic SHA-256/BLAKE3 hashes, and
//!   ID3/Vorbis/FLAC/RIFF tag extraction.
//! - [`analysis`]: Synchronized dual-track peak/RMS waveform envelopes, Hann-windowed STFT
//!   spectrogram (`rustfft`), Spectrogram Difference Heatmap RGBA8 buffers for GPUI `RenderImage`,
//!   64-bit spectral fingerprints, cosine similarity, Pearson correlation, and exact `[start..end]`
//!   divergence segment detection.
//! - [`diff`]: Full [`AudioCompareReport`] orchestrator and field-level tag diffing.
//! - [`demo`]: Built-in synthetic WAV/FLAC/Ogg-FLAC encoders and demo audio pair generator.
//! - [`report`]: Self-contained HTML5 (with inline SVG waveform), Markdown, and JSON exporters.

pub mod analysis;
pub mod decoder;
pub mod demo;
pub mod diff;
pub mod report;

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

// Ergonomic crate-root re-exports for CLI & GUI (`AudioView`) consumers.
pub use analysis::{
    AudioDiffKind, AudioDiffSegment, AudioFingerprint, AudioLoudnessStats, AudioRgbaImage,
    DEFAULT_SPECTROGRAM_HEIGHT, DEFAULT_SPECTROGRAM_WIDTH, DEFAULT_WAVEFORM_BINS, DiffFrameRms,
    FusedPcmAnalysis, HeatmapRenderOutput, SpectrogramData, StftWithLinear, WaveformTrack,
    analyze_pcm_pair_fused, build_waveform_track, compute_audio_fingerprint,
    compute_loudness_stats, compute_spectral_cosine_similarity,
    compute_spectral_cosine_similarity_linear, compute_stft_spectrogram,
    compute_stft_spectrogram_with_linear, compute_waveform_correlation, detect_diff_segments,
    detect_diff_segments_from_frame_rms, detect_diff_segments_with_global_rms,
    fingerprint_similarity, render_spectrogram_diff_heatmap, render_spectrogram_rgba,
    resample_linear,
};
pub use decoder::{
    AudioFormat, AudioMetadata, AudioTags, DecodedAudio, decode_audio_bytes, decode_audio_file,
    decode_audio_vec, is_audio_extension,
};
pub use demo::{
    build_demo_wav_pair, encode_pcm16_flac, encode_pcm16_ogg_flac, encode_pcm16_wav,
};
pub use diff::{
    AudioCompareOptions, AudioCompareReport, AudioTagDiffRow, compare_audio_bytes,
    compare_audio_bytes_with_options, compare_audio_files, compare_audio_files_with_options,
    compare_decoded_audio, diff_audio_tags,
};
pub use report::{export_audio_html, export_audio_json, export_audio_markdown};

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
