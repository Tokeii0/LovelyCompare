//! End-to-end audio comparison orchestrator combining multi-format decoding, waveform/STFT
//! spectral analysis, fingerprint comparison, divergence segmentation, and metadata tag diffs.

use std::collections::BTreeSet;
use std::path::Path;

use chrono::{DateTime, Utc};
use lc_core::DiffKind;
use serde::{Deserialize, Serialize};

use crate::MediaResult;
use crate::analysis::{
    AudioDiffSegment, AudioFingerprint, AudioLoudnessStats, AudioRgbaImage,
    DEFAULT_SPECTROGRAM_HEIGHT, DEFAULT_SPECTROGRAM_WIDTH, DEFAULT_WAVEFORM_BINS, SpectrogramData,
    WaveformTrack, analyze_pcm_pair_fused, compute_audio_fingerprint, compute_loudness_stats,
    compute_spectral_cosine_similarity_linear, compute_stft_spectrogram_with_linear,
    detect_diff_segments_from_frame_rms, fingerprint_similarity, render_spectrogram_diff_heatmap,
    resample_linear,
};
use crate::decoder::{AudioMetadata, AudioTags, DecodedAudio, decode_audio_bytes, decode_audio_file};

/// Configurable resolution and sensitivity knobs for audio comparison.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct AudioCompareOptions {
    /// Number of synchronized peak envelope bins in [`WaveformTrack`].
    pub waveform_bins: usize,
    /// Number of STFT spectrogram time frames (heatmap width in pixels).
    pub spectrogram_width: usize,
    /// Number of STFT spectrogram frequency bins (heatmap height in pixels; FFT size = `2 * height`).
    pub spectrogram_height: usize,
    /// Spectral difference threshold (dB) used to flag acoustic divergence segments.
    pub segment_delta_db_threshold: f32,
}

impl Default for AudioCompareOptions {
    fn default() -> Self {
        Self {
            waveform_bins: DEFAULT_WAVEFORM_BINS,
            spectrogram_width: DEFAULT_SPECTROGRAM_WIDTH,
            spectrogram_height: DEFAULT_SPECTROGRAM_HEIGHT,
            segment_delta_db_threshold: 12.0,
        }
    }
}

/// Diff row comparing a single audio metadata tag (ID3 / Vorbis / FLAC / RIFF INFO).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AudioTagDiffRow {
    pub key: String,
    pub left: Option<String>,
    pub right: Option<String>,
    pub kind: DiffKind,
}

/// Complete forensic audio comparison report for GUI (`AudioView`), CLI, and report exporters.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AudioCompareReport {
    pub generated_at: DateTime<Utc>,
    pub left: AudioMetadata,
    pub right: AudioMetadata,
    pub left_loudness: AudioLoudnessStats,
    pub right_loudness: AudioLoudnessStats,
    pub left_waveform: WaveformTrack,
    pub right_waveform: WaveformTrack,
    pub left_spectrogram: SpectrogramData,
    pub right_spectrogram: SpectrogramData,
    /// Spectrogram Difference Heatmap RGBA8 buffer (`width * height * 4` bytes) for GPUI `RenderImage`.
    pub diff_heatmap: AudioRgbaImage,
    pub heatmap_diff_pixels: usize,
    pub heatmap_diff_percent: f64,
    pub left_fingerprint: AudioFingerprint,
    pub right_fingerprint: AudioFingerprint,
    pub fingerprint_similarity: f64,
    /// Spectral cosine similarity (`0.0..=1.0`, `1.0` for identical audio).
    pub spectral_similarity: f64,
    /// Time-domain Pearson waveform correlation (`-1.0..=1.0`, `1.0` for identical audio).
    pub waveform_correlation: f64,
    /// RMS loudness delta (`right.rms_db - left.rms_db`).
    pub rms_delta_db: f64,
    /// Peak amplitude delta (`right.peak_db - left.peak_db`).
    pub peak_delta_db: f64,
    /// Track duration delta (`right.duration_secs - left.duration_secs`).
    pub duration_delta_secs: f64,
    /// Exact contiguous `[start_sec..end_sec]` intervals where the audio streams diverge.
    pub diff_segments: Vec<AudioDiffSegment>,
    /// Field-by-field diff of extracted audio tags (title, artist, album, date, encoder, comment...).
    pub tag_diffs: Vec<AudioTagDiffRow>,
    /// True when PCM audio streams are acoustically identical (zero divergence segments & ~1.0 similarity).
    pub identical_audio: bool,
}

/// Compare two audio files on disk using default [`AudioCompareOptions`].
pub fn compare_audio_files(
    left: impl AsRef<Path>,
    right: impl AsRef<Path>,
) -> MediaResult<AudioCompareReport> {
    compare_audio_files_with_options(left, right, &AudioCompareOptions::default())
}

/// Compare two audio files on disk using custom [`AudioCompareOptions`].
pub fn compare_audio_files_with_options(
    left: impl AsRef<Path>,
    right: impl AsRef<Path>,
    options: &AudioCompareOptions,
) -> MediaResult<AudioCompareReport> {
    let left_path = left.as_ref();
    let right_path = right.as_ref();
    let (left_res, right_res) = rayon::join(
        || decode_audio_file(left_path),
        || decode_audio_file(right_path),
    );
    let left_decoded = left_res?;
    let right_decoded = right_res?;
    Ok(compare_decoded_audio(&left_decoded, &right_decoded, options))
}

/// Compare two in-memory audio byte buffers using default [`AudioCompareOptions`].
pub fn compare_audio_bytes(
    left_name: impl Into<String>,
    left_bytes: &[u8],
    right_name: impl Into<String>,
    right_bytes: &[u8],
) -> MediaResult<AudioCompareReport> {
    compare_audio_bytes_with_options(
        left_name,
        left_bytes,
        right_name,
        right_bytes,
        &AudioCompareOptions::default(),
    )
}

/// Compare two in-memory audio byte buffers using custom [`AudioCompareOptions`].
pub fn compare_audio_bytes_with_options(
    left_name: impl Into<String>,
    left_bytes: &[u8],
    right_name: impl Into<String>,
    right_bytes: &[u8],
    options: &AudioCompareOptions,
) -> MediaResult<AudioCompareReport> {
    let left_name = left_name.into();
    let right_name = right_name.into();
    let (left_res, right_res) = rayon::join(
        || decode_audio_bytes(left_name, left_bytes),
        || decode_audio_bytes(right_name, right_bytes),
    );
    let left_decoded = left_res?;
    let right_decoded = right_res?;
    Ok(compare_decoded_audio(&left_decoded, &right_decoded, options))
}

/// Compare two already-decoded audio tracks.
pub fn compare_decoded_audio(
    left: &DecodedAudio,
    right: &DecodedAudio,
    options: &AudioCompareOptions,
) -> AudioCompareReport {
    // Synchronize sample rate onto Left's rate when tracks differ so STFT & waveform line up in time.
    let target_rate = left.metadata.sample_rate.max(1);
    let (raw_right_loudness, aligned_right_owned): (Option<AudioLoudnessStats>, Option<Vec<f32>>) =
        if right.metadata.sample_rate != target_rate {
            let (rl, resampled) = rayon::join(
                || compute_loudness_stats(&right.samples),
                || resample_linear(&right.samples, right.metadata.sample_rate, target_rate),
            );
            (Some(rl), Some(resampled))
        } else {
            (None, None)
        };
    let left_samples: &[f32] = &left.samples;
    let right_samples: &[f32] = aligned_right_owned.as_deref().unwrap_or(&right.samples);

    let common_len = left_samples.len().max(right_samples.len());
    let spec_width = options.spectrogram_width.max(1);

    // Run fused single-pass PCM scan concurrently with parallel Left/Right STFT computations.
    let (fused, (left_stft, right_stft)) = rayon::join(
        || {
            analyze_pcm_pair_fused(
                left_samples,
                right_samples,
                target_rate,
                options.waveform_bins,
                spec_width,
            )
        },
        || {
            rayon::join(
                || {
                    compute_stft_spectrogram_with_linear(
                        left_samples,
                        common_len,
                        target_rate,
                        options.spectrogram_width,
                        options.spectrogram_height,
                    )
                },
                || {
                    compute_stft_spectrogram_with_linear(
                        right_samples,
                        common_len,
                        target_rate,
                        options.spectrogram_width,
                        options.spectrogram_height,
                    )
                },
            )
        },
    );

    let left_loudness = fused.left_loudness;
    let right_loudness = raw_right_loudness.unwrap_or(fused.aligned_right_loudness);
    let left_waveform = fused.left_waveform;
    let right_waveform = fused.right_waveform;
    let waveform_correlation = fused.waveform_correlation;

    let left_spectrogram = left_stft.spectrogram;
    let right_spectrogram = right_stft.spectrogram;

    let heatmap = render_spectrogram_diff_heatmap(&left_spectrogram, &right_spectrogram);
    let left_fingerprint = compute_audio_fingerprint(&left_spectrogram);
    let right_fingerprint = compute_audio_fingerprint(&right_spectrogram);
    let fp_sim = fingerprint_similarity(&left_fingerprint, &right_fingerprint);
    let spectral_similarity = compute_spectral_cosine_similarity_linear(
        &left_stft.linear_magnitudes,
        &right_stft.linear_magnitudes,
    );

    let rms_delta_db = right_loudness.rms_db - left_loudness.rms_db;
    let peak_delta_db = right_loudness.peak_db - left_loudness.peak_db;
    let duration_delta_secs = right.metadata.duration_secs - left.metadata.duration_secs;

    let diff_segments = detect_diff_segments_from_frame_rms(
        &fused.frame_rms,
        fused.global_rms,
        &left_spectrogram,
        &right_spectrogram,
        common_len,
        target_rate,
        options.segment_delta_db_threshold,
    );

    let tag_diffs = diff_audio_tags(&left.metadata.tags, &right.metadata.tags);

    let identical_audio = diff_segments.is_empty()
        && heatmap.diff_pixels == 0
        && (1.0 - spectral_similarity).abs() < 1e-6
        && (1.0 - waveform_correlation).abs() < 1e-6
        && duration_delta_secs.abs() < 1e-6;

    AudioCompareReport {
        generated_at: Utc::now(),
        left: left.metadata.clone(),
        right: right.metadata.clone(),
        left_loudness,
        right_loudness,
        left_waveform,
        right_waveform,
        left_spectrogram,
        right_spectrogram,
        diff_heatmap: heatmap.image,
        heatmap_diff_pixels: heatmap.diff_pixels,
        heatmap_diff_percent: heatmap.diff_percent,
        left_fingerprint,
        right_fingerprint,
        fingerprint_similarity: fp_sim,
        spectral_similarity,
        waveform_correlation,
        rms_delta_db,
        peak_delta_db,
        duration_delta_secs,
        diff_segments,
        tag_diffs,
        identical_audio,
    }
}

/// Compute a deterministic field-by-field diff across two [`AudioTags`] sets.
pub fn diff_audio_tags(left: &AudioTags, right: &AudioTags) -> Vec<AudioTagDiffRow> {
    let l_map = left.to_ordered_map();
    let r_map = right.to_ordered_map();

    let canonical_order = ["title", "artist", "album", "date", "encoder", "comment"];
    let mut keys: Vec<String> = Vec::new();
    let mut seen = BTreeSet::new();

    for &k in &canonical_order {
        if l_map.contains_key(k) || r_map.contains_key(k) {
            keys.push(k.to_string());
            seen.insert(k.to_string());
        }
    }
    for k in l_map.keys().chain(r_map.keys()) {
        if seen.insert(k.clone()) {
            keys.push(k.clone());
        }
    }

    keys.into_iter()
        .map(|key| {
            let lv = l_map.get(&key).cloned();
            let rv = r_map.get(&key).cloned();
            let kind = match (&lv, &rv) {
                (Some(a), Some(b)) if a == b => DiffKind::Unchanged,
                (Some(_), Some(_)) => DiffKind::Modified,
                (Some(_), None) => DiffKind::Removed,
                (None, Some(_)) => DiffKind::Added,
                (None, None) => DiffKind::Unchanged,
            };
            AudioTagDiffRow {
                key,
                left: lv,
                right: rv,
                kind,
            }
        })
        .collect()
}
