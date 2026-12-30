//! Audio waveform envelope downsampling, Hann-windowed STFT spectrogram computation,
//! spectrogram difference heatmap RGBA rendering, acoustic fingerprinting, and exact
//! time-range divergence segment detection.

use std::collections::HashMap;
use std::f32::consts::PI;
use std::sync::{Arc, Mutex, OnceLock};

use rayon::prelude::*;
use rustfft::{Fft, FftPlanner, num_complex::Complex};
use serde::{Deserialize, Serialize};

/// Default number of peak envelope bins for synchronized dual-track GPUI `canvas` rendering.
pub const DEFAULT_WAVEFORM_BINS: usize = 512;
/// Default STFT spectrogram time frame width (pixels).
pub const DEFAULT_SPECTROGRAM_WIDTH: usize = 256;
/// Default STFT spectrogram frequency bin height (pixels, using FFT size `2 * height = 512`).
pub const DEFAULT_SPECTROGRAM_HEIGHT: usize = 256;

const FLOOR_DB: f32 = -90.0;
const LOUDNESS_FLOOR_DB: f64 = -120.0;

/// Loudness and time-domain signal statistics for a decoded mono-mix audio track.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AudioLoudnessStats {
    pub rms_linear: f64,
    pub rms_db: f64,
    pub peak_linear: f64,
    pub peak_db: f64,
    pub crest_factor_db: f64,
    pub zero_crossing_rate: f64,
    pub dc_offset: f64,
    pub silence_ratio: f64,
}

/// Synchronized downsampled peak & RMS envelope track ready for GPUI `canvas` rendering.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WaveformTrack {
    /// Peak `(min, max)` sample envelope per bin in `-1.0..=1.0`.
    pub bins: Vec<(f32, f32)>,
    /// Root-mean-square amplitude per bin in `0.0..=1.0`.
    pub rms_bins: Vec<f32>,
    /// Synchronized duration covered by `bins` (in seconds).
    pub duration_secs: f64,
}

/// Hann-windowed Short-Time Fourier Transform (STFT) spectrogram in dB.
///
/// Magnitudes are stored in row-major image orientation (`height * width`):
/// - Row `y = 0` corresponds to the highest frequency bin (`height - 1`)
/// - Row `y = height - 1` corresponds to DC / `0 Hz` (bin `0`)
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SpectrogramData {
    pub width: u32,
    pub height: u32,
    pub fft_size: usize,
    pub sample_rate: u32,
    pub duration_secs: f64,
    /// Decibel magnitudes in `[-90.0, 0.0]`, length `width * height`.
    pub magnitudes_db: Vec<f32>,
}

impl SpectrogramData {
    /// Read dB magnitude at logical `(time_frame, freq_bin)` where `freq_bin = 0` is `0 Hz`.
    pub fn db_at(&self, time_frame: usize, freq_bin: usize) -> f32 {
        let w = self.width as usize;
        let h = self.height as usize;
        if time_frame >= w || freq_bin >= h {
            return FLOOR_DB;
        }
        let row = h - 1 - freq_bin;
        self.magnitudes_db[row * w + time_frame]
    }

    /// Frequency in Hertz corresponding to logical `freq_bin` (`0..height`).
    pub fn freq_hz_for_bin(&self, freq_bin: usize) -> f64 {
        if self.fft_size == 0 {
            return 0.0;
        }
        (freq_bin as f64) * (self.sample_rate as f64) / (self.fft_size as f64)
    }
}

/// Contiguous RGBA8 image buffer (`width * height * 4` bytes) ready for GPUI `RenderImage`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AudioRgbaImage {
    pub width: u32,
    pub height: u32,
    pub rgba: Vec<u8>,
}

impl AudioRgbaImage {
    /// Read pixel `[R, G, B, A]` at `(x, y)` with safe bounds checking.
    pub fn pixel(&self, x: u32, y: u32) -> Option<[u8; 4]> {
        if x >= self.width || y >= self.height {
            return None;
        }
        let idx = ((y as usize) * (self.width as usize) + (x as usize)) * 4;
        self.rgba
            .get(idx..idx + 4)
            .and_then(|s| <[u8; 4]>::try_from(s).ok())
    }
}

/// Compact perceptual spectral audio fingerprint for fast similarity checks.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AudioFingerprint {
    /// 64-bit sub-band spectral energy transition hash rendered as 16 lowercase hex chars.
    pub hash_hex: String,
    /// Raw 64-bit fingerprint bitset for Hamming similarity computation.
    pub hash_bits: u64,
    /// Normalized 16-band mean spectral energy profile (`0.0..=1.0`).
    pub band_profile: Vec<f32>,
}

/// Classification of an acoustic divergence segment between Left and Right audio tracks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AudioDiffKind {
    /// Spectral frequency content changed (e.g., pitch shift, EQ, filter, replacement).
    SpectralModified,
    /// Right track contains additional spectral energy (e.g., spliced tone burst, watermark).
    AddedEnergy,
    /// Audio present in Left is muted, attenuated, or trimmed in Right.
    MutedOrTrimmed,
    /// Gain or phase shift without major spectral shape change.
    GainOrPhaseShift,
}

impl AudioDiffKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SpectralModified => "Spectral Modified",
            Self::AddedEnergy => "Added Energy / Splice",
            Self::MutedOrTrimmed => "Muted / Trimmed",
            Self::GainOrPhaseShift => "Gain / Phase Shift",
        }
    }
}

/// A contiguous time interval `[start_sec..end_sec]` where the Left and Right audio tracks diverge.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AudioDiffSegment {
    pub start_sec: f64,
    pub end_sec: f64,
    pub kind: AudioDiffKind,
    pub peak_delta_db: f64,
    pub mean_spectral_delta_db: f64,
    pub dominant_freq_hz: f64,
    pub description: String,
}

/// Result of rendering a spectrogram difference heatmap RGBA buffer.
#[derive(Debug, Clone, PartialEq)]
pub struct HeatmapRenderOutput {
    pub image: AudioRgbaImage,
    pub diff_pixels: usize,
    pub diff_percent: f64,
}

/// Compute RMS/Peak loudness (dBFS), crest factor, zero-crossing rate, DC offset, and silence ratio.
pub fn compute_loudness_stats(samples: &[f32]) -> AudioLoudnessStats {
    if samples.is_empty() {
        return AudioLoudnessStats {
            rms_linear: 0.0,
            rms_db: LOUDNESS_FLOOR_DB,
            peak_linear: 0.0,
            peak_db: LOUDNESS_FLOOR_DB,
            crest_factor_db: 0.0,
            zero_crossing_rate: 0.0,
            dc_offset: 0.0,
            silence_ratio: 1.0,
        };
    }

    let n = samples.len() as f64;
    let mut sum_sq = 0.0f64;
    let mut sum = 0.0f64;
    let mut peak = 0.0f64;
    let mut zero_crossings = 0u64;
    let mut silent_samples = 0u64;

    let mut prev = samples[0];
    for (idx, &s) in samples.iter().enumerate() {
        let v = s as f64;
        sum += v;
        sum_sq += v * v;
        let abs_v = v.abs();
        if abs_v > peak {
            peak = abs_v;
        }
        if abs_v < 1e-4 {
            silent_samples += 1;
        }
        if idx > 0 && ((prev < 0.0 && s >= 0.0) || (prev >= 0.0 && s < 0.0)) {
            zero_crossings += 1;
        }
        prev = s;
    }

    let rms_linear = (sum_sq / n).sqrt();
    let rms_db = linear_to_dbfs(rms_linear);
    let peak_db = linear_to_dbfs(peak);
    let crest_factor_db = if rms_linear > 1e-9 && peak > 1e-9 {
        (peak_db - rms_db).max(0.0)
    } else {
        0.0
    };
    let zcr = if samples.len() > 1 {
        zero_crossings as f64 / (samples.len() - 1) as f64
    } else {
        0.0
    };

    AudioLoudnessStats {
        rms_linear,
        rms_db,
        peak_linear: peak,
        peak_db,
        crest_factor_db,
        zero_crossing_rate: zcr,
        dc_offset: sum / n,
        silence_ratio: silent_samples as f64 / n,
    }
}

/// Resample mono `samples` from `from_rate` to `to_rate` via linear interpolation.
pub fn resample_linear(samples: &[f32], from_rate: u32, to_rate: u32) -> Vec<f32> {
    if samples.is_empty() || from_rate == 0 || to_rate == 0 || from_rate == to_rate {
        return samples.to_vec();
    }
    let ratio = to_rate as f64 / from_rate as f64;
    let out_len = ((samples.len() as f64) * ratio).round().max(1.0) as usize;
    let mut out = Vec::with_capacity(out_len);
    let inv_ratio = from_rate as f64 / to_rate as f64;

    for i in 0..out_len {
        let src_pos = i as f64 * inv_ratio;
        let idx0 = (src_pos.floor() as usize).min(samples.len() - 1);
        let idx1 = (idx0 + 1).min(samples.len() - 1);
        let frac = (src_pos - idx0 as f64) as f32;
        out.push(samples[idx0] * (1.0 - frac) + samples[idx1] * frac);
    }
    out
}

/// Downsample `samples` into `bin_count` synchronized `(min, max)` peak and RMS bins
/// across a shared `common_len` sample timeline (zero-padding trailing bins if `samples` is shorter).
pub fn build_waveform_track(
    samples: &[f32],
    common_len: usize,
    sample_rate: u32,
    bin_count: usize,
) -> WaveformTrack {
    let bin_count = bin_count.max(1);
    let duration_secs = if sample_rate > 0 {
        common_len as f64 / sample_rate as f64
    } else {
        0.0
    };

    if common_len == 0 {
        return WaveformTrack {
            bins: vec![(0.0, 0.0); bin_count],
            rms_bins: vec![0.0; bin_count],
            duration_secs,
        };
    }

    let mut bins = Vec::with_capacity(bin_count);
    let mut rms_bins = Vec::with_capacity(bin_count);

    for b in 0..bin_count {
        let start = (b * common_len) / bin_count;
        let end = (((b + 1) * common_len) / bin_count).max(start + 1).min(common_len);

        if start >= samples.len() {
            bins.push((0.0, 0.0));
            rms_bins.push(0.0);
            continue;
        }

        let slice_end = end.min(samples.len());
        let slice = &samples[start..slice_end];
        if slice.is_empty() {
            bins.push((0.0, 0.0));
            rms_bins.push(0.0);
            continue;
        }

        let mut min_v = f32::INFINITY;
        let mut max_v = f32::NEG_INFINITY;
        let mut sum_sq = 0.0f64;
        for &s in slice {
            if s < min_v {
                min_v = s;
            }
            if s > max_v {
                max_v = s;
            }
            sum_sq += (s as f64) * (s as f64);
        }
        let rms = (sum_sq / slice.len() as f64).sqrt() as f32;
        bins.push((min_v.clamp(-1.0, 1.0), max_v.clamp(-1.0, 1.0)));
        rms_bins.push(rms.clamp(0.0, 1.0));
    }

    WaveformTrack {
        bins,
        rms_bins,
        duration_secs,
    }
}

/// STFT computation output pairing dB [`SpectrogramData`] with linear magnitudes (`[0.0, 1.0]`)
/// gated identically to `db_to_linear_mag` so cosine similarity avoids `10^(db/20)` back-conversion.
#[derive(Debug, Clone, PartialEq)]
pub struct StftWithLinear {
    pub spectrogram: SpectrogramData,
    /// Row-major linear spectral magnitudes aligned 1-to-1 with `spectrogram.magnitudes_db`.
    pub linear_magnitudes: Vec<f32>,
}

/// Precomputed per-spectrogram-frame time-domain RMS metrics for [`detect_diff_segments_from_frame_rms`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct DiffFrameRms {
    pub l_rms: f64,
    pub r_rms: f64,
    pub diff_rms: f64,
}

/// Combined result of a fused single-pass PCM scan over an aligned Left/Right sample pair.
#[derive(Debug, Clone, PartialEq)]
pub struct FusedPcmAnalysis {
    pub left_loudness: AudioLoudnessStats,
    /// Loudness computed over the aligned Right sample slice (equals raw Right loudness when not resampled).
    pub aligned_right_loudness: AudioLoudnessStats,
    pub left_waveform: WaveformTrack,
    pub right_waveform: WaveformTrack,
    pub waveform_correlation: f64,
    pub global_rms: f64,
    pub frame_rms: Vec<DiffFrameRms>,
}

#[derive(Clone)]
struct CachedFftPlan {
    fft: Arc<dyn Fft<f32>>,
    hann: Arc<[f32]>,
    scratch_len: usize,
}

fn cached_fft_plan(fft_size: usize) -> CachedFftPlan {
    static CACHE: OnceLock<Mutex<HashMap<usize, CachedFftPlan>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));

    if let Ok(guard) = cache.lock()
        && let Some(existing) = guard.get(&fft_size)
    {
        return existing.clone();
    }

    let mut planner = FftPlanner::<f32>::new();
    let fft = planner.plan_fft_forward(fft_size);
    let scratch_len = fft.get_inplace_scratch_len();
    let hann: Arc<[f32]> = (0..fft_size)
        .map(|n| {
            if fft_size <= 1 {
                1.0
            } else {
                0.5 * (1.0 - (2.0 * PI * n as f32 / (fft_size - 1) as f32).cos())
            }
        })
        .collect();

    let plan = CachedFftPlan {
        fft,
        hann,
        scratch_len,
    };

    if let Ok(mut guard) = cache.lock() {
        if guard.len() >= 32 && !guard.contains_key(&fft_size) {
            guard.clear();
        }
        return guard.entry(fft_size).or_insert(plan).clone();
    }
    plan
}

/// Compute a Hann-windowed STFT spectrogram (`height` frequency bins x `width` time frames)
/// aligned onto a shared `common_len` timeline using cached `rustfft` plans and parallel frames.
pub fn compute_stft_spectrogram(
    samples: &[f32],
    common_len: usize,
    sample_rate: u32,
    width: usize,
    height: usize,
) -> SpectrogramData {
    compute_stft_core(samples, common_len, sample_rate, width, height, false).0
}

/// Compute a Hann-windowed STFT spectrogram along with its gated linear magnitudes (`[0.0, 1.0]`)
/// so cosine similarity can run directly on linear magnitudes without `10.0f64.powf(db / 20.0)`.
pub fn compute_stft_spectrogram_with_linear(
    samples: &[f32],
    common_len: usize,
    sample_rate: u32,
    width: usize,
    height: usize,
) -> StftWithLinear {
    let (spectrogram, linear_magnitudes) =
        compute_stft_core(samples, common_len, sample_rate, width, height, true);
    StftWithLinear {
        spectrogram,
        linear_magnitudes,
    }
}

fn compute_stft_core(
    samples: &[f32],
    common_len: usize,
    sample_rate: u32,
    width: usize,
    height: usize,
    collect_linear: bool,
) -> (SpectrogramData, Vec<f32>) {
    let width = width.max(1);
    let height = height.max(1);
    let fft_size = (height * 2).next_power_of_two();
    let duration_secs = if sample_rate > 0 {
        common_len as f64 / sample_rate as f64
    } else {
        0.0
    };

    let total_bins = width * height;
    let mut magnitudes_db = vec![FLOOR_DB; total_bins];
    let mut linear_magnitudes = if collect_linear {
        vec![0.0f32; total_bins]
    } else {
        Vec::new()
    };

    if common_len == 0 || samples.is_empty() {
        return (
            SpectrogramData {
                width: width as u32,
                height: height as u32,
                fft_size,
                sample_rate,
                duration_secs,
                magnitudes_db,
            },
            linear_magnitudes,
        );
    }

    // Coherent gain of Hann window is ~0.5 * fft_size.
    let norm_scale = 2.0 / (fft_size as f32 * 0.5).max(1.0);
    let plan = cached_fft_plan(fft_size);

    const PARALLEL_FRAME_THRESHOLD: usize = 16;
    if width >= PARALLEL_FRAME_THRESHOLD {
        let mut col_db = vec![FLOOR_DB; total_bins];
        if collect_linear {
            let mut col_lin = vec![0.0f32; total_bins];
            col_db
                .par_chunks_mut(height)
                .zip(col_lin.par_chunks_mut(height))
                .enumerate()
                .for_each_init(
                    || {
                        (
                            vec![Complex::new(0.0f32, 0.0f32); fft_size],
                            vec![Complex::new(0.0f32, 0.0f32); plan.scratch_len],
                        )
                    },
                    |(buffer, scratch), (t, (db_col, lin_col))| {
                        compute_stft_frame(
                            t,
                            samples,
                            common_len,
                            width,
                            height,
                            fft_size,
                            norm_scale,
                            &plan,
                            buffer,
                            scratch,
                            db_col,
                            Some(lin_col),
                        );
                    },
                );
            transpose_col_major_flipped(&col_db, &mut magnitudes_db, width, height);
            transpose_col_major_flipped(&col_lin, &mut linear_magnitudes, width, height);
        } else {
            col_db
                .par_chunks_mut(height)
                .enumerate()
                .for_each_init(
                    || {
                        (
                            vec![Complex::new(0.0f32, 0.0f32); fft_size],
                            vec![Complex::new(0.0f32, 0.0f32); plan.scratch_len],
                        )
                    },
                    |(buffer, scratch), (t, db_col)| {
                        compute_stft_frame(
                            t,
                            samples,
                            common_len,
                            width,
                            height,
                            fft_size,
                            norm_scale,
                            &plan,
                            buffer,
                            scratch,
                            db_col,
                            None,
                        );
                    },
                );
            transpose_col_major_flipped(&col_db, &mut magnitudes_db, width, height);
        }
    } else {
        let mut buffer = vec![Complex::new(0.0f32, 0.0f32); fft_size];
        let mut scratch = vec![Complex::new(0.0f32, 0.0f32); plan.scratch_len];
        let mut db_col = vec![FLOOR_DB; height];
        let mut lin_col = if collect_linear {
            vec![0.0f32; height]
        } else {
            Vec::new()
        };

        for t in 0..width {
            compute_stft_frame(
                t,
                samples,
                common_len,
                width,
                height,
                fft_size,
                norm_scale,
                &plan,
                &mut buffer,
                &mut scratch,
                &mut db_col,
                if collect_linear {
                    Some(&mut lin_col)
                } else {
                    None
                },
            );
            for freq_bin in 0..height {
                let row = height - 1 - freq_bin;
                let dst = row * width + t;
                magnitudes_db[dst] = db_col[freq_bin];
                if collect_linear {
                    linear_magnitudes[dst] = lin_col[freq_bin];
                }
            }
        }
    }

    (
        SpectrogramData {
            width: width as u32,
            height: height as u32,
            fft_size,
            sample_rate,
            duration_secs,
            magnitudes_db,
        },
        linear_magnitudes,
    )
}

#[allow(clippy::too_many_arguments)]
#[inline]
fn compute_stft_frame(
    t: usize,
    samples: &[f32],
    common_len: usize,
    width: usize,
    height: usize,
    fft_size: usize,
    norm_scale: f32,
    plan: &CachedFftPlan,
    buffer: &mut [Complex<f32>],
    scratch: &mut [Complex<f32>],
    out_db_col: &mut [f32],
    mut out_lin_col: Option<&mut [f32]>,
) {
    let half_fft = (fft_size / 2) as isize;
    let center = (((t as f64 + 0.5) / width as f64) * common_len as f64) as isize;
    let frame_start = center - half_fft;
    let hann = &plan.hann[..fft_size];

    if frame_start >= 0 && (frame_start as usize).saturating_add(fft_size) <= samples.len() {
        let start = frame_start as usize;
        let frame_samples = &samples[start..start + fft_size];
        for ((slot, &sample), &w) in buffer.iter_mut().zip(frame_samples).zip(hann) {
            *slot = Complex::new(sample * w, 0.0);
        }
    } else {
        for (k, (slot, &w)) in buffer.iter_mut().zip(hann).enumerate() {
            let idx = frame_start + k as isize;
            let sample = if idx >= 0 && (idx as usize) < samples.len() {
                samples[idx as usize]
            } else {
                0.0
            };
            *slot = Complex::new(sample * w, 0.0);
        }
    }

    plan.fft.process_with_scratch(buffer, scratch);

    for (freq_bin, c) in buffer.iter().enumerate().take(height) {
        let mag = c.norm() * norm_scale;
        let db = if mag > 1e-7 {
            (20.0 * mag.log10()).clamp(FLOOR_DB, 0.0)
        } else {
            FLOOR_DB
        };
        out_db_col[freq_bin] = db;
        if let Some(lin_col) = out_lin_col.as_deref_mut() {
            lin_col[freq_bin] = if db <= FLOOR_DB + 0.1 {
                0.0
            } else {
                mag.min(1.0)
            };
        }
    }
}

fn transpose_col_major_flipped(src: &[f32], dst: &mut [f32], width: usize, height: usize) {
    for freq_bin in 0..height {
        let row = height - 1 - freq_bin;
        let dst_row = &mut dst[row * width..(row + 1) * width];
        for (t, out) in dst_row.iter_mut().enumerate() {
            *out = src[t * height + freq_bin];
        }
    }
}

/// Render a single [`SpectrogramData`] into a high-contrast Inferno-inspired RGBA8 image.
pub fn render_spectrogram_rgba(spec: &SpectrogramData) -> AudioRgbaImage {
    let pixel_count = (spec.width as usize) * (spec.height as usize);
    let mut rgba = vec![0u8; pixel_count * 4];
    for (i, &db) in spec.magnitudes_db.iter().enumerate() {
        let t = ((db - FLOOR_DB) / (-FLOOR_DB)).clamp(0.0, 1.0);
        let [r, g, b] = inferno_color(t);
        let base = i * 4;
        rgba[base] = r;
        rgba[base + 1] = g;
        rgba[base + 2] = b;
        rgba[base + 3] = 255;
    }
    AudioRgbaImage {
        width: spec.width,
        height: spec.height,
        rgba,
    }
}

/// Generate a Spectrogram Difference Heatmap RGBA8 buffer highlighting exact time-frequency
/// regions where Right diverges from Left:
/// - Dim slate background: matching spectral content
/// - Warm amber / orange / yellow-white: added spectral energy in Right (splice / burst / watermark)
/// - Electric cyan / blue / violet: removed or muted energy relative to Left (mute / trim)
pub fn render_spectrogram_diff_heatmap(
    left: &SpectrogramData,
    right: &SpectrogramData,
) -> HeatmapRenderOutput {
    let width = left.width.min(right.width);
    let height = left.height.min(right.height);
    let total_pixels = (width as usize) * (height as usize);
    let mut rgba = vec![0u8; total_pixels * 4];
    let mut diff_pixels = 0usize;

    let lw = left.width as usize;
    let rw = right.width as usize;
    let threshold_db = 4.5f32;
    let noise_floor_gate = -76.0f32;

    for y in 0..height as usize {
        for x in 0..width as usize {
            let l_db = left.magnitudes_db[y * lw + x];
            let r_db = right.magnitudes_db[y * rw + x];
            let delta = r_db - l_db;
            let abs_delta = delta.abs();
            let active = l_db > noise_floor_gate || r_db > noise_floor_gate;

            let [r, g, b, a] = if !active || abs_delta <= threshold_db {
                let norm = ((l_db.max(r_db) - FLOOR_DB) / (-FLOOR_DB)).clamp(0.0, 1.0);
                let v = (14.0 + norm * 46.0) as u8;
                [v, v.saturating_add(4), v.saturating_add(12), 255]
            } else {
                diff_pixels += 1;
                let t = ((abs_delta - threshold_db) / 38.0).clamp(0.0, 1.0);
                if delta > 0.0 {
                    // Right has extra energy: amber -> vivid orange -> bright yellow-white.
                    let rr = (170.0 + 85.0 * t) as u8;
                    let gg = (65.0 + 175.0 * t * t) as u8;
                    let bb = (24.0 + 96.0 * t * t * t) as u8;
                    [rr, gg, bb, 255]
                } else {
                    // Left energy missing in Right: deep cobalt -> electric cyan/magenta.
                    let rr = (45.0 + 175.0 * t * t) as u8;
                    let gg = (110.0 + 115.0 * t) as u8;
                    let bb = (185.0 + 70.0 * t) as u8;
                    [rr, gg, bb, 255]
                }
            };

            let out_idx = (y * width as usize + x) * 4;
            rgba[out_idx] = r;
            rgba[out_idx + 1] = g;
            rgba[out_idx + 2] = b;
            rgba[out_idx + 3] = a;
        }
    }

    let diff_percent = if total_pixels > 0 {
        (diff_pixels as f64 / total_pixels as f64) * 100.0
    } else {
        0.0
    };

    HeatmapRenderOutput {
        image: AudioRgbaImage {
            width,
            height,
            rgba,
        },
        diff_pixels,
        diff_percent,
    }
}

/// Compute a 64-bit sub-band spectral transition fingerprint and 16-band energy profile.
pub fn compute_audio_fingerprint(spec: &SpectrogramData) -> AudioFingerprint {
    let w = spec.width as usize;
    let h = spec.height as usize;
    const BANDS: usize = 16;
    const SLICES: usize = 5; // 4 transitions x 16 bands = 64 bits

    if w == 0 || h == 0 {
        return AudioFingerprint {
            hash_hex: format!("{:016x}", 0u64),
            hash_bits: 0,
            band_profile: vec![0.0; BANDS],
        };
    }

    let mut slice_band_energy = [[0.0f64; BANDS]; SLICES];
    let mut total_band_energy = [0.0f64; BANDS];

    for (s, slice_bands) in slice_band_energy.iter_mut().enumerate() {
        let t_start = (s * w) / SLICES;
        let t_end = (((s + 1) * w) / SLICES).max(t_start + 1).min(w);

        for (b, energy_slot) in slice_bands.iter_mut().enumerate() {
            let f_start = (b * h) / BANDS;
            let f_end = (((b + 1) * h) / BANDS).max(f_start + 1).min(h);

            let mut acc = 0.0f64;
            let mut count = 0usize;
            for t in t_start..t_end {
                for f in f_start..f_end {
                    let db = spec.db_at(t, f);
                    let norm = ((db - FLOOR_DB) / (-FLOOR_DB)).clamp(0.0, 1.0) as f64;
                    acc += norm;
                    count += 1;
                }
            }
            let mean = if count > 0 { acc / count as f64 } else { 0.0 };
            *energy_slot = mean;
            total_band_energy[b] += mean;
        }
    }

    let mut bits = 0u64;
    let mut bit_idx = 0u32;
    for s in 0..(SLICES - 1) {
        for b in 0..BANDS {
            let diff_time = slice_band_energy[s + 1][b] - slice_band_energy[s][b];
            let next_b = (b + 1) % BANDS;
            let diff_freq = slice_band_energy[s + 1][next_b] - slice_band_energy[s][next_b];
            if diff_time >= diff_freq {
                bits |= 1u64 << bit_idx;
            }
            bit_idx += 1;
        }
    }

    let max_band = total_band_energy
        .iter()
        .copied()
        .fold(0.0f64, f64::max)
        .max(1e-9);
    let band_profile = total_band_energy
        .iter()
        .map(|&v| (v / max_band) as f32)
        .collect();

    AudioFingerprint {
        hash_hex: format!("{bits:016x}"),
        hash_bits: bits,
        band_profile,
    }
}

/// Normalized Hamming similarity (`0.0..=1.0`) between two 64-bit audio fingerprints.
pub fn fingerprint_similarity(left: &AudioFingerprint, right: &AudioFingerprint) -> f64 {
    let hamming = (left.hash_bits ^ right.hash_bits).count_ones();
    1.0 - (hamming as f64 / 64.0)
}

/// Compute cosine similarity (`0.0..=1.0`) between two aligned STFT spectrograms using linear
/// spectral magnitudes so identical audio yields `1.0` and disjoint frequency bands yield `~0.0`.
pub fn compute_spectral_cosine_similarity(
    left: &SpectrogramData,
    right: &SpectrogramData,
) -> f64 {
    let w = left.width.min(right.width) as usize;
    let h = left.height.min(right.height) as usize;
    let lw = left.width as usize;
    let rw = right.width as usize;

    let mut dot = 0.0f64;
    let mut norm_l = 0.0f64;
    let mut norm_r = 0.0f64;

    for y in 0..h {
        for x in 0..w {
            let l_db = left.magnitudes_db[y * lw + x];
            let r_db = right.magnitudes_db[y * rw + x];
            let l_mag = db_to_linear_mag(l_db);
            let r_mag = db_to_linear_mag(r_db);
            dot += l_mag * r_mag;
            norm_l += l_mag * l_mag;
            norm_r += r_mag * r_mag;
        }
    }

    if norm_l <= 1e-18 && norm_r <= 1e-18 {
        return 1.0;
    }
    if norm_l <= 1e-18 || norm_r <= 1e-18 {
        return 0.0;
    }
    (dot / (norm_l.sqrt() * norm_r.sqrt())).clamp(0.0, 1.0)
}

/// Compute cosine similarity (`0.0..=1.0`) directly from precomputed linear spectral magnitude
/// slices without converting back from dB via `10.0f64.powf(db / 20.0)`.
pub fn compute_spectral_cosine_similarity_linear(left_linear: &[f32], right_linear: &[f32]) -> f64 {
    let n = left_linear.len().min(right_linear.len());
    let mut dot = 0.0f64;
    let mut norm_l = 0.0f64;
    let mut norm_r = 0.0f64;

    for (&l, &r) in left_linear[..n].iter().zip(&right_linear[..n]) {
        let lv = l as f64;
        let rv = r as f64;
        dot += lv * rv;
        norm_l += lv * lv;
        norm_r += rv * rv;
    }

    if norm_l <= 1e-18 && norm_r <= 1e-18 {
        return 1.0;
    }
    if norm_l <= 1e-18 || norm_r <= 1e-18 {
        return 0.0;
    }
    (dot / (norm_l.sqrt() * norm_r.sqrt())).clamp(0.0, 1.0)
}

const CORR_TILE_LEN: usize = 2048;

struct CorrAcc {
    n: usize,
    mean_l: f64,
    mean_r: f64,
    m2_l: f64,
    m2_r: f64,
    c_lr: f64,
}

impl CorrAcc {
    #[inline]
    fn new() -> Self {
        Self {
            n: 0,
            mean_l: 0.0,
            mean_r: 0.0,
            m2_l: 0.0,
            m2_r: 0.0,
            c_lr: 0.0,
        }
    }

    #[inline]
    fn merge_block(
        &mut self,
        nb: usize,
        mean_lb: f64,
        mean_rb: f64,
        m2_lb: f64,
        m2_rb: f64,
        c_lrb: f64,
    ) {
        if nb == 0 {
            return;
        }
        if self.n == 0 {
            self.n = nb;
            self.mean_l = mean_lb;
            self.mean_r = mean_rb;
            self.m2_l = m2_lb;
            self.m2_r = m2_rb;
            self.c_lr = c_lrb;
            return;
        }
        let na = self.n as f64;
        let nb_f = nb as f64;
        let n_ab = na + nb_f;
        let dl = mean_lb - self.mean_l;
        let dr = mean_rb - self.mean_r;
        let factor = (na * nb_f) / n_ab;
        self.mean_l += dl * (nb_f / n_ab);
        self.mean_r += dr * (nb_f / n_ab);
        self.m2_l += m2_lb + dl * dl * factor;
        self.m2_r += m2_rb + dr * dr * factor;
        self.c_lr += c_lrb + dl * dr * factor;
        self.n += nb;
    }

    #[inline]
    fn push_overlap_tile(&mut self, l_slice: &[f32], r_slice: &[f32], sum_l: f64, sum_r: f64) {
        let m = l_slice.len();
        if m == 0 {
            return;
        }
        let mean_lb = sum_l / m as f64;
        let mean_rb = sum_r / m as f64;
        let mut m2_lb = 0.0f64;
        let mut m2_rb = 0.0f64;
        let mut c_lrb = 0.0f64;
        for (&ls, &rs) in l_slice.iter().zip(r_slice) {
            let dl = ls as f64 - mean_lb;
            let dr = rs as f64 - mean_rb;
            m2_lb += dl * dl;
            m2_rb += dr * dr;
            c_lrb += dl * dr;
        }
        self.merge_block(m, mean_lb, mean_rb, m2_lb, m2_rb, c_lrb);
    }

    #[inline]
    fn push_left_only_tile(&mut self, l_slice: &[f32], sum_l: f64) {
        let m = l_slice.len();
        if m == 0 {
            return;
        }
        let mean_lb = sum_l / m as f64;
        let mut m2_lb = 0.0f64;
        for &ls in l_slice {
            let dl = ls as f64 - mean_lb;
            m2_lb += dl * dl;
        }
        self.merge_block(m, mean_lb, 0.0, m2_lb, 0.0, 0.0);
    }

    #[inline]
    fn push_right_only_tile(&mut self, r_slice: &[f32], sum_r: f64) {
        let m = r_slice.len();
        if m == 0 {
            return;
        }
        let mean_rb = sum_r / m as f64;
        let mut m2_rb = 0.0f64;
        for &rs in r_slice {
            let dr = rs as f64 - mean_rb;
            m2_rb += dr * dr;
        }
        self.merge_block(m, 0.0, mean_rb, 0.0, m2_rb, 0.0);
    }

    #[inline]
    fn finish(self) -> f64 {
        if self.n == 0 {
            return 1.0;
        }
        if self.m2_l <= 1e-18 && self.m2_r <= 1e-18 {
            return 1.0;
        }
        if self.m2_l <= 1e-18 || self.m2_r <= 1e-18 {
            return 0.0;
        }
        (self.c_lr / (self.m2_l.sqrt() * self.m2_r.sqrt())).clamp(-1.0, 1.0)
    }
}

struct LoudnessAcc {
    count: usize,
    sum: f64,
    sum_sq: f64,
    peak: f64,
    zero_crossings: u64,
    silent_samples: u64,
    prev: f32,
    has_prev: bool,
}

impl LoudnessAcc {
    #[inline]
    fn new() -> Self {
        Self {
            count: 0,
            sum: 0.0,
            sum_sq: 0.0,
            peak: 0.0,
            zero_crossings: 0,
            silent_samples: 0,
            prev: 0.0,
            has_prev: false,
        }
    }

    fn finish(self) -> AudioLoudnessStats {
        if self.count == 0 {
            return AudioLoudnessStats {
                rms_linear: 0.0,
                rms_db: LOUDNESS_FLOOR_DB,
                peak_linear: 0.0,
                peak_db: LOUDNESS_FLOOR_DB,
                crest_factor_db: 0.0,
                zero_crossing_rate: 0.0,
                dc_offset: 0.0,
                silence_ratio: 1.0,
            };
        }
        let n = self.count as f64;
        let rms_linear = (self.sum_sq / n).sqrt();
        let rms_db = linear_to_dbfs(rms_linear);
        let peak_db = linear_to_dbfs(self.peak);
        let crest_factor_db = if rms_linear > 1e-9 && self.peak > 1e-9 {
            (peak_db - rms_db).max(0.0)
        } else {
            0.0
        };
        let zcr = if self.count > 1 {
            self.zero_crossings as f64 / (self.count - 1) as f64
        } else {
            0.0
        };
        AudioLoudnessStats {
            rms_linear,
            rms_db,
            peak_linear: self.peak,
            peak_db,
            crest_factor_db,
            zero_crossing_rate: zcr,
            dc_offset: self.sum / n,
            silence_ratio: self.silent_samples as f64 / n,
        }
    }
}

struct WaveBinAcc {
    min_v: f32,
    max_v: f32,
    sum_sq: f64,
    count: usize,
}

impl WaveBinAcc {
    #[inline]
    fn new() -> Self {
        Self {
            min_v: f32::INFINITY,
            max_v: f32::NEG_INFINITY,
            sum_sq: 0.0,
            count: 0,
        }
    }

    #[inline]
    fn finish_and_reset(&mut self) -> ((f32, f32), f32) {
        let out = if self.count == 0 {
            ((0.0, 0.0), 0.0)
        } else {
            let rms = (self.sum_sq / self.count as f64).sqrt() as f32;
            (
                (self.min_v.clamp(-1.0, 1.0), self.max_v.clamp(-1.0, 1.0)),
                rms.clamp(0.0, 1.0),
            )
        };
        *self = Self::new();
        out
    }
}

#[inline]
fn bin_boundary(index: usize, total: usize, bins: usize) -> usize {
    ((index as u128 * total as u128) / bins as u128) as usize
}

/// Compute Pearson waveform correlation (`-1.0..=1.0`) between two synchronized sample streams
/// using L1-cache-tiled Chan covariance merging (single RAM pass, zero `.get(i)` bounds checks).
pub fn compute_waveform_correlation(left: &[f32], right: &[f32]) -> f64 {
    let common_len = left.len().max(right.len());
    if common_len == 0 {
        return 1.0;
    }

    let overlap_len = left.len().min(right.len());
    let mut corr = CorrAcc::new();

    let mut pos = 0usize;
    while pos < overlap_len {
        let end = (pos + CORR_TILE_LEN).min(overlap_len);
        let l_slice = &left[pos..end];
        let r_slice = &right[pos..end];
        let mut sum_l = 0.0f64;
        let mut sum_r = 0.0f64;
        for (&ls, &rs) in l_slice.iter().zip(r_slice) {
            sum_l += ls as f64;
            sum_r += rs as f64;
        }
        corr.push_overlap_tile(l_slice, r_slice, sum_l, sum_r);
        pos = end;
    }

    if left.len() > overlap_len {
        let mut pos = overlap_len;
        while pos < left.len() {
            let end = (pos + CORR_TILE_LEN).min(left.len());
            let l_slice = &left[pos..end];
            let sum_l: f64 = l_slice.iter().map(|&s| s as f64).sum();
            corr.push_left_only_tile(l_slice, sum_l);
            pos = end;
        }
    } else if right.len() > overlap_len {
        let mut pos = overlap_len;
        while pos < right.len() {
            let end = (pos + CORR_TILE_LEN).min(right.len());
            let r_slice = &right[pos..end];
            let sum_r: f64 = r_slice.iter().map(|&s| s as f64).sum();
            corr.push_right_only_tile(r_slice, sum_r);
            pos = end;
        }
    }

    corr.finish()
}

/// Fused single-pass PCM analyzer computing Left/Right loudness statistics, synchronized peak/RMS
/// waveform tracks, Pearson waveform correlation, `global_rms`, and per-spectrogram-frame diff RMS
/// in one memory pass over `left_samples` and `right_samples`.
pub fn analyze_pcm_pair_fused(
    left_samples: &[f32],
    right_samples: &[f32],
    sample_rate: u32,
    waveform_bins: usize,
    spec_width: usize,
) -> FusedPcmAnalysis {
    let bin_count = waveform_bins.max(1);
    let spec_w = spec_width.max(1);
    let common_len = left_samples.len().max(right_samples.len());
    let duration_secs = if sample_rate > 0 {
        common_len as f64 / sample_rate as f64
    } else {
        0.0
    };

    if common_len == 0 {
        let empty_loudness = compute_loudness_stats(&[]);
        return FusedPcmAnalysis {
            left_loudness: empty_loudness.clone(),
            aligned_right_loudness: empty_loudness,
            left_waveform: WaveformTrack {
                bins: vec![(0.0, 0.0); bin_count],
                rms_bins: vec![0.0; bin_count],
                duration_secs,
            },
            right_waveform: WaveformTrack {
                bins: vec![(0.0, 0.0); bin_count],
                rms_bins: vec![0.0; bin_count],
                duration_secs,
            },
            waveform_correlation: 1.0,
            global_rms: 1e-4,
            frame_rms: Vec::new(),
        };
    }

    // Tiny-clip fallback (< ~512 samples) where bin intervals overlap due to `.max(start + 1)`.
    if common_len < bin_count || common_len < spec_w {
        let left_loudness = compute_loudness_stats(left_samples);
        let aligned_right_loudness = compute_loudness_stats(right_samples);
        let left_waveform = build_waveform_track(left_samples, common_len, sample_rate, bin_count);
        let right_waveform =
            build_waveform_track(right_samples, common_len, sample_rate, bin_count);
        let waveform_correlation = compute_waveform_correlation(left_samples, right_samples);
        let global_rms = left_loudness
            .rms_linear
            .max(aligned_right_loudness.rms_linear)
            .max(1e-4);
        let frame_rms = compute_diff_frame_rms(left_samples, right_samples, common_len, spec_w);
        return FusedPcmAnalysis {
            left_loudness,
            aligned_right_loudness,
            left_waveform,
            right_waveform,
            waveform_correlation,
            global_rms,
            frame_rms,
        };
    }

    let overlap_len = left_samples.len().min(right_samples.len());
    let mut l_loud = LoudnessAcc::new();
    let mut r_loud = LoudnessAcc::new();
    let mut corr = CorrAcc::new();

    let mut l_wave_bins = Vec::with_capacity(bin_count);
    let mut l_wave_rms = Vec::with_capacity(bin_count);
    let mut r_wave_bins = Vec::with_capacity(bin_count);
    let mut r_wave_rms = Vec::with_capacity(bin_count);
    let mut l_wave_acc = WaveBinAcc::new();
    let mut r_wave_acc = WaveBinAcc::new();

    let mut frame_rms = Vec::with_capacity(spec_w);
    let mut seg_l_sq = 0.0f64;
    let mut seg_r_sq = 0.0f64;
    let mut seg_diff_sq = 0.0f64;
    let mut seg_count = 0usize;

    let mut pos = 0usize;
    let mut wave_idx = 0usize;
    let mut next_wave_end = bin_boundary(1, common_len, bin_count);
    let mut seg_idx = 0usize;
    let mut next_seg_end = bin_boundary(1, common_len, spec_w);

    while pos < common_len {
        let region_end = if pos < overlap_len {
            overlap_len
        } else {
            common_len
        };
        let end = next_wave_end
            .min(next_seg_end)
            .min(region_end)
            .min(pos + CORR_TILE_LEN);
        debug_assert!(end > pos);
        let tile_len = end - pos;

        if pos < overlap_len {
            let l_slice = &left_samples[pos..end];
            let r_slice = &right_samples[pos..end];

            let mut l_prev = if l_loud.has_prev {
                l_loud.prev
            } else {
                l_loud.has_prev = true;
                l_slice[0]
            };
            let mut r_prev = if r_loud.has_prev {
                r_loud.prev
            } else {
                r_loud.has_prev = true;
                r_slice[0]
            };

            let mut tile_sum_l = 0.0f64;
            let mut tile_sum_r = 0.0f64;
            let mut tile_sq_l = 0.0f64;
            let mut tile_sq_r = 0.0f64;
            let mut tile_diff_sq = 0.0f64;
            let mut l_peak = l_loud.peak;
            let mut r_peak = r_loud.peak;
            let mut l_zc = l_loud.zero_crossings;
            let mut r_zc = r_loud.zero_crossings;
            let mut l_silent = l_loud.silent_samples;
            let mut r_silent = r_loud.silent_samples;
            let mut l_min = l_wave_acc.min_v;
            let mut l_max = l_wave_acc.max_v;
            let mut r_min = r_wave_acc.min_v;
            let mut r_max = r_wave_acc.max_v;

            for (&ls, &rs) in l_slice.iter().zip(r_slice) {
                let lv = ls as f64;
                let rv = rs as f64;
                tile_sum_l += lv;
                tile_sum_r += rv;
                let l2 = lv * lv;
                let r2 = rv * rv;
                tile_sq_l += l2;
                tile_sq_r += r2;
                let d = rv - lv;
                tile_diff_sq += d * d;

                let abs_l = lv.abs();
                if abs_l > l_peak {
                    l_peak = abs_l;
                }
                if abs_l < 1e-4 {
                    l_silent += 1;
                }
                if (l_prev < 0.0 && ls >= 0.0) || (l_prev >= 0.0 && ls < 0.0) {
                    l_zc += 1;
                }
                l_prev = ls;
                if ls < l_min {
                    l_min = ls;
                }
                if ls > l_max {
                    l_max = ls;
                }

                let abs_r = rv.abs();
                if abs_r > r_peak {
                    r_peak = abs_r;
                }
                if abs_r < 1e-4 {
                    r_silent += 1;
                }
                if (r_prev < 0.0 && rs >= 0.0) || (r_prev >= 0.0 && rs < 0.0) {
                    r_zc += 1;
                }
                r_prev = rs;
                if rs < r_min {
                    r_min = rs;
                }
                if rs > r_max {
                    r_max = rs;
                }
            }

            l_loud.count += tile_len;
            l_loud.sum += tile_sum_l;
            l_loud.sum_sq += tile_sq_l;
            l_loud.peak = l_peak;
            l_loud.zero_crossings = l_zc;
            l_loud.silent_samples = l_silent;
            l_loud.prev = l_prev;

            r_loud.count += tile_len;
            r_loud.sum += tile_sum_r;
            r_loud.sum_sq += tile_sq_r;
            r_loud.peak = r_peak;
            r_loud.zero_crossings = r_zc;
            r_loud.silent_samples = r_silent;
            r_loud.prev = r_prev;

            l_wave_acc.min_v = l_min;
            l_wave_acc.max_v = l_max;
            l_wave_acc.sum_sq += tile_sq_l;
            l_wave_acc.count += tile_len;

            r_wave_acc.min_v = r_min;
            r_wave_acc.max_v = r_max;
            r_wave_acc.sum_sq += tile_sq_r;
            r_wave_acc.count += tile_len;

            seg_l_sq += tile_sq_l;
            seg_r_sq += tile_sq_r;
            seg_diff_sq += tile_diff_sq;
            seg_count += tile_len;

            corr.push_overlap_tile(l_slice, r_slice, tile_sum_l, tile_sum_r);
        } else if left_samples.len() > right_samples.len() {
            let l_slice = &left_samples[pos..end];
            let mut l_prev = if l_loud.has_prev {
                l_loud.prev
            } else {
                l_loud.has_prev = true;
                l_slice[0]
            };

            let mut tile_sum_l = 0.0f64;
            let mut tile_sq_l = 0.0f64;
            let mut l_peak = l_loud.peak;
            let mut l_zc = l_loud.zero_crossings;
            let mut l_silent = l_loud.silent_samples;
            let mut l_min = l_wave_acc.min_v;
            let mut l_max = l_wave_acc.max_v;

            for &ls in l_slice {
                let lv = ls as f64;
                tile_sum_l += lv;
                tile_sq_l += lv * lv;
                let abs_l = lv.abs();
                if abs_l > l_peak {
                    l_peak = abs_l;
                }
                if abs_l < 1e-4 {
                    l_silent += 1;
                }
                if (l_prev < 0.0 && ls >= 0.0) || (l_prev >= 0.0 && ls < 0.0) {
                    l_zc += 1;
                }
                l_prev = ls;
                if ls < l_min {
                    l_min = ls;
                }
                if ls > l_max {
                    l_max = ls;
                }
            }

            l_loud.count += tile_len;
            l_loud.sum += tile_sum_l;
            l_loud.sum_sq += tile_sq_l;
            l_loud.peak = l_peak;
            l_loud.zero_crossings = l_zc;
            l_loud.silent_samples = l_silent;
            l_loud.prev = l_prev;

            l_wave_acc.min_v = l_min;
            l_wave_acc.max_v = l_max;
            l_wave_acc.sum_sq += tile_sq_l;
            l_wave_acc.count += tile_len;

            seg_l_sq += tile_sq_l;
            seg_diff_sq += tile_sq_l;
            seg_count += tile_len;

            corr.push_left_only_tile(l_slice, tile_sum_l);
        } else {
            let r_slice = &right_samples[pos..end];
            let mut r_prev = if r_loud.has_prev {
                r_loud.prev
            } else {
                r_loud.has_prev = true;
                r_slice[0]
            };

            let mut tile_sum_r = 0.0f64;
            let mut tile_sq_r = 0.0f64;
            let mut r_peak = r_loud.peak;
            let mut r_zc = r_loud.zero_crossings;
            let mut r_silent = r_loud.silent_samples;
            let mut r_min = r_wave_acc.min_v;
            let mut r_max = r_wave_acc.max_v;

            for &rs in r_slice {
                let rv = rs as f64;
                tile_sum_r += rv;
                tile_sq_r += rv * rv;
                let abs_r = rv.abs();
                if abs_r > r_peak {
                    r_peak = abs_r;
                }
                if abs_r < 1e-4 {
                    r_silent += 1;
                }
                if (r_prev < 0.0 && rs >= 0.0) || (r_prev >= 0.0 && rs < 0.0) {
                    r_zc += 1;
                }
                r_prev = rs;
                if rs < r_min {
                    r_min = rs;
                }
                if rs > r_max {
                    r_max = rs;
                }
            }

            r_loud.count += tile_len;
            r_loud.sum += tile_sum_r;
            r_loud.sum_sq += tile_sq_r;
            r_loud.peak = r_peak;
            r_loud.zero_crossings = r_zc;
            r_loud.silent_samples = r_silent;
            r_loud.prev = r_prev;

            r_wave_acc.min_v = r_min;
            r_wave_acc.max_v = r_max;
            r_wave_acc.sum_sq += tile_sq_r;
            r_wave_acc.count += tile_len;

            seg_r_sq += tile_sq_r;
            seg_diff_sq += tile_sq_r;
            seg_count += tile_len;

            corr.push_right_only_tile(r_slice, tile_sum_r);
        }

        pos = end;

        if pos == next_wave_end {
            let (l_bin, l_rms) = l_wave_acc.finish_and_reset();
            l_wave_bins.push(l_bin);
            l_wave_rms.push(l_rms);
            let (r_bin, r_rms) = r_wave_acc.finish_and_reset();
            r_wave_bins.push(r_bin);
            r_wave_rms.push(r_rms);
            wave_idx += 1;
            if wave_idx < bin_count {
                next_wave_end = bin_boundary(wave_idx + 1, common_len, bin_count);
            }
        }

        if pos == next_seg_end {
            let count = seg_count.max(1) as f64;
            frame_rms.push(DiffFrameRms {
                l_rms: (seg_l_sq / count).sqrt(),
                r_rms: (seg_r_sq / count).sqrt(),
                diff_rms: (seg_diff_sq / count).sqrt(),
            });
            seg_l_sq = 0.0;
            seg_r_sq = 0.0;
            seg_diff_sq = 0.0;
            seg_count = 0;
            seg_idx += 1;
            if seg_idx < spec_w {
                next_seg_end = bin_boundary(seg_idx + 1, common_len, spec_w);
            }
        }
    }

    let left_loudness = l_loud.finish();
    let aligned_right_loudness = r_loud.finish();
    let global_rms = left_loudness
        .rms_linear
        .max(aligned_right_loudness.rms_linear)
        .max(1e-4);

    FusedPcmAnalysis {
        left_loudness,
        aligned_right_loudness,
        left_waveform: WaveformTrack {
            bins: l_wave_bins,
            rms_bins: l_wave_rms,
            duration_secs,
        },
        right_waveform: WaveformTrack {
            bins: r_wave_bins,
            rms_bins: r_wave_rms,
            duration_secs,
        },
        waveform_correlation: corr.finish(),
        global_rms,
        frame_rms,
    }
}

fn rms_linear_fast(samples: &[f32]) -> f64 {
    if samples.is_empty() {
        return 0.0;
    }
    let sum_sq: f64 = samples.iter().map(|&s| (s as f64) * (s as f64)).sum();
    (sum_sq / samples.len() as f64).sqrt()
}

fn compute_diff_frame_rms(
    left_samples: &[f32],
    right_samples: &[f32],
    common_len: usize,
    w: usize,
) -> Vec<DiffFrameRms> {
    let mut out = Vec::with_capacity(w);
    let overlap_len = left_samples.len().min(right_samples.len());
    for t in 0..w {
        let s0 = bin_boundary(t, common_len, w);
        let s1 = bin_boundary(t + 1, common_len, w)
            .max(s0 + 1)
            .min(common_len);
        let count = (s1 - s0) as f64;

        let mut l_sq = 0.0f64;
        let mut r_sq = 0.0f64;
        let mut diff_sq = 0.0f64;

        if s0 < overlap_len {
            let ov_end = s1.min(overlap_len);
            for (&ls, &rs) in left_samples[s0..ov_end]
                .iter()
                .zip(&right_samples[s0..ov_end])
            {
                let lv = ls as f64;
                let rv = rs as f64;
                let d = rv - lv;
                l_sq += lv * lv;
                r_sq += rv * rv;
                diff_sq += d * d;
            }
        }
        if s1 > overlap_len {
            let tail_start = s0.max(overlap_len);
            if left_samples.len() > overlap_len {
                let tail_end = s1.min(left_samples.len());
                for &ls in &left_samples[tail_start..tail_end] {
                    let lv = ls as f64;
                    let l2 = lv * lv;
                    l_sq += l2;
                    diff_sq += l2;
                }
            } else if right_samples.len() > overlap_len {
                let tail_end = s1.min(right_samples.len());
                for &rs in &right_samples[tail_start..tail_end] {
                    let rv = rs as f64;
                    let r2 = rv * rv;
                    r_sq += r2;
                    diff_sq += r2;
                }
            }
        }

        out.push(DiffFrameRms {
            l_rms: (l_sq / count).sqrt(),
            r_rms: (r_sq / count).sqrt(),
            diff_rms: (diff_sq / count).sqrt(),
        });
    }
    out
}

/// Detect exact contiguous `[start_sec..end_sec]` time ranges where Left and Right tracks diverge.
pub fn detect_diff_segments(
    left_samples: &[f32],
    right_samples: &[f32],
    left_spec: &SpectrogramData,
    right_spec: &SpectrogramData,
    sample_rate: u32,
    delta_db_threshold: f32,
) -> Vec<AudioDiffSegment> {
    let global_rms = rms_linear_fast(left_samples)
        .max(rms_linear_fast(right_samples))
        .max(1e-4);
    detect_diff_segments_with_global_rms(
        left_samples,
        right_samples,
        left_spec,
        right_spec,
        sample_rate,
        delta_db_threshold,
        global_rms,
    )
}

/// Detect exact contiguous `[start_sec..end_sec]` divergence segments using a caller-supplied
/// `global_rms` (eliminating redundant full-PCM loudness scans).
pub fn detect_diff_segments_with_global_rms(
    left_samples: &[f32],
    right_samples: &[f32],
    left_spec: &SpectrogramData,
    right_spec: &SpectrogramData,
    sample_rate: u32,
    delta_db_threshold: f32,
    global_rms: f64,
) -> Vec<AudioDiffSegment> {
    let w = left_spec.width.min(right_spec.width) as usize;
    let h = left_spec.height.min(right_spec.height) as usize;
    let common_len = left_samples.len().max(right_samples.len());
    if w == 0 || h == 0 || common_len == 0 || sample_rate == 0 {
        return Vec::new();
    }

    let frame_rms = compute_diff_frame_rms(left_samples, right_samples, common_len, w);
    detect_diff_segments_from_frame_rms(
        &frame_rms,
        global_rms,
        left_spec,
        right_spec,
        common_len,
        sample_rate,
        delta_db_threshold,
    )
}

/// Detect exact contiguous `[start_sec..end_sec]` divergence segments from precomputed per-frame
/// time-domain RMS metrics and `global_rms` (zero additional PCM passes).
pub fn detect_diff_segments_from_frame_rms(
    frame_rms: &[DiffFrameRms],
    global_rms: f64,
    left_spec: &SpectrogramData,
    right_spec: &SpectrogramData,
    common_len: usize,
    sample_rate: u32,
    delta_db_threshold: f32,
) -> Vec<AudioDiffSegment> {
    let w = left_spec
        .width
        .min(right_spec.width)
        .min(frame_rms.len() as u32) as usize;
    let h = left_spec.height.min(right_spec.height) as usize;
    if w == 0 || h == 0 || common_len == 0 || sample_rate == 0 {
        return Vec::new();
    }

    let common_dur = common_len as f64 / sample_rate as f64;
    let global_rms = global_rms.max(1e-4);

    #[derive(Clone, Copy)]
    struct FrameMetrics {
        divergent: bool,
        l_rms_db: f64,
        r_rms_db: f64,
        max_abs_delta_db: f64,
        max_pos_delta_db: f64,
        max_neg_delta_db: f64,
        mean_abs_delta_db: f64,
        dominant_freq_hz: f64,
    }

    let mut frames = Vec::with_capacity(w);
    for (t, rms) in frame_rms.iter().enumerate().take(w) {
        let l_rms = rms.l_rms;
        let r_rms = rms.r_rms;
        let diff_rms = rms.diff_rms;

        let mut max_abs = 0.0f32;
        let mut max_pos = 0.0f32;
        let mut max_neg = 0.0f32;
        let mut sum_abs = 0.0f64;
        let mut active_bins = 0usize;
        let mut dom_bin = 0usize;

        for f in 0..h {
            let l_db = left_spec.db_at(t, f);
            let r_db = right_spec.db_at(t, f);
            if l_db <= -68.0 && r_db <= -68.0 {
                continue;
            }
            let d = r_db - l_db;
            let ad = d.abs();
            sum_abs += ad as f64;
            active_bins += 1;
            if d > max_pos {
                max_pos = d;
            }
            if -d > max_neg {
                max_neg = -d;
            }
            if ad > max_abs {
                max_abs = ad;
                dom_bin = f;
            }
        }

        let mean_abs = if active_bins > 0 {
            sum_abs / active_bins as f64
        } else {
            0.0
        };
        let rel_diff = diff_rms / l_rms.max(r_rms).max(global_rms * 0.1).max(1e-4);
        let divergent = diff_rms > (global_rms * 0.04).max(0.008)
            && (max_abs >= delta_db_threshold || rel_diff > 0.18);

        frames.push(FrameMetrics {
            divergent,
            l_rms_db: linear_to_dbfs(l_rms),
            r_rms_db: linear_to_dbfs(r_rms),
            max_abs_delta_db: max_abs as f64,
            max_pos_delta_db: max_pos as f64,
            max_neg_delta_db: max_neg as f64,
            mean_abs_delta_db: mean_abs,
            dominant_freq_hz: left_spec.freq_hz_for_bin(dom_bin),
        });
    }

    // Bridge single-frame gaps surrounded by divergent frames of the same trend.
    let mut flags: Vec<bool> = frames.iter().map(|f| f.divergent).collect();
    if w >= 3 {
        for i in 1..(w - 1) {
            if !flags[i] && flags[i - 1] && flags[i + 1] {
                flags[i] = true;
            }
        }
    }

    let mut segments = Vec::new();
    let mut idx = 0usize;
    while idx < w {
        if !flags[idx] {
            idx += 1;
            continue;
        }
        let seg_start = idx;
        while idx < w && flags[idx] {
            idx += 1;
        }
        let seg_end = idx;
        let span = seg_end - seg_start;

        let mut peak_delta_db = 0.0f64;
        let mut peak_pos_db = 0.0f64;
        let mut peak_neg_db = 0.0f64;
        let mut mean_delta_acc = 0.0f64;
        let mut l_db_acc = 0.0f64;
        let mut r_db_acc = 0.0f64;
        let mut dominant_freq_hz = 0.0f64;

        for f in &frames[seg_start..seg_end] {
            if f.max_abs_delta_db > peak_delta_db {
                peak_delta_db = f.max_abs_delta_db;
                dominant_freq_hz = f.dominant_freq_hz;
            }
            peak_pos_db = peak_pos_db.max(f.max_pos_delta_db);
            peak_neg_db = peak_neg_db.max(f.max_neg_delta_db);
            mean_delta_acc += f.mean_abs_delta_db;
            l_db_acc += f.l_rms_db;
            r_db_acc += f.r_rms_db;
        }

        // Suppress isolated single-frame FFT boundary flicker unless strong peak difference.
        if span == 1 && peak_delta_db < (delta_db_threshold as f64 + 10.0) {
            continue;
        }

        let start_sec = (seg_start as f64 / w as f64) * common_dur;
        let end_sec = (seg_end as f64 / w as f64) * common_dur;
        let mean_l_db = l_db_acc / span as f64;
        let mean_r_db = r_db_acc / span as f64;
        let mean_spectral_delta_db = mean_delta_acc / span as f64;

        let kind = if mean_l_db > -55.0 && (mean_r_db < -68.0 || mean_r_db < mean_l_db - 18.0) {
            AudioDiffKind::MutedOrTrimmed
        } else if peak_pos_db > peak_neg_db + 6.0 || mean_r_db > mean_l_db + 2.0 {
            AudioDiffKind::AddedEnergy
        } else if peak_delta_db < delta_db_threshold as f64 {
            AudioDiffKind::GainOrPhaseShift
        } else {
            AudioDiffKind::SpectralModified
        };

        let description = match kind {
            AudioDiffKind::MutedOrTrimmed => format!(
                "Audio muted or trimmed ({:.2}s–{:.2}s, RMS {:.1} dB -> {:.1} dB)",
                start_sec, end_sec, mean_l_db, mean_r_db
            ),
            AudioDiffKind::AddedEnergy => format!(
                "Added spectral energy around {:.0} Hz ({:.2}s–{:.2}s, peak +{:.1} dB)",
                dominant_freq_hz, start_sec, end_sec, peak_pos_db
            ),
            AudioDiffKind::GainOrPhaseShift => format!(
                "Gain or phase deviation ({:.2}s–{:.2}s, RMS Δ {:+.1} dB)",
                start_sec,
                end_sec,
                mean_r_db - mean_l_db
            ),
            AudioDiffKind::SpectralModified => format!(
                "Spectral content diverged near {:.0} Hz ({:.2}s–{:.2}s, peak Δ {:.1} dB)",
                dominant_freq_hz, start_sec, end_sec, peak_delta_db
            ),
        };

        segments.push(AudioDiffSegment {
            start_sec,
            end_sec,
            kind,
            peak_delta_db,
            mean_spectral_delta_db,
            dominant_freq_hz,
            description,
        });
    }

    segments
}

fn linear_to_dbfs(value: f64) -> f64 {
    if value <= 1e-6 {
        LOUDNESS_FLOOR_DB
    } else {
        (20.0 * value.log10()).clamp(LOUDNESS_FLOOR_DB, 0.0)
    }
}

fn db_to_linear_mag(db: f32) -> f64 {
    if db <= FLOOR_DB + 0.1 {
        0.0
    } else {
        10.0f64.powf(db as f64 / 20.0)
    }
}

fn inferno_color(t: f32) -> [u8; 3] {
    let t = t.clamp(0.0, 1.0);
    // 5-stop smooth Inferno-inspired perceptual ramp: black -> indigo -> magenta -> amber -> light yellow
    const STOPS: [(f32, [f32; 3]); 5] = [
        (0.0, [8.0, 8.0, 18.0]),
        (0.25, [76.0, 20.0, 118.0]),
        (0.50, [175.0, 44.0, 102.0]),
        (0.75, [240.0, 128.0, 32.0]),
        (1.0, [252.0, 246.0, 168.0]),
    ];
    for i in 0..STOPS.len() - 1 {
        let (t0, c0) = STOPS[i];
        let (t1, c1) = STOPS[i + 1];
        if t <= t1 {
            let f = ((t - t0) / (t1 - t0)).clamp(0.0, 1.0);
            return [
                (c0[0] + (c1[0] - c0[0]) * f) as u8,
                (c0[1] + (c1[1] - c0[1]) * f) as u8,
                (c0[2] + (c1[2] - c0[2]) * f) as u8,
            ];
        }
    }
    [252, 246, 168]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fft_plan_and_hann_window_cache_reuses_arc_allocations() {
        let p1 = cached_fft_plan(512);
        let p2 = cached_fft_plan(512);
        assert!(Arc::ptr_eq(&p1.fft, &p2.fft));
        assert!(Arc::ptr_eq(&p1.hann, &p2.hann));
        assert_eq!(p1.scratch_len, p2.scratch_len);
    }
}
