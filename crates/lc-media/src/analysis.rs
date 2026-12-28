//! Audio waveform envelope downsampling, Hann-windowed STFT spectrogram computation,
//! spectrogram difference heatmap RGBA rendering, acoustic fingerprinting, and exact
//! time-range divergence segment detection.

use std::f32::consts::PI;

use rustfft::{FftPlanner, num_complex::Complex};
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

/// Compute a Hann-windowed STFT spectrogram (`height` frequency bins x `width` time frames)
/// aligned onto a shared `common_len` timeline using `rustfft`.
pub fn compute_stft_spectrogram(
    samples: &[f32],
    common_len: usize,
    sample_rate: u32,
    width: usize,
    height: usize,
) -> SpectrogramData {
    let width = width.max(1);
    let height = height.max(1);
    let fft_size = (height * 2).next_power_of_two();
    let duration_secs = if sample_rate > 0 {
        common_len as f64 / sample_rate as f64
    } else {
        0.0
    };

    let mut magnitudes_db = vec![FLOOR_DB; width * height];
    if common_len == 0 || samples.is_empty() {
        return SpectrogramData {
            width: width as u32,
            height: height as u32,
            fft_size,
            sample_rate,
            duration_secs,
            magnitudes_db,
        };
    }

    let hann: Vec<f32> = (0..fft_size)
        .map(|n| {
            if fft_size <= 1 {
                1.0
            } else {
                0.5 * (1.0 - (2.0 * PI * n as f32 / (fft_size - 1) as f32).cos())
            }
        })
        .collect();
    // Coherent gain of Hann window is ~0.5 * fft_size.
    let norm_scale = 2.0 / (fft_size as f32 * 0.5).max(1.0);

    let mut planner = FftPlanner::<f32>::new();
    let fft = planner.plan_fft_forward(fft_size);
    let mut buffer = vec![Complex::new(0.0f32, 0.0f32); fft_size];

    let half_fft = (fft_size / 2) as isize;
    for t in 0..width {
        let center = (((t as f64 + 0.5) / width as f64) * common_len as f64) as isize;
        let frame_start = center - half_fft;

        for (k, slot) in buffer.iter_mut().enumerate() {
            let idx = frame_start + k as isize;
            let sample = if idx >= 0 && (idx as usize) < samples.len() {
                samples[idx as usize]
            } else {
                0.0
            };
            *slot = Complex::new(sample * hann[k], 0.0);
        }

        fft.process(&mut buffer);

        for (freq_bin, c) in buffer.iter().enumerate().take(height) {
            let mag = c.norm() * norm_scale;
            let db = if mag > 1e-7 {
                (20.0 * mag.log10()).clamp(FLOOR_DB, 0.0)
            } else {
                FLOOR_DB
            };
            let row = height - 1 - freq_bin;
            magnitudes_db[row * width + t] = db;
        }
    }

    SpectrogramData {
        width: width as u32,
        height: height as u32,
        fft_size,
        sample_rate,
        duration_secs,
        magnitudes_db,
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

/// Compute Pearson waveform correlation (`-1.0..=1.0`) between two synchronized sample streams.
pub fn compute_waveform_correlation(left: &[f32], right: &[f32]) -> f64 {
    let n = left.len().max(right.len());
    if n == 0 {
        return 1.0;
    }

    let mut sum_l = 0.0f64;
    let mut sum_r = 0.0f64;
    for i in 0..n {
        sum_l += *left.get(i).unwrap_or(&0.0) as f64;
        sum_r += *right.get(i).unwrap_or(&0.0) as f64;
    }
    let mean_l = sum_l / n as f64;
    let mean_r = sum_r / n as f64;

    let mut cov = 0.0f64;
    let mut var_l = 0.0f64;
    let mut var_r = 0.0f64;
    for i in 0..n {
        let dl = *left.get(i).unwrap_or(&0.0) as f64 - mean_l;
        let dr = *right.get(i).unwrap_or(&0.0) as f64 - mean_r;
        cov += dl * dr;
        var_l += dl * dl;
        var_r += dr * dr;
    }

    if var_l <= 1e-18 && var_r <= 1e-18 {
        return 1.0;
    }
    if var_l <= 1e-18 || var_r <= 1e-18 {
        return 0.0;
    }
    (cov / (var_l.sqrt() * var_r.sqrt())).clamp(-1.0, 1.0)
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
    let w = left_spec.width.min(right_spec.width) as usize;
    let h = left_spec.height.min(right_spec.height) as usize;
    let common_len = left_samples.len().max(right_samples.len());
    if w == 0 || h == 0 || common_len == 0 || sample_rate == 0 {
        return Vec::new();
    }

    let common_dur = common_len as f64 / sample_rate as f64;
    let global_rms = compute_loudness_stats(left_samples)
        .rms_linear
        .max(compute_loudness_stats(right_samples).rms_linear)
        .max(1e-4);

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
    for t in 0..w {
        let s0 = (t * common_len) / w;
        let s1 = (((t + 1) * common_len) / w).max(s0 + 1).min(common_len);
        let count = (s1 - s0) as f64;

        let mut l_sq = 0.0f64;
        let mut r_sq = 0.0f64;
        let mut diff_sq = 0.0f64;
        for i in s0..s1 {
            let lv = *left_samples.get(i).unwrap_or(&0.0) as f64;
            let rv = *right_samples.get(i).unwrap_or(&0.0) as f64;
            let d = rv - lv;
            l_sq += lv * lv;
            r_sq += rv * rv;
            diff_sq += d * d;
        }
        let l_rms = (l_sq / count).sqrt();
        let r_rms = (r_sq / count).sqrt();
        let diff_rms = (diff_sq / count).sqrt();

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
