//! Image Compare Engine supporting PNG, JPEG, WebP, GIF, BMP, TIFF, and ICO.
//!
//! Provides:
//! - Pixel Diff Heatmap RGBA buffer with configurable per-channel or Euclidean tolerance (`0..=255`)
//! - Onion-Skin Overlay RGBA buffer with configurable opacity (`0.0..=1.0`)
//! - Split Curtain RGBA compositing helper at split ratio (`0.0..=1.0`)
//! - Quantitative metrics: diff pixel count, diff percentage, **PSNR (dB)**, **SSIM (0.0..=1.0)**,
//!   MSE, MAE, max channel delta, and exact diff bounding box
//! - Basic image metadata + EXIF metadata diff rows (via `kamadak-exif`)

use std::collections::{BTreeMap, BTreeSet};
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use image::{ExtendedColorType, ImageFormat, ImageReader};
use lc_core::{DiffKind, ReportSection};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};

use crate::error::{DataError, DataResult};

const PARALLEL_PIXEL_THRESHOLD: u64 = 16_384;

static HEAT_RAMP_LUT: LazyLock<[[u8; 4]; 256]> = LazyLock::new(|| {
    let mut lut = [[0u8; 4]; 256];
    for delta in 0..=255u8 {
        lut[delta as usize] = heat_ramp_color(delta);
    }
    lut
});

fn encode_rgba_png(width: u32, height: u32, rgba: &[u8]) -> DataResult<Vec<u8>> {
    let expected = (width as usize)
        .checked_mul(height as usize)
        .and_then(|px| px.checked_mul(4))
        .ok_or_else(|| DataError::InvalidImageBuffer("image dimensions overflow".into()))?;
    if rgba.len() != expected {
        return Err(DataError::InvalidImageBuffer(format!(
            "RGBA length {} does not match {}x{}x4",
            rgba.len(),
            width,
            height
        )));
    }
    let mut cursor = Cursor::new(Vec::new());
    image::write_buffer_with_format(
        &mut cursor,
        rgba,
        width,
        height,
        ExtendedColorType::Rgba8,
        ImageFormat::Png,
    )?;
    Ok(cursor.into_inner())
}

/// Image comparison display modes matching LovelyCompare's 4-mode Picture Compare view.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ImageDiffMode {
    #[default]
    SideBySide,
    SplitCurtain,
    OnionSkin,
    PixelHeatmap,
}

/// Distance metric used when applying the pixel tolerance threshold (`0..=255`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ToleranceMetric {
    /// Differ if `max(|dR|, |dG|, |dB|, |dA|) > tolerance`.
    #[default]
    PerChannel,
    /// Differ if `sqrt(dR² + dG² + dB² + dA²) > tolerance`.
    Euclidean,
}

/// Configuration for pixel comparison and heatmap rendering.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ImageCompareOptions {
    /// Tolerance threshold (`0..=255`). `0` requires exact pixel equality.
    pub tolerance: u8,
    /// Per-channel max or RGBA Euclidean distance metric.
    pub tolerance_metric: ToleranceMetric,
    /// Background dimming factor (`0.0..=1.0`) applied to matching grayscale pixels in the heatmap.
    pub heatmap_background_dim: f32,
}

impl Default for ImageCompareOptions {
    fn default() -> Self {
        Self {
            tolerance: 0,
            tolerance_metric: ToleranceMetric::PerChannel,
            heatmap_background_dim: 0.28,
        }
    }
}

/// Raw contiguous RGBA8 pixel buffer (`width * height * 4` bytes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RgbaImageBuffer {
    pub width: u32,
    pub height: u32,
    pub rgba: Vec<u8>,
}

impl RgbaImageBuffer {
    /// Read pixel `[R, G, B, A]` at `(x, y)`.
    pub fn pixel(&self, x: u32, y: u32) -> Option<[u8; 4]> {
        if x >= self.width || y >= self.height {
            return None;
        }
        let idx = ((y as usize) * (self.width as usize) + (x as usize)) * 4;
        self.rgba
            .get(idx..idx + 4)
            .and_then(|s| <[u8; 4]>::try_from(s).ok())
    }

    /// Encode this RGBA buffer as PNG bytes without copying the raw pixel buffer.
    pub fn to_png_bytes(&self) -> DataResult<Vec<u8>> {
        encode_rgba_png(self.width, self.height, &self.rgba)
    }
}

/// A decoded image along with basic properties and parsed EXIF metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoadedImage {
    pub path: Option<PathBuf>,
    pub width: u32,
    pub height: u32,
    pub color_type: String,
    pub format: Option<String>,
    pub file_size: u64,
    pub rgba: Vec<u8>,
    pub exif: BTreeMap<String, String>,
}

impl LoadedImage {
    /// Load and decode an image from disk (PNG, JPEG, WebP, GIF, BMP, TIFF, ICO) including EXIF metadata.
    pub fn from_file(path: impl AsRef<Path>) -> DataResult<Self> {
        let path = path.as_ref();
        let bytes = std::fs::read(path).map_err(|e| DataError::io_path(path, e))?;
        let hint = path.extension().and_then(|e| e.to_str());
        let mut loaded = Self::from_bytes(&bytes, hint)?;
        loaded.path = Some(path.to_path_buf());
        Ok(loaded)
    }

    /// Decode an image from raw encoded bytes (guessing format by magic bytes, with optional extension hint).
    pub fn from_bytes(bytes: &[u8], format_hint: Option<&str>) -> DataResult<Self> {
        let reader = ImageReader::new(Cursor::new(bytes))
            .with_guessed_format()
            .map_err(DataError::Io)?;

        let detected_fmt = reader
            .format()
            .or_else(|| format_hint.and_then(ImageFormat::from_extension));

        let dyn_img = match reader.format() {
            Some(_) => reader.decode()?,
            None => {
                let fmt = detected_fmt.ok_or_else(|| {
                    DataError::UnsupportedFormat("cannot detect image format from bytes".into())
                })?;
                image::load_from_memory_with_format(bytes, fmt)?
            }
        };

        let color_type = format!("{:?}", dyn_img.color());
        let format = detected_fmt.map(format_label);
        let rgba_img = dyn_img.into_rgba8();
        let (width, height) = rgba_img.dimensions();
        let exif = extract_exif_tags(bytes);

        Ok(Self {
            path: None,
            width,
            height,
            color_type,
            format,
            file_size: bytes.len() as u64,
            rgba: rgba_img.into_raw(),
            exif,
        })
    }

    /// Construct a [`LoadedImage`] directly from a validated RGBA8 buffer.
    pub fn from_rgba(width: u32, height: u32, rgba: Vec<u8>) -> DataResult<Self> {
        let expected = (width as usize)
            .checked_mul(height as usize)
            .and_then(|px| px.checked_mul(4))
            .ok_or_else(|| DataError::InvalidImageBuffer("image dimensions overflow".into()))?;
        if rgba.len() != expected {
            return Err(DataError::InvalidImageBuffer(format!(
                "expected {expected} RGBA bytes for {width}x{height}, got {}",
                rgba.len()
            )));
        }
        Ok(Self {
            path: None,
            width,
            height,
            color_type: "Rgba8".into(),
            format: Some("RAW".into()),
            file_size: rgba.len() as u64,
            rgba,
            exif: BTreeMap::new(),
        })
    }

    /// Read pixel `[R, G, B, A]` at `(x, y)`.
    pub fn pixel(&self, x: u32, y: u32) -> Option<[u8; 4]> {
        if x >= self.width || y >= self.height {
            return None;
        }
        let idx = ((y as usize) * (self.width as usize) + (x as usize)) * 4;
        self.rgba
            .get(idx..idx + 4)
            .and_then(|s| <[u8; 4]>::try_from(s).ok())
    }

    /// Encode this image to PNG bytes without cloning the RGBA buffer.
    pub fn to_png_bytes(&self) -> DataResult<Vec<u8>> {
        encode_rgba_png(self.width, self.height, &self.rgba)
    }
}

fn format_label(fmt: ImageFormat) -> String {
    match fmt {
        ImageFormat::Png => "PNG".into(),
        ImageFormat::Jpeg => "JPEG".into(),
        ImageFormat::WebP => "WebP".into(),
        ImageFormat::Gif => "GIF".into(),
        ImageFormat::Bmp => "BMP".into(),
        ImageFormat::Tiff => "TIFF".into(),
        ImageFormat::Ico => "ICO".into(),
        other => format!("{other:?}"),
    }
}

fn extract_exif_tags(bytes: &[u8]) -> BTreeMap<String, String> {
    let mut tags = BTreeMap::new();
    let mut cursor = Cursor::new(bytes);
    let Ok(exif_data) = exif::Reader::new().read_from_container(&mut cursor) else {
        return tags;
    };

    for field in exif_data.fields() {
        let key = if field.ifd_num == exif::In::PRIMARY {
            field.tag.to_string()
        } else {
            format!("{} ({})", field.tag, field.ifd_num)
        };
        let value = field.display_value().with_unit(&exif_data).to_string();
        tags.insert(key, value);
    }
    tags
}

/// Minimal axis-aligned bounding rectangle containing all differing pixels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DiffBoundingBox {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
}

/// Quantitative similarity and pixel-difference metrics.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ImageDiffMetrics {
    pub canvas_width: u32,
    pub canvas_height: u32,
    pub same_dimensions: bool,
    pub total_pixels: u64,
    pub diff_pixels: u64,
    /// Percentage of differing pixels (`0.0..=100.0`).
    pub diff_percentage: f64,
    pub max_channel_delta: u8,
    pub mean_abs_error: f64,
    pub mse: f64,
    /// Peak Signal-to-Noise Ratio in decibels (`f64::INFINITY` when images are identical).
    pub psnr_db: f64,
    /// Structural Similarity Index Measure in `[0.0, 1.0]` (`1.0` when identical).
    pub ssim: f64,
    pub diff_bbox: Option<DiffBoundingBox>,
}

/// Category of an image metadata diff row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MetadataCategory {
    Basic,
    Exif,
}

/// A single metadata or EXIF tag comparison row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetadataDiffRow {
    pub key: String,
    pub category: MetadataCategory,
    pub left_value: Option<String>,
    pub right_value: Option<String>,
    pub status: DiffKind,
}

/// Complete result of comparing two images.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ImageCompareResult {
    pub metrics: ImageDiffMetrics,
    pub heatmap: RgbaImageBuffer,
    pub metadata_diffs: Vec<MetadataDiffRow>,
}

impl ImageCompareResult {
    /// Convert metadata diffs into a `lc_core::ReportSection::KeyValueDiff`.
    pub fn metadata_report_section(&self) -> ReportSection {
        let rows = self
            .metadata_diffs
            .iter()
            .map(|r| {
                (
                    r.key.clone(),
                    r.left_value.clone().unwrap_or_else(|| "-".into()),
                    r.right_value.clone().unwrap_or_else(|| "-".into()),
                    r.status,
                )
            })
            .collect();
        ReportSection::KeyValueDiff {
            heading: "Image Metadata & EXIF".into(),
            rows,
        }
    }
}

#[derive(Default, Clone, Copy)]
struct BandDiffStats {
    diff_pixels: u64,
    max_channel_delta: u8,
    sum_sq_rgb: u64,
    sum_sq_rgba: u64,
    sum_abs_rgba: u64,
    alpha_differs: bool,
    min_x: u32,
    min_y: u32,
    max_x: u32,
    max_y: u32,
}

impl BandDiffStats {
    const fn empty() -> Self {
        Self {
            diff_pixels: 0,
            max_channel_delta: 0,
            sum_sq_rgb: 0,
            sum_sq_rgba: 0,
            sum_abs_rgba: 0,
            alpha_differs: false,
            min_x: u32::MAX,
            min_y: u32::MAX,
            max_x: 0,
            max_y: 0,
        }
    }

    #[inline]
    fn merge(self, other: Self) -> Self {
        Self {
            diff_pixels: self.diff_pixels + other.diff_pixels,
            max_channel_delta: self.max_channel_delta.max(other.max_channel_delta),
            sum_sq_rgb: self.sum_sq_rgb + other.sum_sq_rgb,
            sum_sq_rgba: self.sum_sq_rgba + other.sum_sq_rgba,
            sum_abs_rgba: self.sum_abs_rgba + other.sum_abs_rgba,
            alpha_differs: self.alpha_differs || other.alpha_differs,
            min_x: self.min_x.min(other.min_x),
            min_y: self.min_y.min(other.min_y),
            max_x: self.max_x.max(other.max_x),
            max_y: self.max_y.max(other.max_y),
        }
    }

    #[inline]
    fn record_diff_pos(&mut self, x: u32, y: u32) {
        self.diff_pixels += 1;
        if x < self.min_x {
            self.min_x = x;
        }
        if x > self.max_x {
            self.max_x = x;
        }
        if y < self.min_y {
            self.min_y = y;
        }
        if y > self.max_y {
            self.max_y = y;
        }
    }
}

/// Compare two [`LoadedImage`]s, computing pixel diff heatmap, PSNR, SSIM, diff bounding box,
/// and basic + EXIF metadata diffs.
pub fn compare_images(
    left: &LoadedImage,
    right: &LoadedImage,
    options: &ImageCompareOptions,
) -> ImageCompareResult {
    let canvas_w = left.width.max(right.width);
    let canvas_h = left.height.max(right.height);
    let same_dimensions = left.width == right.width && left.height == right.height;
    let total_pixels = (canvas_w as u64) * (canvas_h as u64);

    let mut heatmap_rgba = vec![0u8; (total_pixels as usize) * 4];

    let dim = options.heatmap_background_dim.clamp(0.0, 1.0);
    let tol_u8 = options.tolerance;
    let tol_sq = (tol_u8 as u32) * (tol_u8 as u32);
    let metric = options.tolerance_metric;
    let heat_lut = &*HEAT_RAMP_LUT;

    let lw = left.width as usize;
    let lh = left.height as usize;
    let rw = right.width as usize;
    let rh = right.height as usize;
    let cw = canvas_w as usize;
    let row_bytes = cw * 4;

    let process_band = |start_y: usize, band_out: &mut [u8]| -> BandDiffStats {
        let mut st = BandDiffStats::empty();
        for (rel_y, out_row) in band_out.chunks_exact_mut(row_bytes).enumerate() {
            let y = start_y + rel_y;
            let y_u32 = y as u32;
            let has_l = y < lh;
            let has_r = y < rh;

            if has_l && has_r {
                let common_w = lw.min(rw);
                let l_row_start = y * lw * 4;
                let r_row_start = y * rw * 4;
                let l_common = &left.rgba[l_row_start..l_row_start + common_w * 4];
                let r_common = &right.rgba[r_row_start..r_row_start + common_w * 4];
                let o_common = &mut out_row[..common_w * 4];

                for (x, ((l, r), out)) in l_common
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .zip(r_common.as_chunks::<4>().0.iter())
                    .zip(o_common.as_chunks_mut::<4>().0.iter_mut())
                    .enumerate()
                {
                    if l == r {
                        let lum = (0.299 * l[0] as f32
                            + 0.587 * l[1] as f32
                            + 0.114 * l[2] as f32)
                            * dim;
                        let g = lum.round().clamp(0.0, 255.0) as u8;
                        *out = [g, g, g, 255];
                        continue;
                    }

                    let dr = l[0].abs_diff(r[0]);
                    let dg = l[1].abs_diff(r[1]);
                    let db = l[2].abs_diff(r[2]);
                    let da = l[3].abs_diff(r[3]);

                    if da > 0 {
                        st.alpha_differs = true;
                    }

                    let max_c = dr.max(dg).max(db).max(da);
                    if max_c > st.max_channel_delta {
                        st.max_channel_delta = max_c;
                    }

                    let dr_u = dr as u32;
                    let dg_u = dg as u32;
                    let db_u = db as u32;
                    let da_u = da as u32;

                    let sq_rgb = dr_u * dr_u + dg_u * dg_u + db_u * db_u;
                    let sq_rgba = sq_rgb + da_u * da_u;
                    st.sum_sq_rgb += sq_rgb as u64;
                    st.sum_sq_rgba += sq_rgba as u64;
                    st.sum_abs_rgba += (dr_u + dg_u + db_u + da_u) as u64;

                    let is_diff = match metric {
                        ToleranceMetric::PerChannel => max_c > tol_u8,
                        ToleranceMetric::Euclidean => sq_rgba > tol_sq,
                    };

                    if is_diff {
                        st.record_diff_pos(x as u32, y_u32);
                        *out = heat_lut[max_c as usize];
                    } else {
                        let lum = (0.299 * l[0] as f32
                            + 0.587 * l[1] as f32
                            + 0.114 * l[2] as f32)
                            * dim;
                        let g = lum.round().clamp(0.0, 255.0) as u8;
                        *out = [g, g, g, 255];
                    }
                }

                if lw > common_w {
                    let l_tail = &left.rgba[l_row_start + common_w * 4..l_row_start + lw * 4];
                    let o_tail = &mut out_row[common_w * 4..lw * 4];
                    accumulate_overflow_slice(
                        l_tail,
                        o_tail,
                        common_w as u32,
                        y_u32,
                        [217, 119, 6, 255],
                        &mut st,
                    );
                } else if rw > common_w {
                    let r_tail = &right.rgba[r_row_start + common_w * 4..r_row_start + rw * 4];
                    let o_tail = &mut out_row[common_w * 4..rw * 4];
                    accumulate_overflow_slice(
                        r_tail,
                        o_tail,
                        common_w as u32,
                        y_u32,
                        [14, 165, 233, 255],
                        &mut st,
                    );
                }
            } else if has_l {
                let l_row_start = y * lw * 4;
                let l_slice = &left.rgba[l_row_start..l_row_start + lw * 4];
                accumulate_overflow_slice(
                    l_slice,
                    &mut out_row[..lw * 4],
                    0,
                    y_u32,
                    [217, 119, 6, 255],
                    &mut st,
                );
                for out in out_row[lw * 4..].as_chunks_mut::<4>().0 {
                    *out = [24, 24, 27, 255];
                }
            } else if has_r {
                let r_row_start = y * rw * 4;
                let r_slice = &right.rgba[r_row_start..r_row_start + rw * 4];
                accumulate_overflow_slice(
                    r_slice,
                    &mut out_row[..rw * 4],
                    0,
                    y_u32,
                    [14, 165, 233, 255],
                    &mut st,
                );
                for out in out_row[rw * 4..].as_chunks_mut::<4>().0 {
                    *out = [24, 24, 27, 255];
                }
            }
        }
        st
    };

    let stats = if total_pixels == 0 {
        BandDiffStats::empty()
    } else if total_pixels >= PARALLEL_PIXEL_THRESHOLD && row_bytes > 0 {
        const BAND_ROWS: usize = 64;
        let band_bytes = BAND_ROWS * row_bytes;
        heatmap_rgba
            .par_chunks_mut(band_bytes)
            .enumerate()
            .map(|(band_idx, band)| process_band(band_idx * BAND_ROWS, band))
            .reduce(BandDiffStats::empty, BandDiffStats::merge)
    } else {
        process_band(0, &mut heatmap_rgba)
    };

    let diff_pixels = stats.diff_pixels;
    let max_channel_delta = stats.max_channel_delta;
    let sum_sq_rgb = stats.sum_sq_rgb as f64;
    let sum_sq_rgba = stats.sum_sq_rgba as f64;
    let sum_abs_rgba = stats.sum_abs_rgba as f64;
    let alpha_differs = stats.alpha_differs;

    let diff_percentage = if total_pixels == 0 {
        0.0
    } else {
        (diff_pixels as f64 / total_pixels as f64) * 100.0
    };

    let mse = if total_pixels == 0 {
        0.0
    } else if alpha_differs {
        sum_sq_rgba / (total_pixels as f64 * 4.0)
    } else {
        sum_sq_rgb / (total_pixels as f64 * 3.0)
    };

    let mean_abs_error = if total_pixels == 0 {
        0.0
    } else {
        sum_abs_rgba / (total_pixels as f64 * 4.0)
    };

    let psnr_db = if mse <= 0.0 {
        f64::INFINITY
    } else {
        10.0 * ((255.0 * 255.0) / mse).log10()
    };

    let ssim = compute_ssim(left, right, canvas_w, canvas_h);

    let diff_bbox = if diff_pixels > 0 {
        Some(DiffBoundingBox {
            x: stats.min_x,
            y: stats.min_y,
            width: stats.max_x - stats.min_x + 1,
            height: stats.max_y - stats.min_y + 1,
        })
    } else {
        None
    };

    let metrics = ImageDiffMetrics {
        canvas_width: canvas_w,
        canvas_height: canvas_h,
        same_dimensions,
        total_pixels,
        diff_pixels,
        diff_percentage,
        max_channel_delta,
        mean_abs_error,
        mse,
        psnr_db,
        ssim,
        diff_bbox,
    };

    let metadata_diffs = diff_metadata(left, right);

    ImageCompareResult {
        metrics,
        heatmap: RgbaImageBuffer {
            width: canvas_w,
            height: canvas_h,
            rgba: heatmap_rgba,
        },
        metadata_diffs,
    }
}

#[inline]
fn accumulate_overflow_slice(
    src: &[u8],
    out_slice: &mut [u8],
    x_start: u32,
    y: u32,
    tint: [u8; 4],
    st: &mut BandDiffStats,
) {
    let count = src.len() / 4;
    if count == 0 {
        return;
    }
    st.alpha_differs = true;
    st.max_channel_delta = 255;
    st.diff_pixels += count as u64;
    if x_start < st.min_x {
        st.min_x = x_start;
    }
    let x_end = x_start + count as u32 - 1;
    if x_end > st.max_x {
        st.max_x = x_end;
    }
    if y < st.min_y {
        st.min_y = y;
    }
    if y > st.max_y {
        st.max_y = y;
    }

    for (px, out) in src
        .as_chunks::<4>()
        .0
        .iter()
        .zip(out_slice.as_chunks_mut::<4>().0.iter_mut())
    {
        let r = px[0] as u64;
        let g = px[1] as u64;
        let b = px[2] as u64;
        let a = px[3] as u64;
        let sq = r * r + g * g + b * b;
        st.sum_sq_rgb += sq;
        st.sum_sq_rgba += sq + a * a;
        st.sum_abs_rgba += r + g + b + a;
        *out = tint;
    }
}

/// Render an Onion-Skin alpha-blended overlay between `left` (`opacity = 0.0`)
/// and `right` (`opacity = 1.0`).
pub fn render_onion_skin(left: &LoadedImage, right: &LoadedImage, opacity: f32) -> RgbaImageBuffer {
    let w = left.width.max(right.width);
    let h = left.height.max(right.height);
    let alpha = opacity.clamp(0.0, 1.0);
    let a_q = (alpha * 65_536.0).round() as u32;
    let inv_q = 65_536 - a_q;

    let lw = left.width as usize;
    let lh = left.height as usize;
    let rw = right.width as usize;
    let rh = right.height as usize;
    let cw = w as usize;
    let row_bytes = cw * 4;
    let total_pixels = (w as u64) * (h as u64);

    let mut rgba = vec![0u8; (total_pixels as usize) * 4];

    let blend_row = |y: usize, out_row: &mut [u8]| {
        let has_l = y < lh;
        let has_r = y < rh;
        if has_l && has_r {
            let common_w = lw.min(rw);
            let l_base = y * lw * 4;
            let r_base = y * rw * 4;
            for ((l, r), out) in left.rgba[l_base..l_base + common_w * 4]
                .as_chunks::<4>()
                .0
                .iter()
                .zip(right.rgba[r_base..r_base + common_w * 4].as_chunks::<4>().0.iter())
                .zip(out_row[..common_w * 4].as_chunks_mut::<4>().0.iter_mut())
            {
                out[0] = ((l[0] as u32 * inv_q + r[0] as u32 * a_q + 32_768) >> 16) as u8;
                out[1] = ((l[1] as u32 * inv_q + r[1] as u32 * a_q + 32_768) >> 16) as u8;
                out[2] = ((l[2] as u32 * inv_q + r[2] as u32 * a_q + 32_768) >> 16) as u8;
                out[3] = ((l[3] as u32 * inv_q + r[3] as u32 * a_q + 32_768) >> 16) as u8;
            }
            if lw > common_w {
                for (l, out) in left.rgba[l_base + common_w * 4..l_base + lw * 4]
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .zip(out_row[common_w * 4..lw * 4].as_chunks_mut::<4>().0.iter_mut())
                {
                    out[0] = ((l[0] as u32 * inv_q + 32_768) >> 16) as u8;
                    out[1] = ((l[1] as u32 * inv_q + 32_768) >> 16) as u8;
                    out[2] = ((l[2] as u32 * inv_q + 32_768) >> 16) as u8;
                    out[3] = ((l[3] as u32 * inv_q + 32_768) >> 16) as u8;
                }
            } else if rw > common_w {
                for (r, out) in right.rgba[r_base + common_w * 4..r_base + rw * 4]
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .zip(out_row[common_w * 4..rw * 4].as_chunks_mut::<4>().0.iter_mut())
                {
                    out[0] = ((r[0] as u32 * a_q + 32_768) >> 16) as u8;
                    out[1] = ((r[1] as u32 * a_q + 32_768) >> 16) as u8;
                    out[2] = ((r[2] as u32 * a_q + 32_768) >> 16) as u8;
                    out[3] = ((r[3] as u32 * a_q + 32_768) >> 16) as u8;
                }
            }
        } else if has_l {
            let l_base = y * lw * 4;
            for (l, out) in left.rgba[l_base..l_base + lw * 4]
                .as_chunks::<4>()
                .0
                .iter()
                .zip(out_row[..lw * 4].as_chunks_mut::<4>().0.iter_mut())
            {
                out[0] = ((l[0] as u32 * inv_q + 32_768) >> 16) as u8;
                out[1] = ((l[1] as u32 * inv_q + 32_768) >> 16) as u8;
                out[2] = ((l[2] as u32 * inv_q + 32_768) >> 16) as u8;
                out[3] = ((l[3] as u32 * inv_q + 32_768) >> 16) as u8;
            }
        } else if has_r {
            let r_base = y * rw * 4;
            for (r, out) in right.rgba[r_base..r_base + rw * 4]
                .as_chunks::<4>()
                .0
                .iter()
                .zip(out_row[..rw * 4].as_chunks_mut::<4>().0.iter_mut())
            {
                out[0] = ((r[0] as u32 * a_q + 32_768) >> 16) as u8;
                out[1] = ((r[1] as u32 * a_q + 32_768) >> 16) as u8;
                out[2] = ((r[2] as u32 * a_q + 32_768) >> 16) as u8;
                out[3] = ((r[3] as u32 * a_q + 32_768) >> 16) as u8;
            }
        }
    };

    if row_bytes > 0 {
        if total_pixels >= PARALLEL_PIXEL_THRESHOLD {
            rgba.par_chunks_exact_mut(row_bytes)
                .enumerate()
                .for_each(|(y, out_row)| blend_row(y, out_row));
        } else {
            rgba.chunks_exact_mut(row_bytes)
                .enumerate()
                .for_each(|(y, out_row)| blend_row(y, out_row));
        }
    }

    RgbaImageBuffer {
        width: w,
        height: h,
        rgba,
    }
}

/// Composite a Split Curtain image where columns `x < split_x` show `left` and
/// columns `x >= split_x` show `right` (`split_ratio` in `0.0..=1.0`).
pub fn render_split_curtain(
    left: &LoadedImage,
    right: &LoadedImage,
    split_ratio: f32,
) -> RgbaImageBuffer {
    let w = left.width.max(right.width);
    let h = left.height.max(right.height);
    let cw = w as usize;
    let split_x = (((w as f32) * split_ratio.clamp(0.0, 1.0)).round() as usize).min(cw);

    let lw = left.width as usize;
    let lh = left.height as usize;
    let rw = right.width as usize;
    let rh = right.height as usize;
    let row_bytes = cw * 4;
    let total_pixels = (w as u64) * (h as u64);

    let mut rgba = vec![0u8; (total_pixels as usize) * 4];

    let copy_row = |y: usize, out_row: &mut [u8]| {
        if y < lh && split_x > 0 {
            let l_copy = split_x.min(lw);
            if l_copy > 0 {
                let l_base = y * lw * 4;
                out_row[..l_copy * 4]
                    .copy_from_slice(&left.rgba[l_base..l_base + l_copy * 4]);
            }
        }
        if y < rh && split_x < rw {
            let r_end = cw.min(rw);
            if r_end > split_x {
                let r_base = y * rw * 4;
                out_row[split_x * 4..r_end * 4]
                    .copy_from_slice(&right.rgba[r_base + split_x * 4..r_base + r_end * 4]);
            }
        }
    };

    if row_bytes > 0 {
        if total_pixels >= PARALLEL_PIXEL_THRESHOLD {
            rgba.par_chunks_exact_mut(row_bytes)
                .enumerate()
                .for_each(|(y, out_row)| copy_row(y, out_row));
        } else {
            rgba.chunks_exact_mut(row_bytes)
                .enumerate()
                .for_each(|(y, out_row)| copy_row(y, out_row));
        }
    }

    RgbaImageBuffer {
        width: w,
        height: h,
        rgba,
    }
}

/// Compare basic image attributes and EXIF metadata tags across two images.
pub fn diff_metadata(left: &LoadedImage, right: &LoadedImage) -> Vec<MetadataDiffRow> {
    let mut rows = Vec::new();

    let basics: [(&str, Option<String>, Option<String>); 6] = [
        ("Width", Some(left.width.to_string()), Some(right.width.to_string())),
        (
            "Height",
            Some(left.height.to_string()),
            Some(right.height.to_string()),
        ),
        (
            "Dimensions",
            Some(format!("{} x {}", left.width, left.height)),
            Some(format!("{} x {}", right.width, right.height)),
        ),
        (
            "Color Type",
            Some(left.color_type.clone()),
            Some(right.color_type.clone()),
        ),
        ("Format", left.format.clone(), right.format.clone()),
        (
            "File Size",
            Some(format!("{} B", left.file_size)),
            Some(format!("{} B", right.file_size)),
        ),
    ];

    for (key, lv, rv) in basics {
        let status = metadata_status(lv.as_deref(), rv.as_deref());
        rows.push(MetadataDiffRow {
            key: key.into(),
            category: MetadataCategory::Basic,
            left_value: lv,
            right_value: rv,
            status,
        });
    }

    let mut all_exif_keys: BTreeSet<&str> = BTreeSet::new();
    for k in left.exif.keys() {
        all_exif_keys.insert(k.as_str());
    }
    for k in right.exif.keys() {
        all_exif_keys.insert(k.as_str());
    }

    for key in all_exif_keys {
        let lv = left.exif.get(key).cloned();
        let rv = right.exif.get(key).cloned();
        let status = metadata_status(lv.as_deref(), rv.as_deref());
        rows.push(MetadataDiffRow {
            key: key.to_string(),
            category: MetadataCategory::Exif,
            left_value: lv,
            right_value: rv,
            status,
        });
    }

    rows
}

fn metadata_status(left: Option<&str>, right: Option<&str>) -> DiffKind {
    match (left, right) {
        (Some(a), Some(b)) if a == b => DiffKind::Unchanged,
        (Some(_), Some(_)) => DiffKind::Modified,
        (Some(_), None) => DiffKind::Removed,
        (None, Some(_)) => DiffKind::Added,
        (None, None) => DiffKind::Unchanged,
    }
}

fn heat_ramp_color(max_delta: u8) -> [u8; 4] {
    let t = (max_delta as f32 / 255.0).clamp(0.0, 1.0);
    // Warm amber (small diff) -> coral red (medium) -> deep crimson (large)
    if t < 0.5 {
        let u = t * 2.0;
        let r = lerp_u8(245, 239, u);
        let g = lerp_u8(158, 68, u);
        let b = lerp_u8(11, 68, u);
        [r, g, b, 255]
    } else {
        let u = (t - 0.5) * 2.0;
        let r = lerp_u8(239, 185, u);
        let g = lerp_u8(68, 28, u);
        let b = lerp_u8(68, 28, u);
        [r, g, b, 255]
    }
}

fn lerp_u8(a: u8, b: u8, t: f32) -> u8 {
    (a as f32 + (b as f32 - a as f32) * t)
        .round()
        .clamp(0.0, 255.0) as u8
}

#[inline(always)]
fn pixel_luminance(px: &[u8]) -> f64 {
    let lum = 0.299 * px[0] as f64 + 0.587 * px[1] as f64 + 0.114 * px[2] as f64;
    let a = px[3];
    if a == 255 {
        lum
    } else {
        let af = a as f64 * (1.0 / 255.0);
        lum * af + 128.0 * (1.0 - af)
    }
}

/// Compute single-pass windowed Luminance SSIM (8×8 blocks, constants `C1=(0.01*255)^2`,
/// `C2=(0.03*255)^2`), parallelized across 8-row strips via `rayon`.
fn compute_ssim(left: &LoadedImage, right: &LoadedImage, w: u32, h: u32) -> f64 {
    if w == 0 || h == 0 {
        return 1.0;
    }

    const C1: f64 = 6.5025; // (0.01 * 255)^2
    const C2: f64 = 58.5225; // (0.03 * 255)^2

    let win = 8u32;
    let step_x = w.min(win) as usize;
    let step_y = h.min(win) as usize;
    let cw = w as usize;
    let ch = h as usize;
    let lw = left.width as usize;
    let lh = left.height as usize;
    let rw = right.width as usize;
    let rh = right.height as usize;
    let same_dims = lw == rw && lh == rh && lw == cw && lh == ch;
    let num_y_blocks = ch.div_ceil(step_y);

    let compute_strip = |yb: usize| -> (f64, u64) {
        let y0 = yb * step_y;
        let y1 = (y0 + step_y).min(ch);
        let mut strip_sum = 0.0f64;
        let mut strip_count = 0u64;

        let mut x0 = 0usize;
        while x0 < cw {
            let x1 = (x0 + step_x).min(cw);
            let n = ((x1 - x0) * (y1 - y0)) as f64;

            let mut sum_x = 0.0f64;
            let mut sum_y = 0.0f64;
            let mut sum_x2 = 0.0f64;
            let mut sum_y2 = 0.0f64;
            let mut sum_xy = 0.0f64;

            if same_dims {
                for y in y0..y1 {
                    let row_off = (y * cw + x0) * 4;
                    let row_end = (y * cw + x1) * 4;
                    let l_slice = &left.rgba[row_off..row_end];
                    let r_slice = &right.rgba[row_off..row_end];
                    for (lp, rp) in l_slice
                        .as_chunks::<4>()
                        .0
                        .iter()
                        .zip(r_slice.as_chunks::<4>().0.iter())
                    {
                        let lx = pixel_luminance(lp);
                        let ly = pixel_luminance(rp);
                        sum_x += lx;
                        sum_y += ly;
                        sum_x2 += lx * lx;
                        sum_y2 += ly * ly;
                        sum_xy += lx * ly;
                    }
                }
            } else {
                for y in y0..y1 {
                    let has_l = y < lh;
                    let has_r = y < rh;
                    let l_base = y * lw * 4;
                    let r_base = y * rw * 4;
                    for x in x0..x1 {
                        let lx = if has_l && x < lw {
                            pixel_luminance(&left.rgba[l_base + x * 4..l_base + x * 4 + 4])
                        } else {
                            0.0
                        };
                        let ly = if has_r && x < rw {
                            pixel_luminance(&right.rgba[r_base + x * 4..r_base + x * 4 + 4])
                        } else {
                            0.0
                        };
                        sum_x += lx;
                        sum_y += ly;
                        sum_x2 += lx * lx;
                        sum_y2 += ly * ly;
                        sum_xy += lx * ly;
                    }
                }
            }

            let inv_n = 1.0 / n;
            let mu_x = sum_x * inv_n;
            let mu_y = sum_y * inv_n;
            let var_x = (sum_x2 * inv_n - mu_x * mu_x).max(0.0);
            let var_y = (sum_y2 * inv_n - mu_y * mu_y).max(0.0);
            let cov_xy = if var_x <= 0.0 || var_y <= 0.0 {
                0.0
            } else {
                sum_xy * inv_n - mu_x * mu_y
            };

            let num = (2.0 * mu_x * mu_y + C1) * (2.0 * cov_xy + C2);
            let den = (mu_x * mu_x + mu_y * mu_y + C1) * (var_x + var_y + C2);
            let val = if den > 0.0 { num / den } else { 1.0 };
            strip_sum += val;
            strip_count += 1;

            x0 += step_x;
        }
        (strip_sum, strip_count)
    };

    let (ssim_sum, window_count) = if (w as u64) * (h as u64) >= PARALLEL_PIXEL_THRESHOLD {
        (0..num_y_blocks)
            .into_par_iter()
            .map(compute_strip)
            .reduce(|| (0.0, 0), |a, b| (a.0 + b.0, a.1 + b.1))
    } else {
        (0..num_y_blocks)
            .map(compute_strip)
            .fold((0.0, 0), |a, b| (a.0 + b.0, a.1 + b.1))
    };

    if window_count == 0 {
        1.0
    } else {
        (ssim_sum / window_count as f64).clamp(0.0, 1.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use image::RgbaImage;

    fn make_solid_png_bytes(width: u32, height: u32, color: [u8; 4]) -> Vec<u8> {
        let mut rgba = Vec::with_capacity((width * height * 4) as usize);
        for _ in 0..(width * height) {
            rgba.extend_from_slice(&color);
        }
        LoadedImage::from_rgba(width, height, rgba)
            .unwrap()
            .to_png_bytes()
            .unwrap()
    }

    /// Build a minimal valid little-endian TIFF containing a 2x2 RGB image + `Make` EXIF ASCII tag.
    fn make_tiff_with_exif_make(make: &str) -> Vec<u8> {
        let mut make_bytes = make.as_bytes().to_vec();
        make_bytes.push(0); // NUL terminator required by TIFF ASCII type

        // Layout:
        // 0..8: TIFF header ("II", 42, IFD offset = 8)
        // 8..10: entry count = 9
        // 10..118: 9 * 12 = 108 bytes of IFD entries
        // 118..122: next IFD offset = 0
        // 122..128: BitsPerSample [8, 8, 8] (6 bytes)
        // 128..140: pixel data (2*2*3 = 12 bytes)
        // 140..: Make ASCII string
        let bits_offset: u32 = 122;
        let strip_offset: u32 = 128;
        let make_offset: u32 = 140;

        let mut buf = Vec::new();
        buf.extend_from_slice(b"II");
        buf.extend_from_slice(&42u16.to_le_bytes());
        buf.extend_from_slice(&8u32.to_le_bytes());

        buf.extend_from_slice(&9u16.to_le_bytes());
        let mut push_entry = |tag: u16, typ: u16, count: u32, value_or_off: u32| {
            buf.extend_from_slice(&tag.to_le_bytes());
            buf.extend_from_slice(&typ.to_le_bytes());
            buf.extend_from_slice(&count.to_le_bytes());
            buf.extend_from_slice(&value_or_off.to_le_bytes());
        };
        // Tags MUST be sorted in strictly ascending order per TIFF spec
        push_entry(256, 4, 1, 2); // ImageWidth = 2
        push_entry(257, 4, 1, 2); // ImageLength = 2
        push_entry(258, 3, 3, bits_offset); // BitsPerSample = [8, 8, 8]
        push_entry(259, 3, 1, 1); // Compression = None
        push_entry(262, 3, 1, 2); // PhotometricInterpretation = RGB
        push_entry(271, 2, make_bytes.len() as u32, make_offset); // Make (EXIF!)
        push_entry(273, 4, 1, strip_offset); // StripOffsets
        push_entry(277, 3, 1, 3); // SamplesPerPixel = 3
        push_entry(279, 4, 1, 12); // StripByteCounts = 12
        buf.extend_from_slice(&0u32.to_le_bytes()); // next IFD = 0

        assert_eq!(buf.len(), bits_offset as usize);
        buf.extend_from_slice(&8u16.to_le_bytes());
        buf.extend_from_slice(&8u16.to_le_bytes());
        buf.extend_from_slice(&8u16.to_le_bytes());

        assert_eq!(buf.len(), strip_offset as usize);
        buf.extend_from_slice(&[100, 150, 200, 100, 150, 200, 100, 150, 200, 100, 150, 200]);

        assert_eq!(buf.len(), make_offset as usize);
        buf.extend_from_slice(&make_bytes);
        buf
    }

    #[test]
    fn identical_png_produces_zero_diff_inf_psnr_and_unit_ssim() {
        let png = make_solid_png_bytes(32, 32, [64, 128, 192, 255]);
        let left = LoadedImage::from_bytes(&png, Some("png")).unwrap();
        let right = LoadedImage::from_bytes(&png, Some("png")).unwrap();

        assert_eq!(left.format.as_deref(), Some("PNG"));
        let res = compare_images(&left, &right, &ImageCompareOptions::default());

        assert_eq!(res.metrics.diff_pixels, 0);
        assert_eq!(res.metrics.diff_percentage, 0.0);
        assert!(res.metrics.psnr_db.is_infinite());
        assert!((res.metrics.ssim - 1.0).abs() < 1e-12);
        assert_eq!(res.metrics.diff_bbox, None);
    }

    #[test]
    fn modified_region_heatmap_tolerance_psnr_ssim_and_bbox() {
        let mut left_rgba = vec![0u8; 32 * 32 * 4];
        for px in left_rgba.as_chunks_mut::<4>().0 {
            *px = [100, 100, 100, 255];
        }
        let mut right_rgba = left_rgba.clone();

        // Modify a 4x4 block at (10..14, 12..16) by +10 on R channel
        for y in 12..16u32 {
            for x in 10..14u32 {
                let idx = ((y * 32 + x) * 4) as usize;
                right_rgba[idx] = 110;
            }
        }
        // Plus one strong diff pixel at (20, 20) by +150 on all RGB
        let strong_idx = ((20 * 32 + 20) * 4) as usize;
        right_rgba[strong_idx] = 250;
        right_rgba[strong_idx + 1] = 250;
        right_rgba[strong_idx + 2] = 250;

        let left_png = LoadedImage::from_rgba(32, 32, left_rgba)
            .unwrap()
            .to_png_bytes()
            .unwrap();
        let right_png = LoadedImage::from_rgba(32, 32, right_rgba)
            .unwrap()
            .to_png_bytes()
            .unwrap();
        let left = LoadedImage::from_bytes(&left_png, Some("png")).unwrap();
        let right = LoadedImage::from_bytes(&right_png, Some("png")).unwrap();

        // Tolerance 0 catches all 17 modified pixels
        let strict = compare_images(&left, &right, &ImageCompareOptions::default());
        assert_eq!(strict.metrics.diff_pixels, 17);
        assert_eq!(
            strict.metrics.diff_bbox,
            Some(DiffBoundingBox {
                x: 10,
                y: 12,
                width: 11,  // 10..=20
                height: 9,  // 12..=20
            })
        );
        assert!(strict.metrics.psnr_db.is_finite() && strict.metrics.psnr_db > 10.0);
        assert!(strict.metrics.ssim < 1.0 && strict.metrics.ssim > 0.5);

        // Heatmap highlights (20, 20) strongly red while matching (0, 0) is dimmed gray
        let match_px = strict.heatmap.pixel(0, 0).unwrap();
        assert_eq!(match_px[0], match_px[1]);
        assert!(match_px[0] < 40);
        let diff_px = strict.heatmap.pixel(20, 20).unwrap();
        assert!(diff_px[0] > 180 && diff_px[1] < 80);

        // Tolerance 12 ignores the +10 4x4 block and flags ONLY pixel (20, 20)!
        let tolerant_opts = ImageCompareOptions {
            tolerance: 12,
            tolerance_metric: ToleranceMetric::PerChannel,
            ..Default::default()
        };
        let tolerant = compare_images(&left, &right, &tolerant_opts);
        assert_eq!(tolerant.metrics.diff_pixels, 1);
        assert_eq!(
            tolerant.metrics.diff_bbox,
            Some(DiffBoundingBox {
                x: 20,
                y: 20,
                width: 1,
                height: 1,
            })
        );
    }

    #[test]
    fn onion_skin_and_split_curtain_compositing() {
        let left = LoadedImage::from_rgba(10, 4, [0, 0, 200, 255].repeat(40)).unwrap();
        let right = LoadedImage::from_rgba(10, 4, [200, 100, 0, 255].repeat(40)).unwrap();

        // Onion-skin 50% blend
        let onion = render_onion_skin(&left, &right, 0.5);
        assert_eq!(onion.pixel(5, 2), Some([100, 50, 100, 255]));

        // Split curtain at 0.3 -> columns 0..3 left, 3..10 right
        let curtain = render_split_curtain(&left, &right, 0.3);
        assert_eq!(curtain.pixel(2, 1), Some([0, 0, 200, 255]));
        assert_eq!(curtain.pixel(3, 1), Some([200, 100, 0, 255]));
    }

    #[test]
    fn metadata_and_real_exif_diff() {
        let tiff_a = make_tiff_with_exif_make("LovelyCam v1");
        let tiff_b = make_tiff_with_exif_make("LovelyCam v2");

        let img_a = LoadedImage::from_bytes(&tiff_a, Some("tiff")).unwrap();
        let img_b = LoadedImage::from_bytes(&tiff_b, Some("tiff")).unwrap();

        assert_eq!(img_a.format.as_deref(), Some("TIFF"));
        assert!(
            img_a.exif.get("Make").is_some_and(|v| v.contains("LovelyCam v1")),
            "expected EXIF Make tag in img_a, got {:?}",
            img_a.exif
        );

        let res = compare_images(&img_a, &img_b, &ImageCompareOptions::default());
        let make_diff = res
            .metadata_diffs
            .iter()
            .find(|r| r.key == "Make" && r.category == MetadataCategory::Exif)
            .unwrap();
        assert_eq!(make_diff.status, DiffKind::Modified);

        let dim_diff = res
            .metadata_diffs
            .iter()
            .find(|r| r.key == "Dimensions" && r.category == MetadataCategory::Basic)
            .unwrap();
        assert_eq!(dim_diff.status, DiffKind::Unchanged);
    }

    #[test]
    fn euclidean_tolerance_mismatched_dimensions_and_multi_format_decode() {
        // Test PerChannel vs Euclidean distance on delta (8, 8, 8, 0):
        // max channel = 8 (<= 10), Euclidean = sqrt(192) ~= 13.86 (> 10).
        let left = LoadedImage::from_rgba(4, 4, [100, 100, 100, 255].repeat(16)).unwrap();
        let right = LoadedImage::from_rgba(4, 4, [108, 108, 108, 255].repeat(16)).unwrap();

        let per_ch = compare_images(
            &left,
            &right,
            &ImageCompareOptions {
                tolerance: 10,
                tolerance_metric: ToleranceMetric::PerChannel,
                ..Default::default()
            },
        );
        assert_eq!(per_ch.metrics.diff_pixels, 0);

        let euclid = compare_images(
            &left,
            &right,
            &ImageCompareOptions {
                tolerance: 10,
                tolerance_metric: ToleranceMetric::Euclidean,
                ..Default::default()
            },
        );
        assert_eq!(euclid.metrics.diff_pixels, 16);

        // Mismatched dimensions (4x4 vs 6x2) do not panic and report dimension diffs
        let wide = LoadedImage::from_rgba(6, 2, [100, 100, 100, 255].repeat(12)).unwrap();
        let mismatched = compare_images(&left, &wide, &ImageCompareOptions::default());
        assert!(!mismatched.metrics.same_dimensions);
        assert_eq!(mismatched.metrics.canvas_width, 6);
        assert_eq!(mismatched.metrics.canvas_height, 4);
        assert_eq!(mismatched.heatmap.width, 6);
        assert_eq!(mismatched.heatmap.height, 4);
        assert!(mismatched.metrics.diff_pixels > 0);
        assert!(matches!(
            mismatched.metadata_report_section(),
            ReportSection::KeyValueDiff { .. }
        ));

        // Verify decoding multiple supported formats (PNG, JPEG, BMP, GIF, ICO, WebP)
        let img = RgbaImage::from_pixel(8, 8, image::Rgba([20, 140, 220, 255]));
        for (fmt, expected_label) in [
            (ImageFormat::Png, "PNG"),
            (ImageFormat::Jpeg, "JPEG"),
            (ImageFormat::Bmp, "BMP"),
            (ImageFormat::Gif, "GIF"),
            (ImageFormat::Ico, "ICO"),
            (ImageFormat::WebP, "WebP"),
        ] {
            let mut cursor = Cursor::new(Vec::new());
            if fmt == ImageFormat::Jpeg {
                image::DynamicImage::ImageRgba8(img.clone())
                    .to_rgb8()
                    .write_to(&mut cursor, fmt)
                    .unwrap();
            } else {
                img.write_to(&mut cursor, fmt).unwrap();
            }
            let decoded = LoadedImage::from_bytes(cursor.get_ref(), None).unwrap();
            assert_eq!(decoded.format.as_deref(), Some(expected_label));
            assert_eq!((decoded.width, decoded.height), (8, 8));
        }

        // Corrupt image bytes fail cleanly
        assert!(LoadedImage::from_bytes(b"not an image", None).is_err());
    }

    #[test]
    fn parallel_ssim_diff_onion_curtain_parity_with_scalar_reference() {
        // 200x180 = 36,000 pixels (> PARALLEL_PIXEL_THRESHOLD = 16,384) to exercise rayon paths.
        let (w, h) = (200u32, 180u32);
        let mut left_rgba = vec![0u8; (w * h * 4) as usize];
        let mut right_rgba = vec![0u8; (w * h * 4) as usize];

        for y in 0..h {
            for x in 0..w {
                let idx = ((y * w + x) * 4) as usize;
                let r = ((x * 3 + y * 5) % 256) as u8;
                let g = ((x * 7 + y * 2) % 256) as u8;
                let b = ((x + y * 11) % 256) as u8;
                let a = if (x + y) % 13 == 0 { 180 } else { 255 };
                left_rgba[idx..idx + 4].copy_from_slice(&[r, g, b, a]);

                // Modify a subset of pixels with varied deltas & occasional alpha change
                let mut rr = r;
                let mut rg = g;
                let mut rb = b;
                let mut ra = a;
                if (40..120).contains(&x) && (30..90).contains(&y) {
                    rr = r.wrapping_add(((x + y) % 25) as u8);
                    rg = g.wrapping_sub(((x * 2) % 15) as u8);
                    if x == 80 && y == 60 {
                        ra = 200;
                        rb = b.wrapping_add(90);
                    }
                }
                right_rgba[idx..idx + 4].copy_from_slice(&[rr, rg, rb, ra]);
            }
        }

        let left = LoadedImage::from_rgba(w, h, left_rgba).unwrap();
        let right = LoadedImage::from_rgba(w, h, right_rgba).unwrap();

        // Scalar reference for metrics + heatmap + SSIM
        let opts_euclid = ImageCompareOptions {
            tolerance: 12,
            tolerance_metric: ToleranceMetric::Euclidean,
            heatmap_background_dim: 0.28,
        };
        let res = compare_images(&left, &right, &opts_euclid);

        let mut ref_diff = 0u64;
        let mut ref_max_delta = 0u8;
        let mut ref_sq_rgba = 0f64;
        let mut ref_abs_rgba = 0f64;
        let mut ref_min_x = u32::MAX;
        let mut ref_min_y = u32::MAX;
        let mut ref_max_x = 0u32;
        let mut ref_max_y = 0u32;

        for y in 0..h {
            for x in 0..w {
                let l = left.pixel(x, y).unwrap();
                let r = right.pixel(x, y).unwrap();
                let dr = l[0].abs_diff(r[0]);
                let dg = l[1].abs_diff(r[1]);
                let db = l[2].abs_diff(r[2]);
                let da = l[3].abs_diff(r[3]);
                let max_c = dr.max(dg).max(db).max(da);
                ref_max_delta = ref_max_delta.max(max_c);
                let sq = (dr as f64).powi(2)
                    + (dg as f64).powi(2)
                    + (db as f64).powi(2)
                    + (da as f64).powi(2);
                ref_sq_rgba += sq;
                ref_abs_rgba += (dr as f64) + (dg as f64) + (db as f64) + (da as f64);

                let expected_px = if sq.sqrt() > 12.0 {
                    ref_diff += 1;
                    ref_min_x = ref_min_x.min(x);
                    ref_min_y = ref_min_y.min(y);
                    ref_max_x = ref_max_x.max(x);
                    ref_max_y = ref_max_y.max(y);
                    heat_ramp_color(max_c)
                } else {
                    let g = ((0.299 * l[0] as f32 + 0.587 * l[1] as f32 + 0.114 * l[2] as f32)
                        * 0.28)
                        .round()
                        .clamp(0.0, 255.0) as u8;
                    [g, g, g, 255]
                };
                assert_eq!(res.heatmap.pixel(x, y).unwrap(), expected_px);
            }
        }

        let total = (w as u64) * (h as u64);
        let ref_mse = ref_sq_rgba / (total as f64 * 4.0);
        let ref_mae = ref_abs_rgba / (total as f64 * 4.0);
        let ref_psnr = 10.0 * ((255.0 * 255.0) / ref_mse).log10();

        assert_eq!(res.metrics.diff_pixels, ref_diff);
        assert_eq!(res.metrics.max_channel_delta, ref_max_delta);
        assert!((res.metrics.mse - ref_mse).abs() < 1e-10);
        assert!((res.metrics.mean_abs_error - ref_mae).abs() < 1e-10);
        assert!((res.metrics.psnr_db - ref_psnr).abs() < 1e-10);
        assert_eq!(
            res.metrics.diff_bbox,
            Some(DiffBoundingBox {
                x: ref_min_x,
                y: ref_min_y,
                width: ref_max_x - ref_min_x + 1,
                height: ref_max_y - ref_min_y + 1,
            })
        );

        // Two-pass scalar reference SSIM check
        const C1: f64 = 6.5025;
        const C2: f64 = 58.5225;
        let lum = |img: &LoadedImage, x: u32, y: u32| -> f64 {
            let [r, g, b, a] = img.pixel(x, y).unwrap();
            let af = a as f64 / 255.0;
            let rf = r as f64 * af + 128.0 * (1.0 - af);
            let gf = g as f64 * af + 128.0 * (1.0 - af);
            let bf = b as f64 * af + 128.0 * (1.0 - af);
            0.299 * rf + 0.587 * gf + 0.114 * bf
        };
        let mut ssim_sum = 0.0;
        let mut wins = 0u64;
        for y0 in (0..h).step_by(8) {
            let y1 = (y0 + 8).min(h);
            for x0 in (0..w).step_by(8) {
                let x1 = (x0 + 8).min(w);
                let n = ((x1 - x0) * (y1 - y0)) as f64;
                let (mut sx, mut sy) = (0.0, 0.0);
                for y in y0..y1 {
                    for x in x0..x1 {
                        sx += lum(&left, x, y);
                        sy += lum(&right, x, y);
                    }
                }
                let (mx, my) = (sx / n, sy / n);
                let (mut vx, mut vy, mut cov) = (0.0, 0.0, 0.0);
                for y in y0..y1 {
                    for x in x0..x1 {
                        let dx = lum(&left, x, y) - mx;
                        let dy = lum(&right, x, y) - my;
                        vx += dx * dx;
                        vy += dy * dy;
                        cov += dx * dy;
                    }
                }
                vx /= n;
                vy /= n;
                cov /= n;
                ssim_sum += ((2.0 * mx * my + C1) * (2.0 * cov + C2))
                    / ((mx * mx + my * my + C1) * (vx + vy + C2));
                wins += 1;
            }
        }
        let ref_ssim = (ssim_sum / wins as f64).clamp(0.0, 1.0);
        assert!(
            (res.metrics.ssim - ref_ssim).abs() < 1e-10,
            "single-pass SSIM {} vs scalar ref {}",
            res.metrics.ssim,
            ref_ssim
        );

        // Onion-skin integer blend parity (parallel path)
        for opacity in [0.0f32, 0.25, 0.5, 0.73, 1.0] {
            let onion = render_onion_skin(&left, &right, opacity);
            let inv = 1.0 - opacity;
            for &(x, y) in &[(0, 0), (50, 45), (80, 60), (199, 179)] {
                let l = left.pixel(x, y).unwrap();
                let r = right.pixel(x, y).unwrap();
                let got = onion.pixel(x, y).unwrap();
                for c in 0..4 {
                    let expected = (l[c] as f32 * inv + r[c] as f32 * opacity)
                        .round()
                        .clamp(0.0, 255.0) as u8;
                    assert!(
                        got[c].abs_diff(expected) <= 1,
                        "onion ({x},{y}) c={c} op={opacity}: got {} expected {}",
                        got[c],
                        expected
                    );
                }
            }
        }

        // Split curtain row-memcpy parity (parallel path)
        let curtain = render_split_curtain(&left, &right, 0.37);
        let split_x = ((w as f32) * 0.37).round() as u32;
        assert_eq!(curtain.pixel(split_x - 1, 60), left.pixel(split_x - 1, 60));
        assert_eq!(curtain.pixel(split_x, 60), right.pixel(split_x, 60));

        // Zero-copy PNG encode roundtrip parity on both LoadedImage & RgbaImageBuffer
        let png_bytes = left.to_png_bytes().unwrap();
        let decoded = LoadedImage::from_bytes(&png_bytes, Some("png")).unwrap();
        assert_eq!((decoded.width, decoded.height), (w, h));
        assert_eq!(decoded.rgba, left.rgba);

        let heat_png = res.heatmap.to_png_bytes().unwrap();
        let heat_dec = LoadedImage::from_bytes(&heat_png, Some("png")).unwrap();
        assert_eq!(heat_dec.rgba, res.heatmap.rgba);
    }
}
