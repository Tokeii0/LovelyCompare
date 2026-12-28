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

use image::{ImageFormat, ImageReader, RgbaImage};
use lc_core::{DiffKind, ReportSection};
use serde::{Deserialize, Serialize};

use crate::error::{DataError, DataResult};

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

    /// Encode this RGBA buffer as PNG bytes.
    pub fn to_png_bytes(&self) -> DataResult<Vec<u8>> {
        let img = RgbaImage::from_raw(self.width, self.height, self.rgba.clone()).ok_or_else(
            || {
                DataError::InvalidImageBuffer(format!(
                    "RGBA length {} does not match {}x{}x4",
                    self.rgba.len(),
                    self.width,
                    self.height
                ))
            },
        )?;
        let mut cursor = Cursor::new(Vec::new());
        img.write_to(&mut cursor, ImageFormat::Png)?;
        Ok(cursor.into_inner())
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
        let rgba_img = dyn_img.to_rgba8();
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

    /// Encode this image to PNG bytes.
    pub fn to_png_bytes(&self) -> DataResult<Vec<u8>> {
        RgbaImageBuffer {
            width: self.width,
            height: self.height,
            rgba: self.rgba.clone(),
        }
        .to_png_bytes()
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
    let mut diff_pixels: u64 = 0;
    let mut max_channel_delta: u8 = 0;

    let mut sum_sq_rgb: f64 = 0.0;
    let mut sum_sq_rgba: f64 = 0.0;
    let mut sum_abs_rgba: f64 = 0.0;
    let mut alpha_differs = false;

    let mut min_x = u32::MAX;
    let mut min_y = u32::MAX;
    let mut max_x = 0u32;
    let mut max_y = 0u32;

    let dim = options.heatmap_background_dim.clamp(0.0, 1.0);
    let tol = options.tolerance as f64;

    for y in 0..canvas_h {
        for x in 0..canvas_w {
            let out_idx = ((y as usize) * (canvas_w as usize) + (x as usize)) * 4;
            let lp = left.pixel(x, y);
            let rp = right.pixel(x, y);

            match (lp, rp) {
                (Some(l), Some(r)) => {
                    let dr = (l[0] as i32 - r[0] as i32).unsigned_abs() as u8;
                    let dg = (l[1] as i32 - r[1] as i32).unsigned_abs() as u8;
                    let db = (l[2] as i32 - r[2] as i32).unsigned_abs() as u8;
                    let da = (l[3] as i32 - r[3] as i32).unsigned_abs() as u8;

                    if da > 0 {
                        alpha_differs = true;
                    }

                    let max_c = dr.max(dg).max(db).max(da);
                    if max_c > max_channel_delta {
                        max_channel_delta = max_c;
                    }

                    let dr_f = dr as f64;
                    let dg_f = dg as f64;
                    let db_f = db as f64;
                    let da_f = da as f64;

                    let sq_rgb = dr_f * dr_f + dg_f * dg_f + db_f * db_f;
                    sum_sq_rgb += sq_rgb;
                    sum_sq_rgba += sq_rgb + da_f * da_f;
                    sum_abs_rgba += dr_f + dg_f + db_f + da_f;

                    let is_diff = match options.tolerance_metric {
                        ToleranceMetric::PerChannel => max_c > options.tolerance,
                        ToleranceMetric::Euclidean => (sq_rgb + da_f * da_f).sqrt() > tol,
                    };

                    if is_diff {
                        diff_pixels += 1;
                        min_x = min_x.min(x);
                        min_y = min_y.min(y);
                        max_x = max_x.max(x);
                        max_y = max_y.max(y);

                        let heat = heat_ramp_color(max_c);
                        heatmap_rgba[out_idx..out_idx + 4].copy_from_slice(&heat);
                    } else {
                        let lum = (0.299 * l[0] as f32 + 0.587 * l[1] as f32 + 0.114 * l[2] as f32)
                            * dim;
                        let g = lum.round().clamp(0.0, 255.0) as u8;
                        heatmap_rgba[out_idx..out_idx + 4].copy_from_slice(&[g, g, g, 255]);
                    }
                }
                (Some(l), None) => {
                    // Left-only out-of-bounds region
                    diff_pixels += 1;
                    alpha_differs = true;
                    max_channel_delta = 255;
                    min_x = min_x.min(x);
                    min_y = min_y.min(y);
                    max_x = max_x.max(x);
                    max_y = max_y.max(y);

                    let sq = (l[0] as f64).powi(2)
                        + (l[1] as f64).powi(2)
                        + (l[2] as f64).powi(2);
                    sum_sq_rgb += sq;
                    sum_sq_rgba += sq + (l[3] as f64).powi(2);
                    sum_abs_rgba += (l[0] as f64) + (l[1] as f64) + (l[2] as f64) + (l[3] as f64);

                    // Distinct amber tint for Left-only overflow
                    heatmap_rgba[out_idx..out_idx + 4].copy_from_slice(&[217, 119, 6, 255]);
                }
                (None, Some(r)) => {
                    // Right-only out-of-bounds region
                    diff_pixels += 1;
                    alpha_differs = true;
                    max_channel_delta = 255;
                    min_x = min_x.min(x);
                    min_y = min_y.min(y);
                    max_x = max_x.max(x);
                    max_y = max_y.max(y);

                    let sq = (r[0] as f64).powi(2)
                        + (r[1] as f64).powi(2)
                        + (r[2] as f64).powi(2);
                    sum_sq_rgb += sq;
                    sum_sq_rgba += sq + (r[3] as f64).powi(2);
                    sum_abs_rgba += (r[0] as f64) + (r[1] as f64) + (r[2] as f64) + (r[3] as f64);

                    // Distinct steel-cyan tint for Right-only overflow
                    heatmap_rgba[out_idx..out_idx + 4].copy_from_slice(&[14, 165, 233, 255]);
                }
                (None, None) => {
                    heatmap_rgba[out_idx..out_idx + 4].copy_from_slice(&[24, 24, 27, 255]);
                }
            }
        }
    }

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
            x: min_x,
            y: min_y,
            width: max_x - min_x + 1,
            height: max_y - min_y + 1,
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

/// Render an Onion-Skin alpha-blended overlay between `left` (`opacity = 0.0`)
/// and `right` (`opacity = 1.0`).
pub fn render_onion_skin(left: &LoadedImage, right: &LoadedImage, opacity: f32) -> RgbaImageBuffer {
    let w = left.width.max(right.width);
    let h = left.height.max(right.height);
    let alpha = opacity.clamp(0.0, 1.0);
    let inv = 1.0 - alpha;

    let mut rgba = vec![0u8; (w as usize) * (h as usize) * 4];
    for y in 0..h {
        for x in 0..w {
            let idx = ((y as usize) * (w as usize) + (x as usize)) * 4;
            let l = left.pixel(x, y).unwrap_or([0, 0, 0, 0]);
            let r = right.pixel(x, y).unwrap_or([0, 0, 0, 0]);
            for c in 0..4 {
                rgba[idx + c] = (l[c] as f32 * inv + r[c] as f32 * alpha)
                    .round()
                    .clamp(0.0, 255.0) as u8;
            }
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
    let split_x = ((w as f32) * split_ratio.clamp(0.0, 1.0)).round() as u32;

    let mut rgba = vec![0u8; (w as usize) * (h as usize) * 4];
    for y in 0..h {
        for x in 0..w {
            let idx = ((y as usize) * (w as usize) + (x as usize)) * 4;
            let px = if x < split_x {
                left.pixel(x, y).unwrap_or([0, 0, 0, 0])
            } else {
                right.pixel(x, y).unwrap_or([0, 0, 0, 0])
            };
            rgba[idx..idx + 4].copy_from_slice(&px);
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

/// Compute windowed Luminance SSIM (8×8 blocks, constants `C1=(0.01*255)^2`, `C2=(0.03*255)^2`).
fn compute_ssim(left: &LoadedImage, right: &LoadedImage, w: u32, h: u32) -> f64 {
    if w == 0 || h == 0 {
        return 1.0;
    }

    const C1: f64 = 6.5025; // (0.01 * 255)^2
    const C2: f64 = 58.5225; // (0.03 * 255)^2

    let lum_at = |img: &LoadedImage, x: u32, y: u32| -> f64 {
        match img.pixel(x, y) {
            Some([r, g, b, a]) => {
                // Composite onto mid-gray when alpha < 255 so alpha changes affect luminance
                let af = a as f64 / 255.0;
                let rf = r as f64 * af + 128.0 * (1.0 - af);
                let gf = g as f64 * af + 128.0 * (1.0 - af);
                let bf = b as f64 * af + 128.0 * (1.0 - af);
                0.299 * rf + 0.587 * gf + 0.114 * bf
            }
            None => 0.0,
        }
    };

    let win = 8u32;
    let step_x = w.min(win);
    let step_y = h.min(win);

    let mut ssim_sum = 0.0f64;
    let mut window_count = 0u64;

    let mut y0 = 0u32;
    while y0 < h {
        let y1 = (y0 + step_y).min(h);
        let mut x0 = 0u32;
        while x0 < w {
            let x1 = (x0 + step_x).min(w);
            let n = ((x1 - x0) as f64) * ((y1 - y0) as f64);

            let mut sum_x = 0.0;
            let mut sum_y = 0.0;
            for y in y0..y1 {
                for x in x0..x1 {
                    sum_x += lum_at(left, x, y);
                    sum_y += lum_at(right, x, y);
                }
            }
            let mu_x = sum_x / n;
            let mu_y = sum_y / n;

            let mut var_x = 0.0;
            let mut var_y = 0.0;
            let mut cov_xy = 0.0;
            for y in y0..y1 {
                for x in x0..x1 {
                    let dx = lum_at(left, x, y) - mu_x;
                    let dy = lum_at(right, x, y) - mu_y;
                    var_x += dx * dx;
                    var_y += dy * dy;
                    cov_xy += dx * dy;
                }
            }
            var_x /= n;
            var_y /= n;
            cov_xy /= n;

            let num = (2.0 * mu_x * mu_y + C1) * (2.0 * cov_xy + C2);
            let den = (mu_x * mu_x + mu_y * mu_y + C1) * (var_x + var_y + C2);
            let val = if den > 0.0 { num / den } else { 1.0 };
            ssim_sum += val;
            window_count += 1;

            x0 += step_x;
        }
        y0 += step_y;
    }

    if window_count == 0 {
        1.0
    } else {
        (ssim_sum / window_count as f64).clamp(0.0, 1.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
        for px in left_rgba.chunks_exact_mut(4) {
            px.copy_from_slice(&[100, 100, 100, 255]);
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
}
