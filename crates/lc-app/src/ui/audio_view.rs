//! Flagship Audio Waveform, STFT Spectrogram Difference Heatmap & Forensic Metadata View
//! (`AudioView`) built on GPUI Kit 1.1.
//!
//! Powered directly by `lc-media` (100% pure Rust via `symphonia` + `rustfft`):
//! - Dual audio path bars (`InputState`, Enter-to-load) with native `file_picker::pick_file_async`
//!   Browse buttons (`.wav`, `.mp3`, `.flac`, `.ogg`, `.m4a`), Swap Left<->Right, background
//!   executor decoding/analysis (`compare_audio_files`), and built-in WAV Demo (`build_demo_wav_pair`,
//!   auto-loaded deferred via `cx.spawn(...)` when opened empty).
//! - Self-contained report exports (`HTML` / `MD` / `JSON`) via native Save-As dialogs.
//! - Top 5 KPI cards (Spectral Similarity %, Waveform Correlation, RMS Delta dB, Peak Delta dB,
//!   Duration Delta s) plus SHA-256 & BLAKE3 chain-of-custody digests.
//! - **Signature Visual #1**: Synchronized Dual-Track Waveform `gpui::canvas` painting Left & Right
//!   512-bin peak envelopes + shaded divergence bands over every `diff_segments` `[start_sec..end_sec]`
//!   (with Overlay / Split-Track mode toggle).
//! - **Signature Visual #2**: Native GPUI `RenderImage` STFT Spectrogram Difference Heatmap
//!   (direct BGRA `RenderImage` constructed on background executor, zero PNG encode/decode roundtrip)
//!   with toggle pills (`Diff Heatmap` / `Left Spectrogram` / `Right Spectrogram`).
//! - Bottom split: Divergence Segments table (click-to-highlight & Line Detail Strip sync) +
//!   Technical Audio Properties & ID3/Vorbis/FLAC/RIFF Tag Diff table.

use std::fmt::Write as _;
use std::path::PathBuf;
use std::sync::Arc;

use gpui_kit::assets::IconName;
use gpui_kit::component::button::{Button, ButtonVariants as _};
use gpui_kit::component::input::{Input, InputEvent, InputState};
use gpui_kit::component::{Disableable as _, Sizable as _, h_flex, v_flex};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use lc_core::{DiffKind, Locale, SessionProfile, VfsUri};
use lc_media::{
    AudioCompareReport, AudioDiffKind, AudioDiffSegment, AudioTagDiffRow, build_demo_wav_pair,
    compare_audio_bytes, compare_audio_files, export_audio_html, export_audio_json,
    export_audio_markdown, render_spectrogram_rgba,
};
use uuid::Uuid;

use crate::state::FocusedLineDetail;
use crate::theme::DiffThemeColors;
use crate::ui::file_picker::{FileFilter, pick_file_async, save_file_async};
use crate::ui::view_bridge::{
    ViewEvent, ViewRuntimeContext, rgba_to_render_image_direct, rgba_vec_to_render_image_direct,
};
use crate::ui::{
    LcButtonExt as _, SideDiffStatus, hairline_h, hairline_v, icon_14, icon_16,
    side_diff_badge_compact, status_dot,
};

const AUDIO_PICK_FILTERS: &[FileFilter] = &[
    FileFilter::new("Audio Files", &["wav", "mp3", "flac", "ogg", "m4a"]),
    FileFilter::new("WAV Audio (.wav)", &["wav"]),
    FileFilter::new("Lossless FLAC (.flac)", &["flac"]),
    FileFilter::new("MP3 Audio (.mp3)", &["mp3"]),
    FileFilter::new("OGG Audio (.ogg)", &["ogg"]),
];

const HTML_SAVE_FILTERS: &[FileFilter] = &[FileFilter::new("HTML Report", &["html"])];
const MD_SAVE_FILTERS: &[FileFilter] = &[FileFilter::new("Markdown Report", &["md"])];
const JSON_SAVE_FILTERS: &[FileFilter] = &[FileFilter::new("JSON Report", &["json"])];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SpectrogramDisplayMode {
    DiffHeatmap,
    LeftSpectrogram,
    RightSpectrogram,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WaveformDisplayMode {
    Overlay,
    SplitTracks,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AudioExportFormat {
    Html,
    Markdown,
    Json,
}

struct CachedWaveformData {
    left_bins: Arc<[(f32, f32)]>,
    right_bins: Arc<[(f32, f32)]>,
    left_rms: Arc<[f32]>,
    right_rms: Arc<[f32]>,
    duration_secs: f64,
    diff_bands: Arc<[(f64, f64, AudioDiffKind)]>,
}

struct LoadedAudioPayload {
    report: AudioCompareReport,
    waveform_cache: CachedWaveformData,
    diff_heatmap_render: Option<Arc<RenderImage>>,
    left_spec_render: Option<Arc<RenderImage>>,
    right_spec_render: Option<Arc<RenderImage>>,
    is_demo: bool,
    demo_swapped: bool,
}

/// GPUI view entity for audio waveform, STFT spectrogram difference heatmap, loudness,
/// and metadata tag comparison.
pub struct AudioView {
    pub tab_id: Uuid,
    pub profile: SessionProfile,
    pub rt: ViewRuntimeContext,

    left_path_input: Entity<InputState>,
    right_path_input: Entity<InputState>,

    spectrogram_mode: SpectrogramDisplayMode,
    waveform_mode: WaveformDisplayMode,
    selected_segment_idx: Option<usize>,

    is_loading: bool,
    load_generation: u64,
    last_error: Option<String>,
    is_demo_active: bool,
    demo_swapped: bool,

    report: Option<AudioCompareReport>,
    waveform_cache: Option<CachedWaveformData>,
    diff_heatmap_render: Option<Arc<RenderImage>>,
    left_spec_render: Option<Arc<RenderImage>>,
    right_spec_render: Option<Arc<RenderImage>>,

    _subscriptions: Vec<Subscription>,
}

impl EventEmitter<ViewEvent> for AudioView {}

impl AudioView {
    /// Backing audio analysis engine crate linked for this view.
    pub const ENGINE_CRATE: &'static str = lc_media::CRATE_NAME;

    pub fn new(
        tab_id: Uuid,
        profile: SessionProfile,
        rt: ViewRuntimeContext,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let initial_left = profile
            .left
            .as_ref()
            .map(uri_to_display_path)
            .unwrap_or_default();
        let initial_right = profile
            .right
            .as_ref()
            .map(uri_to_display_path)
            .unwrap_or_default();

        let i18n = rt.i18n();
        let left_ph = i18n.pick(
            "左侧音频路径 (.wav / .mp3 / .flac / .ogg / .m4a)...",
            "Left audio path (.wav / .mp3 / .flac / .ogg / .m4a)...",
        );
        let right_ph = i18n.pick(
            "右侧音频路径 (.wav / .mp3 / .flac / .ogg / .m4a)...",
            "Right audio path (.wav / .mp3 / .flac / .ogg / .m4a)...",
        );

        let left_path_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder(left_ph)
                .default_value(initial_left)
        });
        let right_path_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder(right_ph)
                .default_value(initial_right)
        });

        let sub_left = cx.subscribe_in(
            &left_path_input,
            window,
            |this, _, ev: &InputEvent, _window, cx| {
                if matches!(ev, InputEvent::PressEnter { .. }) {
                    this.load_from_inputs(cx);
                }
            },
        );
        let sub_right = cx.subscribe_in(
            &right_path_input,
            window,
            |this, _, ev: &InputEvent, _window, cx| {
                if matches!(ev, InputEvent::PressEnter { .. }) {
                    this.load_from_inputs(cx);
                }
            },
        );

        let has_both_profile_paths = profile.left.is_some() && profile.right.is_some();

        let view = Self {
            tab_id,
            profile,
            rt,
            left_path_input,
            right_path_input,
            spectrogram_mode: SpectrogramDisplayMode::DiffHeatmap,
            waveform_mode: WaveformDisplayMode::Overlay,
            selected_segment_idx: None,
            is_loading: false,
            load_generation: 0,
            last_error: None,
            is_demo_active: false,
            demo_swapped: false,
            report: None,
            waveform_cache: None,
            diff_heatmap_render: None,
            left_spec_render: None,
            right_spec_render: None,
            _subscriptions: vec![sub_left, sub_right],
        };

        // Defer initial demo/file analysis until after LovelyCompareShell subscribes to ViewEvent.
        cx.spawn(async move |this, cx| {
            let _ = this.update(cx, |view, cx| {
                if has_both_profile_paths {
                    view.load_from_inputs(cx);
                } else {
                    view.load_demo_pair(false, cx);
                }
            });
        })
        .detach();

        view
    }

    pub fn sync_runtime(&mut self, rt: ViewRuntimeContext, cx: &mut Context<Self>) {
        let locale_changed = self.rt.locale != rt.locale;
        self.rt = rt;
        if locale_changed && self.report.is_some() {
            self.emit_status_and_ai(cx);
        }
        cx.notify();
    }

    /// Update either the Left (`is_right = false`) or Right (`is_right = true`) audio path in
    /// place and reload/re-compare when both real sides are populated.
    pub fn set_side_path(
        &mut self,
        is_right: bool,
        path: PathBuf,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let display = path.to_string_lossy().into_owned();
        let opposite_raw = if is_right {
            self.profile.right = Some(VfsUri::from_local_path(&path));
            self.right_path_input
                .update(cx, |s, cx| s.set_value(display, window, cx));
            self.left_path_input.read(cx).value().to_string()
        } else {
            self.profile.left = Some(VfsUri::from_local_path(&path));
            self.left_path_input
                .update(cx, |s, cx| s.set_value(display, window, cx));
            self.right_path_input.read(cx).value().to_string()
        };
        self.is_demo_active = false;
        let (clear_opposite, ready) = crate::state::plan_side_path_update(&opposite_raw);
        if clear_opposite {
            if is_right {
                self.left_path_input
                    .update(cx, |s, cx| s.set_value("", window, cx));
                self.profile.left = None;
            } else {
                self.right_path_input
                    .update(cx, |s, cx| s.set_value("", window, cx));
                self.profile.right = None;
            }
        }
        if ready {
            self.load_from_inputs(cx);
        } else {
            cx.notify();
        }
    }

    /// Replace both Left and Right audio paths in place and reload once.
    pub fn set_both_paths(
        &mut self,
        left: PathBuf,
        right: PathBuf,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let l_display = left.to_string_lossy().into_owned();
        let r_display = right.to_string_lossy().into_owned();
        self.profile.left = Some(VfsUri::from_local_path(&left));
        self.profile.right = Some(VfsUri::from_local_path(&right));
        self.left_path_input
            .update(cx, |s, cx| s.set_value(l_display, window, cx));
        self.right_path_input
            .update(cx, |s, cx| s.set_value(r_display, window, cx));
        self.is_demo_active = false;
        self.load_from_inputs(cx);
    }

    // ========================================================================
    // Loading, Browse, Swap, Demo & Report Export
    // ========================================================================

    fn browse_side(&mut self, is_left: bool, window: &Window, cx: &mut Context<Self>) {
        let i18n = self.rt.i18n();
        let title = if is_left {
            i18n.pick(
                "选择左侧音频文件 (WAV / MP3 / FLAC / OGG / M4A)",
                "Select Left Audio File (WAV / MP3 / FLAC / OGG / M4A)",
            )
        } else {
            i18n.pick(
                "选择右侧音频文件 (WAV / MP3 / FLAC / OGG / M4A)",
                "Select Right Audio File (WAV / MP3 / FLAC / OGG / M4A)",
            )
        };

        pick_file_async(title, AUDIO_PICK_FILTERS, window, cx, move |this, path, window, cx| {
            let display = path.to_string_lossy().into_owned();
            if is_left {
                this.left_path_input
                    .update(cx, |s, cx| s.set_value(display, window, cx));
                this.profile.left = Some(VfsUri::from_local_path(&path));
            } else {
                this.right_path_input
                    .update(cx, |s, cx| s.set_value(display, window, cx));
                this.profile.right = Some(VfsUri::from_local_path(&path));
            }
            this.is_demo_active = false;

            let l_val = this.left_path_input.read(cx).value().trim().to_string();
            let r_val = this.right_path_input.read(cx).value().trim().to_string();
            if !l_val.is_empty()
                && !r_val.is_empty()
                && !l_val.ends_with("(demo)")
                && !r_val.ends_with("(demo)")
            {
                this.load_from_inputs(cx);
            } else {
                cx.notify();
            }
        });
    }

    fn swap_sides(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.is_demo_active {
            let next_swapped = !self.demo_swapped;
            let (l_label, r_label) = if next_swapped {
                ("demo_edited_cut.wav (demo)", "demo_reference_master.wav (demo)")
            } else {
                ("demo_reference_master.wav (demo)", "demo_edited_cut.wav (demo)")
            };
            self.left_path_input
                .update(cx, |s, cx| s.set_value(l_label, window, cx));
            self.right_path_input
                .update(cx, |s, cx| s.set_value(r_label, window, cx));
            self.load_demo_pair(next_swapped, cx);
            return;
        }

        let l = self.left_path_input.read(cx).value().to_string();
        let r = self.right_path_input.read(cx).value().to_string();
        self.left_path_input
            .update(cx, |s, cx| s.set_value(r, window, cx));
        self.right_path_input
            .update(cx, |s, cx| s.set_value(l, window, cx));
        std::mem::swap(&mut self.profile.left, &mut self.profile.right);
        self.load_from_inputs(cx);
    }

    fn load_from_inputs(&mut self, cx: &mut Context<Self>) {
        let i18n = self.rt.i18n();
        let left_raw = self.left_path_input.read(cx).value().trim().to_string();
        let right_raw = self.right_path_input.read(cx).value().trim().to_string();

        if left_raw.ends_with("(demo)") || right_raw.ends_with("(demo)") {
            self.load_demo_pair(self.demo_swapped, cx);
            return;
        }

        if left_raw.is_empty() || right_raw.is_empty() {
            let msg = i18n
                .pick(
                    "请输入或浏览选择左右两侧音频文件，或点击内置示例按钮",
                    "Select both left and right audio files, or load the built-in demo",
                )
                .to_string();
            self.last_error = Some(msg.clone());
            cx.emit(ViewEvent::Toast {
                is_error: true,
                message: msg,
            });
            cx.notify();
            return;
        }

        let left_path = parse_local_audio_path(&left_raw);
        let right_path = parse_local_audio_path(&right_raw);

        self.profile.left = Some(VfsUri::from_local_path(&left_path));
        self.profile.right = Some(VfsUri::from_local_path(&right_path));
        self.load_generation += 1;
        let generation = self.load_generation;
        self.is_loading = true;
        self.last_error = None;
        self.is_demo_active = false;

        cx.emit(ViewEvent::UpdateStatus {
            tab_id: self.tab_id,
            badge: Some(i18n.pick("分析中", "Analyzing").into()),
            summary: format!(
                "{} {} <-> {}",
                i18n.pick("正在解码与计算 STFT 频谱:", "Decoding & computing STFT spectrum:"),
                left_path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("left"),
                right_path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("right"),
            ),
            encoding_eol: Some("WAV / MP3 / FLAC / OGG".into()),
            dirty: false,
        });
        cx.notify();

        let bg = cx.background_executor().spawn(async move {
            let report = compare_audio_files(&left_path, &right_path)
                .map_err(|e| format!("Audio compare failed: {e}"))?;
            Ok::<LoadedAudioPayload, String>(encode_payload(report, false, false))
        });

        self.spawn_payload_receiver(generation, bg, cx);
    }

    fn load_demo_pair_with_labels(&mut self, swapped: bool, window: &mut Window, cx: &mut Context<Self>) {
        let (l_label, r_label) = if swapped {
            ("demo_edited_cut.wav (demo)", "demo_reference_master.wav (demo)")
        } else {
            ("demo_reference_master.wav (demo)", "demo_edited_cut.wav (demo)")
        };
        self.left_path_input
            .update(cx, |s, cx| s.set_value(l_label, window, cx));
        self.right_path_input
            .update(cx, |s, cx| s.set_value(r_label, window, cx));
        self.load_demo_pair(swapped, cx);
    }

    fn load_demo_pair(&mut self, swapped: bool, cx: &mut Context<Self>) {
        let i18n = self.rt.i18n();
        self.load_generation += 1;
        let generation = self.load_generation;
        self.is_loading = true;
        self.last_error = None;
        self.is_demo_active = true;
        self.demo_swapped = swapped;

        cx.emit(ViewEvent::UpdateStatus {
            tab_id: self.tab_id,
            badge: Some(i18n.pick("音频示例", "Audio Demo").into()),
            summary: i18n
                .pick(
                    "正在合成并分析内置 WAV 音频取证示例 (含 1.2kHz 注入与尾段裁剪)...",
                    "Synthesizing & analyzing built-in WAV forensic demo (1.2kHz burst + trimmed tail)...",
                )
                .into(),
            encoding_eol: Some("PCM16 WAV 16kHz".into()),
            dirty: false,
        });
        cx.notify();

        let bg = cx.background_executor().spawn(async move {
            let (left_wav, right_wav) = build_demo_wav_pair();
            let report = if swapped {
                compare_audio_bytes(
                    "demo_edited_cut.wav",
                    &right_wav,
                    "demo_reference_master.wav",
                    &left_wav,
                )
            } else {
                compare_audio_bytes(
                    "demo_reference_master.wav",
                    &left_wav,
                    "demo_edited_cut.wav",
                    &right_wav,
                )
            }
            .map_err(|e| format!("Demo WAV synthesis failed: {e}"))?;
            Ok::<LoadedAudioPayload, String>(encode_payload(report, true, swapped))
        });

        self.spawn_payload_receiver(generation, bg, cx);
    }

    fn spawn_payload_receiver(
        &self,
        generation: u64,
        bg: Task<Result<LoadedAudioPayload, String>>,
        cx: &mut Context<Self>,
    ) {
        cx.spawn(async move |this, cx| {
            let result = bg.await;
            let _ = this.update(cx, |view, cx| {
                if view.load_generation != generation {
                    return;
                }
                view.is_loading = false;
                match result {
                    Ok(payload) => {
                        view.diff_heatmap_render = payload.diff_heatmap_render;
                        view.left_spec_render = payload.left_spec_render;
                        view.right_spec_render = payload.right_spec_render;
                        view.waveform_cache = Some(payload.waveform_cache);

                        let seg_count = payload.report.diff_segments.len();
                        let left_name = payload.report.left.file_name.clone();
                        let right_name = payload.report.right.file_name.clone();
                        let sim_pct = payload.report.spectral_similarity * 100.0;

                        view.is_demo_active = payload.is_demo;
                        view.demo_swapped = payload.demo_swapped;
                        view.selected_segment_idx = if seg_count > 0 { Some(0) } else { None };
                        view.report = Some(payload.report);
                        view.last_error = None;

                        view.emit_status_and_ai(cx);
                        if view.selected_segment_idx.is_some() {
                            view.emit_selected_segment_detail(cx);
                        }
                        cx.emit(ViewEvent::LogOperation(format!(
                            "Audio analyzed: {left_name} <-> {right_name} (spectral similarity {sim_pct:.2}%, {seg_count} diff segments)"
                        )));
                    }
                    Err(err) => {
                        view.last_error = Some(err.clone());
                        cx.emit(ViewEvent::Toast {
                            is_error: true,
                            message: err,
                        });
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn export_report(&self, fmt: AudioExportFormat, window: &Window, cx: &mut Context<Self>) {
        let Some(report) = self.report.clone() else {
            return;
        };
        let i18n = self.rt.i18n();
        let theme = self.rt.theme_id;
        let locale = self.rt.locale;

        let (title, default_name, filters) = match fmt {
            AudioExportFormat::Html => (
                i18n.pick("导出音频对比 HTML 报告", "Export Audio Comparison HTML Report"),
                "audio_compare_report.html",
                HTML_SAVE_FILTERS,
            ),
            AudioExportFormat::Markdown => (
                i18n.pick("导出音频对比 Markdown 报告", "Export Audio Comparison Markdown Report"),
                "audio_compare_report.md",
                MD_SAVE_FILTERS,
            ),
            AudioExportFormat::Json => (
                i18n.pick("导出音频对比 JSON 报告", "Export Audio Comparison JSON Report"),
                "audio_compare_report.json",
                JSON_SAVE_FILTERS,
            ),
        };

        save_file_async(title, default_name, filters, window, cx, move |_this, path, _window, cx| {
            let bg = cx.background_executor().spawn(async move {
                let content_res: Result<String, String> = match fmt {
                    AudioExportFormat::Html => Ok(export_audio_html(&report, theme, locale)),
                    AudioExportFormat::Markdown => Ok(export_audio_markdown(&report)),
                    AudioExportFormat::Json => export_audio_json(&report).map_err(|e| e.to_string()),
                };
                content_res
                    .and_then(|txt| std::fs::write(&path, txt).map_err(|e| e.to_string()))
                    .map(|()| path)
            });
            cx.spawn(async move |this, cx| {
                let res = bg.await;
                let _ = this.update(cx, |_view, cx| match res {
                    Ok(path) => {
                        let msg = format!("Exported audio report: {}", path.display());
                        cx.emit(ViewEvent::LogOperation(msg.clone()));
                        cx.emit(ViewEvent::Toast {
                            is_error: false,
                            message: msg,
                        });
                    }
                    Err(err) => {
                        cx.emit(ViewEvent::Toast {
                            is_error: true,
                            message: format!("Export failed: {err}"),
                        });
                    }
                });
            })
            .detach();
        });
    }

    fn select_segment(&mut self, idx: usize, cx: &mut Context<Self>) {
        self.selected_segment_idx = Some(idx);
        self.emit_selected_segment_detail(cx);
        cx.notify();
    }

    fn emit_selected_segment_detail(&self, cx: &mut Context<Self>) {
        let Some(report) = &self.report else {
            return;
        };
        let Some(idx) = self.selected_segment_idx else {
            cx.emit(ViewEvent::UpdateLineDetail(None));
            return;
        };
        let Some(seg) = report.diff_segments.get(idx) else {
            return;
        };

        cx.emit(ViewEvent::UpdateLineDetail(Some(FocusedLineDetail {
            left_line: Some(idx + 1),
            right_line: Some(idx + 1),
            left_text: format!(
                "[{:.3}s..{:.3}s] {} | Left RMS {:.1} dBFS, Peak {:.1} dBFS ({})",
                seg.start_sec,
                seg.end_sec,
                report.left.file_name,
                report.left_loudness.rms_db,
                report.left_loudness.peak_db,
                report.left.format.as_str(),
            ),
            right_text: format!(
                "[{:.3}s..{:.3}s] {} | Peak Δ {:.1} dB @ {:.0} Hz — {}",
                seg.start_sec,
                seg.end_sec,
                seg.kind.as_str(),
                seg.peak_delta_db,
                seg.dominant_freq_hz,
                seg.description,
            ),
            left_spans: Vec::new(),
            right_spans: Vec::new(),
        })));
    }

    fn emit_status_and_ai(&self, cx: &mut Context<Self>) {
        let Some(r) = &self.report else {
            return;
        };
        let i18n = self.rt.i18n();
        let segs = r.diff_segments.len();
        let tag_changes = r
            .tag_diffs
            .iter()
            .filter(|t| t.kind != DiffKind::Unchanged)
            .count();

        let summary = if i18n.locale() == Locale::ZhCn {
            format!(
                "音频 · 频谱相似度 {:.2}% · 波形相关 {:.4} · RMS {:+.2} dB · 时长 {:+.3}s · {} 差异段 · {} 标签变更",
                r.spectral_similarity * 100.0,
                r.waveform_correlation,
                r.rms_delta_db,
                r.duration_delta_secs,
                segs,
                tag_changes
            )
        } else {
            format!(
                "Audio · Spectral {:.2}% · Corr {:.4} · RMS {:+.2} dB · Dur {:+.3}s · {} diff segs · {} tag diffs",
                r.spectral_similarity * 100.0,
                r.waveform_correlation,
                r.rms_delta_db,
                r.duration_delta_secs,
                segs,
                tag_changes
            )
        };

        let total_alerts = segs + tag_changes;
        cx.emit(ViewEvent::UpdateStatus {
            tab_id: self.tab_id,
            badge: (total_alerts > 0).then(|| total_alerts.to_string()),
            summary,
            encoding_eol: Some(format!(
                "{} {}Hz {}ch <-> {} {}Hz {}ch",
                r.left.format.as_str(),
                r.left.sample_rate,
                r.left.channels,
                r.right.format.as_str(),
                r.right.sample_rate,
                r.right.channels
            )),
            dirty: false,
        });

        // Populate local AI forensic context (never sent unless user triggers AI action).
        let mut snippet = String::with_capacity(1024);
        let _ = writeln!(
            snippet,
            "Audio Compare: {} ({:.3}s, {} Hz) vs {} ({:.3}s, {} Hz)",
            r.left.file_name,
            r.left.duration_secs,
            r.left.sample_rate,
            r.right.file_name,
            r.right.duration_secs,
            r.right.sample_rate
        );
        let _ = writeln!(
            snippet,
            "Spectral Cosine Similarity: {:.2}%, Waveform Correlation: {:.4}, Fingerprint Match: {:.1}%",
            r.spectral_similarity * 100.0,
            r.waveform_correlation,
            r.fingerprint_similarity * 100.0
        );
        let _ = writeln!(
            snippet,
            "RMS Delta: {:+.2} dB, Peak Delta: {:+.2} dB, Duration Delta: {:+.3} s",
            r.rms_delta_db, r.peak_delta_db, r.duration_delta_secs
        );
        for seg in r.diff_segments.iter().take(12) {
            let _ = writeln!(
                snippet,
                "Segment [{:.3}s..{:.3}s] ({}) peak_delta={:.1}dB dom_freq={:.0}Hz: {}",
                seg.start_sec,
                seg.end_sec,
                seg.kind.as_str(),
                seg.peak_delta_db,
                seg.dominant_freq_hz,
                seg.description
            );
        }
        for tag in r.tag_diffs.iter().filter(|t| t.kind != DiffKind::Unchanged) {
            let _ = writeln!(
                snippet,
                "Tag {:?} {}: {:?} -> {:?}",
                tag.kind, tag.key, tag.left, tag.right
            );
        }
        cx.emit(ViewEvent::UpdateAiContext {
            label: format!("Audio ({} vs {})", r.left.file_name, r.right.file_name),
            diff_text: snippet,
        });
    }

    // ========================================================================
    // Rendering
    // ========================================================================

    fn render_path_bar(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let c = self.rt.colors;
        let i18n = self.rt.i18n();

        h_flex()
            .h(px(40.))
            .w_full()
            .flex_shrink_0()
            .px(px(10.))
            .gap(px(6.))
            .items_center()
            .bg(c.surface_panel)
            .child(status_dot(c.del_gutter))
            .child(
                div()
                    .text_xs()
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(c.text_muted)
                    .child("L"),
            )
            .child(div().flex_1().min_w_0().child(Input::new(&self.left_path_input).small()))
            .child(
                Button::new("audio-browse-left")
                    .ghost()
                    .lc_icon()
                    .icon(IconName::FolderOpen)
                    .tooltip(i18n.pick("浏览左侧音频文件...", "Browse left audio file..."))
                    .on_click(cx.listener(|this, _, window, cx| this.browse_side(true, window, cx))),
            )
            .child(
                Button::new("audio-swap")
                    .ghost()
                    .lc_icon()
                    .icon(IconName::ArrowLeftRight)
                    .tooltip(i18n.pick("交换左右音频", "Swap left and right audio"))
                    .on_click(cx.listener(|this, _, window, cx| this.swap_sides(window, cx))),
            )
            .child(status_dot(c.add_gutter))
            .child(
                div()
                    .text_xs()
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(c.text_muted)
                    .child("R"),
            )
            .child(div().flex_1().min_w_0().child(Input::new(&self.right_path_input).small()))
            .child(
                Button::new("audio-browse-right")
                    .ghost()
                    .lc_icon()
                    .icon(IconName::FolderOpen)
                    .tooltip(i18n.pick("浏览右侧音频文件...", "Browse right audio file..."))
                    .on_click(cx.listener(|this, _, window, cx| this.browse_side(false, window, cx))),
            )
            .child(
                Button::new("audio-load")
                    .primary()
                    .lc_action()
                    .disabled(self.is_loading)
                    .icon(IconName::RefreshCw)
                    .label(i18n.pick("分析音频", "Analyze Audio"))
                    .on_click(cx.listener(|this, _, _, cx| this.load_from_inputs(cx))),
            )
            .child(
                Button::new("audio-demo")
                    .secondary()
                    .lc_toolbar()
                    .disabled(self.is_loading)
                    .icon(IconName::AudioWaveform)
                    .label(i18n.pick("WAV 示例", "Demo WAV"))
                    .tooltip(i18n.pick(
                        "加载内置 2.5s WAV 音频取证对比示例",
                        "Load built-in 2.5s WAV forensic comparison demo",
                    ))
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.load_demo_pair_with_labels(false, window, cx);
                    })),
            )
    }

    fn render_toolbar(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let c = self.rt.colors;
        let i18n = self.rt.i18n();
        let has_report = self.report.is_some();

        h_flex()
            .h(px(40.))
            .w_full()
            .flex_shrink_0()
            .px(px(10.))
            .gap(px(8.))
            .items_center()
            .bg(c.surface_toolbar)
            // Waveform layout toggle
            .child(
                h_flex()
                    .p(px(2.))
                    .gap(px(3.))
                    .rounded(px(6.))
                    .bg(c.surface_panel)
                    .border_1()
                    .border_color(c.border_default)
                    .child(
                        Button::new("wave-overlay")
                            .lc_chip()
                            .when(self.waveform_mode == WaveformDisplayMode::Overlay, |b| {
                                b.secondary()
                            })
                            .when(self.waveform_mode != WaveformDisplayMode::Overlay, |b| {
                                b.ghost()
                            })
                            .label(i18n.pick("叠加波形", "Overlay Wave"))
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.waveform_mode = WaveformDisplayMode::Overlay;
                                cx.notify();
                            })),
                    )
                    .child(
                        Button::new("wave-split")
                            .lc_chip()
                            .when(self.waveform_mode == WaveformDisplayMode::SplitTracks, |b| {
                                b.secondary()
                            })
                            .when(self.waveform_mode != WaveformDisplayMode::SplitTracks, |b| {
                                b.ghost()
                            })
                            .label(i18n.pick("分轨波形", "Split Tracks"))
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.waveform_mode = WaveformDisplayMode::SplitTracks;
                                cx.notify();
                            })),
                    ),
            )
            .child(div().w(px(1.)).h(px(18.)).bg(c.border_default))
            // Spectrogram toggle pills
            .child(
                h_flex()
                    .p(px(2.))
                    .gap(px(3.))
                    .rounded(px(6.))
                    .bg(c.surface_panel)
                    .border_1()
                    .border_color(c.border_default)
                    .child(
                        Button::new("spec-diff")
                            .lc_chip()
                            .when(self.spectrogram_mode == SpectrogramDisplayMode::DiffHeatmap, |b| {
                                b.secondary()
                            })
                            .when(self.spectrogram_mode != SpectrogramDisplayMode::DiffHeatmap, |b| {
                                b.ghost()
                            })
                            .label(i18n.pick("差异热力图", "Diff Heatmap"))
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.spectrogram_mode = SpectrogramDisplayMode::DiffHeatmap;
                                cx.notify();
                            })),
                    )
                    .child(
                        Button::new("spec-left")
                            .lc_chip()
                            .when(
                                self.spectrogram_mode == SpectrogramDisplayMode::LeftSpectrogram,
                                |b| b.secondary(),
                            )
                            .when(
                                self.spectrogram_mode != SpectrogramDisplayMode::LeftSpectrogram,
                                |b| b.ghost(),
                            )
                            .label(i18n.pick("左侧频谱", "Left Spec"))
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.spectrogram_mode = SpectrogramDisplayMode::LeftSpectrogram;
                                cx.notify();
                            })),
                    )
                    .child(
                        Button::new("spec-right")
                            .lc_chip()
                            .when(
                                self.spectrogram_mode == SpectrogramDisplayMode::RightSpectrogram,
                                |b| b.secondary(),
                            )
                            .when(
                                self.spectrogram_mode != SpectrogramDisplayMode::RightSpectrogram,
                                |b| b.ghost(),
                            )
                            .label(i18n.pick("右侧频谱", "Right Spec"))
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.spectrogram_mode = SpectrogramDisplayMode::RightSpectrogram;
                                cx.notify();
                            })),
                    ),
            )
            .child(div().flex_1())
            // Export buttons
            .child(
                Button::new("audio-exp-html")
                    .ghost()
                    .lc_toolbar()
                    .disabled(!has_report)
                    .icon(IconName::Download)
                    .label("HTML")
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.export_report(AudioExportFormat::Html, window, cx);
                    })),
            )
            .child(
                Button::new("audio-exp-md")
                    .ghost()
                    .lc_toolbar()
                    .disabled(!has_report)
                    .label("MD")
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.export_report(AudioExportFormat::Markdown, window, cx);
                    })),
            )
            .child(
                Button::new("audio-exp-json")
                    .ghost()
                    .lc_toolbar()
                    .disabled(!has_report)
                    .label("JSON")
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.export_report(AudioExportFormat::Json, window, cx);
                    })),
            )
    }

    fn render_kpi_and_digests(&self, r: &AudioCompareReport) -> impl IntoElement {
        let c = self.rt.colors;
        let i18n = self.rt.i18n();

        let sim_color = if r.spectral_similarity >= 0.99 {
            c.success
        } else if r.spectral_similarity >= 0.75 {
            c.warning
        } else {
            c.danger
        };
        let rms_color = if r.rms_delta_db.abs() < 0.5 {
            c.text_primary
        } else {
            c.mod_fg
        };
        let dur_color = if r.duration_delta_secs.abs() < 0.01 {
            c.text_primary
        } else {
            c.del_fg
        };

        v_flex()
            .w_full()
            .flex_shrink_0()
            .gap(px(8.))
            // 5 KPI cards
            .child(
                h_flex()
                    .w_full()
                    .gap(px(8.))
                    .child(render_kpi_card(
                        i18n.pick("频谱相似度", "Spectral Similarity"),
                        format!("{:.2}%", r.spectral_similarity * 100.0),
                        format!(
                            "{} {:.1}%",
                            i18n.pick("指纹匹配", "Fingerprint"),
                            r.fingerprint_similarity * 100.0
                        ),
                        sim_color,
                        &c,
                    ))
                    .child(render_kpi_card(
                        i18n.pick("波形相关度", "Waveform Correlation"),
                        format!("{:.4}", r.waveform_correlation),
                        format!(
                            "{} {} px ({:.1}%)",
                            i18n.pick("热图差异", "Heatmap"),
                            r.heatmap_diff_pixels,
                            r.heatmap_diff_percent
                        ),
                        c.accent,
                        &c,
                    ))
                    .child(render_kpi_card(
                        i18n.pick("RMS 差值 (dB)", "RMS Delta (dB)"),
                        format!("{:+.2} dB", r.rms_delta_db),
                        format!(
                            "L {:.1} / R {:.1} dBFS",
                            r.left_loudness.rms_db, r.right_loudness.rms_db
                        ),
                        rms_color,
                        &c,
                    ))
                    .child(render_kpi_card(
                        i18n.pick("峰值差值 (dB)", "Peak Delta (dB)"),
                        format!("{:+.2} dB", r.peak_delta_db),
                        format!(
                            "L {:.1} / R {:.1} dBFS",
                            r.left_loudness.peak_db, r.right_loudness.peak_db
                        ),
                        c.text_primary,
                        &c,
                    ))
                    .child(render_kpi_card(
                        i18n.pick("时长差 (s)", "Duration Delta (s)"),
                        format!("{:+.3} s", r.duration_delta_secs),
                        format!(
                            "L {:.2}s / R {:.2}s · {} {}",
                            r.left.duration_secs,
                            r.right.duration_secs,
                            r.diff_segments.len(),
                            i18n.pick("差异段", "segs")
                        ),
                        dur_color,
                        &c,
                    )),
            )
            // Chain-of-custody SHA-256 & BLAKE3 digests
            .child(
                h_flex()
                    .w_full()
                    .px(px(10.))
                    .py(px(6.))
                    .gap(px(16.))
                    .rounded(px(5.))
                    .bg(c.surface_panel)
                    .border_1()
                    .border_color(c.border_default)
                    .items_center()
                    .child(
                        h_flex()
                            .flex_1()
                            .min_w_0()
                            .gap(px(6.))
                            .items_center()
                            .child(status_dot(c.del_gutter))
                            .child(
                                div()
                                    .text_xs()
                                    .font_family("Cascadia Code")
                                    .text_color(c.text_secondary)
                                    .truncate()
                                    .child(format!(
                                        "L SHA-256: {}  |  BLAKE3: {}",
                                        short_hash(&r.left.sha256),
                                        short_hash(&r.left.blake3)
                                    )),
                            ),
                    )
                    .child(hairline_v(&c))
                    .child(
                        h_flex()
                            .flex_1()
                            .min_w_0()
                            .gap(px(6.))
                            .items_center()
                            .child(status_dot(c.add_gutter))
                            .child(
                                div()
                                    .text_xs()
                                    .font_family("Cascadia Code")
                                    .text_color(c.text_secondary)
                                    .truncate()
                                    .child(format!(
                                        "R SHA-256: {}  |  BLAKE3: {}",
                                        short_hash(&r.right.sha256),
                                        short_hash(&r.right.blake3)
                                    )),
                            ),
                    ),
            )
    }

    fn render_waveform_section(&self, r: &AudioCompareReport) -> impl IntoElement {
        let c = self.rt.colors;
        let i18n = self.rt.i18n();
        let (left_bins, right_bins, left_rms, right_rms, duration_secs, diff_bands) =
            if let Some(wf) = &self.waveform_cache {
                (
                    Arc::clone(&wf.left_bins),
                    Arc::clone(&wf.right_bins),
                    Arc::clone(&wf.left_rms),
                    Arc::clone(&wf.right_rms),
                    wf.duration_secs,
                    Arc::clone(&wf.diff_bands),
                )
            } else {
                let wf = build_waveform_cache(r);
                (
                    wf.left_bins,
                    wf.right_bins,
                    wf.left_rms,
                    wf.right_rms,
                    wf.duration_secs,
                    wf.diff_bands,
                )
            };
        let selected_segment_idx = self.selected_segment_idx;
        let mode = self.waveform_mode;

        let canvas_h = if mode == WaveformDisplayMode::SplitTracks {
            168.0
        } else {
            142.0
        };

        let left_wave_color = c.accent;
        let right_wave_color = c.warning;
        let left_rms_color = Hsla {
            a: 0.45,
            ..c.accent
        };
        let right_rms_color = Hsla {
            a: 0.45,
            ..c.warning
        };
        let grid_color = c.border_subtle;
        let midline_color = c.border_strong;
        let band_add_bg = Hsla {
            a: 0.24,
            ..c.warning
        };
        let band_del_bg = Hsla {
            a: 0.24,
            ..c.danger
        };
        let band_mod_bg = Hsla {
            a: 0.22,
            ..c.mod_gutter
        };
        let band_selected_edge = c.danger;

        v_flex()
            .w_full()
            .flex_shrink_0()
            .rounded(px(6.))
            .bg(c.surface_panel)
            .border_1()
            .border_color(c.border_default)
            .overflow_hidden()
            // Section header + legend
            .child(
                h_flex()
                    .h(px(36.))
                    .w_full()
                    .px(px(12.))
                    .gap(px(8.))
                    .items_center()
                    .bg(c.surface_toolbar)
                    .child(icon_16(IconName::AudioWaveform, c.accent))
                    .child(
                        div()
                            .text_sm()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(c.text_primary)
                            .child(i18n.pick(
                                "双轨同步峰值波形 (512 bins)",
                                "Synchronized Dual-Track Waveform (512 bins)",
                            )),
                    )
                    .child(div().flex_1())
                    .child(legend_chip(
                        i18n.pick("左轨 Left", "Left"),
                        left_wave_color,
                        &c,
                    ))
                    .child(legend_chip(
                        i18n.pick("右轨 Right", "Right"),
                        right_wave_color,
                        &c,
                    ))
                    .child(legend_chip(
                        i18n.pick("差异区段", "Diff Band"),
                        c.danger,
                        &c,
                    )),
            )
            .child(hairline_h(&c))
            // Synchronized GPUI Canvas
            .child(
                div()
                    .w_full()
                    .h(px(canvas_h))
                    .bg(c.surface_editor)
                    .child(
                        canvas(
                            |bounds, _, _| bounds,
                            move |bounds, _, window, _| {
                                let bx = bounds.left().as_f32();
                                let by = bounds.top().as_f32();
                                let bw = bounds.size.width.as_f32().max(1.0);
                                let bh = bounds.size.height.as_f32().max(1.0);

                                // 1. Subtle quarter-time vertical guide lines
                                for q in 1..4 {
                                    let gx = bx + bw * (q as f32 / 4.0);
                                    window.paint_quad(fill(
                                        Bounds::new(point(px(gx), px(by)), size(px(1.), px(bh))),
                                        grid_color,
                                    ));
                                }

                                // 2. Shaded divergence bands over exact [start_sec..end_sec]
                                for (idx, &(start_sec, end_sec, kind)) in diff_bands.iter().enumerate() {
                                    let selected = selected_segment_idx == Some(idx);
                                    let x0 = bx + ((start_sec / duration_secs).clamp(0.0, 1.0) as f32) * bw;
                                    let x1 = bx + ((end_sec / duration_secs).clamp(0.0, 1.0) as f32) * bw;
                                    let sw = (x1 - x0).max(2.0);
                                    let fill_col = match kind {
                                        AudioDiffKind::MutedOrTrimmed => band_del_bg,
                                        AudioDiffKind::AddedEnergy => band_add_bg,
                                        AudioDiffKind::SpectralModified
                                        | AudioDiffKind::GainOrPhaseShift => band_mod_bg,
                                    };
                                    window.paint_quad(fill(
                                        Bounds::new(point(px(x0), px(by)), size(px(sw), px(bh))),
                                        fill_col,
                                    ));
                                    if selected {
                                        window.paint_quad(fill(
                                            Bounds::new(point(px(x0), px(by)), size(px(sw), px(2.))),
                                            band_selected_edge,
                                        ));
                                        window.paint_quad(fill(
                                            Bounds::new(
                                                point(px(x0), px(by + bh - 2.0)),
                                                size(px(sw), px(2.)),
                                            ),
                                            band_selected_edge,
                                        ));
                                    }
                                }

                                // 3. Paint Left & Right 512-bin envelopes
                                let n = left_bins.len().max(right_bins.len()).max(1);
                                let step = bw / n as f32;
                                let bar_w = step.max(1.0);

                                match mode {
                                    WaveformDisplayMode::Overlay => {
                                        let mid_y = by + bh * 0.5;
                                        let amp_h = bh * 0.44;
                                        window.paint_quad(fill(
                                            Bounds::new(
                                                point(px(bx), px(mid_y)),
                                                size(px(bw), px(1.)),
                                            ),
                                            midline_color,
                                        ));

                                        for i in 0..n {
                                            let x = bx + i as f32 * step;
                                            if let Some(&(lmin, lmax)) = left_bins.get(i) {
                                                let y_top = mid_y - lmax.clamp(-1.0, 1.0) * amp_h;
                                                let y_bot = mid_y - lmin.clamp(-1.0, 1.0) * amp_h;
                                                let h = (y_bot - y_top).max(1.0);
                                                window.paint_quad(fill(
                                                    Bounds::new(
                                                        point(px(x), px(y_top)),
                                                        size(px(bar_w), px(h)),
                                                    ),
                                                    left_rms_color,
                                                ));
                                            }
                                            if let Some(&(rmin, rmax)) = right_bins.get(i) {
                                                let y_top = mid_y - rmax.clamp(-1.0, 1.0) * amp_h;
                                                let y_bot = mid_y - rmin.clamp(-1.0, 1.0) * amp_h;
                                                let h = (y_bot - y_top).max(1.0);
                                                window.paint_quad(fill(
                                                    Bounds::new(
                                                        point(px(x), px(y_top)),
                                                        size(px((bar_w * 0.72).max(1.0)), px(h)),
                                                    ),
                                                    right_rms_color,
                                                ));
                                            }
                                            // Crisp RMS inner cores
                                            if let Some(&lrms) = left_rms.get(i)
                                                && lrms > 0.005
                                            {
                                                let rh = (lrms * amp_h * 2.0).max(1.0);
                                                window.paint_quad(fill(
                                                    Bounds::new(
                                                        point(px(x), px(mid_y - rh * 0.5)),
                                                        size(px(bar_w), px(rh)),
                                                    ),
                                                    left_wave_color,
                                                ));
                                            }
                                            if let Some(&rrms) = right_rms.get(i)
                                                && rrms > 0.005
                                            {
                                                let rh = (rrms * amp_h * 2.0).max(1.0);
                                                window.paint_quad(fill(
                                                    Bounds::new(
                                                        point(px(x), px(mid_y - rh * 0.5)),
                                                        size(px((bar_w * 0.65).max(1.0)), px(rh)),
                                                    ),
                                                    right_wave_color,
                                                ));
                                            }
                                        }
                                    }
                                    WaveformDisplayMode::SplitTracks => {
                                        let track_h = bh * 0.5;
                                        let l_mid = by + track_h * 0.5;
                                        let r_mid = by + track_h + track_h * 0.5;
                                        let amp_h = track_h * 0.42;

                                        // Track divider + two centerlines
                                        window.paint_quad(fill(
                                            Bounds::new(
                                                point(px(bx), px(by + track_h)),
                                                size(px(bw), px(1.)),
                                            ),
                                            midline_color,
                                        ));
                                        window.paint_quad(fill(
                                            Bounds::new(
                                                point(px(bx), px(l_mid)),
                                                size(px(bw), px(1.)),
                                            ),
                                            grid_color,
                                        ));
                                        window.paint_quad(fill(
                                            Bounds::new(
                                                point(px(bx), px(r_mid)),
                                                size(px(bw), px(1.)),
                                            ),
                                            grid_color,
                                        ));

                                        for i in 0..n {
                                            let x = bx + i as f32 * step;
                                            if let Some(&(lmin, lmax)) = left_bins.get(i) {
                                                let y_top = l_mid - lmax.clamp(-1.0, 1.0) * amp_h;
                                                let y_bot = l_mid - lmin.clamp(-1.0, 1.0) * amp_h;
                                                window.paint_quad(fill(
                                                    Bounds::new(
                                                        point(px(x), px(y_top)),
                                                        size(px(bar_w), px((y_bot - y_top).max(1.0))),
                                                    ),
                                                    left_wave_color,
                                                ));
                                            }
                                            if let Some(&(rmin, rmax)) = right_bins.get(i) {
                                                let y_top = r_mid - rmax.clamp(-1.0, 1.0) * amp_h;
                                                let y_bot = r_mid - rmin.clamp(-1.0, 1.0) * amp_h;
                                                window.paint_quad(fill(
                                                    Bounds::new(
                                                        point(px(x), px(y_top)),
                                                        size(px(bar_w), px((y_bot - y_top).max(1.0))),
                                                    ),
                                                    right_wave_color,
                                                ));
                                            }
                                        }
                                    }
                                }
                            },
                        )
                        .size_full(),
                    ),
            )
            // Timeline axis strip
            .child(hairline_h(&c))
            .child(
                h_flex()
                    .h(px(22.))
                    .w_full()
                    .px(px(10.))
                    .justify_between()
                    .items_center()
                    .bg(c.surface_panel)
                    .child(axis_tick("0.00s", &c))
                    .child(axis_tick(&format!("{:.2}s", duration_secs * 0.25), &c))
                    .child(axis_tick(&format!("{:.2}s", duration_secs * 0.50), &c))
                    .child(axis_tick(&format!("{:.2}s", duration_secs * 0.75), &c))
                    .child(axis_tick(&format!("{:.2}s", duration_secs), &c)),
            )
    }

    fn render_spectrogram_section(&self, r: &AudioCompareReport, cx: &mut Context<Self>) -> impl IntoElement {
        let c = self.rt.colors;
        let i18n = self.rt.i18n();

        let (active_render, mode_caption) = match self.spectrogram_mode {
            SpectrogramDisplayMode::DiffHeatmap => (
                self.diff_heatmap_render.clone(),
                if i18n.locale() == Locale::ZhCn {
                    format!(
                        "差异像素 {} ({:.2}%) · 暖色=右轨新增能量 / 蓝青色=右轨衰减或裁剪",
                        r.heatmap_diff_pixels, r.heatmap_diff_percent
                    )
                } else {
                    format!(
                        "Diff pixels: {} ({:.2}%) · Warm = Added in Right / Cyan-Blue = Muted or Trimmed",
                        r.heatmap_diff_pixels, r.heatmap_diff_percent
                    )
                },
            ),
            SpectrogramDisplayMode::LeftSpectrogram => (
                self.left_spec_render.clone(),
                format!(
                    "{} ({} × {}, FFT={})",
                    r.left.file_name,
                    r.left_spectrogram.width,
                    r.left_spectrogram.height,
                    r.left_spectrogram.fft_size
                ),
            ),
            SpectrogramDisplayMode::RightSpectrogram => (
                self.right_spec_render.clone(),
                format!(
                    "{} ({} × {}, FFT={})",
                    r.right.file_name,
                    r.right_spectrogram.width,
                    r.right_spectrogram.height,
                    r.right_spectrogram.fft_size
                ),
            ),
        };

        let nyquist_khz = (r.left_spectrogram.sample_rate as f64 / 2000.0).max(0.1);

        v_flex()
            .w_full()
            .flex_shrink_0()
            .rounded(px(6.))
            .bg(c.surface_panel)
            .border_1()
            .border_color(c.border_default)
            .overflow_hidden()
            // Header + toggle pills
            .child(
                h_flex()
                    .h(px(38.))
                    .w_full()
                    .px(px(12.))
                    .gap(px(8.))
                    .items_center()
                    .bg(c.surface_toolbar)
                    .child(icon_16(IconName::Flame, c.warning))
                    .child(
                        div()
                            .text_sm()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(c.text_primary)
                            .whitespace_nowrap()
                            .child(i18n.pick("STFT 频谱差异热力图", "STFT Spectrogram Difference Heatmap")),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(c.text_muted)
                            .truncate()
                            .child(mode_caption),
                    )
                    .child(div().flex_1())
                    .child(
                        Button::new("spec-card-diff")
                            .lc_chip()
                            .when(self.spectrogram_mode == SpectrogramDisplayMode::DiffHeatmap, |b| {
                                b.secondary()
                            })
                            .when(self.spectrogram_mode != SpectrogramDisplayMode::DiffHeatmap, |b| {
                                b.ghost()
                            })
                            .label(i18n.pick("差异热力图", "Diff Heatmap"))
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.spectrogram_mode = SpectrogramDisplayMode::DiffHeatmap;
                                cx.notify();
                            })),
                    )
                    .child(
                        Button::new("spec-card-left")
                            .lc_chip()
                            .when(
                                self.spectrogram_mode == SpectrogramDisplayMode::LeftSpectrogram,
                                |b| b.secondary(),
                            )
                            .when(
                                self.spectrogram_mode != SpectrogramDisplayMode::LeftSpectrogram,
                                |b| b.ghost(),
                            )
                            .label(i18n.pick("左侧频谱", "Left"))
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.spectrogram_mode = SpectrogramDisplayMode::LeftSpectrogram;
                                cx.notify();
                            })),
                    )
                    .child(
                        Button::new("spec-card-right")
                            .lc_chip()
                            .when(
                                self.spectrogram_mode == SpectrogramDisplayMode::RightSpectrogram,
                                |b| b.secondary(),
                            )
                            .when(
                                self.spectrogram_mode != SpectrogramDisplayMode::RightSpectrogram,
                                |b| b.ghost(),
                            )
                            .label(i18n.pick("右侧频谱", "Right"))
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.spectrogram_mode = SpectrogramDisplayMode::RightSpectrogram;
                                cx.notify();
                            })),
                    ),
            )
            .child(hairline_h(&c))
            // Frequency axis + RenderImage
            .child(
                h_flex()
                    .w_full()
                    .h(px(196.))
                    .bg(c.surface_editor)
                    .child(
                        v_flex()
                            .w(px(54.))
                            .h_full()
                            .flex_shrink_0()
                            .py(px(6.))
                            .pr(px(6.))
                            .justify_between()
                            .items_end()
                            .bg(c.surface_panel)
                            .child(axis_tick(&format!("{nyquist_khz:.1} kHz"), &c))
                            .child(axis_tick(&format!("{:.1} kHz", nyquist_khz * 0.5), &c))
                            .child(axis_tick("0 Hz", &c)),
                    )
                    .child(hairline_v(&c))
                    .child(
                        div()
                            .flex_1()
                            .h_full()
                            .overflow_hidden()
                            .when_some(active_render, |d, rimg| {
                                d.child(
                                    img(rimg)
                                        .w_full()
                                        .h_full()
                                        .object_fit(ObjectFit::Fill),
                                )
                            })
                            .when(self.diff_heatmap_render.is_none(), |d| {
                                d.flex().items_center().justify_center().child(
                                    div()
                                        .text_xs()
                                        .text_color(c.text_muted)
                                        .child(i18n.pick("频谱图准备中...", "Preparing spectrogram...")),
                                )
                            }),
                    ),
            )
    }

    fn render_bottom_split(&self, r: &AudioCompareReport, cx: &mut Context<Self>) -> impl IntoElement {
        let c = self.rt.colors;
        let i18n = self.rt.i18n();
        let locale = i18n.locale();
        let seg_rows: Vec<AnyElement> = r
            .diff_segments
            .iter()
            .enumerate()
            .map(|(idx, seg)| self.render_segment_row(idx, seg, cx))
            .collect();
        let tag_added = r
            .tag_diffs
            .iter()
            .filter(|t| t.kind == DiffKind::Added)
            .count();
        let tag_removed = r
            .tag_diffs
            .iter()
            .filter(|t| t.kind == DiffKind::Removed)
            .count();
        let tag_modified = r
            .tag_diffs
            .iter()
            .filter(|t| t.kind == DiffKind::Modified)
            .count();
        let tag_delta_summary = if locale == Locale::ZhCn {
            format!("右增 +{tag_added} / 左独 -{tag_removed} / 两侧改 ~{tag_modified}")
        } else {
            format!("R+{tag_added} / L-{tag_removed} / ~{tag_modified}")
        };

        h_flex()
            .w_full()
            .flex_shrink_0()
            .gap(px(10.))
            .items_start()
            // Left pane: Divergence Segments list
            .child(
                v_flex()
                    .flex_1()
                    .min_w_0()
                    .rounded(px(6.))
                    .bg(c.surface_panel)
                    .border_1()
                    .border_color(c.border_default)
                    .overflow_hidden()
                    .child(
                        h_flex()
                            .h(px(36.))
                            .w_full()
                            .px(px(12.))
                            .gap(px(6.))
                            .items_center()
                            .bg(c.surface_toolbar)
                            .child(icon_16(IconName::TriangleAlert, c.warning))
                            .child(
                                div()
                                    .text_sm()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(c.text_primary)
                                    .child(i18n.pick("差异时间段列表", "Divergence Time Segments")),
                            )
                            .child(div().flex_1())
                            .child(
                                div()
                                    .text_xs()
                                    .font_family("Cascadia Code")
                                    .text_color(c.text_muted)
                                    .child(format!("{}", r.diff_segments.len())),
                            ),
                    )
                    .child(hairline_h(&c))
                    .when(r.diff_segments.is_empty(), |col| {
                        col.child(
                            h_flex()
                                .p(px(14.))
                                .gap(px(8.))
                                .items_center()
                                .child(icon_14(IconName::CheckCheck, c.success))
                                .child(
                                    div()
                                        .text_xs()
                                        .text_color(c.text_secondary)
                                        .child(i18n.pick(
                                            "未检测到音频时频差异区段，左右轨声学内容一致。",
                                            "No divergent acoustic segments detected; left and right audio match.",
                                        )),
                                ),
                        )
                    })
                    .children(seg_rows),
            )
            // Right pane: Technical Properties & Tag Diff table
            .child(
                v_flex()
                    .flex_1()
                    .min_w_0()
                    .rounded(px(6.))
                    .bg(c.surface_panel)
                    .border_1()
                    .border_color(c.border_default)
                    .overflow_hidden()
                    .child(
                        h_flex()
                            .h(px(36.))
                            .w_full()
                            .px(px(12.))
                            .gap(px(6.))
                            .items_center()
                            .bg(c.surface_toolbar)
                            .child(icon_16(IconName::Tag, c.accent))
                            .child(
                                div()
                                    .text_sm()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(c.text_primary)
                                    .child(i18n.pick(
                                        "音频技术参数与 ID3/Vorbis/FLAC 标签差异",
                                        "Audio Parameters & ID3/Vorbis/FLAC Tag Diff",
                                    )),
                            ),
                    )
                    .child(hairline_h(&c))
                    // Technical properties rows
                    .child(render_kv_diff_row(
                        i18n.pick("格式 / 编码", "Format / Codec"),
                        &format!("{} ({})", r.left.format.as_str(), r.left.codec),
                        &format!("{} ({})", r.right.format.as_str(), r.right.codec),
                        locale,
                        &c,
                    ))
                    .child(render_kv_diff_row(
                        i18n.pick("采样率 / 声道", "Sample Rate / Ch"),
                        &format!("{} Hz · {} ch", r.left.sample_rate, r.left.channels),
                        &format!("{} Hz · {} ch", r.right.sample_rate, r.right.channels),
                        locale,
                        &c,
                    ))
                    .child(render_kv_diff_row(
                        i18n.pick("位深 / 码率", "Bit Depth / Bitrate"),
                        &format!(
                            "{} bit · {} kbps",
                            r.left
                                .bits_per_sample
                                .map(|b| b.to_string())
                                .unwrap_or_else(|| "-".into()),
                            r.left
                                .bitrate_kbps
                                .map(|b| b.to_string())
                                .unwrap_or_else(|| "-".into())
                        ),
                        &format!(
                            "{} bit · {} kbps",
                            r.right
                                .bits_per_sample
                                .map(|b| b.to_string())
                                .unwrap_or_else(|| "-".into()),
                            r.right
                                .bitrate_kbps
                                .map(|b| b.to_string())
                                .unwrap_or_else(|| "-".into())
                        ),
                        locale,
                        &c,
                    ))
                    .child(render_kv_diff_row(
                        i18n.pick("64位声学指纹", "64-bit Fingerprint"),
                        &r.left_fingerprint.hash_hex,
                        &r.right_fingerprint.hash_hex,
                        locale,
                        &c,
                    ))
                    // Tag section subheader
                    .child(
                        h_flex()
                            .h(px(28.))
                            .w_full()
                            .px(px(10.))
                            .justify_between()
                            .items_center()
                            .bg(c.surface_toolbar)
                            .border_t_1()
                            .border_b_1()
                            .border_color(c.border_subtle)
                            .child(
                                div()
                                    .text_xs()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(c.text_secondary)
                                    .child(format!(
                                        "{} ({})",
                                        i18n.pick("元数据标签", "Metadata Tags"),
                                        r.tag_diffs.len()
                                    )),
                            )
                            .when(tag_added + tag_removed + tag_modified > 0, |el| {
                                el.child(
                                    div()
                                        .text_size(px(11.))
                                        .text_color(c.text_muted)
                                        .child(tag_delta_summary),
                                )
                            }),
                    )
                    .when(r.tag_diffs.is_empty(), |col| {
                        col.child(
                            div()
                                .p(px(10.))
                                .text_xs()
                                .text_color(c.text_muted)
                                .child(i18n.pick("未包含元数据标签", "No metadata tags found")),
                        )
                    })
                    .children(
                        r.tag_diffs
                            .iter()
                            .map(|row| render_tag_diff_row(row, locale, &c)),
                    ),
            )
    }

    fn render_segment_row(
        &self,
        idx: usize,
        seg: &AudioDiffSegment,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let c = self.rt.colors;
        let i18n = self.rt.i18n();
        let selected = self.selected_segment_idx == Some(idx);

        let (kind_label, dot_color, badge_bg, badge_fg) = match seg.kind {
            AudioDiffKind::AddedEnergy => (
                i18n.pick("右侧新增能量", "Right Added Energy"),
                c.add_gutter,
                c.add_bg,
                c.add_fg,
            ),
            AudioDiffKind::MutedOrTrimmed => (
                i18n.pick("右侧静音/裁剪", "Right Muted / Trimmed"),
                c.del_gutter,
                c.del_bg,
                c.del_fg,
            ),
            AudioDiffKind::SpectralModified => (
                i18n.pick("两侧频谱变更", "Spectral Changed (L≠R)"),
                c.mod_gutter,
                c.mod_bg,
                c.mod_fg,
            ),
            AudioDiffKind::GainOrPhaseShift => (
                i18n.pick("两侧增益/相位偏移", "Gain / Phase Shift"),
                c.move_gutter,
                c.move_bg,
                c.move_fg,
            ),
        };

        v_flex()
            .id(("audio-seg", idx))
            .w_full()
            .px(px(10.))
            .py(px(7.))
            .gap(px(4.))
            .cursor_pointer()
            .bg(if selected {
                c.selection_bg
            } else if idx % 2 == 1 {
                c.surface_editor
            } else {
                c.surface_panel
            })
            .border_b_1()
            .border_color(c.border_subtle)
            .on_click(cx.listener(move |this, _, _, cx| this.select_segment(idx, cx)))
            .child(
                h_flex()
                    .w_full()
                    .gap(px(8.))
                    .items_center()
                    .child(
                        div()
                            .text_xs()
                            .font_family("Cascadia Code")
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(c.text_primary)
                            .child(format!("{:.3}s – {:.3}s", seg.start_sec, seg.end_sec)),
                    )
                    .child(
                        h_flex()
                            .h(px(22.))
                            .px(px(7.))
                            .gap(px(5.))
                            .rounded(px(4.))
                            .bg(badge_bg)
                            .border_1()
                            .border_color(dot_color.opacity(0.35))
                            .items_center()
                            .flex_shrink_0()
                            .child(status_dot(dot_color))
                            .child(
                                div()
                                    .text_size(px(11.))
                                    .line_height(relative(1.))
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(badge_fg)
                                    .whitespace_nowrap()
                                    .child(kind_label),
                            ),
                    )
                    .child(div().flex_1())
                    .child(
                        div()
                            .text_xs()
                            .font_family("Cascadia Code")
                            .text_color(c.text_secondary)
                            .child(format!(
                                "Δ {:.1} dB · {:.0} Hz",
                                seg.peak_delta_db, seg.dominant_freq_hz
                            )),
                    ),
            )
            .child(
                div()
                    .text_xs()
                    .text_color(c.text_secondary)
                    .child(seg.description.clone()),
            )
            .into_any_element()
    }
}

impl Render for AudioView {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let c = self.rt.colors;
        let i18n = self.rt.i18n();

        v_flex()
            .size_full()
            .bg(c.surface_editor)
            .overflow_hidden()
            .child(self.render_path_bar(cx))
            .child(hairline_h(&c))
            .child(self.render_toolbar(cx))
            .child(hairline_h(&c))
            .when_some(self.last_error.clone(), |col, err| {
                col.child(
                    h_flex()
                        .w_full()
                        .flex_shrink_0()
                        .px(px(12.))
                        .py(px(6.))
                        .gap(px(8.))
                        .items_center()
                        .bg(c.conflict_bg)
                        .border_b_1()
                        .border_color(c.conflict_border)
                        .child(icon_14(IconName::TriangleAlert, c.conflict_fg))
                        .child(div().text_xs().text_color(c.conflict_fg).child(err)),
                )
            })
            .child(
                div()
                    .id("audio-view-scroll")
                    .flex_1()
                    .min_h_0()
                    .w_full()
                    .overflow_y_scroll()
                    .p(px(12.))
                    .child(match &self.report {
                        Some(report) => v_flex()
                            .w_full()
                            .gap(px(12.))
                            .child(self.render_kpi_and_digests(report))
                            .child(self.render_waveform_section(report))
                            .child(self.render_spectrogram_section(report, cx))
                            .child(self.render_bottom_split(report, cx))
                            .into_any_element(),
                        None => v_flex()
                            .w_full()
                            .py(px(48.))
                            .items_center()
                            .justify_center()
                            .gap(px(10.))
                            .child(icon_16(IconName::AudioWaveform, c.accent))
                            .child(
                                div()
                                    .text_sm()
                                    .text_color(c.text_secondary)
                                    .child(if self.is_loading {
                                        i18n.pick(
                                            "正在解码音频并生成 STFT 频谱差异热力图...",
                                            "Decoding audio and computing STFT spectrogram heatmap...",
                                        )
                                    } else {
                                        i18n.pick(
                                            "选择左右音频文件或点击「WAV 示例」开始对比",
                                            "Select left & right audio files or click 'Demo WAV' to start",
                                        )
                                    }),
                            )
                            .into_any_element(),
                    }),
            )
    }
}

fn build_waveform_cache(report: &AudioCompareReport) -> CachedWaveformData {
    let duration_secs = report
        .left_waveform
        .duration_secs
        .max(report.right_waveform.duration_secs)
        .max(1e-6);
    CachedWaveformData {
        left_bins: Arc::from(report.left_waveform.bins.as_slice()),
        right_bins: Arc::from(report.right_waveform.bins.as_slice()),
        left_rms: Arc::from(report.left_waveform.rms_bins.as_slice()),
        right_rms: Arc::from(report.right_waveform.rms_bins.as_slice()),
        duration_secs,
        diff_bands: report
            .diff_segments
            .iter()
            .map(|s| (s.start_sec, s.end_sec, s.kind))
            .collect::<Vec<_>>()
            .into(),
    }
}

fn encode_payload(report: AudioCompareReport, is_demo: bool, demo_swapped: bool) -> LoadedAudioPayload {
    let diff_heatmap_render = rgba_to_render_image_direct(
        report.diff_heatmap.width,
        report.diff_heatmap.height,
        &report.diff_heatmap.rgba,
    );
    let left_spec_img = render_spectrogram_rgba(&report.left_spectrogram);
    let right_spec_img = render_spectrogram_rgba(&report.right_spectrogram);
    let left_spec_render = rgba_vec_to_render_image_direct(
        left_spec_img.width,
        left_spec_img.height,
        left_spec_img.rgba,
    );
    let right_spec_render = rgba_vec_to_render_image_direct(
        right_spec_img.width,
        right_spec_img.height,
        right_spec_img.rgba,
    );
    let waveform_cache = build_waveform_cache(&report);
    LoadedAudioPayload {
        report,
        waveform_cache,
        diff_heatmap_render,
        left_spec_render,
        right_spec_render,
        is_demo,
        demo_swapped,
    }
}

fn render_kpi_card(
    label: &str,
    value: String,
    sub: String,
    value_color: Hsla,
    c: &DiffThemeColors,
) -> impl IntoElement {
    v_flex()
        .flex_1()
        .min_w_0()
        .px(px(10.))
        .py(px(8.))
        .gap(px(2.))
        .rounded(px(6.))
        .bg(c.surface_panel)
        .border_1()
        .border_color(c.border_default)
        .child(
            div()
                .text_xs()
                .text_color(c.text_muted)
                .truncate()
                .child(label.to_string()),
        )
        .child(
            div()
                .text_base()
                .font_family("Cascadia Code")
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(value_color)
                .truncate()
                .child(value),
        )
        .child(
            div()
                .text_xs()
                .font_family("Cascadia Code")
                .text_color(c.text_secondary)
                .truncate()
                .child(sub),
        )
}

fn render_kv_diff_row(
    key: &str,
    left: &str,
    right: &str,
    locale: Locale,
    c: &DiffThemeColors,
) -> impl IntoElement {
    let changed = left != right;
    let status = if changed {
        SideDiffStatus::Modified
    } else {
        SideDiffStatus::Same
    };
    h_flex()
        .w_full()
        .px(px(10.))
        .py(px(5.))
        .gap(px(8.))
        .items_center()
        .bg(if changed { c.mod_bg } else { c.surface_panel })
        .border_b_1()
        .border_color(c.border_subtle)
        .child(
            div()
                .w(px(112.))
                .flex_shrink_0()
                .text_xs()
                .text_color(c.text_muted)
                .truncate()
                .child(key.to_string()),
        )
        .child(
            div()
                .flex_1()
                .min_w_0()
                .text_xs()
                .font_family("Cascadia Code")
                .text_color(c.text_primary)
                .truncate()
                .child(left.to_string()),
        )
        .child(hairline_v(c))
        .child(
            div()
                .flex_1()
                .min_w_0()
                .text_xs()
                .font_family("Cascadia Code")
                .text_color(if changed { c.mod_fg } else { c.text_primary })
                .truncate()
                .child(right.to_string()),
        )
        .child(
            div()
                .w(px(96.))
                .flex_shrink_0()
                .flex()
                .justify_end()
                .child(side_diff_badge_compact(status, locale, c)),
        )
}

const fn diff_kind_to_side_status(kind: DiffKind) -> SideDiffStatus {
    match kind {
        DiffKind::Added => SideDiffStatus::RightOnly,
        DiffKind::Removed => SideDiffStatus::LeftOnly,
        DiffKind::Modified => SideDiffStatus::Modified,
        DiffKind::Moved => SideDiffStatus::Moved,
        DiffKind::Conflict => SideDiffStatus::Conflict,
        DiffKind::Unchanged => SideDiffStatus::Same,
    }
}

fn render_tag_diff_row(
    row: &AudioTagDiffRow,
    locale: Locale,
    c: &DiffThemeColors,
) -> impl IntoElement {
    let (bg, r_fg) = match row.kind {
        DiffKind::Added => (c.add_bg, c.add_fg),
        DiffKind::Removed => (c.del_bg, c.del_fg),
        DiffKind::Modified => (c.mod_bg, c.mod_fg),
        _ => (c.surface_panel, c.text_primary),
    };

    h_flex()
        .w_full()
        .px(px(10.))
        .py(px(5.))
        .gap(px(8.))
        .items_center()
        .bg(bg)
        .border_b_1()
        .border_color(c.border_subtle)
        .child(
            div()
                .w(px(84.))
                .flex_shrink_0()
                .text_xs()
                .font_family("Cascadia Code")
                .text_color(c.text_muted)
                .truncate()
                .child(row.key.clone()),
        )
        .child(
            div()
                .flex_1()
                .min_w_0()
                .text_xs()
                .text_color(if row.kind == DiffKind::Removed {
                    c.del_fg
                } else {
                    c.text_primary
                })
                .truncate()
                .child(row.left.clone().unwrap_or_else(|| "—".into())),
        )
        .child(hairline_v(c))
        .child(
            div()
                .flex_1()
                .min_w_0()
                .text_xs()
                .text_color(r_fg)
                .truncate()
                .child(row.right.clone().unwrap_or_else(|| "—".into())),
        )
        .child(
            div()
                .w(px(96.))
                .flex_shrink_0()
                .flex()
                .justify_end()
                .child(side_diff_badge_compact(
                    diff_kind_to_side_status(row.kind),
                    locale,
                    c,
                )),
        )
}

fn legend_chip(label: &str, color: Hsla, c: &DiffThemeColors) -> impl IntoElement {
    h_flex()
        .gap(px(4.))
        .items_center()
        .child(status_dot(color))
        .child(
            div()
                .text_xs()
                .text_color(c.text_secondary)
                .child(label.to_string()),
        )
}

fn axis_tick(label: &str, c: &DiffThemeColors) -> impl IntoElement {
    div()
        .text_xs()
        .font_family("Cascadia Code")
        .text_color(c.text_muted)
        .child(label.to_string())
}

fn short_hash(hex: &str) -> String {
    match hex.get(..16) {
        Some(prefix) if hex.len() > 16 => format!("{prefix}…"),
        _ => hex.to_string(),
    }
}

fn uri_to_display_path(uri: &VfsUri) -> String {
    uri.local_path()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|| uri.to_string())
}

fn parse_local_audio_path(raw: &str) -> PathBuf {
    if let Ok(uri) = VfsUri::parse(raw)
        && let Some(local) = uri.local_path()
    {
        return local.to_path_buf();
    }
    PathBuf::from(raw)
}

#[cfg(test)]
mod tests {
    use gpui_kit::{DevicePixels, Size};
    use lc_media::{build_demo_wav_pair, compare_audio_bytes};

    use super::{encode_payload, short_hash};

    #[test]
    fn demo_audio_payload_builds_direct_spectrogram_render_images_and_waveform_cache() {
        let (left_wav, right_wav) = build_demo_wav_pair();
        let report =
            compare_audio_bytes("left.wav", &left_wav, "right.wav", &right_wav).unwrap();
        let expected_w = report.diff_heatmap.width as i32;
        let expected_h = report.diff_heatmap.height as i32;
        let payload = encode_payload(report, true, false);

        let diff_img = payload
            .diff_heatmap_render
            .as_ref()
            .expect("direct diff heatmap RenderImage");
        assert_eq!(diff_img.frame_count(), 1);
        assert_eq!(
            diff_img.size(0),
            Size {
                width: DevicePixels(expected_w),
                height: DevicePixels(expected_h),
            }
        );
        assert!(payload.left_spec_render.is_some());
        assert!(payload.right_spec_render.is_some());

        assert_eq!(
            payload.waveform_cache.left_bins.len(),
            payload.report.left_waveform.bins.len()
        );
        assert_eq!(
            payload.waveform_cache.right_bins.len(),
            payload.report.right_waveform.bins.len()
        );
        assert_eq!(
            payload.waveform_cache.diff_bands.len(),
            payload.report.diff_segments.len()
        );
        assert_eq!(short_hash("0123456789abcdef9999"), "0123456789abcdef…");
        assert_eq!(short_hash("短"), "短");
    }
}
