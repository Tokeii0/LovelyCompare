//! Flagship Android APK Forensic Comparison View (`ApkView`) built on GPUI Kit 1.1.
//!
//! Powered by `lc_apk` (100% pure Rust) and `lc_diff` (Universal Syntax Highlighting + diff):
//! - Dual `.apk` path bar (`InputState`, Enter-to-load, native `FolderOpen` file pickers) with
//!   Swap Left<->Right, async background analysis (`cx.background_executor()`), instant built-in
//!   Demo APK pair (`build_demo_apk_pair`), and one-click HTML / Markdown / JSON forensic report
//!   export.
//! - 4 Segmented Sub-Tabs:
//!   1. **Overview & Signature**: Repackaging Alert banner, forensic verdict & metadata table,
//!      7-category size breakdown horizontal bars, v1/v2/v3/v3.1 schemes & X.509 certificate cards.
//!   2. **Manifest & Permissions**: Dangerous permission & exported component diff cards +
//!      side-by-side XML syntax-highlighted decoded `AndroidManifest.xml` diff (`uniform_list`).
//!   3. **DEX Classes & Methods**: Multi-DEX similarity metrics (Composite / String Jaccard /
//!      Dalvik Opcode Fingerprint), status & search filters, virtualized class/method delta list,
//!      and interactive side-by-side **Smali Disassembly Diff** panel with syntax highlighting.
//!   4. **Files & Native `.so`**: Native `.so` ABI + ELF arch breakdown, `resources.arsc` summary,
//!      category/status/search filters, virtualized archive entry diff list with one-click
//!      `VfsUri::zip` inner-file drill-down (`TextCompare` / `ImageCompare` / `HexCompare`).

use std::fmt::Write as _;
use std::ops::Range;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use gpui_kit::assets::IconName;
use gpui_kit::component::button::{Button, ButtonVariants as _};
use gpui_kit::component::input::{Input, InputEvent, InputState};
use gpui_kit::component::{Disableable as _, Sizable as _, h_flex, v_flex};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use lc_apk::{
    ApkCertificateInfo, ApkCompareReport, ApkEntryCategory, ApkSignatureInfo, DexMethodDiff,
    SignatureDiffStatus, build_demo_apk_pair, compare_apk_bytes, compare_apk_files,
    export_apk_html, export_apk_json, export_apk_markdown,
};
use lc_core::{DiffKind, Locale, SessionProfile, VfsUri};
use lc_diff::{
    AlignedRow, DiffResult, InlineTag, SyntaxSpan, diff_text_default, highlight_lines,
};
use uuid::Uuid;

use crate::state::{FocusedLineDetail, TabKind};
use crate::theme::DiffThemeColors;
use crate::ui::diff_scrollbar::{
    DiffScrollbarState, DiffTrackKind, DiffTrackSegment, diff_scrollbar_header_cap,
    render_diff_scrollbar, segments_from_diff_kinds, segments_from_statuses,
};
use crate::ui::file_picker::{FileFilter, pick_file_async, pick_folder_async};
use crate::ui::syntax_render::build_styled_code_line;
use crate::ui::view_bridge::{ViewEvent, ViewRuntimeContext};
use crate::ui::{
    BTN_CHIP_H, BTN_SUBTAB_H, LcButtonExt as _, SideDiffStatus, hairline_h, hairline_v, icon_14,
    icon_15, icon_16, icon_18, side_diff_badge, side_diff_badge_compact, side_diff_short,
    status_dot,
};

const MANIFEST_ROW_HEIGHT_PX: f32 = 22.0;
const SMALI_ROW_HEIGHT_PX: f32 = 22.0;
const DEX_ROW_HEIGHT_PX: f32 = 28.0;
const FILE_ROW_HEIGHT_PX: f32 = 34.0;
const SEARCH_DEBOUNCE_MS: u64 = 140;

const APK_PICK_FILTERS: &[FileFilter] = &[
    FileFilter::new(
        "Android APK / DEX / Unpacked ZIP",
        &["apk", "aab", "xapk", "dex", "zip"],
    ),
    FileFilter::new(
        "Android Package (.apk / .aab / .xapk)",
        &["apk", "aab", "xapk"],
    ),
    FileFilter::new("Dalvik Bytecode (.dex)", &["dex"]),
    FileFilter::new("Unpacked DEX Bundle (.zip)", &["zip"]),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ApkSubTab {
    OverviewSignature,
    ManifestPermissions,
    DexClasses,
    FilesNative,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DexStatusFilter {
    All,
    DiffsOnly,
    SameOnly,
    Added,
    Removed,
    Modified,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FileStatusFilter {
    All,
    DiffsOnly,
    SameOnly,
    Added,
    Removed,
    Modified,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExportFormat {
    Html,
    Markdown,
    Json,
}

#[derive(Debug, Clone)]
enum DexDisplayRow {
    ClassHeader {
        class_name: String,
        kind: DiffKind,
        summary: String,
        method_diff_idx: Option<usize>,
    },
    MemberDelta {
        label: String,
        detail: String,
        kind: DiffKind,
        method_diff_idx: Option<usize>,
    },
}

struct PreparedSmaliDiff {
    diff_result: DiffResult,
    left_syntax: Vec<Vec<SyntaxSpan>>,
    right_syntax: Vec<Vec<SyntaxSpan>>,
    smali_segments: Arc<[DiffTrackSegment]>,
}

struct PreparedApkReport {
    report: ApkCompareReport,
    manifest_diff_result: DiffResult,
    manifest_segments: Arc<[DiffTrackSegment]>,
    left_xml_syntax: Vec<Vec<SyntaxSpan>>,
    right_xml_syntax: Vec<Vec<SyntaxSpan>>,
    default_method_diff_idx: Option<usize>,
    initial_smali_diff: Option<PreparedSmaliDiff>,
    is_demo: bool,
    left_disk_path: Option<PathBuf>,
    right_disk_path: Option<PathBuf>,
}

/// GPUI view entity for Android APK/AAB/XAPK forensic comparison (Manifest, DEX, SO, Signatures).
pub struct ApkView {
    pub tab_id: Uuid,
    pub profile: SessionProfile,
    pub rt: ViewRuntimeContext,

    left_path_input: Entity<InputState>,
    right_path_input: Entity<InputState>,
    dex_search_input: Entity<InputState>,
    file_search_input: Entity<InputState>,

    active_tab: ApkSubTab,
    dex_filter: DexStatusFilter,
    file_status_filter: FileStatusFilter,
    file_category_filter: Option<ApkEntryCategory>,

    is_loading: bool,
    load_generation: u64,
    last_error: Option<String>,
    is_demo: bool,
    demo_swapped: bool,
    demo_temp_paths: Option<(PathBuf, PathBuf)>,

    left_disk_path: Option<PathBuf>,
    right_disk_path: Option<PathBuf>,

    report: Option<ApkCompareReport>,
    manifest_diff_result: Option<DiffResult>,
    cached_manifest_segments: Arc<[DiffTrackSegment]>,
    left_xml_syntax: Vec<Vec<SyntaxSpan>>,
    right_xml_syntax: Vec<Vec<SyntaxSpan>>,
    selected_manifest_row: Option<usize>,

    filtered_dex_rows: Vec<DexDisplayRow>,
    cached_dex_segments: Arc<[DiffTrackSegment]>,
    selected_dex_visible_ix: Option<usize>,
    filtered_file_indices: Vec<usize>,
    cached_files_segments: Arc<[DiffTrackSegment]>,

    selected_method_diff_idx: Option<usize>,
    smali_panel_expanded: bool,
    smali_diff_result: Option<DiffResult>,
    cached_smali_segments: Arc<[DiffTrackSegment]>,
    left_smali_syntax: Vec<Vec<SyntaxSpan>>,
    right_smali_syntax: Vec<Vec<SyntaxSpan>>,
    selected_smali_row: Option<usize>,
    is_loading_smali: bool,

    dex_search_gen: u64,
    file_search_gen: u64,
    smali_diff_gen: u64,

    manifest_scroll: UniformListScrollHandle,
    manifest_scrollbar_state: DiffScrollbarState,
    dex_scroll: UniformListScrollHandle,
    dex_scrollbar_state: DiffScrollbarState,
    smali_scroll: UniformListScrollHandle,
    smali_scrollbar_state: DiffScrollbarState,
    files_scroll: UniformListScrollHandle,
    files_scrollbar_state: DiffScrollbarState,

    _subscriptions: Vec<Subscription>,
}

impl EventEmitter<ViewEvent> for ApkView {}

impl ApkView {
    /// Backing forensic analysis engine crate linked for this view.
    pub const ENGINE_CRATE: &'static str = lc_apk::CRATE_NAME;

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

        let left_path_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("app.apk | classes.dex | unpacked_dex.zip | unpacked_dir/ (Left)")
                .default_value(initial_left)
        });
        let right_path_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("app-v2.apk | classes.dex | unpacked_dex_v2.zip | unpacked_dir/ (Right)")
                .default_value(initial_right)
        });
        let dex_search_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("Filter DEX classes or methods (e.g. ApiClient, AdInjector)...")
        });
        let file_search_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("Filter archive entries (e.g. libcore.so, assets/, classes)...")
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
        let sub_dex_search = cx.subscribe_in(
            &dex_search_input,
            window,
            |this, _, ev: &InputEvent, _window, cx| match ev {
                InputEvent::PressEnter { .. } => {
                    this.rebuild_dex_rows(cx);
                    cx.notify();
                }
                InputEvent::Change => {
                    this.schedule_dex_search_rebuild(cx);
                }
                _ => {}
            },
        );
        let sub_file_search = cx.subscribe_in(
            &file_search_input,
            window,
            |this, _, ev: &InputEvent, _window, cx| match ev {
                InputEvent::PressEnter { .. } => {
                    this.rebuild_file_indices(cx);
                    cx.notify();
                }
                InputEvent::Change => {
                    this.schedule_file_search_rebuild(cx);
                }
                _ => {}
            },
        );

        let has_both_profile_paths = profile.left.is_some() && profile.right.is_some();

        let view = Self {
            tab_id,
            profile,
            rt,
            left_path_input,
            right_path_input,
            dex_search_input,
            file_search_input,
            active_tab: ApkSubTab::OverviewSignature,
            dex_filter: DexStatusFilter::All,
            file_status_filter: FileStatusFilter::All,
            file_category_filter: None,
            is_loading: false,
            load_generation: 0,
            last_error: None,
            is_demo: false,
            demo_swapped: false,
            demo_temp_paths: None,
            left_disk_path: None,
            right_disk_path: None,
            report: None,
            manifest_diff_result: None,
            cached_manifest_segments: Arc::from([]),
            left_xml_syntax: Vec::new(),
            right_xml_syntax: Vec::new(),
            selected_manifest_row: None,
            filtered_dex_rows: Vec::new(),
            cached_dex_segments: Arc::from([]),
            selected_dex_visible_ix: None,
            filtered_file_indices: Vec::new(),
            cached_files_segments: Arc::from([]),
            selected_method_diff_idx: None,
            smali_panel_expanded: true,
            smali_diff_result: None,
            cached_smali_segments: Arc::from([]),
            left_smali_syntax: Vec::new(),
            right_smali_syntax: Vec::new(),
            selected_smali_row: None,
            is_loading_smali: false,
            dex_search_gen: 0,
            file_search_gen: 0,
            smali_diff_gen: 0,
            manifest_scroll: UniformListScrollHandle::new(),
            manifest_scrollbar_state: DiffScrollbarState::new(),
            dex_scroll: UniformListScrollHandle::new(),
            dex_scrollbar_state: DiffScrollbarState::new(),
            smali_scroll: UniformListScrollHandle::new(),
            smali_scrollbar_state: DiffScrollbarState::new(),
            files_scroll: UniformListScrollHandle::new(),
            files_scrollbar_state: DiffScrollbarState::new(),
            _subscriptions: vec![sub_left, sub_right, sub_dex_search, sub_file_search],
        };

        // Defer initial analysis until after shell subscribes to `EventEmitter<ViewEvent>`.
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
        self.rt = rt;
        if self.report.is_some() {
            self.emit_status_and_ai(cx);
        }
        cx.notify();
    }

    /// Update either the Left (`is_right = false`) or Right (`is_right = true`) APK/AAB/XAPK path
    /// in place and reload/re-compare when both sides are populated.
    pub fn set_side_path(
        &mut self,
        is_right: bool,
        path: PathBuf,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let display = path.to_string_lossy().into_owned();
        if is_right {
            self.profile.right = Some(VfsUri::from_local_path(&path));
            self.right_path_input
                .update(cx, |s, cx| s.set_value(display, window, cx));
        } else {
            self.profile.left = Some(VfsUri::from_local_path(&path));
            self.left_path_input
                .update(cx, |s, cx| s.set_value(display, window, cx));
        }
        let both_ready = !self.left_path_input.read(cx).value().trim().is_empty()
            && !self.right_path_input.read(cx).value().trim().is_empty();
        if both_ready {
            self.load_from_inputs(cx);
        } else {
            cx.notify();
        }
    }

    /// Replace both Left and Right APK/AAB/XAPK paths in place and reload once.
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
        self.load_from_inputs(cx);
    }

    fn load_from_inputs(&mut self, cx: &mut Context<Self>) {
        let i18n = self.rt.i18n();
        let left_raw = self.left_path_input.read(cx).value().trim().to_string();
        let right_raw = self.right_path_input.read(cx).value().trim().to_string();

        if left_raw.is_empty() || right_raw.is_empty() {
            let msg = i18n
                .pick(
                    "请输入左侧和右侧 .apk / .dex / 脱壳 .zip 或目录路径，或点击“加载示例”",
                    "Enter both left and right .apk / .dex / unpacked .zip or folder paths, or click Load Demo",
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

        let left_path = parse_local_apk_path(&left_raw);
        let right_path = parse_local_apk_path(&right_raw);

        self.profile.left = Some(VfsUri::from_local_path(&left_path));
        self.profile.right = Some(VfsUri::from_local_path(&right_path));
        self.load_generation += 1;
        let generation = self.load_generation;
        self.is_loading = true;
        self.last_error = None;
        self.demo_temp_paths = None;

        cx.emit(ViewEvent::UpdateStatus {
            tab_id: self.tab_id,
            badge: Some(i18n.pick("分析中", "Analyzing").into()),
            summary: format!(
                "{} {} <-> {}",
                i18n.pick("正在解析 APK 归档与 DEX 字节码:", "Analyzing APKs & DEX:"),
                left_path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("left.apk"),
                right_path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("right.apk"),
            ),
            encoding_eol: Some("APK / AXML / DEX".into()),
            dirty: false,
        });
        cx.notify();

        let l_clone = left_path.clone();
        let r_clone = right_path.clone();
        let bg = cx.background_executor().spawn(async move {
            let report = compare_apk_files(&l_clone, &r_clone)?;
            Ok::<PreparedApkReport, lc_apk::ApkError>(prepare_apk_report(
                report,
                false,
                Some(l_clone),
                Some(r_clone),
            ))
        });

        cx.spawn(async move |this, cx| {
            let res = bg.await;
            let _ = this.update(cx, |view, cx| {
                if view.load_generation != generation {
                    return;
                }
                view.is_loading = false;
                match res {
                    Ok(prepared) => {
                        view.apply_prepared_report(prepared, cx);
                    }
                    Err(err) => {
                        let msg = err.to_string();
                        view.last_error = Some(msg.clone());
                        cx.emit(ViewEvent::LogOperation(format!("APK analysis error: {msg}")));
                        cx.emit(ViewEvent::Toast {
                            is_error: true,
                            message: msg,
                        });
                        cx.notify();
                    }
                }
            });
        })
        .detach();
    }

    fn load_demo_pair(&mut self, swapped: bool, cx: &mut Context<Self>) {
        let i18n = self.rt.i18n();
        self.load_generation += 1;
        let generation = self.load_generation;
        self.is_loading = true;
        self.last_error = None;
        self.demo_swapped = swapped;
        self.demo_temp_paths = None;

        cx.emit(ViewEvent::UpdateStatus {
            tab_id: self.tab_id,
            badge: Some(i18n.pick("示例加载中", "Loading Demo").into()),
            summary: i18n
                .pick(
                    "正在构建并解析内置真实二进制 APK 取证示例对...",
                    "Building and analyzing built-in binary APK forensic demo pair...",
                )
                .into(),
            encoding_eol: Some("APK Demo".into()),
            dirty: false,
        });
        cx.notify();

        let bg = cx.background_executor().spawn(async move {
            let (left_bytes, right_bytes) = build_demo_apk_pair();
            let report = if swapped {
                compare_apk_bytes(
                    "app-v1.1.0-repacked.apk",
                    &right_bytes,
                    "app-v1.0.0-official.apk",
                    &left_bytes,
                )?
            } else {
                compare_apk_bytes(
                    "app-v1.0.0-official.apk",
                    &left_bytes,
                    "app-v1.1.0-repacked.apk",
                    &right_bytes,
                )?
            };
            Ok::<PreparedApkReport, lc_apk::ApkError>(prepare_apk_report(report, true, None, None))
        });

        cx.spawn(async move |this, cx| {
            let res = bg.await;
            let _ = this.update(cx, |view, cx| {
                if view.load_generation != generation {
                    return;
                }
                view.is_loading = false;
                match res {
                    Ok(prepared) => {
                        view.apply_prepared_report(prepared, cx);
                    }
                    Err(err) => {
                        let msg = err.to_string();
                        view.last_error = Some(msg.clone());
                        cx.emit(ViewEvent::Toast {
                            is_error: true,
                            message: msg,
                        });
                        cx.notify();
                    }
                }
            });
        })
        .detach();
    }

    fn swap_sides(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let left_val = self.left_path_input.read(cx).value().to_string();
        let right_val = self.right_path_input.read(cx).value().to_string();
        if left_val.trim().is_empty() && right_val.trim().is_empty() && self.is_demo {
            let next_swapped = !self.demo_swapped;
            self.load_demo_pair(next_swapped, cx);
            return;
        }
        self.left_path_input.update(cx, |s, cx| {
            s.set_value(right_val, window, cx);
        });
        self.right_path_input.update(cx, |s, cx| {
            s.set_value(left_val, window, cx);
        });
        if !self.left_path_input.read(cx).value().trim().is_empty()
            && !self.right_path_input.read(cx).value().trim().is_empty()
        {
            self.load_from_inputs(cx);
        } else {
            cx.notify();
        }
    }

    fn browse_apk_file(&mut self, is_left: bool, window: &mut Window, cx: &mut Context<Self>) {
        let i18n = self.rt.i18n();
        let title = if is_left {
            i18n.pick(
                "选择左侧 APK / DEX / 脱壳 ZIP 文件",
                "Select Left APK / DEX / Unpacked ZIP",
            )
        } else {
            i18n.pick(
                "选择右侧 APK / DEX / 脱壳 ZIP 文件",
                "Select Right APK / DEX / Unpacked ZIP",
            )
        };
        pick_file_async(title, APK_PICK_FILTERS, window, cx, move |this, path, window, cx| {
            let text = path.to_string_lossy().into_owned();
            if is_left {
                this.left_path_input.update(cx, |state, cx| {
                    state.set_value(text, window, cx);
                });
            } else {
                this.right_path_input.update(cx, |state, cx| {
                    state.set_value(text, window, cx);
                });
            }
            let both_ready = !this.left_path_input.read(cx).value().trim().is_empty()
                && !this.right_path_input.read(cx).value().trim().is_empty();
            if both_ready {
                this.load_from_inputs(cx);
            } else {
                cx.notify();
            }
        });
    }

    fn browse_apk_folder(&mut self, is_left: bool, window: &mut Window, cx: &mut Context<Self>) {
        let i18n = self.rt.i18n();
        let title = if is_left {
            i18n.pick("选择左侧脱壳 DEX / APK 目录", "Select Left Unpacked DEX / APK Folder")
        } else {
            i18n.pick("选择右侧脱壳 DEX / APK 目录", "Select Right Unpacked DEX / APK Folder")
        };
        pick_folder_async(title, window, cx, move |this, path, window, cx| {
            let text = path.to_string_lossy().into_owned();
            if is_left {
                this.left_path_input.update(cx, |state, cx| {
                    state.set_value(text, window, cx);
                });
            } else {
                this.right_path_input.update(cx, |state, cx| {
                    state.set_value(text, window, cx);
                });
            }
            let both_ready = !this.left_path_input.read(cx).value().trim().is_empty()
                && !this.right_path_input.read(cx).value().trim().is_empty();
            if both_ready {
                this.load_from_inputs(cx);
            } else {
                cx.notify();
            }
        });
    }

    fn update_selected_dex_visible_ix(&mut self) {
        self.selected_dex_visible_ix = self.selected_method_diff_idx.and_then(|sel| {
            self.filtered_dex_rows.iter().position(|row| match row {
                DexDisplayRow::ClassHeader {
                    method_diff_idx, ..
                }
                | DexDisplayRow::MemberDelta {
                    method_diff_idx, ..
                } => *method_diff_idx == Some(sel),
            })
        });
    }

    fn select_method_diff(&mut self, method_idx: Option<usize>, cx: &mut Context<Self>) {
        if self.selected_method_diff_idx == method_idx
            && (self.smali_diff_result.is_some() || self.is_loading_smali)
        {
            return;
        }
        self.selected_method_diff_idx = method_idx;
        self.selected_smali_row = None;
        self.update_selected_dex_visible_ix();
        self.smali_diff_gen = self.smali_diff_gen.wrapping_add(1);
        let generation = self.smali_diff_gen;

        self.smali_diff_result = None;
        self.left_smali_syntax.clear();
        self.right_smali_syntax.clear();
        self.cached_smali_segments = Arc::from([]);

        let method = method_idx
            .and_then(|idx| self.report.as_ref()?.dex_diff.method_diffs.get(idx))
            .cloned();

        let Some(method) = method else {
            self.is_loading_smali = false;
            cx.notify();
            return;
        };

        self.is_loading_smali = true;
        cx.notify();

        let bg = cx
            .background_executor()
            .spawn(async move { prepare_smali_method_diff(&method) });

        cx.spawn(async move |this, cx| {
            let prepared = bg.await;
            let _ = this.update(cx, |view, cx| {
                if view.smali_diff_gen != generation {
                    return;
                }
                view.is_loading_smali = false;
                view.smali_diff_result = Some(prepared.diff_result);
                view.left_smali_syntax = prepared.left_syntax;
                view.right_smali_syntax = prepared.right_syntax;
                view.cached_smali_segments = prepared.smali_segments;
                cx.notify();
            });
        })
        .detach();
    }

    fn apply_prepared_report(&mut self, prepared: PreparedApkReport, cx: &mut Context<Self>) {
        self.is_demo = prepared.is_demo;
        self.left_disk_path = prepared.left_disk_path;
        self.right_disk_path = prepared.right_disk_path;
        self.left_xml_syntax = prepared.left_xml_syntax;
        self.right_xml_syntax = prepared.right_xml_syntax;
        self.manifest_diff_result = Some(prepared.manifest_diff_result);
        self.cached_manifest_segments = prepared.manifest_segments;
        let is_dex_only_pack = prepared.report.left.manifest.is_none()
            && prepared.report.right.manifest.is_none()
            && (prepared.report.dex_diff.left_class_count > 0
                || prepared.report.dex_diff.right_class_count > 0);
        if is_dex_only_pack {
            self.active_tab = ApkSubTab::DexClasses;
        }
        self.report = Some(prepared.report);
        self.selected_manifest_row = None;

        // Apply precomputed default Smali diff from background thread & cancel any stale Smali job.
        self.smali_diff_gen = self.smali_diff_gen.wrapping_add(1);
        self.is_loading_smali = false;
        self.selected_method_diff_idx = prepared.default_method_diff_idx;
        self.selected_smali_row = None;
        if let Some(p) = prepared.initial_smali_diff {
            self.smali_diff_result = Some(p.diff_result);
            self.left_smali_syntax = p.left_syntax;
            self.right_smali_syntax = p.right_syntax;
            self.cached_smali_segments = p.smali_segments;
        } else {
            self.smali_diff_result = None;
            self.left_smali_syntax.clear();
            self.right_smali_syntax.clear();
            self.cached_smali_segments = Arc::from([]);
        }

        self.rebuild_dex_rows(cx);
        self.rebuild_file_indices(cx);
        self.emit_status_and_ai(cx);

        if let Some(report) = &self.report {
            let i18n = self.rt.i18n();
            cx.emit(ViewEvent::LogOperation(format!(
                "{}: {} <-> {} (DEX {:.1}%, +{} -{} ~{}, repackaging_alert={})",
                i18n.pick("APK 分析完成", "APK analysis complete"),
                report.left.file_name,
                report.right.file_name,
                report.dex_diff.dex_similarity * 100.0,
                report.entry_summary.added,
                report.entry_summary.removed,
                report.entry_summary.modified,
                report.signature_diff.repackaging_alert,
            )));
        }

        cx.notify();
    }

    fn emit_status_and_ai(&self, cx: &mut Context<Self>) {
        let Some(report) = &self.report else {
            return;
        };
        let i18n = self.rt.i18n();
        let is_dex_only = report.left.manifest.is_none()
            && report.right.manifest.is_none()
            && (report.dex_diff.left_class_count > 0 || report.dex_diff.right_class_count > 0);
        let pkg = report
            .right
            .manifest
            .as_ref()
            .or(report.left.manifest.as_ref())
            .map(|m| m.package.as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or(if is_dex_only {
                "DEX Pack"
            } else {
                "unknown.package"
            });

        let badge = if report.signature_diff.repackaging_alert {
            Some(i18n.pick("疑似二次打包", "Repackaging Alert").to_string())
        } else if self.is_demo {
            Some(i18n.pick("内置示例", "Demo").to_string())
        } else if is_dex_only {
            Some("DEX".to_string())
        } else {
            Some("APK".to_string())
        };

        let summary = if is_dex_only {
            if i18n.locale() == Locale::ZhCn {
                format!(
                    "DEX ({} ↔ {} 类) · 相似度 {:.1}% · 体积 {} · 文件 右增+{} 左独-{} 改~{}",
                    report.dex_diff.left_class_count,
                    report.dex_diff.right_class_count,
                    report.dex_diff.dex_similarity * 100.0,
                    format_signed_bytes(report.size_delta),
                    report.entry_summary.added,
                    report.entry_summary.removed,
                    report.entry_summary.modified,
                )
            } else {
                format!(
                    "DEX ({} <-> {} classes) | Similarity {:.1}% | Size {} | Entries R+{} L-{} ~{}",
                    report.dex_diff.left_class_count,
                    report.dex_diff.right_class_count,
                    report.dex_diff.dex_similarity * 100.0,
                    format_signed_bytes(report.size_delta),
                    report.entry_summary.added,
                    report.entry_summary.removed,
                    report.entry_summary.modified,
                )
            }
        } else if i18n.locale() == Locale::ZhCn {
            format!(
                "{pkg} · 体积 {} · DEX 相似度 {:.1}% · 右增危险权限 +{} · 文件 右增+{} 左独-{} 改~{}",
                format_signed_bytes(report.size_delta),
                report.dex_diff.dex_similarity * 100.0,
                report.manifest_diff.new_dangerous_permissions.len(),
                report.entry_summary.added,
                report.entry_summary.removed,
                report.entry_summary.modified,
            )
        } else {
            format!(
                "{pkg} | Size {} | DEX {:.1}% | R+{} Dangerous | Entries R+{} L-{} ~{}",
                format_signed_bytes(report.size_delta),
                report.dex_diff.dex_similarity * 100.0,
                report.manifest_diff.new_dangerous_permissions.len(),
                report.entry_summary.added,
                report.entry_summary.removed,
                report.entry_summary.modified,
            )
        };

        let schemes = format!(
            "L[{}] -> R[{}]",
            format_schemes_short(&report.left.signature),
            format_schemes_short(&report.right.signature)
        );

        cx.emit(ViewEvent::UpdateStatus {
            tab_id: self.tab_id,
            badge,
            summary,
            encoding_eol: Some(schemes),
            dirty: false,
        });

        cx.emit(ViewEvent::UpdateAiContext {
            label: format!("APK: {} <-> {}", report.left.file_name, report.right.file_name),
            diff_text: build_ai_forensic_summary(report),
        });
    }

    fn schedule_dex_search_rebuild(&mut self, cx: &mut Context<Self>) {
        self.dex_search_gen = self.dex_search_gen.wrapping_add(1);
        let generation = self.dex_search_gen;
        cx.spawn(async move |this, cx| {
            cx.background_executor()
                .timer(Duration::from_millis(SEARCH_DEBOUNCE_MS))
                .await;
            let _ = this.update(cx, |view, cx| {
                if view.dex_search_gen != generation {
                    return;
                }
                view.rebuild_dex_rows(cx);
                cx.notify();
            });
        })
        .detach();
    }

    fn schedule_file_search_rebuild(&mut self, cx: &mut Context<Self>) {
        self.file_search_gen = self.file_search_gen.wrapping_add(1);
        let generation = self.file_search_gen;
        cx.spawn(async move |this, cx| {
            cx.background_executor()
                .timer(Duration::from_millis(SEARCH_DEBOUNCE_MS))
                .await;
            let _ = this.update(cx, |view, cx| {
                if view.file_search_gen != generation {
                    return;
                }
                view.rebuild_file_indices(cx);
                cx.notify();
            });
        })
        .detach();
    }

    fn rebuild_dex_rows(&mut self, cx: &App) {
        self.dex_search_gen = self.dex_search_gen.wrapping_add(1);
        let query = self
            .dex_search_input
            .read(cx)
            .value()
            .trim()
            .to_ascii_lowercase();
        let Some(report) = &self.report else {
            self.filtered_dex_rows.clear();
            self.cached_dex_segments = Arc::from([]);
            self.selected_dex_visible_ix = None;
            return;
        };
        self.filtered_dex_rows = flatten_dex_rows(&report.dex_diff, self.dex_filter, &query);
        let dex_count = self.filtered_dex_rows.len();
        self.cached_dex_segments = segments_from_statuses(
            dex_count,
            self.filtered_dex_rows.iter().map(|row| match row {
                DexDisplayRow::ClassHeader { kind, .. }
                | DexDisplayRow::MemberDelta { kind, .. } => {
                    DiffTrackKind::from_diff_kind(*kind)
                }
            }),
        )
        .into();
        self.update_selected_dex_visible_ix();
    }

    fn rebuild_file_indices(&mut self, cx: &App) {
        self.file_search_gen = self.file_search_gen.wrapping_add(1);
        let query = self
            .file_search_input
            .read(cx)
            .value()
            .trim()
            .to_ascii_lowercase();
        let Some(report) = &self.report else {
            self.filtered_file_indices.clear();
            self.cached_files_segments = Arc::from([]);
            return;
        };
        self.filtered_file_indices = report
            .entries
            .iter()
            .enumerate()
            .filter(|(_, e)| {
                if let Some(cat) = self.file_category_filter
                    && e.category != cat
                {
                    return false;
                }
                let status_ok = match self.file_status_filter {
                    FileStatusFilter::All => true,
                    FileStatusFilter::DiffsOnly => e.status != DiffKind::Unchanged,
                    FileStatusFilter::SameOnly => e.status == DiffKind::Unchanged,
                    FileStatusFilter::Added => e.status == DiffKind::Added,
                    FileStatusFilter::Removed => e.status == DiffKind::Removed,
                    FileStatusFilter::Modified => e.status == DiffKind::Modified,
                };
                if !status_ok {
                    return false;
                }
                query.is_empty() || e.path.to_ascii_lowercase().contains(&query)
            })
            .map(|(ix, _)| ix)
            .collect();

        let file_count = self.filtered_file_indices.len();
        self.cached_files_segments = segments_from_statuses(
            file_count,
            self.filtered_file_indices.iter().map(|&idx| {
                report
                    .entries
                    .get(idx)
                    .and_then(|e| DiffTrackKind::from_diff_kind(e.status))
            }),
        )
        .into();
    }

    fn export_report(&self, format: ExportFormat, cx: &mut Context<Self>) {
        let i18n = self.rt.i18n();
        let Some(report) = self.report.clone() else {
            cx.emit(ViewEvent::Toast {
                is_error: true,
                message: i18n
                    .pick("暂无可导出的 APK 分析报告", "No APK report available to export")
                    .into(),
            });
            return;
        };

        let theme_id = self.rt.theme_id;
        let locale = self.rt.locale;
        let ext = match format {
            ExportFormat::Html => "html",
            ExportFormat::Markdown => "md",
            ExportFormat::Json => "json",
        };
        let pkg_slug = report
            .right
            .manifest
            .as_ref()
            .or(report.left.manifest.as_ref())
            .map(|m| m.package.replace(['.', '/', '\\', ' '], "_"))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "apk_forensic".to_string());
        let out_path = std::env::temp_dir().join(format!(
            "lovelycompare_apk_{pkg_slug}_{}.{ext}",
            chrono::Local::now().format("%Y%m%d_%H%M%S")
        ));

        let bg = cx.background_executor().spawn(async move {
            let content_res: Result<String, String> = match format {
                ExportFormat::Html => Ok(export_apk_html(&report, theme_id, locale)),
                ExportFormat::Markdown => Ok(export_apk_markdown(&report)),
                ExportFormat::Json => {
                    export_apk_json(&report).map_err(|e| format!("Export serialization failed: {e}"))
                }
            };
            content_res
                .and_then(|content| {
                    std::fs::write(&out_path, content)
                        .map_err(|e| format!("Export write failed: {e}"))
                })
                .map(|()| out_path)
        });

        cx.spawn(async move |this, cx| {
            let res = bg.await;
            let _ = this.update(cx, |this, cx| {
                let i18n = this.rt.i18n();
                match res {
                    Ok(out_path) => {
                        let msg = format!(
                            "{}: {}",
                            i18n.pick("已导出 APK 报告", "Exported APK report"),
                            out_path.display()
                        );
                        cx.emit(ViewEvent::LogOperation(msg.clone()));
                        cx.emit(ViewEvent::Toast {
                            is_error: false,
                            message: msg,
                        });
                    }
                    Err(err) => {
                        cx.emit(ViewEvent::Toast {
                            is_error: true,
                            message: err,
                        });
                    }
                }
            });
        })
        .detach();
    }

    fn ensure_zip_backing_paths(&mut self) -> Result<(PathBuf, PathBuf), String> {
        if let (Some(l), Some(r)) = (&self.left_disk_path, &self.right_disk_path) {
            return Ok((l.clone(), r.clone()));
        }
        if let Some((l, r)) = &self.demo_temp_paths {
            if l.exists() && r.exists() {
                return Ok((l.clone(), r.clone()));
            }
        }
        if self.is_demo {
            let (left_bytes, right_bytes) = build_demo_apk_pair();
            let (l_bytes, r_bytes, l_name, r_name) = if self.demo_swapped {
                (
                    right_bytes,
                    left_bytes,
                    "lovelycompare_demo_repacked.apk",
                    "lovelycompare_demo_official.apk",
                )
            } else {
                (
                    left_bytes,
                    right_bytes,
                    "lovelycompare_demo_official.apk",
                    "lovelycompare_demo_repacked.apk",
                )
            };
            let dir = std::env::temp_dir().join("lovelycompare_apk_demo");
            std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
            let l_path = dir.join(l_name);
            let r_path = dir.join(r_name);
            std::fs::write(&l_path, &l_bytes).map_err(|e| e.to_string())?;
            std::fs::write(&r_path, &r_bytes).map_err(|e| e.to_string())?;
            self.demo_temp_paths = Some((l_path.clone(), r_path.clone()));
            return Ok((l_path, r_path));
        }
        Err("No backing APK paths on disk".to_string())
    }

    fn open_inner_entry_compare(&mut self, entry_idx: usize, cx: &mut Context<Self>) {
        let Some(entry) = self.report.as_ref().and_then(|r| r.entries.get(entry_idx)).cloned() else {
            return;
        };
        let (left_apk, right_apk) = match self.ensure_zip_backing_paths() {
            Ok(pair) => pair,
            Err(err) => {
                cx.emit(ViewEvent::Toast {
                    is_error: true,
                    message: err,
                });
                return;
            }
        };

        let make_entry_uri = |root: &PathBuf| -> VfsUri {
            if root.is_dir() {
                VfsUri::from_local_path(root.join(&entry.path))
            } else if root
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("dex"))
            {
                VfsUri::from_local_path(root)
            } else {
                VfsUri::zip(root, &entry.path)
            }
        };
        let left_uri = entry.left_uncompressed.map(|_| make_entry_uri(&left_apk));
        let right_uri = entry.right_uncompressed.map(|_| make_entry_uri(&right_apk));

        let tab_kind = infer_inner_tab_kind(&entry.path);
        let short_name = entry
            .path
            .rsplit('/')
            .next()
            .unwrap_or(&entry.path)
            .to_string();

        cx.emit(ViewEvent::LogOperation(format!(
            "Opening inner APK entry '{}' in {:?}",
            entry.path, tab_kind
        )));
        cx.emit(ViewEvent::OpenCompare {
            kind: tab_kind,
            left: left_uri,
            right: right_uri,
            base: None,
            output: None,
            title: Some(format!("APK: {short_name}")),
        });
    }

    fn emit_manifest_row_detail(&self, row_ix: usize, cx: &mut Context<Self>) {
        if let Some(diff) = &self.manifest_diff_result {
            emit_diff_row_detail(diff, row_ix, cx);
        }
    }

    fn emit_smali_row_detail(&self, row_ix: usize, cx: &mut Context<Self>) {
        if let Some(diff) = &self.smali_diff_result {
            emit_diff_row_detail(diff, row_ix, cx);
        }
    }

    // ========================================================================
    // Rendering: Top Path Bar + 40px Sub-Tab Toolbar
    // ========================================================================

    fn render_path_bar(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let c = self.rt.colors;
        let i18n = self.rt.i18n();
        let loading = self.is_loading;

        h_flex()
            .h(px(40.))
            .w_full()
            .flex_shrink_0()
            .px(px(10.))
            .gap(px(6.))
            .bg(c.surface_panel)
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
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(c.text_muted)
                            .child("L"),
                    )
                    .child(div().flex_1().min_w_0().child(Input::new(&self.left_path_input).small().cleanable(true)))
                    .child(
                        Button::new("apk-browse-left")
                            .ghost()
                            .lc_icon()
                            .icon(IconName::FileArchive)
                            .tooltip(i18n.pick(
                                "选择左侧 APK / DEX / 脱壳 ZIP",
                                "Browse Left APK / DEX / Unpacked ZIP",
                            ))
                            .disabled(loading)
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.browse_apk_file(true, window, cx);
                            })),
                    )
                    .child(
                        Button::new("apk-browse-dir-left")
                            .ghost()
                            .lc_icon()
                            .icon(IconName::FolderOpen)
                            .tooltip(i18n.pick(
                                "选择左侧脱壳 DEX / APK 文件夹",
                                "Browse Left Unpacked DEX / APK Folder",
                            ))
                            .disabled(loading)
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.browse_apk_folder(true, window, cx);
                            })),
                    ),
            )
            .child(
                Button::new("apk-swap-sides")
                    .ghost()
                    .lc_icon()
                    .icon(IconName::ArrowLeftRight)
                    .disabled(loading)
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.swap_sides(window, cx);
                    })),
            )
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
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(c.text_muted)
                            .child("R"),
                    )
                    .child(div().flex_1().min_w_0().child(Input::new(&self.right_path_input).small().cleanable(true)))
                    .child(
                        Button::new("apk-browse-right")
                            .ghost()
                            .lc_icon()
                            .icon(IconName::FileArchive)
                            .tooltip(i18n.pick(
                                "选择右侧 APK / DEX / 脱壳 ZIP",
                                "Browse Right APK / DEX / Unpacked ZIP",
                            ))
                            .disabled(loading)
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.browse_apk_file(false, window, cx);
                            })),
                    )
                    .child(
                        Button::new("apk-browse-dir-right")
                            .ghost()
                            .lc_icon()
                            .icon(IconName::FolderOpen)
                            .tooltip(i18n.pick(
                                "选择右侧脱壳 DEX / APK 文件夹",
                                "Browse Right Unpacked DEX / APK Folder",
                            ))
                            .disabled(loading)
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.browse_apk_folder(false, window, cx);
                            })),
                    ),
            )
            .child(
                Button::new("apk-analyze-btn")
                    .primary()
                    .lc_action()
                    .icon(IconName::Play)
                    .label(i18n.t("apk.compare_now"))
                    .disabled(loading)
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.load_from_inputs(cx);
                    })),
            )
            .child(
                Button::new("apk-demo-btn")
                    .secondary()
                    .lc_toolbar()
                    .icon(IconName::Smartphone)
                    .label(i18n.pick("加载示例", "Load Demo"))
                    .disabled(loading)
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.load_demo_pair(false, cx);
                    })),
            )
    }

    fn render_toolbar(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let c = self.rt.colors;
        let i18n = self.rt.i18n();
        let locale = i18n.locale();
        let has_report = self.report.is_some();

        let repack_alert = self
            .report
            .as_ref()
            .is_some_and(|r| r.signature_diff.repackaging_alert);
        let new_danger_cnt = self
            .report
            .as_ref()
            .map(|r| r.manifest_diff.new_dangerous_permissions.len())
            .unwrap_or(0);
        let dex_changes = self
            .report
            .as_ref()
            .map(|r| {
                r.dex_diff.added_classes.len()
                    + r.dex_diff.removed_classes.len()
                    + r.dex_diff.modified_classes.len()
            })
            .unwrap_or(0);
        let file_changes = self
            .report
            .as_ref()
            .map(|r| {
                r.entry_summary.added + r.entry_summary.removed + r.entry_summary.modified
            })
            .unwrap_or(0);

        h_flex()
            .h(px(40.))
            .w_full()
            .flex_shrink_0()
            .px(px(10.))
            .gap(px(8.))
            .bg(c.surface_toolbar)
            .items_center()
            .justify_between()
            .child(
                h_flex()
                    .gap(px(5.))
                    .items_center()
                    .child(self.render_subtab_pill(
                        "apk-tab-overview",
                        ApkSubTab::OverviewSignature,
                        IconName::ShieldCheck,
                        i18n.pick("概览与签名", "Overview & Signature"),
                        if repack_alert {
                            Some(("!".into(), c.danger))
                        } else {
                            None
                        },
                        cx,
                    ))
                    .child(self.render_subtab_pill(
                        "apk-tab-manifest",
                        ApkSubTab::ManifestPermissions,
                        IconName::FileDiff,
                        i18n.pick("Manifest & 权限", "Manifest & Permissions"),
                        if new_danger_cnt > 0 {
                            let tag = if locale == Locale::ZhCn {
                                format!("右+{new_danger_cnt}")
                            } else {
                                format!("R+{new_danger_cnt}")
                            };
                            Some((tag.into(), c.danger))
                        } else {
                            None
                        },
                        cx,
                    ))
                    .child(self.render_subtab_pill(
                        "apk-tab-dex",
                        ApkSubTab::DexClasses,
                        IconName::Code,
                        i18n.pick("DEX 类与方法", "DEX Classes & Methods"),
                        if dex_changes > 0 {
                            Some((dex_changes.to_string().into(), c.accent))
                        } else {
                            None
                        },
                        cx,
                    ))
                    .child(self.render_subtab_pill(
                        "apk-tab-files",
                        ApkSubTab::FilesNative,
                        IconName::FileArchive,
                        i18n.pick("文件与 Native .so", "Files & Native .so"),
                        if file_changes > 0 {
                            Some((file_changes.to_string().into(), c.text_muted))
                        } else {
                            None
                        },
                        cx,
                    )),
            )
            .child(
                h_flex()
                    .gap(px(5.))
                    .items_center()
                    .flex_shrink_0()
                    .when(self.is_demo && has_report, |el| {
                        el.child(
                            div()
                                .h(px(22.))
                                .px(px(7.))
                                .rounded(px(4.))
                                .bg(c.accent_subtle)
                                .flex()
                                .items_center()
                                .text_size(px(11.))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(c.accent)
                                .whitespace_nowrap()
                                .child(i18n.pick("内置示例", "Binary Demo")),
                        )
                    })
                    .child(
                        div()
                            .text_xs()
                            .text_color(c.text_muted)
                            .px(px(2.))
                            .whitespace_nowrap()
                            .child(i18n.pick("导出:", "Export:")),
                    )
                    .child(
                        Button::new("apk-export-html")
                            .ghost()
                            .lc_toolbar()
                            .icon(IconName::Download)
                            .label("HTML")
                            .disabled(!has_report)
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.export_report(ExportFormat::Html, cx);
                            })),
                    )
                    .child(
                        Button::new("apk-export-md")
                            .ghost()
                            .lc_toolbar()
                            .label("MD")
                            .disabled(!has_report)
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.export_report(ExportFormat::Markdown, cx);
                            })),
                    )
                    .child(
                        Button::new("apk-export-json")
                            .ghost()
                            .lc_toolbar()
                            .label("JSON")
                            .disabled(!has_report)
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.export_report(ExportFormat::Json, cx);
                            })),
                    ),
            )
    }

    fn render_subtab_pill(
        &self,
        id: &'static str,
        tab: ApkSubTab,
        icon: IconName,
        label: &'static str,
        badge: Option<(SharedString, Hsla)>,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let c = self.rt.colors;
        let active = self.active_tab == tab;
        let bg = if active { c.accent_subtle } else { c.surface_panel };
        let border = if active { c.accent } else { c.border_default };
        let fg = if active { c.text_primary } else { c.text_secondary };
        let ic = if active { c.accent } else { c.text_muted };

        h_flex()
            .id(id)
            .h(px(BTN_SUBTAB_H))
            .px(px(10.))
            .gap(px(6.))
            .rounded(px(6.))
            .bg(bg)
            .border_1()
            .border_color(border)
            .hover(|s| s.bg(c.surface_hover))
            .cursor_pointer()
            .items_center()
            .flex_shrink_0()
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |this, _, _, cx| {
                    this.active_tab = tab;
                    cx.notify();
                }),
            )
            .child(icon_15(icon, ic))
            .child(
                div()
                    .text_size(px(12.5))
                    .line_height(relative(1.))
                    .font_weight(if active {
                        FontWeight::SEMIBOLD
                    } else {
                        FontWeight::MEDIUM
                    })
                    .text_color(fg)
                    .whitespace_nowrap()
                    .child(label),
            )
            .when_some(badge, |el, (txt, color)| {
                el.child(
                    div()
                        .h(px(18.))
                        .px(px(5.))
                        .rounded(px(4.))
                        .bg(color.opacity(0.18))
                        .flex()
                        .items_center()
                        .text_size(px(10.5))
                        .line_height(relative(1.))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(color)
                        .whitespace_nowrap()
                        .child(txt),
                )
            })
    }

    // ========================================================================
    // Tab 1: Overview & Signature
    // ========================================================================

    fn render_overview_tab(&self, report: &ApkCompareReport) -> impl IntoElement {
        let c = self.rt.colors;
        let i18n = self.rt.i18n();
        let lm = report.left.manifest.as_ref();
        let rm = report.right.manifest.as_ref();

        let max_cat_bytes = report
            .category_deltas
            .iter()
            .map(|d| d.left_uncompressed.max(d.right_uncompressed))
            .max()
            .unwrap_or(1)
            .max(1);

        div()
            .id("apk-overview-scroll")
            .flex_1()
            .min_h_0()
            .w_full()
            .overflow_y_scroll()
            .child(
                v_flex()
                    .w_full()
                    .p(px(14.))
                    .gap(px(12.))
                    // 1. Repackaging Alert Banner (when signing certificates differ or one side unsigned)
                    .when(report.signature_diff.repackaging_alert, |el| {
                        let left_fp = report
                            .left
                            .signature
                            .certificates
                            .first()
                            .map(|cert| cert.sha256_fingerprint.as_str())
                            .unwrap_or("Unsigned");
                        let right_fp = report
                            .right
                            .signature
                            .certificates
                            .first()
                            .map(|cert| cert.sha256_fingerprint.as_str())
                            .unwrap_or("Unsigned");

                        el.child(
                            v_flex()
                                .w_full()
                                .flex_shrink_0()
                                .p(px(12.))
                                .gap(px(8.))
                                .rounded(px(6.))
                                .bg(c.del_bg)
                                .border_1()
                                .border_color(c.danger)
                        .child(
                            h_flex()
                                .gap(px(8.))
                                .items_center()
                                .justify_between()
                                .child(
                                    h_flex()
                                        .gap(px(8.))
                                        .items_center()
                                        .child(icon_18(IconName::TriangleAlert, c.danger))
                                        .child(
                                            div()
                                                .text_size(px(16.))
                                                .font_weight(FontWeight::SEMIBOLD)
                                                .text_color(c.del_fg)
                                                .child(format!(
                                                    "{} — {}",
                                                    i18n.t("apk.repackaging_alert"),
                                                    sig_status_label(
                                                        report.signature_diff.status,
                                                        i18n.locale()
                                                    )
                                                )),
                                        ),
                                )
                                .child(
                                    div()
                                        .h(px(22.))
                                        .px(px(8.))
                                        .rounded(px(4.))
                                        .bg(c.danger)
                                        .flex()
                                        .items_center()
                                        .text_xs()
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(c.accent_fg)
                                        .child("HIGH RISK"),
                                ),
                        )
                        .child(
                            v_flex()
                                .gap(px(2.))
                                .text_xs()
                                .text_color(c.text_primary)
                                .child(format!("L Cert SHA-256: {left_fp}"))
                                .child(format!("R Cert SHA-256: {right_fp}")),
                        )
                        .when(!report.forensic_verdict.risk_flags.is_empty(), |box_el| {
                            box_el.child(h_flex().flex_wrap().gap(px(6.)).children(
                                report.forensic_verdict.risk_flags.iter().map(|flag| {
                                    div()
                                        .px(px(7.))
                                        .py(px(2.))
                                        .rounded(px(4.))
                                        .bg(c.surface_panel)
                                        .border_1()
                                        .border_color(c.danger.opacity(0.6))
                                        .text_size(px(11.))
                                        .text_color(c.del_fg)
                                        .child(flag.clone())
                                }),
                            ))
                        }),
                )
            })
            // 2. KPI Metrics Strip
            .child(
                h_flex()
                    .w_full()
                    .flex_shrink_0()
                    .gap(px(8.))
                    .items_stretch()
                    .child(kpi_card(
                        i18n.t("apk.size_delta"),
                        format_signed_bytes(report.size_delta),
                        format!(
                            "L {} -> R {}",
                            format_bytes(report.left.file_size),
                            format_bytes(report.right.file_size)
                        ),
                        if report.size_delta > 0 {
                            c.mod_fg
                        } else if report.size_delta < 0 {
                            c.add_fg
                        } else {
                            c.text_primary
                        },
                        &c,
                    ))
                    .child(kpi_card(
                        i18n.pick("DEX 综合相似度", "DEX Similarity"),
                        format!("{:.1}%", report.dex_diff.dex_similarity * 100.0),
                        format!(
                            "Op {:.0}% / Str {:.0}%",
                            report.dex_diff.opcode_similarity * 100.0,
                            report.dex_diff.string_similarity * 100.0
                        ),
                        c.accent,
                        &c,
                    ))
                    .child(kpi_card(
                        i18n.pick("右侧新增危险权限", "New Dangerous Perms (R)"),
                        if i18n.locale() == Locale::ZhCn {
                            format!("右增 +{}", report.manifest_diff.new_dangerous_permissions.len())
                        } else {
                            format!("R+{}", report.manifest_diff.new_dangerous_permissions.len())
                        },
                        format!(
                            "L {} -> R {}",
                            lm.map(|m| m.permissions.len()).unwrap_or(0),
                            rm.map(|m| m.permissions.len()).unwrap_or(0)
                        ),
                        if report.manifest_diff.new_dangerous_permissions.is_empty() {
                            c.success
                        } else {
                            c.danger
                        },
                        &c,
                    ))
                    .child(kpi_card(
                        i18n.pick("右侧新增导出组件", "New Exported Comp. (R)"),
                        if i18n.locale() == Locale::ZhCn {
                            format!("右增 +{}", report.manifest_diff.new_exported_components.len())
                        } else {
                            format!("R+{}", report.manifest_diff.new_exported_components.len())
                        },
                        format!(
                            "L {} -> R {}",
                            lm.map(|m| m.components.len()).unwrap_or(0),
                            rm.map(|m| m.components.len()).unwrap_or(0)
                        ),
                        if report.manifest_diff.new_exported_components.is_empty() {
                            c.text_primary
                        } else {
                            c.warning
                        },
                        &c,
                    ))
                    .child(kpi_card(
                        i18n.pick("文件变更统计", "Archive Entry Diffs"),
                        format_side_pair(
                            report.entry_summary.added,
                            report.entry_summary.removed,
                            i18n.locale(),
                        ),
                        if i18n.locale() == Locale::ZhCn {
                            format!(
                                "两侧修改 ~{} · 相同 {} (共 {})",
                                report.entry_summary.modified,
                                report.entry_summary.unchanged,
                                report.entry_summary.total,
                            )
                        } else {
                            format!(
                                "Changed ~{} · Same {} ({} total)",
                                report.entry_summary.modified,
                                report.entry_summary.unchanged,
                                report.entry_summary.total,
                            )
                        },
                        c.text_primary,
                        &c,
                    )),
            )
            // 3. Package / SDK / Security Metadata + Chain-of-Custody Card
            .child(
                v_flex()
                    .w_full()
                    .flex_shrink_0()
                    .rounded(px(6.))
                    .bg(c.surface_panel)
                    .border_1()
                    .border_color(c.border_default)
                    .overflow_hidden()
                    .child(card_header(
                        IconName::Info,
                        i18n.pick("包信息、SDK 策略与取证哈希", "Package Metadata, SDK & Chain-of-Custody"),
                        None,
                        &c,
                    ))
                    .child(hairline_h(&c))
                    .child(
                        h_flex()
                            .h(px(26.))
                            .w_full()
                            .flex_shrink_0()
                            .px(px(10.))
                            .gap(px(10.))
                            .bg(c.surface_gutter)
                            .border_b_1()
                            .border_color(c.border_subtle)
                            .items_center()
                            .text_xs()
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(c.text_muted)
                            .child(div().w(px(156.)).flex_shrink_0().child(i18n.pick("属性", "Field")))
                            .child(
                                h_flex()
                                    .flex_1()
                                    .w_0()
                                    .min_w_0()
                                    .gap(px(5.))
                                    .items_center()
                                    .child(status_dot(c.del_gutter))
                                    .child(i18n.pick("左侧 (Baseline)", "Left (Baseline)")),
                            )
                            .child(
                                h_flex()
                                    .flex_1()
                                    .w_0()
                                    .min_w_0()
                                    .gap(px(5.))
                                    .items_center()
                                    .child(status_dot(c.add_gutter))
                                    .child(i18n.pick("右侧 (Target)", "Right (Target)")),
                            )
                            .child(div().w(px(124.)).flex_shrink_0().child(i18n.pick("状态", "Status"))),
                    )
                    .child(meta_compare_row(
                        i18n.t("apk.package_id"),
                        lm.map(|m| m.package.as_str()).unwrap_or("-"),
                        rm.map(|m| m.package.as_str()).unwrap_or("-"),
                        report.manifest_diff.package_changed,
                        false,
                        i18n.locale(),
                        &c,
                    ))
                    .child(meta_compare_row(
                        i18n.t("apk.version_info"),
                        &format_manifest_version(lm),
                        &format_manifest_version(rm),
                        report.manifest_diff.version_code_changed
                            || report.manifest_diff.version_name_changed,
                        false,
                        i18n.locale(),
                        &c,
                    ))
                    .child(meta_compare_row(
                        i18n.t("apk.sdk_levels"),
                        &format_manifest_sdks(lm),
                        &format_manifest_sdks(rm),
                        report.manifest_diff.min_sdk_changed
                            || report.manifest_diff.target_sdk_changed
                            || report.manifest_diff.compile_sdk_changed,
                        false,
                        i18n.locale(),
                        &c,
                    ))
                    .child(meta_compare_row(
                        "debuggable / allowBackup",
                        &format_manifest_flags(lm),
                        &format_manifest_flags(rm),
                        report.manifest_diff.debuggable_changed
                            || report.manifest_diff.allow_backup_changed,
                        rm.and_then(|m| m.debuggable) == Some(true),
                        i18n.locale(),
                        &c,
                    ))
                    .child(meta_compare_row(
                        "APK SHA-256",
                        &report.left.sha256,
                        &report.right.sha256,
                        report.left.sha256 != report.right.sha256,
                        false,
                        i18n.locale(),
                        &c,
                    ))
                    .child(meta_compare_row(
                        "APK BLAKE3",
                        &report.left.blake3,
                        &report.right.blake3,
                        report.left.blake3 != report.right.blake3,
                        false,
                        i18n.locale(),
                        &c,
                    )),
            )
            // 4. 7-Category Size Breakdown Horizontal Bars
            .child(
                v_flex()
                    .w_full()
                    .flex_shrink_0()
                    .rounded(px(6.))
                    .bg(c.surface_panel)
                    .border_1()
                    .border_color(c.border_default)
                    .overflow_hidden()
                    .child(card_header(
                        IconName::Layers,
                        i18n.pick("7 分类体积拆解 (解压字节)", "7-Category Size Breakdown (Uncompressed)"),
                        Some(format_signed_bytes(report.uncompressed_size_delta)),
                        &c,
                    ))
                    .child(hairline_h(&c))
                    .child(
                        v_flex()
                            .w_full()
                            .p(px(10.))
                            .gap(px(8.))
                            .children(report.category_deltas.iter().map(|cat| {
                                let l_ratio = (cat.left_uncompressed as f32 / max_cat_bytes as f32)
                                    .clamp(0.0, 1.0);
                                let r_ratio = (cat.right_uncompressed as f32 / max_cat_bytes as f32)
                                    .clamp(0.0, 1.0);
                                let delta_color = if cat.uncompressed_delta > 0 {
                                    c.mod_fg
                                } else if cat.uncompressed_delta < 0 {
                                    c.add_fg
                                } else {
                                    c.text_muted
                                };

                                h_flex()
                                    .w_full()
                                    .gap(px(10.))
                                    .items_center()
                                    .child(
                                        div()
                                            .w(px(136.))
                                            .flex_shrink_0()
                                            .text_xs()
                                            .font_weight(FontWeight::MEDIUM)
                                            .text_color(c.text_primary)
                                            .child(category_label(cat.category, i18n.locale())),
                                    )
                                    .child(
                                        div()
                                            .w(px(62.))
                                            .flex_shrink_0()
                                            .text_xs()
                                            .text_color(c.text_muted)
                                            .child(format!("{} -> {}", cat.left_count, cat.right_count)),
                                    )
                                    // Dual flat horizontal comparison bar (Left vs Right)
                                    .child(
                                        v_flex()
                                            .flex_1()
                                            .min_w_0()
                                            .gap(px(3.))
                                            .child(
                                                div()
                                                    .w_full()
                                                    .h(px(6.))
                                                    .rounded(px(2.))
                                                    .bg(c.surface_editor)
                                                    .child(
                                                        div()
                                                            .h_full()
                                                            .w(relative(l_ratio))
                                                            .rounded(px(2.))
                                                            .bg(c.text_muted.opacity(0.65)),
                                                    ),
                                            )
                                            .child(
                                                div()
                                                    .w_full()
                                                    .h(px(6.))
                                                    .rounded(px(2.))
                                                    .bg(c.surface_editor)
                                                    .child(
                                                        div()
                                                            .h_full()
                                                            .w(relative(r_ratio))
                                                            .rounded(px(2.))
                                                            .bg(if cat.uncompressed_delta > 0 {
                                                                c.warning
                                                            } else {
                                                                c.accent
                                                            }),
                                                    ),
                                            ),
                                    )
                                    .child(
                                        div()
                                            .w(px(140.))
                                            .flex_shrink_0()
                                            .text_xs()
                                            .text_color(c.text_secondary)
                                            .child(format!(
                                                "{} -> {}",
                                                format_bytes(cat.left_uncompressed),
                                                format_bytes(cat.right_uncompressed)
                                            )),
                                    )
                                    .child(
                                        div()
                                            .w(px(82.))
                                            .flex_shrink_0()
                                            .text_xs()
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(delta_color)
                                            .child(format_signed_bytes(cat.uncompressed_delta)),
                                    )
                            })),
                    ),
            )
            // 5. Signature Schemes & X.509 Certificates Side-by-Side
            .child(
                h_flex()
                    .w_full()
                    .flex_shrink_0()
                    .gap(px(12.))
                    .items_stretch()
                    .child(render_signature_card(
                        i18n.pick("左侧签名方案与 X.509 证书", "Left Signature & X.509 Certificate"),
                        &report.left.file_name,
                        &report.left.signature,
                        c.del_gutter,
                        i18n.locale(),
                        &c,
                    ))
                    .child(render_signature_card(
                        i18n.pick("右侧签名方案与 X.509 证书", "Right Signature & X.509 Certificate"),
                        &report.right.file_name,
                        &report.right.signature,
                        c.add_gutter,
                        i18n.locale(),
                        &c,
                    )),
            ),
            )
    }

    // ========================================================================
    // Tab 2: Manifest & Permissions
    // ========================================================================

    fn render_manifest_tab(
        &self,
        report: &ApkCompareReport,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let c = self.rt.colors;
        let i18n = self.rt.i18n();
        let mdiff = &report.manifest_diff;

        let xml_row_count = self
            .manifest_diff_result
            .as_ref()
            .map(|d| d.rows.len())
            .unwrap_or(0);

        v_flex()
            .flex_1()
            .w_full()
            .min_h_0()
            // Top structured Permissions & Components cards
            .child(
                h_flex()
                    .w_full()
                    .h(px(196.))
                    .flex_shrink_0()
                    .p(px(10.))
                    .gap(px(10.))
                    .bg(c.surface_window)
                    // Permissions Card
                    .child(
                        v_flex()
                            .flex_1()
                            .w_0()
                            .min_w_0()
                            .h_full()
                            .rounded(px(6.))
                            .bg(c.surface_panel)
                            .border_1()
                            .border_color(c.border_default)
                            .overflow_hidden()
                            .child(card_header(
                                IconName::ShieldCheck,
                                i18n.t("apk.permissions"),
                                Some(if i18n.locale() == Locale::ZhCn {
                                    format!(
                                        "右增 +{} / 左独 -{} / 相同 {} ({} 高危)",
                                        mdiff.added_permissions.len(),
                                        mdiff.removed_permissions.len(),
                                        mdiff.unchanged_permissions.len(),
                                        mdiff.new_dangerous_permissions.len(),
                                    )
                                } else {
                                    format!(
                                        "R+{} / L-{} / Same {} ({} dangerous)",
                                        mdiff.added_permissions.len(),
                                        mdiff.removed_permissions.len(),
                                        mdiff.unchanged_permissions.len(),
                                        mdiff.new_dangerous_permissions.len(),
                                    )
                                }),
                                &c,
                            ))
                            .child(hairline_h(&c))
                            .child(
                                div()
                                    .id("apk-perms-scroll")
                                    .flex_1()
                                    .min_h_0()
                                    .w_full()
                                    .overflow_y_scroll()
                                    .child(
                                        v_flex()
                                            .w_full()
                                            .p(px(8.))
                                            .gap(px(4.))
                                            .children(mdiff.added_permissions.iter().map(|p| {
                                                permission_diff_row(&p.name, p.dangerous, DiffKind::Added, i18n.locale(), &c)
                                            }))
                                            .children(mdiff.removed_permissions.iter().map(|p| {
                                                permission_diff_row(&p.name, p.dangerous, DiffKind::Removed, i18n.locale(), &c)
                                            }))
                                            .children(mdiff.unchanged_permissions.iter().map(|p| {
                                                permission_diff_row(&p.name, p.dangerous, DiffKind::Unchanged, i18n.locale(), &c)
                                            })),
                                    ),
                            ),
                    )
                    // Components Card
                    .child(
                        v_flex()
                            .flex_1()
                            .w_0()
                            .min_w_0()
                            .h_full()
                            .rounded(px(6.))
                            .bg(c.surface_panel)
                            .border_1()
                            .border_color(c.border_default)
                            .overflow_hidden()
                            .child(card_header(
                                IconName::Layers,
                                i18n.t("apk.components"),
                                Some(if i18n.locale() == Locale::ZhCn {
                                    format!(
                                        "右增 +{} / 左独 -{} / 改 ~{} / 相同 {}",
                                        mdiff.added_components.len(),
                                        mdiff.removed_components.len(),
                                        mdiff.modified_components.len(),
                                        mdiff.unchanged_component_count
                                    )
                                } else {
                                    format!(
                                        "R+{} / L-{} / ~{} / Same {}",
                                        mdiff.added_components.len(),
                                        mdiff.removed_components.len(),
                                        mdiff.modified_components.len(),
                                        mdiff.unchanged_component_count
                                    )
                                }),
                                &c,
                            ))
                            .child(hairline_h(&c))
                            .child(
                                div()
                                    .id("apk-comps-scroll")
                                    .flex_1()
                                    .min_h_0()
                                    .w_full()
                                    .overflow_y_scroll()
                                    .child(
                                        v_flex()
                                            .w_full()
                                            .p(px(8.))
                                            .gap(px(4.))
                                            .children(mdiff.added_components.iter().map(|comp| {
                                                component_diff_row(
                                                    comp.kind.as_str(),
                                                    &comp.name,
                                                    DiffKind::Added,
                                                    comp.is_effectively_exported(),
                                                    None,
                                                    i18n.locale(),
                                                    &c,
                                                )
                                            }))
                                            .children(mdiff.modified_components.iter().map(|mc| {
                                                let exp_changed = mc.right_exported == Some(true);
                                                let detail = format!(
                                                    "exported: {} -> {}",
                                                    format_opt_bool(mc.left_exported),
                                                    format_opt_bool(mc.right_exported)
                                                );
                                                component_diff_row(
                                                    mc.kind.as_str(),
                                                    &mc.name,
                                                    DiffKind::Modified,
                                                    exp_changed,
                                                    Some(detail),
                                                    i18n.locale(),
                                                    &c,
                                                )
                                            }))
                                            .children(mdiff.removed_components.iter().map(|comp| {
                                                component_diff_row(
                                                    comp.kind.as_str(),
                                                    &comp.name,
                                                    DiffKind::Removed,
                                                    false,
                                                    None,
                                                    i18n.locale(),
                                                    &c,
                                                )
                                            })),
                                    ),
                            ),
                    ),
            )
            .child(hairline_h(&c))
            // Decoded AndroidManifest.xml side-by-side header
            .child(
                h_flex()
                    .h(px(30.))
                    .w_full()
                    .flex_shrink_0()
                    .px(px(10.))
                    .bg(c.surface_panel)
                    .items_center()
                    .justify_between()
                    .child(
                        h_flex()
                            .gap(px(6.))
                            .items_center()
                            .child(icon_14(IconName::Code, c.accent))
                            .child(
                                div()
                                    .text_xs()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(c.text_primary)
                                    .child(i18n.pick(
                                        "解码后 AndroidManifest.xml 语法高亮并排对比",
                                        "Decoded AndroidManifest.xml Side-by-Side Syntax Diff",
                                    )),
                            ),
                    )
                    .child(
                        h_flex()
                            .gap(px(10.))
                            .items_center()
                            .child(
                                h_flex()
                                    .gap(px(4.))
                                    .items_center()
                                    .child(status_dot(c.del_gutter))
                                    .child(
                                        div()
                                            .text_size(px(11.))
                                            .text_color(c.text_muted)
                                            .child(i18n.pick("左侧 (Baseline)", "Left")),
                                    ),
                            )
                            .child(
                                h_flex()
                                    .gap(px(4.))
                                    .items_center()
                                    .child(status_dot(c.add_gutter))
                                    .child(
                                        div()
                                            .text_size(px(11.))
                                            .text_color(c.text_muted)
                                            .child(i18n.pick("右侧 (Target)", "Right")),
                                    ),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(c.text_muted)
                                    .child(format!("{xml_row_count} lines")),
                            ),
                    ),
            )
            .child(hairline_h(&c))
            // Virtualized side-by-side XML diff pane + wide diff-overview scrollbar
            .child({
                let cursor_ratio = self.selected_manifest_row.and_then(|ix| {
                    (xml_row_count > 0)
                        .then(|| ((ix as f32 + 0.5) / xml_row_count as f32).clamp(0.0, 1.0))
                });
                h_flex()
                    .flex_1()
                    .w_full()
                    .min_h_0()
                    .overflow_hidden()
                    .bg(c.surface_editor)
                    .child(
                        div().flex_1().min_w_0().h_full().overflow_hidden().child(
                            uniform_list(
                                "apk-manifest-xml-list",
                                xml_row_count,
                                cx.processor(|this, range: Range<usize>, _window, cx| {
                                    range
                                        .map(|ix| this.render_manifest_xml_row(ix, cx))
                                        .collect::<Vec<_>>()
                                }),
                            )
                            .size_full()
                            .track_scroll(&self.manifest_scroll),
                        ),
                    )
                    .child(render_diff_scrollbar(
                        "apk-manifest-scrollbar",
                        &self.manifest_scroll,
                        &self.manifest_scrollbar_state,
                        xml_row_count,
                        MANIFEST_ROW_HEIGHT_PX,
                        self.cached_manifest_segments.clone(),
                        cursor_ratio,
                        &c,
                        cx,
                    ))
            })
    }

    fn render_manifest_xml_row(&self, row_ix: usize, cx: &mut Context<Self>) -> AnyElement {
        let c = self.rt.colors;
        let Some(diff) = &self.manifest_diff_result else {
            return div().h(px(MANIFEST_ROW_HEIGHT_PX)).into_any_element();
        };
        let Some(row) = diff.rows.get(row_ix) else {
            return div().h(px(MANIFEST_ROW_HEIGHT_PX)).into_any_element();
        };
        let is_selected = self.selected_manifest_row == Some(row_ix);

        let (l_bg, l_gutter) = manifest_side_colors(row, true, is_selected, &c);
        let (r_bg, r_gutter) = manifest_side_colors(row, false, is_selected, &c);

        let left_syn = row
            .left_line
            .and_then(|l| self.left_xml_syntax.get(l))
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let right_syn = row
            .right_line
            .and_then(|r| self.right_xml_syntax.get(r))
            .map(Vec::as_slice)
            .unwrap_or(&[]);

        let left_words: Vec<(Range<usize>, Hsla)> = row
            .inline
            .as_ref()
            .map(|inl| {
                inl.left_spans
                    .iter()
                    .filter(|s| s.tag != InlineTag::Equal)
                    .map(|s| (s.byte_range.clone(), c.del_word))
                    .collect()
            })
            .unwrap_or_default();
        let right_words: Vec<(Range<usize>, Hsla)> = row
            .inline
            .as_ref()
            .map(|inl| {
                inl.right_spans
                    .iter()
                    .filter(|s| s.tag != InlineTag::Equal)
                    .map(|s| (s.byte_range.clone(), c.add_word))
                    .collect()
            })
            .unwrap_or_default();

        let left_styled = build_styled_code_line(
            row.left_text.as_deref().unwrap_or(""),
            left_syn,
            &left_words,
            c.text_primary,
            &c.syntax,
        );
        let right_styled = build_styled_code_line(
            row.right_text.as_deref().unwrap_or(""),
            right_syn,
            &right_words,
            c.text_primary,
            &c.syntax,
        );

        h_flex()
            .id(("apk-xml-row", row_ix))
            .h(px(MANIFEST_ROW_HEIGHT_PX))
            .w_full()
            .items_center()
            .cursor_pointer()
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |this, _, _, cx| {
                    this.selected_manifest_row = Some(row_ix);
                    this.emit_manifest_row_detail(row_ix, cx);
                    cx.notify();
                }),
            )
            // Left pane
            .child(
                h_flex()
                    .flex_1()
                    .w_0()
                    .min_w_0()
                    .h_full()
                    .bg(l_bg)
                    .items_center()
                    .overflow_hidden()
                    .child(div().w(px(3.)).h_full().bg(l_gutter).flex_shrink_0())
                    .child(
                        div()
                            .w(px(38.))
                            .h_full()
                            .px(px(6.))
                            .flex_shrink_0()
                            .flex()
                            .items_center()
                            .justify_end()
                            .bg(c.surface_gutter)
                            .border_r_1()
                            .border_color(c.border_subtle)
                            .text_size(px(11.))
                            .text_color(c.text_muted)
                            .child(
                                row.left_line
                                    .map(|n| (n + 1).to_string())
                                    .unwrap_or_default(),
                            ),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .px(px(8.))
                            .text_size(px(12.))
                            .text_color(c.text_primary)
                            .whitespace_nowrap()
                            .overflow_hidden()
                            .child(left_styled),
                    ),
            )
            .child(hairline_v(&c))
            // Right pane
            .child(
                h_flex()
                    .flex_1()
                    .w_0()
                    .min_w_0()
                    .h_full()
                    .bg(r_bg)
                    .items_center()
                    .overflow_hidden()
                    .child(div().w(px(3.)).h_full().bg(r_gutter).flex_shrink_0())
                    .child(
                        div()
                            .w(px(38.))
                            .h_full()
                            .px(px(6.))
                            .flex_shrink_0()
                            .flex()
                            .items_center()
                            .justify_end()
                            .bg(c.surface_gutter)
                            .border_r_1()
                            .border_color(c.border_subtle)
                            .text_size(px(11.))
                            .text_color(c.text_muted)
                            .child(
                                row.right_line
                                    .map(|n| (n + 1).to_string())
                                    .unwrap_or_default(),
                            ),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .px(px(8.))
                            .text_size(px(12.))
                            .text_color(c.text_primary)
                            .whitespace_nowrap()
                            .overflow_hidden()
                            .child(right_styled),
                    ),
            )
            .into_any_element()
    }

    // ========================================================================
    // Tab 3: DEX Classes & Methods
    // ========================================================================

    fn render_dex_tab(
        &self,
        report: &ApkCompareReport,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let c = self.rt.colors;
        let i18n = self.rt.i18n();
        let d = &report.dex_diff;

        v_flex()
            .flex_1()
            .w_full()
            .min_h_0()
            // Multi-DEX Forensic Metrics Strip
            .child(
                h_flex()
                    .w_full()
                    .flex_shrink_0()
                    .p(px(10.))
                    .gap(px(8.))
                    .bg(c.surface_window)
                    .items_stretch()
                    .child(kpi_card(
                        i18n.pick("DEX 文件数", "DEX Files"),
                        format!("L {} -> R {}", d.left_dex_count, d.right_dex_count),
                        format!("Strings: L {} -> R {}", d.left_string_count, d.right_string_count),
                        c.text_primary,
                        &c,
                    ))
                    .child(kpi_card(
                        i18n.pick("类总数", "Total Classes"),
                        format!("L {} -> R {}", d.left_class_count, d.right_class_count),
                        format_side_counts_compact(
                            d.added_classes.len(),
                            d.removed_classes.len(),
                            d.modified_classes.len(),
                            i18n.locale(),
                        ),
                        c.text_primary,
                        &c,
                    ))
                    .child(kpi_card(
                        i18n.pick("方法总数", "Total Methods"),
                        format!("L {} -> R {}", d.left_method_count, d.right_method_count),
                        format_side_counts_compact(
                            d.added_methods_total,
                            d.removed_methods_total,
                            d.modified_methods_total,
                            i18n.locale(),
                        ),
                        c.text_primary,
                        &c,
                    ))
                    .child(kpi_card(
                        i18n.pick("DEX 综合相似度", "DEX Similarity"),
                        format!("{:.1}%", d.dex_similarity * 100.0),
                        format!("Class Jaccard {:.1}%", d.class_similarity * 100.0),
                        c.accent,
                        &c,
                    ))
                    .child(kpi_card(
                        i18n.pick("字符串池相似度", "String Pool Jaccard"),
                        format!("{:.1}%", d.string_similarity * 100.0),
                        i18n.pick("唯一 DEX 字符串交并比", "Unique DEX strings").to_string(),
                        c.info,
                        &c,
                    ))
                    .child(kpi_card(
                        i18n.pick("字节码指纹相似度", "Opcode Fingerprint"),
                        format!("{:.1}%", d.opcode_similarity * 100.0),
                        i18n.pick("抗混淆 Dalvik Opcode", "Obfuscation-resistant").to_string(),
                        c.success,
                        &c,
                    )),
            )
            .child(hairline_h(&c))
            // Filter & Search bar
            .child(
                h_flex()
                    .h(px(38.))
                    .w_full()
                    .flex_shrink_0()
                    .px(px(10.))
                    .gap(px(5.))
                    .bg(c.surface_panel)
                    .items_center()
                    .child(self.render_dex_filter_pill(
                        "apk-dex-f-all",
                        DexStatusFilter::All,
                        i18n.pick("全部", "All"),
                        None,
                        cx,
                    ))
                    .child(self.render_dex_filter_pill(
                        "apk-dex-f-diff",
                        DexStatusFilter::DiffsOnly,
                        i18n.pick("仅差异", "Diffs Only"),
                        None,
                        cx,
                    ))
                    .child(self.render_dex_filter_pill(
                        "apk-dex-f-same",
                        DexStatusFilter::SameOnly,
                        side_diff_short(SideDiffStatus::Same, i18n.locale()),
                        None,
                        cx,
                    ))
                    .child(self.render_dex_filter_pill(
                        "apk-dex-f-add",
                        DexStatusFilter::Added,
                        side_diff_short(SideDiffStatus::RightOnly, i18n.locale()),
                        Some(c.add_gutter),
                        cx,
                    ))
                    .child(self.render_dex_filter_pill(
                        "apk-dex-f-del",
                        DexStatusFilter::Removed,
                        side_diff_short(SideDiffStatus::LeftOnly, i18n.locale()),
                        Some(c.del_gutter),
                        cx,
                    ))
                    .child(self.render_dex_filter_pill(
                        "apk-dex-f-mod",
                        DexStatusFilter::Modified,
                        side_diff_short(SideDiffStatus::Modified, i18n.locale()),
                        Some(c.mod_gutter),
                        cx,
                    ))
                    .child(
                        h_flex()
                            .flex_1()
                            .min_w(px(140.))
                            .max_w(px(340.))
                            .gap(px(6.))
                            .items_center()
                            .child(icon_14(IconName::Search, c.text_muted))
                            .child(div().flex_1().min_w_0().child(Input::new(&self.dex_search_input).small().cleanable(true))),
                    )
                    .child(
                        div()
                            .ml_auto()
                            .flex_shrink_0()
                            .text_xs()
                            .text_color(c.text_muted)
                            .child(format!("{} rows", self.filtered_dex_rows.len())),
                    ),
            )
            .child(hairline_h(&c))
            // Virtualized DEX class & method delta list
            .child(
                div()
                    .flex_1()
                    .w_full()
                    .min_h_0()
                    .bg(c.surface_editor)
                    .child(if self.filtered_dex_rows.is_empty() {
                        div()
                            .size_full()
                            .flex()
                            .items_center()
                            .justify_center()
                            .text_xs()
                            .text_color(c.text_muted)
                            .child(i18n.pick(
                                "当前筛选条件下无 DEX 类或方法差异",
                                "No DEX class or method changes match current filter",
                            ))
                            .into_any_element()
                    } else {
                        let dex_count = self.filtered_dex_rows.len();
                        let cursor_ratio = self
                            .selected_dex_visible_ix
                            .map(|ix| ((ix as f32 + 0.5) / dex_count as f32).clamp(0.0, 1.0));
                        h_flex()
                            .size_full()
                            .overflow_hidden()
                            .child(
                                div().flex_1().min_w_0().h_full().overflow_hidden().child(
                                    uniform_list(
                                        "apk-dex-diff-list",
                                        dex_count,
                                        cx.processor(|this, range: Range<usize>, _window, cx| {
                                            range
                                                .map(|ix| this.render_dex_row(ix, cx))
                                                .collect::<Vec<_>>()
                                        }),
                                    )
                                    .size_full()
                                    .track_scroll(&self.dex_scroll),
                                ),
                            )
                            .child(render_diff_scrollbar(
                                "apk-dex-scrollbar",
                                &self.dex_scroll,
                                &self.dex_scrollbar_state,
                                dex_count,
                                DEX_ROW_HEIGHT_PX,
                                self.cached_dex_segments.clone(),
                                cursor_ratio,
                                &c,
                                cx,
                            ))
                            .into_any_element()
                    }),
            )
            // Bottom/Split Smali Disassembly Side-by-Side Diff Panel
            .when(!d.method_diffs.is_empty(), |el| {
                el.child(hairline_h(&c))
                    .child(self.render_smali_diff_panel(report, cx))
            })
    }

    fn render_smali_diff_panel(
        &self,
        report: &ApkCompareReport,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let c = self.rt.colors;
        let i18n = self.rt.i18n();
        let method_diffs = &report.dex_diff.method_diffs;
        let selected_method = self
            .selected_method_diff_idx
            .and_then(|idx| method_diffs.get(idx));
        let expanded = self.smali_panel_expanded;
        let smali_row_count = self
            .smali_diff_result
            .as_ref()
            .map(|d| d.rows.len())
            .unwrap_or(0);

        let class_sibling_indices: Vec<usize> = match selected_method {
            Some(m) => method_diffs
                .iter()
                .enumerate()
                .filter(|(_, other)| other.class_name == m.class_name)
                .map(|(i, _)| i)
                .collect(),
            None => Vec::new(),
        };

        let container = if expanded {
            v_flex().flex_1().w_full().min_h_0().bg(c.surface_editor)
        } else {
            v_flex()
                .w_full()
                .flex_shrink_0()
                .bg(c.surface_editor)
        };

        container
            // Header bar: class + method signature, status badge, insns delta, Collapse/Expand toggle
            .child(
                h_flex()
                    .h(px(36.))
                    .w_full()
                    .flex_shrink_0()
                    .px(px(10.))
                    .gap(px(8.))
                    .bg(c.surface_toolbar)
                    .items_center()
                    .justify_between()
                    .child(
                        h_flex()
                            .flex_1()
                            .min_w_0()
                            .gap(px(6.))
                            .items_center()
                            .child(icon_14(IconName::Code, c.accent))
                            .child(
                                div()
                                    .flex_shrink_0()
                                    .text_xs()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(c.text_primary)
                                    .child(i18n.pick(
                                        "Smali 反汇编并排对比",
                                        "Smali Disassembly Diff",
                                    )),
                            )
                            .when_some(selected_method, |hdr, m| {
                                hdr.child(side_diff_badge_compact(
                                    diff_kind_to_side_status(m.status),
                                    i18n.locale(),
                                    &c,
                                ))
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .truncate()
                                        .text_xs()
                                        .font_weight(FontWeight::MEDIUM)
                                        .text_color(c.text_secondary)
                                        .child(format!("{}.{}", m.class_name, m.method_key)),
                                )
                            }),
                    )
                    .child(
                        h_flex()
                            .flex_shrink_0()
                            .gap(px(8.))
                            .items_center()
                            .when_some(selected_method, |rhs, m| {
                                rhs.child(
                                    div()
                                        .h(px(22.))
                                        .px(px(6.))
                                        .rounded(px(4.))
                                        .bg(c.surface_panel)
                                        .border_1()
                                        .border_color(c.border_subtle)
                                        .flex()
                                        .items_center()
                                        .text_size(px(11.))
                                        .text_color(c.text_secondary)
                                        .child(format_insns_delta(
                                            m.left_insns_size,
                                            m.right_insns_size,
                                        )),
                                )
                                .child(
                                    div()
                                        .text_size(px(11.))
                                        .text_color(c.text_muted)
                                        .child(format!("{smali_row_count} lines")),
                                )
                            })
                            .child(
                                Button::new("apk-smali-toggle")
                                    .ghost()
                                    .lc_chip()
                                    .icon(if expanded {
                                        IconName::ChevronDown
                                    } else {
                                        IconName::ChevronUp
                                    })
                                    .label(if expanded {
                                        i18n.pick("收起", "Collapse")
                                    } else {
                                        i18n.pick("展开", "Expand")
                                    })
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.smali_panel_expanded = !this.smali_panel_expanded;
                                        cx.notify();
                                    })),
                            ),
                    ),
            )
            // Compact sibling method switcher bar when selected class has multiple method diffs
            .when(expanded && class_sibling_indices.len() > 1, |el| {
                el.child(hairline_h(&c)).child(
                    h_flex()
                        .h(px(34.))
                        .w_full()
                        .flex_shrink_0()
                        .px(px(10.))
                        .gap(px(6.))
                        .bg(c.surface_panel)
                        .items_center()
                        .overflow_hidden()
                        .child(
                            div()
                                .flex_shrink_0()
                                .text_xs()
                                .text_color(c.text_muted)
                                .child(i18n.pick("类内方法:", "Class methods:")),
                        )
                        .children(class_sibling_indices.into_iter().take(12).map(|m_idx| {
                            let is_active = self.selected_method_diff_idx == Some(m_idx);
                            let label = method_diffs
                                .get(m_idx)
                                .map(|m| short_method_name(&m.method_key))
                                .unwrap_or("method");
                            let status = method_diffs
                                .get(m_idx)
                                .map(|m| m.status)
                                .unwrap_or(DiffKind::Unchanged);
                            let (_, status_fg) = kind_row_colors(status, &c);
                            h_flex()
                                .id(("apk-smali-method-pill", m_idx))
                                .h(px(BTN_CHIP_H))
                                .px(px(9.))
                                .gap(px(5.))
                                .rounded(px(5.))
                                .bg(if is_active {
                                    c.accent_subtle
                                } else {
                                    c.surface_editor
                                })
                                .border_1()
                                .border_color(if is_active {
                                    c.accent
                                } else {
                                    c.border_default
                                })
                                .hover(|s| s.bg(c.surface_hover))
                                .items_center()
                                .flex_shrink_0()
                                .cursor_pointer()
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(move |this, _, _, cx| {
                                        this.select_method_diff(Some(m_idx), cx);
                                    }),
                                )
                                .child(status_dot(status_fg))
                                .child(
                                    div()
                                        .text_xs()
                                        .line_height(relative(1.))
                                        .text_color(if is_active {
                                            c.accent
                                        } else {
                                            c.text_secondary
                                        })
                                        .whitespace_nowrap()
                                        .child(label.to_string()),
                                )
                        })),
                )
            })
            // Side-by-side column sub-header + virtualized Smali diff list
            .when(expanded, |el| {
                let has_smali = selected_method
                    .is_some_and(|m| m.left_smali.is_some() || m.right_smali.is_some());
                el.child(hairline_h(&c))
                    .child(
                        h_flex()
                            .h(px(22.))
                            .w_full()
                            .flex_shrink_0()
                            .bg(c.surface_gutter)
                            .items_center()
                            .child(
                                h_flex()
                                    .flex_1()
                                    .w_0()
                                    .min_w_0()
                                    .px(px(10.))
                                    .gap(px(6.))
                                    .items_center()
                                    .child(status_dot(c.del_gutter))
                                    .child(
                                        div()
                                            .truncate()
                                            .text_size(px(11.))
                                            .text_color(c.text_muted)
                                            .child(format!(
                                                "{} — {}",
                                                i18n.pick("左侧 Smali", "Left Smali"),
                                                report.left.file_name
                                            )),
                                    ),
                            )
                            .child(hairline_v(&c))
                            .child(
                                h_flex()
                                    .flex_1()
                                    .w_0()
                                    .min_w_0()
                                    .px(px(10.))
                                    .gap(px(6.))
                                    .items_center()
                                    .child(status_dot(c.add_gutter))
                                    .child(
                                        div()
                                            .truncate()
                                            .text_size(px(11.))
                                            .text_color(c.text_muted)
                                            .child(format!(
                                                "{} — {}",
                                                i18n.pick("右侧 Smali", "Right Smali"),
                                                report.right.file_name
                                            )),
                                    ),
                            ),
                    )
                    .child(hairline_h(&c))
                    .child(
                        div()
                            .flex_1()
                            .w_full()
                            .min_h_0()
                            .bg(c.surface_editor)
                            .child(if !has_smali || smali_row_count == 0 {
                                div()
                                    .size_full()
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .text_xs()
                                    .text_color(c.text_muted)
                                    .child(if self.is_loading_smali {
                                        i18n.pick(
                                            "正在生成 Smali 反汇编与语法高亮对比…",
                                            "Computing Smali disassembly & syntax diff...",
                                        )
                                    } else {
                                        i18n.pick(
                                            "点击上方任意新增/删除/修改方法以查看 Smali 反汇编对比（抽象/Native 方法无字节码）",
                                            "Select any added/removed/modified method above to view Smali disassembly diff (abstract/native methods have no bytecode)",
                                        )
                                    })
                                    .into_any_element()
                            } else {
                                let cursor_ratio = self.selected_smali_row.and_then(|ix| {
                                    (smali_row_count > 0).then(|| {
                                        ((ix as f32 + 0.5) / smali_row_count as f32).clamp(0.0, 1.0)
                                    })
                                });
                                h_flex()
                                    .size_full()
                                    .overflow_hidden()
                                    .child(
                                        div().flex_1().min_w_0().h_full().overflow_hidden().child(
                                            uniform_list(
                                                "apk-smali-diff-list",
                                                smali_row_count,
                                                cx.processor(
                                                    |this, range: Range<usize>, _window, cx| {
                                                        range
                                                            .map(|ix| {
                                                                this.render_smali_diff_row(ix, cx)
                                                            })
                                                            .collect::<Vec<_>>()
                                                    },
                                                ),
                                            )
                                            .size_full()
                                            .track_scroll(&self.smali_scroll),
                                        ),
                                    )
                                    .child(render_diff_scrollbar(
                                        "apk-smali-scrollbar",
                                        &self.smali_scroll,
                                        &self.smali_scrollbar_state,
                                        smali_row_count,
                                        SMALI_ROW_HEIGHT_PX,
                                        self.cached_smali_segments.clone(),
                                        cursor_ratio,
                                        &c,
                                        cx,
                                    ))
                                    .into_any_element()
                            }),
                    )
            })
    }

    fn render_smali_diff_row(&self, row_ix: usize, cx: &mut Context<Self>) -> AnyElement {
        let c = self.rt.colors;
        let Some(diff) = &self.smali_diff_result else {
            return div().h(px(SMALI_ROW_HEIGHT_PX)).into_any_element();
        };
        let Some(row) = diff.rows.get(row_ix) else {
            return div().h(px(SMALI_ROW_HEIGHT_PX)).into_any_element();
        };
        let is_selected = self.selected_smali_row == Some(row_ix);

        let (l_bg, l_gutter) = manifest_side_colors(row, true, is_selected, &c);
        let (r_bg, r_gutter) = manifest_side_colors(row, false, is_selected, &c);

        let left_syn = row
            .left_line
            .and_then(|l| self.left_smali_syntax.get(l))
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let right_syn = row
            .right_line
            .and_then(|r| self.right_smali_syntax.get(r))
            .map(Vec::as_slice)
            .unwrap_or(&[]);

        let left_words: Vec<(Range<usize>, Hsla)> = row
            .inline
            .as_ref()
            .map(|inl| {
                inl.left_spans
                    .iter()
                    .filter(|s| s.tag != InlineTag::Equal)
                    .map(|s| (s.byte_range.clone(), c.del_word))
                    .collect()
            })
            .unwrap_or_default();
        let right_words: Vec<(Range<usize>, Hsla)> = row
            .inline
            .as_ref()
            .map(|inl| {
                inl.right_spans
                    .iter()
                    .filter(|s| s.tag != InlineTag::Equal)
                    .map(|s| (s.byte_range.clone(), c.add_word))
                    .collect()
            })
            .unwrap_or_default();

        let left_styled = build_styled_code_line(
            row.left_text.as_deref().unwrap_or(""),
            left_syn,
            &left_words,
            c.text_primary,
            &c.syntax,
        );
        let right_styled = build_styled_code_line(
            row.right_text.as_deref().unwrap_or(""),
            right_syn,
            &right_words,
            c.text_primary,
            &c.syntax,
        );

        h_flex()
            .id(("apk-smali-row", row_ix))
            .h(px(SMALI_ROW_HEIGHT_PX))
            .w_full()
            .items_center()
            .cursor_pointer()
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |this, _, _, cx| {
                    this.selected_smali_row = Some(row_ix);
                    this.emit_smali_row_detail(row_ix, cx);
                    cx.notify();
                }),
            )
            // Left Smali pane
            .child(
                h_flex()
                    .flex_1()
                    .w_0()
                    .min_w_0()
                    .h_full()
                    .bg(l_bg)
                    .items_center()
                    .overflow_hidden()
                    .child(div().w(px(3.)).h_full().bg(l_gutter).flex_shrink_0())
                    .child(
                        div()
                            .w(px(38.))
                            .h_full()
                            .px(px(6.))
                            .flex_shrink_0()
                            .flex()
                            .items_center()
                            .justify_end()
                            .bg(c.surface_gutter)
                            .border_r_1()
                            .border_color(c.border_subtle)
                            .text_size(px(11.))
                            .text_color(c.text_muted)
                            .child(
                                row.left_line
                                    .map(|n| (n + 1).to_string())
                                    .unwrap_or_default(),
                            ),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .px(px(8.))
                            .text_size(px(12.))
                            .text_color(c.text_primary)
                            .whitespace_nowrap()
                            .overflow_hidden()
                            .child(left_styled),
                    ),
            )
            .child(hairline_v(&c))
            // Right Smali pane
            .child(
                h_flex()
                    .flex_1()
                    .w_0()
                    .min_w_0()
                    .h_full()
                    .bg(r_bg)
                    .items_center()
                    .overflow_hidden()
                    .child(div().w(px(3.)).h_full().bg(r_gutter).flex_shrink_0())
                    .child(
                        div()
                            .w(px(38.))
                            .h_full()
                            .px(px(6.))
                            .flex_shrink_0()
                            .flex()
                            .items_center()
                            .justify_end()
                            .bg(c.surface_gutter)
                            .border_r_1()
                            .border_color(c.border_subtle)
                            .text_size(px(11.))
                            .text_color(c.text_muted)
                            .child(
                                row.right_line
                                    .map(|n| (n + 1).to_string())
                                    .unwrap_or_default(),
                            ),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .px(px(8.))
                            .text_size(px(12.))
                            .text_color(c.text_primary)
                            .whitespace_nowrap()
                            .overflow_hidden()
                            .child(right_styled),
                    ),
            )
            .into_any_element()
    }

    fn render_dex_filter_pill(
        &self,
        id: &'static str,
        filter: DexStatusFilter,
        label: &'static str,
        dot: Option<Hsla>,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let c = self.rt.colors;
        let active = self.dex_filter == filter;
        h_flex()
            .id(id)
            .h(px(BTN_CHIP_H))
            .px(px(9.))
            .gap(px(5.))
            .flex_shrink_0()
            .rounded(px(5.))
            .items_center()
            .bg(if active { c.accent_subtle } else { c.surface_editor })
            .border_1()
            .border_color(if active { c.accent } else { c.border_default })
            .hover(|s| s.bg(c.surface_hover))
            .cursor_pointer()
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |this, _, _, cx| {
                    this.dex_filter = filter;
                    this.rebuild_dex_rows(cx);
                    cx.notify();
                }),
            )
            .when_some(dot, |el, dot_color| el.child(status_dot(dot_color)))
            .child(
                div()
                    .text_xs()
                    .line_height(relative(1.))
                    .font_weight(if active {
                        FontWeight::MEDIUM
                    } else {
                        FontWeight::NORMAL
                    })
                    .text_color(if active { c.accent } else { c.text_secondary })
                    .whitespace_nowrap()
                    .child(label),
            )
    }

    fn render_dex_row(&self, ix: usize, cx: &mut Context<Self>) -> AnyElement {
        let c = self.rt.colors;
        let locale = self.rt.i18n().locale();
        let Some(row) = self.filtered_dex_rows.get(ix) else {
            return div().h(px(DEX_ROW_HEIGHT_PX)).into_any_element();
        };

        match row {
            DexDisplayRow::ClassHeader {
                class_name,
                kind,
                summary,
                method_diff_idx,
            } => {
                let (bg, fg) = kind_row_colors(*kind, &c);
                let target_idx = *method_diff_idx;
                let is_selected = target_idx.is_some() && self.selected_method_diff_idx == target_idx;
                h_flex()
                    .id(("apk-dex-class-row", ix))
                    .h(px(DEX_ROW_HEIGHT_PX))
                    .w_full()
                    .px(px(12.))
                    .gap(px(8.))
                    .items_center()
                    .bg(if is_selected { c.selection_bg } else { bg })
                    .border_b_1()
                    .border_color(c.border_subtle)
                    .when_some(target_idx, |el, m_idx| {
                        el.cursor_pointer()
                            .hover(|s| s.bg(c.surface_hover))
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(move |this, _, _, cx| {
                                    this.smali_panel_expanded = true;
                                    this.select_method_diff(Some(m_idx), cx);
                                }),
                            )
                    })
                    .child(
                        div()
                            .w(px(124.))
                            .flex_shrink_0()
                            .child(side_diff_badge(
                                diff_kind_to_side_status(*kind),
                                locale,
                                &c,
                            )),
                    )
                    .child(icon_14(IconName::Code, fg))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .truncate()
                            .text_xs()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(c.text_primary)
                            .child(class_name.clone()),
                    )
                    .child(
                        div()
                            .flex_shrink_0()
                            .text_xs()
                            .text_color(c.text_secondary)
                            .child(summary.clone()),
                    )
                    .into_any_element()
            }
            DexDisplayRow::MemberDelta {
                label,
                detail,
                kind,
                method_diff_idx,
            } => {
                let target_idx = *method_diff_idx;
                let is_selected = target_idx.is_some() && self.selected_method_diff_idx == target_idx;
                h_flex()
                    .id(("apk-dex-member-row", ix))
                    .h(px(DEX_ROW_HEIGHT_PX))
                    .w_full()
                    .pl(px(30.))
                    .pr(px(12.))
                    .gap(px(8.))
                    .items_center()
                    .bg(if is_selected {
                        c.selection_bg
                    } else {
                        c.surface_editor
                    })
                    .border_b_1()
                    .border_color(c.border_subtle)
                    .when_some(target_idx, |el, m_idx| {
                        el.cursor_pointer()
                            .hover(|s| s.bg(c.surface_hover))
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(move |this, _, _, cx| {
                                    this.smali_panel_expanded = true;
                                    this.select_method_diff(Some(m_idx), cx);
                                }),
                            )
                    })
                    .child(
                        div()
                            .w(px(108.))
                            .flex_shrink_0()
                            .child(side_diff_badge_compact(
                                diff_kind_to_side_status(*kind),
                                locale,
                                &c,
                            )),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .truncate()
                            .text_xs()
                            .font_weight(if is_selected {
                                FontWeight::SEMIBOLD
                            } else {
                                FontWeight::NORMAL
                            })
                            .text_color(if is_selected {
                                c.accent
                            } else {
                                c.text_primary
                            })
                            .child(label.clone()),
                    )
                    .when(target_idx.is_some(), |el| {
                        el.child(
                            div()
                                .flex_shrink_0()
                                .h(px(18.))
                                .px(px(6.))
                                .rounded(px(4.))
                                .flex()
                                .items_center()
                                .bg(if is_selected {
                                    c.accent_subtle
                                } else {
                                    c.surface_panel
                                })
                                .text_size(px(10.5))
                                .text_color(if is_selected {
                                    c.accent
                                } else {
                                    c.text_muted
                                })
                                .child("Smali"),
                        )
                    })
                    .child(
                        div()
                            .flex_shrink_0()
                            .text_size(px(11.))
                            .text_color(c.text_muted)
                            .child(detail.clone()),
                    )
                    .into_any_element()
            }
        }
    }

    // ========================================================================
    // Tab 4: Files & Native .so
    // ========================================================================

    fn render_files_tab(
        &self,
        report: &ApkCompareReport,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let c = self.rt.colors;
        let i18n = self.rt.i18n();
        let nld = &report.native_lib_diff;

        v_flex()
            .flex_1()
            .w_full()
            .min_h_0()
            // Top Native .so ABI + resources.arsc summary bar
            .child(
                h_flex()
                    .w_full()
                    .p(px(10.))
                    .gap(px(10.))
                    .bg(c.surface_window)
                    .items_stretch()
                    .child(
                        v_flex()
                            .flex_1()
                            .min_w_0()
                            .p(px(8.))
                            .gap(px(6.))
                            .rounded(px(6.))
                            .bg(c.surface_panel)
                            .border_1()
                            .border_color(c.border_default)
                            .child(
                                h_flex()
                                    .gap(px(6.))
                                    .items_center()
                                    .child(icon_16(IconName::Binary, c.accent))
                                    .child(
                                        div()
                                            .text_sm()
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(c.text_primary)
                                            .child(i18n.t("apk.abi_breakdown")),
                                    ),
                            )
                            .child(if nld.abi_summaries.is_empty() {
                                div()
                                    .text_xs()
                                    .text_color(c.text_muted)
                                    .child(i18n.pick("未包含 Native .so 库", "No Native .so libraries"))
                                    .into_any_element()
                            } else {
                                h_flex()
                                    .flex_wrap()
                                    .gap(px(6.))
                                    .children(nld.abi_summaries.iter().map(|abi| {
                                        let (bg, fg) = kind_row_colors(abi.status, &c);
                                        let arch_hint = nld
                                            .entries
                                            .iter()
                                            .find(|e| e.abi == abi.abi)
                                            .and_then(|e| e.elf_arch.as_deref())
                                            .unwrap_or("");
                                        h_flex()
                                            .px(px(8.))
                                            .py(px(4.))
                                            .gap(px(6.))
                                            .rounded(px(5.))
                                            .bg(bg)
                                            .border_1()
                                            .border_color(c.border_default)
                                            .items_center()
                                            .child(
                                                div()
                                                    .text_xs()
                                                    .font_weight(FontWeight::SEMIBOLD)
                                                    .text_color(c.text_primary)
                                                    .child(abi.abi.clone()),
                                            )
                                            .child(side_diff_badge_compact(
                                                diff_kind_to_side_status(abi.status),
                                                i18n.locale(),
                                                &c,
                                            ))
                                            .child(
                                                div()
                                                    .text_size(px(11.))
                                                    .text_color(fg)
                                                    .child(format!(
                                                        "L {}->R {} ({})",
                                                        abi.left_lib_count,
                                                        abi.right_lib_count,
                                                        format_signed_bytes(abi.uncompressed_delta)
                                                    )),
                                            )
                                            .when(!arch_hint.is_empty(), |el| {
                                                el.child(
                                                    div()
                                                        .text_size(px(10.5))
                                                        .text_color(c.text_muted)
                                                        .child(arch_hint.to_string()),
                                                )
                                            })
                                    }))
                                    .into_any_element()
                            }),
                    )
                    .child(
                        v_flex()
                            .w(px(280.))
                            .flex_shrink_0()
                            .p(px(8.))
                            .gap(px(4.))
                            .rounded(px(6.))
                            .bg(c.surface_panel)
                            .border_1()
                            .border_color(c.border_default)
                            .child(
                                h_flex()
                                    .gap(px(6.))
                                    .items_center()
                                    .child(icon_16(IconName::FileArchive, c.accent))
                                    .child(
                                        div()
                                            .text_sm()
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(c.text_primary)
                                            .child("resources.arsc"),
                                    ),
                            )
                            .child(match &report.resources_diff {
                                Some(rd) => v_flex()
                                    .gap(px(2.))
                                    .text_xs()
                                    .text_color(c.text_secondary)
                                    .child(format!(
                                        "Size: {} -> {} ({})",
                                        format_bytes(rd.left_size),
                                        format_bytes(rd.right_size),
                                        format_signed_bytes(rd.size_delta)
                                    ))
                                    .child(format!(
                                        "Strings: {} -> {} ({:+}) | Pkgs: {} -> {}",
                                        rd.left_string_count,
                                        rd.right_string_count,
                                        rd.string_count_delta,
                                        rd.left_package_count,
                                        rd.right_package_count
                                    ))
                                    .into_any_element(),
                                None => div()
                                    .text_xs()
                                    .text_color(c.text_muted)
                                    .child(i18n.pick("无 resources.arsc", "No resources.arsc"))
                                    .into_any_element(),
                            }),
                    ),
            )
            .child(hairline_h(&c))
            // Category + Status + Search filter bar
            .child(
                h_flex()
                    .h(px(38.))
                    .w_full()
                    .flex_shrink_0()
                    .px(px(10.))
                    .gap(px(5.))
                    .bg(c.surface_panel)
                    .items_center()
                    .child(self.render_file_status_pill(
                        "apk-fs-all",
                        FileStatusFilter::All,
                        i18n.pick("全部", "All"),
                        None,
                        cx,
                    ))
                    .child(self.render_file_status_pill(
                        "apk-fs-diff",
                        FileStatusFilter::DiffsOnly,
                        i18n.pick("仅差异", "Diffs"),
                        None,
                        cx,
                    ))
                    .child(self.render_file_status_pill(
                        "apk-fs-same",
                        FileStatusFilter::SameOnly,
                        side_diff_short(SideDiffStatus::Same, i18n.locale()),
                        None,
                        cx,
                    ))
                    .child(self.render_file_status_pill(
                        "apk-fs-add",
                        FileStatusFilter::Added,
                        side_diff_short(SideDiffStatus::RightOnly, i18n.locale()),
                        Some(c.add_gutter),
                        cx,
                    ))
                    .child(self.render_file_status_pill(
                        "apk-fs-del",
                        FileStatusFilter::Removed,
                        side_diff_short(SideDiffStatus::LeftOnly, i18n.locale()),
                        Some(c.del_gutter),
                        cx,
                    ))
                    .child(self.render_file_status_pill(
                        "apk-fs-mod",
                        FileStatusFilter::Modified,
                        side_diff_short(SideDiffStatus::Modified, i18n.locale()),
                        Some(c.mod_gutter),
                        cx,
                    ))
                    .child(hairline_v(&c))
                    .child(self.render_cat_pill("apk-cat-all", None, i18n.pick("全部分类", "All Types"), cx))
                    .child(self.render_cat_pill("apk-cat-dex", Some(ApkEntryCategory::Dex), "DEX", cx))
                    .child(self.render_cat_pill("apk-cat-so", Some(ApkEntryCategory::NativeLib), ".so", cx))
                    .child(self.render_cat_pill("apk-cat-res", Some(ApkEntryCategory::Resources), "Res", cx))
                    .child(self.render_cat_pill("apk-cat-assets", Some(ApkEntryCategory::Assets), "Assets", cx))
                    .child(
                        h_flex()
                            .flex_1()
                            .min_w(px(110.))
                            .max_w(px(240.))
                            .gap(px(5.))
                            .items_center()
                            .child(icon_14(IconName::Search, c.text_muted))
                            .child(div().flex_1().min_w_0().child(Input::new(&self.file_search_input).small().cleanable(true))),
                    )
                    .child(
                        div()
                            .ml_auto()
                            .flex_shrink_0()
                            .text_xs()
                            .text_color(c.text_muted)
                            .child(format!("{} files", self.filtered_file_indices.len())),
                    ),
            )
            .child(hairline_h(&c))
            // Table header row
            .child(
                h_flex()
                    .h(px(28.))
                    .w_full()
                    .flex_shrink_0()
                    .px(px(10.))
                    .gap(px(8.))
                    .bg(c.surface_gutter)
                    .items_center()
                    .text_xs()
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(c.text_muted)
                    .child(div().flex_1().min_w_0().child(i18n.pick("归档路径", "Archive Path")))
                    .child(div().w(px(124.)).flex_shrink_0().child(i18n.pick("状态", "Status")))
                    .child(div().w(px(84.)).flex_shrink_0().child(i18n.pick("分类", "Category")))
                    .child(div().w(px(90.)).flex_shrink_0().child(i18n.pick("左侧 (解压)", "Left Size")))
                    .child(div().w(px(90.)).flex_shrink_0().child(i18n.pick("右侧 (解压)", "Right Size")))
                    .child(div().w(px(78.)).flex_shrink_0().child(i18n.pick("体积变化", "Delta")))
                    .child(div().w(px(88.)).flex_shrink_0().child(i18n.pick("操作", "Action")))
                    .child(diff_scrollbar_header_cap(&c)),
            )
            .child(hairline_h(&c))
            // Virtualized archive entries list + wide diff-overview scrollbar
            .child({
                let file_count = self.filtered_file_indices.len();
                h_flex()
                    .flex_1()
                    .w_full()
                    .min_h_0()
                    .overflow_hidden()
                    .bg(c.surface_editor)
                    .child(
                        div().flex_1().min_w_0().h_full().overflow_hidden().child(
                            uniform_list(
                                "apk-entries-list",
                                file_count,
                                cx.processor(|this, range: Range<usize>, _window, cx| {
                                    range
                                        .map(|vis_ix| this.render_file_entry_row(vis_ix, cx))
                                        .collect::<Vec<_>>()
                                }),
                            )
                            .size_full()
                            .track_scroll(&self.files_scroll),
                        ),
                    )
                    .child(render_diff_scrollbar(
                        "apk-files-scrollbar",
                        &self.files_scroll,
                        &self.files_scrollbar_state,
                        file_count,
                        FILE_ROW_HEIGHT_PX,
                        self.cached_files_segments.clone(),
                        None,
                        &c,
                        cx,
                    ))
            })
    }

    fn render_file_status_pill(
        &self,
        id: &'static str,
        filter: FileStatusFilter,
        label: &'static str,
        dot: Option<Hsla>,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let c = self.rt.colors;
        let active = self.file_status_filter == filter;
        h_flex()
            .id(id)
            .h(px(BTN_CHIP_H))
            .px(px(9.))
            .gap(px(5.))
            .flex_shrink_0()
            .rounded(px(5.))
            .items_center()
            .bg(if active { c.accent_subtle } else { c.surface_editor })
            .border_1()
            .border_color(if active { c.accent } else { c.border_default })
            .hover(|s| s.bg(c.surface_hover))
            .cursor_pointer()
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |this, _, _, cx| {
                    this.file_status_filter = filter;
                    this.rebuild_file_indices(cx);
                    cx.notify();
                }),
            )
            .when_some(dot, |el, dot_color| el.child(status_dot(dot_color)))
            .child(
                div()
                    .text_xs()
                    .line_height(relative(1.))
                    .font_weight(if active {
                        FontWeight::MEDIUM
                    } else {
                        FontWeight::NORMAL
                    })
                    .text_color(if active { c.accent } else { c.text_secondary })
                    .whitespace_nowrap()
                    .child(label),
            )
    }

    fn render_cat_pill(
        &self,
        id: &'static str,
        cat: Option<ApkEntryCategory>,
        label: &'static str,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let c = self.rt.colors;
        let active = self.file_category_filter == cat;
        h_flex()
            .id(id)
            .h(px(BTN_CHIP_H))
            .px(px(9.))
            .flex_shrink_0()
            .rounded(px(5.))
            .items_center()
            .bg(if active { c.accent_subtle } else { c.surface_editor })
            .border_1()
            .border_color(if active { c.accent } else { c.border_default })
            .hover(|s| s.bg(c.surface_hover))
            .cursor_pointer()
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |this, _, _, cx| {
                    this.file_category_filter = cat;
                    this.rebuild_file_indices(cx);
                    cx.notify();
                }),
            )
            .child(
                div()
                    .text_xs()
                    .line_height(relative(1.))
                    .font_weight(if active {
                        FontWeight::MEDIUM
                    } else {
                        FontWeight::NORMAL
                    })
                    .text_color(if active { c.accent } else { c.text_secondary })
                    .whitespace_nowrap()
                    .child(label),
            )
    }

    fn render_file_entry_row(&self, vis_ix: usize, cx: &mut Context<Self>) -> AnyElement {
        let c = self.rt.colors;
        let i18n = self.rt.i18n();
        let Some(&entry_idx) = self.filtered_file_indices.get(vis_ix) else {
            return div().h(px(FILE_ROW_HEIGHT_PX)).into_any_element();
        };
        let Some(entry) = self.report.as_ref().and_then(|r| r.entries.get(entry_idx)) else {
            return div().h(px(FILE_ROW_HEIGHT_PX)).into_any_element();
        };

        let (row_bg, status_fg) = kind_row_colors(entry.status, &c);
        let left_sz = entry
            .left_uncompressed
            .map(format_bytes)
            .unwrap_or_else(|| "-".to_string());
        let right_sz = entry
            .right_uncompressed
            .map(format_bytes)
            .unwrap_or_else(|| "-".to_string());
        let delta_fg = if entry.size_delta > 0 {
            c.mod_fg
        } else if entry.size_delta < 0 {
            c.add_fg
        } else {
            c.text_muted
        };

        h_flex()
            .id(("apk-entry-row", vis_ix))
            .h(px(FILE_ROW_HEIGHT_PX))
            .w_full()
            .px(px(10.))
            .gap(px(8.))
            .items_center()
            .bg(if entry.status == DiffKind::Unchanged {
                if vis_ix.is_multiple_of(2) {
                    c.surface_editor
                } else {
                    c.surface_panel
                }
            } else {
                row_bg
            })
            .border_b_1()
            .border_color(c.border_subtle)
            .hover(|s| s.bg(c.surface_hover))
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |this, ev: &MouseDownEvent, _, cx| {
                    if ev.click_count >= 2 {
                        this.open_inner_entry_compare(entry_idx, cx);
                    }
                }),
            )
            .child(
                h_flex()
                    .flex_1()
                    .min_w_0()
                    .gap(px(6.))
                    .items_center()
                    .overflow_hidden()
                    .child(status_dot(status_fg))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .truncate()
                            .text_xs()
                            .text_color(c.text_primary)
                            .child(entry.path.clone()),
                    ),
            )
            .child(
                div()
                    .w(px(124.))
                    .flex_shrink_0()
                    .child(side_diff_badge(
                        diff_kind_to_side_status(entry.status),
                        i18n.locale(),
                        &c,
                    )),
            )
            .child(
                div()
                    .w(px(84.))
                    .flex_shrink_0()
                    .text_size(px(11.))
                    .text_color(c.text_secondary)
                    .truncate()
                    .child(entry.category.as_str()),
            )
            .child(
                div()
                    .w(px(90.))
                    .flex_shrink_0()
                    .text_xs()
                    .text_color(c.text_secondary)
                    .child(left_sz),
            )
            .child(
                div()
                    .w(px(90.))
                    .flex_shrink_0()
                    .text_xs()
                    .text_color(c.text_secondary)
                    .child(right_sz),
            )
            .child(
                div()
                    .w(px(78.))
                    .flex_shrink_0()
                    .text_xs()
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(delta_fg)
                    .child(format_signed_bytes(entry.size_delta)),
            )
            .child(
                div()
                    .w(px(88.))
                    .flex_shrink_0()
                    .child(
                        Button::new(("apk-open-entry", vis_ix))
                            .ghost()
                            .lc_chip()
                            .label(i18n.pick("打开对比", "Compare"))
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.open_inner_entry_compare(entry_idx, cx);
                            })),
                    ),
            )
            .into_any_element()
    }
}

impl Render for ApkView {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let c = self.rt.colors;
        let i18n = self.rt.i18n();

        let body: AnyElement = if self.is_loading {
            v_flex()
                .flex_1()
                .size_full()
                .items_center()
                .justify_center()
                .gap(px(10.))
                .child(icon_16(IconName::RefreshCw, c.accent))
                .child(
                    div()
                        .text_sm()
                        .text_color(c.text_secondary)
                        .child(i18n.pick(
                            "正在深度解析 APK (AXML / Multi-DEX / 签名证书 / SO 库)...",
                            "Analyzing APK (AXML / Multi-DEX / Certificates / Native SO)...",
                        )),
                )
                .into_any_element()
        } else if let Some(err) = &self.last_error {
            v_flex()
                .flex_1()
                .size_full()
                .items_center()
                .justify_center()
                .p(px(24.))
                .gap(px(10.))
                .child(icon_16(IconName::TriangleAlert, c.danger))
                .child(
                    div()
                        .max_w(px(560.))
                        .text_sm()
                        .text_color(c.del_fg)
                        .child(err.clone()),
                )
                .into_any_element()
        } else if let Some(report) = &self.report {
            match self.active_tab {
                ApkSubTab::OverviewSignature => self.render_overview_tab(report).into_any_element(),
                ApkSubTab::ManifestPermissions => {
                    self.render_manifest_tab(report, cx).into_any_element()
                }
                ApkSubTab::DexClasses => self.render_dex_tab(report, cx).into_any_element(),
                ApkSubTab::FilesNative => self.render_files_tab(report, cx).into_any_element(),
            }
        } else {
            v_flex()
                .flex_1()
                .size_full()
                .items_center()
                .justify_center()
                .gap(px(8.))
                .child(icon_16(IconName::Smartphone, c.accent))
                .child(
                    div()
                        .text_sm()
                        .text_color(c.text_secondary)
                        .child(i18n.pick(
                            "请选择两个 APK 文件或点击“加载示例”开始取证对比",
                            "Select two APK files or click Load Demo to start forensic comparison",
                        )),
                )
                .into_any_element()
        };

        v_flex()
            .size_full()
            .min_h_0()
            .bg(c.surface_editor)
            .child(self.render_path_bar(cx))
            .child(hairline_h(&c))
            .child(self.render_toolbar(cx))
            .child(hairline_h(&c))
            .child(body)
    }
}

// ============================================================================
// Pure Helper Functions & Reusable Precision UI Primitives
// ============================================================================

fn prepare_apk_report(
    report: ApkCompareReport,
    is_demo: bool,
    left_disk_path: Option<PathBuf>,
    right_disk_path: Option<PathBuf>,
) -> PreparedApkReport {
    let left_xml = report
        .left
        .manifest
        .as_ref()
        .map(|m| m.pretty_xml.as_str())
        .unwrap_or("<!-- Left AndroidManifest.xml unavailable -->");
    let right_xml = report
        .right
        .manifest
        .as_ref()
        .map(|m| m.pretty_xml.as_str())
        .unwrap_or("<!-- Right AndroidManifest.xml unavailable -->");

    let manifest_diff_result = diff_text_default(left_xml, right_xml);
    let manifest_segments = segments_from_diff_kinds(
        manifest_diff_result.rows.len(),
        manifest_diff_result.rows.iter().map(|r| (r.kind, false)),
    )
    .into();
    let left_lines: Vec<&str> = left_xml.lines().collect();
    let right_lines: Vec<&str> = right_xml.lines().collect();
    let left_xml_syntax = highlight_lines("xml", &left_lines);
    let right_xml_syntax = highlight_lines("xml", &right_lines);
    let default_method_diff_idx = pick_default_method_diff_idx(&report.dex_diff);
    let initial_smali_diff = default_method_diff_idx
        .and_then(|idx| report.dex_diff.method_diffs.get(idx))
        .map(prepare_smali_method_diff);

    PreparedApkReport {
        report,
        manifest_diff_result,
        manifest_segments,
        left_xml_syntax,
        right_xml_syntax,
        default_method_diff_idx,
        initial_smali_diff,
        is_demo,
        left_disk_path,
        right_disk_path,
    }
}

fn emit_diff_row_detail(diff: &DiffResult, row_ix: usize, cx: &mut Context<ApkView>) {
    let Some(row) = diff.rows.get(row_ix) else {
        return;
    };
    let left_spans = row
        .inline
        .as_ref()
        .map(|inl| {
            inl.left_spans
                .iter()
                .filter(|s| s.tag != InlineTag::Equal)
                .map(|s| (s.byte_range.start, s.byte_range.end))
                .collect()
        })
        .unwrap_or_default();
    let right_spans = row
        .inline
        .as_ref()
        .map(|inl| {
            inl.right_spans
                .iter()
                .filter(|s| s.tag != InlineTag::Equal)
                .map(|s| (s.byte_range.start, s.byte_range.end))
                .collect()
        })
        .unwrap_or_default();
    cx.emit(ViewEvent::UpdateLineDetail(Some(FocusedLineDetail {
        left_line: row.left_line.map(|n| n + 1),
        right_line: row.right_line.map(|n| n + 1),
        left_text: row.left_text.clone().unwrap_or_default(),
        right_text: row.right_text.clone().unwrap_or_default(),
        left_spans,
        right_spans,
    })));
}

fn pick_default_method_diff_idx(dex_diff: &lc_apk::DexDiff) -> Option<usize> {
    // Prefer the first modified method that carries Smali disassembly (e.g. ApiClient.fetchConfig).
    if let Some(idx) = dex_diff.method_diffs.iter().position(|m| {
        m.status == DiffKind::Modified && (m.left_smali.is_some() || m.right_smali.is_some())
    }) {
        return Some(idx);
    }
    // Otherwise pick the first added/removed method with Smali, or the first method diff overall.
    dex_diff
        .method_diffs
        .iter()
        .position(|m| m.left_smali.is_some() || m.right_smali.is_some())
        .or_else(|| (!dex_diff.method_diffs.is_empty()).then_some(0))
}

fn prepare_smali_method_diff(method: &DexMethodDiff) -> PreparedSmaliDiff {
    let left_text = method.left_smali.as_deref().unwrap_or("");
    let right_text = method.right_smali.as_deref().unwrap_or("");
    let diff_result = diff_text_default(left_text, right_text);
    let smali_segments = segments_from_diff_kinds(
        diff_result.rows.len(),
        diff_result.rows.iter().map(|r| (r.kind, false)),
    )
    .into();
    let left_lines: Vec<&str> = left_text.lines().collect();
    let right_lines: Vec<&str> = right_text.lines().collect();
    let left_syntax = highlight_lines("smali", &left_lines);
    let right_syntax = highlight_lines("smali", &right_lines);
    PreparedSmaliDiff {
        diff_result,
        left_syntax,
        right_syntax,
        smali_segments,
    }
}

fn format_insns_delta(left: Option<u32>, right: Option<u32>) -> String {
    match (left, right) {
        (Some(l), Some(r)) => {
            let delta = i64::from(r) - i64::from(l);
            format!("insns {l} -> {r} ({delta:+})")
        }
        (None, Some(r)) => format!("insns + {r}"),
        (Some(l), None) => format!("insns - {l}"),
        (None, None) => "insns 0".to_string(),
    }
}

fn short_method_name(method_key: &str) -> &str {
    method_key
        .split_once('(')
        .map(|(name, _)| name)
        .unwrap_or(method_key)
}

fn find_method_diff_index(
    dex_diff: &lc_apk::DexDiff,
    class_name: &str,
    method_key: &str,
) -> Option<usize> {
    dex_diff
        .method_diffs
        .iter()
        .position(|m| m.class_name == class_name && m.method_key == method_key)
}

fn find_primary_class_method_idx(dex_diff: &lc_apk::DexDiff, class_name: &str) -> Option<usize> {
    dex_diff
        .method_diffs
        .iter()
        .position(|m| {
            m.class_name == class_name
                && m.status == DiffKind::Modified
                && (m.left_smali.is_some() || m.right_smali.is_some())
        })
        .or_else(|| {
            dex_diff.method_diffs.iter().position(|m| {
                m.class_name == class_name && (m.left_smali.is_some() || m.right_smali.is_some())
            })
        })
        .or_else(|| {
            dex_diff
                .method_diffs
                .iter()
                .position(|m| m.class_name == class_name)
        })
}

fn flatten_dex_rows(
    dex_diff: &lc_apk::DexDiff,
    filter: DexStatusFilter,
    query: &str,
) -> Vec<DexDisplayRow> {
    let mut rows = Vec::new();
    let q = query.trim().to_ascii_lowercase();
    let matches_q = |s: &str| q.is_empty() || s.to_ascii_lowercase().contains(&q);

    if matches!(
        filter,
        DexStatusFilter::All | DexStatusFilter::DiffsOnly | DexStatusFilter::Added
    ) {
        for cls in &dex_diff.added_classes {
            let class_hit = matches_q(cls);
            let matching_method_idx = dex_diff
                .method_diffs
                .iter()
                .position(|m| m.class_name == *cls && matches_q(&m.method_key));
            if class_hit || matching_method_idx.is_some() {
                let class_method_count = dex_diff
                    .method_diffs
                    .iter()
                    .filter(|m| m.class_name == *cls)
                    .count();
                let summary = if class_method_count > 0 {
                    format!("Right-only class ({class_method_count} methods)")
                } else {
                    "Right-only class".to_string()
                };
                let target_idx = if !class_hit {
                    matching_method_idx
                } else {
                    find_primary_class_method_idx(dex_diff, cls)
                };
                rows.push(DexDisplayRow::ClassHeader {
                    class_name: cls.clone(),
                    kind: DiffKind::Added,
                    summary,
                    method_diff_idx: target_idx,
                });
            }
        }
    }

    if matches!(
        filter,
        DexStatusFilter::All | DexStatusFilter::DiffsOnly | DexStatusFilter::Modified
    ) {
        for mc in &dex_diff.modified_classes {
            let class_hit = matches_q(&mc.class_name);
            let matching_added: Vec<&String> = mc
                .added_methods
                .iter()
                .filter(|m| class_hit || matches_q(m))
                .collect();
            let matching_removed: Vec<&String> = mc
                .removed_methods
                .iter()
                .filter(|m| class_hit || matches_q(m))
                .collect();
            let matching_mod: Vec<&lc_apk::DexMethodModification> = mc
                .modified_methods
                .iter()
                .filter(|m| class_hit || matches_q(&m.method_key))
                .collect();
            let matching_f_add: Vec<&String> = mc
                .added_fields
                .iter()
                .filter(|f| class_hit || matches_q(f))
                .collect();
            let matching_f_del: Vec<&String> = mc
                .removed_fields
                .iter()
                .filter(|f| class_hit || matches_q(f))
                .collect();

            if !class_hit
                && matching_added.is_empty()
                && matching_removed.is_empty()
                && matching_mod.is_empty()
                && matching_f_add.is_empty()
                && matching_f_del.is_empty()
            {
                continue;
            }

            rows.push(DexDisplayRow::ClassHeader {
                class_name: mc.class_name.clone(),
                kind: DiffKind::Modified,
                summary: format!(
                    "R+{} / L-{} / ~{} methods",
                    mc.added_methods.len(),
                    mc.removed_methods.len(),
                    mc.modified_methods.len()
                ),
                method_diff_idx: find_primary_class_method_idx(dex_diff, &mc.class_name),
            });

            for m in matching_added {
                rows.push(DexDisplayRow::MemberDelta {
                    label: m.clone(),
                    detail: "right-only method (+R)".to_string(),
                    kind: DiffKind::Added,
                    method_diff_idx: find_method_diff_index(dex_diff, &mc.class_name, m),
                });
            }
            for m in matching_mod {
                let tag = if m.opcode_changed {
                    format!(
                        "opcode changed (insns L {} -> R {})",
                        m.left_insns_size, m.right_insns_size
                    )
                } else if m.bytecode_changed {
                    format!(
                        "operands changed (insns L {} -> R {})",
                        m.left_insns_size, m.right_insns_size
                    )
                } else {
                    "access flags changed".to_string()
                };
                rows.push(DexDisplayRow::MemberDelta {
                    label: m.method_key.clone(),
                    detail: tag,
                    kind: DiffKind::Modified,
                    method_diff_idx: find_method_diff_index(
                        dex_diff,
                        &mc.class_name,
                        &m.method_key,
                    ),
                });
            }
            for m in matching_removed {
                rows.push(DexDisplayRow::MemberDelta {
                    label: m.clone(),
                    detail: "left-only method (-R)".to_string(),
                    kind: DiffKind::Removed,
                    method_diff_idx: find_method_diff_index(dex_diff, &mc.class_name, m),
                });
            }
            for f in matching_f_add {
                rows.push(DexDisplayRow::MemberDelta {
                    label: format!("field {f}"),
                    detail: "right-only field (+R)".to_string(),
                    kind: DiffKind::Added,
                    method_diff_idx: None,
                });
            }
            for f in matching_f_del {
                rows.push(DexDisplayRow::MemberDelta {
                    label: format!("field {f}"),
                    detail: "left-only field (-R)".to_string(),
                    kind: DiffKind::Removed,
                    method_diff_idx: None,
                });
            }
        }
    }

    if matches!(
        filter,
        DexStatusFilter::All | DexStatusFilter::DiffsOnly | DexStatusFilter::Removed
    ) {
        for cls in &dex_diff.removed_classes {
            let class_hit = matches_q(cls);
            let matching_method_idx = dex_diff
                .method_diffs
                .iter()
                .position(|m| m.class_name == *cls && matches_q(&m.method_key));
            if class_hit || matching_method_idx.is_some() {
                let class_method_count = dex_diff
                    .method_diffs
                    .iter()
                    .filter(|m| m.class_name == *cls)
                    .count();
                let summary = if class_method_count > 0 {
                    format!("Left-only class ({class_method_count} methods)")
                } else {
                    "Left-only class".to_string()
                };
                let target_idx = if !class_hit {
                    matching_method_idx
                } else {
                    find_primary_class_method_idx(dex_diff, cls)
                };
                rows.push(DexDisplayRow::ClassHeader {
                    class_name: cls.clone(),
                    kind: DiffKind::Removed,
                    summary,
                    method_diff_idx: target_idx,
                });
            }
        }
    }

    if matches!(filter, DexStatusFilter::All | DexStatusFilter::SameOnly) {
        for cls in &dex_diff.unchanged_classes {
            if matches_q(cls) {
                rows.push(DexDisplayRow::ClassHeader {
                    class_name: cls.clone(),
                    kind: DiffKind::Unchanged,
                    summary: "Same (L=R)".to_string(),
                    method_diff_idx: None,
                });
            }
        }
    }

    rows
}

fn infer_inner_tab_kind(entry_path: &str) -> TabKind {
    let ext = entry_path
        .rsplit('.')
        .next()
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    match ext.as_str() {
        "png" | "jpg" | "jpeg" | "webp" | "gif" | "bmp" | "ico" => TabKind::ImageCompare,
        "json" | "yaml" | "yml" | "toml" => TabKind::StructuredCompare,
        "txt" | "md" | "properties" | "mf" | "sf" | "cfg" | "ini" | "html" | "htm" | "css"
        | "js" | "svg" | "smali" | "pro" | "kotlin_builtins" => TabKind::TextCompare,
        _ => TabKind::HexCompare,
    }
}

fn build_ai_forensic_summary(report: &ApkCompareReport) -> String {
    let mut out = String::with_capacity(1024);
    let _ = writeln!(
        out,
        "APK Forensic Comparison: {} vs {}",
        report.left.file_name, report.right.file_name
    );
    let _ = writeln!(
        out,
        "Size Delta: {} | Signature: {:?} (repackaging_alert={})",
        format_signed_bytes(report.size_delta),
        report.signature_diff.status,
        report.signature_diff.repackaging_alert
    );
    let _ = writeln!(
        out,
        "DEX Similarity: {:.1}% (opcode={:.1}%, string={:.1}%, classes={}->{}, methods={}->{})",
        report.dex_diff.dex_similarity * 100.0,
        report.dex_diff.opcode_similarity * 100.0,
        report.dex_diff.string_similarity * 100.0,
        report.dex_diff.left_class_count,
        report.dex_diff.right_class_count,
        report.dex_diff.left_method_count,
        report.dex_diff.right_method_count
    );
    if !report.forensic_verdict.risk_flags.is_empty() {
        let _ = writeln!(out, "Risk Flags:");
        for flag in &report.forensic_verdict.risk_flags {
            let _ = writeln!(out, "- {flag}");
        }
    }
    if !report.dex_diff.added_classes.is_empty() {
        let _ = writeln!(
            out,
            "Added DEX classes: {}",
            report
                .dex_diff
                .added_classes
                .iter()
                .take(12)
                .cloned()
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
    out
}

fn kpi_card(
    label: &str,
    value: String,
    sub: String,
    val_color: Hsla,
    c: &DiffThemeColors,
) -> impl IntoElement {
    v_flex()
        .flex_1()
        .w_0()
        .min_w_0()
        .p(px(10.))
        .gap(px(3.))
        .rounded(px(6.))
        .bg(c.surface_panel)
        .border_1()
        .border_color(c.border_default)
        .child(
            div()
                .text_size(px(11.))
                .text_color(c.text_muted)
                .truncate()
                .child(label.to_string()),
        )
        .child(
            div()
                .text_sm()
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(val_color)
                .truncate()
                .child(value),
        )
        .child(
            div()
                .text_size(px(11.))
                .text_color(c.text_secondary)
                .truncate()
                .child(sub),
        )
}

fn card_header(
    icon: IconName,
    title: &str,
    trailing: Option<String>,
    c: &DiffThemeColors,
) -> impl IntoElement {
    h_flex()
        .h(px(34.))
        .w_full()
        .flex_shrink_0()
        .px(px(10.))
        .gap(px(8.))
        .bg(c.surface_toolbar)
        .items_center()
        .justify_between()
        .child(
            h_flex()
                .gap(px(6.))
                .items_center()
                .min_w_0()
                .child(icon_16(icon, c.accent))
                .child(
                    div()
                        .text_sm()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(c.text_primary)
                        .truncate()
                        .child(title.to_string()),
                ),
        )
        .when_some(trailing, |el, txt| {
            el.child(
                div()
                    .flex_shrink_0()
                    .text_xs()
                    .text_color(c.text_muted)
                    .whitespace_nowrap()
                    .child(txt),
            )
        })
}

fn meta_compare_row(
    key: &str,
    left: &str,
    right: &str,
    changed: bool,
    danger_flag: bool,
    locale: Locale,
    c: &DiffThemeColors,
) -> impl IntoElement {
    let row_bg = if danger_flag {
        c.del_bg
    } else if changed {
        c.mod_bg
    } else {
        c.surface_panel
    };
    let right_fg = if danger_flag {
        c.del_fg
    } else if changed {
        c.mod_fg
    } else {
        c.text_primary
    };
    let status = if changed {
        SideDiffStatus::Modified
    } else {
        SideDiffStatus::Same
    };

    h_flex()
        .w_full()
        .flex_shrink_0()
        .px(px(10.))
        .py(px(6.))
        .gap(px(10.))
        .bg(row_bg)
        .border_b_1()
        .border_color(c.border_subtle)
        .items_center()
        .child(
            div()
                .w(px(156.))
                .flex_shrink_0()
                .text_xs()
                .text_color(c.text_secondary)
                .child(key.to_string()),
        )
        .child(
            div()
                .flex_1()
                .w_0()
                .min_w_0()
                .truncate()
                .text_xs()
                .text_color(c.text_primary)
                .child(left.to_string()),
        )
        .child(
            div()
                .flex_1()
                .w_0()
                .min_w_0()
                .truncate()
                .text_xs()
                .font_weight(if changed {
                    FontWeight::MEDIUM
                } else {
                    FontWeight::NORMAL
                })
                .text_color(right_fg)
                .child(right.to_string()),
        )
        .child(
            div()
                .w(px(124.))
                .flex_shrink_0()
                .child(side_diff_badge(status, locale, c)),
        )
}

fn render_signature_card(
    heading: &str,
    file_name: &str,
    sig: &ApkSignatureInfo,
    side_dot: Hsla,
    locale: Locale,
    c: &DiffThemeColors,
) -> impl IntoElement {
    v_flex()
        .flex_1()
        .w_0()
        .min_w_0()
        .rounded(px(6.))
        .bg(c.surface_panel)
        .border_1()
        .border_color(c.border_default)
        .overflow_hidden()
        .child(
            h_flex()
                .h(px(34.))
                .w_full()
                .px(px(10.))
                .gap(px(6.))
                .bg(c.surface_toolbar)
                .items_center()
                .justify_between()
                .child(
                    h_flex()
                        .gap(px(6.))
                        .items_center()
                        .min_w_0()
                        .child(status_dot(side_dot))
                        .child(icon_16(IconName::KeyRound, c.accent))
                        .child(
                            div()
                                .text_sm()
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(c.text_primary)
                                .truncate()
                                .child(heading.to_string()),
                        ),
                )
                .child(
                    div()
                        .flex_shrink_0()
                        .text_size(px(11.))
                        .text_color(c.text_muted)
                        .truncate()
                        .child(file_name.to_string()),
                ),
        )
        .child(hairline_h(c))
        .child(
            v_flex()
                .p(px(10.))
                .gap(px(8.))
                .child(
                    h_flex()
                        .gap(px(6.))
                        .items_center()
                        .child(scheme_pill("v1 JAR", sig.v1_jar, c))
                        .child(scheme_pill("v2", sig.v2_apk_sig, c))
                        .child(scheme_pill("v3", sig.v3_apk_sig, c))
                        .child(scheme_pill("v3.1", sig.v3_1_apk_sig, c)),
                )
                .child(if sig.certificates.is_empty() {
                    div()
                        .text_xs()
                        .text_color(c.text_muted)
                        .child(if locale == Locale::ZhCn {
                            "未检测到 X.509 签名证书 (未签名)"
                        } else {
                            "No X.509 signing certificate detected (Unsigned)"
                        })
                        .into_any_element()
                } else {
                    v_flex()
                        .gap(px(8.))
                        .children(sig.certificates.iter().map(|cert| render_cert_detail(cert, c)))
                        .into_any_element()
                }),
        )
}

fn scheme_pill(label: &'static str, active: bool, c: &DiffThemeColors) -> impl IntoElement {
    div()
        .h(px(22.))
        .px(px(7.))
        .rounded(px(4.))
        .flex()
        .items_center()
        .bg(if active { c.accent_subtle } else { c.surface_editor })
        .border_1()
        .border_color(if active { c.accent } else { c.border_default })
        .text_size(px(11.))
        .line_height(relative(1.))
        .font_weight(if active {
            FontWeight::SEMIBOLD
        } else {
            FontWeight::NORMAL
        })
        .text_color(if active { c.accent } else { c.text_disabled })
        .child(label)
}

fn render_cert_detail(cert: &ApkCertificateInfo, c: &DiffThemeColors) -> impl IntoElement {
    v_flex()
        .p(px(8.))
        .gap(px(4.))
        .rounded(px(4.))
        .bg(c.surface_editor)
        .border_1()
        .border_color(c.border_subtle)
        .child(cert_kv("Subject", &cert.subject, c))
        .child(cert_kv("Issuer", &cert.issuer, c))
        .child(cert_kv("Serial / Key", &format!("{}  |  {}", cert.serial_hex, cert.key_algorithm), c))
        .child(cert_kv("Validity", &format!("{} -> {}", cert.not_before, cert.not_after), c))
        .child(cert_kv("SHA-256", &cert.sha256_fingerprint, c))
        .child(cert_kv("SHA-1", &cert.sha1_fingerprint, c))
}

fn cert_kv(key: &'static str, val: &str, c: &DiffThemeColors) -> impl IntoElement {
    h_flex()
        .w_full()
        .gap(px(8.))
        .items_start()
        .child(
            div()
                .w(px(72.))
                .flex_shrink_0()
                .text_size(px(11.))
                .text_color(c.text_muted)
                .child(key),
        )
        .child(
            div()
                .flex_1()
                .min_w_0()
                .text_size(px(11.))
                .text_color(c.text_primary)
                .child(val.to_string()),
        )
}

fn permission_diff_row(
    name: &str,
    dangerous: bool,
    kind: DiffKind,
    locale: Locale,
    c: &DiffThemeColors,
) -> impl IntoElement {
    let (bg, _) = kind_row_colors(kind, c);
    h_flex()
        .w_full()
        .flex_shrink_0()
        .px(px(6.))
        .py(px(4.))
        .gap(px(8.))
        .rounded(px(4.))
        .bg(if kind == DiffKind::Unchanged {
            c.surface_editor
        } else {
            bg
        })
        .items_center()
        .child(
            div()
                .w(px(124.))
                .flex_shrink_0()
                .child(side_diff_badge(diff_kind_to_side_status(kind), locale, c)),
        )
        .child(
            div()
                .flex_1()
                .min_w_0()
                .truncate()
                .text_xs()
                .text_color(c.text_primary)
                .child(name.to_string()),
        )
        .when(dangerous, |el| {
            el.child(
                div()
                    .h(px(20.))
                    .px(px(6.))
                    .rounded(px(4.))
                    .bg(c.del_bg)
                    .border_1()
                    .border_color(c.danger)
                    .flex()
                    .items_center()
                    .flex_shrink_0()
                    .text_size(px(10.5))
                    .line_height(relative(1.))
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(c.del_fg)
                    .child(if locale == Locale::ZhCn {
                        "危险权限"
                    } else {
                        "DANGEROUS"
                    }),
            )
        })
}

fn component_diff_row(
    comp_kind: &str,
    name: &str,
    diff_kind: DiffKind,
    exported_alert: bool,
    detail: Option<String>,
    locale: Locale,
    c: &DiffThemeColors,
) -> impl IntoElement {
    let (bg, _) = kind_row_colors(diff_kind, c);
    h_flex()
        .w_full()
        .flex_shrink_0()
        .px(px(6.))
        .py(px(4.))
        .gap(px(8.))
        .rounded(px(4.))
        .bg(bg)
        .items_center()
        .child(
            div()
                .w(px(124.))
                .flex_shrink_0()
                .child(side_diff_badge(
                    diff_kind_to_side_status(diff_kind),
                    locale,
                    c,
                )),
        )
        .child(
            div()
                .h(px(20.))
                .px(px(6.))
                .rounded(px(4.))
                .bg(c.surface_editor)
                .flex()
                .items_center()
                .flex_shrink_0()
                .text_size(px(10.5))
                .line_height(relative(1.))
                .text_color(c.text_secondary)
                .child(comp_kind.to_string()),
        )
        .child(
            div()
                .flex_1()
                .min_w_0()
                .truncate()
                .text_xs()
                .text_color(c.text_primary)
                .child(name.to_string()),
        )
        .when_some(detail, |el, txt| {
            el.child(
                div()
                    .flex_shrink_0()
                    .text_size(px(10.5))
                    .text_color(c.text_muted)
                    .child(txt),
            )
        })
        .when(exported_alert, |el| {
            el.child(
                div()
                    .h(px(20.))
                    .px(px(6.))
                    .rounded(px(4.))
                    .bg(c.mod_bg)
                    .border_1()
                    .border_color(c.warning)
                    .flex()
                    .items_center()
                    .flex_shrink_0()
                    .text_size(px(10.5))
                    .line_height(relative(1.))
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(c.mod_fg)
                    .child("exported=true"),
            )
        })
}

fn manifest_side_colors(
    row: &AlignedRow,
    is_left: bool,
    is_selected: bool,
    c: &DiffThemeColors,
) -> (Hsla, Hsla) {
    let bg = match row.kind {
        DiffKind::Added => {
            if is_left {
                c.empty_hatch
            } else {
                c.add_bg
            }
        }
        DiffKind::Removed => {
            if is_left {
                c.del_bg
            } else {
                c.empty_hatch
            }
        }
        DiffKind::Modified => c.mod_bg,
        _ => {
            if is_selected {
                c.selection_bg
            } else {
                c.surface_editor
            }
        }
    };
    let gutter = match row.kind {
        DiffKind::Added => {
            if is_left {
                c.surface_gutter
            } else {
                c.add_gutter
            }
        }
        DiffKind::Removed => {
            if is_left {
                c.del_gutter
            } else {
                c.surface_gutter
            }
        }
        DiffKind::Modified => c.mod_gutter,
        _ => c.surface_gutter,
    };
    (bg, gutter)
}

fn diff_kind_to_side_status(kind: DiffKind) -> SideDiffStatus {
    match kind {
        DiffKind::Added => SideDiffStatus::RightOnly,
        DiffKind::Removed => SideDiffStatus::LeftOnly,
        DiffKind::Modified => SideDiffStatus::Modified,
        DiffKind::Moved => SideDiffStatus::Moved,
        DiffKind::Conflict => SideDiffStatus::Conflict,
        DiffKind::Unchanged => SideDiffStatus::Same,
    }
}

fn kind_row_colors(kind: DiffKind, c: &DiffThemeColors) -> (Hsla, Hsla) {
    match kind {
        DiffKind::Added => (c.add_bg, c.add_fg),
        DiffKind::Removed => (c.del_bg, c.del_fg),
        DiffKind::Modified => (c.mod_bg, c.mod_fg),
        _ => (c.surface_panel, c.text_muted),
    }
}

fn format_side_pair(right_added: usize, left_only: usize, locale: Locale) -> String {
    if locale == Locale::ZhCn {
        format!("右增 +{right_added} / 左独 -{left_only}")
    } else {
        format!("R+{right_added} / L-{left_only}")
    }
}

fn format_side_counts_compact(
    right_added: usize,
    left_only: usize,
    modified: usize,
    locale: Locale,
) -> String {
    if locale == Locale::ZhCn {
        format!("右+{right_added} 左-{left_only} 改~{modified}")
    } else {
        format!("R+{right_added} L-{left_only} ~{modified}")
    }
}

fn sig_status_label(status: SignatureDiffStatus, locale: Locale) -> &'static str {
    match (status, locale) {
        (SignatureDiffStatus::Identical, Locale::ZhCn) => "签名与证书完全一致",
        (SignatureDiffStatus::Identical, Locale::EnUs) => "Identical",
        (SignatureDiffStatus::CertificateChanged, Locale::ZhCn) => "签名证书已变更",
        (SignatureDiffStatus::CertificateChanged, Locale::EnUs) => "Certificate Changed",
        (SignatureDiffStatus::SchemeChanged, Locale::ZhCn) => "签名方案版本变更 (证书一致)",
        (SignatureDiffStatus::SchemeChanged, Locale::EnUs) => "Scheme Changed (Same Cert)",
        (SignatureDiffStatus::Unsigned, Locale::ZhCn) => "双方均未签名",
        (SignatureDiffStatus::Unsigned, Locale::EnUs) => "Both Unsigned",
        (SignatureDiffStatus::OneSideUnsigned, Locale::ZhCn) => "单侧未签名",
        (SignatureDiffStatus::OneSideUnsigned, Locale::EnUs) => "One Side Unsigned",
    }
}

fn category_label(cat: ApkEntryCategory, locale: Locale) -> &'static str {
    match (cat, locale) {
        (ApkEntryCategory::Manifest, Locale::ZhCn) => "Manifest 清单",
        (ApkEntryCategory::Dex, Locale::ZhCn) => "DEX 字节码",
        (ApkEntryCategory::NativeLib, Locale::ZhCn) => "Native .so 库",
        (ApkEntryCategory::Resources, Locale::ZhCn) => "资源 (res/arsc)",
        (ApkEntryCategory::Assets, Locale::ZhCn) => "Assets 资产",
        (ApkEntryCategory::SignatureMeta, Locale::ZhCn) => "签名 META-INF",
        (ApkEntryCategory::Other, Locale::ZhCn) => "其他文件",
        (other, Locale::EnUs) => other.as_str(),
    }
}

fn format_manifest_version(m: Option<&lc_apk::ParsedManifest>) -> String {
    match m {
        Some(m) => format!(
            "code={} / name={}",
            m.version_code
                .map(|v| v.to_string())
                .unwrap_or_else(|| "-".into()),
            m.version_name.as_deref().unwrap_or("-")
        ),
        None => "-".into(),
    }
}

fn format_manifest_sdks(m: Option<&lc_apk::ParsedManifest>) -> String {
    match m {
        Some(m) => format!(
            "min={} / target={} / compile={}",
            m.min_sdk.map(|v| v.to_string()).unwrap_or_else(|| "-".into()),
            m.target_sdk.map(|v| v.to_string()).unwrap_or_else(|| "-".into()),
            m.compile_sdk.map(|v| v.to_string()).unwrap_or_else(|| "-".into()),
        ),
        None => "-".into(),
    }
}

fn format_opt_bool(v: Option<bool>) -> &'static str {
    match v {
        Some(true) => "true",
        Some(false) => "false",
        None => "unset",
    }
}

fn format_manifest_flags(m: Option<&lc_apk::ParsedManifest>) -> String {
    match m {
        Some(m) => format!(
            "debuggable={} / allowBackup={}",
            format_opt_bool(m.debuggable),
            format_opt_bool(m.allow_backup),
        ),
        None => "-".into(),
    }
}

fn format_schemes_short(sig: &ApkSignatureInfo) -> String {
    let s = sig.active_schemes();
    if s.is_empty() {
        "unsigned".to_string()
    } else {
        s.join("+")
    }
}

fn format_bytes(bytes: u64) -> String {
    if bytes >= 1024 * 1024 {
        format!("{:.2} MiB", bytes as f64 / (1024.0 * 1024.0))
    } else if bytes >= 1024 {
        format!("{:.1} KiB", bytes as f64 / 1024.0)
    } else {
        format!("{bytes} B")
    }
}

fn format_signed_bytes(delta: i64) -> String {
    let sign = if delta > 0 {
        "+"
    } else if delta < 0 {
        "-"
    } else {
        ""
    };
    format!("{sign}{}", format_bytes(delta.unsigned_abs()))
}

fn uri_to_display_path(uri: &VfsUri) -> String {
    if let Some(p) = uri.local_path() {
        p.to_string_lossy().into_owned()
    } else {
        uri.to_string()
    }
}

fn parse_local_apk_path(raw: &str) -> PathBuf {
    let trimmed = raw.trim().trim_matches('"').trim_matches('\'');
    if let Ok(uri) = VfsUri::parse(trimmed)
        && let Some(p) = uri.local_path()
    {
        return p.to_path_buf();
    }
    PathBuf::from(trimmed)
}

#[cfg(test)]
mod tests {
    use lc_apk::{build_demo_apk_pair, compare_apk_bytes};
    use lc_core::DiffKind;

    use super::{
        DexDisplayRow, DexStatusFilter, build_ai_forensic_summary, flatten_dex_rows, format_bytes,
        format_insns_delta, format_opt_bool, format_signed_bytes, infer_inner_tab_kind,
        parse_local_apk_path, pick_default_method_diff_idx, prepare_apk_report,
        prepare_smali_method_diff, short_method_name,
    };
    use crate::state::TabKind;

    #[test]
    fn inner_entry_tab_kind_inference() {
        assert_eq!(infer_inner_tab_kind("res/drawable/icon.png"), TabKind::ImageCompare);
        assert_eq!(infer_inner_tab_kind("assets/config.json"), TabKind::StructuredCompare);
        assert_eq!(infer_inner_tab_kind("META-INF/MANIFEST.MF"), TabKind::TextCompare);
        assert_eq!(infer_inner_tab_kind("lib/arm64-v8a/libcore.so"), TabKind::HexCompare);
        assert_eq!(infer_inner_tab_kind("classes.dex"), TabKind::HexCompare);
        assert_eq!(format_bytes(1536), "1.5 KiB");
        assert_eq!(format_signed_bytes(-512), "-512 B");
        assert_eq!(format_opt_bool(Some(true)), "true");
        assert_eq!(format_opt_bool(Some(false)), "false");
        assert_eq!(format_opt_bool(None), "unset");
        assert!(
            parse_local_apk_path("\"E:/builds/app.apk\"")
                .to_string_lossy()
                .contains("app.apk")
        );
    }

    #[test]
    fn demo_apk_pair_prepares_xml_syntax_dex_rows_and_ai_summary() {
        let (left, right) = build_demo_apk_pair();
        let report = compare_apk_bytes("v1.apk", &left, "v2.apk", &right).unwrap();
        let prepared = prepare_apk_report(report, true, None, None);

        assert!(!prepared.manifest_diff_result.rows.is_empty());
        assert!(!prepared.left_xml_syntax.is_empty());
        assert!(!prepared.right_xml_syntax.is_empty());

        let all_rows = flatten_dex_rows(&prepared.report.dex_diff, DexStatusFilter::All, "");
        assert!(!all_rows.is_empty());

        let same_rows =
            flatten_dex_rows(&prepared.report.dex_diff, DexStatusFilter::SameOnly, "");
        assert!(!same_rows.is_empty());
        assert!(same_rows.iter().all(|r| matches!(
            r,
            DexDisplayRow::ClassHeader {
                kind: DiffKind::Unchanged,
                ..
            }
        )));
        assert!(same_rows.iter().any(|r| matches!(
            r,
            DexDisplayRow::ClassHeader { class_name, .. } if class_name.contains("MainActivity")
        )));

        let diff_rows =
            flatten_dex_rows(&prepared.report.dex_diff, DexStatusFilter::DiffsOnly, "");
        assert!(!diff_rows.is_empty());
        assert!(diff_rows.iter().all(|r| !matches!(
            r,
            DexDisplayRow::ClassHeader {
                kind: DiffKind::Unchanged,
                ..
            }
        )));

        let filtered =
            flatten_dex_rows(&prepared.report.dex_diff, DexStatusFilter::All, "AdInjector");
        assert_eq!(filtered.len(), 1);

        let ai_txt = build_ai_forensic_summary(&prepared.report);
        assert!(ai_txt.contains("repackaging_alert=true"));
        assert!(ai_txt.contains("AdInjector"));
    }

    #[test]
    fn demo_apk_pair_auto_selects_and_highlights_smali_method_diff() {
        let (left, right) = build_demo_apk_pair();
        let report = compare_apk_bytes("v1.apk", &left, "v2.apk", &right).unwrap();
        let dex_diff = &report.dex_diff;

        // Auto-select picks ApiClient.fetchConfig (first modified method with Smali)
        let default_idx =
            pick_default_method_diff_idx(dex_diff).expect("default Smali method must be selected");
        let default_method = &dex_diff.method_diffs[default_idx];
        assert_eq!(default_method.class_name, "com.lovelycompare.demo.ApiClient");
        assert!(default_method.method_key.starts_with("fetchConfig("));
        assert_eq!(default_method.status, DiffKind::Modified);

        let prepared = prepare_smali_method_diff(default_method);
        assert!(!prepared.diff_result.rows.is_empty());
        assert!(!prepared.left_syntax.is_empty());
        assert!(!prepared.right_syntax.is_empty());
        assert!(
            prepared
                .diff_result
                .rows
                .iter()
                .any(|r| r.kind != DiffKind::Unchanged)
        );

        // Added AdInjector.uploadDeviceProfile prepares cleanly as Added Smali diff
        let ad_method = dex_diff
            .method_diffs
            .iter()
            .find(|m| {
                m.class_name == "com.lovelycompare.demo.AdInjector"
                    && m.method_key.starts_with("uploadDeviceProfile(")
            })
            .expect("AdInjector.uploadDeviceProfile must exist");
        let ad_prepared = prepare_smali_method_diff(ad_method);
        assert!(!ad_prepared.diff_result.rows.is_empty());
        assert!(
            ad_prepared
                .diff_result
                .rows
                .iter()
                .all(|r| r.kind == DiffKind::Added)
        );
        assert!(!ad_prepared.right_syntax.is_empty());

        // Flattened DEX rows wire clickable method_diff_idx onto both ClassHeader and MemberDelta
        let rows = flatten_dex_rows(dex_diff, DexStatusFilter::All, "");
        assert!(rows.iter().any(|r| matches!(
            r,
            DexDisplayRow::MemberDelta {
                method_diff_idx: Some(_),
                ..
            }
        )));
        assert!(rows.iter().any(|r| matches!(
            r,
            DexDisplayRow::ClassHeader {
                class_name,
                method_diff_idx: Some(_),
                ..
            } if class_name == "com.lovelycompare.demo.AdInjector"
        )));

        assert_eq!(format_insns_delta(Some(12), Some(17)), "insns 12 -> 17 (+5)");
        assert_eq!(format_insns_delta(None, Some(17)), "insns + 17");
        assert_eq!(format_insns_delta(Some(10), None), "insns - 10");
        assert_eq!(short_method_name("fetchConfig() -> java.lang.String"), "fetchConfig");
    }
}
