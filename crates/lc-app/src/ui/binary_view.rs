//! Flagship Executable, Firmware, iOS IPA & Java JAR/WAR Forensic Comparison View (`BinaryView`)
//! built on GPUI Kit 1.1.
//!
//! Powered by `lc_binary` (100% pure Rust, zero OpenSSL / external CLI dependencies):
//! - Dual binary path bar (`InputState`, Enter-to-load, native `file_picker::pick_file_async`
//!   Browse buttons for `.exe`/`.dll`/`.sys`/`.so`/`.dylib`/`.elf`/`.ipa`/`.jar`/`.war`), Swap
//!   Left<->Right, async background analysis (`cx.background_executor()`), 4 built-in realistic
//!   Demo buttons (`ELF` / `PE` / `IPA` / `JAR`, auto-loading `ELF` demo deferred on empty open),
//!   and native Save-As HTML / Markdown / JSON forensic report exports.
//! - 4 Segmented Sub-Tabs:
//!   1. **Overview & Security**: Forensic Verdict banner (Packing `>= 7.0` & Security Regression
//!      alerts), 5 KPI cards, SHA-256 & BLAKE3 chain-of-custody digests, and format-specific
//!      metadata cards (PE Security/VersionInfo, ELF Mitigations/SONAME, IPA Info.plist /
//!      Permissions / Entitlements / MobileProvision, JAR Manifest / JVM class versions).
//!   2. **Sections & Entropy**: Filterable virtualized section diff list with Left/Right raw &
//!      virtual sizes, deltas, permission flags, and visual Shannon Entropy (`0.0–8.0`) horizontal
//!      bars flagging `PACKED (>= 7.0)` sections.
//!   3. **Imports / Exports / Dependencies**: Filterable + searchable virtualized list of Added &
//!      Removed DLLs / `DT_NEEDED` / linked dylibs / imported functions / exported symbols / JAR
//!      classes.
//!   4. **Strings & IOCs**: Filter pills (`All` / `IOCs Only` / `Added` / `Removed`) + live search
//!      `InputState` + virtualized `uniform_list` highlighting URL, IPv4, Registry Key, and File
//!      Path forensic IOC tags.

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
use lc_binary::{
    BinaryCompareReport, BinaryFormat, ExtractedString, ForensicRiskLevel, HIGH_ENTROPY_THRESHOLD,
    IocKind, build_demo_elf_pair, build_demo_ipa_pair, build_demo_jar_pair, build_demo_pe_pair,
    compare_binary_bytes, compare_binary_files, export_binary_html, export_binary_json,
    export_binary_markdown,
};
use lc_core::{DiffKind, Locale, SessionProfile, VfsUri};
use uuid::Uuid;

use crate::state::FocusedLineDetail;
use crate::theme::DiffThemeColors;
use crate::ui::diff_scrollbar::{
    DiffScrollbarState, DiffTrackKind, DiffTrackSegment, diff_scrollbar_header_cap,
    render_diff_scrollbar, segments_from_statuses,
};
use crate::ui::file_picker::{FileFilter, pick_file_async, save_file_async};
use crate::ui::view_bridge::{ViewEvent, ViewRuntimeContext};
use crate::ui::{
    BTN_CHIP_H, BTN_SUBTAB_H, LcButtonExt as _, SideDiffStatus, hairline_h, hairline_v, icon_14,
    icon_15, icon_16, icon_18, side_diff_badge, side_diff_short, status_dot,
};

const SECTION_ROW_HEIGHT_PX: f32 = 34.0;
const SYMBOL_ROW_HEIGHT_PX: f32 = 28.0;
const STRING_ROW_HEIGHT_PX: f32 = 28.0;
const SEARCH_DEBOUNCE_MS: u64 = 140;

const BINARY_PICK_FILTERS: &[FileFilter] = &[
    FileFilter::new(
        "Executables & Packages (PE / ELF / Mach-O / IPA / JAR / WAR)",
        &["exe", "dll", "sys", "so", "dylib", "elf", "o", "ipa", "jar", "war"],
    ),
    FileFilter::new("Windows PE (.exe / .dll / .sys)", &["exe", "dll", "sys"]),
    FileFilter::new("Linux / Android ELF (.so / .elf / .o)", &["so", "elf", "o"]),
    FileFilter::new("Apple Mach-O / IPA (.dylib / .ipa)", &["dylib", "ipa"]),
    FileFilter::new("Java Archives (.jar / .war)", &["jar", "war"]),
];

const HTML_SAVE_FILTERS: &[FileFilter] = &[FileFilter::new("HTML5 Forensic Report", &["html"])];
const MD_SAVE_FILTERS: &[FileFilter] = &[FileFilter::new("Markdown Report", &["md"])];
const JSON_SAVE_FILTERS: &[FileFilter] = &[FileFilter::new("JSON Report", &["json"])];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BinarySubTab {
    OverviewSecurity,
    SectionsEntropy,
    SymbolsDeps,
    StringsIocs,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DemoKind {
    Elf,
    Pe,
    Ipa,
    Jar,
}

impl DemoKind {
    const fn label(self) -> &'static str {
        match self {
            Self::Elf => "ELF",
            Self::Pe => "PE",
            Self::Ipa => "IPA",
            Self::Jar => "JAR",
        }
    }

    const fn file_names(self) -> (&'static str, &'static str) {
        match self {
            Self::Elf => ("libtelemetry_v1.so", "libtelemetry_v2_packed.so"),
            Self::Pe => ("agent_v1.exe", "agent_v2_packed.exe"),
            Self::Ipa => ("LovelyApp_1.0.ipa", "LovelyApp_1.1.ipa"),
            Self::Jar => ("service-core-1.0.war", "service-core-2.0.war"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SectionFilter {
    All,
    DiffsOnly,
    SameOnly,
    PackedOnly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SymbolKindFilter {
    All,
    Dependencies,
    Imports,
    Exports,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SymbolChangeFilter {
    All,
    DiffsOnly,
    SameOnly,
    Added,
    Removed,
    Modified,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StringFilter {
    All,
    DiffsOnly,
    SameOnly,
    IocsOnly,
    Added,
    Removed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExportFormat {
    Html,
    Markdown,
    Json,
}

#[derive(Debug, Clone)]
struct SymbolDisplayRow {
    kind: SymbolKindFilter,
    kind_label: &'static str,
    status: DiffKind,
    target: String,
    name: String,
    detail: String,
}

#[derive(Debug, Clone)]
struct StringDisplayRow {
    status: DiffKind,
    entry: ExtractedString,
}

struct PreparedBinaryReport {
    report: BinaryCompareReport,
    demo_kind: Option<DemoKind>,
}

/// GPUI view entity for executable (PE/ELF/Mach-O) and package (IPA/JAR/WAR) binary forensics.
pub struct BinaryView {
    pub tab_id: Uuid,
    pub profile: SessionProfile,
    pub rt: ViewRuntimeContext,

    left_path_input: Entity<InputState>,
    right_path_input: Entity<InputState>,
    symbol_search_input: Entity<InputState>,
    string_search_input: Entity<InputState>,

    active_tab: BinarySubTab,
    section_filter: SectionFilter,
    symbol_kind_filter: SymbolKindFilter,
    symbol_change_filter: SymbolChangeFilter,
    string_filter: StringFilter,

    is_loading: bool,
    load_generation: u64,
    last_error: Option<String>,
    active_demo: Option<DemoKind>,
    demo_swapped: bool,

    report: Option<BinaryCompareReport>,
    filtered_section_indices: Vec<usize>,
    cached_sections_segments: Arc<[DiffTrackSegment]>,
    all_symbol_rows: Vec<SymbolDisplayRow>,
    filtered_symbol_indices: Vec<usize>,
    cached_symbols_segments: Arc<[DiffTrackSegment]>,
    all_string_rows: Vec<StringDisplayRow>,
    filtered_string_indices: Vec<usize>,
    cached_strings_segments: Arc<[DiffTrackSegment]>,

    symbol_search_gen: u64,
    string_search_gen: u64,

    sections_scroll: UniformListScrollHandle,
    sections_scrollbar_state: DiffScrollbarState,
    symbols_scroll: UniformListScrollHandle,
    symbols_scrollbar_state: DiffScrollbarState,
    strings_scroll: UniformListScrollHandle,
    strings_scrollbar_state: DiffScrollbarState,

    _subscriptions: Vec<Subscription>,
}

impl EventEmitter<ViewEvent> for BinaryView {}

impl BinaryView {
    /// Backing binary forensics engine crate linked for this view.
    pub const ENGINE_CRATE: &'static str = lc_binary::CRATE_NAME;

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
                .placeholder("E:/builds/app_v1.exe | lib.so | app.ipa | svc.jar (Left)")
                .default_value(initial_left)
        });
        let right_path_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("E:/builds/app_v2.exe | lib.so | app.ipa | svc.jar (Right)")
                .default_value(initial_right)
        });
        let symbol_search_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("Filter DLLs, DT_NEEDED, dylibs, imports, exports, JAR classes...")
        });
        let string_search_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("Search extracted ASCII / UTF-16LE strings, URLs, IPs, paths...")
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
        let sub_sym_search = cx.subscribe_in(
            &symbol_search_input,
            window,
            |this, _, ev: &InputEvent, _window, cx| match ev {
                InputEvent::PressEnter { .. } => {
                    this.rebuild_symbol_indices(cx);
                    cx.notify();
                }
                InputEvent::Change => {
                    this.schedule_symbol_search_rebuild(cx);
                }
                _ => {}
            },
        );
        let sub_str_search = cx.subscribe_in(
            &string_search_input,
            window,
            |this, _, ev: &InputEvent, _window, cx| match ev {
                InputEvent::PressEnter { .. } => {
                    this.rebuild_string_indices(cx);
                    cx.notify();
                }
                InputEvent::Change => {
                    this.schedule_string_search_rebuild(cx);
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
            symbol_search_input,
            string_search_input,
            active_tab: BinarySubTab::OverviewSecurity,
            section_filter: SectionFilter::All,
            symbol_kind_filter: SymbolKindFilter::All,
            symbol_change_filter: SymbolChangeFilter::All,
            string_filter: StringFilter::All,
            is_loading: false,
            load_generation: 0,
            last_error: None,
            active_demo: None,
            demo_swapped: false,
            report: None,
            filtered_section_indices: Vec::new(),
            cached_sections_segments: Arc::from([]),
            all_symbol_rows: Vec::new(),
            filtered_symbol_indices: Vec::new(),
            cached_symbols_segments: Arc::from([]),
            all_string_rows: Vec::new(),
            filtered_string_indices: Vec::new(),
            cached_strings_segments: Arc::from([]),
            symbol_search_gen: 0,
            string_search_gen: 0,
            sections_scroll: UniformListScrollHandle::new(),
            sections_scrollbar_state: DiffScrollbarState::new(),
            symbols_scroll: UniformListScrollHandle::new(),
            symbols_scrollbar_state: DiffScrollbarState::new(),
            strings_scroll: UniformListScrollHandle::new(),
            strings_scrollbar_state: DiffScrollbarState::new(),
            _subscriptions: vec![sub_left, sub_right, sub_sym_search, sub_str_search],
        };

        // Defer initial analysis until after shell subscribes to `EventEmitter<ViewEvent>`
        // so status bar and AI forensic context populate cleanly.
        cx.spawn(async move |this, cx| {
            let _ = this.update(cx, |view, cx| {
                if has_both_profile_paths {
                    view.load_from_inputs(cx);
                } else {
                    view.load_demo(DemoKind::Elf, false, cx);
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

    /// Update either the Left (`is_right = false`) or Right (`is_right = true`) binary/package
    /// path in place and reload/re-compare when both sides are populated.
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

    /// Replace both Left and Right binary/package paths in place and reload once.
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
                    "请输入左侧和右侧二进制/包体路径，或点击 ELF/PE/IPA/JAR 示例",
                    "Enter both left and right binary/package paths, or click an ELF/PE/IPA/JAR demo",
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

        let left_path = parse_local_binary_path(&left_raw);
        let right_path = parse_local_binary_path(&right_raw);

        self.profile.left = Some(VfsUri::from_local_path(&left_path));
        self.profile.right = Some(VfsUri::from_local_path(&right_path));
        self.load_generation += 1;
        let generation = self.load_generation;
        self.is_loading = true;
        self.last_error = None;
        self.active_demo = None;
        self.demo_swapped = false;

        cx.emit(ViewEvent::UpdateStatus {
            tab_id: self.tab_id,
            badge: Some(i18n.pick("分析中", "Analyzing").into()),
            summary: format!(
                "{} {} <-> {}",
                i18n.pick("正在解析可执行文件/包体结构与节区熵值:", "Analyzing binaries & entropy:"),
                left_path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("left"),
                right_path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("right"),
            ),
            encoding_eol: Some("PE / ELF / Mach-O / IPA / JAR".into()),
            dirty: false,
        });
        cx.notify();

        let l_clone = left_path.clone();
        let r_clone = right_path.clone();
        let bg = cx.background_executor().spawn(async move {
            let report = compare_binary_files(&l_clone, &r_clone)?;
            Ok::<PreparedBinaryReport, lc_binary::BinaryError>(PreparedBinaryReport {
                report,
                demo_kind: None,
            })
        });

        cx.spawn(async move |this, cx| {
            let res = bg.await;
            let _ = this.update(cx, |view, cx| {
                if view.load_generation != generation {
                    return;
                }
                view.is_loading = false;
                match res {
                    Ok(prepared) => view.apply_prepared_report(prepared, cx),
                    Err(err) => {
                        let msg = err.to_string();
                        view.last_error = Some(msg.clone());
                        cx.emit(ViewEvent::LogOperation(format!(
                            "Binary analysis error: {msg}"
                        )));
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

    fn load_demo(&mut self, kind: DemoKind, swapped: bool, cx: &mut Context<Self>) {
        let i18n = self.rt.i18n();
        self.load_generation += 1;
        let generation = self.load_generation;
        self.is_loading = true;
        self.last_error = None;
        self.active_demo = Some(kind);
        self.demo_swapped = swapped;

        cx.emit(ViewEvent::UpdateStatus {
            tab_id: self.tab_id,
            badge: Some(format!("{} {}", kind.label(), i18n.pick("示例", "Demo"))),
            summary: format!(
                "{} ({})",
                i18n.pick(
                    "正在构建并解析内置真实二进制取证示例对",
                    "Building and analyzing built-in binary forensic demo pair",
                ),
                kind.label()
            ),
            encoding_eol: Some(format!("{} Demo", kind.label())),
            dirty: false,
        });
        cx.notify();

        let bg = cx.background_executor().spawn(async move {
            let (left_bytes, right_bytes) = match kind {
                DemoKind::Elf => build_demo_elf_pair(),
                DemoKind::Pe => build_demo_pe_pair(),
                DemoKind::Ipa => build_demo_ipa_pair(),
                DemoKind::Jar => build_demo_jar_pair(),
            };
            let (l_name, r_name) = kind.file_names();
            let report = if swapped {
                compare_binary_bytes(r_name, &right_bytes, l_name, &left_bytes)?
            } else {
                compare_binary_bytes(l_name, &left_bytes, r_name, &right_bytes)?
            };
            Ok::<PreparedBinaryReport, lc_binary::BinaryError>(PreparedBinaryReport {
                report,
                demo_kind: Some(kind),
            })
        });

        cx.spawn(async move |this, cx| {
            let res = bg.await;
            let _ = this.update(cx, |view, cx| {
                if view.load_generation != generation {
                    return;
                }
                view.is_loading = false;
                match res {
                    Ok(prepared) => view.apply_prepared_report(prepared, cx),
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
        if left_val.trim().is_empty()
            && right_val.trim().is_empty()
            && let Some(kind) = self.active_demo
        {
            let next_swapped = !self.demo_swapped;
            self.load_demo(kind, next_swapped, cx);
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

    fn browse_binary_file(&mut self, is_left: bool, window: &mut Window, cx: &mut Context<Self>) {
        let i18n = self.rt.i18n();
        let title = if is_left {
            i18n.pick(
                "选择左侧可执行文件 / IPA / JAR / WAR",
                "Select Left Executable / IPA / JAR / WAR",
            )
        } else {
            i18n.pick(
                "选择右侧可执行文件 / IPA / JAR / WAR",
                "Select Right Executable / IPA / JAR / WAR",
            )
        };
        pick_file_async(
            title,
            BINARY_PICK_FILTERS,
            window,
            cx,
            move |this, path, window, cx| {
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
            },
        );
    }

    fn apply_prepared_report(
        &mut self,
        prepared: PreparedBinaryReport,
        cx: &mut Context<Self>,
    ) {
        self.active_demo = prepared.demo_kind;
        self.all_symbol_rows = build_symbol_rows(&prepared.report);
        self.all_string_rows = build_string_rows(&prepared.report);
        self.report = Some(prepared.report);

        self.rebuild_section_indices();
        self.rebuild_symbol_indices(cx);
        self.rebuild_string_indices(cx);
        self.emit_status_and_ai(cx);

        if let Some(report) = &self.report {
            let i18n = self.rt.i18n();
            cx.emit(ViewEvent::LogOperation(format!(
                "{}: {} <-> {} ({}, risk={}, packing_alerts={}, regressions={}, added_iocs={})",
                i18n.pick("二进制取证分析完成", "Binary forensic analysis complete"),
                report.left.file_name,
                report.right.file_name,
                report.right.format.as_str(),
                report.verdict.risk_level.as_str(),
                report.verdict.packing_alerts.len(),
                report.verdict.security_regressions.len(),
                report.strings_diff.added_iocs.len(),
            )));
        }

        cx.notify();
    }

    fn emit_status_and_ai(&self, cx: &mut Context<Self>) {
        let Some(report) = &self.report else {
            return;
        };
        let i18n = self.rt.i18n();

        let badge = match report.verdict.risk_level {
            ForensicRiskLevel::Critical => Some(i18n.pick("严重风险", "CRITICAL").to_string()),
            ForensicRiskLevel::High => Some(i18n.pick("高危告警", "HIGH RISK").to_string()),
            ForensicRiskLevel::Medium => Some(i18n.pick("中度变更", "MEDIUM").to_string()),
            ForensicRiskLevel::Identical => Some(i18n.pick("字节一致", "IDENTICAL").to_string()),
            ForensicRiskLevel::Low => Some(
                self.active_demo
                    .map(|d| format!("{} {}", d.label(), i18n.pick("示例", "Demo")))
                    .unwrap_or_else(|| report.right.format.as_str().to_string()),
            ),
        };

        let summary = if i18n.locale() == Locale::ZhCn {
            format!(
                "{} ({}) · 体积 {} · 加壳告警 {} · 安全退化 {} · 符号 {:.1}% · 右增 IOC +{}",
                report.right.format.as_str(),
                report.right.architectures.join("/"),
                format_signed_bytes(report.size_delta),
                report.verdict.packing_alerts.len(),
                report.verdict.security_regressions.len(),
                report.verdict.symbol_jaccard * 100.0,
                report.strings_diff.added_iocs.len(),
            )
        } else {
            format!(
                "{} ({}) | Size {} | Packing {} | Regressions {} | Symbols {:.1}% | IOCs R+{}",
                report.right.format.as_str(),
                report.right.architectures.join("/"),
                format_signed_bytes(report.size_delta),
                report.verdict.packing_alerts.len(),
                report.verdict.security_regressions.len(),
                report.verdict.symbol_jaccard * 100.0,
                report.strings_diff.added_iocs.len(),
            )
        };

        let encoding_eol = Some(format!(
            "H: {:.2} -> {:.2}",
            report.left.overall_entropy, report.right.overall_entropy
        ));

        cx.emit(ViewEvent::UpdateStatus {
            tab_id: self.tab_id,
            badge,
            summary,
            encoding_eol,
            dirty: false,
        });

        cx.emit(ViewEvent::UpdateAiContext {
            label: format!(
                "Binary ({}): {} <-> {}",
                report.right.format.as_str(),
                report.left.file_name,
                report.right.file_name
            ),
            diff_text: build_ai_forensic_summary(report),
        });
    }

    fn schedule_symbol_search_rebuild(&mut self, cx: &mut Context<Self>) {
        self.symbol_search_gen = self.symbol_search_gen.wrapping_add(1);
        let generation = self.symbol_search_gen;
        cx.spawn(async move |this, cx| {
            cx.background_executor()
                .timer(Duration::from_millis(SEARCH_DEBOUNCE_MS))
                .await;
            let _ = this.update(cx, |view, cx| {
                if view.symbol_search_gen != generation {
                    return;
                }
                view.rebuild_symbol_indices(cx);
                cx.notify();
            });
        })
        .detach();
    }

    fn schedule_string_search_rebuild(&mut self, cx: &mut Context<Self>) {
        self.string_search_gen = self.string_search_gen.wrapping_add(1);
        let generation = self.string_search_gen;
        cx.spawn(async move |this, cx| {
            cx.background_executor()
                .timer(Duration::from_millis(SEARCH_DEBOUNCE_MS))
                .await;
            let _ = this.update(cx, |view, cx| {
                if view.string_search_gen != generation {
                    return;
                }
                view.rebuild_string_indices(cx);
                cx.notify();
            });
        })
        .detach();
    }

    fn rebuild_section_indices(&mut self) {
        let Some(report) = &self.report else {
            self.filtered_section_indices.clear();
            self.cached_sections_segments = Arc::from([]);
            return;
        };
        self.filtered_section_indices = report
            .section_diffs
            .iter()
            .enumerate()
            .filter(|(_, s)| match self.section_filter {
                SectionFilter::All => true,
                SectionFilter::DiffsOnly => s.status != DiffKind::Unchanged,
                SectionFilter::SameOnly => s.status == DiffKind::Unchanged,
                SectionFilter::PackedOnly => {
                    s.packing_alert
                        || s.right_entropy.unwrap_or(0.0) >= HIGH_ENTROPY_THRESHOLD
                        || s.left_entropy.unwrap_or(0.0) >= HIGH_ENTROPY_THRESHOLD
                }
            })
            .map(|(ix, _)| ix)
            .collect();

        let sec_count = self.filtered_section_indices.len();
        let mut sec_segments = segments_from_statuses(
            sec_count,
            self.filtered_section_indices.iter().map(|&idx| {
                report
                    .section_diffs
                    .get(idx)
                    .and_then(|s| DiffTrackKind::from_diff_kind(s.status))
            }),
        );
        for (pos, &idx) in self.filtered_section_indices.iter().enumerate() {
            if report
                .section_diffs
                .get(idx)
                .is_some_and(|s| s.packing_alert)
            {
                sec_segments.push(DiffTrackSegment::point_at(
                    pos,
                    sec_count,
                    DiffTrackKind::Warning,
                ));
            }
        }
        self.cached_sections_segments = sec_segments.into();
    }

    fn rebuild_symbol_indices(&mut self, cx: &App) {
        self.symbol_search_gen = self.symbol_search_gen.wrapping_add(1);
        let query = self
            .symbol_search_input
            .read(cx)
            .value()
            .trim()
            .to_ascii_lowercase();
        self.filtered_symbol_indices = self
            .all_symbol_rows
            .iter()
            .enumerate()
            .filter(|(_, row)| {
                let kind_ok = self.symbol_kind_filter == SymbolKindFilter::All
                    || row.kind == self.symbol_kind_filter;
                if !kind_ok {
                    return false;
                }
                let change_ok = match self.symbol_change_filter {
                    SymbolChangeFilter::All => true,
                    SymbolChangeFilter::DiffsOnly => row.status != DiffKind::Unchanged,
                    SymbolChangeFilter::SameOnly => row.status == DiffKind::Unchanged,
                    SymbolChangeFilter::Added => row.status == DiffKind::Added,
                    SymbolChangeFilter::Removed => row.status == DiffKind::Removed,
                    SymbolChangeFilter::Modified => row.status == DiffKind::Modified,
                };
                if !change_ok {
                    return false;
                }
                query.is_empty()
                    || row.name.to_ascii_lowercase().contains(&query)
                    || row.target.to_ascii_lowercase().contains(&query)
                    || row.detail.to_ascii_lowercase().contains(&query)
            })
            .map(|(ix, _)| ix)
            .collect();

        let sym_count = self.filtered_symbol_indices.len();
        self.cached_symbols_segments = segments_from_statuses(
            sym_count,
            self.filtered_symbol_indices.iter().map(|&idx| {
                self.all_symbol_rows
                    .get(idx)
                    .and_then(|r| DiffTrackKind::from_diff_kind(r.status))
            }),
        )
        .into();
    }

    fn rebuild_string_indices(&mut self, cx: &App) {
        self.string_search_gen = self.string_search_gen.wrapping_add(1);
        let query = self
            .string_search_input
            .read(cx)
            .value()
            .trim()
            .to_ascii_lowercase();
        self.filtered_string_indices = self
            .all_string_rows
            .iter()
            .enumerate()
            .filter(|(_, row)| {
                let filter_ok = match self.string_filter {
                    StringFilter::All => true,
                    StringFilter::DiffsOnly => row.status != DiffKind::Unchanged,
                    StringFilter::SameOnly => row.status == DiffKind::Unchanged,
                    StringFilter::IocsOnly => row.entry.ioc_kind.is_some(),
                    StringFilter::Added => row.status == DiffKind::Added,
                    StringFilter::Removed => row.status == DiffKind::Removed,
                };
                if !filter_ok {
                    return false;
                }
                if query.is_empty() {
                    return true;
                }
                let ioc_match = row
                    .entry
                    .ioc_kind
                    .is_some_and(|k| k.as_str().to_ascii_lowercase().contains(&query));
                ioc_match || row.entry.value.to_ascii_lowercase().contains(&query)
            })
            .map(|(ix, _)| ix)
            .collect();

        let str_count = self.filtered_string_indices.len();
        self.cached_strings_segments = segments_from_statuses(
            str_count,
            self.filtered_string_indices.iter().map(|&idx| {
                self.all_string_rows.get(idx).and_then(|r| {
                    if r.entry.ioc_kind.is_some() && r.status == DiffKind::Unchanged {
                        Some(DiffTrackKind::Warning)
                    } else {
                        DiffTrackKind::from_diff_kind(r.status)
                    }
                })
            }),
        )
        .into();
    }

    fn export_report(&self, format: ExportFormat, window: &Window, cx: &mut Context<Self>) {
        let i18n = self.rt.i18n();
        let Some(report) = self.report.clone() else {
            cx.emit(ViewEvent::Toast {
                is_error: true,
                message: i18n
                    .pick(
                        "暂无可导出的二进制取证报告",
                        "No binary forensic report available to export",
                    )
                    .into(),
            });
            return;
        };

        let theme_id = self.rt.theme_id;
        let locale = self.rt.locale;
        let (ext, filters, title) = match format {
            ExportFormat::Html => (
                "html",
                HTML_SAVE_FILTERS,
                i18n.pick("保存 HTML 二进制取证报告", "Save HTML Binary Forensic Report"),
            ),
            ExportFormat::Markdown => (
                "md",
                MD_SAVE_FILTERS,
                i18n.pick("保存 Markdown 二进制取证报告", "Save Markdown Binary Forensic Report"),
            ),
            ExportFormat::Json => (
                "json",
                JSON_SAVE_FILTERS,
                i18n.pick("保存 JSON 二进制取证报告", "Save JSON Binary Forensic Report"),
            ),
        };

        let slug = sanitize_filename_slug(&report.right.file_name);
        let default_name = format!(
            "lovelycompare_binary_{slug}_{}.{ext}",
            chrono::Local::now().format("%Y%m%d_%H%M%S")
        );

        save_file_async(
            title,
            default_name,
            filters,
            window,
            cx,
            move |_this, out_path, _window, cx| {
                let bg = cx.background_executor().spawn(async move {
                    let content_res: Result<String, String> = match format {
                        ExportFormat::Html => Ok(export_binary_html(&report, theme_id, locale)),
                        ExportFormat::Markdown => Ok(export_binary_markdown(&report)),
                        ExportFormat::Json => {
                            export_binary_json(&report).map_err(|e| format!("Export serialization failed: {e}"))
                        }
                    };
                    content_res
                        .and_then(|content| {
                            std::fs::write(&out_path, content).map_err(|e| e.to_string())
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
                                    i18n.pick("已导出二进制取证报告", "Exported binary forensic report"),
                                    out_path.display()
                                );
                                cx.emit(ViewEvent::LogOperation(msg.clone()));
                                cx.emit(ViewEvent::Toast {
                                    is_error: false,
                                    message: msg,
                                });
                            }
                            Err(err) => {
                                let msg = format!(
                                    "{}: {err}",
                                    i18n.pick("导出写入失败", "Report export failed")
                                );
                                cx.emit(ViewEvent::LogOperation(msg.clone()));
                                cx.emit(ViewEvent::Toast {
                                    is_error: true,
                                    message: msg,
                                });
                            }
                        }
                    });
                })
                .detach();
            },
        );
    }

    // ========================================================================
    // Path Bar & Sub-Tab Toolbar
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
            // Left binary path + native Browse button
            .child(
                h_flex()
                    .flex_1()
                    .min_w_0()
                    .gap(px(5.))
                    .items_center()
                    .child(status_dot(c.del_gutter))
                    .child(
                        div()
                            .text_xs()
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(c.text_muted)
                            .child("L"),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .child(Input::new(&self.left_path_input).small().cleanable(true)),
                    )
                    .child(
                        Button::new("binary-browse-left")
                            .ghost()
                            .lc_icon()
                            .icon(IconName::FolderOpen)
                            .tooltip(i18n.pick("浏览左侧可执行文件/包体...", "Browse left binary/package..."))
                            .disabled(loading)
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.browse_binary_file(true, window, cx);
                            })),
                    ),
            )
            // Swap Left <-> Right
            .child(
                Button::new("binary-swap-sides")
                    .ghost()
                    .lc_icon()
                    .icon(IconName::ArrowLeftRight)
                    .tooltip(i18n.pick("交换左右文件", "Swap left and right"))
                    .disabled(loading)
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.swap_sides(window, cx);
                    })),
            )
            // Right binary path + native Browse button
            .child(
                h_flex()
                    .flex_1()
                    .min_w_0()
                    .gap(px(5.))
                    .items_center()
                    .child(status_dot(c.add_gutter))
                    .child(
                        div()
                            .text_xs()
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(c.text_muted)
                            .child("R"),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .child(Input::new(&self.right_path_input).small().cleanable(true)),
                    )
                    .child(
                        Button::new("binary-browse-right")
                            .ghost()
                            .lc_icon()
                            .icon(IconName::FolderOpen)
                            .tooltip(i18n.pick("浏览右侧可执行文件/包体...", "Browse right binary/package..."))
                            .disabled(loading)
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.browse_binary_file(false, window, cx);
                            })),
                    ),
            )
            // Load / Analyze primary CTA
            .child(
                Button::new("binary-analyze-btn")
                    .primary()
                    .lc_action()
                    .icon(IconName::Play)
                    .label(i18n.t("binary.compare_now"))
                    .disabled(loading)
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.load_from_inputs(cx);
                    })),
            )
            .child(hairline_v(&c))
            // 4 Instant Forensic Demo Selector Buttons (ELF / PE / IPA / JAR)
            .child(self.render_demo_button(
                "binary-demo-elf",
                DemoKind::Elf,
                i18n.pick("ELF 示例", "ELF Demo"),
                loading,
                cx,
            ))
            .child(self.render_demo_button(
                "binary-demo-pe",
                DemoKind::Pe,
                i18n.pick("PE 示例", "PE Demo"),
                loading,
                cx,
            ))
            .child(self.render_demo_button(
                "binary-demo-ipa",
                DemoKind::Ipa,
                i18n.pick("IPA 示例", "IPA Demo"),
                loading,
                cx,
            ))
            .child(self.render_demo_button(
                "binary-demo-jar",
                DemoKind::Jar,
                i18n.pick("JAR 示例", "JAR Demo"),
                loading,
                cx,
            ))
    }

    fn render_demo_button(
        &self,
        id: &'static str,
        kind: DemoKind,
        label: &'static str,
        loading: bool,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let active = self.active_demo == Some(kind);
        let btn = if active {
            Button::new(id).secondary().lc_toolbar().label(label)
        } else {
            Button::new(id).ghost().lc_toolbar().label(label)
        };
        btn.disabled(loading).on_click(cx.listener(move |this, _, _, cx| {
            this.load_demo(kind, false, cx);
        }))
    }

    fn render_toolbar(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let c = self.rt.colors;
        let i18n = self.rt.i18n();
        let has_report = self.report.is_some();

        let risk_alerts = self
            .report
            .as_ref()
            .map(|r| r.verdict.packing_alerts.len() + r.verdict.security_regressions.len())
            .unwrap_or(0);
        let packed_sections = self
            .report
            .as_ref()
            .map(|r| r.section_diffs.iter().filter(|s| s.packing_alert).count())
            .unwrap_or(0);
        let total_sections = self
            .report
            .as_ref()
            .map(|r| r.section_diffs.len())
            .unwrap_or(0);
        let symbol_changes = self
            .all_symbol_rows
            .iter()
            .filter(|r| r.status != DiffKind::Unchanged)
            .count();
        let added_iocs = self
            .report
            .as_ref()
            .map(|r| r.strings_diff.added_iocs.len())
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
                    .gap(px(6.))
                    .items_center()
                    .child(self.render_subtab_pill(
                        "binary-tab-overview",
                        BinarySubTab::OverviewSecurity,
                        IconName::ShieldCheck,
                        i18n.pick("概览与风险", "Overview & Security"),
                        if risk_alerts > 0 {
                            Some((format!("!{risk_alerts}").into(), c.danger))
                        } else {
                            None
                        },
                        cx,
                    ))
                    .child(self.render_subtab_pill(
                        "binary-tab-sections",
                        BinarySubTab::SectionsEntropy,
                        IconName::Layers,
                        i18n.pick("节区与熵值", "Sections & Entropy"),
                        if packed_sections > 0 {
                            Some((format!("{packed_sections} PACKED").into(), c.danger))
                        } else if total_sections > 0 {
                            Some((total_sections.to_string().into(), c.text_muted))
                        } else {
                            None
                        },
                        cx,
                    ))
                    .child(self.render_subtab_pill(
                        "binary-tab-symbols",
                        BinarySubTab::SymbolsDeps,
                        IconName::Code,
                        i18n.pick("符号与依赖", "Imports / Exports / Deps"),
                        if symbol_changes > 0 {
                            Some((symbol_changes.to_string().into(), c.accent))
                        } else {
                            None
                        },
                        cx,
                    ))
                    .child(self.render_subtab_pill(
                        "binary-tab-strings",
                        BinarySubTab::StringsIocs,
                        IconName::Search,
                        i18n.pick("可打印字符串与 IOC", "Strings & IOCs"),
                        if added_iocs > 0 {
                            let tag = if i18n.locale() == Locale::ZhCn {
                                format!("右增 +{added_iocs} IOC")
                            } else {
                                format!("R+{added_iocs} IOC")
                            };
                            Some((tag.into(), c.danger))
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
                    .when_some(self.active_demo.filter(|_| has_report), |el, demo| {
                        el.child(
                            div()
                                .h(px(24.))
                                .px(px(7.))
                                .flex()
                                .items_center()
                                .rounded(px(5.))
                                .bg(c.accent_subtle)
                                .text_xs()
                                .text_color(c.accent)
                                .whitespace_nowrap()
                                .child(format!(
                                    "{} {}",
                                    demo.label(),
                                    i18n.pick("内置示例", "Demo")
                                )),
                        )
                    })
                    .child(
                        div()
                            .text_xs()
                            .text_color(c.text_muted)
                            .px(px(4.))
                            .whitespace_nowrap()
                            .child(i18n.pick("导出:", "Export:")),
                    )
                    .child(
                        Button::new("binary-export-html")
                            .ghost()
                            .lc_toolbar()
                            .icon(IconName::Download)
                            .label("HTML")
                            .disabled(!has_report)
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.export_report(ExportFormat::Html, window, cx);
                            })),
                    )
                    .child(
                        Button::new("binary-export-md")
                            .ghost()
                            .lc_toolbar()
                            .label("MD")
                            .disabled(!has_report)
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.export_report(ExportFormat::Markdown, window, cx);
                            })),
                    )
                    .child(
                        Button::new("binary-export-json")
                            .ghost()
                            .lc_toolbar()
                            .label("JSON")
                            .disabled(!has_report)
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.export_report(ExportFormat::Json, window, cx);
                            })),
                    ),
            )
    }

    fn render_subtab_pill(
        &self,
        id: &'static str,
        tab: BinarySubTab,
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
            .flex_shrink_0()
            .bg(bg)
            .border_1()
            .border_color(border)
            .hover(|s| s.bg(c.surface_hover))
            .cursor_pointer()
            .items_center()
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
                        .flex()
                        .items_center()
                        .rounded(px(4.))
                        .bg(color.opacity(0.18))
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
    // Tab 1: Overview & Security
    // ========================================================================

    fn render_overview_tab(&self, report: &BinaryCompareReport) -> impl IntoElement {
        let c = self.rt.colors;
        let i18n = self.rt.i18n();
        let v = &report.verdict;

        let (banner_bg, banner_border, banner_fg, risk_badge_bg) = match v.risk_level {
            ForensicRiskLevel::Critical | ForensicRiskLevel::High => {
                (c.del_bg, c.danger, c.del_fg, c.danger)
            }
            ForensicRiskLevel::Medium => (c.mod_bg, c.warning, c.mod_fg, c.warning),
            ForensicRiskLevel::Identical => (c.add_bg, c.success, c.add_fg, c.success),
            ForensicRiskLevel::Low => (c.surface_panel, c.border_strong, c.text_primary, c.accent),
        };
        let banner_icon = match v.risk_level {
            ForensicRiskLevel::Critical
            | ForensicRiskLevel::High
            | ForensicRiskLevel::Medium => IconName::TriangleAlert,
            ForensicRiskLevel::Low | ForensicRiskLevel::Identical => IconName::ShieldCheck,
        };

        let left_arch = join_or_dash(&report.left.architectures);
        let right_arch = join_or_dash(&report.right.architectures);

        div()
            .id("binary-overview-scroll")
            .flex_1()
            .min_h_0()
            .w_full()
            .overflow_y_scroll()
            .child(
                v_flex()
                    .w_full()
                    .p(px(14.))
                    .gap(px(12.))
                    // 1. Forensic Verdict Banner (Packing & Security Regressions)
                    .child(
                        v_flex()
                            .w_full()
                            .flex_shrink_0()
                            .p(px(12.))
                            .gap(px(8.))
                            .rounded(px(6.))
                            .bg(banner_bg)
                            .border_1()
                            .border_color(banner_border)
                            .child(
                                h_flex()
                                    .gap(px(8.))
                                    .items_center()
                                    .justify_between()
                                    .child(
                                        h_flex()
                                            .gap(px(8.))
                                            .items_center()
                                            .child(icon_18(banner_icon, banner_border))
                                            .child(
                                                div()
                                                    .text_size(px(16.))
                                                    .font_weight(FontWeight::SEMIBOLD)
                                                    .text_color(banner_fg)
                                                    .child(i18n.pick(
                                                        "二进制深度取证综合研判",
                                                        "Binary Forensic Security Verdict",
                                                    )),
                                            ),
                                    )
                                    .child(
                                        div()
                                            .px(px(8.))
                                            .py(px(2.))
                                            .rounded(px(4.))
                                            .bg(risk_badge_bg)
                                            .text_xs()
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(c.accent_fg)
                                            .child(v.risk_level.as_str().to_ascii_uppercase()),
                                    ),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(c.text_primary)
                                    .child(v.summary.clone()),
                            )
                            .when(!v.packing_alerts.is_empty(), |box_el| {
                                box_el.child(
                                    h_flex().flex_wrap().gap(px(6.)).children(
                                        v.packing_alerts.iter().map(|alert| {
                                            alert_chip(
                                                "PACKING >= 7.0",
                                                alert,
                                                c.danger,
                                                c.del_fg,
                                                &c,
                                            )
                                        }),
                                    ),
                                )
                            })
                            .when(!v.security_regressions.is_empty(), |box_el| {
                                box_el.child(
                                    h_flex().flex_wrap().gap(px(6.)).children(
                                        v.security_regressions.iter().map(|reg| {
                                            alert_chip(
                                                "SECURITY",
                                                reg,
                                                c.warning,
                                                c.mod_fg,
                                                &c,
                                            )
                                        }),
                                    ),
                                )
                            }),
                    )
                    // 2. Five KPI Cards
                    .child(
                        h_flex()
                            .w_full()
                            .flex_shrink_0()
                            .gap(px(8.))
                            .items_stretch()
                            .child(kpi_card(
                                i18n.pick("格式与架构", "Format / Arch"),
                                format!("{} ({right_arch})", report.right.format.as_str()),
                                format!(
                                    "L: {} ({left_arch})",
                                    report.left.format.as_str()
                                ),
                                c.accent,
                                &c,
                            ))
                            .child(kpi_card(
                                i18n.pick("文件体积变化", "Size Delta"),
                                format_signed_bytes(report.size_delta),
                                format!(
                                    "{} -> {}",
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
                                i18n.pick("高熵加壳告警", "Section Packing Alerts"),
                                v.packing_alerts.len().to_string(),
                                format!(
                                    "Entropy {:.2} -> {:.2} ({:+.2})",
                                    report.left.overall_entropy,
                                    report.right.overall_entropy,
                                    report.overall_entropy_delta
                                ),
                                if !v.packing_alerts.is_empty() {
                                    c.danger
                                } else {
                                    c.success
                                },
                                &c,
                            ))
                            .child(kpi_card(
                                i18n.pick("符号相似度", "Symbol Similarity"),
                                format!("{:.1}%", v.symbol_jaccard * 100.0),
                                format!(
                                    "{}: {:.1}%",
                                    i18n.pick("综合相似度", "Overall"),
                                    v.overall_similarity * 100.0
                                ),
                                c.info,
                                &c,
                            ))
                            .child(kpi_card(
                                i18n.pick("字符串 IOC 指标", "String IOCs"),
                                if i18n.locale() == Locale::ZhCn {
                                    format!(
                                        "右增 +{} / 左独 -{}",
                                        report.strings_diff.added_iocs.len(),
                                        report.strings_diff.removed_iocs.len()
                                    )
                                } else {
                                    format!(
                                        "R+{} / L-{}",
                                        report.strings_diff.added_iocs.len(),
                                        report.strings_diff.removed_iocs.len()
                                    )
                                },
                                format!(
                                    "String Jaccard {:.1}%",
                                    v.string_jaccard * 100.0
                                ),
                                if !report.strings_diff.added_iocs.is_empty() {
                                    c.danger
                                } else {
                                    c.text_primary
                                },
                                &c,
                            )),
                    )
                    // 3. Chain-of-Custody Digests Card (SHA-256 & BLAKE3)
                    .child(self.render_digests_card(report))
                    // 4. Format-Specific Security & Metadata Table
                    .child(self.render_metadata_table_card(report))
                    // 5. Format-specific deep detail cards (PE certs, ELF mitigations, IPA perms/entitlements, JAR classes/libs)
                    .when(
                        report.left.pe.is_some() || report.right.pe.is_some(),
                        |el| el.child(self.render_pe_detail_card(report)),
                    )
                    .when(
                        report.left.elf.is_some() || report.right.elf.is_some(),
                        |el| el.child(self.render_elf_mitigations_card(report)),
                    )
                    .when(
                        report.metadata_diff.ipa_diff.is_some(),
                        |el| el.child(self.render_ipa_detail_card(report)),
                    )
                    .when(
                        report.metadata_diff.jar_diff.is_some(),
                        |el| el.child(self.render_jar_detail_card(report)),
                    ),
            )
    }

    fn render_digests_card(&self, report: &BinaryCompareReport) -> impl IntoElement {
        let c = self.rt.colors;
        let i18n = self.rt.i18n();
        let same_hash = report.verdict.identical_bytes;

        v_flex()
            .w_full()
            .flex_shrink_0()
            .rounded(px(6.))
            .bg(c.surface_panel)
            .border_1()
            .border_color(c.border_default)
            .overflow_hidden()
            .child(
                h_flex()
                    .h(px(36.))
                    .px(px(12.))
                    .bg(c.surface_toolbar)
                    .items_center()
                    .justify_between()
                    .child(
                        h_flex()
                            .gap(px(6.))
                            .items_center()
                            .child(icon_16(IconName::KeyRound, c.accent))
                            .child(
                                div()
                                    .text_sm()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(c.text_primary)
                                    .child(i18n.pick(
                                        "文件哈希指纹 (SHA-256 / BLAKE3)",
                                        "Cryptographic Digests (SHA-256 / BLAKE3)",
                                    )),
                            ),
                    )
                    .child(
                        div()
                            .px(px(6.))
                            .py(px(1.))
                            .rounded(px(4.))
                            .bg(if same_hash { c.add_bg } else { c.mod_bg })
                            .text_size(px(10.))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(if same_hash { c.add_fg } else { c.mod_fg })
                            .child(if same_hash {
                                i18n.pick("字节完全一致", "IDENTICAL BYTES")
                            } else {
                                i18n.pick("哈希存在差异", "DIGEST CHANGED")
                            }),
                    ),
            )
            .child(hairline_h(&c))
            .child(
                v_flex()
                    .p(px(10.))
                    .gap(px(6.))
                    .child(digest_side_row(
                        "L",
                        &report.left.file_name,
                        report.left.file_size,
                        &report.left.sha256,
                        &report.left.blake3,
                        c.del_gutter,
                        &c,
                    ))
                    .child(hairline_h(&c))
                    .child(digest_side_row(
                        "R",
                        &report.right.file_name,
                        report.right.file_size,
                        &report.right.sha256,
                        &report.right.blake3,
                        c.add_gutter,
                        &c,
                    )),
            )
    }

    fn render_metadata_table_card(&self, report: &BinaryCompareReport) -> impl IntoElement {
        let c = self.rt.colors;
        let i18n = self.rt.i18n();
        let locale = i18n.locale();
        let rows = &report.metadata_diff.metadata_rows;

        v_flex()
            .w_full()
            .flex_shrink_0()
            .rounded(px(6.))
            .bg(c.surface_panel)
            .border_1()
            .border_color(c.border_default)
            .overflow_hidden()
            .child(
                h_flex()
                    .h(px(36.))
                    .px(px(12.))
                    .bg(c.surface_toolbar)
                    .items_center()
                    .justify_between()
                    .child(
                        h_flex()
                            .gap(px(6.))
                            .items_center()
                            .child(icon_16(IconName::Info, c.accent))
                            .child(
                                div()
                                    .text_sm()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(c.text_primary)
                                    .child(i18n.pick(
                                        "格式与安全属性对比",
                                        "Format & Security Metadata Diff",
                                    )),
                            ),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(c.text_muted)
                            .child(format!("{} {}", rows.len(), i18n.pick("项属性", "fields"))),
                    ),
            )
            .child(hairline_h(&c))
            .child(
                h_flex()
                    .h(px(26.))
                    .px(px(10.))
                    .gap(px(8.))
                    .bg(c.surface_window)
                    .items_center()
                    .text_size(px(11.))
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(c.text_muted)
                    .child(div().w(px(120.)).child(i18n.pick("分类", "Category")))
                    .child(div().w(px(190.)).child(i18n.pick("属性", "Attribute")))
                    .child(div().flex_1().min_w_0().child(i18n.pick("左侧 (Left)", "Left")))
                    .child(div().flex_1().min_w_0().child(i18n.pick("右侧 (Right)", "Right")))
                    .child(div().w(px(120.)).flex_shrink_0().child(i18n.pick("状态", "Status"))),
            )
            .children(rows.iter().map(|row| {
                let row_bg = diff_row_bg(row.status, &c);
                h_flex()
                    .min_h(px(30.))
                    .px(px(10.))
                    .py(px(4.))
                    .gap(px(8.))
                    .bg(row_bg)
                    .border_t_1()
                    .border_color(c.border_subtle)
                    .items_center()
                    .text_xs()
                    .child(
                        div()
                            .w(px(120.))
                            .flex_shrink_0()
                            .text_color(c.text_muted)
                            .truncate()
                            .child(row.category.clone()),
                    )
                    .child(
                        h_flex()
                            .w(px(190.))
                            .flex_shrink_0()
                            .gap(px(4.))
                            .items_center()
                            .overflow_hidden()
                            .child(
                                div()
                                    .text_color(c.text_primary)
                                    .font_weight(FontWeight::MEDIUM)
                                    .truncate()
                                    .child(row.key.clone()),
                            )
                            .when(row.security_relevant && row.status != DiffKind::Unchanged, |el| {
                                el.child(
                                    div()
                                        .px(px(4.))
                                        .rounded(px(3.))
                                        .bg(c.danger.opacity(0.2))
                                        .text_size(px(9.))
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(c.danger)
                                        .child("SEC"),
                                )
                            }),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .text_color(c.text_secondary)
                            .truncate()
                            .child(row.left.clone()),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .text_color(c.text_primary)
                            .truncate()
                            .child(row.right.clone()),
                    )
                    .child(
                        div()
                            .w(px(120.))
                            .flex_shrink_0()
                            .child(side_diff_badge(
                                diff_kind_to_side_status(row.status),
                                locale,
                                &c,
                            )),
                    )
            }))
    }

    fn render_pe_detail_card(&self, report: &BinaryCompareReport) -> impl IntoElement {
        let c = self.rt.colors;
        let i18n = self.rt.i18n();
        let lp = report.left.pe.as_ref();
        let rp = report.right.pe.as_ref();

        let l_certs = lp.map(|p| p.security.certificates.as_slice()).unwrap_or(&[]);
        let r_certs = rp.map(|p| p.security.certificates.as_slice()).unwrap_or(&[]);

        v_flex()
            .w_full()
            .flex_shrink_0()
            .rounded(px(6.))
            .bg(c.surface_panel)
            .border_1()
            .border_color(c.border_default)
            .overflow_hidden()
            .child(
                h_flex()
                    .h(px(36.))
                    .px(px(12.))
                    .bg(c.surface_toolbar)
                    .items_center()
                    .gap(px(6.))
                    .child(icon_16(IconName::ShieldCheck, c.accent))
                    .child(
                        div()
                            .text_sm()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(c.text_primary)
                            .child(i18n.pick(
                                "Windows PE 缓解措施、Authenticode 证书与版本资源",
                                "Windows PE Hardening, Authenticode X.509 & Version Resource",
                            )),
                    ),
            )
            .child(hairline_h(&c))
            .child(
                v_flex()
                    .p(px(10.))
                    .gap(px(8.))
                    .child(
                        h_flex()
                            .flex_wrap()
                            .gap(px(6.))
                            .child(mitigation_delta_pill(
                                "ASLR",
                                lp.map(|p| p.security.aslr),
                                rp.map(|p| p.security.aslr),
                                &c,
                            ))
                            .child(mitigation_delta_pill(
                                "DEP / NX",
                                lp.map(|p| p.security.dep_nx),
                                rp.map(|p| p.security.dep_nx),
                                &c,
                            ))
                            .child(mitigation_delta_pill(
                                "CFG",
                                lp.map(|p| p.security.cfg),
                                rp.map(|p| p.security.cfg),
                                &c,
                            ))
                            .child(mitigation_delta_pill(
                                "HighEntropyVA",
                                lp.map(|p| p.security.high_entropy_va),
                                rp.map(|p| p.security.high_entropy_va),
                                &c,
                            ))
                            .child(mitigation_delta_pill(
                                "Authenticode",
                                lp.map(|p| p.security.security_directory_present),
                                rp.map(|p| p.security.security_directory_present),
                                &c,
                            )),
                    )
                    .when(!l_certs.is_empty() || !r_certs.is_empty(), |el| {
                        el.child(hairline_h(&c))
                            .child(
                                v_flex()
                                    .gap(px(4.))
                                    .children(l_certs.iter().map(|cert| {
                                        div()
                                            .text_xs()
                                            .text_color(c.text_secondary)
                                            .child(format!(
                                                "L X.509 SHA-256: {} ({})",
                                                cert.sha256,
                                                cert.subject_hint.as_deref().unwrap_or("No Subject CN")
                                            ))
                                    }))
                                    .children(r_certs.iter().map(|cert| {
                                        div()
                                            .text_xs()
                                            .text_color(c.text_primary)
                                            .child(format!(
                                                "R X.509 SHA-256: {} ({})",
                                                cert.sha256,
                                                cert.subject_hint.as_deref().unwrap_or("No Subject CN")
                                            ))
                                    })),
                            )
                    }),
            )
    }

    fn render_elf_mitigations_card(&self, report: &BinaryCompareReport) -> impl IntoElement {
        let c = self.rt.colors;
        let i18n = self.rt.i18n();
        let le = report.left.elf.as_ref();
        let re = report.right.elf.as_ref();

        v_flex()
            .w_full()
            .flex_shrink_0()
            .rounded(px(6.))
            .bg(c.surface_panel)
            .border_1()
            .border_color(c.border_default)
            .overflow_hidden()
            .child(
                h_flex()
                    .h(px(36.))
                    .px(px(12.))
                    .bg(c.surface_toolbar)
                    .items_center()
                    .gap(px(6.))
                    .child(icon_16(IconName::ShieldCheck, c.accent))
                    .child(
                        div()
                            .text_sm()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(c.text_primary)
                            .child(i18n.pick(
                                "ELF 安全缓解 posture (PIE / NX / RELRO / Canary)",
                                "ELF Security Mitigations Posture (PIE / NX / RELRO / Canary)",
                            )),
                    ),
            )
            .child(hairline_h(&c))
            .child(
                h_flex()
                    .p(px(10.))
                    .flex_wrap()
                    .gap(px(8.))
                    .child(mitigation_delta_pill(
                        "PIE",
                        le.map(|e| e.mitigations.pie),
                        re.map(|e| e.mitigations.pie),
                        &c,
                    ))
                    .child(mitigation_delta_pill(
                        "NX Stack",
                        le.map(|e| e.mitigations.nx),
                        re.map(|e| e.mitigations.nx),
                        &c,
                    ))
                    .child(mitigation_delta_pill(
                        "Stack Canary",
                        le.map(|e| e.mitigations.stack_canary),
                        re.map(|e| e.mitigations.stack_canary),
                        &c,
                    ))
                    .child(mitigation_delta_pill(
                        "Fortify",
                        le.map(|e| e.mitigations.fortify_source),
                        re.map(|e| e.mitigations.fortify_source),
                        &c,
                    ))
                    .child(
                        div()
                            .px(px(8.))
                            .py(px(4.))
                            .rounded(px(4.))
                            .bg(c.surface_window)
                            .border_1()
                            .border_color(c.border_default)
                            .text_xs()
                            .text_color(c.text_primary)
                            .child(format!(
                                "RELRO: {} -> {}",
                                le.map(|e| e.mitigations.relro.as_str()).unwrap_or("-"),
                                re.map(|e| e.mitigations.relro.as_str()).unwrap_or("-"),
                            )),
                    ),
            )
    }

    fn render_ipa_detail_card(&self, report: &BinaryCompareReport) -> impl IntoElement {
        let c = self.rt.colors;
        let i18n = self.rt.i18n();
        let locale = i18n.locale();
        let ipa = report.metadata_diff.ipa_diff.as_ref();

        v_flex()
            .w_full()
            .flex_shrink_0()
            .rounded(px(6.))
            .bg(c.surface_panel)
            .border_1()
            .border_color(c.border_default)
            .overflow_hidden()
            .child(
                h_flex()
                    .h(px(36.))
                    .px(px(12.))
                    .bg(c.surface_toolbar)
                    .items_center()
                    .justify_between()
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
                                    .child(i18n.pick(
                                        "iOS IPA 隐私权限 (NS*UsageDescription) 与 Entitlements 差异",
                                        "iOS IPA Privacy Permissions & MobileProvision Entitlements Diff",
                                    )),
                            ),
                    )
                    .when_some(ipa, |el, d| {
                        el.child(
                            div()
                                .text_xs()
                                .text_color(c.text_muted)
                                .child(format!(
                                    "Perms {} | Entitlements {} | Devices {:+}",
                                    d.permission_diffs.len(),
                                    d.entitlement_diffs.len(),
                                    d.provisioned_devices_delta
                                )),
                        )
                    }),
            )
            .child(hairline_h(&c))
            .when_some(ipa, |el, d| {
                el.children(d.permission_diffs.iter().map(|p| {
                    h_flex()
                        .min_h(px(30.))
                        .px(px(10.))
                        .py(px(4.))
                        .gap(px(8.))
                        .bg(diff_row_bg(p.status, &c))
                        .border_t_1()
                        .border_color(c.border_subtle)
                        .items_center()
                        .text_xs()
                        .child(div().w(px(86.)).flex_shrink_0().text_color(c.text_muted).child("Permission"))
                        .child(
                            div()
                                .w(px(260.))
                                .flex_shrink_0()
                                .text_color(c.text_primary)
                                .font_weight(FontWeight::MEDIUM)
                                .truncate()
                                .child(p.key.clone()),
                        )
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .text_color(c.text_secondary)
                                .truncate()
                                .child(format!(
                                    "{} -> {}",
                                    p.left_value.as_deref().unwrap_or("-"),
                                    p.right_value.as_deref().unwrap_or("-")
                                )),
                        )
                        .child(
                            div()
                                .w(px(120.))
                                .flex_shrink_0()
                                .child(side_diff_badge(
                                    diff_kind_to_side_status(p.status),
                                    locale,
                                    &c,
                                )),
                        )
                }))
                .children(d.entitlement_diffs.iter().map(|e| {
                    h_flex()
                        .min_h(px(30.))
                        .px(px(10.))
                        .py(px(4.))
                        .gap(px(8.))
                        .bg(diff_row_bg(e.status, &c))
                        .border_t_1()
                        .border_color(c.border_subtle)
                        .items_center()
                        .text_xs()
                        .child(div().w(px(86.)).flex_shrink_0().text_color(c.text_muted).child("Entitlement"))
                        .child(
                            div()
                                .w(px(260.))
                                .flex_shrink_0()
                                .text_color(c.text_primary)
                                .font_weight(FontWeight::MEDIUM)
                                .truncate()
                                .child(e.key.clone()),
                        )
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .text_color(c.text_secondary)
                                .truncate()
                                .child(format!(
                                    "{} -> {}",
                                    e.left_value.as_deref().unwrap_or("-"),
                                    e.right_value.as_deref().unwrap_or("-")
                                )),
                        )
                        .child(
                            div()
                                .w(px(120.))
                                .flex_shrink_0()
                                .child(side_diff_badge(
                                    diff_kind_to_side_status(e.status),
                                    locale,
                                    &c,
                                )),
                        )
                }))
            })
    }

    fn render_jar_detail_card(&self, report: &BinaryCompareReport) -> impl IntoElement {
        let c = self.rt.colors;
        let i18n = self.rt.i18n();
        let locale = i18n.locale();
        let jar = report.metadata_diff.jar_diff.as_ref();

        v_flex()
            .w_full()
            .flex_shrink_0()
            .rounded(px(6.))
            .bg(c.surface_panel)
            .border_1()
            .border_color(c.border_default)
            .overflow_hidden()
            .child(
                h_flex()
                    .h(px(36.))
                    .px(px(12.))
                    .bg(c.surface_toolbar)
                    .items_center()
                    .justify_between()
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
                                    .child(i18n.pick(
                                        "Java JAR / WAR Manifest 属性与字节码版本差异",
                                        "Java JAR / WAR Manifest Attributes & JVM Bytecode Diff",
                                    )),
                            ),
                    )
                    .when_some(jar, |el, d| {
                        let summary_text = if locale == Locale::ZhCn {
                            format!(
                                "类: {} -> {} (右增 +{} / 左独 -{} / 两侧改 ~{}) | 依赖库 右增 +{} / 左独 -{}",
                                d.left_class_count,
                                d.right_class_count,
                                d.added_classes.len(),
                                d.removed_classes.len(),
                                d.modified_classes.len(),
                                d.added_libs.len(),
                                d.removed_libs.len(),
                            )
                        } else {
                            format!(
                                "Classes: {} -> {} (R+{} / L-{} / ~{}) | Libs R+{} / L-{}",
                                d.left_class_count,
                                d.right_class_count,
                                d.added_classes.len(),
                                d.removed_classes.len(),
                                d.modified_classes.len(),
                                d.added_libs.len(),
                                d.removed_libs.len(),
                            )
                        };
                        el.child(
                            div()
                                .text_xs()
                                .text_color(c.text_muted)
                                .child(summary_text),
                        )
                    }),
            )
            .child(hairline_h(&c))
            .when_some(jar, |el, d| {
                el.children(d.manifest_diffs.iter().map(|m| {
                    h_flex()
                        .min_h(px(30.))
                        .px(px(10.))
                        .py(px(4.))
                        .gap(px(8.))
                        .bg(diff_row_bg(m.status, &c))
                        .border_t_1()
                        .border_color(c.border_subtle)
                        .items_center()
                        .text_xs()
                        .child(
                            div()
                                .w(px(200.))
                                .flex_shrink_0()
                                .text_color(c.text_primary)
                                .font_weight(FontWeight::MEDIUM)
                                .truncate()
                                .child(m.key.clone()),
                        )
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .text_color(c.text_secondary)
                                .truncate()
                                .child(m.left_value.as_deref().unwrap_or("-").to_string()),
                        )
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .text_color(c.text_primary)
                                .truncate()
                                .child(m.right_value.as_deref().unwrap_or("-").to_string()),
                        )
                        .child(
                            div()
                                .w(px(120.))
                                .flex_shrink_0()
                                .child(side_diff_badge(
                                    diff_kind_to_side_status(m.status),
                                    locale,
                                    &c,
                                )),
                        )
                }))
            })
    }

    // ========================================================================
    // Tab 2: Sections & Shannon Entropy (0.0–8.0 visual bars)
    // ========================================================================

    fn render_sections_tab(
        &self,
        report: &BinaryCompareReport,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let c = self.rt.colors;
        let i18n = self.rt.i18n();
        let locale = i18n.locale();
        let total = report.section_diffs.len();
        let packed_cnt = report.section_diffs.iter().filter(|s| s.packing_alert).count();
        let sec_added = report
            .section_diffs
            .iter()
            .filter(|s| s.status == DiffKind::Added)
            .count();
        let sec_removed = report
            .section_diffs
            .iter()
            .filter(|s| s.status == DiffKind::Removed)
            .count();
        let sec_modified = report
            .section_diffs
            .iter()
            .filter(|s| s.status == DiffKind::Modified)
            .count();
        let sec_delta_summary = if locale == Locale::ZhCn {
            format!("右增 +{sec_added} / 左独 -{sec_removed} / 两侧改 ~{sec_modified}")
        } else {
            format!("R+{sec_added} / L-{sec_removed} / ~{sec_modified}")
        };

        v_flex()
            .flex_1()
            .w_full()
            .min_h_0()
            // Filter bar
            .child(
                h_flex()
                    .h(px(38.))
                    .w_full()
                    .flex_shrink_0()
                    .px(px(10.))
                    .gap(px(6.))
                    .bg(c.surface_panel)
                    .items_center()
                    .justify_between()
                    .child(
                        h_flex()
                            .gap(px(6.))
                            .items_center()
                            .child(self.render_section_filter_pill(
                                "binary-sec-f-all",
                                SectionFilter::All,
                                i18n.pick("全部节区", "All Sections"),
                                cx,
                            ))
                            .child(self.render_section_filter_pill(
                                "binary-sec-f-diff",
                                SectionFilter::DiffsOnly,
                                i18n.pick("仅差异", "Diffs Only"),
                                cx,
                            ))
                            .child(self.render_section_filter_pill(
                                "binary-sec-f-same",
                                SectionFilter::SameOnly,
                                side_diff_short(SideDiffStatus::Same, locale),
                                cx,
                            ))
                            .child(self.render_section_filter_pill(
                                "binary-sec-f-packed",
                                SectionFilter::PackedOnly,
                                i18n.pick("高熵告警 (>= 7.0)", "High Entropy (>= 7.0)"),
                                cx,
                            )),
                    )
                    .child(
                        h_flex()
                            .gap(px(10.))
                            .items_center()
                            .text_xs()
                            .text_color(c.text_muted)
                            .child(format!(
                                "{} / {} {} · {}",
                                self.filtered_section_indices.len(),
                                total,
                                i18n.pick("个节区", "sections"),
                                sec_delta_summary
                            ))
                            .when(packed_cnt > 0, |el| {
                                el.child(
                                    div()
                                        .px(px(6.))
                                        .py(px(2.))
                                        .rounded(px(4.))
                                        .bg(c.del_bg)
                                        .border_1()
                                        .border_color(c.danger)
                                        .text_color(c.del_fg)
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .child(format!("{packed_cnt} PACKED")),
                                )
                            }),
                    ),
            )
            .child(hairline_h(&c))
            // Column header
            .child(
                h_flex()
                    .h(px(28.))
                    .w_full()
                    .flex_shrink_0()
                    .px(px(10.))
                    .gap(px(8.))
                    .bg(c.surface_window)
                    .items_center()
                    .text_size(px(11.5))
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(c.text_muted)
                    .child(div().w(px(160.)).flex_shrink_0().child(i18n.pick("节区 / 段名", "Section / Segment")))
                    .child(div().w(px(120.)).flex_shrink_0().child(i18n.pick("状态", "Status")))
                    .child(div().w(px(84.)).flex_shrink_0().child(i18n.pick("权限标志", "Flags")))
                    .child(div().w(px(116.)).flex_shrink_0().child(i18n.pick("左侧 Raw/Virt", "Left Raw/Virt")))
                    .child(div().w(px(116.)).flex_shrink_0().child(i18n.pick("右侧 Raw/Virt", "Right Raw/Virt")))
                    .child(div().w(px(80.)).flex_shrink_0().child(i18n.pick("体积变化", "Size Delta")))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .child(i18n.pick("香农熵值 (0.0 – 8.0，>=7.0 疑似加壳)", "Shannon Entropy (0.0 – 8.0, >=7.0 PACKED)")),
                    )
                    .child(diff_scrollbar_header_cap(&c)),
            )
            .child(hairline_h(&c))
            // Virtualized section list + wide diff-overview scrollbar
            .child(
                div()
                    .flex_1()
                    .w_full()
                    .min_h_0()
                    .bg(c.surface_editor)
                    .child(if self.filtered_section_indices.is_empty() {
                        let empty_msg = if total == 0 {
                            match report.right.format {
                                BinaryFormat::Jar | BinaryFormat::War => i18n.pick(
                                    "当前 JAR/WAR 归档不含原生 ELF/PE/Mach-O 节区；请查看“符号与依赖”中的 .class 清单",
                                    "JAR/WAR archives do not contain native ELF/PE/Mach-O sections; inspect .class entries in Imports / Exports / Deps",
                                ),
                                _ => i18n.pick("未检测到可执行节区", "No executable sections found"),
                            }
                        } else {
                            i18n.pick("当前筛选条件下无匹配节区", "No sections match the active filter")
                        };
                        v_flex()
                            .size_full()
                            .items_center()
                            .justify_center()
                            .p(px(24.))
                            .text_xs()
                            .text_color(c.text_muted)
                            .child(empty_msg)
                            .into_any_element()
                    } else {
                        let sec_count = self.filtered_section_indices.len();
                        h_flex()
                            .size_full()
                            .overflow_hidden()
                            .child(
                                div().flex_1().min_w_0().h_full().overflow_hidden().child(
                                    uniform_list(
                                        "binary-sections-list",
                                        sec_count,
                                        cx.processor(|this, range: Range<usize>, _window, cx| {
                                            range
                                                .map(|ix| this.render_section_row(ix, cx))
                                                .collect::<Vec<_>>()
                                        }),
                                    )
                                    .size_full()
                                    .track_scroll(&self.sections_scroll),
                                ),
                            )
                            .child(render_diff_scrollbar(
                                "binary-sections-scrollbar",
                                &self.sections_scroll,
                                &self.sections_scrollbar_state,
                                sec_count,
                                SECTION_ROW_HEIGHT_PX,
                                self.cached_sections_segments.clone(),
                                None,
                                &c,
                                cx,
                            ))
                            .into_any_element()
                    }),
            )
    }

    fn render_section_filter_pill(
        &self,
        id: &'static str,
        filter: SectionFilter,
        label: &'static str,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let c = self.rt.colors;
        let active = self.section_filter == filter;
        filter_pill(id, label, active, &c).on_mouse_down(
            MouseButton::Left,
            cx.listener(move |this, _, _, cx| {
                this.section_filter = filter;
                this.rebuild_section_indices();
                cx.notify();
            }),
        )
    }

    fn render_section_row(&self, list_ix: usize, cx: &mut Context<Self>) -> AnyElement {
        let c = self.rt.colors;
        let locale = self.rt.locale;
        let Some(report) = &self.report else {
            return div().h(px(SECTION_ROW_HEIGHT_PX)).into_any_element();
        };
        let Some(&sec_idx) = self.filtered_section_indices.get(list_ix) else {
            return div().h(px(SECTION_ROW_HEIGHT_PX)).into_any_element();
        };
        let Some(sec) = report.section_diffs.get(sec_idx) else {
            return div().h(px(SECTION_ROW_HEIGHT_PX)).into_any_element();
        };

        let bg = if sec.packing_alert {
            c.del_bg
        } else {
            diff_row_bg(sec.status, &c)
        };
        let l_sz = match (sec.left_raw_size, sec.left_virtual_size) {
            (Some(r), Some(v)) => format!("{} / {}", format_bytes_compact(r), format_bytes_compact(v)),
            _ => "-".to_string(),
        };
        let r_sz = match (sec.right_raw_size, sec.right_virtual_size) {
            (Some(r), Some(v)) => format!("{} / {}", format_bytes_compact(r), format_bytes_compact(v)),
            _ => "-".to_string(),
        };
        let flags_str = format!(
            "{} -> {}",
            sec.left_flags.as_deref().unwrap_or("---"),
            sec.right_flags.as_deref().unwrap_or("---")
        );

        let l_ent = sec.left_entropy.unwrap_or(0.0);
        let r_ent = sec.right_entropy.unwrap_or(0.0);
        let l_pct = entropy_ratio(l_ent);
        let r_pct = entropy_ratio(r_ent);
        let r_bar_color = entropy_color(r_ent, &c);
        let l_bar_color = entropy_color(l_ent, &c);

        let left_detail = format!(
            "Section {} | raw={:?} virt={:?} flags={} entropy={:.3}",
            sec.name,
            sec.left_raw_size,
            sec.left_virtual_size,
            sec.left_flags.as_deref().unwrap_or("-"),
            l_ent
        );
        let right_detail = format!(
            "Section {} | raw={:?} virt={:?} flags={} entropy={:.3} (delta {:+.3}, packed={})",
            sec.name,
            sec.right_raw_size,
            sec.right_virtual_size,
            sec.right_flags.as_deref().unwrap_or("-"),
            r_ent,
            sec.entropy_delta,
            sec.packing_alert
        );
        let detail_kind = sec.status;

        h_flex()
            .id(("binary-sec-row", list_ix))
            .h(px(SECTION_ROW_HEIGHT_PX))
            .w_full()
            .px(px(10.))
            .gap(px(8.))
            .bg(bg)
            .border_b_1()
            .border_color(c.border_subtle)
            .hover(|s| s.bg(c.surface_hover))
            .items_center()
            .cursor_pointer()
            .text_xs()
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |_this, _, _, cx| {
                    let (left_spans, right_spans) =
                        detail_highlight_spans(detail_kind, &left_detail, &right_detail);
                    cx.emit(ViewEvent::UpdateLineDetail(Some(FocusedLineDetail {
                        left_line: Some(list_ix + 1),
                        right_line: Some(list_ix + 1),
                        left_text: left_detail.clone(),
                        right_text: right_detail.clone(),
                        left_spans,
                        right_spans,
                    })));
                }),
            )
            .child(
                div()
                    .w(px(160.))
                    .flex_shrink_0()
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(c.text_primary)
                    .truncate()
                    .child(sec.name.clone()),
            )
            .child(
                div()
                    .w(px(120.))
                    .flex_shrink_0()
                    .child(side_diff_badge(
                        diff_kind_to_side_status(sec.status),
                        locale,
                        &c,
                    )),
            )
            .child(
                div()
                    .w(px(84.))
                    .flex_shrink_0()
                    .text_size(px(11.))
                    .text_color(if sec.flags_changed {
                        c.mod_fg
                    } else {
                        c.text_muted
                    })
                    .child(flags_str),
            )
            .child(
                div()
                    .w(px(116.))
                    .flex_shrink_0()
                    .text_size(px(11.))
                    .text_color(c.text_secondary)
                    .truncate()
                    .child(l_sz),
            )
            .child(
                div()
                    .w(px(116.))
                    .flex_shrink_0()
                    .text_size(px(11.))
                    .text_color(c.text_primary)
                    .truncate()
                    .child(r_sz),
            )
            .child(
                div()
                    .w(px(80.))
                    .flex_shrink_0()
                    .text_size(px(11.))
                    .text_color(if sec.raw_size_delta > 0 {
                        c.add_fg
                    } else if sec.raw_size_delta < 0 {
                        c.del_fg
                    } else {
                        c.text_muted
                    })
                    .child(format_signed_bytes(sec.raw_size_delta)),
            )
            // Visual Shannon Entropy (0.0-8.0) dual horizontal bar + numeric readout + PACKED badge
            .child(
                h_flex()
                    .flex_1()
                    .min_w_0()
                    .gap(px(8.))
                    .items_center()
                    .child(
                        v_flex()
                            .flex_1()
                            .min_w(px(90.))
                            .max_w(px(220.))
                            .gap(px(3.))
                            .child(entropy_bar(l_pct, l_bar_color.opacity(0.65), &c))
                            .child(entropy_bar(r_pct, r_bar_color, &c)),
                    )
                    .child(
                        div()
                            .w(px(122.))
                            .flex_shrink_0()
                            .text_size(px(11.))
                            .text_color(if r_ent >= HIGH_ENTROPY_THRESHOLD {
                                c.del_fg
                            } else {
                                c.text_secondary
                            })
                            .child(format!(
                                "{:.2} -> {:.2} ({:+.2})",
                                l_ent, r_ent, sec.entropy_delta
                            )),
                    )
                    .when(sec.packing_alert || r_ent >= HIGH_ENTROPY_THRESHOLD, |el| {
                        el.child(
                            div()
                                .flex_shrink_0()
                                .px(px(6.))
                                .py(px(1.))
                                .rounded(px(4.))
                                .bg(c.danger)
                                .text_size(px(10.))
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(c.accent_fg)
                                .child("PACKED >=7.0"),
                        )
                    }),
            )
            .into_any_element()
    }

    // ========================================================================
    // Tab 3: Imports / Exports / Dependencies / JAR Classes
    // ========================================================================

    fn render_symbols_tab(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let c = self.rt.colors;
        let i18n = self.rt.i18n();
        let locale = i18n.locale();

        v_flex()
            .flex_1()
            .w_full()
            .min_h_0()
            // Kind + Change + Search filter bar
            .child(
                h_flex()
                    .h(px(38.))
                    .w_full()
                    .flex_shrink_0()
                    .px(px(10.))
                    .gap(px(5.))
                    .bg(c.surface_panel)
                    .items_center()
                    .child(self.render_symbol_kind_pill(
                        "binary-sym-k-all",
                        SymbolKindFilter::All,
                        i18n.pick("全部", "All"),
                        cx,
                    ))
                    .child(self.render_symbol_kind_pill(
                        "binary-sym-k-deps",
                        SymbolKindFilter::Dependencies,
                        i18n.pick("依赖库", "Deps"),
                        cx,
                    ))
                    .child(self.render_symbol_kind_pill(
                        "binary-sym-k-imp",
                        SymbolKindFilter::Imports,
                        i18n.pick("导入", "Imports"),
                        cx,
                    ))
                    .child(self.render_symbol_kind_pill(
                        "binary-sym-k-exp",
                        SymbolKindFilter::Exports,
                        i18n.pick("导出/类", "Exports"),
                        cx,
                    ))
                    .child(hairline_v(&c))
                    .child(self.render_symbol_change_pill(
                        "binary-sym-c-all",
                        SymbolChangeFilter::All,
                        i18n.pick("全部", "Any"),
                        None,
                        cx,
                    ))
                    .child(self.render_symbol_change_pill(
                        "binary-sym-c-diff",
                        SymbolChangeFilter::DiffsOnly,
                        i18n.pick("仅差异", "Diffs"),
                        None,
                        cx,
                    ))
                    .child(self.render_symbol_change_pill(
                        "binary-sym-c-same",
                        SymbolChangeFilter::SameOnly,
                        side_diff_short(SideDiffStatus::Same, locale),
                        None,
                        cx,
                    ))
                    .child(self.render_symbol_change_pill(
                        "binary-sym-c-add",
                        SymbolChangeFilter::Added,
                        side_diff_short(SideDiffStatus::RightOnly, locale),
                        Some(c.add_gutter),
                        cx,
                    ))
                    .child(self.render_symbol_change_pill(
                        "binary-sym-c-del",
                        SymbolChangeFilter::Removed,
                        side_diff_short(SideDiffStatus::LeftOnly, locale),
                        Some(c.del_gutter),
                        cx,
                    ))
                    .child(self.render_symbol_change_pill(
                        "binary-sym-c-mod",
                        SymbolChangeFilter::Modified,
                        side_diff_short(SideDiffStatus::Modified, locale),
                        Some(c.mod_gutter),
                        cx,
                    ))
                    .child(
                        h_flex()
                            .flex_1()
                            .min_w(px(110.))
                            .max_w(px(260.))
                            .gap(px(5.))
                            .items_center()
                            .child(icon_14(IconName::Search, c.text_muted))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .child(Input::new(&self.symbol_search_input).small().cleanable(true)),
                            ),
                    )
                    .child(
                        div()
                            .ml_auto()
                            .flex_shrink_0()
                            .text_xs()
                            .text_color(c.text_muted)
                            .child(format!(
                                "{} / {}",
                                self.filtered_symbol_indices.len(),
                                self.all_symbol_rows.len()
                            )),
                    ),
            )
            .child(hairline_h(&c))
            // Header
            .child(
                h_flex()
                    .h(px(28.))
                    .w_full()
                    .flex_shrink_0()
                    .px(px(10.))
                    .gap(px(8.))
                    .bg(c.surface_window)
                    .items_center()
                    .text_size(px(11.5))
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(c.text_muted)
                    .child(div().w(px(88.)).flex_shrink_0().child(i18n.pick("类别", "Kind")))
                    .child(div().w(px(120.)).flex_shrink_0().child(i18n.pick("状态", "Status")))
                    .child(div().w(px(180.)).flex_shrink_0().child(i18n.pick("库 / 目标", "Library / Target")))
                    .child(div().flex_1().min_w_0().child(i18n.pick("符号 / 类名", "Symbol / Class")))
                    .child(div().w(px(170.)).flex_shrink_0().child(i18n.pick("详情", "Detail")))
                    .child(diff_scrollbar_header_cap(&c)),
            )
            .child(hairline_h(&c))
            // Virtualized list + wide diff-overview scrollbar
            .child(
                div()
                    .flex_1()
                    .w_full()
                    .min_h_0()
                    .bg(c.surface_editor)
                    .child(if self.filtered_symbol_indices.is_empty() {
                        v_flex()
                            .size_full()
                            .items_center()
                            .justify_center()
                            .text_xs()
                            .text_color(c.text_muted)
                            .child(i18n.pick(
                                "当前筛选条件下无匹配的依赖、导入或导出符号",
                                "No matching dependencies, imports, exports, or classes",
                            ))
                            .into_any_element()
                    } else {
                        let sym_count = self.filtered_symbol_indices.len();
                        h_flex()
                            .size_full()
                            .overflow_hidden()
                            .child(
                                div().flex_1().min_w_0().h_full().overflow_hidden().child(
                                    uniform_list(
                                        "binary-symbols-list",
                                        sym_count,
                                        cx.processor(|this, range: Range<usize>, _window, cx| {
                                            range
                                                .map(|ix| this.render_symbol_row(ix, cx))
                                                .collect::<Vec<_>>()
                                        }),
                                    )
                                    .size_full()
                                    .track_scroll(&self.symbols_scroll),
                                ),
                            )
                            .child(render_diff_scrollbar(
                                "binary-symbols-scrollbar",
                                &self.symbols_scroll,
                                &self.symbols_scrollbar_state,
                                sym_count,
                                SYMBOL_ROW_HEIGHT_PX,
                                self.cached_symbols_segments.clone(),
                                None,
                                &c,
                                cx,
                            ))
                            .into_any_element()
                    }),
            )
    }

    fn render_symbol_kind_pill(
        &self,
        id: &'static str,
        filter: SymbolKindFilter,
        label: &'static str,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let c = self.rt.colors;
        let active = self.symbol_kind_filter == filter;
        filter_pill(id, label, active, &c).on_mouse_down(
            MouseButton::Left,
            cx.listener(move |this, _, _, cx| {
                this.symbol_kind_filter = filter;
                this.rebuild_symbol_indices(cx);
                cx.notify();
            }),
        )
    }

    fn render_symbol_change_pill(
        &self,
        id: &'static str,
        filter: SymbolChangeFilter,
        label: &'static str,
        dot: Option<Hsla>,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let c = self.rt.colors;
        let active = self.symbol_change_filter == filter;
        filter_pill_with_dot(id, label, active, dot, &c).on_mouse_down(
            MouseButton::Left,
            cx.listener(move |this, _, _, cx| {
                this.symbol_change_filter = filter;
                this.rebuild_symbol_indices(cx);
                cx.notify();
            }),
        )
    }

    fn render_symbol_row(&self, list_ix: usize, cx: &mut Context<Self>) -> AnyElement {
        let c = self.rt.colors;
        let locale = self.rt.locale;
        let Some(&row_idx) = self.filtered_symbol_indices.get(list_ix) else {
            return div().h(px(SYMBOL_ROW_HEIGHT_PX)).into_any_element();
        };
        let Some(row) = self.all_symbol_rows.get(row_idx) else {
            return div().h(px(SYMBOL_ROW_HEIGHT_PX)).into_any_element();
        };

        let bg = diff_row_bg(row.status, &c);
        let full_desc = format!(
            "[{}] {} :: {} ({})",
            row.kind_label, row.target, row.name, row.detail
        );
        let (left_text, right_text) = match row.status {
            DiffKind::Added => (String::new(), full_desc),
            DiffKind::Removed => (full_desc, String::new()),
            _ => (full_desc.clone(), full_desc),
        };
        let status = row.status;

        h_flex()
            .id(("binary-sym-row", list_ix))
            .h(px(SYMBOL_ROW_HEIGHT_PX))
            .w_full()
            .px(px(10.))
            .gap(px(8.))
            .bg(bg)
            .border_b_1()
            .border_color(c.border_subtle)
            .hover(|s| s.bg(c.surface_hover))
            .items_center()
            .cursor_pointer()
            .text_xs()
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |_this, _, _, cx| {
                    let (left_spans, right_spans) =
                        detail_highlight_spans(status, &left_text, &right_text);
                    cx.emit(ViewEvent::UpdateLineDetail(Some(FocusedLineDetail {
                        left_line: if left_text.is_empty() { None } else { Some(list_ix + 1) },
                        right_line: if right_text.is_empty() { None } else { Some(list_ix + 1) },
                        left_text: left_text.clone(),
                        right_text: right_text.clone(),
                        left_spans,
                        right_spans,
                    })));
                }),
            )
            .child(
                div()
                    .w(px(88.))
                    .flex_shrink_0()
                    .text_size(px(11.))
                    .text_color(c.text_muted)
                    .child(row.kind_label),
            )
            .child(
                div()
                    .w(px(120.))
                    .flex_shrink_0()
                    .child(side_diff_badge(
                        diff_kind_to_side_status(row.status),
                        locale,
                        &c,
                    )),
            )
            .child(
                div()
                    .w(px(180.))
                    .flex_shrink_0()
                    .text_color(c.text_secondary)
                    .truncate()
                    .child(row.target.clone()),
            )
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(c.text_primary)
                    .truncate()
                    .child(row.name.clone()),
            )
            .child(
                div()
                    .w(px(170.))
                    .flex_shrink_0()
                    .text_size(px(11.))
                    .text_color(c.text_muted)
                    .truncate()
                    .child(row.detail.clone()),
            )
            .into_any_element()
    }

    // ========================================================================
    // Tab 4: Extracted Printable Strings & Forensic IOCs
    // ========================================================================

    fn render_strings_tab(
        &self,
        report: &BinaryCompareReport,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let c = self.rt.colors;
        let i18n = self.rt.i18n();
        let locale = i18n.locale();
        let sd = &report.strings_diff;
        let ioc_counter_text = if locale == Locale::ZhCn {
            format!(
                "{} / {} | IOC 右增 +{} / 左独 -{} / 共有 {}",
                self.filtered_string_indices.len(),
                self.all_string_rows.len(),
                sd.added_iocs.len(),
                sd.removed_iocs.len(),
                sd.shared_iocs.len()
            )
        } else {
            format!(
                "{} / {} | IOC R+{} / L-{} / Shared {}",
                self.filtered_string_indices.len(),
                self.all_string_rows.len(),
                sd.added_iocs.len(),
                sd.removed_iocs.len(),
                sd.shared_iocs.len()
            )
        };

        v_flex()
            .flex_1()
            .w_full()
            .min_h_0()
            // Filter pills + search input
            .child(
                h_flex()
                    .h(px(38.))
                    .w_full()
                    .flex_shrink_0()
                    .px(px(10.))
                    .gap(px(5.))
                    .bg(c.surface_panel)
                    .items_center()
                    .child(self.render_string_filter_pill(
                        "binary-str-f-all",
                        StringFilter::All,
                        i18n.pick("全部", "All"),
                        None,
                        cx,
                    ))
                    .child(self.render_string_filter_pill(
                        "binary-str-f-diff",
                        StringFilter::DiffsOnly,
                        i18n.pick("仅差异", "Diffs"),
                        None,
                        cx,
                    ))
                    .child(self.render_string_filter_pill(
                        "binary-str-f-same",
                        StringFilter::SameOnly,
                        side_diff_short(SideDiffStatus::Same, locale),
                        None,
                        cx,
                    ))
                    .child(self.render_string_filter_pill(
                        "binary-str-f-ioc",
                        StringFilter::IocsOnly,
                        i18n.pick("仅 IOC", "IOCs Only"),
                        Some(c.danger),
                        cx,
                    ))
                    .child(self.render_string_filter_pill(
                        "binary-str-f-add",
                        StringFilter::Added,
                        side_diff_short(SideDiffStatus::RightOnly, locale),
                        Some(c.add_gutter),
                        cx,
                    ))
                    .child(self.render_string_filter_pill(
                        "binary-str-f-del",
                        StringFilter::Removed,
                        side_diff_short(SideDiffStatus::LeftOnly, locale),
                        Some(c.del_gutter),
                        cx,
                    ))
                    .child(
                        h_flex()
                            .flex_1()
                            .min_w(px(130.))
                            .max_w(px(300.))
                            .gap(px(5.))
                            .items_center()
                            .child(icon_14(IconName::Search, c.text_muted))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .child(Input::new(&self.string_search_input).small().cleanable(true)),
                            ),
                    )
                    .child(
                        div()
                            .ml_auto()
                            .flex_shrink_0()
                            .text_xs()
                            .text_color(c.text_muted)
                            .child(ioc_counter_text),
                    ),
            )
            .child(hairline_h(&c))
            // Header
            .child(
                h_flex()
                    .h(px(28.))
                    .w_full()
                    .flex_shrink_0()
                    .px(px(10.))
                    .gap(px(8.))
                    .bg(c.surface_window)
                    .items_center()
                    .text_size(px(11.5))
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(c.text_muted)
                    .child(div().w(px(120.)).flex_shrink_0().child(i18n.pick("状态", "Status")))
                    .child(div().w(px(104.)).flex_shrink_0().child(i18n.pick("取证 IOC 标签", "IOC Tag")))
                    .child(div().w(px(72.)).flex_shrink_0().child(i18n.pick("编码", "Encoding")))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .child(i18n.pick("可打印字符串内容", "Extracted String Value")),
                    )
                    .child(diff_scrollbar_header_cap(&c)),
            )
            .child(hairline_h(&c))
            // Virtualized string list + wide diff-overview scrollbar
            .child(
                div()
                    .flex_1()
                    .w_full()
                    .min_h_0()
                    .bg(c.surface_editor)
                    .child(if self.filtered_string_indices.is_empty() {
                        v_flex()
                            .size_full()
                            .items_center()
                            .justify_center()
                            .text_xs()
                            .text_color(c.text_muted)
                            .child(i18n.pick(
                                "当前筛选条件下无匹配的字符串差异或 IOC 指标",
                                "No string diffs or forensic IOCs match the active filter",
                            ))
                            .into_any_element()
                    } else {
                        let str_count = self.filtered_string_indices.len();
                        h_flex()
                            .size_full()
                            .overflow_hidden()
                            .child(
                                div().flex_1().min_w_0().h_full().overflow_hidden().child(
                                    uniform_list(
                                        "binary-strings-list",
                                        str_count,
                                        cx.processor(|this, range: Range<usize>, _window, cx| {
                                            range
                                                .map(|ix| this.render_string_row(ix, cx))
                                                .collect::<Vec<_>>()
                                        }),
                                    )
                                    .size_full()
                                    .track_scroll(&self.strings_scroll),
                                ),
                            )
                            .child(render_diff_scrollbar(
                                "binary-strings-scrollbar",
                                &self.strings_scroll,
                                &self.strings_scrollbar_state,
                                str_count,
                                STRING_ROW_HEIGHT_PX,
                                self.cached_strings_segments.clone(),
                                None,
                                &c,
                                cx,
                            ))
                            .into_any_element()
                    }),
            )
    }

    fn render_string_filter_pill(
        &self,
        id: &'static str,
        filter: StringFilter,
        label: &'static str,
        dot: Option<Hsla>,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let c = self.rt.colors;
        let active = self.string_filter == filter;
        filter_pill_with_dot(id, label, active, dot, &c).on_mouse_down(
            MouseButton::Left,
            cx.listener(move |this, _, _, cx| {
                this.string_filter = filter;
                this.rebuild_string_indices(cx);
                cx.notify();
            }),
        )
    }

    fn render_string_row(&self, list_ix: usize, cx: &mut Context<Self>) -> AnyElement {
        let c = self.rt.colors;
        let locale = self.rt.locale;
        let Some(&row_idx) = self.filtered_string_indices.get(list_ix) else {
            return div().h(px(STRING_ROW_HEIGHT_PX)).into_any_element();
        };
        let Some(row) = self.all_string_rows.get(row_idx) else {
            return div().h(px(STRING_ROW_HEIGHT_PX)).into_any_element();
        };

        let bg = diff_row_bg(row.status, &c);
        let (left_text, right_text) = match row.status {
            DiffKind::Added => (String::new(), row.entry.value.clone()),
            DiffKind::Removed => (row.entry.value.clone(), String::new()),
            _ => (row.entry.value.clone(), row.entry.value.clone()),
        };
        let status = row.status;

        h_flex()
            .id(("binary-str-row", list_ix))
            .h(px(STRING_ROW_HEIGHT_PX))
            .w_full()
            .px(px(10.))
            .gap(px(8.))
            .bg(bg)
            .border_b_1()
            .border_color(c.border_subtle)
            .hover(|s| s.bg(c.surface_hover))
            .items_center()
            .cursor_pointer()
            .text_xs()
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |_this, _, _, cx| {
                    let (left_spans, right_spans) =
                        detail_highlight_spans(status, &left_text, &right_text);
                    cx.emit(ViewEvent::UpdateLineDetail(Some(FocusedLineDetail {
                        left_line: if left_text.is_empty() { None } else { Some(list_ix + 1) },
                        right_line: if right_text.is_empty() { None } else { Some(list_ix + 1) },
                        left_text: left_text.clone(),
                        right_text: right_text.clone(),
                        left_spans,
                        right_spans,
                    })));
                }),
            )
            .child(
                div()
                    .w(px(120.))
                    .flex_shrink_0()
                    .child(side_diff_badge(
                        diff_kind_to_side_status(row.status),
                        locale,
                        &c,
                    )),
            )
            .child(div().w(px(104.)).flex_shrink_0().child(
                if let Some(ioc) = row.entry.ioc_kind {
                    let ioc_color = ioc_kind_color(ioc, &c);
                    h_flex()
                        .px(px(6.))
                        .py(px(1.))
                        .rounded(px(4.))
                        .bg(ioc_color.opacity(0.18))
                        .border_1()
                        .border_color(ioc_color.opacity(0.6))
                        .text_size(px(10.))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(ioc_color)
                        .child(ioc.as_str())
                        .into_any_element()
                } else {
                    div()
                        .text_size(px(11.))
                        .text_color(c.text_disabled)
                        .child("-")
                        .into_any_element()
                },
            ))
            .child(
                div()
                    .w(px(72.))
                    .flex_shrink_0()
                    .text_size(px(11.))
                    .text_color(c.text_muted)
                    .child(row.entry.encoding.as_str()),
            )
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .text_color(if row.entry.ioc_kind.is_some() {
                        c.text_primary
                    } else {
                        c.text_secondary
                    })
                    .font_weight(if row.entry.ioc_kind.is_some() {
                        FontWeight::MEDIUM
                    } else {
                        FontWeight::NORMAL
                    })
                    .truncate()
                    .child(row.entry.value.clone()),
            )
            .into_any_element()
    }

    fn render_empty_or_loading_state(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let c = self.rt.colors;
        let i18n = self.rt.i18n();

        if self.is_loading {
            return v_flex()
                .flex_1()
                .w_full()
                .items_center()
                .justify_center()
                .gap(px(8.))
                .bg(c.surface_editor)
                .child(icon_16(IconName::RefreshCw, c.accent))
                .child(
                    div()
                        .text_sm()
                        .text_color(c.text_primary)
                        .child(i18n.pick(
                            "正在深度解析可执行文件 / 包体与香农熵值...",
                            "Analyzing executables, packages, and section entropy...",
                        )),
                )
                .into_any_element();
        }

        if let Some(err) = &self.last_error {
            return v_flex()
                .flex_1()
                .w_full()
                .items_center()
                .justify_center()
                .p(px(24.))
                .bg(c.surface_editor)
                .child(
                    v_flex()
                        .w(px(520.))
                        .p(px(16.))
                        .gap(px(10.))
                        .rounded(px(6.))
                        .bg(c.del_bg)
                        .border_1()
                        .border_color(c.danger)
                        .child(
                            h_flex()
                                .gap(px(8.))
                                .items_center()
                                .child(icon_16(IconName::TriangleAlert, c.danger))
                                .child(
                                    div()
                                        .text_sm()
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(c.del_fg)
                                        .child(i18n.pick("二进制解析失败", "Binary Analysis Failed")),
                                ),
                        )
                        .child(div().text_xs().text_color(c.text_primary).child(err.clone()))
                        .child(
                            h_flex().gap(px(6.)).child(
                                Button::new("binary-error-load-elf")
                                    .secondary()
                                    .lc_toolbar()
                                    .label(i18n.pick("加载 ELF 示例", "Load ELF Demo"))
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.load_demo(DemoKind::Elf, false, cx);
                                    })),
                            ),
                        ),
                )
                .into_any_element();
        }

        v_flex()
            .flex_1()
            .w_full()
            .items_center()
            .justify_center()
            .gap(px(10.))
            .bg(c.surface_editor)
            .child(icon_16(IconName::Binary, c.accent))
            .child(
                div()
                    .text_sm()
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(c.text_primary)
                    .child(i18n.t("binary.title")),
            )
            .child(
                div()
                    .text_xs()
                    .text_color(c.text_secondary)
                    .child(i18n.pick(
                        "选择左右两个 PE / ELF / Mach-O / IPA / JAR / WAR 文件，或点击顶部内置示例",
                        "Select left & right PE / ELF / Mach-O / IPA / JAR / WAR files, or click a built-in demo above",
                    )),
            )
            .into_any_element()
    }
}

impl Render for BinaryView {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let c = self.rt.colors;

        let body = match &self.report {
            None => self.render_empty_or_loading_state(cx).into_any_element(),
            Some(report) => match self.active_tab {
                BinarySubTab::OverviewSecurity => {
                    self.render_overview_tab(report).into_any_element()
                }
                BinarySubTab::SectionsEntropy => {
                    self.render_sections_tab(report, cx).into_any_element()
                }
                BinarySubTab::SymbolsDeps => self.render_symbols_tab(cx).into_any_element(),
                BinarySubTab::StringsIocs => {
                    self.render_strings_tab(report, cx).into_any_element()
                }
            },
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
// Pure UI & Data Preparation Helpers
// ============================================================================

fn build_symbol_rows(report: &BinaryCompareReport) -> Vec<SymbolDisplayRow> {
    let mut rows = Vec::new();
    let has_jar_diff = report.metadata_diff.jar_diff.is_some();

    // 1. Changed dependencies / exports / JAR classes / imports first
    for dep in &report.imports_diff.added_dependencies {
        rows.push(SymbolDisplayRow {
            kind: SymbolKindFilter::Dependencies,
            kind_label: "Dependency",
            status: DiffKind::Added,
            target: dep.clone(),
            name: dep.clone(),
            detail: "Linked library / dependency".into(),
        });
    }
    for dep in &report.imports_diff.removed_dependencies {
        rows.push(SymbolDisplayRow {
            kind: SymbolKindFilter::Dependencies,
            kind_label: "Dependency",
            status: DiffKind::Removed,
            target: dep.clone(),
            name: dep.clone(),
            detail: "Linked library / dependency".into(),
        });
    }

    if !has_jar_diff {
        for exp in &report.symbols_diff.added_exports {
            rows.push(SymbolDisplayRow {
                kind: SymbolKindFilter::Exports,
                kind_label: "Export",
                status: DiffKind::Added,
                target: exp.kind.clone(),
                name: exp.name.clone(),
                detail: format!("addr {:#x}", exp.address),
            });
        }
        for exp in &report.symbols_diff.removed_exports {
            rows.push(SymbolDisplayRow {
                kind: SymbolKindFilter::Exports,
                kind_label: "Export",
                status: DiffKind::Removed,
                target: exp.kind.clone(),
                name: exp.name.clone(),
                detail: format!("addr {:#x}", exp.address),
            });
        }
    }

    if let Some(jar) = &report.metadata_diff.jar_diff {
        for cls in &jar.added_classes {
            rows.push(SymbolDisplayRow {
                kind: SymbolKindFilter::Exports,
                kind_label: "JAR Class",
                status: DiffKind::Added,
                target: cls.right_jdk.clone().unwrap_or_else(|| "JVM".into()),
                name: cls.class_name.clone(),
                detail: format_signed_bytes(cls.size_delta),
            });
        }
        for cls in &jar.removed_classes {
            rows.push(SymbolDisplayRow {
                kind: SymbolKindFilter::Exports,
                kind_label: "JAR Class",
                status: DiffKind::Removed,
                target: cls.left_jdk.clone().unwrap_or_else(|| "JVM".into()),
                name: cls.class_name.clone(),
                detail: format_signed_bytes(cls.size_delta),
            });
        }
        for cls in &jar.modified_classes {
            rows.push(SymbolDisplayRow {
                kind: SymbolKindFilter::Exports,
                kind_label: "JAR Class",
                status: DiffKind::Modified,
                target: format!(
                    "{} -> {}",
                    cls.left_jdk.as_deref().unwrap_or("-"),
                    cls.right_jdk.as_deref().unwrap_or("-")
                ),
                name: cls.class_name.clone(),
                detail: format_signed_bytes(cls.size_delta),
            });
        }
    }

    for imp in &report.imports_diff.added_imports {
        rows.push(SymbolDisplayRow {
            kind: SymbolKindFilter::Imports,
            kind_label: "Import",
            status: DiffKind::Added,
            target: imp.library.clone(),
            name: imp.symbol.clone(),
            detail: "Imported symbol".into(),
        });
    }
    for imp in &report.imports_diff.removed_imports {
        rows.push(SymbolDisplayRow {
            kind: SymbolKindFilter::Imports,
            kind_label: "Import",
            status: DiffKind::Removed,
            target: imp.library.clone(),
            name: imp.symbol.clone(),
            detail: "Imported symbol".into(),
        });
    }

    // 2. Shared / unchanged dependencies, exports, JAR classes, and imports
    for dep in &report.imports_diff.shared_dependencies {
        rows.push(SymbolDisplayRow {
            kind: SymbolKindFilter::Dependencies,
            kind_label: "Dependency",
            status: DiffKind::Unchanged,
            target: dep.clone(),
            name: dep.clone(),
            detail: "Shared dependency".into(),
        });
    }

    if !has_jar_diff {
        for exp in &report.symbols_diff.shared_exports {
            rows.push(SymbolDisplayRow {
                kind: SymbolKindFilter::Exports,
                kind_label: "Export",
                status: DiffKind::Unchanged,
                target: exp.kind.clone(),
                name: exp.name.clone(),
                detail: format!("addr {:#x}", exp.address),
            });
        }
    }

    if let Some(jar) = &report.metadata_diff.jar_diff {
        for cls in &jar.unchanged_classes {
            rows.push(SymbolDisplayRow {
                kind: SymbolKindFilter::Exports,
                kind_label: "JAR Class",
                status: DiffKind::Unchanged,
                target: cls.right_jdk.clone().unwrap_or_else(|| "JVM".into()),
                name: cls.class_name.clone(),
                detail: format_bytes(cls.right_size.unwrap_or(0)),
            });
        }
    }

    for imp in &report.imports_diff.shared_imports {
        rows.push(SymbolDisplayRow {
            kind: SymbolKindFilter::Imports,
            kind_label: "Import",
            status: DiffKind::Unchanged,
            target: imp.library.clone(),
            name: imp.symbol.clone(),
            detail: "Shared import".into(),
        });
    }

    rows
}

fn build_string_rows(report: &BinaryCompareReport) -> Vec<StringDisplayRow> {
    let mut rows = Vec::with_capacity(
        report.strings_diff.added.len()
            + report.strings_diff.removed.len()
            + report.strings_diff.shared.len(),
    );
    // Prioritize forensic IOCs (added, removed, then shared) at the very top of the virtualized list
    for item in &report.strings_diff.added_iocs {
        rows.push(StringDisplayRow {
            status: DiffKind::Added,
            entry: item.clone(),
        });
    }
    for item in &report.strings_diff.removed_iocs {
        rows.push(StringDisplayRow {
            status: DiffKind::Removed,
            entry: item.clone(),
        });
    }
    for item in &report.strings_diff.shared_iocs {
        rows.push(StringDisplayRow {
            status: DiffKind::Unchanged,
            entry: item.clone(),
        });
    }
    for item in report
        .strings_diff
        .added
        .iter()
        .filter(|s| s.ioc_kind.is_none())
    {
        rows.push(StringDisplayRow {
            status: DiffKind::Added,
            entry: item.clone(),
        });
    }
    for item in report
        .strings_diff
        .removed
        .iter()
        .filter(|s| s.ioc_kind.is_none())
    {
        rows.push(StringDisplayRow {
            status: DiffKind::Removed,
            entry: item.clone(),
        });
    }
    for item in report
        .strings_diff
        .shared
        .iter()
        .filter(|s| s.ioc_kind.is_none())
    {
        rows.push(StringDisplayRow {
            status: DiffKind::Unchanged,
            entry: item.clone(),
        });
    }
    rows
}

fn build_ai_forensic_summary(report: &BinaryCompareReport) -> String {
    let mut out = String::with_capacity(1024);
    let _ = writeln!(
        out,
        "Binary Forensic Comparison ({} vs {})",
        report.left.file_name, report.right.file_name
    );
    let _ = writeln!(
        out,
        "Format: {} ({}) -> {} ({}) | Size Delta: {} | Entropy: {:.2} -> {:.2}",
        report.left.format.as_str(),
        join_or_dash(&report.left.architectures),
        report.right.format.as_str(),
        join_or_dash(&report.right.architectures),
        format_signed_bytes(report.size_delta),
        report.left.overall_entropy,
        report.right.overall_entropy,
    );
    let _ = writeln!(
        out,
        "Verdict: {} — {}",
        report.verdict.risk_level.as_str(),
        report.verdict.summary
    );
    if !report.verdict.risk_flags.is_empty() {
        let _ = writeln!(out, "Risk Flags:");
        for flag in &report.verdict.risk_flags {
            let _ = writeln!(out, "  - {flag}");
        }
    }
    if !report.imports_diff.added_dependencies.is_empty() {
        let _ = writeln!(
            out,
            "Added Dependencies: {}",
            report.imports_diff.added_dependencies.join(", ")
        );
    }
    if !report.strings_diff.added_iocs.is_empty() {
        let _ = writeln!(out, "Added Forensic IOCs:");
        for ioc in report.strings_diff.added_iocs.iter().take(12) {
            let tag = ioc.ioc_kind.map(|k| k.as_str()).unwrap_or("IOC");
            let _ = writeln!(out, "  - [{tag}] {}", ioc.value);
        }
    }
    out
}

fn kpi_card(
    label: &'static str,
    value: String,
    subtitle: String,
    val_color: Hsla,
    c: &DiffThemeColors,
) -> impl IntoElement {
    v_flex()
        .flex_1()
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
                .child(label),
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
                .child(subtitle),
        )
}

fn alert_chip(
    tag: &'static str,
    message: &str,
    border: Hsla,
    fg: Hsla,
    c: &DiffThemeColors,
) -> impl IntoElement {
    h_flex()
        .px(px(7.))
        .py(px(2.))
        .gap(px(5.))
        .rounded(px(4.))
        .bg(c.surface_panel)
        .border_1()
        .border_color(border.opacity(0.65))
        .items_center()
        .child(
            div()
                .text_size(px(10.))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(border)
                .child(tag),
        )
        .child(
            div()
                .text_size(px(11.))
                .text_color(fg)
                .child(message.to_string()),
        )
}

fn digest_side_row(
    side: &'static str,
    file_name: &str,
    file_size: u64,
    sha256: &str,
    blake3: &str,
    dot_color: Hsla,
    c: &DiffThemeColors,
) -> impl IntoElement {
    v_flex()
        .gap(px(3.))
        .child(
            h_flex()
                .gap(px(6.))
                .items_center()
                .child(status_dot(dot_color))
                .child(
                    div()
                        .text_xs()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(c.text_primary)
                        .child(format!("{side}: {file_name}")),
                )
                .child(
                    div()
                        .text_size(px(11.))
                        .text_color(c.text_muted)
                        .child(format!("({})", format_bytes(file_size))),
                ),
        )
        .child(
            div()
                .text_size(px(11.))
                .text_color(c.text_secondary)
                .child(format!("SHA-256: {sha256}")),
        )
        .child(
            div()
                .text_size(px(11.))
                .text_color(c.text_muted)
                .child(format!("BLAKE3:  {blake3}")),
        )
}

fn mitigation_delta_pill(
    name: &'static str,
    left: Option<bool>,
    right: Option<bool>,
    c: &DiffThemeColors,
) -> impl IntoElement {
    let regressed = matches!((left, right), (Some(true), Some(false)));
    let improved = matches!((left, right), (Some(false), Some(true)));
    let (bg, border, fg) = if regressed {
        (c.del_bg, c.danger, c.del_fg)
    } else if improved {
        (c.add_bg, c.success, c.add_fg)
    } else if right == Some(true) {
        (c.surface_window, c.border_default, c.success)
    } else {
        (c.surface_window, c.border_default, c.text_muted)
    };
    let fmt_opt = |v: Option<bool>| match v {
        Some(true) => "ON",
        Some(false) => "OFF",
        None => "-",
    };

    h_flex()
        .px(px(8.))
        .py(px(4.))
        .gap(px(5.))
        .rounded(px(4.))
        .bg(bg)
        .border_1()
        .border_color(border)
        .items_center()
        .text_xs()
        .child(
            div()
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(c.text_primary)
                .child(name),
        )
        .child(
            div()
                .font_weight(FontWeight::MEDIUM)
                .text_color(fg)
                .child(format!("{} -> {}", fmt_opt(left), fmt_opt(right))),
        )
}

fn filter_pill(
    id: &'static str,
    label: &'static str,
    active: bool,
    c: &DiffThemeColors,
) -> Stateful<Div> {
    filter_pill_with_dot(id, label, active, None, c)
}

fn filter_pill_with_dot(
    id: &'static str,
    label: &'static str,
    active: bool,
    dot: Option<Hsla>,
    c: &DiffThemeColors,
) -> Stateful<Div> {
    h_flex()
        .id(id)
        .h(px(BTN_CHIP_H))
        .px(px(9.))
        .gap(px(5.))
        .flex_shrink_0()
        .items_center()
        .rounded(px(5.))
        .bg(if active { c.accent_subtle } else { c.surface_window })
        .border_1()
        .border_color(if active { c.accent } else { c.border_default })
        .hover(|s| s.bg(c.surface_hover))
        .cursor_pointer()
        .text_xs()
        .font_weight(if active {
            FontWeight::SEMIBOLD
        } else {
            FontWeight::MEDIUM
        })
        .text_color(if active { c.accent } else { c.text_secondary })
        .when_some(dot, |el, color| el.child(status_dot(color)))
        .child(div().whitespace_nowrap().child(label))
}

fn entropy_bar(ratio: f32, fill_color: Hsla, c: &DiffThemeColors) -> impl IntoElement {
    let pct = ratio.clamp(0.0, 1.0);
    div()
        .h(px(6.))
        .w_full()
        .rounded(px(3.))
        .bg(c.surface_window)
        .border_1()
        .border_color(c.border_subtle)
        .overflow_hidden()
        .child(
            div()
                .h_full()
                .w(relative(pct))
                .bg(fill_color),
        )
}

fn entropy_ratio(entropy: f64) -> f32 {
    ((entropy / 8.0) as f32).clamp(0.0, 1.0)
}

fn entropy_color(entropy: f64, c: &DiffThemeColors) -> Hsla {
    if entropy >= HIGH_ENTROPY_THRESHOLD {
        c.danger
    } else if entropy >= 6.0 {
        c.warning
    } else {
        c.accent
    }
}

fn ioc_kind_color(kind: IocKind, c: &DiffThemeColors) -> Hsla {
    match kind {
        IocKind::Url => c.danger,
        IocKind::RegistryKey => c.danger,
        IocKind::IpAddress => c.warning,
        IocKind::FilePath => c.info,
    }
}

fn diff_row_bg(kind: DiffKind, c: &DiffThemeColors) -> Hsla {
    match kind {
        DiffKind::Added => c.add_bg,
        DiffKind::Removed => c.del_bg,
        DiffKind::Modified => c.mod_bg,
        _ => c.surface_editor,
    }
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

fn detail_highlight_spans(
    kind: DiffKind,
    left_text: &str,
    right_text: &str,
) -> (Vec<(usize, usize)>, Vec<(usize, usize)>) {
    match kind {
        DiffKind::Added => (
            Vec::new(),
            if right_text.is_empty() {
                Vec::new()
            } else {
                vec![(0, right_text.len())]
            },
        ),
        DiffKind::Removed => (
            if left_text.is_empty() {
                Vec::new()
            } else {
                vec![(0, left_text.len())]
            },
            Vec::new(),
        ),
        DiffKind::Modified => (
            if left_text.is_empty() {
                Vec::new()
            } else {
                vec![(0, left_text.len())]
            },
            if right_text.is_empty() {
                Vec::new()
            } else {
                vec![(0, right_text.len())]
            },
        ),
        _ => (Vec::new(), Vec::new()),
    }
}

fn uri_to_display_path(uri: &VfsUri) -> String {
    uri.local_path()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|| uri.to_string())
}

fn parse_local_binary_path(raw: &str) -> PathBuf {
    let trimmed = raw.trim().trim_matches('"');
    if let Ok(uri) = VfsUri::parse(trimmed)
        && let Some(local) = uri.local_path()
    {
        return local.to_path_buf();
    }
    PathBuf::from(trimmed)
}

fn sanitize_filename_slug(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
                ch
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches('_');
    if trimmed.is_empty() {
        "report".to_string()
    } else {
        trimmed.chars().take(48).collect()
    }
}

fn join_or_dash(items: &[String]) -> String {
    if items.is_empty() {
        "-".to_string()
    } else {
        items.join(", ")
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

fn format_bytes_compact(bytes: u64) -> String {
    if bytes >= 1024 * 1024 {
        format!("{:.1}M", bytes as f64 / (1024.0 * 1024.0))
    } else if bytes >= 1024 {
        format!("{:.1}K", bytes as f64 / 1024.0)
    } else {
        format!("{bytes}B")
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

#[cfg(test)]
mod tests {
    use lc_binary::{build_demo_elf_pair, build_demo_jar_pair, compare_binary_bytes};
    use lc_core::DiffKind;

    use super::{
        SymbolKindFilter, build_ai_forensic_summary, build_string_rows, build_symbol_rows,
        detail_highlight_spans, entropy_ratio, sanitize_filename_slug,
    };

    #[test]
    fn binary_view_helpers_flatten_elf_and_jar_reports() {
        let (elf_l, elf_r) = build_demo_elf_pair();
        let elf_rep = compare_binary_bytes("left.so", &elf_l, "right.so", &elf_r).unwrap();

        let sym_rows = build_symbol_rows(&elf_rep);
        assert!(sym_rows.iter().any(|r| {
            r.kind == SymbolKindFilter::Dependencies
                && r.status == DiffKind::Added
                && r.name == "libcurl.so.4"
        }));
        assert!(sym_rows.iter().any(|r| {
            r.kind == SymbolKindFilter::Exports
                && r.status == DiffKind::Added
                && r.name == "telemetry_exfil_beacon"
        }));
        assert!(sym_rows.iter().any(|r| {
            r.kind == SymbolKindFilter::Dependencies
                && r.status == DiffKind::Unchanged
                && r.name == "libc.so.6"
        }));
        assert!(sym_rows.iter().any(|r| {
            r.kind == SymbolKindFilter::Imports
                && r.status == DiffKind::Unchanged
                && r.name == "malloc"
        }));
        assert!(sym_rows.iter().any(|r| {
            r.kind == SymbolKindFilter::Exports
                && r.status == DiffKind::Unchanged
                && r.name == "telemetry_init"
        }));

        let str_rows = build_string_rows(&elf_rep);
        assert!(str_rows.first().is_some_and(|r| r.entry.ioc_kind.is_some()));
        assert!(str_rows.iter().any(|r| {
            r.status == DiffKind::Unchanged
                && r.entry.ioc_kind.is_some()
                && r.entry.value == "https://metrics.lovelycompare.dev/v1/health"
        }));
        assert!(str_rows.iter().any(|r| {
            r.status == DiffKind::Unchanged && r.entry.ioc_kind.is_none()
        }));
        assert!(
            elf_rep
                .section_diffs
                .iter()
                .any(|s| s.status == DiffKind::Unchanged && s.name == ".text")
        );

        let ai_ctx = build_ai_forensic_summary(&elf_rep);
        assert!(ai_ctx.contains("Binary Forensic Comparison"));
        assert!(ai_ctx.contains("libcurl.so.4"));

        let (jar_l, jar_r) = build_demo_jar_pair();
        let jar_rep = compare_binary_bytes("a.war", &jar_l, "b.war", &jar_r).unwrap();
        let jar_syms = build_symbol_rows(&jar_rep);
        assert!(jar_syms.iter().any(|r| r.kind_label == "JAR Class"));

        assert_eq!(entropy_ratio(0.0), 0.0);
        assert_eq!(entropy_ratio(8.0), 1.0);
        assert_eq!(sanitize_filename_slug("app<1>.exe"), "app_1__exe");
        let (ls, rs) = detail_highlight_spans(DiffKind::Added, "", "hello");
        assert!(ls.is_empty());
        assert_eq!(rs, vec![(0, 5)]);
    }
}
