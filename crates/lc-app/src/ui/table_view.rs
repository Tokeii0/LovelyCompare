//! Table (CSV/TSV/Excel) & Structured Data (JSON/YAML/TOML/XML) Compare View (`TableView`).
//!
//! Powered directly by `lc-data`:
//! - **Table Mode**: CSV/TSV auto-delimiter & multi-sheet Excel (`.xlsx`/`.xls`/`.ods`), clickable
//!   `PK` composite key-column matching, float tolerance presets, ignore case/whitespace, column
//!   hiding, sort-before-compare, virtualized grid (`uniform_list`), inline cell editor, Left ↔ Right
//!   cell/row copy, full Undo/Redo, and CSV export.
//! - **Structured Mode**: JSON/YAML/TOML/XML key-order-insensitive tree diff with live
//!   ignored-key-order badge, explicit Type Change alerts, virtualized dotted-path rows, and
//!   one-click Tree ↔ Raw pretty-printed view toggle.

use std::ops::Range;
use std::path::PathBuf;
use std::sync::Arc;

use gpui_kit::assets::IconName;
use gpui_kit::component::button::{Button, ButtonVariants as _};
use gpui_kit::component::input::{Input, InputEvent, InputState};
use gpui_kit::component::{Disableable as _, Sizable as _, h_flex, v_flex};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use lc_core::{SessionKind, SessionProfile, VfsUri};
use lc_data::{
    CellDiffStatus, FlatStructuredRow, ParquetColumnChangeKind, ParquetSchemaDiff, RowDiffStatus,
    StructuredDiffOptions, StructuredDiffResult, StructuredFormat, StructuredNodeStatus,
    TableCompareOptions, TableCompareSession, TableDiffResult, TableFormat, TableSide,
    TableWorkbook, compare_parquet_schemas_bytes, compare_parquet_schemas_only,
    compare_structured_str, compare_tables, export_sheet_delimited, is_parquet_extension,
};
use lc_diff::{SyntaxSpan, highlight_lines};
use lc_vfs::{VfsProvider as _, VfsRouter};
use uuid::Uuid;

use crate::theme::DiffThemeColors;
use crate::ui::diff_scrollbar::{
    DiffScrollbarState, DiffTrackKind, DiffTrackSegment, diff_scrollbar_header_cap,
    render_diff_scrollbar, segments_from_statuses,
};
use crate::ui::file_picker::{FileFilter, pick_file_async};
use crate::ui::syntax_render::build_styled_code_line;
use crate::ui::view_bridge::{ViewEvent, ViewRuntimeContext};
use crate::ui::{
    BTN_CHIP_H, LcButtonExt as _, SideDiffStatus, hairline_h, hairline_v, icon_14, side_diff_badge,
    side_diff_badge_compact, status_dot,
};

const TABLE_PICK_FILTERS: &[FileFilter] = &[
    FileFilter::new(
        "Table, Big Data & Structured",
        &[
            "csv", "tsv", "xlsx", "xls", "xlsb", "ods", "parquet", "parq", "ndjson", "jsonl",
            "ldjson", "sql", "json", "yaml", "yml", "toml", "xml",
        ],
    ),
    FileFilter::new(
        "Big Data (Parquet / NDJSON / SQL)",
        &["parquet", "parq", "ndjson", "jsonl", "ldjson", "sql"],
    ),
    FileFilter::new("Spreadsheets & CSV", &["csv", "tsv", "xlsx", "xls", "xlsb", "ods"]),
    FileFilter::new("Structured Data", &["json", "yaml", "yml", "toml", "xml"]),
];

const SAMPLE_LEFT_CSV: &str = "\
SKU,Product,Region,UnitPrice,Stock,Status
SKU-101,Precision Caliper,US,129.991,42,Active
SKU-102,Optical Micrometer,EU,284.50,18,Active
SKU-103,Torque Driver Pro,APAC,89.00,65,Pending
SKU-104,Laser Level X2,US,199.00,12,Discontinued
SKU-105,Bench Multimeter,EU,349.95,27,Active
";

const SAMPLE_RIGHT_CSV: &str = "\
SKU,Product,Region,UnitPrice,Stock,Status
SKU-103,Torque Driver Pro,APAC,92.50,61,Active
SKU-101,Precision Caliper,US,129.995,42,Active
SKU-105,Bench Multimeter,EU,349.95,27,Active
SKU-102,Optical Micrometer,EU,289.00,15,Active
SKU-106,Thermal Probe S1,APAC,149.00,30,Active
";

const SAMPLE_LEFT_JSON: &str = r#"{
  "service": "lovely-gateway",
  "environment": "production",
  "database": {
    "host": "db-prod-01.internal",
    "port": 5432,
    "tls": true,
    "pool": {
      "min_connections": 4,
      "max_connections": "30",
      "idle_timeout_sec": 300
    }
  },
  "services": [
    { "id": "auth", "replicas": 3, "cpu_limit": "500m" },
    { "id": "billing", "replicas": 2, "cpu_limit": "1000m" },
    { "id": "legacy-sync", "replicas": 1, "cpu_limit": "250m" }
  ],
  "telemetry": {
    "sampling_rate": 0.25,
    "exporter": "otlp"
  }
}"#;

const SAMPLE_RIGHT_JSON: &str = r#"{
  "telemetry": {
    "exporter": "otlp",
    "sampling_rate": 0.2500004
  },
  "environment": "staging",
  "service": "lovely-gateway",
  "database": {
    "tls": true,
    "pool": {
      "idle_timeout_sec": 180,
      "max_connections": 30,
      "min_connections": 4
    },
    "port": 5432,
    "host": "db-staging-01.internal"
  },
  "services": [
    { "id": "billing", "replicas": 4, "cpu_limit": "1000m" },
    { "id": "auth", "replicas": 3, "cpu_limit": "500m" },
    { "id": "search-v2", "replicas": 2, "cpu_limit": "750m" }
  ]
}"#;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DiffFilterMode {
    All,
    DiffsOnly,
    SameOnly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StructuredViewMode {
    Tree,
    Raw,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SelectedTableCell {
    aligned_row_idx: usize,
    col_index: usize,
    side: TableSide,
}

pub struct TableView {
    pub tab_id: Uuid,
    pub profile: SessionProfile,
    pub rt: ViewRuntimeContext,
    pub is_structured: bool,
    pub last_table_diff: Option<TableDiffResult>,
    pub last_structured_diff: Option<StructuredDiffResult>,

    left_path_input: Entity<InputState>,
    right_path_input: Entity<InputState>,
    cell_edit_input: Entity<InputState>,

    // Table mode state
    table_session: Option<TableCompareSession>,
    table_filter: DiffFilterMode,
    filtered_table_rows: Vec<usize>,
    cached_table_segments: Arc<[DiffTrackSegment]>,
    selected_cell: Option<SelectedTableCell>,
    selected_table_visible_ix: Option<usize>,
    table_scroll: UniformListScrollHandle,
    table_scrollbar_state: DiffScrollbarState,
    parquet_schema_diff: Option<ParquetSchemaDiff>,
    parquet_schema_expanded: bool,
    parquet_truncated: (bool, bool),

    // Structured mode state
    structured_format: StructuredFormat,
    structured_left_raw: String,
    structured_right_raw: String,
    structured_options: StructuredDiffOptions,
    structured_view_mode: StructuredViewMode,
    structured_filter: DiffFilterMode,
    filtered_structured_rows: Vec<usize>,
    cached_structured_segments: Arc<[DiffTrackSegment]>,
    raw_prepared: bool,
    raw_left_lines: Vec<String>,
    raw_right_lines: Vec<String>,
    raw_left_syntax: Vec<Vec<SyntaxSpan>>,
    raw_right_syntax: Vec<Vec<SyntaxSpan>>,
    cached_raw_segments: Arc<[DiffTrackSegment]>,
    structured_scroll: UniformListScrollHandle,
    structured_scrollbar_state: DiffScrollbarState,
    raw_scroll: UniformListScrollHandle,
    raw_scrollbar_state: DiffScrollbarState,

    // Async execution guards
    load_generation: u64,
    table_diff_generation: u64,
    structured_diff_generation: u64,
    raw_highlight_generation: u64,
    is_loading: bool,
    is_exporting: bool,

    status_error: Option<String>,
    _subscriptions: Vec<Subscription>,
}

impl EventEmitter<ViewEvent> for TableView {}

impl TableView {
    pub fn new(
        tab_id: Uuid,
        profile: SessionProfile,
        rt: ViewRuntimeContext,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let is_structured = profile.kind == SessionKind::StructuredCompare;

        let left_init = profile
            .left
            .as_ref()
            .map(ToString::to_string)
            .unwrap_or_default();
        let right_init = profile
            .right
            .as_ref()
            .map(ToString::to_string)
            .unwrap_or_default();

        let i18n = rt.i18n();
        let left_ph = i18n.pick(
            "左侧 CSV / XLSX / Parquet / NDJSON / SQL / JSON 路径或 URI...",
            "Left CSV / XLSX / Parquet / NDJSON / SQL / JSON path or URI...",
        );
        let right_ph = i18n.pick(
            "右侧 CSV / XLSX / Parquet / NDJSON / SQL / JSON 路径或 URI...",
            "Right CSV / XLSX / Parquet / NDJSON / SQL / JSON path or URI...",
        );
        let cell_ph = i18n.pick("选中单元格以编辑内容...", "Select a cell to edit value...");

        let left_path_input = cx.new(|cx| {
            let mut s = InputState::new(window, cx).placeholder(left_ph);
            if !left_init.is_empty() {
                s.set_value(left_init, window, cx);
            }
            s
        });
        let right_path_input = cx.new(|cx| {
            let mut s = InputState::new(window, cx).placeholder(right_ph);
            if !right_init.is_empty() {
                s.set_value(right_init, window, cx);
            }
            s
        });
        let cell_edit_input = cx.new(|cx| InputState::new(window, cx).placeholder(cell_ph));

        let sub_left = cx.subscribe_in(
            &left_path_input,
            window,
            |this, _, event: &InputEvent, window, cx| {
                if matches!(event, InputEvent::PressEnter { .. }) {
                    this.load_from_inputs(window, cx);
                }
            },
        );
        let sub_right = cx.subscribe_in(
            &right_path_input,
            window,
            |this, _, event: &InputEvent, window, cx| {
                if matches!(event, InputEvent::PressEnter { .. }) {
                    this.load_from_inputs(window, cx);
                }
            },
        );
        let sub_cell = cx.subscribe_in(
            &cell_edit_input,
            window,
            |this, _, event: &InputEvent, window, cx| {
                if matches!(event, InputEvent::PressEnter { .. }) {
                    this.apply_cell_edit(window, cx);
                }
            },
        );

        let has_real_paths = profile.left.is_some() || profile.right.is_some();
        let initial_fmt = profile
            .left
            .as_ref()
            .and_then(|u| u.extension())
            .and_then(|e| StructuredFormat::from_extension(&e))
            .unwrap_or(StructuredFormat::Json);

        let mut view = Self {
            tab_id,
            profile,
            rt,
            is_structured,
            last_table_diff: None,
            last_structured_diff: None,
            left_path_input,
            right_path_input,
            cell_edit_input,
            table_session: None,
            table_filter: DiffFilterMode::All,
            filtered_table_rows: Vec::new(),
            cached_table_segments: Arc::from([]),
            selected_cell: None,
            selected_table_visible_ix: None,
            table_scroll: UniformListScrollHandle::new(),
            table_scrollbar_state: DiffScrollbarState::new(),
            parquet_schema_diff: None,
            parquet_schema_expanded: true,
            parquet_truncated: (false, false),
            structured_format: initial_fmt,
            structured_left_raw: String::new(),
            structured_right_raw: String::new(),
            structured_options: StructuredDiffOptions {
                ignore_key_order: true,
                float_tolerance: None,
                ..Default::default()
            },
            structured_view_mode: StructuredViewMode::Tree,
            structured_filter: DiffFilterMode::All,
            filtered_structured_rows: Vec::new(),
            cached_structured_segments: Arc::from([]),
            raw_prepared: false,
            raw_left_lines: Vec::new(),
            raw_right_lines: Vec::new(),
            raw_left_syntax: Vec::new(),
            raw_right_syntax: Vec::new(),
            cached_raw_segments: Arc::from([]),
            structured_scroll: UniformListScrollHandle::new(),
            structured_scrollbar_state: DiffScrollbarState::new(),
            raw_scroll: UniformListScrollHandle::new(),
            raw_scrollbar_state: DiffScrollbarState::new(),
            load_generation: 0,
            table_diff_generation: 0,
            structured_diff_generation: 0,
            raw_highlight_generation: 0,
            is_loading: false,
            is_exporting: false,
            status_error: None,
            _subscriptions: vec![sub_left, sub_right, sub_cell],
        };

        // Skip eager sample CSV/JSON parsing and syntax highlighting when real paths exist.
        // Only initialize the active mode's sample when opened empty (with lazy Raw highlight).
        if has_real_paths {
            view.load_from_inputs(window, cx);
        } else if view.is_structured {
            view.structured_left_raw = SAMPLE_LEFT_JSON.to_string();
            view.structured_right_raw = SAMPLE_RIGHT_JSON.to_string();
            view.recompute_structured_diff_async(cx);
        } else {
            view.init_table_sample();
            view.recompute_table_diff_async(cx);
        }

        // Defer initial status & AI context emission until after shell subscribes to `ViewEvent`.
        cx.spawn(async move |this, cx| {
            let _ = this.update(cx, |view, cx| {
                view.emit_active_status(cx);
            });
        })
        .detach();

        view
    }

    pub fn sync_runtime(&mut self, rt: ViewRuntimeContext, cx: &mut Context<Self>) {
        let locale_changed = self.rt.locale != rt.locale;
        self.rt = rt;
        if locale_changed {
            self.emit_active_status(cx);
        }
        cx.notify();
    }

    /// Update either the Left (`is_right = false`) or Right (`is_right = true`) table/structured
    /// path in place and reload/re-compare when both real sides are ready.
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
            self.load_from_inputs(window, cx);
        } else {
            cx.notify();
        }
    }

    /// Replace both Left and Right table/structured paths in place and reload once.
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
        self.load_from_inputs(window, cx);
    }

    fn init_table_sample(&mut self) {
        let left_wb = TableWorkbook::from_delimited_str(SAMPLE_LEFT_CSV, None, true);
        let right_wb = TableWorkbook::from_delimited_str(SAMPLE_RIGHT_CSV, None, true);
        if let (Ok(l), Ok(r)) = (left_wb, right_wb) {
            let opts = TableCompareOptions {
                key_columns: vec![0],
                float_tolerance: Some(1e-6),
                ..Default::default()
            };
            self.table_session = Some(TableCompareSession::new(l, r, opts));
        }
    }

    fn load_sample(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.load_generation = self.load_generation.wrapping_add(1);
        self.is_loading = false;
        self.status_error = None;
        self.parquet_schema_diff = None;
        self.parquet_truncated = (false, false);
        if self.is_structured {
            self.structured_format = StructuredFormat::Json;
            self.structured_left_raw = SAMPLE_LEFT_JSON.to_string();
            self.structured_right_raw = SAMPLE_RIGHT_JSON.to_string();
            self.left_path_input
                .update(cx, |s, cx| s.set_value("config.prod.json (sample)", window, cx));
            self.right_path_input
                .update(cx, |s, cx| s.set_value("config.staging.json (sample)", window, cx));
            self.recompute_structured_diff_async(cx);
        } else {
            self.init_table_sample();
            self.selected_cell = None;
            self.selected_table_visible_ix = None;
            self.left_path_input
                .update(cx, |s, cx| s.set_value("inventory_q3.csv (sample)", window, cx));
            self.right_path_input
                .update(cx, |s, cx| s.set_value("inventory_q4.csv (sample)", window, cx));
            self.recompute_table_diff_async(cx);
        }
        cx.emit(ViewEvent::Toast {
            is_error: false,
            message: self
                .rt
                .i18n()
                .pick("已加载内置对比示例", "Loaded built-in sample")
                .into(),
        });
        cx.notify();
    }

    fn browse_side(&mut self, is_left: bool, window: &Window, cx: &mut Context<Self>) {
        let i18n = self.rt.i18n();
        let title = if is_left {
            i18n.pick(
                "选择左侧表格 / 大数据 / 结构化文件",
                "Select Left Table / Big Data / Structured File",
            )
        } else {
            i18n.pick(
                "选择右侧表格 / 大数据 / 结构化文件",
                "Select Right Table / Big Data / Structured File",
            )
        };

        pick_file_async(title, TABLE_PICK_FILTERS, window, cx, move |this, path, window, cx| {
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
            let l_val = this.left_path_input.read(cx).value().trim().to_string();
            let r_val = this.right_path_input.read(cx).value().trim().to_string();
            if !l_val.is_empty()
                && !r_val.is_empty()
                && !l_val.ends_with("(sample)")
                && !r_val.ends_with("(sample)")
            {
                this.load_from_inputs(window, cx);
            } else {
                cx.notify();
            }
        });
    }

    fn swap_paths(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let l = self.left_path_input.read(cx).value().to_string();
        let r = self.right_path_input.read(cx).value().to_string();
        self.left_path_input
            .update(cx, |s, cx| s.set_value(r, window, cx));
        self.right_path_input
            .update(cx, |s, cx| s.set_value(l, window, cx));

        if self.is_structured {
            std::mem::swap(&mut self.structured_left_raw, &mut self.structured_right_raw);
            self.recompute_structured_diff_async(cx);
        } else if let Some(sess) = &mut self.table_session {
            std::mem::swap(&mut sess.left, &mut sess.right);
            if let Some(prev) = &self.parquet_schema_diff {
                self.parquet_schema_diff = Some(lc_data::diff_parquet_schemas(
                    &prev.right_summary,
                    &prev.left_summary,
                ));
                self.parquet_truncated = (self.parquet_truncated.1, self.parquet_truncated.0);
            }
            self.selected_cell = None;
            self.selected_table_visible_ix = None;
            self.recompute_table_diff_async(cx);
        }
        cx.notify();
    }

    fn load_from_inputs(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let left_str = self.left_path_input.read(cx).value().trim().to_string();
        let right_str = self.right_path_input.read(cx).value().trim().to_string();

        if left_str.is_empty() && right_str.is_empty() {
            return;
        }
        if left_str.ends_with("(sample)") || right_str.ends_with("(sample)") {
            self.load_sample(window, cx);
            return;
        }

        let left_uri = if left_str.is_empty() {
            None
        } else {
            VfsUri::parse(&left_str).ok()
        };
        let right_uri = if right_str.is_empty() {
            None
        } else {
            VfsUri::parse(&right_str).ok()
        };

        // Auto-switch between Table and Structured if file extensions clearly signal one.
        let ext = left_uri
            .as_ref()
            .and_then(|u| u.extension())
            .or_else(|| right_uri.as_ref().and_then(|u| u.extension()));
        if let Some(ext_s) = ext.as_deref() {
            if let Some(fmt) = StructuredFormat::from_extension(ext_s) {
                self.is_structured = true;
                self.structured_format = fmt;
            } else if matches!(
                ext_s,
                "csv"
                    | "tsv"
                    | "xlsx"
                    | "xls"
                    | "xlsb"
                    | "ods"
                    | "parquet"
                    | "parq"
                    | "ndjson"
                    | "jsonl"
                    | "ldjson"
                    | "sql"
            ) {
                self.is_structured = false;
            }
        }

        self.profile.left = left_uri.clone();
        self.profile.right = right_uri.clone();
        self.status_error = None;
        self.parquet_schema_diff = None;
        self.parquet_truncated = (false, false);

        self.load_generation = self.load_generation.wrapping_add(1);
        self.table_diff_generation = self.table_diff_generation.wrapping_add(1);
        self.structured_diff_generation = self.structured_diff_generation.wrapping_add(1);
        self.raw_highlight_generation = self.raw_highlight_generation.wrapping_add(1);
        let load_gen = self.load_generation;
        self.is_loading = true;
        cx.notify();

        let router = self.rt.vfs_router.clone();
        let is_structured = self.is_structured;

        if is_structured {
            let fmt = self.structured_format;
            let opts = self.structured_options.clone();
            let filter = self.structured_filter;
            let need_raw = self.structured_view_mode == StructuredViewMode::Raw;

            let bg = cx.background_executor().spawn(async move {
                let lt = read_uri_text(&router, left_uri.as_ref())?;
                let rt_text = read_uri_text(&router, right_uri.as_ref())?;
                let res = compare_structured_str(&lt, &rt_text, fmt, &opts)
                    .map_err(|e| e.to_string())?;
                let (filtered, segs) = build_structured_filter_and_segments(&res, filter);
                let raw_bundle = if need_raw {
                    Some(build_raw_syntax_bundle(&res.left_pretty, &res.right_pretty, fmt))
                } else {
                    None
                };
                Ok::<_, String>((lt, rt_text, res, filtered, segs, raw_bundle))
            });

            cx.spawn(async move |this, cx| {
                let outcome = bg.await;
                let _ = this.update(cx, |view, cx| {
                    if view.load_generation != load_gen {
                        return;
                    }
                    view.is_loading = false;
                    match outcome {
                        Ok((lt, rt_text, res, filtered, segs, raw_bundle)) => {
                            view.status_error = None;
                            view.structured_left_raw = lt;
                            view.structured_right_raw = rt_text;
                            view.filtered_structured_rows = filtered;
                            view.cached_structured_segments = segs;
                            if let Some((rl, rr, rls, rrs, rsegs)) = raw_bundle {
                                view.raw_left_lines = rl;
                                view.raw_right_lines = rr;
                                view.raw_left_syntax = rls;
                                view.raw_right_syntax = rrs;
                                view.cached_raw_segments = rsegs;
                                view.raw_prepared = true;
                            } else {
                                view.raw_left_lines.clear();
                                view.raw_right_lines.clear();
                                view.raw_left_syntax.clear();
                                view.raw_right_syntax.clear();
                                view.cached_raw_segments = Arc::from([]);
                                view.raw_prepared = false;
                            }
                            view.last_structured_diff = Some(res);
                            view.emit_active_status(cx);
                            cx.emit(ViewEvent::LogOperation(format!(
                                "Loaded structured diff: {left_str} <-> {right_str}"
                            )));
                        }
                        Err(e) => {
                            view.status_error = Some(e.clone());
                            cx.emit(ViewEvent::Toast {
                                is_error: true,
                                message: e,
                            });
                        }
                    }
                    cx.notify();
                });
            })
            .detach();
        } else {
            let prev_opts = self
                .table_session
                .as_ref()
                .map(|s| s.options.clone())
                .unwrap_or_default();
            let filter = self.table_filter;

            let bg = cx.background_executor().spawn(async move {
                let (l, l_bytes) = load_workbook_uri_with_bytes(&router, left_uri.as_ref())?;
                let (r, r_bytes) = load_workbook_uri_with_bytes(&router, right_uri.as_ref())?;

                let both_parquet =
                    l.format == TableFormat::Parquet && r.format == TableFormat::Parquet;
                let mut parquet_schema: Option<ParquetSchemaDiff> = None;
                let mut parquet_truncated = (false, false);

                if both_parquet {
                    // Footer-only schema diff (ZERO row-group re-decoding or duplicate row diff!).
                    let sdiff_opt = if let (Some(lp), Some(rp)) = (
                        left_uri.as_ref().and_then(|u| u.local_path()),
                        right_uri.as_ref().and_then(|u| u.local_path()),
                    ) {
                        compare_parquet_schemas_only(lp, rp).ok()
                    } else if let (Some(lb), Some(rb)) = (l_bytes.as_deref(), r_bytes.as_deref()) {
                        compare_parquet_schemas_bytes(lb, rb).ok()
                    } else {
                        None
                    };
                    if let Some(sdiff) = sdiff_opt {
                        let l_loaded = l.active_sheet().map_or(0, |s| s.rows.len());
                        let r_loaded = r.active_sheet().map_or(0, |s| s.rows.len());
                        parquet_truncated = (
                            sdiff.left_summary.total_rows.max(0) as usize > l_loaded,
                            sdiff.right_summary.total_rows.max(0) as usize > r_loaded,
                        );
                        parquet_schema = Some(sdiff);
                    }
                }

                let session = TableCompareSession::new(l, r, prev_opts);
                let diff = session.diff().map_err(|e| e.to_string())?;
                let (filtered, segs) = build_table_filter_and_segments(&diff, filter);
                Ok::<_, String>((session, diff, filtered, segs, parquet_schema, parquet_truncated))
            });

            cx.spawn(async move |this, cx| {
                let outcome = bg.await;
                let _ = this.update(cx, |view, cx| {
                    if view.load_generation != load_gen {
                        return;
                    }
                    view.is_loading = false;
                    match outcome {
                        Ok((session, diff, filtered, segs, parquet_schema, parquet_truncated)) => {
                            view.status_error = None;
                            view.parquet_schema_expanded = parquet_schema
                                .as_ref()
                                .is_some_and(|s| !s.is_schema_identical);
                            view.parquet_schema_diff = parquet_schema;
                            view.parquet_truncated = parquet_truncated;
                            view.table_session = Some(session);
                            view.selected_cell = None;
                            view.selected_table_visible_ix = None;
                            view.filtered_table_rows = filtered;
                            view.cached_table_segments = segs;
                            view.last_table_diff = Some(diff);
                            view.emit_active_status(cx);
                            cx.emit(ViewEvent::LogOperation(format!(
                                "Loaded table diff: {left_str} <-> {right_str}"
                            )));
                        }
                        Err(e) => {
                            view.status_error = Some(e.clone());
                            cx.emit(ViewEvent::Toast {
                                is_error: true,
                                message: e,
                            });
                        }
                    }
                    cx.notify();
                });
            })
            .detach();
        }
    }

    fn refilter_table_rows(&mut self) {
        let Some(diff) = &self.last_table_diff else {
            self.filtered_table_rows.clear();
            self.cached_table_segments = Arc::from([]);
            self.selected_table_visible_ix = None;
            return;
        };
        let (filtered, segs) = build_table_filter_and_segments(diff, self.table_filter);
        self.filtered_table_rows = filtered;
        self.cached_table_segments = segs;
        self.selected_table_visible_ix = self.selected_cell.and_then(|sel| {
            self.filtered_table_rows
                .iter()
                .position(|&r| r == sel.aligned_row_idx)
        });
    }

    fn refilter_structured_rows(&mut self) {
        let Some(res) = &self.last_structured_diff else {
            self.filtered_structured_rows.clear();
            self.cached_structured_segments = Arc::from([]);
            return;
        };
        let (filtered, segs) = build_structured_filter_and_segments(res, self.structured_filter);
        self.filtered_structured_rows = filtered;
        self.cached_structured_segments = segs;
    }

    fn recompute_table_diff_async(&mut self, cx: &mut Context<Self>) {
        let Some(sess) = &self.table_session else {
            self.last_table_diff = None;
            self.filtered_table_rows.clear();
            self.cached_table_segments = Arc::from([]);
            self.selected_table_visible_ix = None;
            return;
        };
        let (Some(left_sheet), Some(right_sheet)) =
            (sess.left.active_sheet().cloned(), sess.right.active_sheet().cloned())
        else {
            self.status_error = Some("Active sheet missing".into());
            return;
        };

        self.table_diff_generation = self.table_diff_generation.wrapping_add(1);
        let diff_gen = self.table_diff_generation;
        let load_gen = self.load_generation;
        let options = sess.options.clone();
        let filter = self.table_filter;

        let bg = cx.background_executor().spawn(async move {
            let diff = compare_tables(&left_sheet, &right_sheet, &options);
            let (filtered, segs) = build_table_filter_and_segments(&diff, filter);
            (diff, filtered, segs)
        });

        cx.spawn(async move |this, cx| {
            let (diff, filtered, segs) = bg.await;
            let _ = this.update(cx, |view, cx| {
                if view.table_diff_generation != diff_gen || view.load_generation != load_gen {
                    return;
                }
                view.status_error = None;
                view.filtered_table_rows = filtered;
                view.cached_table_segments = segs;
                view.selected_table_visible_ix = view.selected_cell.and_then(|sel| {
                    view.filtered_table_rows
                        .iter()
                        .position(|&r| r == sel.aligned_row_idx)
                });
                view.last_table_diff = Some(diff);
                if !view.is_structured {
                    view.emit_active_status(cx);
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn recompute_structured_diff_async(&mut self, cx: &mut Context<Self>) {
        self.structured_diff_generation = self.structured_diff_generation.wrapping_add(1);
        self.raw_highlight_generation = self.raw_highlight_generation.wrapping_add(1);
        let diff_gen = self.structured_diff_generation;
        let load_gen = self.load_generation;

        let left_raw = self.structured_left_raw.clone();
        let right_raw = self.structured_right_raw.clone();
        let fmt = self.structured_format;
        let opts = self.structured_options.clone();
        let filter = self.structured_filter;
        let need_raw = self.structured_view_mode == StructuredViewMode::Raw;

        let bg = cx.background_executor().spawn(async move {
            let res = compare_structured_str(&left_raw, &right_raw, fmt, &opts)
                .map_err(|e| e.to_string())?;
            let (filtered, segs) = build_structured_filter_and_segments(&res, filter);
            let raw_bundle = if need_raw {
                Some(build_raw_syntax_bundle(&res.left_pretty, &res.right_pretty, fmt))
            } else {
                None
            };
            Ok::<_, String>((res, filtered, segs, raw_bundle))
        });

        cx.spawn(async move |this, cx| {
            let outcome = bg.await;
            let _ = this.update(cx, |view, cx| {
                if view.structured_diff_generation != diff_gen || view.load_generation != load_gen {
                    return;
                }
                match outcome {
                    Ok((res, filtered, segs, raw_bundle)) => {
                        view.status_error = None;
                        view.filtered_structured_rows = filtered;
                        view.cached_structured_segments = segs;
                        if let Some((rl, rr, rls, rrs, rsegs)) = raw_bundle {
                            view.raw_left_lines = rl;
                            view.raw_right_lines = rr;
                            view.raw_left_syntax = rls;
                            view.raw_right_syntax = rrs;
                            view.cached_raw_segments = rsegs;
                            view.raw_prepared = true;
                        } else {
                            view.raw_left_lines.clear();
                            view.raw_right_lines.clear();
                            view.raw_left_syntax.clear();
                            view.raw_right_syntax.clear();
                            view.cached_raw_segments = Arc::from([]);
                            view.raw_prepared = false;
                        }
                        view.last_structured_diff = Some(res);
                        if view.is_structured {
                            view.emit_active_status(cx);
                        }
                    }
                    Err(err) => {
                        view.status_error = Some(err);
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn prepare_raw_view_async(&mut self, cx: &mut Context<Self>) {
        if self.raw_prepared {
            return;
        }
        let Some(res) = &self.last_structured_diff else {
            return;
        };
        self.raw_highlight_generation = self.raw_highlight_generation.wrapping_add(1);
        let raw_gen = self.raw_highlight_generation;
        let diff_gen = self.structured_diff_generation;
        let load_gen = self.load_generation;
        let left_pretty = res.left_pretty.clone();
        let right_pretty = res.right_pretty.clone();
        let fmt = self.structured_format;

        let bg = cx
            .background_executor()
            .spawn(async move { build_raw_syntax_bundle(&left_pretty, &right_pretty, fmt) });

        cx.spawn(async move |this, cx| {
            let (rl, rr, rls, rrs, rsegs) = bg.await;
            let _ = this.update(cx, |view, cx| {
                if view.raw_highlight_generation != raw_gen
                    || view.structured_diff_generation != diff_gen
                    || view.load_generation != load_gen
                {
                    return;
                }
                view.raw_left_lines = rl;
                view.raw_right_lines = rr;
                view.raw_left_syntax = rls;
                view.raw_right_syntax = rrs;
                view.cached_raw_segments = rsegs;
                view.raw_prepared = true;
                cx.notify();
            });
        })
        .detach();
    }

    fn emit_active_status(&self, cx: &mut Context<Self>) {
        let i18n = self.rt.i18n();
        if self.is_structured {
            if let Some(res) = &self.last_structured_diff {
                let s = &res.stats;
                let diffs = s.added_nodes + s.removed_nodes + s.modified_nodes + s.type_changed_nodes;
                let summary = if i18n.locale() == lc_core::Locale::ZhCn {
                    format!(
                        "{:?} · {} 节点 · 右增 +{} · 左独 -{} · 修改 ~{} · 类型变更 {} · 忽略键序 {}",
                        res.format,
                        s.total_nodes,
                        s.added_nodes,
                        s.removed_nodes,
                        s.modified_nodes,
                        s.type_changed_nodes,
                        s.ignored_key_order_diffs
                    )
                } else {
                    format!(
                        "{:?} · {} nodes · R+{} · L-{} · ~{} · {} type changes · {} key-order ignored",
                        res.format,
                        s.total_nodes,
                        s.added_nodes,
                        s.removed_nodes,
                        s.modified_nodes,
                        s.type_changed_nodes,
                        s.ignored_key_order_diffs
                    )
                };
                cx.emit(ViewEvent::UpdateStatus {
                    tab_id: self.tab_id,
                    badge: (diffs > 0).then(|| diffs.to_string()),
                    summary,
                    encoding_eol: Some(format!("{:?}", res.format)),
                    dirty: false,
                });

                // Feed local AI diff snippet (never auto-transmitted)
                let mut ai_lines = Vec::new();
                for r in res
                    .flat_rows
                    .iter()
                    .filter(|r| !r.path.is_empty() && r.status != StructuredNodeStatus::Equal)
                    .take(30)
                {
                    ai_lines.push(format!(
                        "{:?} {}: {} -> {}",
                        r.status,
                        r.path,
                        r.left_preview.as_deref().unwrap_or("-"),
                        r.right_preview.as_deref().unwrap_or("-")
                    ));
                }
                cx.emit(ViewEvent::UpdateAiContext {
                    label: format!("Structured ({:?})", res.format),
                    diff_text: ai_lines.join("\n"),
                });
            }
        } else if let Some(diff) = &self.last_table_diff {
            let s = &diff.stats;
            let diff_rows = s.changed_rows + s.left_only_rows + s.right_only_rows;
            let dirty = self
                .table_session
                .as_ref()
                .is_some_and(|t| t.is_dirty(TableSide::Left) || t.is_dirty(TableSide::Right));
            let pk_label = self
                .table_session
                .as_ref()
                .filter(|t| !t.options.key_columns.is_empty())
                .map(|t| format!("PK({:?})", t.options.key_columns))
                .unwrap_or_else(|| "LCS".into());

            let summary = if i18n.locale() == lc_core::Locale::ZhCn {
                format!(
                    "表格 · {} 行 · 相同 {} · 变更 {} · 仅左 {} · 仅右 {} · {}",
                    s.total_rows,
                    s.equal_rows,
                    s.changed_rows,
                    s.left_only_rows,
                    s.right_only_rows,
                    pk_label
                )
            } else {
                format!(
                    "Table · {} rows · {} equal · {} changed · {} L-only · {} R-only · {}",
                    s.total_rows,
                    s.equal_rows,
                    s.changed_rows,
                    s.left_only_rows,
                    s.right_only_rows,
                    pk_label
                )
            };
            cx.emit(ViewEvent::UpdateStatus {
                tab_id: self.tab_id,
                badge: (diff_rows > 0).then(|| diff_rows.to_string()),
                summary,
                encoding_eol: Some(pk_label),
                dirty,
            });

            let mut ai_lines = Vec::new();
            for row in diff
                .rows
                .iter()
                .filter(|r| r.status != RowDiffStatus::Equal)
                .take(25)
            {
                let key = row.row_key.as_deref().unwrap_or("-");
                let changes: Vec<String> = row
                    .cells
                    .iter()
                    .filter(|c| c.status != CellDiffStatus::Equal)
                    .map(|c| {
                        format!(
                            "col{}: {} -> {}",
                            c.column_index,
                            c.left.as_deref().unwrap_or(""),
                            c.right.as_deref().unwrap_or("")
                        )
                    })
                    .collect();
                ai_lines.push(format!("{:?} [{}]: {}", row.status, key, changes.join(", ")));
            }
            cx.emit(ViewEvent::UpdateAiContext {
                label: "Table Compare".into(),
                diff_text: ai_lines.join("\n"),
            });
        }
    }

    fn toggle_key_column(&mut self, col_idx: usize, cx: &mut Context<Self>) {
        if let Some(sess) = &mut self.table_session {
            if let Some(pos) = sess.options.key_columns.iter().position(|&c| c == col_idx) {
                sess.options.key_columns.remove(pos);
            } else {
                sess.options.key_columns.push(col_idx);
            }
        }
        self.recompute_table_diff_async(cx);
        cx.notify();
    }

    fn toggle_hide_column(&mut self, col_idx: usize, cx: &mut Context<Self>) {
        if let Some(sess) = &mut self.table_session {
            if let Some(pos) = sess.options.hidden_columns.iter().position(|&c| c == col_idx) {
                sess.options.hidden_columns.remove(pos);
            } else {
                sess.options.hidden_columns.push(col_idx);
            }
        }
        self.recompute_table_diff_async(cx);
        cx.notify();
    }

    fn show_all_columns(&mut self, cx: &mut Context<Self>) {
        if let Some(sess) = &mut self.table_session {
            sess.options.hidden_columns.clear();
        }
        self.recompute_table_diff_async(cx);
        cx.notify();
    }

    fn select_table_cell(
        &mut self,
        aligned_row_idx: usize,
        col_index: usize,
        side: TableSide,
        visible_idx_hint: Option<usize>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.selected_cell = Some(SelectedTableCell {
            aligned_row_idx,
            col_index,
            side,
        });
        self.selected_table_visible_ix = visible_idx_hint.or_else(|| {
            self.filtered_table_rows
                .iter()
                .position(|&r| r == aligned_row_idx)
        });
        let value = self
            .last_table_diff
            .as_ref()
            .and_then(|d| d.rows.get(aligned_row_idx))
            .and_then(|r| r.cells.iter().find(|c| c.column_index == col_index))
            .and_then(|c| match side {
                TableSide::Left => c.left.clone(),
                TableSide::Right => c.right.clone(),
            })
            .unwrap_or_default();

        self.cell_edit_input
            .update(cx, |s, cx| s.set_value(value, window, cx));
        cx.notify();
    }

    fn apply_cell_edit(&mut self, _window: &mut Window, cx: &mut Context<Self>) {
        let Some(sel) = self.selected_cell else {
            return;
        };
        let new_val = self.cell_edit_input.read(cx).value().to_string();
        let row_idx_opt = self
            .last_table_diff
            .as_ref()
            .and_then(|d| d.rows.get(sel.aligned_row_idx))
            .and_then(|r| match sel.side {
                TableSide::Left => r.left_row_index,
                TableSide::Right => r.right_row_index,
            });

        let Some(sheet_row) = row_idx_opt else {
            cx.emit(ViewEvent::Toast {
                is_error: true,
                message: self
                    .rt
                    .i18n()
                    .pick(
                        "该侧此行不存在，请先整行拷贝后再编辑",
                        "Row does not exist on this side; copy row first",
                    )
                    .into(),
            });
            return;
        };

        if let Some(sess) = &mut self.table_session {
            if let Err(e) = sess.edit_cell(sel.side, sheet_row, sel.col_index, new_val.clone()) {
                cx.emit(ViewEvent::Toast {
                    is_error: true,
                    message: e.to_string(),
                });
                return;
            }
            cx.emit(ViewEvent::LogOperation(format!(
                "Table cell edit ({:?} r{} c{}) = \"{}\"",
                sel.side, sheet_row, sel.col_index, new_val
            )));
        }
        self.recompute_table_diff_async(cx);
        cx.notify();
    }

    fn copy_selected_cell(&mut self, from: TableSide, cx: &mut Context<Self>) {
        let Some(sel) = self.selected_cell else {
            return;
        };
        let Some(aligned) = self
            .last_table_diff
            .as_ref()
            .and_then(|d| d.rows.get(sel.aligned_row_idx))
            .cloned()
        else {
            return;
        };
        if let Some(sess) = &mut self.table_session {
            match sess.copy_cell(from, &aligned, sel.col_index) {
                Ok(()) => {
                    cx.emit(ViewEvent::LogOperation(format!(
                        "Copied cell col {} {:?} -> {:?}",
                        sel.col_index,
                        from,
                        from.opposite()
                    )));
                    self.recompute_table_diff_async(cx);
                }
                Err(e) => {
                    cx.emit(ViewEvent::Toast {
                        is_error: true,
                        message: e.to_string(),
                    });
                }
            }
        }
        cx.notify();
    }

    fn copy_aligned_row(&mut self, aligned_row_idx: usize, from: TableSide, cx: &mut Context<Self>) {
        let Some(aligned) = self
            .last_table_diff
            .as_ref()
            .and_then(|d| d.rows.get(aligned_row_idx))
            .cloned()
        else {
            return;
        };
        if let Some(sess) = &mut self.table_session {
            match sess.copy_row(from, &aligned) {
                Ok(()) => {
                    cx.emit(ViewEvent::LogOperation(format!(
                        "Copied row {:?} {:?} -> {:?}",
                        aligned.row_key.as_deref().unwrap_or("#"),
                        from,
                        from.opposite()
                    )));
                    self.recompute_table_diff_async(cx);
                }
                Err(e) => {
                    cx.emit(ViewEvent::Toast {
                        is_error: true,
                        message: e.to_string(),
                    });
                }
            }
        }
        cx.notify();
    }

    fn export_csv_side(&mut self, side: TableSide, cx: &mut Context<Self>) {
        if self.is_exporting {
            return;
        }
        let Some(sess) = &self.table_session else {
            return;
        };
        let (target_path, sheet_opt): (PathBuf, Option<lc_data::TableSheet>) = match side {
            TableSide::Left => (
                sess.left
                    .source_path
                    .as_ref()
                    .map(|p| p.with_extension("exported.csv"))
                    .unwrap_or_else(|| std::env::temp_dir().join("lovelycompare_left_export.csv")),
                sess.left.active_sheet().cloned(),
            ),
            TableSide::Right => (
                sess.right
                    .source_path
                    .as_ref()
                    .map(|p| p.with_extension("exported.csv"))
                    .unwrap_or_else(|| std::env::temp_dir().join("lovelycompare_right_export.csv")),
                sess.right.active_sheet().cloned(),
            ),
        };
        let Some(sheet) = sheet_opt else {
            cx.emit(ViewEvent::Toast {
                is_error: true,
                message: "Active sheet missing".into(),
            });
            return;
        };

        self.is_exporting = true;
        cx.notify();

        let path_clone = target_path.clone();
        let bg = cx.background_executor().spawn(async move {
            let content = export_sheet_delimited(&sheet, b',').map_err(|e| e.to_string())?;
            std::fs::write(&path_clone, content)
                .map_err(|e| format!("{}: {e}", path_clone.display()))
        });

        cx.spawn(async move |this, cx| {
            let outcome = bg.await;
            let _ = this.update(cx, |view, cx| {
                view.is_exporting = false;
                match outcome {
                    Ok(()) => {
                        let msg = format!("Exported CSV: {}", target_path.display());
                        cx.emit(ViewEvent::LogOperation(msg.clone()));
                        cx.emit(ViewEvent::Toast {
                            is_error: false,
                            message: msg,
                        });
                        view.emit_active_status(cx);
                    }
                    Err(e) => {
                        cx.emit(ViewEvent::Toast {
                            is_error: true,
                            message: e,
                        });
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn render_path_bar(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let c = self.rt.colors;
        let i18n = self.rt.i18n();

        h_flex()
            .h(px(40.))
            .w_full()
            .px(px(8.))
            .gap(px(6.))
            .items_center()
            .bg(c.surface_panel)
            .child(status_dot(c.del_gutter))
            .child(div().flex_1().min_w_0().child(Input::new(&self.left_path_input).small()))
            .child(
                Button::new("tbl-browse-left")
                    .ghost()
                    .lc_icon()
                    .icon(IconName::FolderOpen)
                    .tooltip(i18n.pick(
                        "浏览左侧表格/大数据/结构化文件...",
                        "Browse left table / big data / structured file...",
                    ))
                    .on_click(cx.listener(|this, _, window, cx| this.browse_side(true, window, cx))),
            )
            .child(
                Button::new("tbl-swap")
                    .ghost()
                    .lc_icon()
                    .icon(IconName::ArrowLeftRight)
                    .tooltip(i18n.pick("交换左右路径", "Swap left and right"))
                    .on_click(cx.listener(|this, _, window, cx| this.swap_paths(window, cx))),
            )
            .child(status_dot(c.add_gutter))
            .child(div().flex_1().min_w_0().child(Input::new(&self.right_path_input).small()))
            .child(
                Button::new("tbl-browse-right")
                    .ghost()
                    .lc_icon()
                    .icon(IconName::FolderOpen)
                    .tooltip(i18n.pick(
                        "浏览右侧表格/大数据/结构化文件...",
                        "Browse right table / big data / structured file...",
                    ))
                    .on_click(cx.listener(|this, _, window, cx| this.browse_side(false, window, cx))),
            )
            .child(
                Button::new("tbl-load")
                    .primary()
                    .lc_action()
                    .icon(IconName::RefreshCw)
                    .label(i18n.pick("加载", "Load"))
                    .on_click(cx.listener(|this, _, window, cx| this.load_from_inputs(window, cx))),
            )
            .child(
                Button::new("tbl-sample")
                    .ghost()
                    .lc_toolbar()
                    .label(i18n.pick("示例", "Sample"))
                    .on_click(cx.listener(|this, _, window, cx| this.load_sample(window, cx))),
            )
    }

    fn render_toolbar(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let c = self.rt.colors;
        let i18n = self.rt.i18n();

        let mut bar = h_flex()
            .min_h(px(42.))
            .w_full()
            .px(px(8.))
            .py(px(6.))
            .gap(px(6.))
            .items_center()
            .flex_wrap()
            .bg(c.surface_toolbar)
            // Mode Switch: Table vs Structured
            .child(
                h_flex()
                    .p(px(2.))
                    .gap(px(2.))
                    .rounded(px(6.))
                    .bg(c.surface_panel)
                    .border_1()
                    .border_color(c.border_default)
                    .child(
                        mode_pill(
                            "mode-table",
                            IconName::Table,
                            i18n.pick(
                                "表格 / 大数据 (CSV/Excel/Parquet/SQL)",
                                "Table / Big Data (CSV/Excel/Parquet/SQL)",
                            ),
                            !self.is_structured,
                            &c,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            if this.is_structured {
                                this.is_structured = false;
                                if this.table_session.is_none() {
                                    this.init_table_sample();
                                }
                                if this.last_table_diff.is_none() {
                                    this.recompute_table_diff_async(cx);
                                } else {
                                    this.emit_active_status(cx);
                                }
                                cx.notify();
                            }
                        })),
                    )
                    .child(
                        mode_pill(
                            "mode-structured",
                            IconName::Braces,
                            i18n.pick("结构化 (JSON/YAML/TOML/XML)", "Structured (JSON/YAML/TOML/XML)"),
                            self.is_structured,
                            &c,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            if !this.is_structured {
                                this.is_structured = true;
                                if this.structured_left_raw.is_empty()
                                    && this.structured_right_raw.is_empty()
                                {
                                    this.structured_left_raw = SAMPLE_LEFT_JSON.to_string();
                                    this.structured_right_raw = SAMPLE_RIGHT_JSON.to_string();
                                }
                                if this.last_structured_diff.is_none() {
                                    this.recompute_structured_diff_async(cx);
                                } else {
                                    this.emit_active_status(cx);
                                }
                                cx.notify();
                            }
                        })),
                    ),
            )
            .child(div().w(px(1.)).h(px(18.)).bg(c.border_default));

        if !self.is_structured {
            let (tol, ign_case, ign_ws, sort_before, can_undo, can_redo, hidden_count) = self
                .table_session
                .as_ref()
                .map(|s| {
                    (
                        s.options.float_tolerance,
                        s.options.ignore_case,
                        s.options.ignore_whitespace,
                        s.options.sort_before_compare,
                        s.can_undo(),
                        s.can_redo(),
                        s.options.hidden_columns.len(),
                    )
                })
                .unwrap_or((None, false, false, false, false, false, 0));

            let tol_label = match tol {
                None => i18n.pick("容差: 精确", "Tol: Exact"),
                Some(v) if (v - 1e-6).abs() < 1e-12 => "Tol: 1e-6",
                Some(v) if (v - 1e-3).abs() < 1e-12 => "Tol: 1e-3",
                Some(_) => "Tol: 0.01",
            };

            bar = bar
                .child(
                    Button::new("tbl-filter-all")
                        .lc_chip()
                        .when(self.table_filter == DiffFilterMode::All, |b| b.secondary())
                        .when(self.table_filter != DiffFilterMode::All, |b| b.ghost())
                        .label(i18n.pick("全部", "All"))
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.table_filter = DiffFilterMode::All;
                            this.refilter_table_rows();
                            cx.notify();
                        })),
                )
                .child(
                    Button::new("tbl-filter-diff")
                        .lc_chip()
                        .when(self.table_filter == DiffFilterMode::DiffsOnly, |b| b.secondary())
                        .when(self.table_filter != DiffFilterMode::DiffsOnly, |b| b.ghost())
                        .label(i18n.pick("仅差异", "Diffs"))
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.table_filter = DiffFilterMode::DiffsOnly;
                            this.refilter_table_rows();
                            cx.notify();
                        })),
                )
                .child(
                    Button::new("tbl-filter-same")
                        .lc_chip()
                        .when(self.table_filter == DiffFilterMode::SameOnly, |b| b.secondary())
                        .when(self.table_filter != DiffFilterMode::SameOnly, |b| b.ghost())
                        .label(i18n.pick("仅相同", "Same"))
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.table_filter = DiffFilterMode::SameOnly;
                            this.refilter_table_rows();
                            cx.notify();
                        })),
                )
                .child(
                    Button::new("tbl-tol-cycle")
                        .lc_chip()
                        .when(tol.is_some(), |b| b.secondary())
                        .when(tol.is_none(), |b| b.ghost())
                        .icon(IconName::SlidersHorizontal)
                        .label(tol_label)
                        .tooltip(i18n.pick(
                            "点击循环切换浮点容差：精确 / 1e-6 / 1e-3 / 0.01",
                            "Cycle float tolerance: Exact / 1e-6 / 1e-3 / 0.01",
                        ))
                        .on_click(cx.listener(|this, _, _, cx| {
                            if let Some(s) = &mut this.table_session {
                                s.options.float_tolerance = match s.options.float_tolerance {
                                    None => Some(1e-6),
                                    Some(v) if (v - 1e-6).abs() < 1e-12 => Some(1e-3),
                                    Some(v) if (v - 1e-3).abs() < 1e-12 => Some(0.01),
                                    Some(_) => None,
                                };
                            }
                            this.recompute_table_diff_async(cx);
                            cx.notify();
                        })),
                )
                .child(
                    Button::new("tbl-ignore-case")
                        .lc_chip()
                        .when(ign_case, |b| b.secondary())
                        .when(!ign_case, |b| b.ghost())
                        .label("Aa")
                        .tooltip(i18n.pick("忽略大小写", "Ignore Case"))
                        .on_click(cx.listener(|this, _, _, cx| {
                            if let Some(s) = &mut this.table_session {
                                s.options.ignore_case = !s.options.ignore_case;
                            }
                            this.recompute_table_diff_async(cx);
                            cx.notify();
                        })),
                )
                .child(
                    Button::new("tbl-ignore-ws")
                        .lc_chip()
                        .when(ign_ws, |b| b.secondary())
                        .when(!ign_ws, |b| b.ghost())
                        .label(i18n.pick("忽略空白", "Trim WS"))
                        .on_click(cx.listener(|this, _, _, cx| {
                            if let Some(s) = &mut this.table_session {
                                s.options.ignore_whitespace = !s.options.ignore_whitespace;
                            }
                            this.recompute_table_diff_async(cx);
                            cx.notify();
                        })),
                )
                .child(
                    Button::new("tbl-sort-before")
                        .lc_chip()
                        .when(sort_before, |b| b.secondary())
                        .when(!sort_before, |b| b.ghost())
                        .icon(IconName::ArrowDownAZ)
                        .label(i18n.pick("排序对比", "Sort"))
                        .on_click(cx.listener(|this, _, _, cx| {
                            if let Some(s) = &mut this.table_session {
                                s.options.sort_before_compare = !s.options.sort_before_compare;
                            }
                            this.recompute_table_diff_async(cx);
                            cx.notify();
                        })),
                )
                .when(hidden_count > 0, |row| {
                    row.child(
                        Button::new("tbl-unhide-cols")
                            .lc_chip()
                            .ghost()
                            .icon(IconName::Eye)
                            .label(format!(
                                "{} ({hidden_count})",
                                i18n.pick("显示隐藏列", "Unhide Cols")
                            ))
                            .on_click(cx.listener(|this, _, _, cx| this.show_all_columns(cx))),
                    )
                })
                .child(div().flex_1())
                .child(
                    Button::new("tbl-undo")
                        .lc_icon()
                        .ghost()
                        .icon(IconName::Undo2)
                        .disabled(!can_undo)
                        .tooltip(i18n.pick("撤销", "Undo"))
                        .on_click(cx.listener(|this, _, _, cx| {
                            if let Some(s) = &mut this.table_session
                                && s.undo()
                            {
                                this.recompute_table_diff_async(cx);
                                cx.notify();
                            }
                        })),
                )
                .child(
                    Button::new("tbl-redo")
                        .lc_icon()
                        .ghost()
                        .icon(IconName::Redo2)
                        .disabled(!can_redo)
                        .tooltip(i18n.pick("重做", "Redo"))
                        .on_click(cx.listener(|this, _, _, cx| {
                            if let Some(s) = &mut this.table_session
                                && s.redo()
                            {
                                this.recompute_table_diff_async(cx);
                                cx.notify();
                            }
                        })),
                )
                .child(
                    Button::new("tbl-export-csv")
                        .lc_toolbar()
                        .secondary()
                        .disabled(self.is_exporting || self.is_loading)
                        .icon(IconName::Download)
                        .label(if self.is_exporting {
                            i18n.pick("导出中...", "Exporting...")
                        } else {
                            i18n.pick("导出 CSV", "Export CSV")
                        })
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.export_csv_side(TableSide::Right, cx);
                        })),
                );
        } else {
            let (ignored_order, type_changes) = self
                .last_structured_diff
                .as_ref()
                .map(|r| (r.stats.ignored_key_order_diffs, r.stats.type_changed_nodes))
                .unwrap_or((0, 0));

            bar = bar
                // Tree <-> Raw toggle
                .child(
                    Button::new("str-view-tree")
                        .lc_chip()
                        .when(self.structured_view_mode == StructuredViewMode::Tree, |b| {
                            b.secondary()
                        })
                        .when(self.structured_view_mode != StructuredViewMode::Tree, |b| {
                            b.ghost()
                        })
                        .icon(IconName::ListTree)
                        .label(i18n.pick("结构树", "Tree"))
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.structured_view_mode = StructuredViewMode::Tree;
                            cx.notify();
                        })),
                )
                .child(
                    Button::new("str-view-raw")
                        .lc_chip()
                        .when(self.structured_view_mode == StructuredViewMode::Raw, |b| {
                            b.secondary()
                        })
                        .when(self.structured_view_mode != StructuredViewMode::Raw, |b| {
                            b.ghost()
                        })
                        .icon(IconName::Code)
                        .label(i18n.pick("原始文本", "Raw"))
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.structured_view_mode = StructuredViewMode::Raw;
                            this.prepare_raw_view_async(cx);
                            cx.notify();
                        })),
                )
                .child(div().w(px(1.)).h(px(18.)).bg(c.border_default))
                .child(
                    Button::new("str-filter-all")
                        .lc_chip()
                        .when(self.structured_filter == DiffFilterMode::All, |b| b.secondary())
                        .when(self.structured_filter != DiffFilterMode::All, |b| b.ghost())
                        .label(i18n.pick("全部", "All"))
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.structured_filter = DiffFilterMode::All;
                            this.refilter_structured_rows();
                            cx.notify();
                        })),
                )
                .child(
                    Button::new("str-filter-diff")
                        .lc_chip()
                        .when(self.structured_filter == DiffFilterMode::DiffsOnly, |b| {
                            b.secondary()
                        })
                        .when(self.structured_filter != DiffFilterMode::DiffsOnly, |b| b.ghost())
                        .label(i18n.pick("仅差异", "Diffs"))
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.structured_filter = DiffFilterMode::DiffsOnly;
                            this.refilter_structured_rows();
                            cx.notify();
                        })),
                )
                .child(
                    Button::new("str-filter-same")
                        .lc_chip()
                        .when(self.structured_filter == DiffFilterMode::SameOnly, |b| {
                            b.secondary()
                        })
                        .when(self.structured_filter != DiffFilterMode::SameOnly, |b| b.ghost())
                        .label(i18n.pick("仅相同", "Same"))
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.structured_filter = DiffFilterMode::SameOnly;
                            this.refilter_structured_rows();
                            cx.notify();
                        })),
                )
                .child(
                    Button::new("str-ignore-order")
                        .lc_chip()
                        .when(self.structured_options.ignore_key_order, |b| b.secondary())
                        .when(!self.structured_options.ignore_key_order, |b| b.ghost())
                        .label(i18n.pick("忽略键序", "Ignore Key Order"))
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.structured_options.ignore_key_order =
                                !this.structured_options.ignore_key_order;
                            this.recompute_structured_diff_async(cx);
                            cx.notify();
                        })),
                )
                .child(
                    Button::new("str-float-tol")
                        .lc_chip()
                        .when(self.structured_options.float_tolerance.is_some(), |b| {
                            b.secondary()
                        })
                        .when(self.structured_options.float_tolerance.is_none(), |b| b.ghost())
                        .label(if self.structured_options.float_tolerance.is_some() {
                            "Tol: 1e-6"
                        } else {
                            i18n.pick("容差: 精确", "Tol: Exact")
                        })
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.structured_options.float_tolerance =
                                if this.structured_options.float_tolerance.is_some() {
                                    None
                                } else {
                                    Some(1e-6)
                                };
                            this.recompute_structured_diff_async(cx);
                            cx.notify();
                        })),
                )
                .child(div().flex_1())
                .when(ignored_order > 0, |row| {
                    row.child(
                        div()
                            .h(px(BTN_CHIP_H))
                            .px(px(9.))
                            .flex()
                            .items_center()
                            .rounded(px(5.))
                            .bg(c.surface_panel)
                            .border_1()
                            .border_color(c.border_default)
                            .text_xs()
                            .whitespace_nowrap()
                            .text_color(c.text_secondary)
                            .child(if i18n.locale() == lc_core::Locale::ZhCn {
                                format!("已忽略 {ignored_order} 处仅键序变化")
                            } else {
                                format!("Ignored {ignored_order} key-order-only")
                            }),
                    )
                })
                .when(type_changes > 0, |row| {
                    row.child(
                        h_flex()
                            .h(px(BTN_CHIP_H))
                            .px(px(9.))
                            .gap(px(5.))
                            .items_center()
                            .rounded(px(5.))
                            .bg(c.conflict_bg)
                            .border_1()
                            .border_color(c.conflict_border)
                            .child(icon_14(IconName::TriangleAlert, c.conflict_fg))
                            .child(
                                div()
                                    .text_xs()
                                    .font_weight(FontWeight::MEDIUM)
                                    .whitespace_nowrap()
                                    .text_color(c.conflict_fg)
                                    .child(if i18n.locale() == lc_core::Locale::ZhCn {
                                        format!("类型变更: {type_changes}")
                                    } else {
                                        format!("Type Changes: {type_changes}")
                                    }),
                            ),
                    )
                });
        }

        bar
    }

    fn render_sheet_strip(&self, cx: &mut Context<Self>) -> Option<AnyElement> {
        let sess = self.table_session.as_ref()?;
        let left_sheets = sess.left.sheet_names();
        let right_sheets = sess.right.sheet_names();
        if left_sheets.len() <= 1 && right_sheets.len() <= 1 {
            return None;
        }

        let c = self.rt.colors;
        let i18n = self.rt.i18n();
        let l_active = sess.left.active_sheet_index();
        let r_active = sess.right.active_sheet_index();

        Some(
            v_flex()
                .w_full()
                .child(
                    h_flex()
                        .h(px(36.))
                        .w_full()
                        .px(px(10.))
                        .gap(px(8.))
                        .items_center()
                        .bg(c.surface_panel)
                        .child(
                            div()
                                .text_xs()
                                .text_color(c.text_muted)
                                .child(i18n.pick("左侧工作表:", "Left Sheet:")),
                        )
                        .children(left_sheets.into_iter().enumerate().map(|(ix, name)| {
                            let active = ix == l_active;
                            Button::new(("left-sheet", ix))
                                .lc_chip()
                                .when(active, |b| b.secondary())
                                .when(!active, |b| b.ghost())
                                .label(name)
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    if let Some(s) = &mut this.table_session {
                                        let _ = s.set_active_sheet(TableSide::Left, ix);
                                    }
                                    this.selected_cell = None;
                                    this.selected_table_visible_ix = None;
                                    this.recompute_table_diff_async(cx);
                                    cx.notify();
                                }))
                        }))
                        .child(div().w(px(1.)).h(px(16.)).bg(c.border_default))
                        .child(
                            div()
                                .text_xs()
                                .text_color(c.text_muted)
                                .child(i18n.pick("右侧工作表:", "Right Sheet:")),
                        )
                        .children(right_sheets.into_iter().enumerate().map(|(ix, name)| {
                            let active = ix == r_active;
                            Button::new(("right-sheet", ix))
                                .lc_chip()
                                .when(active, |b| b.secondary())
                                .when(!active, |b| b.ghost())
                                .label(name)
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    if let Some(s) = &mut this.table_session {
                                        let _ = s.set_active_sheet(TableSide::Right, ix);
                                    }
                                    this.selected_cell = None;
                                    this.selected_table_visible_ix = None;
                                    this.recompute_table_diff_async(cx);
                                    cx.notify();
                                }))
                        })),
                )
                .child(hairline_h(&c))
                .into_any_element(),
        )
    }

    fn render_table_mode(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let c = self.rt.colors;
        let i18n = self.rt.i18n();

        let (visible_cols, headers, key_cols, stats) = match (&self.last_table_diff, &self.table_session)
        {
            (Some(diff), Some(sess)) => (
                diff.visible_column_indices.clone(),
                diff.headers.clone(),
                sess.options.key_columns.clone(),
                diff.stats.clone(),
            ),
            _ => (Vec::new(), Vec::new(), Vec::new(), Default::default()),
        };

        let row_count = self.filtered_table_rows.len();

        // Selected cell info for inline edit bar
        let sel_desc = self
            .selected_cell
            .map(|sel| {
                let col_name = self
                    .last_table_diff
                    .as_ref()
                    .and_then(|d| {
                        d.visible_column_indices
                            .iter()
                            .position(|&ci| ci == sel.col_index)
                            .and_then(|pos| d.headers.get(pos))
                            .cloned()
                    })
                    .unwrap_or_else(|| format!("Col {}", sel.col_index + 1));
                let row_tag = self
                    .last_table_diff
                    .as_ref()
                    .and_then(|d| d.rows.get(sel.aligned_row_idx))
                    .and_then(|r| r.row_key.clone())
                    .unwrap_or_else(|| format!("#{}", sel.aligned_row_idx + 1));
                let side_lbl = match sel.side {
                    TableSide::Left => i18n.pick("左", "L"),
                    TableSide::Right => i18n.pick("右", "R"),
                };
                format!("[{side_lbl}] {row_tag} · {col_name}")
            })
            .unwrap_or_else(|| {
                i18n.pick("点击任意单元格进行内联编辑", "Click any cell to edit inline")
                    .to_string()
            });

        let selected_side = self.selected_cell.map(|s| s.side).unwrap_or(TableSide::Right);

        v_flex()
            .flex_1()
            .w_full()
            .overflow_hidden()
            .children(self.render_sheet_strip(cx))
            // Column header strip with PK toggles & Hide buttons
            .child(
                h_flex()
                    .h(px(32.))
                    .w_full()
                    .bg(c.surface_panel)
                    .items_center()
                    .child(
                        div()
                            .w(px(154.))
                            .flex_shrink_0()
                            .px(px(8.))
                            .text_xs()
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(c.text_secondary)
                            .child(i18n.pick("行 / 状态 / 拷贝", "Row / Status / Copy")),
                    )
                    .child(hairline_v(&c))
                    .children(visible_cols.iter().copied().zip(headers.iter()).map(
                        |(col_idx, hdr)| {
                            let is_pk = key_cols.contains(&col_idx);
                            h_flex()
                                .flex_1()
                                .min_w(px(110.))
                                .h_full()
                                .px(px(8.))
                                .gap(px(4.))
                                .items_center()
                                .justify_between()
                                .border_r_1()
                                .border_color(c.border_subtle)
                                .child(
                                    div()
                                        .text_xs()
                                        .font_weight(FontWeight::MEDIUM)
                                        .text_color(c.text_primary)
                                        .truncate()
                                        .child(hdr.clone()),
                                )
                                .child(
                                    h_flex()
                                        .gap(px(2.))
                                        .items_center()
                                        .child(
                                            div()
                                                .id(("pk-col", col_idx))
                                                .px(px(4.))
                                                .py(px(1.))
                                                .rounded(px(3.))
                                                .cursor_pointer()
                                                .bg(if is_pk {
                                                    c.accent_subtle
                                                } else {
                                                    c.surface_toolbar
                                                })
                                                .border_1()
                                                .border_color(if is_pk {
                                                    c.accent
                                                } else {
                                                    c.border_default
                                                })
                                                .text_xs()
                                                .text_color(if is_pk {
                                                    c.accent
                                                } else {
                                                    c.text_muted
                                                })
                                                .child("PK")
                                                .on_click(cx.listener(move |this, _, _, cx| {
                                                    this.toggle_key_column(col_idx, cx);
                                                })),
                                        )
                                        .child(
                                            div()
                                                .id(("hide-col", col_idx))
                                                .px(px(3.))
                                                .py(px(1.))
                                                .rounded(px(3.))
                                                .cursor_pointer()
                                                .hover(|s| s.bg(c.surface_hover))
                                                .text_xs()
                                                .text_color(c.text_muted)
                                                .child("×")
                                                .on_click(cx.listener(move |this, _, _, cx| {
                                                    this.toggle_hide_column(col_idx, cx);
                                                })),
                                        ),
                                )
                        },
                    ))
                    .child(diff_scrollbar_header_cap(&c)),
            )
            .child(hairline_h(&c))
            // Virtualized rows via uniform_list + wide diff-overview scrollbar
            .child({
                let cursor_ratio = self.selected_table_visible_ix.and_then(|pos| {
                    (row_count > 0)
                        .then(|| ((pos as f32 + 0.5) / row_count as f32).clamp(0.0, 1.0))
                });
                h_flex()
                    .flex_1()
                    .w_full()
                    .min_h_0()
                    .overflow_hidden()
                    .child(
                        div().flex_1().min_w_0().h_full().overflow_hidden().child(
                            uniform_list(
                                "lc-table-grid",
                                row_count,
                                cx.processor(|this, range: Range<usize>, _window, cx| {
                                    this.render_table_rows_range(range, cx)
                                }),
                            )
                            .track_scroll(&self.table_scroll)
                            .size_full(),
                        ),
                    )
                    .child(render_diff_scrollbar(
                        "table-diff-scrollbar",
                        &self.table_scroll,
                        &self.table_scrollbar_state,
                        row_count,
                        28.0,
                        Arc::clone(&self.cached_table_segments),
                        cursor_ratio,
                        &c,
                        cx,
                    ))
            })
            .child(hairline_h(&c))
            // Inline Cell Edit Bar + Stats
            .child(
                h_flex()
                    .h(px(40.))
                    .w_full()
                    .px(px(8.))
                    .gap(px(6.))
                    .items_center()
                    .bg(c.surface_panel)
                    .child(
                        div()
                            .min_w(px(150.))
                            .max_w(px(220.))
                            .text_xs()
                            .font_family("Cascadia Code")
                            .text_color(c.text_secondary)
                            .truncate()
                            .child(sel_desc),
                    )
                    .when(self.selected_cell.is_some(), |bar| {
                        bar.child(
                            Button::new("cell-side-toggle")
                                .lc_chip()
                                .ghost()
                                .label(match selected_side {
                                    TableSide::Left => i18n.pick("编辑左侧", "Edit Left"),
                                    TableSide::Right => i18n.pick("编辑右侧", "Edit Right"),
                                })
                                .on_click(cx.listener(|this, _, window, cx| {
                                    if let Some(sel) = this.selected_cell {
                                        let hint = this.selected_table_visible_ix;
                                        this.select_table_cell(
                                            sel.aligned_row_idx,
                                            sel.col_index,
                                            sel.side.opposite(),
                                            hint,
                                            window,
                                            cx,
                                        );
                                    }
                                })),
                        )
                    })
                    .child(
                        div()
                            .flex_1()
                            .max_w(px(300.))
                            .child(Input::new(&self.cell_edit_input).small()),
                    )
                    .child(
                        Button::new("cell-apply")
                            .lc_action()
                            .primary()
                            .disabled(self.selected_cell.is_none())
                            .label(i18n.pick("应用", "Apply"))
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.apply_cell_edit(window, cx);
                            })),
                    )
                    .child(
                        Button::new("cell-copy-lr")
                            .lc_icon()
                            .ghost()
                            .disabled(self.selected_cell.is_none())
                            .icon(IconName::ArrowRight)
                            .tooltip(i18n.pick("拷贝单元格 左→右", "Copy cell Left -> Right"))
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.copy_selected_cell(TableSide::Left, cx);
                            })),
                    )
                    .child(
                        Button::new("cell-copy-rl")
                            .lc_icon()
                            .ghost()
                            .disabled(self.selected_cell.is_none())
                            .icon(IconName::ArrowLeft)
                            .tooltip(i18n.pick("拷贝单元格 右→左", "Copy cell Right -> Left"))
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.copy_selected_cell(TableSide::Right, cx);
                            })),
                    )
                    .child(div().flex_1())
                    .child(
                        div()
                            .text_xs()
                            .font_family("Cascadia Code")
                            .text_color(c.text_muted)
                            .child(if i18n.locale() == lc_core::Locale::ZhCn {
                                format!(
                                    "共 {} 行 · 相同 {} · 修改 ~{} · 左独 -{} · 右增 +{}",
                                    stats.total_rows,
                                    stats.equal_rows,
                                    stats.changed_rows,
                                    stats.left_only_rows,
                                    stats.right_only_rows
                                )
                            } else {
                                format!(
                                    "{} rows · Same {} · ~{} · L-{} · R+{}",
                                    stats.total_rows,
                                    stats.equal_rows,
                                    stats.changed_rows,
                                    stats.left_only_rows,
                                    stats.right_only_rows
                                )
                            }),
                    ),
            )
    }

    fn render_table_rows_range(
        &self,
        range: Range<usize>,
        cx: &mut Context<Self>,
    ) -> Vec<AnyElement> {
        let Some(diff) = &self.last_table_diff else {
            return Vec::new();
        };
        let c = self.rt.colors;
        let locale = self.rt.locale;
        let mut out = Vec::with_capacity(range.len());

        for visible_idx in range {
            let Some(&aligned_idx) = self.filtered_table_rows.get(visible_idx) else {
                continue;
            };
            let Some(row) = diff.rows.get(aligned_idx) else {
                continue;
            };

            let (row_bg, gutter_color, side_status) = match row.status {
                RowDiffStatus::Equal => {
                    let bg = if visible_idx % 2 == 1 {
                        c.surface_panel
                    } else {
                        c.surface_editor
                    };
                    (bg, c.border_default, SideDiffStatus::Same)
                }
                RowDiffStatus::Changed => (c.mod_bg, c.mod_gutter, SideDiffStatus::Modified),
                RowDiffStatus::LeftOnly => (c.del_bg, c.del_gutter, SideDiffStatus::LeftOnly),
                RowDiffStatus::RightOnly => (c.add_bg, c.add_gutter, SideDiffStatus::RightOnly),
            };

            let row_elem = h_flex()
                .id(("tbl-row", aligned_idx))
                .h(px(28.))
                .w_full()
                .items_center()
                .bg(row_bg)
                .border_b_1()
                .border_color(c.border_subtle)
                // Gutter & Row Copy Controls
                .child(
                    h_flex()
                        .w(px(154.))
                        .flex_shrink_0()
                        .h_full()
                        .px(px(6.))
                        .gap(px(4.))
                        .items_center()
                        .bg(c.surface_gutter)
                        .border_l_2()
                        .border_color(gutter_color)
                        .border_r_1()
                        .border_color(c.border_default)
                        .child(
                            div()
                                .w(px(22.))
                                .flex_shrink_0()
                                .text_xs()
                                .font_family("Cascadia Code")
                                .text_color(c.text_muted)
                                .child(format!("{}", aligned_idx + 1)),
                        )
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .flex()
                                .items_center()
                                .child(if side_status == SideDiffStatus::Same {
                                    div()
                                        .text_xs()
                                        .text_color(c.text_muted)
                                        .child("=")
                                        .into_any_element()
                                } else {
                                    side_diff_badge_compact(side_status, locale, &c)
                                        .into_any_element()
                                }),
                        )
                        .child(
                            div()
                                .id(("copy-row-lr", aligned_idx))
                                .px(px(3.))
                                .rounded(px(3.))
                                .cursor_pointer()
                                .hover(|s| s.bg(c.surface_hover))
                                .text_xs()
                                .text_color(c.text_secondary)
                                .child("→")
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    this.copy_aligned_row(aligned_idx, TableSide::Left, cx);
                                })),
                        )
                        .child(
                            div()
                                .id(("copy-row-rl", aligned_idx))
                                .px(px(3.))
                                .rounded(px(3.))
                                .cursor_pointer()
                                .hover(|s| s.bg(c.surface_hover))
                                .text_xs()
                                .text_color(c.text_secondary)
                                .child("←")
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    this.copy_aligned_row(aligned_idx, TableSide::Right, cx);
                                })),
                        ),
                )
                .children(row.cells.iter().enumerate().map(|(c_pos, cell)| {
                    let col_index = cell.column_index;
                    let is_selected = self.selected_cell.is_some_and(|s| {
                        s.aligned_row_idx == aligned_idx && s.col_index == col_index
                    });

                    let cell_bg = match cell.status {
                        CellDiffStatus::Equal => row_bg,
                        CellDiffStatus::Changed => c.mod_word,
                        CellDiffStatus::LeftOnly => c.del_bg,
                        CellDiffStatus::RightOnly => c.add_bg,
                    };

                    let default_side = match cell.status {
                        CellDiffStatus::LeftOnly => TableSide::Left,
                        _ => TableSide::Right,
                    };

                    let content: AnyElement = match cell.status {
                        CellDiffStatus::Changed => {
                            let l_txt = cell.left.clone().unwrap_or_default();
                            let r_txt = cell.right.clone().unwrap_or_default();
                            h_flex()
                                .gap(px(4.))
                                .items_center()
                                .overflow_hidden()
                                .child(
                                    div()
                                        .text_xs()
                                        .font_family("Cascadia Code")
                                        .text_color(c.del_fg)
                                        .truncate()
                                        .child(l_txt),
                                )
                                .child(div().text_xs().text_color(c.text_muted).child("→"))
                                .child(
                                    div()
                                        .text_xs()
                                        .font_family("Cascadia Code")
                                        .font_weight(FontWeight::MEDIUM)
                                        .text_color(c.add_fg)
                                        .truncate()
                                        .child(r_txt),
                                )
                                .into_any_element()
                        }
                        CellDiffStatus::LeftOnly => div()
                            .text_xs()
                            .font_family("Cascadia Code")
                            .text_color(c.del_fg)
                            .truncate()
                            .child(cell.left.clone().unwrap_or_default())
                            .into_any_element(),
                        CellDiffStatus::RightOnly => div()
                            .text_xs()
                            .font_family("Cascadia Code")
                            .text_color(c.add_fg)
                            .truncate()
                            .child(cell.right.clone().unwrap_or_default())
                            .into_any_element(),
                        CellDiffStatus::Equal => div()
                            .text_xs()
                            .font_family("Cascadia Code")
                            .text_color(c.text_primary)
                            .truncate()
                            .child(cell.left.clone().unwrap_or_default())
                            .into_any_element(),
                    };

                    div()
                        .id(("tbl-cell", aligned_idx * 256 + c_pos))
                        .flex_1()
                        .min_w(px(110.))
                        .h_full()
                        .px(px(8.))
                        .flex()
                        .items_center()
                        .overflow_hidden()
                        .cursor_pointer()
                        .bg(if is_selected { c.selection_bg } else { cell_bg })
                        .border_r_1()
                        .border_color(if is_selected { c.focus_ring } else { c.border_subtle })
                        .child(content)
                        .on_click(cx.listener(move |this, _, window, cx| {
                            this.select_table_cell(
                                aligned_idx,
                                col_index,
                                default_side,
                                Some(visible_idx),
                                window,
                                cx,
                            );
                        }))
                }))
                .into_any_element();

            out.push(row_elem);
        }

        out
    }

    fn render_structured_mode(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let c = self.rt.colors;
        let i18n = self.rt.i18n();

        match self.structured_view_mode {
            StructuredViewMode::Tree => {
                let count = self.filtered_structured_rows.len();
                v_flex()
                    .flex_1()
                    .w_full()
                    .overflow_hidden()
                    // Sticky tree header
                    .child(
                        h_flex()
                            .h(px(28.))
                            .w_full()
                            .bg(c.surface_panel)
                            .items_center()
                            .child(
                                div()
                                    .flex_1()
                                    .min_w(px(220.))
                                    .px(px(10.))
                                    .text_xs()
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(c.text_secondary)
                                    .child(i18n.pick("字段路径 (Dotted Path)", "Field Path")),
                            )
                            .child(hairline_v(&c))
                            .child(
                                div()
                                    .w(px(148.))
                                    .flex_shrink_0()
                                    .px(px(8.))
                                    .text_xs()
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(c.text_secondary)
                                    .child(i18n.pick("状态 / 类型", "Status / Type")),
                            )
                            .child(hairline_v(&c))
                            .child(
                                h_flex()
                                    .flex_1()
                                    .px(px(10.))
                                    .gap(px(6.))
                                    .items_center()
                                    .child(status_dot(c.del_gutter))
                                    .child(
                                        div()
                                            .text_xs()
                                            .font_weight(FontWeight::MEDIUM)
                                            .text_color(c.text_secondary)
                                            .child(i18n.pick("左侧值", "Left Value")),
                                    ),
                            )
                            .child(hairline_v(&c))
                            .child(
                                h_flex()
                                    .flex_1()
                                    .px(px(10.))
                                    .gap(px(6.))
                                    .items_center()
                                    .child(status_dot(c.add_gutter))
                                    .child(
                                        div()
                                            .text_xs()
                                            .font_weight(FontWeight::MEDIUM)
                                            .text_color(c.text_secondary)
                                            .child(i18n.pick("右侧值", "Right Value")),
                                    ),
                            )
                            .child(diff_scrollbar_header_cap(&c)),
                    )
                    .child(hairline_h(&c))
                    .child(
                        h_flex()
                            .flex_1()
                            .w_full()
                            .min_h_0()
                            .overflow_hidden()
                            .child(
                                div().flex_1().min_w_0().h_full().overflow_hidden().child(
                                    uniform_list(
                                        "lc-structured-tree",
                                        count,
                                        cx.processor(|this, range: Range<usize>, _window, _cx| {
                                            this.render_structured_rows_range(range)
                                        }),
                                    )
                                    .track_scroll(&self.structured_scroll)
                                    .size_full(),
                                ),
                            )
                            .child(render_diff_scrollbar(
                                "structured-diff-scrollbar",
                                &self.structured_scroll,
                                &self.structured_scrollbar_state,
                                count,
                                28.0,
                                Arc::clone(&self.cached_structured_segments),
                                None,
                                &c,
                                cx,
                            )),
                    )
                    .into_any_element()
            }
            StructuredViewMode::Raw => {
                let raw_count = self.raw_left_lines.len().max(self.raw_right_lines.len());
                v_flex()
                    .flex_1()
                    .w_full()
                    .overflow_hidden()
                    .child(
                        h_flex()
                            .h(px(28.))
                            .w_full()
                            .bg(c.surface_panel)
                            .items_center()
                            .child(
                                h_flex()
                                    .flex_1()
                                    .px(px(10.))
                                    .gap(px(6.))
                                    .items_center()
                                    .child(status_dot(c.del_gutter))
                                    .child(
                                        div()
                                            .text_xs()
                                            .font_weight(FontWeight::MEDIUM)
                                            .text_color(c.text_secondary)
                                            .child(format!(
                                                "{} ({:?})",
                                                i18n.pick("左侧格式化原文", "Left Pretty Raw"),
                                                self.structured_format
                                            )),
                                    ),
                            )
                            .child(hairline_v(&c))
                            .child(
                                h_flex()
                                    .flex_1()
                                    .px(px(10.))
                                    .gap(px(6.))
                                    .items_center()
                                    .child(status_dot(c.add_gutter))
                                    .child(
                                        div()
                                            .text_xs()
                                            .font_weight(FontWeight::MEDIUM)
                                            .text_color(c.text_secondary)
                                            .child(format!(
                                                "{} ({:?})",
                                                i18n.pick("右侧格式化原文", "Right Pretty Raw"),
                                                self.structured_format
                                            )),
                                    ),
                            )
                            .child(diff_scrollbar_header_cap(&c)),
                    )
                    .child(hairline_h(&c))
                    .child(
                        h_flex()
                            .flex_1()
                            .w_full()
                            .min_h_0()
                            .overflow_hidden()
                            .child(
                                div().flex_1().min_w_0().h_full().overflow_hidden().child(
                                    uniform_list(
                                        "lc-structured-raw",
                                        raw_count,
                                        cx.processor(|this, range: Range<usize>, _window, _cx| {
                                            this.render_structured_raw_range(range)
                                        }),
                                    )
                                    .track_scroll(&self.raw_scroll)
                                    .size_full(),
                                ),
                            )
                            .child(render_diff_scrollbar(
                                "structured-raw-diff-scrollbar",
                                &self.raw_scroll,
                                &self.raw_scrollbar_state,
                                raw_count,
                                22.0,
                                Arc::clone(&self.cached_raw_segments),
                                None,
                                &c,
                                cx,
                            )),
                    )
                    .into_any_element()
            }
        }
    }

    fn render_structured_rows_range(&self, range: Range<usize>) -> Vec<AnyElement> {
        let Some(diff) = &self.last_structured_diff else {
            return Vec::new();
        };
        let c = self.rt.colors;
        let i18n = self.rt.i18n();
        let mut out = Vec::with_capacity(range.len());

        for vis_ix in range {
            let Some(&flat_ix) = self.filtered_structured_rows.get(vis_ix) else {
                continue;
            };
            let Some(row) = diff.flat_rows.get(flat_ix) else {
                continue;
            };
            out.push(render_structured_row(row, vis_ix, &c, i18n));
        }
        out
    }

    fn render_structured_raw_range(&self, range: Range<usize>) -> Vec<AnyElement> {
        let c = self.rt.colors;
        let mut out = Vec::with_capacity(range.len());

        for line_ix in range {
            let l = self.raw_left_lines.get(line_ix).map(String::as_str);
            let r = self.raw_right_lines.get(line_ix).map(String::as_str);
            let (l_bg, r_bg) = match (l, r) {
                (Some(a), Some(b)) if a == b => (c.surface_editor, c.surface_editor),
                (Some(_), Some(_)) => (c.mod_bg, c.mod_bg),
                (Some(_), None) => (c.del_bg, c.surface_panel),
                (None, Some(_)) => (c.surface_panel, c.add_bg),
                (None, None) => (c.surface_editor, c.surface_editor),
            };

            let l_spans = self
                .raw_left_syntax
                .get(line_ix)
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            let r_spans = self
                .raw_right_syntax
                .get(line_ix)
                .map(Vec::as_slice)
                .unwrap_or(&[]);

            out.push(
                h_flex()
                    .h(px(22.))
                    .w_full()
                    .items_center()
                    .child(
                        h_flex()
                            .flex_1()
                            .min_w_0()
                            .h_full()
                            .bg(l_bg)
                            .items_center()
                            .overflow_hidden()
                            .child(
                                div()
                                    .w(px(44.))
                                    .flex_shrink_0()
                                    .pr(px(8.))
                                    .text_right()
                                    .text_xs()
                                    .font_family("Cascadia Code")
                                    .text_color(c.text_muted)
                                    .child(l.map(|_| (line_ix + 1).to_string()).unwrap_or_default()),
                            )
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .whitespace_nowrap()
                                    .overflow_hidden()
                                    .text_xs()
                                    .font_family("Cascadia Code")
                                    .text_color(c.text_primary)
                                    .child(build_styled_code_line(
                                        l.unwrap_or(""),
                                        l_spans,
                                        &[],
                                        c.text_primary,
                                        &c.syntax,
                                    )),
                            ),
                    )
                    .child(hairline_v(&c))
                    .child(
                        h_flex()
                            .flex_1()
                            .min_w_0()
                            .h_full()
                            .bg(r_bg)
                            .items_center()
                            .overflow_hidden()
                            .child(
                                div()
                                    .w(px(44.))
                                    .flex_shrink_0()
                                    .pr(px(8.))
                                    .text_right()
                                    .text_xs()
                                    .font_family("Cascadia Code")
                                    .text_color(c.text_muted)
                                    .child(r.map(|_| (line_ix + 1).to_string()).unwrap_or_default()),
                            )
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .whitespace_nowrap()
                                    .overflow_hidden()
                                    .text_xs()
                                    .font_family("Cascadia Code")
                                    .text_color(c.text_primary)
                                    .child(build_styled_code_line(
                                        r.unwrap_or(""),
                                        r_spans,
                                        &[],
                                        c.text_primary,
                                        &c.syntax,
                                    )),
                            ),
                    )
                    .into_any_element(),
            );
        }

        out
    }
    fn render_parquet_schema_strip(&self, cx: &mut Context<Self>) -> Option<AnyElement> {
        if self.is_structured {
            return None;
        }
        let diff = self.parquet_schema_diff.as_ref()?;
        let c = self.rt.colors;
        let i18n = self.rt.i18n();
        let expanded = self.parquet_schema_expanded;
        let change_count = diff.column_changes.len();

        let status_label = if diff.is_schema_identical {
            i18n.pick("Schema 完全一致", "Schema Identical").to_string()
        } else if i18n.locale() == lc_core::Locale::ZhCn {
            format!("{change_count} 处 Schema 演进变更")
        } else {
            format!("{change_count} schema evolution change(s)")
        };

        let rg_summary = format!(
            "RG: {} -> {} ({:+})",
            diff.left_summary.num_row_groups,
            diff.right_summary.num_row_groups,
            diff.row_group_delta
        );
        let row_summary = format!(
            "Rows: {} -> {} ({:+})",
            diff.left_summary.total_rows,
            diff.right_summary.total_rows,
            diff.total_row_delta
        );

        let mut panel = v_flex()
            .w_full()
            .flex_shrink_0()
            .bg(c.surface_panel)
            .border_b_1()
            .border_color(c.border_default)
            .child(
                h_flex()
                    .h(px(36.))
                    .w_full()
                    .px(px(10.))
                    .gap(px(8.))
                    .items_center()
                    .child(
                        Button::new("parquet-schema-toggle")
                            .ghost()
                            .lc_icon_sm()
                            .icon(if expanded {
                                IconName::ChevronDown
                            } else {
                                IconName::ChevronRight
                            })
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.parquet_schema_expanded = !this.parquet_schema_expanded;
                                cx.notify();
                            })),
                    )
                    .child(icon_14(IconName::Database, c.accent))
                    .child(
                        div()
                            .text_xs()
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(c.text_primary)
                            .child(i18n.pick("Parquet Schema 演进对比", "Parquet Schema Evolution")),
                    )
                    .child(
                        div()
                            .px(px(6.))
                            .py(px(1.))
                            .rounded(px(3.))
                            .bg(if diff.is_schema_identical {
                                c.add_bg
                            } else {
                                c.mod_bg
                            })
                            .border_1()
                            .border_color(c.border_subtle)
                            .text_xs()
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(if diff.is_schema_identical {
                                c.add_fg
                            } else {
                                c.mod_fg
                            })
                            .child(status_label),
                    )
                    .child(
                        div()
                            .text_xs()
                            .font_family("Cascadia Code")
                            .text_color(c.text_secondary)
                            .child(rg_summary),
                    )
                    .child(
                        div()
                            .text_xs()
                            .font_family("Cascadia Code")
                            .text_color(c.text_secondary)
                            .child(row_summary),
                    )
                    .when(self.parquet_truncated.0 || self.parquet_truncated.1, |row| {
                        row.child(
                            div()
                                .px(px(6.))
                                .py(px(1.))
                                .rounded(px(3.))
                                .bg(c.conflict_bg)
                                .text_xs()
                                .text_color(c.conflict_fg)
                                .child(i18n.pick("已按行上限抽样加载", "Bounded Row Sample")),
                        )
                    }),
            );

        if expanded {
            if diff.column_changes.is_empty() {
                let cols_preview: String = diff
                    .left_summary
                    .columns
                    .iter()
                    .take(12)
                    .map(|col| format!("{}:{}", col.name, col.physical_type))
                    .collect::<Vec<_>>()
                    .join("  ·  ");
                panel = panel.child(
                    div()
                        .w_full()
                        .px(px(14.))
                        .py(px(6.))
                        .bg(c.surface_editor)
                        .border_t_1()
                        .border_color(c.border_subtle)
                        .text_xs()
                        .font_family("Cascadia Code")
                        .text_color(c.text_secondary)
                        .truncate()
                        .child(cols_preview),
                );
            } else {
                panel = panel.child(
                    h_flex()
                        .w_full()
                        .px(px(12.))
                        .py(px(6.))
                        .gap(px(6.))
                        .flex_wrap()
                        .bg(c.surface_editor)
                        .border_t_1()
                        .border_color(c.border_subtle)
                        .children(diff.column_changes.iter().map(|chg| {
                            let locale = self.rt.locale;
                            let (badge_el, chip_bg, detail): (AnyElement, Hsla, String) =
                                match chg.kind {
                                    ParquetColumnChangeKind::Added => (
                                        side_diff_badge_compact(
                                            SideDiffStatus::RightOnly,
                                            locale,
                                            &c,
                                        )
                                        .into_any_element(),
                                        c.add_bg,
                                        chg.right
                                            .as_ref()
                                            .map(|r| r.physical_type.clone())
                                            .unwrap_or_default(),
                                    ),
                                    ParquetColumnChangeKind::Removed => (
                                        side_diff_badge_compact(
                                            SideDiffStatus::LeftOnly,
                                            locale,
                                            &c,
                                        )
                                        .into_any_element(),
                                        c.del_bg,
                                        chg.left
                                            .as_ref()
                                            .map(|l| l.physical_type.clone())
                                            .unwrap_or_default(),
                                    ),
                                    ParquetColumnChangeKind::PhysicalTypeChanged => (
                                        h_flex()
                                            .h(px(20.))
                                            .px(px(6.))
                                            .gap(px(4.))
                                            .rounded(px(4.))
                                            .bg(c.conflict_bg)
                                            .border_1()
                                            .border_color(c.conflict_border.opacity(0.45))
                                            .items_center()
                                            .flex_shrink_0()
                                            .child(status_dot(c.conflict_border))
                                            .child(
                                                div()
                                                    .text_size(px(11.))
                                                    .line_height(relative(1.))
                                                    .font_weight(FontWeight::MEDIUM)
                                                    .text_color(c.conflict_fg)
                                                    .whitespace_nowrap()
                                                    .child(i18n.pick("物理类型变更", "PhysType Diff")),
                                            )
                                            .into_any_element(),
                                        c.conflict_bg,
                                        format!(
                                            "{} -> {}",
                                            chg.left
                                                .as_ref()
                                                .map(|l| l.physical_type.as_str())
                                                .unwrap_or("-"),
                                            chg.right
                                                .as_ref()
                                                .map(|r| r.physical_type.as_str())
                                                .unwrap_or("-"),
                                        ),
                                    ),
                                    ParquetColumnChangeKind::LogicalTypeChanged => (
                                        h_flex()
                                            .h(px(20.))
                                            .px(px(6.))
                                            .gap(px(4.))
                                            .rounded(px(4.))
                                            .bg(c.mod_bg)
                                            .border_1()
                                            .border_color(c.mod_gutter.opacity(0.35))
                                            .items_center()
                                            .flex_shrink_0()
                                            .child(status_dot(c.mod_gutter))
                                            .child(
                                                div()
                                                    .text_size(px(11.))
                                                    .line_height(relative(1.))
                                                    .font_weight(FontWeight::MEDIUM)
                                                    .text_color(c.mod_fg)
                                                    .whitespace_nowrap()
                                                    .child(i18n.pick("逻辑类型变更", "LogicalType")),
                                            )
                                            .into_any_element(),
                                        c.mod_bg,
                                        format!(
                                            "{} -> {}",
                                            chg.left
                                                .as_ref()
                                                .and_then(|l| l.logical_type.as_deref())
                                                .unwrap_or("None"),
                                            chg.right
                                                .as_ref()
                                                .and_then(|r| r.logical_type.as_deref())
                                                .unwrap_or("None"),
                                        ),
                                    ),
                                    ParquetColumnChangeKind::NullabilityChanged => (
                                        h_flex()
                                            .h(px(20.))
                                            .px(px(6.))
                                            .gap(px(4.))
                                            .rounded(px(4.))
                                            .bg(c.mod_bg)
                                            .border_1()
                                            .border_color(c.mod_gutter.opacity(0.35))
                                            .items_center()
                                            .flex_shrink_0()
                                            .child(status_dot(c.mod_gutter))
                                            .child(
                                                div()
                                                    .text_size(px(11.))
                                                    .line_height(relative(1.))
                                                    .font_weight(FontWeight::MEDIUM)
                                                    .text_color(c.mod_fg)
                                                    .whitespace_nowrap()
                                                    .child(i18n.pick("可空性变更", "Nullable Diff")),
                                            )
                                            .into_any_element(),
                                        c.mod_bg,
                                        format!(
                                            "{} -> {}",
                                            chg.left
                                                .as_ref()
                                                .map(|l| l.repetition.as_str())
                                                .unwrap_or("-"),
                                            chg.right
                                                .as_ref()
                                                .map(|r| r.repetition.as_str())
                                                .unwrap_or("-"),
                                        ),
                                    ),
                                };

                            h_flex()
                                .px(px(6.))
                                .py(px(3.))
                                .gap(px(6.))
                                .items_center()
                                .rounded(px(5.))
                                .bg(chip_bg)
                                .border_1()
                                .border_color(c.border_subtle)
                                .child(badge_el)
                                .child(
                                    div()
                                        .text_xs()
                                        .font_family("Cascadia Code")
                                        .text_color(c.text_primary)
                                        .child(chg.column_name.clone()),
                                )
                                .child(
                                    div()
                                        .text_xs()
                                        .font_family("Cascadia Code")
                                        .text_color(c.text_secondary)
                                        .child(detail),
                                )
                        })),
                );
            }
        }

        Some(panel.into_any_element())
    }
}

impl Render for TableView {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let c = self.rt.colors;

        v_flex()
            .size_full()
            .bg(c.surface_editor)
            .overflow_hidden()
            .child(self.render_path_bar(cx))
            .child(hairline_h(&c))
            .child(self.render_toolbar(cx))
            .child(hairline_h(&c))
            .when_some(self.render_parquet_schema_strip(cx), |col, strip| {
                col.child(strip)
            })
            .when_some(self.status_error.clone(), |col, err| {
                col.child(
                    h_flex()
                        .w_full()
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
            .child(if self.is_structured {
                self.render_structured_mode(cx).into_any_element()
            } else {
                self.render_table_mode(cx).into_any_element()
            })
    }
}

fn render_structured_row(
    row: &FlatStructuredRow,
    vis_ix: usize,
    c: &DiffThemeColors,
    i18n: crate::i18n::I18n,
) -> AnyElement {
    let locale = i18n.locale();
    let row_bg = match row.status {
        StructuredNodeStatus::Equal => {
            if vis_ix % 2 == 1 {
                c.surface_panel
            } else {
                c.surface_editor
            }
        }
        StructuredNodeStatus::Added => c.add_bg,
        StructuredNodeStatus::Removed => c.del_bg,
        StructuredNodeStatus::Modified => c.mod_bg,
        StructuredNodeStatus::TypeChanged => c.conflict_bg,
    };

    let indent = px((row.depth.saturating_sub(1) as f32 * 14.0).min(112.0));
    let type_info = match (row.left_type, row.right_type) {
        (Some(lt), Some(rt)) if lt != rt => format!("{}→{}", lt.label(), rt.label()),
        (Some(lt), _) => lt.label().to_string(),
        (None, Some(rt)) => rt.label().to_string(),
        (None, None) => String::new(),
    };

    let status_pill: AnyElement = match row.status {
        StructuredNodeStatus::Added => {
            side_diff_badge(SideDiffStatus::RightOnly, locale, c).into_any_element()
        }
        StructuredNodeStatus::Removed => {
            side_diff_badge(SideDiffStatus::LeftOnly, locale, c).into_any_element()
        }
        StructuredNodeStatus::Modified => {
            side_diff_badge(SideDiffStatus::Modified, locale, c).into_any_element()
        }
        StructuredNodeStatus::TypeChanged => h_flex()
            .h(px(22.))
            .px(px(7.))
            .gap(px(5.))
            .rounded(px(4.))
            .bg(c.conflict_bg)
            .border_1()
            .border_color(c.conflict_border.opacity(0.55))
            .items_center()
            .flex_shrink_0()
            .child(status_dot(c.conflict_border))
            .child(
                div()
                    .text_size(px(11.5))
                    .line_height(relative(1.))
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(c.conflict_fg)
                    .whitespace_nowrap()
                    .child(format!(
                        "{} ({type_info})",
                        i18n.pick("类型变", "Type")
                    )),
            )
            .into_any_element(),
        StructuredNodeStatus::Equal => {
            if type_info.is_empty() {
                side_diff_badge(SideDiffStatus::Same, locale, c).into_any_element()
            } else {
                h_flex()
                    .h(px(20.))
                    .px(px(6.))
                    .gap(px(4.))
                    .rounded(px(4.))
                    .bg(c.surface_panel)
                    .border_1()
                    .border_color(c.border_default)
                    .items_center()
                    .flex_shrink_0()
                    .child(status_dot(c.text_muted))
                    .child(
                        div()
                            .text_size(px(11.))
                            .line_height(relative(1.))
                            .text_color(c.text_secondary)
                            .whitespace_nowrap()
                            .child(type_info),
                    )
                    .into_any_element()
            }
        }
    };

    h_flex()
        .h(px(28.))
        .w_full()
        .items_center()
        .bg(row_bg)
        .border_b_1()
        .border_color(c.border_subtle)
        // Path column
        .child(
            h_flex()
                .flex_1()
                .min_w(px(220.))
                .h_full()
                .pl(px(10.) + indent)
                .pr(px(8.))
                .gap(px(6.))
                .items_center()
                .overflow_hidden()
                .child(
                    div()
                        .text_xs()
                        .font_family("Cascadia Code")
                        .font_weight(if row.has_children {
                            FontWeight::MEDIUM
                        } else {
                            FontWeight::NORMAL
                        })
                        .text_color(c.text_primary)
                        .truncate()
                        .child(row.path.clone()),
                )
                .when(row.key_order_changed, |r| {
                    r.child(
                        div()
                            .px(px(5.))
                            .py(px(1.))
                            .rounded(px(3.))
                            .bg(c.surface_panel)
                            .border_1()
                            .border_color(c.border_default)
                            .text_size(px(11.))
                            .text_color(c.text_muted)
                            .flex_shrink_0()
                            .child(i18n.pick("键序", "order")),
                    )
                }),
        )
        .child(hairline_v(c))
        // Status & Type pill
        .child(
            h_flex()
                .w(px(148.))
                .flex_shrink_0()
                .h_full()
                .px(px(8.))
                .items_center()
                .child(status_pill),
        )
        .child(hairline_v(c))
        // Left preview
        .child(
            div()
                .flex_1()
                .h_full()
                .px(px(10.))
                .flex()
                .items_center()
                .overflow_hidden()
                .child(
                    div()
                        .text_xs()
                        .font_family("Cascadia Code")
                        .text_color(match row.status {
                            StructuredNodeStatus::Removed | StructuredNodeStatus::TypeChanged => {
                                c.del_fg
                            }
                            _ => c.text_primary,
                        })
                        .truncate()
                        .child(row.left_preview.clone().unwrap_or_else(|| "—".into())),
                ),
        )
        .child(hairline_v(c))
        // Right preview
        .child(
            div()
                .flex_1()
                .h_full()
                .px(px(10.))
                .flex()
                .items_center()
                .overflow_hidden()
                .child(
                    div()
                        .text_xs()
                        .font_family("Cascadia Code")
                        .text_color(match row.status {
                            StructuredNodeStatus::Added | StructuredNodeStatus::TypeChanged => {
                                c.add_fg
                            }
                            StructuredNodeStatus::Modified => c.mod_fg,
                            _ => c.text_primary,
                        })
                        .truncate()
                        .child(row.right_preview.clone().unwrap_or_else(|| "—".into())),
                ),
        )
        .into_any_element()
}

fn mode_pill(
    id: &'static str,
    icon: IconName,
    label: &'static str,
    active: bool,
    c: &DiffThemeColors,
) -> Stateful<Div> {
    h_flex()
        .id(id)
        .h(px(BTN_CHIP_H))
        .px(px(10.))
        .gap(px(5.))
        .items_center()
        .rounded(px(5.))
        .cursor_pointer()
        .bg(if active { c.surface_elevated } else { c.surface_panel })
        .border_1()
        .border_color(if active { c.border_strong } else { c.surface_panel })
        .child(icon_14(icon, if active { c.accent } else { c.text_muted }))
        .child(
            div()
                .text_xs()
                .whitespace_nowrap()
                .font_weight(if active {
                    FontWeight::MEDIUM
                } else {
                    FontWeight::NORMAL
                })
                .text_color(if active {
                    c.text_primary
                } else {
                    c.text_secondary
                })
                .child(label),
        )
}

fn structured_format_lang_id(fmt: StructuredFormat) -> &'static str {
    match fmt {
        StructuredFormat::Json => "json",
        StructuredFormat::Yaml => "yaml",
        StructuredFormat::Toml => "toml",
        StructuredFormat::Xml => "xml",
    }
}

fn build_table_filter_and_segments(
    diff: &TableDiffResult,
    filter: DiffFilterMode,
) -> (Vec<usize>, Arc<[DiffTrackSegment]>) {
    let filtered: Vec<usize> = diff
        .rows
        .iter()
        .enumerate()
        .filter(|(_, r)| match filter {
            DiffFilterMode::All => true,
            DiffFilterMode::DiffsOnly => r.status != RowDiffStatus::Equal,
            DiffFilterMode::SameOnly => r.status == RowDiffStatus::Equal,
        })
        .map(|(i, _)| i)
        .collect();
    let segs = segments_from_statuses(
        filtered.len(),
        filtered.iter().map(|&aligned_idx| {
            diff.rows.get(aligned_idx).and_then(|r| match r.status {
                RowDiffStatus::LeftOnly => Some(DiffTrackKind::Removed),
                RowDiffStatus::RightOnly => Some(DiffTrackKind::Added),
                RowDiffStatus::Changed => Some(DiffTrackKind::Modified),
                RowDiffStatus::Equal => None,
            })
        }),
    );
    (filtered, Arc::from(segs))
}

fn build_structured_filter_and_segments(
    res: &StructuredDiffResult,
    filter: DiffFilterMode,
) -> (Vec<usize>, Arc<[DiffTrackSegment]>) {
    let filtered: Vec<usize> = res
        .flat_rows
        .iter()
        .enumerate()
        .filter(|(_, r)| {
            !r.path.is_empty()
                && match filter {
                    DiffFilterMode::All => true,
                    DiffFilterMode::DiffsOnly => r.status != StructuredNodeStatus::Equal,
                    DiffFilterMode::SameOnly => r.status == StructuredNodeStatus::Equal,
                }
        })
        .map(|(i, _)| i)
        .collect();
    let segs = segments_from_statuses(
        filtered.len(),
        filtered.iter().map(|&flat_ix| {
            res.flat_rows.get(flat_ix).and_then(|r| match r.status {
                StructuredNodeStatus::Removed => Some(DiffTrackKind::Removed),
                StructuredNodeStatus::Added => Some(DiffTrackKind::Added),
                StructuredNodeStatus::Modified => Some(DiffTrackKind::Modified),
                StructuredNodeStatus::TypeChanged => Some(DiffTrackKind::Conflict),
                StructuredNodeStatus::Equal => None,
            })
        }),
    );
    (filtered, Arc::from(segs))
}

type RawSyntaxBundle = (
    Vec<String>,
    Vec<String>,
    Vec<Vec<SyntaxSpan>>,
    Vec<Vec<SyntaxSpan>>,
    Arc<[DiffTrackSegment]>,
);

fn build_raw_syntax_bundle(
    left_pretty: &str,
    right_pretty: &str,
    fmt: StructuredFormat,
) -> RawSyntaxBundle {
    let raw_left_lines: Vec<String> = left_pretty.lines().map(str::to_string).collect();
    let raw_right_lines: Vec<String> = right_pretty.lines().map(str::to_string).collect();
    let lang_id = structured_format_lang_id(fmt);
    let left_refs: Vec<&str> = raw_left_lines.iter().map(String::as_str).collect();
    let right_refs: Vec<&str> = raw_right_lines.iter().map(String::as_str).collect();
    let raw_left_syntax = highlight_lines(lang_id, &left_refs);
    let raw_right_syntax = highlight_lines(lang_id, &right_refs);
    let raw_count = raw_left_lines.len().max(raw_right_lines.len());
    let raw_segments = segments_from_statuses(
        raw_count,
        (0..raw_count).map(|ix| {
            match (
                raw_left_lines.get(ix).map(String::as_str),
                raw_right_lines.get(ix).map(String::as_str),
            ) {
                (Some(a), Some(b)) if a != b => Some(DiffTrackKind::Modified),
                (Some(_), None) => Some(DiffTrackKind::Removed),
                (None, Some(_)) => Some(DiffTrackKind::Added),
                _ => None,
            }
        }),
    );
    (
        raw_left_lines,
        raw_right_lines,
        raw_left_syntax,
        raw_right_syntax,
        Arc::from(raw_segments),
    )
}

fn read_uri_text(router: &VfsRouter, uri: Option<&VfsUri>) -> Result<String, String> {
    let Some(u) = uri else {
        return Ok("{}".into());
    };
    let bytes = router.read_bytes(u).map_err(|e| format!("{}: {e}", u.display_short()))?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

fn load_workbook_uri_with_bytes(
    router: &VfsRouter,
    uri: Option<&VfsUri>,
) -> Result<(TableWorkbook, Option<Vec<u8>>), String> {
    let Some(u) = uri else {
        let wb = TableWorkbook::from_delimited_str("", None, true).map_err(|e| e.to_string())?;
        return Ok((wb, None));
    };
    if let Some(local) = u.local_path() {
        let wb = TableWorkbook::load_file(local).map_err(|e| format!("{}: {e}", local.display()))?;
        return Ok((wb, None));
    }
    let bytes = router.read_bytes(u).map_err(|e| format!("{}: {e}", u.display_short()))?;
    let hint = u
        .extension()
        .or_else(|| {
            let short = u.display_short();
            if is_parquet_extension(&short) {
                Some("parquet".to_string())
            } else {
                None
            }
        })
        .unwrap_or_default();
    let wb = TableWorkbook::load_bytes(&hint, &bytes).map_err(|e| e.to_string())?;
    let keep_bytes = (wb.format == TableFormat::Parquet).then_some(bytes);
    Ok((wb, keep_bytes))
}
