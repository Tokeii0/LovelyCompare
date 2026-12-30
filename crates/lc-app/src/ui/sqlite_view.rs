//! Flagship SQLite Forensic Database Comparison View (`SqliteView`) built on GPUI Kit 1.1.
//!
//! Powered by `lc_sqlite` (bundled SQLite3, zero external DLLs) and `lc_diff` (SQL syntax
//! highlighting + inline word diff):
//! - Dual `.db`/`.sqlite`/`.sqlite3`/`.db3` path bars with native non-blocking Browse pickers
//!   (`file_picker::pick_file_async`), Swap Left<->Right, background comparison
//!   (`compare_sqlite_files`), built-in mobile forensic demo pair (`compare_demo_sqlite`),
//!   and one-click `.sql` / HTML / Markdown / JSON exports (`file_picker::save_file_async`).
//! - Top Forensic KPI & Chain-of-Custody strip (table counts, schema deltas, row totals,
//!   SHA-256 + BLAKE3 database digests, and `freelist_count` / `user_version` indicators).
//! - 3 Segmented Sub-Tabs:
//!   1. **Table Row Data Diff**: Left table-list rail with `+add / -del / ~mod` counters, PK badge,
//!      status & text filters, and virtualized `uniform_list` PK-aligned row/cell diff grid.
//!   2. **Schema & DDL Diff**: Tables / Indexes / Triggers / Views navigator, column-level & FK
//!      deltas, and side-by-side SQL syntax-highlighted `CREATE ...` DDL diff (`uniform_list`).
//!   3. **Migration SQL Patch**: Live transactional `BEGIN TRANSACTION; ... COMMIT;` SQL script
//!      with SQL syntax highlighting, one-click clipboard copy, and `.sql` file save.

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
use lc_core::{DiffKind, Locale, SessionProfile, VfsUri};
use lc_diff::{
    AlignedRow, DiffResult, InlineTag, SyntaxSpan, diff_text_default, highlight_lines,
};
use lc_sqlite::{
    ColumnDiffStatus, CompareOptions, KeyStrategy, RowDiffStatus, SchemaObjectKind,
    SchemaObjectStatus, SqlCellValue, SqliteCompareReport, build_demo_sqlite_pair,
    compare_sqlite_bytes, compare_sqlite_files, export_sql_migration_patch, export_sqlite_html,
    export_sqlite_json, export_sqlite_markdown,
};
use uuid::Uuid;

use crate::state::FocusedLineDetail;
use crate::theme::DiffThemeColors;
use crate::ui::diff_scrollbar::{
    DiffScrollbarState, DiffTrackKind, DiffTrackSegment, diff_scrollbar_header_cap,
    render_diff_scrollbar, segments_from_diff_kinds, segments_from_statuses,
};
use crate::ui::file_picker::{FileFilter, pick_file_async, save_file_async};
use crate::ui::syntax_render::build_styled_code_line;
use crate::ui::view_bridge::{ViewEvent, ViewRuntimeContext};
use crate::ui::{
    BTN_CHIP_H, BTN_SUBTAB_H, LcButtonExt as _, SideDiffStatus, hairline_h, hairline_v, icon_12,
    icon_14, icon_15, icon_16, side_diff_badge, side_diff_badge_compact, side_diff_short,
    status_dot,
};

const ROW_GRID_HEIGHT_PX: f32 = 30.0;
const DDL_ROW_HEIGHT_PX: f32 = 22.0;
const SQL_PATCH_ROW_HEIGHT_PX: f32 = 21.0;
const MAX_VISIBLE_GRID_COLUMNS: usize = 6;
const SEARCH_DEBOUNCE_MS: u64 = 140;

const SQLITE_FILE_FILTERS: &[FileFilter] = &[
    FileFilter::new("SQLite Database", &["db", "sqlite", "sqlite3", "db3"]),
    FileFilter::new("All Files", &["*"]),
];
const SQL_EXPORT_FILTERS: &[FileFilter] = &[FileFilter::new("SQL Migration Script", &["sql"])];
const HTML_EXPORT_FILTERS: &[FileFilter] = &[FileFilter::new("HTML Report", &["html", "htm"])];
const MD_EXPORT_FILTERS: &[FileFilter] = &[FileFilter::new("Markdown Report", &["md"])];
const JSON_EXPORT_FILTERS: &[FileFilter] = &[FileFilter::new("JSON Report", &["json"])];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SqliteSubTab {
    TableRows,
    SchemaDdl,
    MigrationSql,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RowStatusFilter {
    All,
    DiffsOnly,
    SameOnly,
    Added,
    Removed,
    Modified,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExportFormat {
    SqlMigration,
    Html,
    Markdown,
    Json,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SchemaTarget {
    kind: SchemaObjectKind,
    name: String,
}

struct PreparedDdlDiff {
    diff_result: DiffResult,
    left_syntax: Vec<Vec<SyntaxSpan>>,
    right_syntax: Vec<Vec<SyntaxSpan>>,
    ddl_segments: Arc<[DiffTrackSegment]>,
}

struct PreparedSqliteReport {
    report: SqliteCompareReport,
    migration_sql: String,
    migration_lines: Vec<String>,
    migration_syntax: Vec<Vec<SyntaxSpan>>,
    patch_segments: Arc<[DiffTrackSegment]>,
    initial_schema_target: Option<SchemaTarget>,
    initial_ddl_diff: Option<PreparedDdlDiff>,
    is_demo: bool,
}

/// GPUI view entity for SQLite database schema, table/row diff, and migration SQL comparison.
pub struct SqliteView {
    pub tab_id: Uuid,
    pub profile: SessionProfile,
    pub rt: ViewRuntimeContext,

    left_path_input: Entity<InputState>,
    right_path_input: Entity<InputState>,
    row_search_input: Entity<InputState>,

    active_tab: SqliteSubTab,
    row_filter: RowStatusFilter,

    is_loading: bool,
    load_generation: u64,
    last_error: Option<String>,
    is_demo: bool,
    demo_swapped: bool,

    report: Option<SqliteCompareReport>,
    selected_table_idx: usize,
    filtered_row_indices: Vec<usize>,
    cached_rows_segments: Arc<[DiffTrackSegment]>,
    selected_row_pos: Option<usize>,

    selected_schema_target: Option<SchemaTarget>,
    ddl_diff_result: Option<DiffResult>,
    left_ddl_syntax: Vec<Vec<SyntaxSpan>>,
    right_ddl_syntax: Vec<Vec<SyntaxSpan>>,
    cached_ddl_segments: Arc<[DiffTrackSegment]>,
    selected_ddl_row: Option<usize>,
    is_loading_ddl: bool,

    migration_sql: String,
    migration_lines: Vec<String>,
    migration_syntax: Vec<Vec<SyntaxSpan>>,
    cached_patch_segments: Arc<[DiffTrackSegment]>,

    row_search_gen: u64,
    ddl_diff_gen: u64,

    rows_scroll: UniformListScrollHandle,
    rows_scrollbar_state: DiffScrollbarState,
    ddl_scroll: UniformListScrollHandle,
    ddl_scrollbar_state: DiffScrollbarState,
    patch_scroll: UniformListScrollHandle,
    patch_scrollbar_state: DiffScrollbarState,

    _subscriptions: Vec<Subscription>,
}

impl EventEmitter<ViewEvent> for SqliteView {}

impl SqliteView {
    /// Backing SQLite comparison engine crate linked for this view.
    pub const ENGINE_CRATE: &'static str = lc_sqlite::CRATE_NAME;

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
                .placeholder("E:/evidence/backup_0800.db (Left / Baseline)")
                .default_value(initial_left)
        });
        let right_path_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("E:/evidence/seized_1430.db (Right / Target)")
                .default_value(initial_right)
        });
        let row_search_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("Filter rows by PK or cell value...")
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
        let sub_search = cx.subscribe_in(
            &row_search_input,
            window,
            |this, _, ev: &InputEvent, _window, cx| match ev {
                InputEvent::PressEnter { .. } => {
                    this.rebuild_filtered_rows(cx);
                    cx.notify();
                }
                InputEvent::Change => {
                    this.schedule_row_search_rebuild(cx);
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
            row_search_input,
            active_tab: SqliteSubTab::TableRows,
            row_filter: RowStatusFilter::All,
            is_loading: false,
            load_generation: 0,
            last_error: None,
            is_demo: false,
            demo_swapped: false,
            report: None,
            selected_table_idx: 0,
            filtered_row_indices: Vec::new(),
            cached_rows_segments: Arc::from([]),
            selected_row_pos: None,
            selected_schema_target: None,
            ddl_diff_result: None,
            left_ddl_syntax: Vec::new(),
            right_ddl_syntax: Vec::new(),
            cached_ddl_segments: Arc::from([]),
            selected_ddl_row: None,
            is_loading_ddl: false,
            migration_sql: String::new(),
            migration_lines: Vec::new(),
            migration_syntax: Vec::new(),
            cached_patch_segments: Arc::from([]),
            row_search_gen: 0,
            ddl_diff_gen: 0,
            rows_scroll: UniformListScrollHandle::new(),
            rows_scrollbar_state: DiffScrollbarState::new(),
            ddl_scroll: UniformListScrollHandle::new(),
            ddl_scrollbar_state: DiffScrollbarState::new(),
            patch_scroll: UniformListScrollHandle::new(),
            patch_scrollbar_state: DiffScrollbarState::new(),
            _subscriptions: vec![sub_left, sub_right, sub_search],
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

    /// Update either the Left (`is_right = false`) or Right (`is_right = true`) SQLite DB path in
    /// place and reload/re-compare when both sides are populated.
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

    /// Replace both Left and Right SQLite DB paths in place and reload once.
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
                    "请选择左侧和右侧 SQLite 数据库文件，或点击“加载示例”",
                    "Select both left and right SQLite database files, or click Load Demo",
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

        let left_path = parse_local_db_path(&left_raw);
        let right_path = parse_local_db_path(&right_raw);

        self.profile.left = Some(VfsUri::from_local_path(&left_path));
        self.profile.right = Some(VfsUri::from_local_path(&right_path));
        self.load_generation += 1;
        let generation = self.load_generation;
        self.is_loading = true;
        self.last_error = None;

        cx.emit(ViewEvent::UpdateStatus {
            tab_id: self.tab_id,
            badge: Some(i18n.pick("对比中", "Comparing").into()),
            summary: format!(
                "{} {} <-> {}",
                i18n.pick("正在解析 SQLite Schema 与主键对齐行数据:", "Inspecting SQLite schemas & rows:"),
                left_path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("left.db"),
                right_path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("right.db"),
            ),
            encoding_eol: Some("SQLite 3".into()),
            dirty: false,
        });
        cx.notify();

        let l_clone = left_path.clone();
        let r_clone = right_path.clone();
        let bg = cx.background_executor().spawn(async move {
            let report = compare_sqlite_files(&l_clone, &r_clone, &CompareOptions::default())?;
            Ok::<PreparedSqliteReport, lc_sqlite::SqliteError>(prepare_sqlite_report(report, false))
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
                            "SQLite compare error: {msg}"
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

    fn load_demo_pair(&mut self, swapped: bool, cx: &mut Context<Self>) {
        let i18n = self.rt.i18n();
        self.load_generation += 1;
        let generation = self.load_generation;
        self.is_loading = true;
        self.last_error = None;
        self.demo_swapped = swapped;

        cx.emit(ViewEvent::UpdateStatus {
            tab_id: self.tab_id,
            badge: Some(i18n.pick("示例加载中", "Loading Demo").into()),
            summary: i18n
                .pick(
                    "正在构建并对比内置移动取证 SQLite 示例数据库对...",
                    "Building and comparing built-in mobile forensic SQLite demo pair...",
                )
                .into(),
            encoding_eol: Some("SQLite Demo".into()),
            dirty: false,
        });
        cx.notify();

        let bg = cx.background_executor().spawn(async move {
            let report = if swapped {
                let (left_bytes, right_bytes) = build_demo_sqlite_pair()?;
                compare_sqlite_bytes(
                    "device_seized_1430.db",
                    &right_bytes,
                    "device_backup_0800.db",
                    &left_bytes,
                    &CompareOptions::default(),
                )?
            } else {
                lc_sqlite::compare_demo_sqlite()?
            };
            Ok::<PreparedSqliteReport, lc_sqlite::SqliteError>(prepare_sqlite_report(report, true))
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

    fn browse_side(&mut self, is_left: bool, window: &mut Window, cx: &mut Context<Self>) {
        let i18n = self.rt.i18n();
        let title = if is_left {
            i18n.pick("选择左侧 SQLite 数据库", "Select Left SQLite Database")
        } else {
            i18n.pick("选择右侧 SQLite 数据库", "Select Right SQLite Database")
        };

        pick_file_async(
            title,
            SQLITE_FILE_FILTERS,
            window,
            cx,
            move |this, path, window, cx| {
                let display = path.to_string_lossy().into_owned();
                if is_left {
                    this.left_path_input
                        .update(cx, |s, cx| s.set_value(display, window, cx));
                } else {
                    this.right_path_input
                        .update(cx, |s, cx| s.set_value(display, window, cx));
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

    fn swap_sides(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let left_val = self.left_path_input.read(cx).value().to_string();
        let right_val = self.right_path_input.read(cx).value().to_string();
        if left_val.trim().is_empty() && right_val.trim().is_empty() && self.is_demo {
            let next_swapped = !self.demo_swapped;
            self.load_demo_pair(next_swapped, cx);
            return;
        }
        self.left_path_input
            .update(cx, |s, cx| s.set_value(right_val, window, cx));
        self.right_path_input
            .update(cx, |s, cx| s.set_value(left_val, window, cx));
        if !self.left_path_input.read(cx).value().trim().is_empty()
            && !self.right_path_input.read(cx).value().trim().is_empty()
        {
            self.load_from_inputs(cx);
        } else {
            cx.notify();
        }
    }

    fn apply_prepared_report(&mut self, prepared: PreparedSqliteReport, cx: &mut Context<Self>) {
        self.is_demo = prepared.is_demo;
        self.migration_sql = prepared.migration_sql;
        self.migration_lines = prepared.migration_lines;
        self.migration_syntax = prepared.migration_syntax;
        self.cached_patch_segments = prepared.patch_segments;
        self.report = Some(prepared.report);

        // Pick first table with data diffs as default focus, falling back to table 0.
        self.selected_table_idx = self
            .report
            .as_ref()
            .and_then(|r| {
                r.table_diffs
                    .iter()
                    .position(|t| t.has_data_changes())
                    .or_else(|| (!r.table_diffs.is_empty()).then_some(0))
            })
            .unwrap_or(0);
        self.selected_row_pos = None;
        self.rebuild_filtered_rows(cx);

        // Apply precomputed initial DDL diff (built on background thread) and cancel any stale DDL job.
        self.ddl_diff_gen = self.ddl_diff_gen.wrapping_add(1);
        self.is_loading_ddl = false;
        self.selected_schema_target = prepared.initial_schema_target;
        self.selected_ddl_row = None;
        if let Some(ddl) = prepared.initial_ddl_diff {
            self.ddl_diff_result = Some(ddl.diff_result);
            self.left_ddl_syntax = ddl.left_syntax;
            self.right_ddl_syntax = ddl.right_syntax;
            self.cached_ddl_segments = ddl.ddl_segments;
        } else {
            self.ddl_diff_result = None;
            self.left_ddl_syntax.clear();
            self.right_ddl_syntax.clear();
            self.cached_ddl_segments = Arc::from([]);
        }
        self.emit_status_and_ai(cx);

        if let Some(report) = &self.report {
            let i18n = self.rt.i18n();
            cx.emit(ViewEvent::LogOperation(format!(
                "{}: {} <-> {} (schema_changes={}, rows +{} -{} ~{})",
                i18n.pick("SQLite 对比完成", "SQLite comparison complete"),
                report.left.label,
                report.right.label,
                report.schema_diff.summary.total_changes(),
                report.data_summary.total_added_rows,
                report.data_summary.total_removed_rows,
                report.data_summary.total_modified_rows,
            )));
        }

        cx.notify();
    }

    fn emit_status_and_ai(&self, cx: &mut Context<Self>) {
        let Some(report) = &self.report else {
            return;
        };
        let i18n = self.rt.i18n();
        let schema_changes = report.schema_diff.summary.total_changes();
        let d = &report.data_summary;

        let badge = if report.is_identical() {
            Some(i18n.pick("完全一致", "Identical").to_string())
        } else if self.is_demo {
            Some(i18n.pick("取证示例", "Forensic Demo").to_string())
        } else if i18n.locale() == Locale::ZhCn {
            Some(format!(
                "右增+{} 左独-{} 改~{}",
                d.total_added_rows, d.total_removed_rows, d.total_modified_rows
            ))
        } else {
            Some(format!(
                "R+{} L-{} ~{}",
                d.total_added_rows, d.total_removed_rows, d.total_modified_rows
            ))
        };

        let summary = if i18n.locale() == Locale::ZhCn {
            format!(
                "{} <-> {} | {} {} | Schema {} | 行 右增+{} 左独-{} 改~{}",
                report.left.label,
                report.right.label,
                report.right.total_tables,
                i18n.t("sqlite.tables"),
                schema_changes,
                d.total_added_rows,
                d.total_removed_rows,
                d.total_modified_rows,
            )
        } else {
            format!(
                "{} <-> {} | {} {} | Schema {} | Rows R+{} L-{} ~{}",
                report.left.label,
                report.right.label,
                report.right.total_tables,
                i18n.t("sqlite.tables"),
                schema_changes,
                d.total_added_rows,
                d.total_removed_rows,
                d.total_modified_rows,
            )
        };

        cx.emit(ViewEvent::UpdateStatus {
            tab_id: self.tab_id,
            badge,
            summary,
            encoding_eol: Some(format!("SQLite {}", report.right.sqlite_version)),
            dirty: false,
        });

        // Provide local AI context (never transmitted until user clicks an AI action).
        let mut ai_ctx = String::with_capacity(2048);
        let _ = writeln!(
            ai_ctx,
            "SQLite Forensic Compare: {} vs {}",
            report.left.label, report.right.label
        );
        let _ = writeln!(
            ai_ctx,
            "Left SHA-256: {} (freelist={}, user_version={})",
            report.left.sha256, report.left.freelist_count, report.left.user_version
        );
        let _ = writeln!(
            ai_ctx,
            "Right SHA-256: {} (freelist={}, user_version={})",
            report.right.sha256, report.right.freelist_count, report.right.user_version
        );
        let _ = writeln!(
            ai_ctx,
            "Schema changes: {} | Row diffs: +{} added, -{} removed, ~{} modified",
            schema_changes, d.total_added_rows, d.total_removed_rows, d.total_modified_rows
        );
        for td in &report.table_diffs {
            if td.has_data_changes() || td.status != SchemaObjectStatus::Unchanged {
                let _ = writeln!(
                    ai_ctx,
                    "- Table {} ({:?}): +{} -{} ~{} (L={} R={})",
                    td.table_name,
                    td.status,
                    td.added_rows,
                    td.removed_rows,
                    td.modified_rows,
                    td.left_rows,
                    td.right_rows
                );
            }
        }
        cx.emit(ViewEvent::UpdateAiContext {
            label: format!("SQLite: {} vs {}", report.left.label, report.right.label),
            diff_text: ai_ctx,
        });
    }

    fn schedule_row_search_rebuild(&mut self, cx: &mut Context<Self>) {
        self.row_search_gen = self.row_search_gen.wrapping_add(1);
        let generation = self.row_search_gen;
        cx.spawn(async move |this, cx| {
            cx.background_executor()
                .timer(Duration::from_millis(SEARCH_DEBOUNCE_MS))
                .await;
            let _ = this.update(cx, |view, cx| {
                if view.row_search_gen != generation {
                    return;
                }
                view.rebuild_filtered_rows(cx);
                cx.notify();
            });
        })
        .detach();
    }

    fn rebuild_filtered_rows(&mut self, cx: &App) {
        self.row_search_gen = self.row_search_gen.wrapping_add(1);
        self.filtered_row_indices.clear();
        let Some(report) = &self.report else {
            self.cached_rows_segments = Arc::from([]);
            return;
        };
        let Some(td) = report.table_diffs.get(self.selected_table_idx) else {
            self.cached_rows_segments = Arc::from([]);
            return;
        };
        let query = self.row_search_input.read(cx).value().trim().to_ascii_lowercase();

        for (idx, row) in td.rows.iter().enumerate() {
            let status_ok = match self.row_filter {
                RowStatusFilter::All => true,
                RowStatusFilter::DiffsOnly => row.status != RowDiffStatus::Unchanged,
                RowStatusFilter::SameOnly => row.status == RowDiffStatus::Unchanged,
                RowStatusFilter::Added => row.status == RowDiffStatus::Added,
                RowStatusFilter::Removed => row.status == RowDiffStatus::Removed,
                RowStatusFilter::Modified => row.status == RowDiffStatus::Modified,
            };
            if !status_ok {
                continue;
            }
            if !query.is_empty() {
                let pk_match = row.pk_key.to_ascii_lowercase().contains(&query);
                let cell_match = row.cells.iter().any(|cell| {
                    cell.left
                        .as_ref()
                        .is_some_and(|v| v.display_compact().to_ascii_lowercase().contains(&query))
                        || cell
                            .right
                            .as_ref()
                            .is_some_and(|v| v.display_compact().to_ascii_lowercase().contains(&query))
                });
                if !pk_match && !cell_match {
                    continue;
                }
            }
            self.filtered_row_indices.push(idx);
        }
        if let Some(pos) = self.selected_row_pos
            && pos >= self.filtered_row_indices.len()
        {
            self.selected_row_pos = None;
        }
        let row_count = self.filtered_row_indices.len();
        self.cached_rows_segments = segments_from_statuses(
            row_count,
            self.filtered_row_indices.iter().map(|&r_idx| {
                td.rows.get(r_idx).and_then(|r| match r.status {
                    RowDiffStatus::Added => Some(DiffTrackKind::Added),
                    RowDiffStatus::Removed => Some(DiffTrackKind::Removed),
                    RowDiffStatus::Modified => Some(DiffTrackKind::Modified),
                    RowDiffStatus::Unchanged => None,
                })
            }),
        )
        .into();
    }

    fn select_table(&mut self, table_idx: usize, cx: &mut Context<Self>) {
        if self.selected_table_idx != table_idx {
            self.selected_table_idx = table_idx;
            self.selected_row_pos = None;
            self.rebuild_filtered_rows(cx);
            cx.notify();
        }
    }

    fn select_schema_target(&mut self, target: SchemaTarget, cx: &mut Context<Self>) {
        if self.selected_schema_target.as_ref() == Some(&target)
            && (self.ddl_diff_result.is_some() || self.is_loading_ddl)
        {
            return;
        }
        self.selected_schema_target = Some(target);
        self.selected_ddl_row = None;
        self.rebuild_ddl_diff(cx);
        cx.notify();
    }

    fn rebuild_ddl_diff(&mut self, cx: &mut Context<Self>) {
        self.ddl_diff_gen = self.ddl_diff_gen.wrapping_add(1);
        let generation = self.ddl_diff_gen;
        self.ddl_diff_result = None;
        self.left_ddl_syntax.clear();
        self.right_ddl_syntax.clear();
        self.cached_ddl_segments = Arc::from([]);

        let (Some(report), Some(target)) = (&self.report, &self.selected_schema_target) else {
            self.is_loading_ddl = false;
            return;
        };

        let (left_sql, right_sql) = lookup_schema_ddl(report, target);
        self.is_loading_ddl = true;
        let bg = cx
            .background_executor()
            .spawn(async move { compute_ddl_diff(&left_sql, &right_sql) });

        cx.spawn(async move |this, cx| {
            let prepared = bg.await;
            let _ = this.update(cx, |view, cx| {
                if view.ddl_diff_gen != generation {
                    return;
                }
                view.is_loading_ddl = false;
                view.ddl_diff_result = Some(prepared.diff_result);
                view.left_ddl_syntax = prepared.left_syntax;
                view.right_ddl_syntax = prepared.right_syntax;
                view.cached_ddl_segments = prepared.ddl_segments;
                cx.notify();
            });
        })
        .detach();
    }

    fn emit_selected_row_detail(&self, filtered_pos: usize, cx: &mut Context<Self>) {
        let Some(report) = &self.report else {
            return;
        };
        let Some(td) = report.table_diffs.get(self.selected_table_idx) else {
            return;
        };
        let Some(&row_idx) = self.filtered_row_indices.get(filtered_pos) else {
            return;
        };
        let Some(row) = td.rows.get(row_idx) else {
            return;
        };

        let left_text = row
            .cells
            .iter()
            .filter_map(|c| {
                c.left
                    .as_ref()
                    .map(|v| format!("{}={}", c.column, v.display_compact()))
            })
            .collect::<Vec<_>>()
            .join(" | ");
        let right_text = row
            .cells
            .iter()
            .filter_map(|c| {
                c.right
                    .as_ref()
                    .map(|v| format!("{}={}", c.column, v.display_compact()))
            })
            .collect::<Vec<_>>()
            .join(" | ");

        cx.emit(ViewEvent::UpdateLineDetail(Some(FocusedLineDetail {
            left_line: (row.status != RowDiffStatus::Added).then_some(row_idx + 1),
            right_line: (row.status != RowDiffStatus::Removed).then_some(row_idx + 1),
            left_text,
            right_text,
            left_spans: Vec::new(),
            right_spans: Vec::new(),
        })));
    }

    fn emit_ddl_row_detail(&self, row_ix: usize, cx: &mut Context<Self>) {
        let Some(diff) = &self.ddl_diff_result else {
            return;
        };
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

    fn copy_migration_sql(&self, cx: &mut Context<Self>) {
        let i18n = self.rt.i18n();
        if self.migration_sql.is_empty() {
            return;
        }
        cx.write_to_clipboard(ClipboardItem::new_string(self.migration_sql.clone()));
        let msg = i18n
            .pick(
                "已复制事务型 SQL 迁移脚本到剪贴板",
                "Copied transactional SQL migration script to clipboard",
            )
            .to_string();
        cx.emit(ViewEvent::LogOperation(msg.clone()));
        cx.emit(ViewEvent::Toast {
            is_error: false,
            message: msg,
        });
    }

    fn export_with_dialog(&mut self, fmt: ExportFormat, window: &mut Window, cx: &mut Context<Self>) {
        let Some(report) = self.report.clone() else {
            return;
        };
        let i18n = self.rt.i18n();
        let theme = self.rt.theme_id;
        let locale = self.rt.locale;

        let (title, default_name, filters) = match fmt {
            ExportFormat::SqlMigration => (
                i18n.pick("保存 SQLite 迁移 SQL 脚本", "Save SQLite Migration SQL"),
                "sqlite_migration.sql",
                SQL_EXPORT_FILTERS,
            ),
            ExportFormat::Html => (
                i18n.pick("导出 SQLite 取证 HTML 报告", "Export SQLite Forensic HTML Report"),
                "sqlite_forensic_report.html",
                HTML_EXPORT_FILTERS,
            ),
            ExportFormat::Markdown => (
                i18n.pick("导出 SQLite Markdown 报告", "Export SQLite Markdown Report"),
                "sqlite_forensic_report.md",
                MD_EXPORT_FILTERS,
            ),
            ExportFormat::Json => (
                i18n.pick("导出 SQLite JSON 报告", "Export SQLite JSON Report"),
                "sqlite_forensic_report.json",
                JSON_EXPORT_FILTERS,
            ),
        };

        save_file_async(
            title,
            default_name,
            filters,
            window,
            cx,
            move |_this, path, _window, cx| {
                let bg = cx.background_executor().spawn(async move {
                    let content_res: Result<String, String> = match fmt {
                        ExportFormat::SqlMigration => Ok(export_sql_migration_patch(&report)),
                        ExportFormat::Html => Ok(export_sqlite_html(&report, theme, locale)),
                        ExportFormat::Markdown => Ok(export_sqlite_markdown(&report)),
                        ExportFormat::Json => {
                            export_sqlite_json(&report).map_err(|e| e.to_string())
                        }
                    };
                    content_res
                        .and_then(|content| {
                            std::fs::write(&path, content.as_bytes()).map_err(|e| e.to_string())
                        })
                        .map(|()| path)
                });
                cx.spawn(async move |this, cx| {
                    let res = bg.await;
                    let _ = this.update(cx, |this, cx| {
                        let i18n = this.rt.i18n();
                        match res {
                            Ok(path) => {
                                let msg = format!(
                                    "{}: {}",
                                    i18n.pick("已导出文件", "Exported file"),
                                    path.display()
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
                                    i18n.pick("写入导出文件失败", "Failed to write exported file")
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
    // Rendering: Top Path Bar, 40px Sub-Tab Toolbar, and Forensic KPI Strip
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
                        Button::new("sqlite-browse-left")
                            .ghost()
                            .lc_icon()
                            .icon(IconName::FolderOpen)
                            .tooltip(i18n.t("file.browse"))
                            .disabled(loading)
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.browse_side(true, window, cx);
                            })),
                    ),
            )
            .child(
                Button::new("sqlite-swap-sides")
                    .ghost()
                    .lc_icon()
                    .icon(IconName::ArrowLeftRight)
                    .tooltip(i18n.t("toolbar.swap_sides"))
                    .disabled(loading)
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.swap_sides(window, cx);
                    })),
            )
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
                        Button::new("sqlite-browse-right")
                            .ghost()
                            .lc_icon()
                            .icon(IconName::FolderOpen)
                            .tooltip(i18n.t("file.browse"))
                            .disabled(loading)
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.browse_side(false, window, cx);
                            })),
                    ),
            )
            .child(
                Button::new("sqlite-compare-btn")
                    .primary()
                    .lc_action()
                    .icon(IconName::Play)
                    .label(i18n.t("sqlite.compare_now"))
                    .disabled(loading)
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.load_from_inputs(cx);
                    })),
            )
            .child(
                Button::new("sqlite-demo-btn")
                    .secondary()
                    .lc_toolbar()
                    .icon(IconName::Database)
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
        let has_report = self.report.is_some();

        let total_row_changes = self
            .report
            .as_ref()
            .map(|r| {
                r.data_summary.total_added_rows
                    + r.data_summary.total_removed_rows
                    + r.data_summary.total_modified_rows
            })
            .unwrap_or(0);
        let total_schema_changes = self
            .report
            .as_ref()
            .map(|r| r.schema_diff.summary.total_changes())
            .unwrap_or(0);
        let sql_line_count = self.migration_lines.len();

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
                        "sqlite-tab-rows",
                        SqliteSubTab::TableRows,
                        IconName::Table,
                        i18n.pick("表数据对比", "Table Row Diff"),
                        (total_row_changes > 0)
                            .then(|| (total_row_changes.to_string().into(), c.accent)),
                        cx,
                    ))
                    .child(self.render_subtab_pill(
                        "sqlite-tab-schema",
                        SqliteSubTab::SchemaDdl,
                        IconName::Layers,
                        i18n.pick("Schema 结构对比", "Schema & DDL"),
                        (total_schema_changes > 0)
                            .then(|| (total_schema_changes.to_string().into(), c.mod_fg)),
                        cx,
                    ))
                    .child(self.render_subtab_pill(
                        "sqlite-tab-sql",
                        SqliteSubTab::MigrationSql,
                        IconName::Code,
                        i18n.pick("SQL 迁移补丁", "Migration SQL"),
                        (sql_line_count > 0)
                            .then(|| (format!("{sql_line_count}L").into(), c.text_muted)),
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
                                .child(i18n.pick("移动取证示例", "Forensic Demo")),
                        )
                    })
                    .child(
                        Button::new("sqlite-export-sql")
                            .secondary()
                            .lc_toolbar()
                            .icon(IconName::Save)
                            .label(i18n.pick("导出迁移 SQL (.sql)", "Export SQL (.sql)"))
                            .disabled(!has_report)
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.export_with_dialog(ExportFormat::SqlMigration, window, cx);
                            })),
                    )
                    .child(
                        Button::new("sqlite-export-html")
                            .ghost()
                            .lc_toolbar()
                            .icon(IconName::Download)
                            .label("HTML")
                            .disabled(!has_report)
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.export_with_dialog(ExportFormat::Html, window, cx);
                            })),
                    )
                    .child(
                        Button::new("sqlite-export-md")
                            .ghost()
                            .lc_toolbar()
                            .label("MD")
                            .disabled(!has_report)
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.export_with_dialog(ExportFormat::Markdown, window, cx);
                            })),
                    )
                    .child(
                        Button::new("sqlite-export-json")
                            .ghost()
                            .lc_toolbar()
                            .label("JSON")
                            .disabled(!has_report)
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.export_with_dialog(ExportFormat::Json, window, cx);
                            })),
                    ),
            )
    }

    fn render_subtab_pill(
        &self,
        id: &'static str,
        tab: SqliteSubTab,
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

    fn render_kpi_strip(&self, report: &SqliteCompareReport) -> impl IntoElement {
        let c = self.rt.colors;
        let i18n = self.rt.i18n();
        let locale = i18n.locale();
        let s = &report.schema_diff.summary;
        let d = &report.data_summary;
        let freelist_changed = report.left.freelist_count != report.right.freelist_count
            || report.left.freelist_count > 0
            || report.right.freelist_count > 0;

        v_flex()
            .w_full()
            .flex_shrink_0()
            .px(px(12.))
            .py(px(8.))
            .gap(px(6.))
            .bg(c.surface_panel)
            // 5-card KPI row
            .child(
                h_flex()
                    .w_full()
                    .flex_shrink_0()
                    .gap(px(8.))
                    .items_stretch()
                    .child(kpi_card(
                        i18n.t("sqlite.tables"),
                        format!("L {} -> R {}", report.left.total_tables, report.right.total_tables),
                        format_side_counts_compact(
                            s.tables_added,
                            s.tables_removed,
                            s.tables_modified,
                            locale,
                        ),
                        if s.tables_added + s.tables_removed + s.tables_modified > 0 {
                            c.accent
                        } else {
                            c.text_primary
                        },
                        &c,
                    ))
                    .child(kpi_card(
                        i18n.t("sqlite.schema"),
                        format!("{}", s.total_changes()),
                        format!(
                            "Idx {} · Trg {} · View {}",
                            s.indexes_added + s.indexes_removed + s.indexes_modified,
                            s.triggers_added + s.triggers_removed + s.triggers_modified,
                            s.views_added + s.views_removed + s.views_modified,
                        ),
                        if s.total_changes() > 0 {
                            c.mod_fg
                        } else {
                            c.success
                        },
                        &c,
                    ))
                    .child(kpi_card(
                        i18n.t("sqlite.rows"),
                        if locale == Locale::ZhCn {
                            format!("右增 +{} / 左独 -{}", d.total_added_rows, d.total_removed_rows)
                        } else {
                            format!("R+{} / L-{}", d.total_added_rows, d.total_removed_rows)
                        },
                        if locale == Locale::ZhCn {
                            format!(
                                "改 ~{} · L {} -> R {} ({})",
                                d.total_modified_rows,
                                report.left.total_rows,
                                report.right.total_rows,
                                if d.any_truncated { "已截断" } else { "完整" }
                            )
                        } else {
                            format!(
                                "~{} mod · L {} -> R {} ({})",
                                d.total_modified_rows,
                                report.left.total_rows,
                                report.right.total_rows,
                                if d.any_truncated { "truncated" } else { "complete" }
                            )
                        },
                        if d.total_added_rows + d.total_removed_rows + d.total_modified_rows > 0 {
                            c.mod_fg
                        } else {
                            c.success
                        },
                        &c,
                    ))
                    .child(kpi_card(
                        i18n.pick("空闲页 (Freelist)", "Freelist Pages"),
                        format!(
                            "L {} -> R {}",
                            report.left.freelist_count, report.right.freelist_count
                        ),
                        format!(
                            "user_version: v{} -> v{}",
                            report.left.user_version, report.right.user_version
                        ),
                        if freelist_changed {
                            c.warning
                        } else {
                            c.text_primary
                        },
                        &c,
                    ))
                    .child(kpi_card(
                        i18n.pick("数据库体积", "DB Size"),
                        format!(
                            "{} -> {}",
                            format_bytes(report.left.file_size),
                            format_bytes(report.right.file_size)
                        ),
                        format!(
                            "SQLite {} · {}",
                            report.right.sqlite_version, report.right.encoding
                        ),
                        c.text_primary,
                        &c,
                    )),
            )
            // Chain-of-custody cryptographic digests (SHA-256 + BLAKE3)
            .child(
                h_flex()
                    .w_full()
                    .flex_shrink_0()
                    .gap(px(12.))
                    .px(px(8.))
                    .py(px(4.))
                    .rounded(px(4.))
                    .bg(c.surface_editor)
                    .border_1()
                    .border_color(c.border_subtle)
                    .items_center()
                    .overflow_hidden()
                    .child(
                        h_flex()
                            .flex_1()
                            .min_w_0()
                            .gap(px(6.))
                            .items_center()
                            .overflow_hidden()
                            .child(status_dot(c.del_gutter))
                            .child(
                                div()
                                    .text_size(px(11.))
                                    .text_color(c.text_secondary)
                                    .truncate()
                                    .child(format!(
                                        "L {} | SHA256:{} | B3:{}",
                                        report.left.label,
                                        short_digest(&report.left.sha256),
                                        short_digest(&report.left.blake3),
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
                            .overflow_hidden()
                            .child(status_dot(c.add_gutter))
                            .child(
                                div()
                                    .text_size(px(11.))
                                    .text_color(c.text_secondary)
                                    .truncate()
                                    .child(format!(
                                        "R {} | SHA256:{} | B3:{}",
                                        report.right.label,
                                        short_digest(&report.right.sha256),
                                        short_digest(&report.right.blake3),
                                    )),
                            ),
                    ),
            )
    }

    // ========================================================================
    // Sub-Tab 1: Table Row Data Diff
    // ========================================================================

    fn render_table_rows_tab(
        &self,
        report: &SqliteCompareReport,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let c = self.rt.colors;
        let i18n = self.rt.i18n();

        let active_table = report.table_diffs.get(self.selected_table_idx);

        h_flex()
            .flex_1()
            .min_h_0()
            .w_full()
            .overflow_hidden()
            // Left Table-List Rail
            .child(
                v_flex()
                    .w(px(264.))
                    .h_full()
                    .flex_shrink_0()
                    .min_h_0()
                    .bg(c.surface_sidebar)
                    .child(
                        h_flex()
                            .h(px(34.))
                            .w_full()
                            .flex_shrink_0()
                            .px(px(10.))
                            .items_center()
                            .justify_between()
                            .bg(c.surface_toolbar)
                            .child(
                                h_flex()
                                    .gap(px(6.))
                                    .items_center()
                                    .child(icon_16(IconName::Database, c.accent))
                                    .child(
                                        div()
                                            .text_sm()
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(c.text_primary)
                                            .child(i18n.t("sqlite.tables")),
                                    ),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(c.text_muted)
                                    .child(report.table_diffs.len().to_string()),
                            ),
                    )
                    .child(hairline_h(&c))
                    .child(
                        div()
                            .id("sqlite-table-rail-scroll")
                            .flex_1()
                            .min_h_0()
                            .w_full()
                            .overflow_y_scroll()
                            .child(v_flex().w_full().p(px(6.)).gap(px(4.)).children(
                                report.table_diffs.iter().enumerate().map(|(idx, td)| {
                                    let active = idx == self.selected_table_idx;
                                    let dot_color = schema_status_color(td.status, &c);
                                    let locale = i18n.locale();
                                    let bg = if active {
                                        c.accent_subtle
                                    } else {
                                        c.surface_panel
                                    };
                                    let border = if active {
                                        c.accent
                                    } else {
                                        c.border_subtle
                                    };

                                    v_flex()
                                        .id(("sqlite-table-item", idx))
                                        .w_full()
                                        .flex_shrink_0()
                                        .px(px(8.))
                                        .py(px(6.))
                                        .gap(px(4.))
                                        .rounded(px(5.))
                                        .bg(bg)
                                        .border_1()
                                        .border_color(border)
                                        .hover(|s| s.bg(c.surface_hover))
                                        .cursor_pointer()
                                        .on_mouse_down(
                                            MouseButton::Left,
                                            cx.listener(move |this, _, _, cx| {
                                                this.select_table(idx, cx);
                                            }),
                                        )
                                        .child(
                                            h_flex()
                                                .w_full()
                                                .items_center()
                                                .justify_between()
                                                .gap(px(6.))
                                                .child(
                                                    h_flex()
                                                        .flex_1()
                                                        .min_w_0()
                                                        .gap(px(6.))
                                                        .items_center()
                                                        .child(status_dot(dot_color))
                                                        .child(
                                                            div()
                                                                .text_xs()
                                                                .font_weight(if active {
                                                                    FontWeight::SEMIBOLD
                                                                } else {
                                                                    FontWeight::MEDIUM
                                                                })
                                                                .text_color(c.text_primary)
                                                                .truncate()
                                                                .child(td.table_name.clone()),
                                                        ),
                                                )
                                                .when(td.status != SchemaObjectStatus::Unchanged, |el| {
                                                    el.child(side_diff_badge_compact(
                                                        schema_status_to_side(td.status),
                                                        locale,
                                                        &c,
                                                    ))
                                                }),
                                        )
                                        .child(
                                            h_flex()
                                                .w_full()
                                                .items_center()
                                                .justify_between()
                                                .gap(px(4.))
                                                .child(
                                                    h_flex()
                                                        .gap(px(4.))
                                                        .items_center()
                                                        .child(mini_delta_pill(
                                                            if locale == Locale::ZhCn {
                                                                format!("右+{}", td.added_rows)
                                                            } else {
                                                                format!("R+{}", td.added_rows)
                                                            },
                                                            c.add_fg,
                                                            td.added_rows > 0,
                                                            &c,
                                                        ))
                                                        .child(mini_delta_pill(
                                                            if locale == Locale::ZhCn {
                                                                format!("左-{}", td.removed_rows)
                                                            } else {
                                                                format!("L-{}", td.removed_rows)
                                                            },
                                                            c.del_fg,
                                                            td.removed_rows > 0,
                                                            &c,
                                                        ))
                                                        .child(mini_delta_pill(
                                                            if locale == Locale::ZhCn {
                                                                format!("改~{}", td.modified_rows)
                                                            } else {
                                                                format!("~{}", td.modified_rows)
                                                            },
                                                            c.mod_fg,
                                                            td.modified_rows > 0,
                                                            &c,
                                                        )),
                                                )
                                                .child(
                                                    div()
                                                        .text_size(px(10.5))
                                                        .text_color(c.text_muted)
                                                        .child(format!(
                                                            "L{}→R{}",
                                                            td.left_rows, td.right_rows
                                                        )),
                                                ),
                                        )
                                }),
                            )),
                    ),
            )
            .child(hairline_v(&c))
            // Right Row-Diff Grid Pane
            .child(match active_table {
                Some(td) => self.render_active_table_grid(td, cx).into_any_element(),
                None => v_flex()
                    .flex_1()
                    .items_center()
                    .justify_center()
                    .child(
                        div()
                            .text_xs()
                            .text_color(c.text_muted)
                            .child(i18n.pick("此数据库无用户数据表", "No user tables in database")),
                    )
                    .into_any_element(),
            })
    }

    fn render_active_table_grid(
        &self,
        td: &lc_sqlite::TableDataDiff,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let c = self.rt.colors;
        let i18n = self.rt.i18n();
        let visible_cols = td.columns.len().min(MAX_VISIBLE_GRID_COLUMNS);
        let hidden_cols = td.columns.len().saturating_sub(visible_cols);
        let pk_label = match td.key_strategy {
            KeyStrategy::PrimaryKey => format!("PK: {}", td.pk_columns.join(", ")),
            KeyStrategy::RowId => format!(
                "Key: {} (rowid)",
                td.rowid_alias.as_deref().unwrap_or("rowid")
            ),
            KeyStrategy::RowHash => "Key: BLAKE3 row-hash".into(),
        };
        let row_count = self.filtered_row_indices.len();

        v_flex()
            .flex_1()
            .min_w_0()
            .min_h_0()
            .h_full()
            .bg(c.surface_editor)
            // Table header + PK badge + Search bar
            .child(
                h_flex()
                    .h(px(36.))
                    .w_full()
                    .flex_shrink_0()
                    .px(px(10.))
                    .gap(px(8.))
                    .bg(c.surface_panel)
                    .items_center()
                    .justify_between()
                    .child(
                        h_flex()
                            .flex_1()
                            .min_w_0()
                            .overflow_hidden()
                            .gap(px(6.))
                            .items_center()
                            .child(icon_16(IconName::Table, c.accent))
                            .child(
                                div()
                                    .text_sm()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(c.text_primary)
                                    .truncate()
                                    .child(td.table_name.clone()),
                            )
                            .child(
                                h_flex()
                                    .h(px(22.))
                                    .px(px(6.))
                                    .gap(px(4.))
                                    .rounded(px(4.))
                                    .bg(c.accent_subtle)
                                    .items_center()
                                    .flex_shrink_0()
                                    .child(icon_12(IconName::KeyRound, c.accent))
                                    .child(
                                        div()
                                            .text_size(px(11.))
                                            .line_height(relative(1.))
                                            .text_color(c.accent)
                                            .whitespace_nowrap()
                                            .child(pk_label),
                                    ),
                            )
                            .when(td.truncated, |el| {
                                el.child(status_badge(
                                    i18n.pick("已达行上限", "Truncated"),
                                    c.warning,
                                ))
                            })
                            .when(hidden_cols > 0, |el| {
                                el.child(
                                    div()
                                        .flex_shrink_0()
                                        .text_size(px(11.))
                                        .text_color(c.text_muted)
                                        .child(format!("+{hidden_cols} cols")),
                                )
                            }),
                    )
                    .child(
                        h_flex()
                            .w(px(220.))
                            .flex_shrink_0()
                            .gap(px(5.))
                            .items_center()
                            .child(icon_14(IconName::Search, c.text_muted))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .child(Input::new(&self.row_search_input).small().cleanable(true)),
                            ),
                    ),
            )
            .child(hairline_h(&c))
            // Side-explicit status filter bar
            .child(
                h_flex()
                    .h(px(36.))
                    .w_full()
                    .flex_shrink_0()
                    .px(px(10.))
                    .gap(px(5.))
                    .bg(c.surface_panel)
                    .items_center()
                    .child(self.render_row_filter_pill(
                        "sqlite-rf-all",
                        RowStatusFilter::All,
                        i18n.pick("全部", "All"),
                        td.rows.len(),
                        None,
                        cx,
                    ))
                    .child(self.render_row_filter_pill(
                        "sqlite-rf-diff",
                        RowStatusFilter::DiffsOnly,
                        i18n.pick("仅差异", "Diffs"),
                        td.added_rows + td.removed_rows + td.modified_rows,
                        None,
                        cx,
                    ))
                    .child(self.render_row_filter_pill(
                        "sqlite-rf-same",
                        RowStatusFilter::SameOnly,
                        side_diff_short(SideDiffStatus::Same, i18n.locale()),
                        td.unchanged_rows,
                        None,
                        cx,
                    ))
                    .child(self.render_row_filter_pill(
                        "sqlite-rf-add",
                        RowStatusFilter::Added,
                        side_diff_short(SideDiffStatus::RightOnly, i18n.locale()),
                        td.added_rows,
                        Some(c.add_gutter),
                        cx,
                    ))
                    .child(self.render_row_filter_pill(
                        "sqlite-rf-del",
                        RowStatusFilter::Removed,
                        side_diff_short(SideDiffStatus::LeftOnly, i18n.locale()),
                        td.removed_rows,
                        Some(c.del_gutter),
                        cx,
                    ))
                    .child(self.render_row_filter_pill(
                        "sqlite-rf-mod",
                        RowStatusFilter::Modified,
                        side_diff_short(SideDiffStatus::Modified, i18n.locale()),
                        td.modified_rows,
                        Some(c.mod_gutter),
                        cx,
                    ))
                    .child(
                        div()
                            .ml_auto()
                            .flex_shrink_0()
                            .text_xs()
                            .text_color(c.text_muted)
                            .child(format!("{row_count} rows")),
                    ),
            )
            .child(hairline_h(&c))
            // Column Headers
            .child(
                h_flex()
                    .h(px(28.))
                    .w_full()
                    .flex_shrink_0()
                    .bg(c.surface_toolbar)
                    .items_center()
                    .child(div().w(px(3.)).h_full().flex_shrink_0())
                    .child(
                        div()
                            .w(px(128.))
                            .px(px(6.))
                            .flex_shrink_0()
                            .text_xs()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(c.text_muted)
                            .child(i18n.pick("状态", "Status")),
                    )
                    .child(
                        div()
                            .w(px(110.))
                            .px(px(6.))
                            .flex_shrink_0()
                            .border_l_1()
                            .border_color(c.border_subtle)
                            .text_xs()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(c.accent)
                            .truncate()
                            .child(i18n.t("sqlite.primary_key")),
                    )
                    .children(td.columns.iter().take(visible_cols).map(|col_name| {
                        let is_pk = td.pk_columns.iter().any(|p| p == col_name);
                        div()
                            .flex_1()
                            .min_w_0()
                            .px(px(8.))
                            .border_l_1()
                            .border_color(c.border_subtle)
                            .text_xs()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(if is_pk { c.accent } else { c.text_secondary })
                            .truncate()
                            .child(col_name.clone())
                    }))
                    .child(diff_scrollbar_header_cap(&c)),
            )
            .child(hairline_h(&c))
            // Virtualized PK-aligned row grid + wide diff-overview scrollbar
            .child(if row_count == 0 {
                v_flex()
                    .flex_1()
                    .items_center()
                    .justify_center()
                    .child(
                        div()
                            .text_xs()
                            .text_color(c.text_muted)
                            .child(i18n.pick("当前筛选条件下无匹配行", "No rows match current filter")),
                    )
                    .into_any_element()
            } else {
                let cursor_ratio = self
                    .selected_row_pos
                    .map(|pos| ((pos as f32 + 0.5) / row_count as f32).clamp(0.0, 1.0));
                h_flex()
                    .flex_1()
                    .w_full()
                    .min_h_0()
                    .overflow_hidden()
                    .child(
                        div().flex_1().min_w_0().h_full().overflow_hidden().child(
                            uniform_list(
                                "sqlite-row-grid-list",
                                row_count,
                                cx.processor(|this, range: Range<usize>, _window, cx| {
                                    range
                                        .map(|pos| this.render_table_data_row(pos, cx))
                                        .collect::<Vec<_>>()
                                }),
                            )
                            .size_full()
                            .track_scroll(&self.rows_scroll),
                        ),
                    )
                    .child(render_diff_scrollbar(
                        "sqlite-rows-scrollbar",
                        &self.rows_scroll,
                        &self.rows_scrollbar_state,
                        row_count,
                        ROW_GRID_HEIGHT_PX,
                        self.cached_rows_segments.clone(),
                        cursor_ratio,
                        &c,
                        cx,
                    ))
                    .into_any_element()
            })
    }

    fn render_row_filter_pill(
        &self,
        id: &'static str,
        filter: RowStatusFilter,
        label: &'static str,
        count: usize,
        dot: Option<Hsla>,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let c = self.rt.colors;
        let active = self.row_filter == filter;
        h_flex()
            .id(id)
            .h(px(BTN_CHIP_H))
            .px(px(9.))
            .gap(px(5.))
            .flex_shrink_0()
            .rounded(px(5.))
            .bg(if active { c.accent_subtle } else { c.surface_editor })
            .border_1()
            .border_color(if active { c.accent } else { c.border_default })
            .hover(|s| s.bg(c.surface_hover))
            .cursor_pointer()
            .items_center()
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |this, _, _, cx| {
                    this.row_filter = filter;
                    this.rebuild_filtered_rows(cx);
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
            .child(
                div()
                    .text_size(px(11.))
                    .line_height(relative(1.))
                    .text_color(c.text_muted)
                    .child(count.to_string()),
            )
    }

    fn render_table_data_row(&self, filtered_pos: usize, cx: &mut Context<Self>) -> AnyElement {
        let c = self.rt.colors;
        let locale = self.rt.i18n().locale();
        let Some(report) = &self.report else {
            return div().h(px(ROW_GRID_HEIGHT_PX)).into_any_element();
        };
        let Some(td) = report.table_diffs.get(self.selected_table_idx) else {
            return div().h(px(ROW_GRID_HEIGHT_PX)).into_any_element();
        };
        let Some(&row_idx) = self.filtered_row_indices.get(filtered_pos) else {
            return div().h(px(ROW_GRID_HEIGHT_PX)).into_any_element();
        };
        let Some(row) = td.rows.get(row_idx) else {
            return div().h(px(ROW_GRID_HEIGHT_PX)).into_any_element();
        };

        let selected = self.selected_row_pos == Some(filtered_pos);
        let (row_bg, gutter_color) = match row.status {
            RowDiffStatus::Added => (c.add_bg, c.add_gutter),
            RowDiffStatus::Removed => (c.del_bg, c.del_gutter),
            RowDiffStatus::Modified => (c.mod_bg, c.mod_gutter),
            RowDiffStatus::Unchanged => (
                if filtered_pos.is_multiple_of(2) {
                    c.surface_editor
                } else {
                    c.surface_panel
                },
                c.border_subtle,
            ),
        };
        let bg = if selected { c.selection_bg } else { row_bg };
        let visible_cols = td.columns.len().min(MAX_VISIBLE_GRID_COLUMNS);

        h_flex()
            .id(("sqlite-data-row", filtered_pos))
            .h(px(ROW_GRID_HEIGHT_PX))
            .w_full()
            .bg(bg)
            .border_b_1()
            .border_color(c.border_subtle)
            .hover(|s| s.bg(c.surface_hover))
            .cursor_pointer()
            .items_center()
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |this, _, _, cx| {
                    this.selected_row_pos = Some(filtered_pos);
                    this.emit_selected_row_detail(filtered_pos, cx);
                    cx.notify();
                }),
            )
            .child(div().w(px(3.)).h_full().bg(gutter_color).flex_shrink_0())
            .child(
                div()
                    .w(px(128.))
                    .px(px(4.))
                    .flex_shrink_0()
                    .child(side_diff_badge(row_status_to_side(row.status), locale, &c)),
            )
            .child(
                div()
                    .w(px(110.))
                    .px(px(6.))
                    .flex_shrink_0()
                    .border_l_1()
                    .border_color(c.border_subtle)
                    .text_size(px(11.))
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(c.text_primary)
                    .truncate()
                    .child(row.pk_key.clone()),
            )
            .children(row.cells.iter().take(visible_cols).map(|cell| {
                let (cell_text, text_color, cell_bg) = format_cell_for_grid(row.status, cell, &c);
                let mut cell_div = div()
                    .flex_1()
                    .min_w_0()
                    .h_full()
                    .px(px(8.))
                    .flex()
                    .items_center()
                    .border_l_1()
                    .border_color(c.border_subtle)
                    .text_size(px(11.))
                    .text_color(text_color)
                    .overflow_hidden();
                if let Some(bg_c) = cell_bg {
                    cell_div = cell_div.bg(bg_c);
                }
                cell_div.child(div().truncate().child(cell_text))
            }))
            .into_any_element()
    }

    // ========================================================================
    // Sub-Tab 2: Schema & DDL Diff
    // ========================================================================

    fn render_schema_ddl_tab(
        &self,
        report: &SqliteCompareReport,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let c = self.rt.colors;
        let i18n = self.rt.i18n();
        let selected_table_schema = self.selected_schema_target.as_ref().and_then(|t| {
            (t.kind == SchemaObjectKind::Table)
                .then(|| report.schema_diff.table_diff(&t.name))
                .flatten()
        });
        let ddl_row_count = self
            .ddl_diff_result
            .as_ref()
            .map(|d| d.rows.len())
            .unwrap_or(0);

        h_flex()
            .flex_1()
            .min_h_0()
            .w_full()
            .overflow_hidden()
            // Left Schema Navigator Rail (Tables / Indexes / Triggers / Views)
            .child(
                v_flex()
                    .w(px(264.))
                    .h_full()
                    .flex_shrink_0()
                    .min_h_0()
                    .bg(c.surface_sidebar)
                    .child(
                        div()
                            .id("sqlite-schema-rail-scroll")
                            .flex_1()
                            .min_h_0()
                            .w_full()
                            .overflow_y_scroll()
                            .child(
                                v_flex()
                                    .w_full()
                                    .p(px(8.))
                                    .gap(px(10.))
                                    .child(self.render_schema_group(
                                        i18n.t("sqlite.tables"),
                                        SchemaObjectKind::Table,
                                        report
                                            .schema_diff
                                            .tables
                                            .iter()
                                            .map(|t| (t.name.as_str(), t.status))
                                            .collect(),
                                        cx,
                                    ))
                                    .child(self.render_schema_group(
                                        i18n.t("sqlite.indexes"),
                                        SchemaObjectKind::Index,
                                        report
                                            .schema_diff
                                            .indexes
                                            .iter()
                                            .map(|i| (i.name.as_str(), i.status))
                                            .collect(),
                                        cx,
                                    ))
                                    .child(self.render_schema_group(
                                        i18n.t("sqlite.triggers"),
                                        SchemaObjectKind::Trigger,
                                        report
                                            .schema_diff
                                            .triggers
                                            .iter()
                                            .map(|t| (t.name.as_str(), t.status))
                                            .collect(),
                                        cx,
                                    ))
                                    .child(self.render_schema_group(
                                        i18n.t("sqlite.views"),
                                        SchemaObjectKind::View,
                                        report
                                            .schema_diff
                                            .views
                                            .iter()
                                            .map(|v| (v.name.as_str(), v.status))
                                            .collect(),
                                        cx,
                                    )),
                            ),
                    ),
            )
            .child(hairline_v(&c))
            // Right Column Deltas + Side-by-Side SQL DDL Diff
            .child(
                v_flex()
                    .flex_1()
                    .min_w_0()
                    .min_h_0()
                    .h_full()
                    .bg(c.surface_editor)
                    // Column-level diff card when a Table is selected
                    .when_some(selected_table_schema, |el, td| {
                        el.child(
                            v_flex()
                                .w_full()
                                .flex_shrink_0()
                                .p(px(10.))
                                .gap(px(6.))
                                .bg(c.surface_panel)
                                .child(
                                    h_flex()
                                        .w_full()
                                        .items_center()
                                        .justify_between()
                                        .child(
                                            h_flex()
                                                .gap(px(6.))
                                                .items_center()
                                                .child(icon_16(IconName::Table, c.accent))
                                                .child(
                                                    div()
                                                        .text_sm()
                                                        .font_weight(FontWeight::SEMIBOLD)
                                                        .text_color(c.text_primary)
                                                        .child(format!(
                                                            "{} — {}",
                                                            td.name,
                                                            i18n.pick("列结构与外键", "Columns & Foreign Keys")
                                                        )),
                                                ),
                                        )
                                        .child(side_diff_badge(
                                            schema_status_to_side(td.status),
                                            i18n.locale(),
                                            &c,
                                        )),
                                )
                                .child(
                                    div()
                                        .id("sqlite-col-delta-scroll")
                                        .w_full()
                                        .max_h(px(164.))
                                        .overflow_y_scroll()
                                        .rounded(px(5.))
                                        .bg(c.surface_editor)
                                        .border_1()
                                        .border_color(c.border_default)
                                        .child(v_flex().w_full().children(
                                            td.column_diffs.iter().enumerate().map(|(ci, cd)| {
                                                let row_bg = match cd.status {
                                                    ColumnDiffStatus::Added => c.add_bg,
                                                    ColumnDiffStatus::Removed => c.del_bg,
                                                    ColumnDiffStatus::Modified => c.mod_bg,
                                                    ColumnDiffStatus::Unchanged => c.surface_editor,
                                                };
                                                let type_desc = match (&cd.left, &cd.right) {
                                                    (Some(l), Some(r)) if cd.status == ColumnDiffStatus::Modified => {
                                                        if cd.changes.is_empty() {
                                                            format!("{} -> {}", format_col_spec(l), format_col_spec(r))
                                                        } else {
                                                            cd.changes.join("; ")
                                                        }
                                                    }
                                                    (_, Some(r)) => format_col_spec(r),
                                                    (Some(l), None) => format_col_spec(l),
                                                    (None, None) => "-".into(),
                                                };
                                                h_flex()
                                                    .id(("sqlite-col-diff", ci))
                                                    .w_full()
                                                    .flex_shrink_0()
                                                    .px(px(8.))
                                                    .py(px(4.))
                                                    .gap(px(8.))
                                                    .bg(row_bg)
                                                    .border_b_1()
                                                    .border_color(c.border_subtle)
                                                    .items_center()
                                                    .child(
                                                        div()
                                                            .w(px(124.))
                                                            .flex_shrink_0()
                                                            .child(side_diff_badge(
                                                                col_status_to_side(cd.status),
                                                                i18n.locale(),
                                                                &c,
                                                            )),
                                                    )
                                                    .child(
                                                        div()
                                                            .w(px(148.))
                                                            .flex_shrink_0()
                                                            .text_xs()
                                                            .font_weight(FontWeight::MEDIUM)
                                                            .text_color(c.text_primary)
                                                            .truncate()
                                                            .child(cd.name.clone()),
                                                    )
                                                    .child(
                                                        div()
                                                            .flex_1()
                                                            .min_w_0()
                                                            .text_size(px(11.))
                                                            .text_color(c.text_secondary)
                                                            .truncate()
                                                            .child(type_desc),
                                                    )
                                            }),
                                        )),
                                )
                                .when(!td.right_foreign_keys.is_empty() || !td.left_foreign_keys.is_empty(), |box_el| {
                                    let fk_list = if !td.right_foreign_keys.is_empty() {
                                        &td.right_foreign_keys
                                    } else {
                                        &td.left_foreign_keys
                                    };
                                    box_el.child(
                                        h_flex()
                                            .flex_wrap()
                                            .gap(px(6.))
                                            .items_center()
                                            .children(fk_list.iter().map(|fk| {
                                                div()
                                                    .px(px(6.))
                                                    .py(px(2.))
                                                    .rounded(px(4.))
                                                    .bg(c.surface_editor)
                                                    .border_1()
                                                    .border_color(if td.foreign_keys_changed {
                                                        c.mod_fg
                                                    } else {
                                                        c.border_subtle
                                                    })
                                                    .text_size(px(10.))
                                                    .text_color(c.text_secondary)
                                                    .child(format!(
                                                        "FK: {} -> {}.{}",
                                                        fk.from_column,
                                                        fk.ref_table,
                                                        fk.to_column.as_deref().unwrap_or("PK")
                                                    ))
                                            })),
                                    )
                                }),
                        )
                        .child(hairline_h(&c))
                    })
                    // DDL Pane Header
                    .child(
                        h_flex()
                            .h(px(28.))
                            .w_full()
                            .flex_shrink_0()
                            .bg(c.surface_toolbar)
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
                                                "{} DDL ({})",
                                                i18n.pick("左侧", "Left"),
                                                self.selected_schema_target
                                                    .as_ref()
                                                    .map(|t| t.name.as_str())
                                                    .unwrap_or("-")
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
                                                "{} DDL (SQL)",
                                                i18n.pick("右侧", "Right")
                                            )),
                                    ),
                            )
                            .child(diff_scrollbar_header_cap(&c)),
                    )
                    .child(hairline_h(&c))
                    // Side-by-side SQL syntax-highlighted DDL uniform_list + wide diff scrollbar
                    .child(if ddl_row_count == 0 {
                        v_flex()
                            .flex_1()
                            .items_center()
                            .justify_center()
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(c.text_muted)
                                    .child(if self.is_loading_ddl {
                                        i18n.pick("正在生成 SQL DDL 对比…", "Computing SQL DDL diff...")
                                    } else {
                                        i18n.pick("选择左侧 Schema 对象以查看 SQL DDL 对比", "Select a schema object to inspect SQL DDL diff")
                                    }),
                            )
                            .into_any_element()
                    } else {
                        let cursor_ratio = self
                            .selected_ddl_row
                            .map(|ix| ((ix as f32 + 0.5) / ddl_row_count as f32).clamp(0.0, 1.0));
                        h_flex()
                            .flex_1()
                            .w_full()
                            .min_h_0()
                            .overflow_hidden()
                            .child(
                                div().flex_1().min_w_0().h_full().overflow_hidden().child(
                                    uniform_list(
                                        "sqlite-ddl-diff-list",
                                        ddl_row_count,
                                        cx.processor(|this, range: Range<usize>, _window, cx| {
                                            range
                                                .map(|ix| this.render_ddl_diff_row(ix, cx))
                                                .collect::<Vec<_>>()
                                        }),
                                    )
                                    .size_full()
                                    .track_scroll(&self.ddl_scroll),
                                ),
                            )
                            .child(render_diff_scrollbar(
                                "sqlite-ddl-scrollbar",
                                &self.ddl_scroll,
                                &self.ddl_scrollbar_state,
                                ddl_row_count,
                                DDL_ROW_HEIGHT_PX,
                                self.cached_ddl_segments.clone(),
                                cursor_ratio,
                                &c,
                                cx,
                            ))
                            .into_any_element()
                    }),
            )
    }

    fn render_schema_group(
        &self,
        heading: &'static str,
        kind: SchemaObjectKind,
        items: Vec<(&str, SchemaObjectStatus)>,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let c = self.rt.colors;
        let i18n = self.rt.i18n();
        let count = items.len();

        v_flex()
            .w_full()
            .flex_shrink_0()
            .gap(px(3.))
            .child(
                h_flex()
                    .w_full()
                    .px(px(4.))
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .text_size(px(11.))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(c.text_secondary)
                            .child(heading),
                    )
                    .child(
                        div()
                            .text_size(px(10.))
                            .text_color(c.text_muted)
                            .child(count.to_string()),
                    ),
            )
            .when(items.is_empty(), |el| {
                el.child(
                    div()
                        .px(px(6.))
                        .py(px(2.))
                        .text_size(px(11.))
                        .text_color(c.text_muted)
                        .child(i18n.pick("无", "None")),
                )
            })
            .children(items.into_iter().enumerate().map(|(idx, (name, status))| {
                let target = SchemaTarget {
                    kind,
                    name: name.to_string(),
                };
                let active = self.selected_schema_target.as_ref() == Some(&target);
                let dot_color = schema_status_color(status, &c);
                let label = name.to_string();
                let id_key = format!("sqlite-schema-{}-{idx}", kind.as_str());

                h_flex()
                    .id(SharedString::from(id_key))
                    .w_full()
                    .flex_shrink_0()
                    .px(px(8.))
                    .py(px(5.))
                    .gap(px(6.))
                    .rounded(px(4.))
                    .bg(if active { c.accent_subtle } else { c.surface_panel })
                    .border_1()
                    .border_color(if active { c.accent } else { c.border_subtle })
                    .hover(|s| s.bg(c.surface_hover))
                    .cursor_pointer()
                    .items_center()
                    .justify_between()
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(move |this, _, _, cx| {
                            this.select_schema_target(target.clone(), cx);
                        }),
                    )
                    .child(
                        h_flex()
                            .flex_1()
                            .min_w_0()
                            .gap(px(6.))
                            .items_center()
                            .child(status_dot(dot_color))
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(c.text_primary)
                                    .truncate()
                                    .child(label),
                            ),
                    )
                    .when(status != SchemaObjectStatus::Unchanged, |el| {
                        el.child(side_diff_badge_compact(
                            schema_status_to_side(status),
                            i18n.locale(),
                            &c,
                        ))
                    })
            }))
    }

    fn render_ddl_diff_row(&self, row_ix: usize, cx: &mut Context<Self>) -> AnyElement {
        let c = self.rt.colors;
        let Some(diff) = &self.ddl_diff_result else {
            return div().h(px(DDL_ROW_HEIGHT_PX)).into_any_element();
        };
        let Some(row) = diff.rows.get(row_ix) else {
            return div().h(px(DDL_ROW_HEIGHT_PX)).into_any_element();
        };
        let is_selected = self.selected_ddl_row == Some(row_ix);
        let (l_bg, l_gutter) = ddl_side_colors(row, true, is_selected, &c);
        let (r_bg, r_gutter) = ddl_side_colors(row, false, is_selected, &c);

        let left_syn = row
            .left_line
            .and_then(|l| self.left_ddl_syntax.get(l))
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let right_syn = row
            .right_line
            .and_then(|r| self.right_ddl_syntax.get(r))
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
            .id(("sqlite-ddl-row", row_ix))
            .h(px(DDL_ROW_HEIGHT_PX))
            .w_full()
            .items_center()
            .cursor_pointer()
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |this, _, _, cx| {
                    this.selected_ddl_row = Some(row_ix);
                    this.emit_ddl_row_detail(row_ix, cx);
                    cx.notify();
                }),
            )
            // Left DDL pane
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
                            .w(px(36.))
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
                            .child(row.left_line.map(|n| (n + 1).to_string()).unwrap_or_default()),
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
            // Right DDL pane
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
                            .w(px(36.))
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
                            .child(row.right_line.map(|n| (n + 1).to_string()).unwrap_or_default()),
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
    // Sub-Tab 3: Transactional SQL Migration Patch
    // ========================================================================

    fn render_migration_sql_tab(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let c = self.rt.colors;
        let i18n = self.rt.i18n();
        let line_count = self.migration_lines.len();
        let byte_len = self.migration_sql.len();

        v_flex()
            .flex_1()
            .min_h_0()
            .w_full()
            .bg(c.surface_editor)
            .child(
                h_flex()
                    .h(px(40.))
                    .w_full()
                    .flex_shrink_0()
                    .px(px(12.))
                    .gap(px(8.))
                    .bg(c.surface_panel)
                    .items_center()
                    .justify_between()
                    .child(
                        h_flex()
                            .gap(px(8.))
                            .items_center()
                            .child(icon_16(IconName::Code, c.accent))
                            .child(
                                div()
                                    .text_sm()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(c.text_primary)
                                    .child(i18n.pick(
                                        "事务型 SQL 迁移补丁 (Left -> Right)",
                                        "Transactional SQL Migration Patch (Left -> Right)",
                                    )),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(c.text_muted)
                                    .child(format!(
                                        "{line_count} {} · {}",
                                        i18n.pick("行", "lines"),
                                        format_bytes(byte_len as u64)
                                    )),
                            ),
                    )
                    .child(
                        h_flex()
                            .gap(px(6.))
                            .items_center()
                            .child(
                                Button::new("sqlite-copy-sql")
                                    .secondary()
                                    .lc_toolbar()
                                    .icon(IconName::ClipboardPaste)
                                    .label(i18n.pick("复制 SQL", "Copy SQL"))
                                    .disabled(self.migration_sql.is_empty())
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.copy_migration_sql(cx);
                                    })),
                            )
                            .child(
                                Button::new("sqlite-save-sql")
                                    .primary()
                                    .lc_action()
                                    .icon(IconName::Save)
                                    .label(i18n.t("sqlite.export_sql"))
                                    .disabled(self.migration_sql.is_empty())
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.export_with_dialog(
                                            ExportFormat::SqlMigration,
                                            window,
                                            cx,
                                        );
                                    })),
                            ),
                    ),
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
                                "sqlite-patch-sql-list",
                                line_count,
                                cx.processor(|this, range: Range<usize>, _window, _cx| {
                                    range
                                        .map(|ix| this.render_patch_sql_line(ix))
                                        .collect::<Vec<_>>()
                                }),
                            )
                            .size_full()
                            .track_scroll(&self.patch_scroll),
                        ),
                    )
                    .child(render_diff_scrollbar(
                        "sqlite-patch-scrollbar",
                        &self.patch_scroll,
                        &self.patch_scrollbar_state,
                        line_count,
                        SQL_PATCH_ROW_HEIGHT_PX,
                        self.cached_patch_segments.clone(),
                        None,
                        &c,
                        cx,
                    )),
            )
    }

    fn render_patch_sql_line(&self, line_ix: usize) -> AnyElement {
        let c = self.rt.colors;
        let line_text = self
            .migration_lines
            .get(line_ix)
            .map(String::as_str)
            .unwrap_or("");
        let spans = self
            .migration_syntax
            .get(line_ix)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let styled = build_styled_code_line(line_text, spans, &[], c.text_primary, &c.syntax);

        let trimmed = line_text.trim_start();
        let gutter = if trimmed.starts_with("INSERT") || trimmed.starts_with("CREATE") {
            c.add_gutter
        } else if trimmed.starts_with("DELETE") || trimmed.starts_with("DROP") {
            c.del_gutter
        } else if trimmed.starts_with("UPDATE") || trimmed.starts_with("ALTER") {
            c.mod_gutter
        } else {
            c.border_subtle
        };

        h_flex()
            .id(("sqlite-sql-line", line_ix))
            .h(px(SQL_PATCH_ROW_HEIGHT_PX))
            .w_full()
            .items_center()
            .bg(c.surface_editor)
            .child(div().w(px(3.)).h_full().bg(gutter).flex_shrink_0())
            .child(
                div()
                    .w(px(46.))
                    .h_full()
                    .px(px(8.))
                    .flex_shrink_0()
                    .flex()
                    .items_center()
                    .justify_end()
                    .bg(c.surface_gutter)
                    .border_r_1()
                    .border_color(c.border_subtle)
                    .text_size(px(11.))
                    .text_color(c.text_muted)
                    .child((line_ix + 1).to_string()),
            )
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .px(px(10.))
                    .text_size(px(12.))
                    .text_color(c.text_primary)
                    .whitespace_nowrap()
                    .overflow_hidden()
                    .child(styled),
            )
            .into_any_element()
    }

    fn render_empty_or_status_body(&self) -> impl IntoElement {
        let c = self.rt.colors;
        let i18n = self.rt.i18n();

        v_flex()
            .flex_1()
            .min_h_0()
            .w_full()
            .items_center()
            .justify_center()
            .p(px(24.))
            .child(
                v_flex()
                    .w(px(460.))
                    .p(px(20.))
                    .gap(px(10.))
                    .rounded(px(8.))
                    .bg(c.surface_panel)
                    .border_1()
                    .border_color(if self.last_error.is_some() {
                        c.danger
                    } else {
                        c.border_default
                    })
                    .child(
                        h_flex()
                            .gap(px(8.))
                            .items_center()
                            .child(icon_16(
                                if self.is_loading {
                                    IconName::RefreshCw
                                } else if self.last_error.is_some() {
                                    IconName::TriangleAlert
                                } else {
                                    IconName::Database
                                },
                                if self.last_error.is_some() {
                                    c.danger
                                } else {
                                    c.accent
                                },
                            ))
                            .child(
                                div()
                                    .text_sm()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(c.text_primary)
                                    .child(if self.is_loading {
                                        i18n.pick("正在解析 SQLite 数据库...", "Inspecting SQLite Databases...")
                                    } else if self.last_error.is_some() {
                                        i18n.pick("SQLite 对比失败", "SQLite Comparison Failed")
                                    } else {
                                        i18n.t("sqlite.title")
                                    }),
                            ),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(if self.last_error.is_some() {
                                c.del_fg
                            } else {
                                c.text_secondary
                            })
                            .child(self.last_error.clone().unwrap_or_else(|| {
                                i18n.pick(
                                    "选择两个 .db / .sqlite / .sqlite3 / .db3 数据库文件，或点击“加载示例”体验移动取证数据库结构与行级对比。",
                                    "Choose two .db / .sqlite / .sqlite3 / .db3 database files, or click Load Demo to inspect the mobile forensic database pair.",
                                )
                                .to_string()
                            })),
                    ),
            )
    }
}

impl Render for SqliteView {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let c = self.rt.colors;

        v_flex()
            .size_full()
            .min_h_0()
            .bg(c.surface_editor)
            .child(self.render_path_bar(cx))
            .child(hairline_h(&c))
            .child(self.render_toolbar(cx))
            .child(hairline_h(&c))
            .child(match &self.report {
                Some(report) => v_flex()
                    .flex_1()
                    .min_h_0()
                    .w_full()
                    .child(self.render_kpi_strip(report))
                    .child(hairline_h(&c))
                    .child(match self.active_tab {
                        SqliteSubTab::TableRows => {
                            self.render_table_rows_tab(report, cx).into_any_element()
                        }
                        SqliteSubTab::SchemaDdl => {
                            self.render_schema_ddl_tab(report, cx).into_any_element()
                        }
                        SqliteSubTab::MigrationSql => {
                            self.render_migration_sql_tab(cx).into_any_element()
                        }
                    })
                    .into_any_element(),
                None => self.render_empty_or_status_body().into_any_element(),
            })
    }
}

// ============================================================================
// Helper Functions
// ============================================================================

fn compute_ddl_diff(left_sql: &str, right_sql: &str) -> PreparedDdlDiff {
    let diff_result = diff_text_default(left_sql, right_sql);
    let left_lines: Vec<&str> = left_sql.lines().collect();
    let right_lines: Vec<&str> = right_sql.lines().collect();
    let left_syntax = highlight_lines("sql", &left_lines);
    let right_syntax = highlight_lines("sql", &right_lines);
    let ddl_segments = segments_from_diff_kinds(
        diff_result.rows.len(),
        diff_result.rows.iter().map(|r| (r.kind, false)),
    )
    .into();
    PreparedDdlDiff {
        diff_result,
        left_syntax,
        right_syntax,
        ddl_segments,
    }
}

fn compute_patch_segments(migration_lines: &[String]) -> Arc<[DiffTrackSegment]> {
    segments_from_statuses(
        migration_lines.len(),
        migration_lines.iter().map(|line| {
            let trimmed = line.trim_start();
            if trimmed.starts_with("INSERT") || trimmed.starts_with("CREATE") {
                Some(DiffTrackKind::Added)
            } else if trimmed.starts_with("DELETE") || trimmed.starts_with("DROP") {
                Some(DiffTrackKind::Removed)
            } else if trimmed.starts_with("UPDATE") || trimmed.starts_with("ALTER") {
                Some(DiffTrackKind::Modified)
            } else {
                None
            }
        }),
    )
    .into()
}

fn prepare_sqlite_report(report: SqliteCompareReport, is_demo: bool) -> PreparedSqliteReport {
    let migration_sql = export_sql_migration_patch(&report);
    let migration_lines: Vec<String> = migration_sql.lines().map(ToString::to_string).collect();
    let line_refs: Vec<&str> = migration_lines.iter().map(String::as_str).collect();
    let migration_syntax = highlight_lines("sql", &line_refs);
    let patch_segments = compute_patch_segments(&migration_lines);
    let initial_schema_target = pick_initial_schema_target(&report);
    let initial_ddl_diff = initial_schema_target.as_ref().map(|target| {
        let (left_sql, right_sql) = lookup_schema_ddl(&report, target);
        compute_ddl_diff(&left_sql, &right_sql)
    });
    PreparedSqliteReport {
        report,
        migration_sql,
        migration_lines,
        migration_syntax,
        patch_segments,
        initial_schema_target,
        initial_ddl_diff,
        is_demo,
    }
}

fn pick_initial_schema_target(report: &SqliteCompareReport) -> Option<SchemaTarget> {
    if let Some(t) = report
        .schema_diff
        .tables
        .iter()
        .find(|t| t.status != SchemaObjectStatus::Unchanged)
    {
        return Some(SchemaTarget {
            kind: SchemaObjectKind::Table,
            name: t.name.clone(),
        });
    }
    if let Some(t) = report.schema_diff.tables.first() {
        return Some(SchemaTarget {
            kind: SchemaObjectKind::Table,
            name: t.name.clone(),
        });
    }
    report.schema_diff.indexes.first().map(|i| SchemaTarget {
        kind: SchemaObjectKind::Index,
        name: i.name.clone(),
    })
}

fn lookup_schema_ddl(report: &SqliteCompareReport, target: &SchemaTarget) -> (String, String) {
    match target.kind {
        SchemaObjectKind::Table => report
            .schema_diff
            .table_diff(&target.name)
            .map(|t| {
                (
                    t.left_sql.clone().unwrap_or_default(),
                    t.right_sql.clone().unwrap_or_default(),
                )
            })
            .unwrap_or_default(),
        SchemaObjectKind::Index => report
            .schema_diff
            .indexes
            .iter()
            .find(|o| o.name == target.name)
            .map(|o| {
                (
                    o.left_sql.clone().unwrap_or_default(),
                    o.right_sql.clone().unwrap_or_default(),
                )
            })
            .unwrap_or_default(),
        SchemaObjectKind::Trigger => report
            .schema_diff
            .triggers
            .iter()
            .find(|o| o.name == target.name)
            .map(|o| {
                (
                    o.left_sql.clone().unwrap_or_default(),
                    o.right_sql.clone().unwrap_or_default(),
                )
            })
            .unwrap_or_default(),
        SchemaObjectKind::View => report
            .schema_diff
            .views
            .iter()
            .find(|o| o.name == target.name)
            .map(|o| {
                (
                    o.left_sql.clone().unwrap_or_default(),
                    o.right_sql.clone().unwrap_or_default(),
                )
            })
            .unwrap_or_default(),
    }
}

fn format_cell_for_grid(
    row_status: RowDiffStatus,
    cell: &lc_sqlite::CellDiff,
    c: &DiffThemeColors,
) -> (String, Hsla, Option<Hsla>) {
    match row_status {
        RowDiffStatus::Added => {
            let text = cell
                .right
                .as_ref()
                .map(SqlCellValue::display_compact)
                .unwrap_or_else(|| "-".into());
            let fg = if matches!(cell.right, Some(SqlCellValue::Null)) {
                c.text_muted
            } else {
                c.add_fg
            };
            (text, fg, None)
        }
        RowDiffStatus::Removed => {
            let text = cell
                .left
                .as_ref()
                .map(SqlCellValue::display_compact)
                .unwrap_or_else(|| "-".into());
            let fg = if matches!(cell.left, Some(SqlCellValue::Null)) {
                c.text_muted
            } else {
                c.del_fg
            };
            (text, fg, None)
        }
        RowDiffStatus::Modified => {
            if cell.changed {
                let l = cell
                    .left
                    .as_ref()
                    .map(SqlCellValue::display_compact)
                    .unwrap_or_else(|| "<absent>".into());
                let r = cell
                    .right
                    .as_ref()
                    .map(SqlCellValue::display_compact)
                    .unwrap_or_else(|| "<absent>".into());
                (format!("{l} -> {r}"), c.mod_fg, Some(c.mod_word))
            } else {
                let val = cell.right.as_ref().or(cell.left.as_ref());
                let text = val
                    .map(SqlCellValue::display_compact)
                    .unwrap_or_else(|| "-".into());
                let fg = if matches!(val, Some(SqlCellValue::Null)) {
                    c.text_muted
                } else {
                    c.text_primary
                };
                (text, fg, None)
            }
        }
        RowDiffStatus::Unchanged => {
            let val = cell.right.as_ref().or(cell.left.as_ref());
            let text = val
                .map(SqlCellValue::display_compact)
                .unwrap_or_else(|| "-".into());
            let fg = if matches!(val, Some(SqlCellValue::Null)) {
                c.text_muted
            } else {
                c.text_primary
            };
            (text, fg, None)
        }
    }
}

fn format_col_spec(col: &lc_sqlite::ColumnSchema) -> String {
    let mut parts = Vec::new();
    if !col.col_type.is_empty() {
        parts.push(col.col_type.clone());
    } else {
        parts.push("ANY".into());
    }
    if col.notnull {
        parts.push("NOT NULL".into());
    }
    if let Some(d) = &col.default_value {
        parts.push(format!("DEFAULT {d}"));
    }
    if col.pk_order > 0 {
        parts.push(format!("PK#{}", col.pk_order));
    }
    parts.join(" ")
}

fn kpi_card(
    label: impl Into<SharedString>,
    value: impl Into<SharedString>,
    sub: impl Into<SharedString>,
    value_color: Hsla,
    c: &DiffThemeColors,
) -> impl IntoElement {
    v_flex()
        .flex_1()
        .min_w_0()
        .px(px(10.))
        .py(px(8.))
        .gap(px(3.))
        .rounded(px(6.))
        .bg(c.surface_editor)
        .border_1()
        .border_color(c.border_default)
        .child(
            div()
                .text_size(px(11.))
                .text_color(c.text_muted)
                .truncate()
                .child(label.into()),
        )
        .child(
            div()
                .text_sm()
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(value_color)
                .truncate()
                .child(value.into()),
        )
        .child(
            div()
                .text_size(px(11.))
                .text_color(c.text_secondary)
                .truncate()
                .child(sub.into()),
        )
}

fn status_badge(label: &'static str, color: Hsla) -> impl IntoElement {
    div()
        .h(px(20.))
        .px(px(6.))
        .rounded(px(4.))
        .bg(color.opacity(0.18))
        .flex()
        .items_center()
        .text_size(px(10.5))
        .line_height(relative(1.))
        .font_weight(FontWeight::SEMIBOLD)
        .text_color(color)
        .flex_shrink_0()
        .whitespace_nowrap()
        .child(label)
}

fn mini_delta_pill(
    label: String,
    color: Hsla,
    active: bool,
    c: &DiffThemeColors,
) -> impl IntoElement {
    div()
        .h(px(18.))
        .px(px(5.))
        .rounded(px(4.))
        .flex()
        .items_center()
        .bg(if active {
            color.opacity(0.16)
        } else {
            c.surface_editor
        })
        .text_size(px(10.5))
        .line_height(relative(1.))
        .text_color(if active { color } else { c.text_muted })
        .whitespace_nowrap()
        .child(label)
}

fn schema_status_color(status: SchemaObjectStatus, c: &DiffThemeColors) -> Hsla {
    match status {
        SchemaObjectStatus::Added => c.add_fg,
        SchemaObjectStatus::Removed => c.del_fg,
        SchemaObjectStatus::Modified => c.mod_fg,
        SchemaObjectStatus::Unchanged => c.text_muted,
    }
}

fn schema_status_to_side(status: SchemaObjectStatus) -> SideDiffStatus {
    match status {
        SchemaObjectStatus::Added => SideDiffStatus::RightOnly,
        SchemaObjectStatus::Removed => SideDiffStatus::LeftOnly,
        SchemaObjectStatus::Modified => SideDiffStatus::Modified,
        SchemaObjectStatus::Unchanged => SideDiffStatus::Same,
    }
}

fn row_status_to_side(status: RowDiffStatus) -> SideDiffStatus {
    match status {
        RowDiffStatus::Added => SideDiffStatus::RightOnly,
        RowDiffStatus::Removed => SideDiffStatus::LeftOnly,
        RowDiffStatus::Modified => SideDiffStatus::Modified,
        RowDiffStatus::Unchanged => SideDiffStatus::Same,
    }
}

fn col_status_to_side(status: ColumnDiffStatus) -> SideDiffStatus {
    match status {
        ColumnDiffStatus::Added => SideDiffStatus::RightOnly,
        ColumnDiffStatus::Removed => SideDiffStatus::LeftOnly,
        ColumnDiffStatus::Modified => SideDiffStatus::Modified,
        ColumnDiffStatus::Unchanged => SideDiffStatus::Same,
    }
}

fn format_side_counts_compact(
    right_added: usize,
    left_only: usize,
    modified: usize,
    locale: Locale,
) -> String {
    if locale == Locale::ZhCn {
        format!("右增 +{right_added} / 左独 -{left_only} / 改 ~{modified}")
    } else {
        format!("R+{right_added} / L-{left_only} / ~{modified}")
    }
}

fn ddl_side_colors(
    row: &AlignedRow,
    is_left: bool,
    selected: bool,
    c: &DiffThemeColors,
) -> (Hsla, Hsla) {
    if selected {
        return (c.selection_bg, c.accent);
    }
    match row.kind {
        DiffKind::Added => {
            if is_left {
                (c.empty_hatch, c.border_subtle)
            } else {
                (c.add_bg, c.add_gutter)
            }
        }
        DiffKind::Removed => {
            if is_left {
                (c.del_bg, c.del_gutter)
            } else {
                (c.empty_hatch, c.border_subtle)
            }
        }
        DiffKind::Modified => (c.mod_bg, c.mod_gutter),
        DiffKind::Moved => (c.move_bg, c.move_gutter),
        DiffKind::Conflict => (c.conflict_bg, c.conflict_border),
        DiffKind::Unchanged => (c.surface_editor, c.border_subtle),
    }
}

fn short_digest(hex: &str) -> &str {
    hex.get(..16).unwrap_or(hex)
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

fn uri_to_display_path(uri: &VfsUri) -> String {
    uri.local_path()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|| uri.to_string())
}

fn parse_local_db_path(raw: &str) -> PathBuf {
    let trimmed = raw.trim().trim_matches('"');
    if let Ok(uri) = VfsUri::parse(trimmed)
        && let Some(p) = uri.local_path()
    {
        return p.to_path_buf();
    }
    PathBuf::from(trimmed)
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use lc_core::ThemeId;
    use lc_sqlite::{CellDiff, RowDiffStatus, SchemaObjectKind, SqlCellValue, compare_demo_sqlite};

    use super::{
        SqliteView, format_cell_for_grid, lookup_schema_ddl, parse_local_db_path,
        pick_initial_schema_target, prepare_sqlite_report,
    };
    use crate::theme::DiffThemeColors;

    #[test]
    fn sqlite_view_engine_crate_and_prepared_demo_report() {
        assert_eq!(SqliteView::ENGINE_CRATE, "lc-sqlite");
        let report = compare_demo_sqlite().expect("demo compare");
        let prepared = prepare_sqlite_report(report, true);
        assert!(prepared.is_demo);
        assert!(prepared.migration_sql.contains("BEGIN TRANSACTION;"));
        assert!(prepared.migration_sql.contains("COMMIT;"));
        assert_eq!(prepared.migration_lines.len(), prepared.migration_syntax.len());
        assert!(!prepared.migration_lines.is_empty());

        let target = pick_initial_schema_target(&prepared.report).expect("initial target");
        assert_eq!(target.kind, SchemaObjectKind::Table);
        let (left_ddl, right_ddl) = lookup_schema_ddl(&prepared.report, &target);
        assert!(!left_ddl.is_empty() || !right_ddl.is_empty());
    }

    #[test]
    fn sqlite_view_cell_and_path_helpers_work_across_all_themes() {
        let cell = CellDiff {
            column: "phone".into(),
            left: Some(SqlCellValue::Text("+1-415".into())),
            right: Some(SqlCellValue::Text("+1-917".into())),
            changed: true,
        };
        for theme in ThemeId::ALL {
            let colors = DiffThemeColors::from_theme_id(theme);
            let (txt, _fg, bg) = format_cell_for_grid(RowDiffStatus::Modified, &cell, &colors);
            assert_eq!(txt, "+1-415 -> +1-917");
            assert!(bg.is_some());
        }
        assert_eq!(
            parse_local_db_path("\"C:/forensics/case.sqlite\""),
            PathBuf::from("C:/forensics/case.sqlite")
        );
    }
}
