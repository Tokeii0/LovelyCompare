//! Flagship Text Compare View (`TextDiffView`) built on GPUI Kit 1.1.
//!
//! Features:
//! - Dual VFS path bars (`Local` / `zip://` / `tar://` / `sftp://` / `git://`) with live
//!   encoding (`UTF-8`, `UTF-8 BOM`, `GBK`, `UTF-16 LE`) & EOL (`LF`, `CRLF`) switching.
//! - Synchronized virtualized side-by-side panes (`uniform_list`), inline word-level diff
//!   highlights (`lc_diff::diff_inline_words`), Move Detection highlights, live inline line
//!   editing via `EditableTextDoc` with full Undo/Redo and Save.
//! - Central 48px GPUI `canvas` Bezier Diff Ribbons (`PathBuilder::cubic_bezier_to`) including
//!   crossing move ribbons + one-click `→` / `←` hunk copy buttons.
//! - Right-edge 14px GPUI `canvas` Global Diff Minimap with live viewport thumb & click-to-jump.
//! - Tree-sitter AST Semantic Mode synced to Left Dock AST Outline + Scheme B stacked
//!   character-level Line Detail Alignment Strip (`build_line_detail_strip`).
//! - Manual Line Alignment anchors, hunk navigation, HTML & Unified Patch report export.

use std::collections::{BTreeMap, BTreeSet, HashMap};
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
use lc_core::{
    ComparisonRules, DiffAlgorithmKind, DiffKind, FileFormatRule, GrammarElementKind, GrammarRule,
    ReportDocument, ReportSection, ReportSummary, SessionKind, SessionProfile, VfsUri,
    export_html_report_with_theme, export_markdown_report, export_unified_patch,
};
use lc_diff::{
    AlignedRow, AstDiffOptions, AstDiffResult, DiffHunk, DiffImportance, DiffOptions, DiffResult,
    DiffSide, EditableTextDoc, InlineSpan, InlineTag, LineDetailStrip, LineEnding, ManualAlignment,
    RuleEngine, SemanticDeltaKind, SymbolKind, SyntaxSpan, TextEncoding, ast_diff_for_path,
    build_line_detail_strip, copy_hunk_left_to_right, copy_hunk_right_to_left, delete_hunk,
    detect_language, diff_text, highlight_lines,
};
use lc_vfs::{VfsProvider as _, VfsRouter};
use uuid::Uuid;

use crate::state::{AstOutlineItem, FocusedLineDetail};
use crate::theme::DiffThemeColors;
use crate::ui::diff_scrollbar::{
    DiffScrollbarState, DiffTrackKind, DiffTrackSegment, diff_scrollbar_header_cap,
    render_diff_scrollbar_with_click, segments_from_flagged_statuses,
};
use crate::ui::file_picker::pick_file_async;
use crate::ui::syntax_render::{
    build_styled_code_line, cached_supported_languages, language_display_name,
};
use crate::ui::view_bridge::{ViewEvent, ViewRuntimeContext};
use crate::ui::{LcButtonExt as _, hairline_h, icon_12, icon_14, status_dot};

const DIFF_ROW_HEIGHT_PX: f32 = 22.0;
const CENTER_GUTTER_WIDTH_PX: f32 = 48.0;
/// Collapse runs of strictly more than 7 consecutive unchanged rows when Fold Unchanged is active.
const FOLD_MIN_UNCHANGED_RUN: usize = 8;
/// Preserve ±3 context lines around every diff hunk when folding unchanged runs.
const FOLD_CONTEXT_LINES: usize = 3;
/// Debounce delay for interactive Find input keystrokes.
const SEARCH_DEBOUNCE_MS: u64 = 150;
/// Hard bounds for compact AI diff context excerpts (avoid serializing 100k-line patches).
const AI_EXCERPT_MAX_LINES: usize = 200;
const AI_EXCERPT_MAX_BYTES: usize = 16 * 1024;
/// Maximum bucketed overlay ticks per category (Warning / Bookmark) in minimap cache.
const MINIMAP_MAX_BUCKETS: usize = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DiffRowFilter {
    All,
    DiffsOnly,
    EqualOnly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TextExportFormat {
    Html,
    Markdown,
    Patch,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum VisibleRowItem {
    Row(usize),
    Folded {
        start_row: usize,
        end_row: usize,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SearchHit {
    row_ix: usize,
    side: DiffSide,
    line_idx: usize,
    byte_range: Range<usize>,
}

#[derive(Debug, Clone)]
struct RibbonSegment {
    kind: DiffKind,
    unimportant: bool,
    left_vis_start: usize,
    left_vis_end: usize,
    right_vis_start: usize,
    right_vis_end: usize,
    left_empty: bool,
    right_empty: bool,
}

#[derive(Debug, Clone)]
struct CachedLineDetail {
    left_ln: String,
    right_ln: String,
    left_line_idx: Option<usize>,
    right_line_idx: Option<usize>,
    left_txt: String,
    right_txt: String,
    strip: LineDetailStrip,
}

struct ComputedDiffPayload {
    diff: DiffResult,
    manual_alignment_cleared: bool,
    ast_result: Option<AstDiffResult>,
    ast_noise_hidden: usize,
    resolved_language: String,
    left_syntax: Vec<Vec<SyntaxSpan>>,
    right_syntax: Vec<Vec<SyntaxSpan>>,
    left_line_to_row: Vec<Option<usize>>,
    right_line_to_row: Vec<Option<usize>>,
}

pub struct TextDiffView {
    pub tab_id: Uuid,
    pub profile: SessionProfile,
    pub rt: ViewRuntimeContext,
    pub last_diff: Option<DiffResult>,
    pub focused_left_line: Option<usize>,
    pub focused_right_line: Option<usize>,

    left_doc: EditableTextDoc,
    right_doc: EditableTextDoc,
    focus_handle: FocusHandle,
    left_path_input: Entity<InputState>,
    right_path_input: Entity<InputState>,
    inline_edit_input: Entity<InputState>,
    lang_filter_input: Entity<InputState>,
    find_input: Entity<InputState>,
    replace_input: Entity<InputState>,
    annotation_input: Entity<InputState>,

    editing_target: Option<(DiffSide, usize)>,
    last_edit_side: DiffSide,
    left_edit_rev: u64,
    right_edit_rev: u64,

    diff_filter: DiffRowFilter,
    fold_unchanged: bool,
    expanded_folds: BTreeSet<usize>,
    algorithm: DiffAlgorithmKind,
    ast_semantic_mode: bool,
    ignore_whitespace: bool,
    ignore_comments: bool,

    find_bar_open: bool,
    find_regex: bool,
    find_case_sensitive: bool,
    find_target_side: DiffSide,
    find_error: Option<String>,
    search_matches: Vec<SearchHit>,
    search_hits_by_cell: HashMap<(usize, bool), Vec<(Range<usize>, bool)>>,
    current_match_idx: Option<usize>,
    pending_post_diff_match_idx: Option<usize>,

    bookmarks: BTreeMap<usize, String>,
    annotation_editing_row: Option<usize>,

    syntax_enabled: bool,
    selected_language: String,
    resolved_language: String,
    lang_picker_open: bool,
    left_syntax: Vec<Vec<SyntaxSpan>>,
    right_syntax: Vec<Vec<SyntaxSpan>>,

    manual_align_mode: bool,
    manual_alignment: ManualAlignment,
    pending_left_anchor: Option<usize>,

    visible_items: Vec<VisibleRowItem>,
    row_to_visible: Vec<Option<usize>>,
    hunk_first_visible: Vec<Option<usize>>,
    left_line_to_row: Vec<Option<usize>>,
    right_line_to_row: Vec<Option<usize>>,
    cached_ribbon_segments: Arc<[RibbonSegment]>,
    cached_minimap_segments: Arc<[DiffTrackSegment]>,
    cached_line_detail: Option<CachedLineDetail>,
    selected_row: Option<usize>,
    current_hunk_idx: Option<usize>,
    last_ast: Option<AstDiffResult>,
    ast_noise_hidden: usize,

    // Async execution cancellation guards
    load_generation: u64,
    diff_generation: u64,
    syntax_generation: u64,
    search_generation: u64,
    is_loading: bool,
    is_saving: bool,
    is_exporting: bool,

    list_scroll: UniformListScrollHandle,
    minimap_state: DiffScrollbarState,
    is_sample: bool,
    sample_filename: String,

    _subscriptions: Vec<Subscription>,
}

impl EventEmitter<ViewEvent> for TextDiffView {}

impl TextDiffView {
    pub fn new(
        tab_id: Uuid,
        profile: SessionProfile,
        rt: ViewRuntimeContext,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let initial_left_path = profile
            .left
            .as_ref()
            .map(ToString::to_string)
            .unwrap_or_default();
        let initial_right_path = profile
            .right
            .as_ref()
            .map(ToString::to_string)
            .unwrap_or_default();

        let left_path_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("file:///E:/left.rs  |  zip:// | tar:// | 7z:// | rar:// | git://")
                .default_value(initial_left_path)
        });
        let right_path_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("file:///E:/right.rs  |  zip:// | tar:// | 7z:// | rar:// | git://")
                .default_value(initial_right_path)
        });
        let inline_edit_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder("Edit selected line content and press Enter...")
        });
        let lang_filter_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder("Filter 90+ languages (rust, ts, smali...)")
        });
        let find_placeholder = rt.i18n().t("text.find_placeholder").to_string();
        let replace_placeholder = rt.i18n().t("text.replace_placeholder").to_string();
        let annotation_placeholder = rt
            .i18n()
            .pick("输入审阅批注并按 Enter 保存...", "Enter review annotation and press Enter...")
            .to_string();
        let find_input = cx.new(|cx| InputState::new(window, cx).placeholder(find_placeholder));
        let replace_input =
            cx.new(|cx| InputState::new(window, cx).placeholder(replace_placeholder));
        let annotation_input =
            cx.new(|cx| InputState::new(window, cx).placeholder(annotation_placeholder));
        let focus_handle = cx.focus_handle();

        let sub_left = cx.subscribe_in(
            &left_path_input,
            window,
            |this, _, ev: &InputEvent, window, cx| {
                if matches!(ev, InputEvent::PressEnter { .. }) {
                    this.load_from_inputs(window, cx);
                }
            },
        );
        let sub_right = cx.subscribe_in(
            &right_path_input,
            window,
            |this, _, ev: &InputEvent, window, cx| {
                if matches!(ev, InputEvent::PressEnter { .. }) {
                    this.load_from_inputs(window, cx);
                }
            },
        );
        let sub_edit = cx.subscribe_in(
            &inline_edit_input,
            window,
            |this, _, ev: &InputEvent, window, cx| {
                if matches!(ev, InputEvent::PressEnter { .. }) {
                    this.apply_inline_edit(window, cx);
                }
            },
        );
        let sub_lang = cx.subscribe_in(
            &lang_filter_input,
            window,
            |this, _, ev: &InputEvent, _window, cx| match ev {
                InputEvent::Change => {
                    cx.notify();
                }
                InputEvent::PressEnter { .. } => {
                    let query = this.lang_filter_input.read(cx).value().trim().to_ascii_lowercase();
                    let matched = cached_supported_languages().iter().find(|info| {
                        query.is_empty()
                            || info.id.contains(&query)
                            || info.display_name.to_ascii_lowercase().contains(&query)
                            || info.extensions.iter().any(|e| e.contains(&query))
                    });
                    if let Some(info) = matched {
                        this.select_language(info.id.clone(), cx);
                    }
                }
                _ => {}
            },
        );

        let sub_find = cx.subscribe_in(
            &find_input,
            window,
            |this, _, ev: &InputEvent, _window, cx| match ev {
                InputEvent::Change => {
                    this.schedule_debounced_search(cx);
                }
                InputEvent::PressEnter { .. } => {
                    this.search_generation = this.search_generation.wrapping_add(1);
                    if this.search_matches.is_empty() {
                        this.recompute_search_matches(cx);
                    }
                    this.jump_search_match(true, cx);
                }
                _ => {}
            },
        );
        let sub_replace = cx.subscribe_in(
            &replace_input,
            window,
            |this, _, ev: &InputEvent, _window, cx| {
                if matches!(ev, InputEvent::PressEnter { .. }) {
                    this.replace_current_match(cx);
                }
            },
        );
        let sub_annotation = cx.subscribe_in(
            &annotation_input,
            window,
            |this, _, ev: &InputEvent, _window, cx| {
                if matches!(ev, InputEvent::PressEnter { .. }) {
                    this.save_active_annotation(cx);
                }
            },
        );

        let algorithm = profile.rules.algorithm;
        let ast_semantic_mode = profile.rules.use_ast_semantics;
        let ignore_whitespace = profile.rules.ignore_whitespace;
        let ignore_comments = profile.rules.ignore_comments;

        let has_real_paths = profile.left.is_some() || profile.right.is_some();
        let (left_doc, right_doc, is_sample) = if has_real_paths {
            (
                EditableTextDoc::from_text(""),
                EditableTextDoc::from_text(""),
                false,
            )
        } else {
            (
                EditableTextDoc::from_text(SAMPLE_AUTH_LEFT),
                EditableTextDoc::from_text(SAMPLE_AUTH_RIGHT),
                true,
            )
        };

        let mut view = Self {
            tab_id,
            profile,
            rt,
            last_diff: None,
            focused_left_line: None,
            focused_right_line: None,
            left_doc,
            right_doc,
            focus_handle,
            left_path_input,
            right_path_input,
            inline_edit_input,
            lang_filter_input,
            find_input,
            replace_input,
            annotation_input,
            editing_target: None,
            last_edit_side: DiffSide::Right,
            left_edit_rev: 0,
            right_edit_rev: 0,
            diff_filter: DiffRowFilter::All,
            fold_unchanged: false,
            expanded_folds: BTreeSet::new(),
            algorithm,
            ast_semantic_mode,
            ignore_whitespace,
            ignore_comments,
            find_bar_open: false,
            find_regex: false,
            find_case_sensitive: false,
            find_target_side: DiffSide::Right,
            find_error: None,
            search_matches: Vec::new(),
            search_hits_by_cell: HashMap::new(),
            current_match_idx: None,
            pending_post_diff_match_idx: None,
            bookmarks: BTreeMap::new(),
            annotation_editing_row: None,
            syntax_enabled: true,
            selected_language: "auto".into(),
            resolved_language: if is_sample { "rust".into() } else { "plain".into() },
            lang_picker_open: false,
            left_syntax: Vec::new(),
            right_syntax: Vec::new(),
            manual_align_mode: false,
            manual_alignment: ManualAlignment::new(),
            pending_left_anchor: None,
            visible_items: Vec::new(),
            row_to_visible: Vec::new(),
            hunk_first_visible: Vec::new(),
            left_line_to_row: Vec::new(),
            right_line_to_row: Vec::new(),
            cached_ribbon_segments: Arc::from([]),
            cached_minimap_segments: Arc::from([]),
            cached_line_detail: None,
            selected_row: None,
            current_hunk_idx: None,
            last_ast: None,
            ast_noise_hidden: 0,
            load_generation: 0,
            diff_generation: 0,
            syntax_generation: 0,
            search_generation: 0,
            is_loading: false,
            is_saving: false,
            is_exporting: false,
            list_scroll: UniformListScrollHandle::new(),
            minimap_state: DiffScrollbarState::new(),
            is_sample,
            sample_filename: "auth_engine.rs".into(),
            _subscriptions: vec![
                sub_left,
                sub_right,
                sub_edit,
                sub_lang,
                sub_find,
                sub_replace,
                sub_annotation,
            ],
        };

        if has_real_paths {
            view.load_from_inputs(window, cx);
        } else {
            view.recompute_diff_async(true, cx);
        }

        view
    }

    pub fn sync_runtime(&mut self, rt: ViewRuntimeContext, cx: &mut Context<Self>) {
        let rules_changed = self.rt.rules.algorithm != rt.rules.algorithm
            || self.rt.rules.ignore_whitespace != rt.rules.ignore_whitespace
            || self.rt.rules.ignore_comments != rt.rules.ignore_comments
            || self.rt.rules.use_ast_semantics != rt.rules.use_ast_semantics;
        self.rt = rt;
        if rules_changed {
            self.algorithm = self.rt.rules.algorithm;
            self.ignore_whitespace = self.rt.rules.ignore_whitespace;
            self.ignore_comments = self.rt.rules.ignore_comments;
            self.ast_semantic_mode = self.rt.rules.use_ast_semantics;
            self.recompute_and_emit(cx);
        } else {
            cx.notify();
        }
    }

    /// Update either the Left (`is_right = false`) or Right (`is_right = true`) file path in place
    /// and reload/re-compare immediately.
    pub fn set_side_path(
        &mut self,
        is_right: bool,
        path: PathBuf,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let uri = VfsUri::from_local_path(&path);
        let display = uri.to_string();
        if is_right {
            self.profile.right = Some(uri);
            self.right_path_input
                .update(cx, |s, cx| s.set_value(display, window, cx));
        } else {
            self.profile.left = Some(uri);
            self.left_path_input
                .update(cx, |s, cx| s.set_value(display, window, cx));
        }
        self.load_from_inputs(window, cx);
    }

    /// Replace both Left and Right file paths in place and reload/re-compare once.
    pub fn set_both_paths(
        &mut self,
        left: PathBuf,
        right: PathBuf,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let left_uri = VfsUri::from_local_path(&left);
        let right_uri = VfsUri::from_local_path(&right);
        let left_display = left_uri.to_string();
        let right_display = right_uri.to_string();
        self.profile.left = Some(left_uri);
        self.profile.right = Some(right_uri);
        self.left_path_input
            .update(cx, |s, cx| s.set_value(left_display, window, cx));
        self.right_path_input
            .update(cx, |s, cx| s.set_value(right_display, window, cx));
        self.load_from_inputs(window, cx);
    }

    /// Jump viewport and selection to a 1-based line number (called by Left Dock AST Outline click).
    pub fn jump_to_line(
        &mut self,
        left_line: Option<usize>,
        right_line: Option<usize>,
        cx: &mut Context<Self>,
    ) {
        self.focused_left_line = left_line;
        self.focused_right_line = right_line;

        let target_l = left_line.map(|n| n.saturating_sub(1));
        let target_r = right_line.map(|n| n.saturating_sub(1));

        // O(1) lookup via precomputed line->row indices, with linear fallback only for nearest >= line.
        let found_row = target_l
            .and_then(|tl| self.left_line_to_row.get(tl).copied().flatten())
            .or_else(|| target_r.and_then(|tr| self.right_line_to_row.get(tr).copied().flatten()))
            .or_else(|| {
                self.last_diff.as_ref().and_then(|diff| {
                    diff.rows.iter().position(|row| {
                        target_l.is_some_and(|tl| row.left_line.is_some_and(|l| l >= tl))
                            || target_r.is_some_and(|tr| row.right_line.is_some_and(|r| r >= tr))
                    })
                })
            });

        if let Some(row_ix) = found_row {
            self.set_selected_row(Some(row_ix));
            if let Some(vis_ix) = self.ensure_row_visible(row_ix) {
                self.list_scroll.scroll_to_item(vis_ix, ScrollStrategy::Center);
            }
            self.emit_selected_line_detail(cx);
        }

        cx.notify();
    }

    /// Populate both sides directly from in-memory text (e.g. Clipboard Quick Compare)
    /// without writing temporary files to disk.
    pub fn load_inline_texts(
        &mut self,
        left_text: String,
        right_text: String,
        left_label: impl Into<String>,
        right_label: impl Into<String>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let left_label = left_label.into();
        let right_label = right_label.into();
        self.left_doc = EditableTextDoc::from_text(&left_text);
        self.right_doc = EditableTextDoc::from_text(&right_text);
        self.left_edit_rev = self.left_edit_rev.wrapping_add(1);
        self.right_edit_rev = self.right_edit_rev.wrapping_add(1);
        self.is_sample = false;
        self.profile.left = None;
        self.profile.right = None;
        self.manual_alignment = ManualAlignment::new();
        self.pending_left_anchor = None;
        self.editing_target = None;
        self.left_path_input
            .update(cx, |s, cx| s.set_value(left_label, window, cx));
        self.right_path_input
            .update(cx, |s, cx| s.set_value(right_label, window, cx));
        self.recompute_diff_async(true, cx);
    }

    /// Apply an AI-suggested replacement snippet to the currently selected hunk on the right side.
    pub fn apply_ai_merge_suggestion(&mut self, code: String, cx: &mut Context<Self>) {
        let Some(hunk) = self.selected_or_first_hunk() else {
            return;
        };
        let new_lines: Vec<String> = code.lines().map(ToString::to_string).collect();
        if let Ok(()) = self.right_doc.replace_range(hunk.right_range.clone(), new_lines) {
            self.last_edit_side = DiffSide::Right;
            self.right_edit_rev = self.right_edit_rev.wrapping_add(1);
            self.recompute_and_emit(cx);
            cx.emit(ViewEvent::Toast {
                is_error: false,
                message: self
                    .rt
                    .i18n()
                    .pick("已将 AI 建议应用到右侧当前差异块", "Applied AI suggestion to right hunk")
                    .into(),
            });
        }
    }

    fn read_profile_docs_with_router(
        router: &VfsRouter,
        left_uri: Option<&VfsUri>,
        right_uri: Option<&VfsUri>,
    ) -> (EditableTextDoc, EditableTextDoc, Option<String>) {
        let mut errors = Vec::new();

        let left_doc = match left_uri {
            Some(uri) => match router.read_bytes(uri) {
                Ok(bytes) => {
                    let effective = maybe_decompress_single_stream(uri, bytes);
                    EditableTextDoc::from_bytes(&effective, None)
                }
                Err(err) => {
                    errors.push(format!("Left: {err}"));
                    EditableTextDoc::from_text("")
                }
            },
            None => EditableTextDoc::from_text(""),
        };

        let right_doc = match right_uri {
            Some(uri) => match router.read_bytes(uri) {
                Ok(bytes) => {
                    let effective = maybe_decompress_single_stream(uri, bytes);
                    EditableTextDoc::from_bytes(&effective, None)
                }
                Err(err) => {
                    errors.push(format!("Right: {err}"));
                    EditableTextDoc::from_text("")
                }
            },
            None => EditableTextDoc::from_text(""),
        };

        let err_msg = if errors.is_empty() {
            None
        } else {
            Some(errors.join(" | "))
        };
        (left_doc, right_doc, err_msg)
    }

    fn effective_filename(&self) -> String {
        if self.is_sample {
            return self.sample_filename.clone();
        }
        self.profile
            .left
            .as_ref()
            .and_then(VfsUri::file_name)
            .or_else(|| self.profile.right.as_ref().and_then(VfsUri::file_name))
            .unwrap_or_else(|| "untitled.txt".into())
    }

    fn active_rules(&self) -> ComparisonRules {
        let mut rules = self.rt.rules.clone();
        rules.algorithm = self.algorithm;
        rules.ignore_whitespace = self.ignore_whitespace;
        rules.ignore_comments = self.ignore_comments;
        rules.use_ast_semantics = self.ast_semantic_mode;
        rules.detect_moves = true;
        rules
    }

    fn active_grammar_rules_for(filename: &str) -> Vec<lc_core::GrammarRule> {
        let effective = strip_single_compression_suffix(filename);
        let ext = effective.rsplit('.').next().unwrap_or("");
        let builtin = FileFormatRule::builtin_defaults();
        FileFormatRule::find_for_extension(&builtin, ext)
            .map(|r| r.grammars.clone())
            .unwrap_or_default()
    }

    fn set_selected_row(&mut self, row_ix: Option<usize>) {
        self.selected_row = row_ix;
        self.refresh_cached_line_detail();
    }

    fn refresh_cached_line_detail(&mut self) {
        let Some(diff) = &self.last_diff else {
            self.cached_line_detail = None;
            return;
        };
        let row = self
            .selected_row
            .and_then(|ix| diff.rows.get(ix))
            .or_else(|| diff.rows.iter().find(|r| r.kind != DiffKind::Unchanged))
            .or_else(|| diff.rows.first());
        let Some(row) = row else {
            self.cached_line_detail = None;
            return;
        };
        let left_txt = row.left_text.as_deref().unwrap_or("").to_string();
        let right_txt = row.right_text.as_deref().unwrap_or("").to_string();
        let strip = build_line_detail_strip(&left_txt, &right_txt);
        self.cached_line_detail = Some(CachedLineDetail {
            left_ln: row
                .left_line
                .map(|n| format!("L{}", n + 1))
                .unwrap_or_else(|| "-".into()),
            right_ln: row
                .right_line
                .map(|n| format!("R{}", n + 1))
                .unwrap_or_else(|| "-".into()),
            left_line_idx: row.left_line,
            right_line_idx: row.right_line,
            left_txt,
            right_txt,
            strip,
        });
    }

    fn apply_computed_diff_payload(
        &mut self,
        payload: ComputedDiffPayload,
        select_first_hunk: bool,
        cx: &mut Context<Self>,
    ) {
        if payload.manual_alignment_cleared {
            self.manual_alignment.clear();
        }
        self.last_ast = payload.ast_result;
        self.ast_noise_hidden = payload.ast_noise_hidden;
        self.resolved_language = payload.resolved_language;
        self.left_syntax = payload.left_syntax;
        self.right_syntax = payload.right_syntax;
        self.left_line_to_row = payload.left_line_to_row;
        self.right_line_to_row = payload.right_line_to_row;
        self.last_diff = Some(payload.diff);

        if select_first_hunk {
            if let Some(first_hunk) = self.last_diff.as_ref().and_then(|d| d.hunks.first()) {
                self.selected_row = Some(first_hunk.row_range.start);
                self.current_hunk_idx = Some(0);
            } else {
                self.selected_row = self
                    .last_diff
                    .as_ref()
                    .and_then(|d| (!d.rows.is_empty()).then_some(0));
                self.current_hunk_idx = None;
            }
        } else if let Some(sel) = self.selected_row {
            let total = self.last_diff.as_ref().map_or(0, |d| d.rows.len());
            if sel >= total {
                self.selected_row = total.checked_sub(1);
            }
        }

        self.rebuild_visible_indices();

        if select_first_hunk
            && let Some(r) = self.selected_row
            && let Some(vis) = self.row_to_visible.get(r).copied().flatten()
        {
            self.list_scroll.scroll_to_item(vis, ScrollStrategy::Center);
        }

        if self.find_bar_open {
            self.recompute_search_matches(cx);
            if let Some(target_idx) = self.pending_post_diff_match_idx.take()
                && !self.search_matches.is_empty()
            {
                let target = target_idx.min(self.search_matches.len() - 1);
                self.current_match_idx = Some(target);
                self.rebuild_search_hits_by_cell();
                if let Some(next_hit) = self.search_matches.get(target).cloned()
                    && let Some(vis_ix) = self.ensure_row_visible(next_hit.row_ix)
                {
                    self.set_selected_row(Some(next_hit.row_ix));
                    self.list_scroll
                        .scroll_to_item(vis_ix, ScrollStrategy::Center);
                }
            }
        } else {
            self.pending_post_diff_match_idx = None;
        }

        self.emit_shell_sync(cx);
        cx.notify();
    }

    fn recompute_diff_async(&mut self, select_first_hunk: bool, cx: &mut Context<Self>) {
        self.diff_generation = self.diff_generation.wrapping_add(1);
        self.syntax_generation = self.syntax_generation.wrapping_add(1);
        let diff_gen = self.diff_generation;
        let load_gen = self.load_generation;

        let left_doc = self.left_doc.clone();
        let right_doc = self.right_doc.clone();
        let rules = self.active_rules();
        let filename = self.effective_filename();
        let manual_alignment = self.manual_alignment.clone();
        let ast_semantic_mode = self.ast_semantic_mode;
        let syntax_enabled = self.syntax_enabled;
        let selected_language = self.selected_language.clone();

        let bg = cx.background_executor().spawn(async move {
            compute_diff_payload(
                &left_doc,
                &right_doc,
                rules,
                &filename,
                manual_alignment,
                ast_semantic_mode,
                syntax_enabled,
                &selected_language,
            )
        });

        cx.spawn(async move |this, cx| {
            let payload = bg.await;
            let _ = this.update(cx, |view, cx| {
                if view.diff_generation != diff_gen || view.load_generation != load_gen {
                    return;
                }
                view.apply_computed_diff_payload(payload, select_first_hunk, cx);
            });
        })
        .detach();
    }

    fn rebuild_visible_indices(&mut self) {
        self.visible_items.clear();
        self.row_to_visible.clear();
        self.hunk_first_visible.clear();

        let Some(diff) = &self.last_diff else {
            self.cached_ribbon_segments = Arc::from([]);
            self.cached_minimap_segments = Arc::from([]);
            self.cached_line_detail = None;
            return;
        };

        let (items, row_map) = build_folded_visible_items(
            &diff.rows,
            self.diff_filter,
            self.ast_semantic_mode,
            self.fold_unchanged,
            &self.expanded_folds,
        );
        self.visible_items = items;
        self.row_to_visible = row_map;

        self.hunk_first_visible.reserve(diff.hunks.len());
        for hunk in &diff.hunks {
            let first = hunk
                .row_range
                .clone()
                .find_map(|r_ix| self.row_to_visible.get(r_ix).copied().flatten());
            self.hunk_first_visible.push(first);
        }

        self.cached_ribbon_segments = Arc::from(self.collect_ribbon_segments());
        self.rebuild_minimap_segments();
        self.refresh_cached_line_detail();
    }

    fn rebuild_minimap_segments(&mut self) {
        self.cached_minimap_segments = build_bucketed_minimap_segments(
            self.last_diff.as_ref(),
            &self.visible_items,
            &self.row_to_visible,
            &self.search_matches,
            &self.bookmarks,
        );
    }

    fn schedule_debounced_search(&mut self, cx: &mut Context<Self>) {
        self.search_generation = self.search_generation.wrapping_add(1);
        let search_gen = self.search_generation;
        cx.spawn(async move |this, cx| {
            cx.background_executor()
                .timer(Duration::from_millis(SEARCH_DEBOUNCE_MS))
                .await;
            let _ = this.update(cx, |view, cx| {
                if view.search_generation == search_gen {
                    view.recompute_search_matches(cx);
                    cx.notify();
                }
            });
        })
        .detach();
    }

    fn ensure_row_visible(&mut self, row_ix: usize) -> Option<usize> {
        if let Some(vis_ix) = self.row_to_visible.get(row_ix).copied().flatten() {
            return Some(vis_ix);
        }
        // Check if row is inside a collapsed fold block and expand that block.
        let fold_start = self.visible_items.iter().find_map(|item| match item {
            VisibleRowItem::Folded { start_row, end_row }
                if row_ix >= *start_row && row_ix < *end_row =>
            {
                Some(*start_row)
            }
            _ => None,
        });
        if let Some(start_row) = fold_start {
            self.expanded_folds.insert(start_row);
            self.rebuild_visible_indices();
            if let Some(vis_ix) = self.row_to_visible.get(row_ix).copied().flatten() {
                return Some(vis_ix);
            }
        }
        // Row was excluded by DiffRowFilter — restore All and re-check.
        if self.diff_filter != DiffRowFilter::All {
            self.diff_filter = DiffRowFilter::All;
            self.rebuild_visible_indices();
            if let Some(vis_ix) = self.row_to_visible.get(row_ix).copied().flatten() {
                return Some(vis_ix);
            }
        }
        None
    }

    fn open_find_bar(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.find_bar_open = true;
        self.find_input.update(cx, |s, cx| s.focus(window, cx));
        self.recompute_search_matches(cx);
        cx.notify();
    }

    fn recompute_search_matches(&mut self, cx: &App) {
        self.search_matches.clear();
        self.search_hits_by_cell.clear();
        self.find_error = None;

        let query = self.find_input.read(cx).value().to_string();
        if query.is_empty() {
            self.current_match_idx = None;
            self.rebuild_minimap_segments();
            return;
        }

        let compiled = if self.find_regex {
            match compile_find_regex(&query, self.find_case_sensitive) {
                Ok(re) => Some(re),
                Err(err) => {
                    self.find_error = Some(err);
                    self.current_match_idx = None;
                    self.rebuild_minimap_segments();
                    return;
                }
            }
        } else {
            None
        };

        let Some(diff) = &self.last_diff else {
            self.current_match_idx = None;
            self.rebuild_minimap_segments();
            return;
        };

        for (row_ix, row) in diff.rows.iter().enumerate() {
            if let (Some(l_idx), Some(l_txt)) = (row.left_line, row.left_text.as_deref()) {
                for byte_range in find_matches_in_line(
                    l_txt,
                    &query,
                    self.find_regex,
                    self.find_case_sensitive,
                    compiled.as_ref(),
                ) {
                    self.search_matches.push(SearchHit {
                        row_ix,
                        side: DiffSide::Left,
                        line_idx: l_idx,
                        byte_range,
                    });
                }
            }
            if let (Some(r_idx), Some(r_txt)) = (row.right_line, row.right_text.as_deref()) {
                for byte_range in find_matches_in_line(
                    r_txt,
                    &query,
                    self.find_regex,
                    self.find_case_sensitive,
                    compiled.as_ref(),
                ) {
                    self.search_matches.push(SearchHit {
                        row_ix,
                        side: DiffSide::Right,
                        line_idx: r_idx,
                        byte_range,
                    });
                }
            }
        }

        if self.search_matches.is_empty() {
            self.current_match_idx = None;
        } else {
            let clamped = self
                .current_match_idx
                .map(|i| i.min(self.search_matches.len() - 1))
                .unwrap_or(0);
            self.current_match_idx = Some(clamped);
        }
        self.rebuild_search_hits_by_cell();
        self.rebuild_minimap_segments();
    }

    fn rebuild_search_hits_by_cell(&mut self) {
        self.search_hits_by_cell.clear();
        for (idx, hit) in self.search_matches.iter().enumerate() {
            let is_active = self.current_match_idx == Some(idx);
            self.search_hits_by_cell
                .entry((hit.row_ix, hit.side == DiffSide::Left))
                .or_default()
                .push((hit.byte_range.clone(), is_active));
        }
    }

    fn jump_search_match(&mut self, forward: bool, cx: &mut Context<Self>) {
        let total = self.search_matches.len();
        if total == 0 {
            return;
        }
        let next_idx = match self.current_match_idx {
            None => 0,
            Some(cur) => {
                if forward {
                    (cur + 1) % total
                } else if cur == 0 {
                    total - 1
                } else {
                    cur - 1
                }
            }
        };
        self.current_match_idx = Some(next_idx);
        self.rebuild_search_hits_by_cell();

        if let Some(hit) = self.search_matches.get(next_idx).cloned() {
            self.set_selected_row(Some(hit.row_ix));
            if let Some(vis_ix) = self.ensure_row_visible(hit.row_ix) {
                self.list_scroll
                    .scroll_to_item(vis_ix, ScrollStrategy::Center);
            }
            self.emit_selected_line_detail(cx);
        }
        cx.notify();
    }

    fn replace_current_match(&mut self, cx: &mut Context<Self>) {
        if self.search_matches.is_empty() {
            self.recompute_search_matches(cx);
        }
        let Some(hit_idx) = self.current_match_idx else {
            return;
        };
        let Some(hit) = self.search_matches.get(hit_idx).cloned() else {
            return;
        };
        let replacement = self.replace_input.read(cx).value().to_string();
        let line_opt = match hit.side {
            DiffSide::Left => self.left_doc.line(hit.line_idx).map(str::to_string),
            DiffSide::Right => self.right_doc.line(hit.line_idx).map(str::to_string),
        };
        let Some(line) = line_opt else {
            return;
        };
        let updated = replace_matches_in_line(&line, &[hit.byte_range], &replacement);
        let res = match hit.side {
            DiffSide::Left => {
                self.last_edit_side = DiffSide::Left;
                self.left_edit_rev = self.left_edit_rev.wrapping_add(1);
                self.left_doc.replace_line(hit.line_idx, updated)
            }
            DiffSide::Right => {
                self.last_edit_side = DiffSide::Right;
                self.right_edit_rev = self.right_edit_rev.wrapping_add(1);
                self.right_doc.replace_line(hit.line_idx, updated)
            }
        };
        match res {
            Ok(()) => {
                self.pending_post_diff_match_idx = Some(hit_idx);
                self.recompute_and_emit(cx);
            }
            Err(err) => {
                cx.emit(ViewEvent::Toast {
                    is_error: true,
                    message: err.to_string(),
                });
            }
        }
    }

    fn replace_all_matches(&mut self, cx: &mut Context<Self>) {
        let i18n = self.rt.i18n();
        let query = self.find_input.read(cx).value().to_string();
        if query.is_empty() {
            return;
        }
        let compiled = if self.find_regex {
            match compile_find_regex(&query, self.find_case_sensitive) {
                Ok(re) => Some(re),
                Err(err) => {
                    self.find_error = Some(err.clone());
                    cx.emit(ViewEvent::Toast {
                        is_error: true,
                        message: err,
                    });
                    cx.notify();
                    return;
                }
            }
        } else {
            None
        };

        let replacement = self.replace_input.read(cx).value().to_string();
        let side = self.find_target_side;
        let doc = match side {
            DiffSide::Left => &mut self.left_doc,
            DiffSide::Right => &mut self.right_doc,
        };
        let line_count = doc.line_count();
        let mut total_replaced = 0usize;
        let mut new_lines = Vec::with_capacity(line_count);

        for line in doc.lines() {
            let ranges = find_matches_in_line(
                line,
                &query,
                self.find_regex,
                self.find_case_sensitive,
                compiled.as_ref(),
            );
            if ranges.is_empty() {
                new_lines.push(line.clone());
            } else {
                total_replaced += ranges.len();
                new_lines.push(replace_matches_in_line(line, &ranges, &replacement));
            }
        }

        if total_replaced == 0 {
            cx.emit(ViewEvent::Toast {
                is_error: false,
                message: i18n
                    .pick("目标侧未找到可替换匹配项", "No matches to replace on target side")
                    .into(),
            });
            return;
        }

        // Single atomic replace_range edit so Ctrl+Z undoes the entire Replace All in one step.
        if let Err(err) = doc.replace_range(0..line_count, new_lines) {
            cx.emit(ViewEvent::Toast {
                is_error: true,
                message: err.to_string(),
            });
            return;
        }
        self.last_edit_side = side;
        match side {
            DiffSide::Left => self.left_edit_rev = self.left_edit_rev.wrapping_add(1),
            DiffSide::Right => self.right_edit_rev = self.right_edit_rev.wrapping_add(1),
        }
        self.recompute_and_emit(cx);
        let side_lbl = match side {
            DiffSide::Left => i18n.pick("左侧", "Left"),
            DiffSide::Right => i18n.pick("右侧", "Right"),
        };
        let msg = format!(
            "{} {total_replaced} ({side_lbl})",
            i18n.pick("已全部替换匹配项:", "Replaced all matches:")
        );
        cx.emit(ViewEvent::LogOperation(msg.clone()));
        cx.emit(ViewEvent::Toast {
            is_error: false,
            message: msg,
        });
    }

    fn toggle_or_edit_bookmark(&mut self, row_ix: usize, window: &mut Window, cx: &mut Context<Self>) {
        if self.bookmarks.contains_key(&row_ix) {
            if self.annotation_editing_row == Some(row_ix) {
                self.bookmarks.remove(&row_ix);
                self.annotation_editing_row = None;
                self.rebuild_minimap_segments();
            } else {
                let existing = self.bookmarks.get(&row_ix).cloned().unwrap_or_default();
                self.annotation_editing_row = Some(row_ix);
                self.annotation_input.update(cx, |s, cx| {
                    s.set_value(existing, window, cx);
                    s.focus(window, cx);
                });
            }
        } else {
            self.bookmarks.insert(row_ix, String::new());
            self.annotation_editing_row = Some(row_ix);
            self.rebuild_minimap_segments();
            self.annotation_input.update(cx, |s, cx| {
                s.set_value("", window, cx);
                s.focus(window, cx);
            });
        }
        cx.notify();
    }

    fn save_active_annotation(&mut self, cx: &mut Context<Self>) {
        let Some(row_ix) = self.annotation_editing_row else {
            return;
        };
        let note = self.annotation_input.read(cx).value().trim().to_string();
        self.bookmarks.insert(row_ix, note);
        self.annotation_editing_row = None;
        self.rebuild_minimap_segments();
        cx.emit(ViewEvent::Toast {
            is_error: false,
            message: self
                .rt
                .i18n()
                .pick("已保存书签与审阅批注", "Saved bookmark annotation")
                .into(),
        });
        cx.notify();
    }

    fn jump_next_bookmark(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.bookmarks.is_empty() {
            return;
        }
        let anchor = self.selected_row.unwrap_or(0);
        let next_row = self
            .bookmarks
            .keys()
            .copied()
            .find(|&r| r > anchor)
            .or_else(|| self.bookmarks.keys().next().copied());
        if let Some(row_ix) = next_row {
            self.set_selected_row(Some(row_ix));
            if let Some(vis_ix) = self.ensure_row_visible(row_ix) {
                self.list_scroll
                    .scroll_to_item(vis_ix, ScrollStrategy::Center);
            }
            if let Some(note) = self.bookmarks.get(&row_ix).cloned() {
                self.annotation_editing_row = Some(row_ix);
                self.annotation_input
                    .update(cx, |s, cx| s.set_value(note, window, cx));
            }
            self.emit_selected_line_detail(cx);
            cx.notify();
        }
    }

    fn browse_side_file(&mut self, side: DiffSide, window: &Window, cx: &mut Context<Self>) {
        let i18n = self.rt.i18n();
        let title = match side {
            DiffSide::Left => i18n.pick("选择左侧文本/代码文件", "Select Left Text/Source File"),
            DiffSide::Right => i18n.pick("选择右侧文本/代码文件", "Select Right Text/Source File"),
        };
        pick_file_async(title, &[], window, cx, move |this, path, window, cx| {
            let uri = VfsUri::from_local_path(&path);
            let display = uri.to_string();
            match side {
                DiffSide::Left => {
                    this.left_path_input
                        .update(cx, |s, cx| s.set_value(display, window, cx));
                }
                DiffSide::Right => {
                    this.right_path_input
                        .update(cx, |s, cx| s.set_value(display, window, cx));
                }
            }
            this.load_from_inputs(window, cx);
        });
    }

    fn recompute_syntax_async(&mut self, cx: &mut Context<Self>) {
        self.syntax_generation = self.syntax_generation.wrapping_add(1);
        let syn_gen = self.syntax_generation;
        let load_gen = self.load_generation;
        let diff_gen = self.diff_generation;

        let resolved = if self.selected_language == "auto" {
            let fname = self.effective_filename();
            let lang_fname = strip_single_compression_suffix(&fname);
            let first_line = self
                .left_doc
                .line(0)
                .or_else(|| self.right_doc.line(0));
            detect_language(Some(lang_fname), first_line)
        } else {
            self.selected_language.clone()
        };
        self.resolved_language = resolved.clone();

        if !self.syntax_enabled || resolved == "plain" {
            self.left_syntax.clear();
            self.right_syntax.clear();
            return;
        }

        let left_lines = self.left_doc.lines().to_vec();
        let right_lines = self.right_doc.lines().to_vec();

        let bg = cx.background_executor().spawn(async move {
            let left_refs: Vec<&str> = left_lines.iter().map(String::as_str).collect();
            let right_refs: Vec<&str> = right_lines.iter().map(String::as_str).collect();
            (
                highlight_lines(&resolved, &left_refs),
                highlight_lines(&resolved, &right_refs),
            )
        });

        cx.spawn(async move |this, cx| {
            let (ls, rs) = bg.await;
            let _ = this.update(cx, |view, cx| {
                if view.syntax_generation == syn_gen
                    && view.load_generation == load_gen
                    && view.diff_generation == diff_gen
                {
                    view.left_syntax = ls;
                    view.right_syntax = rs;
                    cx.notify();
                }
            });
        })
        .detach();
    }

    fn select_language(&mut self, lang_id: String, cx: &mut Context<Self>) {
        self.selected_language = lang_id;
        if self.selected_language != "plain" {
            self.syntax_enabled = true;
        }
        self.lang_picker_open = false;
        self.recompute_syntax_async(cx);
        cx.notify();
    }

    fn recompute_and_emit(&mut self, cx: &mut Context<Self>) {
        self.recompute_diff_async(false, cx);
    }

    fn emit_shell_sync(&self, cx: &mut Context<Self>) {
        self.emit_status(cx);
        self.emit_ast_outline(cx);
        self.emit_selected_line_detail(cx);
        self.emit_ai_context(cx);
    }

    fn emit_status(&self, cx: &mut Context<Self>) {
        let i18n = self.rt.i18n();
        let (summary, badge) = if let Some(diff) = &self.last_diff {
            let s = &diff.stats;
            let moved_part = if s.moved_blocks > 0 {
                format!(" · ⇄{}", s.moved_blocks)
            } else {
                String::new()
            };
            let ast_part = if self.ast_semantic_mode && self.ast_noise_hidden > 0 {
                format!(
                    " · {} {}",
                    i18n.pick("AST降噪", "AST muted"),
                    self.ast_noise_hidden
                )
            } else {
                String::new()
            };
            let text = if i18n.locale() == lc_core::Locale::ZhCn {
                format!(
                    "{:?} · 右增 +{} · 左独 -{} · 修改 ~{}{}{}",
                    diff.algorithm,
                    s.added_lines,
                    s.removed_lines,
                    s.modified_lines,
                    moved_part,
                    ast_part
                )
            } else {
                format!(
                    "{:?} · R+{} · L-{} · ~{}{}{}",
                    diff.algorithm,
                    s.added_lines,
                    s.removed_lines,
                    s.modified_lines,
                    moved_part,
                    ast_part
                )
            };
            let badge = if diff.is_identical() {
                Some(i18n.pick("完全相同", "Identical").into())
            } else {
                Some(format!("{} {}", s.hunk_count, i18n.pick("处差异", "hunks")))
            };
            (text, badge)
        } else {
            (String::new(), None)
        };

        let enc_eol = format!(
            "{} {}",
            self.left_doc.encoding().name().replace(' ', "-"),
            self.left_doc.line_ending().label()
        );
        cx.emit(ViewEvent::UpdateStatus {
            tab_id: self.tab_id,
            badge,
            summary,
            encoding_eol: Some(enc_eol),
            dirty: self.left_doc.is_dirty() || self.right_doc.is_dirty(),
        });
    }

    fn emit_ast_outline(&self, cx: &mut Context<Self>) {
        let items: Vec<AstOutlineItem> = if let Some(ref ast) = self.last_ast {
            let opts = if self.ast_semantic_mode {
                AstDiffOptions::default()
            } else {
                AstDiffOptions {
                    hide_formatting_only: false,
                    hide_comment_only: false,
                    hide_unchanged: false,
                }
            };
            ast.visible_deltas(&opts)
                .into_iter()
                .map(|flat| {
                    let left_1 = flat.left_lines.as_ref().map(|r| r.start + 1);
                    let right_1 = flat.right_lines.as_ref().map(|r| r.start + 1);
                    let display_line = right_1.or(left_1).unwrap_or(1);
                    let indent = "  ".repeat(flat.depth);
                    AstOutlineItem {
                        name: format!("{indent}{}", flat.name),
                        kind_label: symbol_kind_short(flat.kind).into(),
                        line: display_line,
                        left_line: left_1,
                        right_line: right_1,
                        diff_kind: semantic_to_diff_kind(flat.delta),
                    }
                })
                .collect()
        } else {
            Vec::new()
        };

        cx.emit(ViewEvent::UpdateAstOutline {
            tab_id: self.tab_id,
            items,
        });
    }

    fn emit_selected_line_detail(&self, cx: &mut Context<Self>) {
        let Some(cached) = &self.cached_line_detail else {
            cx.emit(ViewEvent::UpdateLineDetail(None));
            return;
        };
        let left_spans = cached
            .strip
            .left_spans
            .iter()
            .filter(|s| s.tag == InlineTag::Delete)
            .map(|s| (s.byte_range.start, s.byte_range.end))
            .collect();
        let right_spans = cached
            .strip
            .right_spans
            .iter()
            .filter(|s| s.tag == InlineTag::Insert)
            .map(|s| (s.byte_range.start, s.byte_range.end))
            .collect();

        cx.emit(ViewEvent::UpdateLineDetail(Some(FocusedLineDetail {
            left_line: cached.left_line_idx.map(|n| n + 1),
            right_line: cached.right_line_idx.map(|n| n + 1),
            left_text: cached.left_txt.clone(),
            right_text: cached.right_txt.clone(),
            left_spans,
            right_spans,
        })));
    }

    fn emit_ai_context(&self, cx: &mut Context<Self>) {
        let Some(diff) = &self.last_diff else {
            return;
        };
        let label = self.effective_filename();
        let diff_text = build_bounded_text_ai_excerpt(diff, &label);
        cx.emit(ViewEvent::UpdateAiContext { label, diff_text });
    }

    fn load_from_inputs(&mut self, _window: &mut Window, cx: &mut Context<Self>) {
        let i18n = self.rt.i18n();
        let left_raw = self.left_path_input.read(cx).value().trim().to_string();
        let right_raw = self.right_path_input.read(cx).value().trim().to_string();

        if left_raw.is_empty() && right_raw.is_empty() {
            self.load_generation = self.load_generation.wrapping_add(1);
            self.is_loading = false;
            self.left_doc = EditableTextDoc::from_text(SAMPLE_AUTH_LEFT);
            self.right_doc = EditableTextDoc::from_text(SAMPLE_AUTH_RIGHT);
            self.left_edit_rev = self.left_edit_rev.wrapping_add(1);
            self.right_edit_rev = self.right_edit_rev.wrapping_add(1);
            self.is_sample = true;
            self.selected_language = "auto".into();
            self.editing_target = None;
            self.manual_alignment.clear();
            self.recompute_diff_async(true, cx);
            cx.emit(ViewEvent::Toast {
                is_error: false,
                message: i18n
                    .pick("已加载内置 auth_engine.rs 演示样例", "Loaded built-in auth_engine.rs sample")
                    .into(),
            });
            return;
        }

        let left_uri = if left_raw.is_empty() {
            None
        } else {
            match VfsUri::parse(&left_raw) {
                Ok(u) => Some(u),
                Err(err) => {
                    cx.emit(ViewEvent::Toast {
                        is_error: true,
                        message: format!("Left URI error: {err}"),
                    });
                    return;
                }
            }
        };
        let right_uri = if right_raw.is_empty() {
            None
        } else {
            match VfsUri::parse(&right_raw) {
                Ok(u) => Some(u),
                Err(err) => {
                    cx.emit(ViewEvent::Toast {
                        is_error: true,
                        message: format!("Right URI error: {err}"),
                    });
                    return;
                }
            }
        };

        self.profile.left = left_uri.clone();
        self.profile.right = right_uri.clone();
        self.is_sample = false;
        self.selected_language = "auto".into();
        self.editing_target = None;
        self.manual_alignment.clear();
        self.expanded_folds.clear();
        self.bookmarks.clear();
        self.annotation_editing_row = None;
        self.selected_row = None;
        self.current_hunk_idx = None;
        self.cached_line_detail = None;

        self.load_generation = self.load_generation.wrapping_add(1);
        self.diff_generation = self.diff_generation.wrapping_add(1);
        self.syntax_generation = self.syntax_generation.wrapping_add(1);
        let load_gen = self.load_generation;
        self.is_loading = true;
        cx.notify();

        let router = self.rt.vfs_router.clone();
        let rules = self.active_rules();
        let filename = self.effective_filename();
        let ast_semantic_mode = self.ast_semantic_mode;
        let syntax_enabled = self.syntax_enabled;
        let selected_language = self.selected_language.clone();

        let bg = cx.background_executor().spawn(async move {
            let (l_doc, r_doc, err) =
                Self::read_profile_docs_with_router(&router, left_uri.as_ref(), right_uri.as_ref());
            let payload = compute_diff_payload(
                &l_doc,
                &r_doc,
                rules,
                &filename,
                ManualAlignment::new(),
                ast_semantic_mode,
                syntax_enabled,
                &selected_language,
            );
            (l_doc, r_doc, payload, err)
        });

        cx.spawn(async move |this, cx| {
            let (l_doc, r_doc, payload, err) = bg.await;
            let _ = this.update(cx, |view, cx| {
                if view.load_generation != load_gen {
                    return;
                }
                view.is_loading = false;
                view.left_doc = l_doc;
                view.right_doc = r_doc;
                view.left_edit_rev = view.left_edit_rev.wrapping_add(1);
                view.right_edit_rev = view.right_edit_rev.wrapping_add(1);
                view.apply_computed_diff_payload(payload, true, cx);

                if let Some(err_msg) = err {
                    cx.emit(ViewEvent::Toast {
                        is_error: true,
                        message: err_msg,
                    });
                } else {
                    let i18n = view.rt.i18n();
                    let msg = format!(
                        "{}: {}",
                        i18n.pick("已加载文本对比", "Loaded text comparison"),
                        view.effective_filename()
                    );
                    cx.emit(ViewEvent::LogOperation(msg.clone()));
                    cx.emit(ViewEvent::Toast {
                        is_error: false,
                        message: msg,
                    });
                }
            });
        })
        .detach();
    }

    fn swap_sides(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        std::mem::swap(&mut self.left_doc, &mut self.right_doc);
        std::mem::swap(&mut self.profile.left, &mut self.profile.right);
        let l_val = self.left_path_input.read(cx).value();
        let r_val = self.right_path_input.read(cx).value();
        self.left_path_input
            .update(cx, |s, cx| s.set_value(r_val, window, cx));
        self.right_path_input
            .update(cx, |s, cx| s.set_value(l_val, window, cx));
        self.manual_alignment.clear();
        self.editing_target = None;
        self.recompute_and_emit(cx);
    }

    fn cycle_encoding(&mut self, side: DiffSide, cx: &mut Context<Self>) {
        let doc = match side {
            DiffSide::Left => &mut self.left_doc,
            DiffSide::Right => &mut self.right_doc,
        };
        let next = match doc.encoding() {
            TextEncoding::Utf8 => TextEncoding::Utf8Bom,
            TextEncoding::Utf8Bom => TextEncoding::Gbk,
            TextEncoding::Gbk => TextEncoding::Utf16Le,
            TextEncoding::Utf16Le => TextEncoding::Utf16Be,
            TextEncoding::Utf16Be => TextEncoding::ShiftJis,
            TextEncoding::ShiftJis => TextEncoding::Gb18030,
            TextEncoding::Gb18030 => TextEncoding::Utf8,
        };
        doc.set_encoding(next);
        self.emit_status(cx);
        cx.notify();
    }

    fn cycle_eol(&mut self, side: DiffSide, cx: &mut Context<Self>) {
        let doc = match side {
            DiffSide::Left => &mut self.left_doc,
            DiffSide::Right => &mut self.right_doc,
        };
        let next = match doc.line_ending() {
            LineEnding::Lf | LineEnding::Mixed => LineEnding::Crlf,
            LineEnding::Crlf => LineEnding::Cr,
            LineEnding::Cr => LineEnding::Lf,
        };
        doc.set_line_ending(next);
        self.recompute_and_emit(cx);
    }

    fn copy_hunk(&mut self, hunk_id: usize, left_to_right: bool, cx: &mut Context<Self>) {
        let Some(hunk) = self
            .last_diff
            .as_ref()
            .and_then(|d| d.hunks.get(hunk_id))
            .cloned()
        else {
            return;
        };
        let res = if left_to_right {
            self.last_edit_side = DiffSide::Right;
            self.right_edit_rev = self.right_edit_rev.wrapping_add(1);
            copy_hunk_left_to_right(&self.left_doc, &mut self.right_doc, &hunk)
        } else {
            self.last_edit_side = DiffSide::Left;
            self.left_edit_rev = self.left_edit_rev.wrapping_add(1);
            copy_hunk_right_to_left(&mut self.left_doc, &self.right_doc, &hunk)
        };

        match res {
            Ok(()) => {
                self.editing_target = None;
                self.recompute_and_emit(cx);
                let msg = if left_to_right {
                    self.rt
                        .i18n()
                        .pick("已复制差异块到右侧", "Copied hunk Left → Right")
                } else {
                    self.rt
                        .i18n()
                        .pick("已复制差异块到左侧", "Copied hunk Right → Left")
                };
                cx.emit(ViewEvent::LogOperation(format!("{msg} (#{hunk_id})")));
            }
            Err(err) => {
                cx.emit(ViewEvent::Toast {
                    is_error: true,
                    message: err.to_string(),
                });
            }
        }
    }

    fn delete_selected_hunk(&mut self, side: DiffSide, cx: &mut Context<Self>) {
        let Some(hunk) = self.selected_or_first_hunk() else {
            return;
        };
        let res = match side {
            DiffSide::Left => {
                self.last_edit_side = DiffSide::Left;
                self.left_edit_rev = self.left_edit_rev.wrapping_add(1);
                delete_hunk(&mut self.left_doc, DiffSide::Left, &hunk)
            }
            DiffSide::Right => {
                self.last_edit_side = DiffSide::Right;
                self.right_edit_rev = self.right_edit_rev.wrapping_add(1);
                delete_hunk(&mut self.right_doc, DiffSide::Right, &hunk)
            }
        };
        if let Err(err) = res {
            cx.emit(ViewEvent::Toast {
                is_error: true,
                message: err.to_string(),
            });
        } else {
            self.editing_target = None;
            self.recompute_and_emit(cx);
        }
    }

    fn undo(&mut self, cx: &mut Context<Self>) {
        let changed = match self.last_edit_side {
            DiffSide::Right => self.right_doc.undo() || self.left_doc.undo(),
            DiffSide::Left => self.left_doc.undo() || self.right_doc.undo(),
        };
        if changed {
            self.left_edit_rev = self.left_edit_rev.wrapping_add(1);
            self.right_edit_rev = self.right_edit_rev.wrapping_add(1);
            self.editing_target = None;
            self.recompute_and_emit(cx);
        }
    }

    fn redo(&mut self, cx: &mut Context<Self>) {
        let changed = match self.last_edit_side {
            DiffSide::Right => self.right_doc.redo() || self.left_doc.redo(),
            DiffSide::Left => self.left_doc.redo() || self.right_doc.redo(),
        };
        if changed {
            self.left_edit_rev = self.left_edit_rev.wrapping_add(1);
            self.right_edit_rev = self.right_edit_rev.wrapping_add(1);
            self.editing_target = None;
            self.recompute_and_emit(cx);
        }
    }

    fn save_dirty_docs(&mut self, cx: &mut Context<Self>) {
        if self.is_saving {
            return;
        }
        let i18n = self.rt.i18n();
        let left_input_uri = {
            let raw = self.left_path_input.read(cx).value().trim().to_string();
            if raw.is_empty() {
                None
            } else {
                VfsUri::parse(&raw).ok()
            }
        };
        let right_input_uri = {
            let raw = self.right_path_input.read(cx).value().trim().to_string();
            if raw.is_empty() {
                None
            } else {
                VfsUri::parse(&raw).ok()
            }
        };

        let left_target = self.profile.left.clone().or(left_input_uri);
        let right_target = self.profile.right.clone().or(right_input_uri);

        let mut pending: Vec<(DiffSide, VfsUri, EditableTextDoc, u64)> = Vec::new();
        let mut initial_errors = Vec::new();

        for (side, uri_opt, doc, rev) in [
            (DiffSide::Left, left_target, &self.left_doc, self.left_edit_rev),
            (DiffSide::Right, right_target, &self.right_doc, self.right_edit_rev),
        ] {
            if !doc.is_dirty() {
                continue;
            }
            let Some(uri) = uri_opt else {
                let side_label = match side {
                    DiffSide::Left => i18n.pick("左侧", "Left"),
                    DiffSide::Right => i18n.pick("右侧", "Right"),
                };
                initial_errors.push(format!(
                    "{side_label}: {}",
                    i18n.pick(
                        "请先在路径栏填写目标保存路径",
                        "Enter a target file path before saving"
                    )
                ));
                continue;
            };
            pending.push((side, uri, doc.clone(), rev));
        }

        if pending.is_empty() {
            if !initial_errors.is_empty() {
                cx.emit(ViewEvent::Toast {
                    is_error: true,
                    message: initial_errors.join(" | "),
                });
            } else {
                cx.emit(ViewEvent::Toast {
                    is_error: false,
                    message: i18n
                        .pick("当前没有未保存的更改", "No unsaved modifications")
                        .into(),
                });
            }
            return;
        }

        self.is_saving = true;
        let load_gen = self.load_generation;
        let router = self.rt.vfs_router.clone();
        cx.notify();

        let bg = cx.background_executor().spawn(async move {
            let mut results: Vec<(DiffSide, VfsUri, u64, Result<(), String>)> =
                Vec::with_capacity(pending.len());
            for (side, uri, doc, rev) in pending {
                let outcome = doc
                    .to_bytes()
                    .map_err(|e| e.to_string())
                    .and_then(|bytes| router.write_bytes(&uri, &bytes).map_err(|e| e.to_string()));
                results.push((side, uri, rev, outcome));
            }
            results
        });

        cx.spawn(async move |this, cx| {
            let results = bg.await;
            let _ = this.update(cx, |view, cx| {
                view.is_saving = false;
                let i18n = view.rt.i18n();
                let mut saved_any = false;
                let mut errors = initial_errors;

                for (side, uri, rev, outcome) in results {
                    match outcome {
                        Ok(()) => {
                            if view.load_generation == load_gen {
                                match side {
                                    DiffSide::Left => {
                                        if view.left_edit_rev == rev {
                                            view.left_doc.mark_saved();
                                        }
                                        view.profile.left = Some(uri.clone());
                                    }
                                    DiffSide::Right => {
                                        if view.right_edit_rev == rev {
                                            view.right_doc.mark_saved();
                                        }
                                        view.profile.right = Some(uri.clone());
                                    }
                                }
                            }
                            saved_any = true;
                            cx.emit(ViewEvent::LogOperation(format!(
                                "{}: {}",
                                i18n.pick("已保存文件", "Saved file"),
                                uri.display_short()
                            )));
                        }
                        Err(err) => errors.push(format!("{}: {err}", uri.display_short())),
                    }
                }

                view.emit_status(cx);
                cx.notify();

                if !errors.is_empty() {
                    cx.emit(ViewEvent::Toast {
                        is_error: true,
                        message: errors.join(" | "),
                    });
                } else if saved_any {
                    cx.emit(ViewEvent::Toast {
                        is_error: false,
                        message: i18n.pick("文件保存成功", "Saved changes successfully").into(),
                    });
                }
            });
        })
        .detach();
    }

    fn export_report(&mut self, format: TextExportFormat, cx: &mut Context<Self>) {
        if self.is_exporting {
            return;
        }
        let Some(diff) = &self.last_diff else {
            return;
        };

        let filename = self.effective_filename();
        let left_label = self
            .profile
            .left
            .as_ref()
            .map(VfsUri::display_short)
            .unwrap_or_else(|| format!("{filename} (Left)"));
        let right_label = self
            .profile
            .right
            .as_ref()
            .map(VfsUri::display_short)
            .unwrap_or_else(|| format!("{filename} (Right)"));

        let mut doc = ReportDocument::new(
            format!("LovelyCompare — {filename}"),
            SessionKind::TextCompare,
            left_label.clone(),
            right_label.clone(),
        );
        doc.summary = ReportSummary {
            total_items: diff.stats.total_rows,
            equal: diff.stats.equal_lines,
            added: diff.stats.added_lines,
            removed: diff.stats.removed_lines,
            modified: diff.stats.modified_lines,
            moved: diff.stats.moved_lines,
            conflicts: 0,
        };
        let annotations_section = if matches!(format, TextExportFormat::Html | TextExportFormat::Markdown) {
            build_annotations_section(diff, &self.bookmarks)
        } else {
            None
        };
        let hunks = diff.to_report_hunks(3);
        let theme_palette = self.rt.theme_id.palette();

        let ext = match format {
            TextExportFormat::Html => "html",
            TextExportFormat::Markdown => "md",
            TextExportFormat::Patch => "patch",
        };
        let out_path = std::env::temp_dir().join(format!(
            "lovelycompare_{}_{}.{ext}",
            filename.replace('.', "_"),
            chrono::Local::now().format("%H%M%S")
        ));

        self.is_exporting = true;
        cx.notify();

        let path_clone = out_path.clone();
        let bg = cx.background_executor().spawn(async move {
            doc.sections.push(ReportSection::TextDiff {
                left_path: left_label,
                right_path: right_label,
                hunks,
            });
            if let Some(sec) = annotations_section {
                doc.sections.push(sec);
            }
            let content = match format {
                TextExportFormat::Html => export_html_report_with_theme(&doc, theme_palette),
                TextExportFormat::Markdown => export_markdown_report(&doc),
                TextExportFormat::Patch => export_unified_patch(&doc),
            };
            std::fs::write(&path_clone, content).map_err(|e| e.to_string())
        });

        cx.spawn(async move |this, cx| {
            let outcome = bg.await;
            let _ = this.update(cx, |view, cx| {
                view.is_exporting = false;
                let i18n = view.rt.i18n();
                match outcome {
                    Ok(()) => {
                        let msg = format!(
                            "{}: {}",
                            i18n.pick("已导出报告", "Exported report"),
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
                            message: format!("Export failed: {err}"),
                        });
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn jump_hunk(&mut self, forward: bool, cx: &mut Context<Self>) {
        let Some(diff) = &self.last_diff else {
            return;
        };
        if diff.hunks.is_empty() {
            return;
        }
        let anchor_row = self.selected_row.unwrap_or(0);
        let important_only = self.ast_semantic_mode;
        let next_hunk = if forward {
            diff.next_hunk(anchor_row, important_only)
                .or_else(|| {
                    diff.hunks
                        .iter()
                        .find(|h| !important_only || h.importance == DiffImportance::Important)
                })
                .or_else(|| diff.hunks.first())
        } else {
            diff.prev_hunk(anchor_row, important_only)
                .or_else(|| {
                    diff.hunks
                        .iter()
                        .rev()
                        .find(|h| !important_only || h.importance == DiffImportance::Important)
                })
                .or_else(|| diff.hunks.last())
        };

        if let Some(hunk) = next_hunk {
            let hunk_id = hunk.id;
            let row_ix = hunk.row_range.start;
            self.current_hunk_idx = Some(hunk_id);
            self.set_selected_row(Some(row_ix));
            if let Some(vis_ix) = self.ensure_row_visible(row_ix) {
                self.list_scroll.scroll_to_item(vis_ix, ScrollStrategy::Center);
            }
            self.emit_selected_line_detail(cx);
            cx.notify();
        }
    }

    fn selected_or_first_hunk(&self) -> Option<DiffHunk> {
        let diff = self.last_diff.as_ref()?;
        if let Some(row_ix) = self.selected_row {
            if let Some(hid) = diff.rows.get(row_ix).and_then(|r| r.hunk_id) {
                return diff.hunks.get(hid).cloned();
            }
        }
        self.current_hunk_idx
            .and_then(|id| diff.hunks.get(id).cloned())
            .or_else(|| diff.hunks.first().cloned())
    }

    fn start_inline_edit(&mut self, side: DiffSide, line_idx: usize, window: &mut Window, cx: &mut Context<Self>) {
        let content = match side {
            DiffSide::Left => self.left_doc.line(line_idx),
            DiffSide::Right => self.right_doc.line(line_idx),
        };
        let Some(text) = content else {
            return;
        };
        let owned = text.to_string();
        self.editing_target = Some((side, line_idx));
        self.inline_edit_input
            .update(cx, |s, cx| s.set_value(owned, window, cx));
        cx.notify();
    }

    fn apply_inline_edit(&mut self, _window: &mut Window, cx: &mut Context<Self>) {
        let Some((side, line_idx)) = self.editing_target.take() else {
            return;
        };
        let new_val = self.inline_edit_input.read(cx).value().to_string();
        let res = match side {
            DiffSide::Left => {
                self.last_edit_side = DiffSide::Left;
                self.left_edit_rev = self.left_edit_rev.wrapping_add(1);
                self.left_doc.replace_line(line_idx, new_val)
            }
            DiffSide::Right => {
                self.last_edit_side = DiffSide::Right;
                self.right_edit_rev = self.right_edit_rev.wrapping_add(1);
                self.right_doc.replace_line(line_idx, new_val)
            }
        };
        if let Err(err) = res {
            cx.emit(ViewEvent::Toast {
                is_error: true,
                message: err.to_string(),
            });
        } else {
            self.recompute_and_emit(cx);
        }
    }

    fn handle_row_click(
        &mut self,
        row_ix: usize,
        clicked_side: DiffSide,
        cx: &mut Context<Self>,
    ) {
        self.set_selected_row(Some(row_ix));
        if let Some(row) = self.last_diff.as_ref().and_then(|d| d.rows.get(row_ix)) {
            self.current_hunk_idx = row.hunk_id;
            self.focused_left_line = row.left_line.map(|n| n + 1);
            self.focused_right_line = row.right_line.map(|n| n + 1);

            if self.manual_align_mode {
                match clicked_side {
                    DiffSide::Left => {
                        if let Some(l) = row.left_line {
                            self.pending_left_anchor = Some(l);
                        }
                    }
                    DiffSide::Right => {
                        if let (Some(l), Some(r)) = (self.pending_left_anchor, row.right_line) {
                            match self.manual_alignment.add_anchor(l, r) {
                                Ok(()) => {
                                    self.pending_left_anchor = None;
                                    self.recompute_and_emit(cx);
                                    cx.emit(ViewEvent::Toast {
                                        is_error: false,
                                        message: format!(
                                            "{} L{} ↔ R{}",
                                            self.rt.i18n().pick("已对齐行", "Aligned lines"),
                                            l + 1,
                                            r + 1
                                        ),
                                    });
                                    return;
                                }
                                Err(err) => {
                                    cx.emit(ViewEvent::Toast {
                                        is_error: true,
                                        message: err.to_string(),
                                    });
                                }
                            }
                        }
                    }
                }
            }
        }
        self.emit_selected_line_detail(cx);
        cx.notify();
    }

    fn collect_ribbon_segments(&self) -> Vec<RibbonSegment> {
        let Some(diff) = &self.last_diff else {
            return Vec::new();
        };
        let mut segs = Vec::with_capacity(diff.hunks.len() + diff.moves.len());

        for hunk in &diff.hunks {
            // Moved hunks are rendered by the true cross-gutter move ribbons below.
            if hunk.kind == DiffKind::Moved && hunk.move_id.is_some() {
                continue;
            }
            let Some((vis_start, vis_end)) = self.visible_span_for_rows(hunk.row_range.clone())
            else {
                continue;
            };
            segs.push(RibbonSegment {
                kind: hunk.kind,
                unimportant: hunk.importance == DiffImportance::Unimportant,
                left_vis_start: vis_start,
                left_vis_end: vis_end,
                right_vis_start: vis_start,
                right_vis_end: vis_end,
                left_empty: hunk.left_range.is_empty(),
                right_empty: hunk.right_range.is_empty(),
            });
        }

        // True cross-pane Bezier move ribbons linking source_range (Left) to dest_range (Right).
        for mv in &diff.moves {
            let left_span = self.visible_span_for_side_lines(DiffSide::Left, mv.source_range.clone());
            let right_span =
                self.visible_span_for_side_lines(DiffSide::Right, mv.dest_range.clone());
            if let (Some((ls, le)), Some((rs, re))) = (left_span, right_span) {
                segs.push(RibbonSegment {
                    kind: DiffKind::Moved,
                    unimportant: false,
                    left_vis_start: ls,
                    left_vis_end: le,
                    right_vis_start: rs,
                    right_vis_end: re,
                    left_empty: false,
                    right_empty: false,
                });
            }
        }

        segs
    }

    fn visible_span_for_rows(&self, row_range: Range<usize>) -> Option<(usize, usize)> {
        let mut first: Option<usize> = None;
        let mut last: usize = 0;
        for r_ix in row_range {
            if let Some(vis) = self.row_to_visible.get(r_ix).copied().flatten() {
                first.get_or_insert(vis);
                last = vis + 1;
            }
        }
        first.map(|s| (s, last))
    }

    fn visible_span_for_side_lines(
        &self,
        side: DiffSide,
        line_range: Range<usize>,
    ) -> Option<(usize, usize)> {
        let index = match side {
            DiffSide::Left => &self.left_line_to_row,
            DiffSide::Right => &self.right_line_to_row,
        };
        visible_span_from_line_index(index, &self.row_to_visible, line_range)
    }

    // =========================================================================
    // Rendering
    // =========================================================================

    fn render_path_bar(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let c = self.rt.colors;
        let i18n = self.rt.i18n();
        let left_dirty = self.left_doc.is_dirty();
        let right_dirty = self.right_doc.is_dirty();
        let left_enc = self.left_doc.encoding().name();
        let left_eol = self.left_doc.line_ending().label();
        let right_enc = self.right_doc.encoding().name();
        let right_eol = self.right_doc.line_ending().label();

        h_flex()
            .h(px(40.))
            .w_full()
            .px(px(8.))
            .gap(px(6.))
            .items_center()
            .bg(c.surface_panel)
            // Left path + dirty marker + encoding/EOL
            .child(
                h_flex()
                    .flex_1()
                    .min_w_0()
                    .gap(px(4.))
                    .items_center()
                    .child(status_dot(if left_dirty { c.warning } else { c.del_gutter }))
                    .when(left_dirty, |el| {
                        el.child(
                            div()
                                .text_xs()
                                .font_weight(FontWeight::BOLD)
                                .text_color(c.warning)
                                .child("*"),
                        )
                    })
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .child(Input::new(&self.left_path_input).small().cleanable(true)),
                    )
                    .child(
                        Button::new("td-browse-left")
                            .ghost()
                            .lc_icon()
                            .icon(IconName::FolderOpen)
                            .tooltip(i18n.t("file.browse"))
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.browse_side_file(DiffSide::Left, window, cx);
                            })),
                    )
                    .child(
                        Button::new("td-left-enc")
                            .ghost()
                            .lc_chip()
                            .label(format!("{left_enc}"))
                            .tooltip(i18n.pick("切换左侧文件编码", "Cycle left file encoding"))
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.cycle_encoding(DiffSide::Left, cx);
                            })),
                    )
                    .child(
                        Button::new("td-left-eol")
                            .ghost()
                            .lc_chip()
                            .label(left_eol)
                            .tooltip(i18n.pick("切换左侧换行符", "Cycle left line ending"))
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.cycle_eol(DiffSide::Left, cx);
                            })),
                    ),
            )
            // Swap sides
            .child(
                Button::new("td-swap")
                    .ghost()
                    .lc_icon()
                    .icon(IconName::ArrowLeftRight)
                    .tooltip(i18n.t("toolbar.swap_sides"))
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.swap_sides(window, cx);
                    })),
            )
            // Right path + dirty marker + encoding/EOL
            .child(
                h_flex()
                    .flex_1()
                    .min_w_0()
                    .gap(px(4.))
                    .items_center()
                    .child(status_dot(if right_dirty { c.warning } else { c.add_gutter }))
                    .when(right_dirty, |el| {
                        el.child(
                            div()
                                .text_xs()
                                .font_weight(FontWeight::BOLD)
                                .text_color(c.warning)
                                .child("*"),
                        )
                    })
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .child(Input::new(&self.right_path_input).small().cleanable(true)),
                    )
                    .child(
                        Button::new("td-browse-right")
                            .ghost()
                            .lc_icon()
                            .icon(IconName::FolderOpen)
                            .tooltip(i18n.t("file.browse"))
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.browse_side_file(DiffSide::Right, window, cx);
                            })),
                    )
                    .child(
                        Button::new("td-right-enc")
                            .ghost()
                            .lc_chip()
                            .label(format!("{right_enc}"))
                            .tooltip(i18n.pick("切换右侧文件编码", "Cycle right file encoding"))
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.cycle_encoding(DiffSide::Right, cx);
                            })),
                    )
                    .child(
                        Button::new("td-right-eol")
                            .ghost()
                            .lc_chip()
                            .label(right_eol)
                            .tooltip(i18n.pick("切换右侧换行符", "Cycle right line ending"))
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.cycle_eol(DiffSide::Right, cx);
                            })),
                    ),
            )
            // Load / Reload button
            .child(
                Button::new("td-load")
                    .secondary()
                    .lc_action()
                    .icon(IconName::RefreshCw)
                    .label(i18n.pick("加载", "Load"))
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.load_from_inputs(window, cx);
                    })),
            )
    }

    fn render_toolbar(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let c = self.rt.colors;
        let i18n = self.rt.i18n();
        let hunk_total = self.last_diff.as_ref().map_or(0, |d| d.hunks.len());
        let hunk_cur = self.current_hunk_idx.map(|i| i + 1).unwrap_or(0);
        let can_undo = self.left_doc.can_undo() || self.right_doc.can_undo();
        let can_redo = self.left_doc.can_redo() || self.right_doc.can_redo();
        let any_dirty = self.left_doc.is_dirty() || self.right_doc.is_dirty();

        let algo_label = match self.algorithm {
            DiffAlgorithmKind::Histogram => "Histogram",
            DiffAlgorithmKind::Patience => "Patience",
            DiffAlgorithmKind::Myers => "Myers",
        };

        h_flex()
            .h(px(40.))
            .w_full()
            .px(px(8.))
            .gap(px(4.))
            .items_center()
            .justify_between()
            .bg(c.surface_toolbar)
            .overflow_hidden()
            // Left controls: filter + algorithm + AST + rules
            .child(
                h_flex()
                    .gap(px(3.))
                    .items_center()
                    // Filter pills
                    .child(self.filter_pill(
                        "td-flt-all",
                        i18n.pick("全部", "All"),
                        DiffRowFilter::All,
                        cx,
                    ))
                    .child(self.filter_pill(
                        "td-flt-diff",
                        i18n.pick("差异", "Diffs"),
                        DiffRowFilter::DiffsOnly,
                        cx,
                    ))
                    .child(self.filter_pill(
                        "td-flt-eq",
                        i18n.pick("相同", "Same"),
                        DiffRowFilter::EqualOnly,
                        cx,
                    ))
                    // Fold Unchanged Context (±3)
                    .child(
                        Button::new("td-fold-unchanged")
                            .map(|b| if self.fold_unchanged { b.secondary() } else { b.ghost() })
                            .lc_chip()
                            .icon(if self.fold_unchanged {
                                IconName::ChevronsUpDown
                            } else {
                                IconName::ChevronsDownUp
                            })
                            .label(i18n.pick("折叠", "Fold"))
                            .tooltip(i18n.t("text.fold_unchanged"))
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.fold_unchanged = !this.fold_unchanged;
                                this.expanded_folds.clear();
                                this.rebuild_visible_indices();
                                cx.notify();
                            })),
                    )
                    .child(div().w(px(1.)).h(px(16.)).bg(c.border_default).mx(px(2.)))
                    // Algorithm switcher
                    .child(
                        Button::new("td-algo")
                            .ghost()
                            .lc_chip()
                            .icon(IconName::SlidersHorizontal)
                            .label(algo_label)
                            .tooltip(i18n.pick(
                                "切换 Diff 算法 (Histogram / Patience / Myers)",
                                "Switch Diff Algorithm (Histogram / Patience / Myers)",
                            ))
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.algorithm = match this.algorithm {
                                    DiffAlgorithmKind::Histogram => DiffAlgorithmKind::Patience,
                                    DiffAlgorithmKind::Patience => DiffAlgorithmKind::Myers,
                                    DiffAlgorithmKind::Myers => DiffAlgorithmKind::Histogram,
                                };
                                this.recompute_and_emit(cx);
                            })),
                    )
                    // AST Semantic Mode toggle
                    .child(
                        Button::new("td-ast-mode")
                            .map(|b| {
                                if self.ast_semantic_mode {
                                    b.primary()
                                } else {
                                    b.ghost()
                                }
                            })
                            .lc_chip()
                            .icon(IconName::Braces)
                            .label(if self.ast_semantic_mode && self.ast_noise_hidden > 0 {
                                format!("AST ({})", self.ast_noise_hidden)
                            } else {
                                "AST".to_string()
                            })
                            .tooltip(i18n.pick(
                                "开启 Tree-sitter AST 语义模式，自动降噪格式化与纯注释变更",
                                "Toggle Tree-sitter AST Semantic Mode to suppress formatting/comment noise",
                            ))
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.ast_semantic_mode = !this.ast_semantic_mode;
                                this.recompute_and_emit(cx);
                            })),
                    )
                    // Ignore whitespace
                    .child(
                        Button::new("td-ign-ws")
                            .map(|b| if self.ignore_whitespace { b.secondary() } else { b.ghost() })
                            .lc_chip()
                            .label(i18n.pick("空白", "WS"))
                            .tooltip(i18n.pick("忽略空白字符差异", "Ignore whitespace differences"))
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.ignore_whitespace = !this.ignore_whitespace;
                                this.recompute_and_emit(cx);
                            })),
                    )
                    // Ignore comments
                    .child(
                        Button::new("td-ign-cmt")
                            .map(|b| if self.ignore_comments { b.secondary() } else { b.ghost() })
                            .lc_chip()
                            .label(i18n.pick("注释", "Cmt"))
                            .tooltip(i18n.pick("忽略注释差异", "Ignore comment differences"))
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.ignore_comments = !this.ignore_comments;
                                this.recompute_and_emit(cx);
                            })),
                    )
                    .child(div().w(px(1.)).h(px(16.)).bg(c.border_default).mx(px(2.)))
                    // Universal Syntax Highlighting toggle & language picker
                    .child(
                        Button::new("td-syntax-toggle")
                            .map(|b| if self.syntax_enabled { b.secondary() } else { b.ghost() })
                            .lc_icon_sm()
                            .icon(IconName::Code)
                            .tooltip(i18n.t("text.syntax_highlight"))
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.syntax_enabled = !this.syntax_enabled;
                                this.recompute_syntax_async(cx);
                                cx.notify();
                            })),
                    )
                    .child(
                        Button::new("td-lang-picker")
                            .map(|b| if self.lang_picker_open { b.primary() } else { b.ghost() })
                            .lc_chip()
                            .label(if self.selected_language == "auto" {
                                language_display_name(&self.resolved_language)
                            } else {
                                language_display_name(&self.selected_language)
                            })
                            .tooltip(format!(
                                "{} ({})",
                                i18n.t("text.language_auto"),
                                language_display_name(&self.resolved_language)
                            ))
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.lang_picker_open = !this.lang_picker_open;
                                if this.lang_picker_open {
                                    this.lang_filter_input.update(cx, |s, cx| {
                                        s.set_value("", window, cx);
                                        s.focus(window, cx);
                                    });
                                }
                                cx.notify();
                            })),
                    )
                    .child(div().w(px(1.)).h(px(16.)).bg(c.border_default).mx(px(2.)))
                    // Manual Line Alignment toggle
                    .child(
                        Button::new("td-manual-align")
                            .map(|b| {
                                if self.manual_align_mode || !self.manual_alignment.is_empty() {
                                    b.secondary()
                                } else {
                                    b.ghost()
                                }
                            })
                            .lc_chip()
                            .icon(IconName::Anchor)
                            .label(if self.manual_alignment.is_empty() {
                                i18n.pick("对齐", "Align").to_string()
                            } else {
                                format!(
                                    "{} ({})",
                                    i18n.pick("对齐", "Align"),
                                    self.manual_alignment.anchors.len()
                                )
                            })
                            .tooltip(i18n.pick(
                                "手动指定左右行对齐锚点并分段重算 Diff",
                                "Manually anchor left & right lines and re-diff segments",
                            ))
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.manual_align_mode = !this.manual_align_mode;
                                this.pending_left_anchor = None;
                                cx.notify();
                            })),
                    )
                    .when(!self.manual_alignment.is_empty(), |el| {
                        el.child(
                            Button::new("td-clear-align")
                                .ghost()
                                .lc_icon_sm()
                                .icon(IconName::X)
                                .tooltip(i18n.pick("清除手动对齐锚点", "Clear alignment anchors"))
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.manual_alignment.clear();
                                    this.pending_left_anchor = None;
                                    this.recompute_and_emit(cx);
                                })),
                        )
                    }),
            )
            // Right controls: find + bookmarks + hunk nav + inline edit + undo/redo + export + save
            .child(
                h_flex()
                    .gap(px(3.))
                    .items_center()
                    // Find & Replace (Ctrl+F)
                    .child(
                        Button::new("td-find-toggle")
                            .map(|b| if self.find_bar_open { b.primary() } else { b.ghost() })
                            .lc_icon_sm()
                            .icon(IconName::Search)
                            .tooltip(i18n.pick("查找与替换 (Ctrl+F)", "Find & Replace (Ctrl+F)"))
                            .on_click(cx.listener(|this, _, window, cx| {
                                if this.find_bar_open {
                                    this.find_bar_open = false;
                                    cx.notify();
                                } else {
                                    this.open_find_bar(window, cx);
                                }
                            })),
                    )
                    // Bookmark toggle + Next Bookmark jump
                    .child(
                        Button::new("td-bookmark-toggle")
                            .map(|b| if !self.bookmarks.is_empty() { b.secondary() } else { b.ghost() })
                            .when(self.bookmarks.is_empty(), |b| b.lc_icon_sm())
                            .when(!self.bookmarks.is_empty(), |b| {
                                b.lc_chip().label(self.bookmarks.len().to_string())
                            })
                            .icon(IconName::Bookmark)
                            .tooltip(i18n.pick(
                                "在当前行添加/编辑书签与审阅批注",
                                "Toggle/Edit bookmark & review annotation on focused row",
                            ))
                            .on_click(cx.listener(|this, _, window, cx| {
                                if let Some(row_ix) = this.selected_row {
                                    this.toggle_or_edit_bookmark(row_ix, window, cx);
                                }
                            })),
                    )
                    .when(!self.bookmarks.is_empty(), |el| {
                        el.child(
                            Button::new("td-next-bookmark")
                                .ghost()
                                .lc_icon_sm()
                                .icon(IconName::ArrowRight)
                                .tooltip(i18n.pick("跳至下一书签", "Next Bookmark"))
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.jump_next_bookmark(window, cx);
                                })),
                        )
                    })
                    .child(div().w(px(1.)).h(px(16.)).bg(c.border_default).mx(px(2.)))
                    .child(
                        Button::new("td-prev-hunk")
                            .ghost()
                            .lc_icon_sm()
                            .icon(IconName::ChevronUp)
                            .tooltip(i18n.pick("上一处差异 (Alt+↑)", "Previous Diff (Alt+Up)"))
                            .disabled(hunk_total == 0)
                            .on_click(cx.listener(|this, _, _, cx| this.jump_hunk(false, cx))),
                    )
                    .child(
                        div()
                            .px(px(3.))
                            .text_xs()
                            .text_color(c.text_secondary)
                            .child(format!("{hunk_cur}/{hunk_total}")),
                    )
                    .child(
                        Button::new("td-next-hunk")
                            .ghost()
                            .lc_icon_sm()
                            .icon(IconName::ChevronDown)
                            .tooltip(i18n.pick("下一处差异 (Alt+↓)", "Next Diff (Alt+Down)"))
                            .disabled(hunk_total == 0)
                            .on_click(cx.listener(|this, _, _, cx| this.jump_hunk(true, cx))),
                    )
                    .child(div().w(px(1.)).h(px(16.)).bg(c.border_default).mx(px(2.)))
                    .child(
                        Button::new("td-edit-line")
                            .ghost()
                            .lc_icon_sm()
                            .icon(IconName::Pencil)
                            .tooltip(i18n.pick("编辑当前选中行", "Edit focused line"))
                            .on_click(cx.listener(|this, _, window, cx| {
                                if let Some(row) = this
                                    .selected_row
                                    .and_then(|ix| this.last_diff.as_ref()?.rows.get(ix))
                                {
                                    if let Some(r) = row.right_line {
                                        this.start_inline_edit(DiffSide::Right, r, window, cx);
                                    } else if let Some(l) = row.left_line {
                                        this.start_inline_edit(DiffSide::Left, l, window, cx);
                                    }
                                }
                            })),
                    )
                    .child(
                        Button::new("td-undo")
                            .ghost()
                            .lc_icon_sm()
                            .icon(IconName::Undo2)
                            .tooltip(i18n.pick("撤销 (Ctrl+Z)", "Undo (Ctrl+Z)"))
                            .disabled(!can_undo)
                            .on_click(cx.listener(|this, _, _, cx| this.undo(cx))),
                    )
                    .child(
                        Button::new("td-redo")
                            .ghost()
                            .lc_icon_sm()
                            .icon(IconName::Redo2)
                            .tooltip(i18n.pick("重做 (Ctrl+Y)", "Redo (Ctrl+Y)"))
                            .disabled(!can_redo)
                            .on_click(cx.listener(|this, _, _, cx| this.redo(cx))),
                    )
                    .child(div().w(px(1.)).h(px(16.)).bg(c.border_default).mx(px(2.)))
                    .child(
                        Button::new("td-export-html")
                            .ghost()
                            .lc_chip()
                            .disabled(self.is_exporting)
                            .icon(IconName::FileDown)
                            .label("HTML")
                            .tooltip(i18n.pick("导出 HTML 对比报告（含审阅批注）", "Export HTML Report (with annotations)"))
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.export_report(TextExportFormat::Html, cx);
                            })),
                    )
                    .child(
                        Button::new("td-export-md")
                            .ghost()
                            .lc_chip()
                            .disabled(self.is_exporting)
                            .label("MD")
                            .tooltip(i18n.pick("导出 Markdown 报告（含审阅批注）", "Export Markdown Report (with annotations)"))
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.export_report(TextExportFormat::Markdown, cx);
                            })),
                    )
                    .child(
                        Button::new("td-export-patch")
                            .ghost()
                            .lc_chip()
                            .disabled(self.is_exporting)
                            .label("Patch")
                            .tooltip(i18n.pick("导出 Unified Patch 补丁", "Export Unified Patch"))
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.export_report(TextExportFormat::Patch, cx);
                            })),
                    )
                    .child(
                        Button::new("td-save")
                            .map(|b| if any_dirty { b.primary() } else { b.secondary() })
                            .lc_action()
                            .disabled(self.is_saving || self.is_loading)
                            .icon(IconName::Save)
                            .label(if self.is_saving {
                                i18n.pick("保存中...", "Saving...")
                            } else {
                                i18n.pick("保存", "Save")
                            })
                            .on_click(cx.listener(|this, _, _, cx| this.save_dirty_docs(cx))),
                    ),
            )
    }

    fn filter_pill(
        &self,
        id: &'static str,
        label: &'static str,
        target: DiffRowFilter,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let active = self.diff_filter == target;
        Button::new(id)
            .map(|b| if active { b.secondary() } else { b.ghost() })
            .lc_chip()
            .label(label)
            .on_click(cx.listener(move |this, _, _, cx| {
                this.diff_filter = target;
                this.rebuild_visible_indices();
                cx.notify();
            }))
    }

    fn render_find_replace_bar(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let c = self.rt.colors;
        let i18n = self.rt.i18n();
        let total = self.search_matches.len();
        let cur = self.current_match_idx.map(|i| i + 1).unwrap_or(0);
        let status_text = if let Some(err) = &self.find_error {
            format!("Regex: {}", err.lines().next().unwrap_or("invalid"))
        } else {
            format!("{cur}/{total}")
        };
        let target_lbl = match self.find_target_side {
            DiffSide::Left => i18n.pick("左侧(L)", "Left(L)"),
            DiffSide::Right => i18n.pick("右侧(R)", "Right(R)"),
        };

        h_flex()
            .h(px(40.))
            .w_full()
            .px(px(10.))
            .gap(px(6.))
            .items_center()
            .bg(c.surface_elevated)
            .overflow_hidden()
            .child(icon_14(IconName::Search, c.accent))
            .child(
                div()
                    .w(px(200.))
                    .min_w(px(120.))
                    .child(Input::new(&self.find_input).small().cleanable(true)),
            )
            .child(
                Button::new("td-find-regex")
                    .map(|b| if self.find_regex { b.primary() } else { b.ghost() })
                    .lc_chip()
                    .label(".*")
                    .tooltip(i18n.pick("启用正则表达式匹配", "Toggle Regular Expression"))
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.find_regex = !this.find_regex;
                        this.search_generation = this.search_generation.wrapping_add(1);
                        this.recompute_search_matches(cx);
                        cx.notify();
                    })),
            )
            .child(
                Button::new("td-find-case")
                    .map(|b| if self.find_case_sensitive { b.primary() } else { b.ghost() })
                    .lc_chip()
                    .label("Aa")
                    .tooltip(i18n.pick("区分大小写", "Match Case"))
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.find_case_sensitive = !this.find_case_sensitive;
                        this.search_generation = this.search_generation.wrapping_add(1);
                        this.recompute_search_matches(cx);
                        cx.notify();
                    })),
            )
            .child(
                div()
                    .min_w(px(44.))
                    .text_xs()
                    .text_color(if self.find_error.is_some() {
                        c.danger
                    } else if total > 0 {
                        c.warning
                    } else {
                        c.text_muted
                    })
                    .truncate()
                    .child(status_text),
            )
            .child(
                Button::new("td-find-prev")
                    .ghost()
                    .lc_icon_sm()
                    .icon(IconName::ChevronUp)
                    .disabled(total == 0)
                    .tooltip(i18n.pick("上一个匹配项", "Previous Match"))
                    .on_click(cx.listener(|this, _, _, cx| this.jump_search_match(false, cx))),
            )
            .child(
                Button::new("td-find-next")
                    .ghost()
                    .lc_icon_sm()
                    .icon(IconName::ChevronDown)
                    .disabled(total == 0)
                    .tooltip(i18n.pick("下一个匹配项", "Next Match"))
                    .on_click(cx.listener(|this, _, _, cx| this.jump_search_match(true, cx))),
            )
            .child(div().w(px(1.)).h(px(16.)).bg(c.border_default).mx(px(2.)))
            .child(
                div()
                    .w(px(170.))
                    .min_w(px(100.))
                    .child(Input::new(&self.replace_input).small().cleanable(true)),
            )
            .child(
                Button::new("td-replace-side")
                    .ghost()
                    .lc_chip()
                    .label(target_lbl)
                    .tooltip(i18n.pick(
                        "切换“全部替换”作用的文档侧（左侧/右侧）",
                        "Toggle Replace All target side (Left/Right)",
                    ))
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.find_target_side = match this.find_target_side {
                            DiffSide::Left => DiffSide::Right,
                            DiffSide::Right => DiffSide::Left,
                        };
                        cx.notify();
                    })),
            )
            .child(
                Button::new("td-replace-one")
                    .secondary()
                    .lc_toolbar()
                    .label(i18n.pick("替换", "Replace"))
                    .disabled(total == 0)
                    .on_click(cx.listener(|this, _, _, cx| this.replace_current_match(cx))),
            )
            .child(
                Button::new("td-replace-all")
                    .secondary()
                    .lc_toolbar()
                    .label(i18n.pick("全部替换", "Replace All"))
                    .disabled(total == 0)
                    .on_click(cx.listener(|this, _, _, cx| this.replace_all_matches(cx))),
            )
            .child(div().flex_1())
            .child(
                Button::new("td-find-close")
                    .ghost()
                    .lc_icon_sm()
                    .icon(IconName::X)
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.find_bar_open = false;
                        cx.notify();
                    })),
            )
    }

    fn render_annotation_bar(&self, row_ix: usize, cx: &mut Context<Self>) -> impl IntoElement {
        let c = self.rt.colors;
        let i18n = self.rt.i18n();
        let line_ref = self
            .last_diff
            .as_ref()
            .and_then(|d| d.rows.get(row_ix))
            .map(|r| {
                format!(
                    "L{} / R{}",
                    r.left_line.map(|n| (n + 1).to_string()).unwrap_or_else(|| "-".into()),
                    r.right_line.map(|n| (n + 1).to_string()).unwrap_or_else(|| "-".into())
                )
            })
            .unwrap_or_else(|| format!("#{}", row_ix + 1));

        h_flex()
            .h(px(40.))
            .w_full()
            .px(px(10.))
            .gap(px(8.))
            .items_center()
            .bg(c.surface_elevated)
            .child(
                h_flex()
                    .gap(px(5.))
                    .px(px(8.))
                    .h(px(24.))
                    .rounded(px(4.))
                    .bg(c.accent_subtle)
                    .items_center()
                    .child(icon_14(IconName::Bookmark, c.accent))
                    .child(
                        div()
                            .text_xs()
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(c.text_primary)
                            .child(format!("{} {line_ref}", i18n.t("text.annotation"))),
                    ),
            )
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .child(Input::new(&self.annotation_input).small()),
            )
            .child(
                Button::new("td-ann-save")
                    .primary()
                    .lc_action()
                    .icon(IconName::Check)
                    .label(i18n.pick("保存批注", "Save Note"))
                    .on_click(cx.listener(|this, _, _, cx| this.save_active_annotation(cx))),
            )
            .child(
                Button::new("td-ann-remove")
                    .ghost()
                    .lc_toolbar()
                    .icon(IconName::Trash)
                    .label(i18n.pick("移除书签", "Remove"))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.bookmarks.remove(&row_ix);
                        this.annotation_editing_row = None;
                        this.rebuild_minimap_segments();
                        cx.notify();
                    })),
            )
            .child(
                Button::new("td-ann-close")
                    .ghost()
                    .lc_icon_sm()
                    .icon(IconName::X)
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.annotation_editing_row = None;
                        cx.notify();
                    })),
            )
    }

    fn render_manual_align_banner(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let c = self.rt.colors;
        let i18n = self.rt.i18n();
        let hint = match self.pending_left_anchor {
            None => i18n
                .pick(
                    "手动对齐模式：先点击左侧目标行，再点击右侧目标行建立对齐锚点",
                    "Manual Alignment: click a Left line first, then click a Right line to anchor",
                )
                .to_string(),
            Some(l) => format!(
                "{} L{} → {}",
                i18n.pick("已选左侧行", "Selected Left"),
                l + 1,
                i18n.pick("请点击右侧对应行完成对齐", "now click a Right line to anchor")
            ),
        };

        h_flex()
            .h(px(36.))
            .w_full()
            .px(px(12.))
            .gap(px(8.))
            .items_center()
            .justify_between()
            .bg(c.accent_subtle)
            .child(
                h_flex()
                    .gap(px(6.))
                    .items_center()
                    .child(icon_14(IconName::Anchor, c.accent))
                    .child(div().text_xs().text_color(c.text_primary).child(hint)),
            )
            .child(
                Button::new("td-exit-align")
                    .ghost()
                    .lc_chip()
                    .label(i18n.pick("退出对齐模式", "Done"))
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.manual_align_mode = false;
                        this.pending_left_anchor = None;
                        cx.notify();
                    })),
            )
    }

    fn render_inline_edit_bar(
        &self,
        side: DiffSide,
        line_idx: usize,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let c = self.rt.colors;
        let i18n = self.rt.i18n();
        let side_badge = match side {
            DiffSide::Left => format!("{} L{}", i18n.pick("编辑左侧", "Edit Left"), line_idx + 1),
            DiffSide::Right => format!("{} R{}", i18n.pick("编辑右侧", "Edit Right"), line_idx + 1),
        };

        h_flex()
            .h(px(40.))
            .w_full()
            .px(px(10.))
            .gap(px(8.))
            .items_center()
            .bg(c.surface_elevated)
            .child(
                div()
                    .px(px(8.))
                    .h(px(24.))
                    .flex()
                    .items_center()
                    .rounded(px(4.))
                    .bg(if side == DiffSide::Left {
                        c.del_bg
                    } else {
                        c.add_bg
                    })
                    .text_xs()
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(c.text_primary)
                    .child(side_badge),
            )
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .child(Input::new(&self.inline_edit_input).small()),
            )
            .child(
                Button::new("td-edit-apply")
                    .primary()
                    .lc_action()
                    .icon(IconName::Check)
                    .label(i18n.pick("应用", "Apply"))
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.apply_inline_edit(window, cx);
                    })),
            )
            .child(
                Button::new("td-edit-del-hunk")
                    .ghost()
                    .lc_toolbar()
                    .label(i18n.pick("删除此差异块", "Delete Hunk"))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.delete_selected_hunk(side, cx);
                    })),
            )
            .child(
                Button::new("td-edit-cancel")
                    .ghost()
                    .lc_icon_sm()
                    .icon(IconName::X)
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.editing_target = None;
                        cx.notify();
                    })),
            )
    }

    fn render_column_headers(&self) -> impl IntoElement {
        let c = self.rt.colors;
        let i18n = self.rt.i18n();
        let left_name = if self.is_sample {
            format!("{} ({})", self.sample_filename, i18n.pick("原版样例", "Left Sample"))
        } else {
            self.profile
                .left
                .as_ref()
                .map(VfsUri::display_short)
                .unwrap_or_else(|| i18n.pick("左侧文档", "Left Document").into())
        };
        let right_name = if self.is_sample {
            format!("{} ({})", self.sample_filename, i18n.pick("新版样例", "Right Sample"))
        } else {
            self.profile
                .right
                .as_ref()
                .map(VfsUri::display_short)
                .unwrap_or_else(|| i18n.pick("右侧文档", "Right Document").into())
        };
        let left_lines = self.left_doc.line_count();
        let right_lines = self.right_doc.line_count();

        let (removed_lines, added_lines) = self
            .last_diff
            .as_ref()
            .map(|d| (d.stats.removed_lines, d.stats.added_lines))
            .unwrap_or((0, 0));

        h_flex()
            .h(px(26.))
            .w_full()
            .bg(c.surface_panel)
            .items_center()
            .child(
                h_flex()
                    .flex_1()
                    .min_w_0()
                    .px(px(10.))
                    .justify_between()
                    .items_center()
                    .gap(px(8.))
                    .child(
                        h_flex()
                            .min_w_0()
                            .gap(px(6.))
                            .items_center()
                            .child(status_dot(c.del_gutter))
                            .child(
                                div()
                                    .text_xs()
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(c.text_secondary)
                                    .truncate()
                                    .child(left_name),
                            ),
                    )
                    .child(
                        h_flex()
                            .gap(px(8.))
                            .items_center()
                            .flex_shrink_0()
                            .when(removed_lines > 0, |el| {
                                el.child(
                                    div()
                                        .text_xs()
                                        .font_weight(FontWeight::MEDIUM)
                                        .text_color(c.del_fg)
                                        .child(if i18n.locale() == lc_core::Locale::ZhCn {
                                            format!("仅左 -{removed_lines}")
                                        } else {
                                            format!("L-Only -{removed_lines}")
                                        }),
                                )
                            })
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(c.text_muted)
                                    .child(format!("{left_lines} L")),
                            ),
                    ),
            )
            .child(
                div()
                    .w(px(CENTER_GUTTER_WIDTH_PX))
                    .flex_shrink_0()
                    .h_full()
                    .border_x_1()
                    .border_color(c.border_default)
                    .flex()
                    .items_center()
                    .justify_center()
                    .text_xs()
                    .text_color(c.text_muted)
                    .child("⇄"),
            )
            .child(
                h_flex()
                    .flex_1()
                    .min_w_0()
                    .px(px(10.))
                    .justify_between()
                    .items_center()
                    .gap(px(8.))
                    .child(
                        h_flex()
                            .min_w_0()
                            .gap(px(6.))
                            .items_center()
                            .child(status_dot(c.add_gutter))
                            .child(
                                div()
                                    .text_xs()
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(c.text_secondary)
                                    .truncate()
                                    .child(right_name),
                            ),
                    )
                    .child(
                        h_flex()
                            .gap(px(8.))
                            .items_center()
                            .flex_shrink_0()
                            .when(added_lines > 0, |el| {
                                el.child(
                                    div()
                                        .text_xs()
                                        .font_weight(FontWeight::MEDIUM)
                                        .text_color(c.add_fg)
                                        .child(if i18n.locale() == lc_core::Locale::ZhCn {
                                            format!("仅右 +{added_lines}")
                                        } else {
                                            format!("R-Only +{added_lines}")
                                        }),
                                )
                            })
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(c.text_muted)
                                    .child(format!("{right_lines} L")),
                            ),
                    ),
            )
            .when(self.rt.show_minimap, |el| {
                el.child(diff_scrollbar_header_cap(&c))
            })
    }

    fn render_bezier_ribbon_layer(&self) -> impl IntoElement {
        let c = self.rt.colors;
        let show_ribbons = self.rt.show_bezier_ribbons;
        let segments: Arc<[RibbonSegment]> = if show_ribbons {
            Arc::clone(&self.cached_ribbon_segments)
        } else {
            Arc::from([])
        };
        let scroll_handle = self.list_scroll.clone();

        h_flex()
            .absolute()
            .inset_0()
            .size_full()
            .child(div().flex_1().h_full())
            .child(
                div()
                    .w(px(CENTER_GUTTER_WIDTH_PX))
                    .h_full()
                    .flex_shrink_0()
                    .bg(c.surface_gutter)
                    .border_x_1()
                    .border_color(c.border_default)
                    .child(
                        canvas(
                            |bounds, _, _| bounds,
                            move |bounds, _, window, _| {
                                if segments.is_empty() {
                                    return;
                                }
                                let scroll_y =
                                    (-f32::from(scroll_handle.0.borrow().base_handle.offset().y))
                                        .max(0.0);
                                let vp_h = f32::from(bounds.size.height);
                                let x0 = bounds.left();
                                let x1 = bounds.right();
                                let mid_x = (x0 + x1) * 0.5;
                                let top = bounds.top();

                                for seg in segments.iter() {
                                    let mut ly0 =
                                        seg.left_vis_start as f32 * DIFF_ROW_HEIGHT_PX - scroll_y;
                                    let mut ly1 =
                                        seg.left_vis_end as f32 * DIFF_ROW_HEIGHT_PX - scroll_y;
                                    let mut ry0 =
                                        seg.right_vis_start as f32 * DIFF_ROW_HEIGHT_PX - scroll_y;
                                    let mut ry1 =
                                        seg.right_vis_end as f32 * DIFF_ROW_HEIGHT_PX - scroll_y;

                                    if seg.left_empty {
                                        let mid = (ly0 + ly1) * 0.5;
                                        ly0 = mid - 1.5;
                                        ly1 = mid + 1.5;
                                    }
                                    if seg.right_empty {
                                        let mid = (ry0 + ry1) * 0.5;
                                        ry0 = mid - 1.5;
                                        ry1 = mid + 1.5;
                                    }

                                    // Viewport cull for 100k-line performance.
                                    if (ly1 < -24.0 && ry1 < -24.0)
                                        || (ly0 > vp_h + 24.0 && ry0 > vp_h + 24.0)
                                    {
                                        continue;
                                    }

                                    let mut fill_color = match seg.kind {
                                        DiffKind::Added => c.ribbon_add,
                                        DiffKind::Removed => c.ribbon_del,
                                        DiffKind::Modified => c.ribbon_mod,
                                        DiffKind::Moved => c.ribbon_move,
                                        DiffKind::Conflict => c.ribbon_conflict,
                                        DiffKind::Unchanged => continue,
                                    };
                                    if seg.unimportant {
                                        fill_color = fill_color.opacity(0.35);
                                    }

                                    let p0 = point(x0, top + px(ly0));
                                    let p1 = point(x1, top + px(ry0));
                                    let p2 = point(x1, top + px(ry1));
                                    let p3 = point(x0, top + px(ly1));

                                    let mut path = PathBuilder::fill();
                                    path.move_to(p0);
                                    path.cubic_bezier_to(p1, point(mid_x, p0.y), point(mid_x, p1.y));
                                    path.line_to(p2);
                                    path.cubic_bezier_to(p3, point(mid_x, p2.y), point(mid_x, p3.y));
                                    path.close();

                                    if let Ok(built) = path.build() {
                                        window.paint_path(built, fill_color);
                                    }
                                }
                            },
                        )
                        .size_full(),
                    ),
            )
            .child(div().flex_1().h_full())
    }

    fn render_visible_row(&self, vis_ix: usize, cx: &mut Context<Self>) -> AnyElement {
        let c = self.rt.colors;
        let i18n = self.rt.i18n();
        let Some(item) = self.visible_items.get(vis_ix).cloned() else {
            return div().h(px(DIFF_ROW_HEIGHT_PX)).into_any_element();
        };

        let row_ix = match item {
            VisibleRowItem::Folded { start_row, end_row } => {
                let hidden_count = end_row.saturating_sub(start_row);
                let label = if i18n.locale() == lc_core::Locale::ZhCn {
                    format!("··· 已折叠 {hidden_count} 行相同上下文（点击展开此段） ···")
                } else {
                    format!("··· Folded {hidden_count} unchanged lines (click to expand) ···")
                };
                return h_flex()
                    .id(("diff-folded-row", start_row))
                    .h(px(DIFF_ROW_HEIGHT_PX))
                    .w_full()
                    .items_center()
                    .justify_center()
                    .gap(px(6.))
                    .bg(c.surface_panel)
                    .border_y_1()
                    .border_color(c.border_subtle)
                    .hover(|s| s.bg(c.surface_hover))
                    .cursor_pointer()
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(move |this, _, _, cx| {
                            this.expanded_folds.insert(start_row);
                            this.rebuild_visible_indices();
                            cx.notify();
                        }),
                    )
                    .child(icon_14(IconName::ChevronsUpDown, c.accent))
                    .child(
                        div()
                            .text_xs()
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(c.text_secondary)
                            .child(label),
                    )
                    .into_any_element();
            }
            VisibleRowItem::Row(ix) => ix,
        };

        let Some(diff) = &self.last_diff else {
            return div().h(px(DIFF_ROW_HEIGHT_PX)).into_any_element();
        };
        let Some(row) = diff.rows.get(row_ix) else {
            return div().h(px(DIFF_ROW_HEIGHT_PX)).into_any_element();
        };

        let is_selected = self.selected_row == Some(row_ix);
        let is_unimportant = row.importance == DiffImportance::Unimportant;
        let show_ln = self.rt.show_line_numbers;
        let bookmark_note = self.bookmarks.get(&row_ix);
        let is_bookmarked = bookmark_note.is_some();
        let has_note = bookmark_note.is_some_and(|n| !n.trim().is_empty());

        let (left_bg, left_gutter) =
            side_row_colors(row, DiffSide::Left, is_unimportant, is_selected, &c);
        let (right_bg, right_gutter) =
            side_row_colors(row, DiffSide::Right, is_unimportant, is_selected, &c);

        let left_search_hits = self
            .search_hits_by_cell
            .get(&(row_ix, true))
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let right_search_hits = self
            .search_hits_by_cell
            .get(&(row_ix, false))
            .map(Vec::as_slice)
            .unwrap_or(&[]);

        // Determine if this row is the first visible row of a hunk to show `→` / `←` copy buttons.
        let hunk_action_id = row.hunk_id.filter(|&hid| {
            self.hunk_first_visible
                .get(hid)
                .copied()
                .flatten()
                == Some(vis_ix)
        });

        let left_anchored = row.left_line.is_some_and(|l| {
            self.pending_left_anchor == Some(l)
                || self.manual_alignment.anchors.iter().any(|&(al, _)| al == l)
        });
        let right_anchored = row.right_line.is_some_and(|r| {
            self.manual_alignment.anchors.iter().any(|&(_, ar)| ar == r)
        });

        let left_line_opt = row.left_line;
        let right_line_opt = row.right_line;

        h_flex()
            .id(("diff-row", vis_ix))
            .h(px(DIFF_ROW_HEIGHT_PX))
            .w_full()
            .items_center()
            // LEFT PANE CELL
            .child(
                h_flex()
                    .id(("diff-left-cell", vis_ix))
                    .flex_1()
                    .min_w_0()
                    .h_full()
                    .bg(left_bg)
                    .items_center()
                    .overflow_hidden()
                    .cursor_pointer()
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(move |this, ev: &MouseDownEvent, window, cx| {
                            this.handle_row_click(row_ix, DiffSide::Left, cx);
                            if ev.click_count >= 2 {
                                if let Some(l) = left_line_opt {
                                    this.start_inline_edit(DiffSide::Left, l, window, cx);
                                }
                            }
                        }),
                    )
                    // 3px semantic gutter strip
                    .child(div().w(px(3.)).h_full().bg(left_gutter).flex_shrink_0())
                    // Compact 18px bookmark / review annotation gutter toggle
                    .child(
                        div()
                            .id(("diff-bm", row_ix))
                            .w(px(18.))
                            .h_full()
                            .flex_shrink_0()
                            .flex()
                            .items_center()
                            .justify_center()
                            .bg(if is_bookmarked {
                                c.accent_subtle
                            } else {
                                c.surface_gutter
                            })
                            .hover(|s| s.bg(c.surface_hover))
                            .cursor_pointer()
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(move |this, _, window, cx| {
                                    cx.stop_propagation();
                                    this.set_selected_row(Some(row_ix));
                                    this.toggle_or_edit_bookmark(row_ix, window, cx);
                                }),
                            )
                            .when(is_bookmarked, |el| {
                                el.child(icon_12(
                                    IconName::Bookmark,
                                    if has_note { c.warning } else { c.accent },
                                ))
                            }),
                    )
                    // Line number gutter
                    .when(show_ln, |el| {
                        el.child(
                            div()
                                .w(px(44.))
                                .h_full()
                                .px(px(6.))
                                .flex_shrink_0()
                                .flex()
                                .items_center()
                                .justify_end()
                                .bg(if left_anchored {
                                    c.accent_subtle
                                } else {
                                    c.surface_gutter
                                })
                                .border_r_1()
                                .border_color(c.border_subtle)
                                .text_xs()
                                .text_color(if left_anchored { c.accent } else { c.text_muted })
                                .child(
                                    row.left_line
                                        .map(|n| (n + 1).to_string())
                                        .unwrap_or_default(),
                                ),
                        )
                    })
                    // Code content with syntax highlighting + inline word-diff + search highlights
                    .child(render_code_cell(
                        row,
                        DiffSide::Left,
                        is_unimportant,
                        if self.syntax_enabled {
                            left_line_opt
                                .and_then(|l| self.left_syntax.get(l))
                                .map(Vec::as_slice)
                                .unwrap_or(&[])
                        } else {
                            &[]
                        },
                        left_search_hits,
                        &c,
                    )),
            )
            // CENTRAL 48px TRANSPARENT GUTTER (ribbons paint underneath; copy arrows sit on top)
            .child(
                h_flex()
                    .w(px(CENTER_GUTTER_WIDTH_PX))
                    .h_full()
                    .flex_shrink_0()
                    .items_center()
                    .justify_center()
                    .gap(px(2.))
                    .when_some(hunk_action_id, |el, hid| {
                        el.child(
                            div()
                                .id(("hunk-l2r", hid))
                                .w(px(18.))
                                .h(px(18.))
                                .rounded(px(3.))
                                .bg(c.surface_elevated)
                                .border_1()
                                .border_color(c.border_strong)
                                .hover(|s| s.bg(c.accent).border_color(c.accent))
                                .cursor_pointer()
                                .flex()
                                .items_center()
                                .justify_center()
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(move |this, _, _, cx| {
                                        cx.stop_propagation();
                                        this.copy_hunk(hid, true, cx);
                                    }),
                                )
                                .child(icon_12(IconName::ArrowRight, c.text_primary)),
                        )
                        .child(
                            div()
                                .id(("hunk-r2l", hid))
                                .w(px(18.))
                                .h(px(18.))
                                .rounded(px(3.))
                                .bg(c.surface_elevated)
                                .border_1()
                                .border_color(c.border_strong)
                                .hover(|s| s.bg(c.accent).border_color(c.accent))
                                .cursor_pointer()
                                .flex()
                                .items_center()
                                .justify_center()
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(move |this, _, _, cx| {
                                        cx.stop_propagation();
                                        this.copy_hunk(hid, false, cx);
                                    }),
                                )
                                .child(icon_12(IconName::ArrowLeft, c.text_primary)),
                        )
                    }),
            )
            // RIGHT PANE CELL
            .child(
                h_flex()
                    .id(("diff-right-cell", vis_ix))
                    .flex_1()
                    .min_w_0()
                    .h_full()
                    .bg(right_bg)
                    .items_center()
                    .overflow_hidden()
                    .cursor_pointer()
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(move |this, ev: &MouseDownEvent, window, cx| {
                            this.handle_row_click(row_ix, DiffSide::Right, cx);
                            if ev.click_count >= 2 {
                                if let Some(r) = right_line_opt {
                                    this.start_inline_edit(DiffSide::Right, r, window, cx);
                                }
                            }
                        }),
                    )
                    .child(div().w(px(3.)).h_full().bg(right_gutter).flex_shrink_0())
                    .when(show_ln, |el| {
                        el.child(
                            div()
                                .w(px(44.))
                                .h_full()
                                .px(px(6.))
                                .flex_shrink_0()
                                .flex()
                                .items_center()
                                .justify_end()
                                .bg(if right_anchored {
                                    c.accent_subtle
                                } else {
                                    c.surface_gutter
                                })
                                .border_r_1()
                                .border_color(c.border_subtle)
                                .text_xs()
                                .text_color(if right_anchored { c.accent } else { c.text_muted })
                                .child(
                                    row.right_line
                                        .map(|n| (n + 1).to_string())
                                        .unwrap_or_default(),
                                ),
                        )
                    })
                    .child(render_code_cell(
                        row,
                        DiffSide::Right,
                        is_unimportant,
                        if self.syntax_enabled {
                            right_line_opt
                                .and_then(|r| self.right_syntax.get(r))
                                .map(Vec::as_slice)
                                .unwrap_or(&[])
                        } else {
                            &[]
                        },
                        right_search_hits,
                        &c,
                    )),
            )
            .into_any_element()
    }

    fn render_minimap(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let c = self.rt.colors;
        let segments = Arc::clone(&self.cached_minimap_segments);
        let total_vis = self.visible_items.len();
        let cursor_ratio = self.selected_row.and_then(|row_ix| {
            let vis_ix = self.row_to_visible.get(row_ix).copied().flatten()?;
            (total_vis > 0).then(|| ((vis_ix as f32 + 0.5) / total_vis as f32).clamp(0.0, 1.0))
        });

        render_diff_scrollbar_with_click(
            "global-diff-minimap",
            &self.list_scroll,
            &self.minimap_state,
            total_vis,
            DIFF_ROW_HEIGHT_PX,
            segments,
            cursor_ratio,
            &c,
            Some(|this: &mut Self, click_ratio: f32, _window: &mut Window, cx: &mut Context<Self>| {
                if !this.visible_items.is_empty() {
                    let target_vis = ((click_ratio * this.visible_items.len() as f32) as usize)
                        .min(this.visible_items.len() - 1);
                    if let Some(VisibleRowItem::Row(row_ix)) = this.visible_items.get(target_vis) {
                        this.set_selected_row(Some(*row_ix));
                        this.emit_selected_line_detail(cx);
                    }
                }
            }),
            cx,
        )
    }

    /// Scheme B stacked character-level Line Detail Alignment Strip anchored at the bottom of the view.
    fn render_line_detail_strip(&self) -> impl IntoElement {
        let c = self.rt.colors;
        let i18n = self.rt.i18n();

        let (left_ln, right_ln, left_txt, right_txt, left_syn, right_syn, left_spans, right_spans, sim_pct) =
            match &self.cached_line_detail {
                Some(cached) => (
                    cached.left_ln.as_str(),
                    cached.right_ln.as_str(),
                    cached.left_txt.as_str(),
                    cached.right_txt.as_str(),
                    if self.syntax_enabled {
                        cached
                            .left_line_idx
                            .and_then(|l| self.left_syntax.get(l))
                            .map(Vec::as_slice)
                            .unwrap_or(&[])
                    } else {
                        &[]
                    },
                    if self.syntax_enabled {
                        cached
                            .right_line_idx
                            .and_then(|ri| self.right_syntax.get(ri))
                            .map(Vec::as_slice)
                            .unwrap_or(&[])
                    } else {
                        &[]
                    },
                    cached.strip.left_spans.as_slice(),
                    cached.strip.right_spans.as_slice(),
                    (cached.strip.similarity * 100.0).round() as u32,
                ),
                None => ("-", "-", "", "", &[][..], &[][..], &[][..], &[][..], 100),
            };

        v_flex()
            .w_full()
            .bg(c.surface_panel)
            .px(px(10.))
            .py(px(6.))
            .gap(px(4.))
            .child(
                h_flex()
                    .w_full()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .text_xs()
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(c.text_secondary)
                            .child(i18n.pick(
                                "当前行字符级上下叠放放大镜",
                                "Line Detail Character Alignment Strip",
                            )),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(c.text_muted)
                            .child(format!(
                                "{left_ln} ↔ {right_ln}  ·  {} {sim_pct}%",
                                i18n.pick("相似度", "Similarity")
                            )),
                    ),
            )
            // Top row: Left characters highlighted with syntax + character diff
            .child(render_strip_line(
                left_ln,
                left_txt,
                left_syn,
                left_spans,
                c.del_bg,
                c.del_gutter,
                c.del_word,
                &c,
            ))
            // Bottom row: Right characters highlighted with syntax + character diff
            .child(render_strip_line(
                right_ln,
                right_txt,
                right_syn,
                right_spans,
                c.add_bg,
                c.add_gutter,
                c.add_word,
                &c,
            ))
    }

    fn render_language_picker_popover(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let c = self.rt.colors;
        let i18n = self.rt.i18n();
        let query = self
            .lang_filter_input
            .read(cx)
            .value()
            .trim()
            .to_ascii_lowercase();
        let filtered: Vec<_> = cached_supported_languages()
            .iter()
            .filter(|info| {
                query.is_empty()
                    || info.id.contains(&query)
                    || info.display_name.to_ascii_lowercase().contains(&query)
                    || info.extensions.iter().any(|e| e.contains(&query))
            })
            .collect();

        div()
            .id("td-lang-picker-backdrop")
            .absolute()
            .inset_0()
            .occlude()
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _, _, cx| {
                    this.lang_picker_open = false;
                    cx.notify();
                }),
            )
            .child(
                v_flex()
                    .id("td-lang-picker-card")
                    .absolute()
                    .top(px(82.))
                    .left(px(340.))
                    .w(px(268.))
                    .max_h(px(340.))
                    .rounded(px(8.))
                    .bg(c.surface_elevated)
                    .border_1()
                    .border_color(c.border_strong)
                    .overflow_hidden()
                    .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                    .child(
                        h_flex()
                            .h(px(38.))
                            .px(px(8.))
                            .gap(px(6.))
                            .items_center()
                            .child(icon_14(IconName::Search, c.text_muted))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .child(Input::new(&self.lang_filter_input).small().appearance(false)),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(c.text_muted)
                                    .child(format!("{}", filtered.len())),
                            ),
                    )
                    .child(hairline_h(&c))
                    .child(
                        v_flex()
                            .id("td-lang-picker-list")
                            .flex_1()
                            .max_h(px(292.))
                            .overflow_y_scroll()
                            .p(px(4.))
                            .gap(px(2.))
                            .children(if filtered.is_empty() {
                                vec![
                                    div()
                                        .py(px(16.))
                                        .flex()
                                        .justify_center()
                                        .text_xs()
                                        .text_color(c.text_muted)
                                        .child(i18n.pick("未找到匹配语言", "No matching language"))
                                        .into_any_element(),
                                ]
                            } else {
                                filtered
                                    .into_iter()
                                    .enumerate()
                                    .map(|(ix, info)| {
                                        let id_owned = info.id.clone();
                                        let is_selected = self.selected_language == info.id;
                                        let is_auto_resolved = self.selected_language == "auto"
                                            && info.id == self.resolved_language
                                            && info.id != "auto";
                                        let ext_preview = if info.id == "auto" {
                                            format!("→ {}", language_display_name(&self.resolved_language))
                                        } else {
                                            info.extensions
                                                .iter()
                                                .take(3)
                                                .map(|e| format!(".{e}"))
                                                .collect::<Vec<_>>()
                                                .join(" ")
                                        };

                                        h_flex()
                                            .id(("td-lang-opt", ix))
                                            .h(px(26.))
                                            .px(px(8.))
                                            .rounded(px(4.))
                                            .items_center()
                                            .justify_between()
                                            .gap(px(8.))
                                            .bg(if is_selected {
                                                c.accent_subtle
                                            } else {
                                                Hsla::transparent_black()
                                            })
                                            .hover(|s| s.bg(c.surface_hover))
                                            .cursor_pointer()
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                this.select_language(id_owned.clone(), cx);
                                            }))
                                            .child(
                                                div()
                                                    .text_xs()
                                                    .font_weight(if is_selected || is_auto_resolved {
                                                        FontWeight::MEDIUM
                                                    } else {
                                                        FontWeight::NORMAL
                                                    })
                                                    .text_color(if is_selected {
                                                        c.accent
                                                    } else {
                                                        c.text_primary
                                                    })
                                                    .truncate()
                                                    .child(info.display_name.clone()),
                                            )
                                            .child(
                                                div()
                                                    .text_xs()
                                                    .text_color(c.text_muted)
                                                    .flex_shrink_0()
                                                    .child(ext_preview),
                                            )
                                            .into_any_element()
                                    })
                                    .collect()
                            }),
                    ),
            )
    }
}

impl Render for TextDiffView {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let c = self.rt.colors;
        let visible_len = self.visible_items.len();

        v_flex()
            .relative()
            .size_full()
            .bg(c.surface_editor)
            .overflow_hidden()
            .track_focus(&self.focus_handle)
            .on_key_down(cx.listener(|this, event: &KeyDownEvent, window, cx| {
                let ctrl = event.keystroke.modifiers.control || event.keystroke.modifiers.platform;
                if ctrl && event.keystroke.key.eq_ignore_ascii_case("f") {
                    this.open_find_bar(window, cx);
                    cx.stop_propagation();
                } else if event.keystroke.key == "escape" {
                    if this.find_bar_open || this.annotation_editing_row.is_some() {
                        this.find_bar_open = false;
                        this.annotation_editing_row = None;
                        cx.notify();
                        cx.stop_propagation();
                    }
                }
            }))
            // 1. Twin VFS Path Bar
            .child(self.render_path_bar(cx))
            .child(hairline_h(&c))
            // 2. Precision 36px Action Toolbar
            .child(self.render_toolbar(cx))
            .child(hairline_h(&c))
            // 2b. Optional Global Ctrl+F Regex Find & Replace Bar
            .when(self.find_bar_open, |el| {
                el.child(self.render_find_replace_bar(cx))
                    .child(hairline_h(&c))
            })
            // 2c. Optional Line Bookmark & Review Annotation Editor Bar
            .when_some(self.annotation_editing_row, |el, row_ix| {
                el.child(self.render_annotation_bar(row_ix, cx))
                    .child(hairline_h(&c))
            })
            // 3. Optional Manual Alignment Guidance Banner
            .when(self.manual_align_mode, |el| {
                el.child(self.render_manual_align_banner(cx))
                    .child(hairline_h(&c))
            })
            // 4. Optional Live Inline Line Editor Bar
            .when_some(self.editing_target, |el, (side, line_idx)| {
                el.child(self.render_inline_edit_bar(side, line_idx, cx))
                    .child(hairline_h(&c))
            })
            // 5. Column Header Strip
            .child(self.render_column_headers())
            .child(hairline_h(&c))
            // 6. Main Diff Canvas: Bezier Ribbon Layer + Synchronized uniform_list + Global Minimap
            .child(
                h_flex()
                    .flex_1()
                    .w_full()
                    .min_h_0()
                    .overflow_hidden()
                    .child(
                        div()
                            .relative()
                            .flex_1()
                            .h_full()
                            .min_w_0()
                            .overflow_hidden()
                            .child(self.render_bezier_ribbon_layer())
                            .child(
                                uniform_list(
                                    "text-diff-uniform-list",
                                    visible_len,
                                    cx.processor(
                                        |this, range: Range<usize>, _window, cx| {
                                            range
                                                .map(|vis_ix| this.render_visible_row(vis_ix, cx))
                                                .collect::<Vec<_>>()
                                        },
                                    ),
                                )
                                .track_scroll(&self.list_scroll)
                                .size_full(),
                            ),
                    )
                    .when(self.rt.show_minimap, |el| {
                        el.child(self.render_minimap(cx))
                    }),
            )
            // 7. Scheme B Stacked Character-Level Line Detail Alignment Strip
            .when(self.rt.show_line_detail_strip, |el| {
                el.child(hairline_h(&c))
                    .child(self.render_line_detail_strip())
            })
            // 8. Optional Compact 90+ Language Picker Popover
            .when(self.lang_picker_open, |el| {
                el.child(self.render_language_picker_popover(cx))
            })
    }
}

fn side_row_colors(
    row: &AlignedRow,
    side: DiffSide,
    unimportant: bool,
    selected: bool,
    c: &DiffThemeColors,
) -> (Hsla, Hsla) {
    let has_line = match side {
        DiffSide::Left => row.left_line.is_some(),
        DiffSide::Right => row.right_line.is_some(),
    };
    if !has_line {
        let bg = if selected { c.selection_bg } else { c.empty_hatch };
        return (bg, Hsla::transparent_black());
    }

    let (mut bg, mut gutter) = match row.kind {
        DiffKind::Unchanged => (c.surface_editor, Hsla::transparent_black()),
        DiffKind::Removed => (c.del_bg, c.del_gutter),
        DiffKind::Added => (c.add_bg, c.add_gutter),
        DiffKind::Modified => match side {
            DiffSide::Left => (c.del_bg, c.mod_gutter),
            DiffSide::Right => (c.add_bg, c.mod_gutter),
        },
        DiffKind::Moved => (c.move_bg, c.move_gutter),
        DiffKind::Conflict => (c.conflict_bg, c.conflict_border),
    };

    if unimportant && row.kind != DiffKind::Unchanged {
        bg = bg.opacity(0.35);
        gutter = gutter.opacity(0.45);
    }
    if selected {
        bg = bg.blend(c.selection_bg.opacity(0.55));
    }
    (bg, gutter)
}

fn render_code_cell(
    row: &AlignedRow,
    side: DiffSide,
    unimportant: bool,
    syntax_spans: &[SyntaxSpan],
    search_hits: &[(Range<usize>, bool)],
    c: &DiffThemeColors,
) -> impl IntoElement {
    let muted_ast = unimportant && row.kind != DiffKind::Unchanged;
    let text_color = if muted_ast {
        c.ast_comment_muted
    } else {
        c.text_primary
    };

    let plain = match side {
        DiffSide::Left => row.left_text.as_deref().unwrap_or(""),
        DiffSide::Right => row.right_text.as_deref().unwrap_or(""),
    };

    let mut word_highlights: Vec<(Range<usize>, Hsla)> = row
        .inline
        .as_ref()
        .map(|inl| {
            let (spans, word_bg) = match side {
                DiffSide::Left => (&inl.left_spans, c.del_word),
                DiffSide::Right => (&inl.right_spans, c.add_word),
            };
            let effective_bg = if unimportant {
                word_bg.opacity(0.35)
            } else {
                word_bg
            };
            spans
                .iter()
                .filter(|s| matches!(s.tag, InlineTag::Delete | InlineTag::Insert))
                .map(|s| (s.byte_range.clone(), effective_bg))
                .collect()
        })
        .unwrap_or_default();

    for (range, is_active) in search_hits {
        let hit_bg = if *is_active {
            c.warning.opacity(0.80)
        } else {
            c.warning.opacity(0.38)
        };
        word_highlights.push((range.clone(), hit_bg));
    }

    let active_syntax = if muted_ast { &[] } else { syntax_spans };

    div()
        .flex_1()
        .min_w_0()
        .h_full()
        .px(px(8.))
        .flex()
        .items_center()
        .overflow_hidden()
        .whitespace_nowrap()
        .font_family("Cascadia Code")
        .text_xs()
        .text_color(text_color)
        .child(build_styled_code_line(
            plain,
            active_syntax,
            &word_highlights,
            text_color,
            &c.syntax,
        ))
        .into_any_element()
}

#[allow(clippy::too_many_arguments)]
fn render_strip_line(
    line_label: &str,
    line_text: &str,
    syntax_spans: &[SyntaxSpan],
    spans: &[InlineSpan],
    row_bg: Hsla,
    gutter_color: Hsla,
    highlight_bg: Hsla,
    c: &DiffThemeColors,
) -> impl IntoElement {
    let word_highlights: Vec<(Range<usize>, Hsla)> = spans
        .iter()
        .filter(|s| s.tag != InlineTag::Equal)
        .map(|s| (s.byte_range.clone(), highlight_bg))
        .collect();

    h_flex()
        .h(px(24.))
        .w_full()
        .px(px(8.))
        .gap(px(8.))
        .items_center()
        .rounded(px(4.))
        .bg(row_bg)
        .border_l_2()
        .border_color(gutter_color)
        .overflow_hidden()
        .child(
            div()
                .w(px(40.))
                .flex_shrink_0()
                .text_right()
                .text_xs()
                .text_color(c.text_muted)
                .child(line_label.to_string()),
        )
        .child(
            div()
                .flex_1()
                .min_w_0()
                .flex()
                .items_center()
                .overflow_hidden()
                .whitespace_nowrap()
                .font_family("Cascadia Code")
                .text_xs()
                .text_color(c.text_primary)
                .child(build_styled_code_line(
                    line_text,
                    syntax_spans,
                    &word_highlights,
                    c.text_primary,
                    &c.syntax,
                )),
        )
}

fn symbol_kind_short(kind: SymbolKind) -> &'static str {
    match kind {
        SymbolKind::Function => "fn",
        SymbolKind::Method => "method",
        SymbolKind::Struct => "struct",
        SymbolKind::Enum => "enum",
        SymbolKind::Trait => "trait",
        SymbolKind::Impl => "impl",
        SymbolKind::Class => "class",
        SymbolKind::Interface => "iface",
        SymbolKind::TypeAlias => "type",
        SymbolKind::Const => "const",
        SymbolKind::Module => "mod",
        SymbolKind::Import => "use",
        SymbolKind::Comment => "//",
        SymbolKind::JsonKey => "key",
        SymbolKind::Macro => "macro",
        SymbolKind::Other => "sym",
    }
}

fn semantic_to_diff_kind(delta: SemanticDeltaKind) -> DiffKind {
    match delta {
        SemanticDeltaKind::Unchanged
        | SemanticDeltaKind::FormattingOnly
        | SemanticDeltaKind::CommentOnly => DiffKind::Unchanged,
        SemanticDeltaKind::Added => DiffKind::Added,
        SemanticDeltaKind::Removed => DiffKind::Removed,
        SemanticDeltaKind::Modified => DiffKind::Modified,
        SemanticDeltaKind::Moved => DiffKind::Moved,
    }
}

/// Build the visible row sequence, collapsing runs of strictly more than 7 consecutive
/// unchanged rows when `fold_unchanged` is enabled (preserving ±3 context lines around every hunk).
fn build_folded_visible_items(
    rows: &[AlignedRow],
    filter: DiffRowFilter,
    ast_semantic_mode: bool,
    fold_unchanged: bool,
    expanded_folds: &BTreeSet<usize>,
) -> (Vec<VisibleRowItem>, Vec<Option<usize>>) {
    let mut items = Vec::with_capacity(rows.len());
    let mut row_to_visible = vec![None; rows.len()];

    if !fold_unchanged || filter != DiffRowFilter::All {
        for (row_ix, row) in rows.iter().enumerate() {
            let include = match filter {
                DiffRowFilter::All => true,
                DiffRowFilter::DiffsOnly => {
                    if ast_semantic_mode {
                        row.kind != DiffKind::Unchanged
                            && row.importance == DiffImportance::Important
                    } else {
                        row.kind != DiffKind::Unchanged
                    }
                }
                DiffRowFilter::EqualOnly => {
                    row.kind == DiffKind::Unchanged
                        || (ast_semantic_mode && row.importance == DiffImportance::Unimportant)
                }
            };
            if include {
                let vis_ix = items.len();
                items.push(VisibleRowItem::Row(row_ix));
                row_to_visible[row_ix] = Some(vis_ix);
            }
        }
        return (items, row_to_visible);
    }

    // Mark changed rows plus ±FOLD_CONTEXT_LINES context around each changed row.
    let mut keep = vec![false; rows.len()];
    for (idx, row) in rows.iter().enumerate() {
        let is_changed = if ast_semantic_mode {
            row.kind != DiffKind::Unchanged && row.importance == DiffImportance::Important
        } else {
            row.kind != DiffKind::Unchanged
        };
        if is_changed {
            let start = idx.saturating_sub(FOLD_CONTEXT_LINES);
            let end = (idx + FOLD_CONTEXT_LINES + 1).min(rows.len());
            for slot in &mut keep[start..end] {
                *slot = true;
            }
        }
    }

    let mut i = 0usize;
    while i < rows.len() {
        if keep[i] {
            let vis_ix = items.len();
            items.push(VisibleRowItem::Row(i));
            row_to_visible[i] = Some(vis_ix);
            i += 1;
        } else {
            let run_start = i;
            while i < rows.len() && !keep[i] {
                i += 1;
            }
            let run_len = i - run_start;
            if run_len >= FOLD_MIN_UNCHANGED_RUN && !expanded_folds.contains(&run_start) {
                items.push(VisibleRowItem::Folded {
                    start_row: run_start,
                    end_row: i,
                });
            } else {
                for r in run_start..i {
                    let vis_ix = items.len();
                    items.push(VisibleRowItem::Row(r));
                    row_to_visible[r] = Some(vis_ix);
                }
            }
        }
    }

    (items, row_to_visible)
}

fn compile_find_regex(pattern: &str, case_sensitive: bool) -> Result<RuleEngine, String> {
    let rule = GrammarRule {
        name: "find".into(),
        kind: GrammarElementKind::Custom("find".into()),
        pattern: pattern.to_string(),
        end_pattern: None,
        important: true,
        case_sensitive,
        multiline: false,
    };
    RuleEngine::new(ComparisonRules::default(), vec![rule]).map_err(|e| e.to_string())
}

fn find_matches_in_line(
    line: &str,
    query: &str,
    regex_mode: bool,
    case_sensitive: bool,
    compiled: Option<&RuleEngine>,
) -> Vec<Range<usize>> {
    if query.is_empty() || line.is_empty() {
        return Vec::new();
    }
    if regex_mode {
        let Some(engine) = compiled else {
            return Vec::new();
        };
        return engine
            .find_grammar_spans(line)
            .into_iter()
            .filter(|s| s.byte_range.start < s.byte_range.end && s.byte_range.end <= line.len())
            .map(|s| s.byte_range)
            .collect();
    }

    if case_sensitive {
        let mut ranges = Vec::new();
        let mut offset = 0usize;
        while offset < line.len() {
            let Some(rel) = line[offset..].find(query) else {
                break;
            };
            let start = offset + rel;
            let end = start + query.len();
            ranges.push(start..end);
            offset = end;
        }
        return ranges;
    }

    // Unicode-safe case-insensitive literal scan preserving exact original byte ranges.
    let needle_chars: Vec<char> = query.chars().flat_map(char::to_lowercase).collect();
    if needle_chars.is_empty() {
        return Vec::new();
    }
    let hay_chars: Vec<(usize, usize, char)> = line
        .char_indices()
        .flat_map(|(byte_idx, ch)| {
            let byte_end = byte_idx + ch.len_utf8();
            ch.to_lowercase()
                .map(move |lc| (byte_idx, byte_end, lc))
        })
        .collect();

    let mut ranges = Vec::new();
    let nlen = needle_chars.len();
    let mut i = 0usize;
    while i + nlen <= hay_chars.len() {
        let matched = (0..nlen).all(|k| hay_chars[i + k].2 == needle_chars[k]);
        if matched {
            let start = hay_chars[i].0;
            let end = hay_chars[i + nlen - 1].1;
            if start < end && line.is_char_boundary(start) && line.is_char_boundary(end) {
                ranges.push(start..end);
            }
            i += nlen;
        } else {
            i += 1;
        }
    }
    ranges
}

fn replace_matches_in_line(line: &str, ranges: &[Range<usize>], replacement: &str) -> String {
    if ranges.is_empty() {
        return line.to_string();
    }
    let mut out = String::with_capacity(line.len());
    let mut cursor = 0usize;
    for r in ranges {
        if r.start < cursor || r.end > line.len() || !line.is_char_boundary(r.start) || !line.is_char_boundary(r.end) {
            continue;
        }
        out.push_str(&line[cursor..r.start]);
        out.push_str(replacement);
        cursor = r.end;
    }
    out.push_str(&line[cursor..]);
    out
}

fn build_annotations_section(
    diff: &DiffResult,
    bookmarks: &BTreeMap<usize, String>,
) -> Option<ReportSection> {
    if bookmarks.is_empty() {
        return None;
    }
    let mut rows = Vec::with_capacity(bookmarks.len());
    for (&row_ix, note) in bookmarks {
        let Some(row) = diff.rows.get(row_ix) else {
            continue;
        };
        let key = format!(
            "L{} / R{}",
            row.left_line
                .map(|n| (n + 1).to_string())
                .unwrap_or_else(|| "-".into()),
            row.right_line
                .map(|n| (n + 1).to_string())
                .unwrap_or_else(|| "-".into())
        );
        let code_excerpt = row
            .right_text
            .as_deref()
            .or(row.left_text.as_deref())
            .unwrap_or("")
            .trim()
            .to_string();
        let note_text = if note.trim().is_empty() {
            "(Bookmarked)".to_string()
        } else {
            note.trim().to_string()
        };
        rows.push((key, code_excerpt, note_text, row.kind));
    }
    if rows.is_empty() {
        None
    } else {
        Some(ReportSection::KeyValueDiff {
            heading: "Review Annotations".into(),
            rows,
        })
    }
}

const SAMPLE_AUTH_LEFT: &str = r#"use std::time::{Duration, SystemTime};

/// Token validation configuration for API gateway sessions.
pub struct AuthConfig {
    pub issuer: String,
    pub leeway_secs: u64,
    pub max_ttl_secs: u64,
}

pub fn verify_hmac_signature(secret: &[u8], payload: &[u8], expected: &[u8]) -> bool {
    let mut acc: u8 = 0;
    for (idx, (&b, &e)) in payload.iter().zip(expected.iter()).enumerate() {
        let mask = secret[idx % secret.len().max(1)];
        acc |= (b ^ mask) ^ e;
    }
    acc == 0 && !expected.is_empty()
}

impl AuthConfig {
    pub fn validate_expiry(&self, issued_at: u64, now: u64) -> bool {
        // Legacy window check before sliding refresh support.
        now <= issued_at.saturating_add(self.max_ttl_secs)
    }

    pub fn format_header(&self, token: &str) -> String {
        format!("Bearer {}:{}", self.issuer, token)
    }

    pub fn is_trusted_issuer(&self, candidate: &str) -> bool {
        // Verify issuer matches configured authority.
        self.issuer.eq_ignore_ascii_case(candidate)
    }
}

pub fn deprecated_cookie_hash(raw: &str) -> u64 {
    raw.bytes().fold(0u64, |acc, b| acc.wrapping_mul(31) ^ b as u64)
}
"#;

const SAMPLE_AUTH_RIGHT: &str = r#"use std::time::{Duration, SystemTime};

/// Token validation configuration for API gateway sessions (v2 strict).
pub struct AuthConfig {
    pub issuer: String,
    pub leeway_secs: u64,
    pub max_ttl_secs: u64,
    pub require_jti: bool,
}

impl AuthConfig {
    pub fn validate_expiry(&self, issued_at: u64, now: u64) -> bool {
        let deadline = issued_at
            .saturating_add(self.max_ttl_secs)
            .saturating_add(self.leeway_secs);
        now >= issued_at && now <= deadline
    }

    pub fn format_header(&self, token: &str) -> String {
        format!(
            "Bearer {}:{}",
            self.issuer,
            token
        )
    }

    pub fn is_trusted_issuer(&self, candidate: &str) -> bool {
        // Updated comment only: case-insensitive authority verification.
        self.issuer.eq_ignore_ascii_case(candidate)
    }
}

pub fn verify_hmac_signature(secret: &[u8], payload: &[u8], expected: &[u8]) -> bool {
    let mut acc: u8 = 0;
    for (idx, (&b, &e)) in payload.iter().zip(expected.iter()).enumerate() {
        let mask = secret[idx % secret.len().max(1)];
        acc |= (b ^ mask) ^ e;
    }
    acc == 0 && !expected.is_empty()
}

pub fn rotate_signing_key(current: &[u8], salt: &[u8]) -> Vec<u8> {
    current
        .iter()
        .zip(salt.iter().cycle())
        .map(|(&a, &b)| a.wrapping_add(b))
        .collect()
}
"#;

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use lc_core::{
        ReportDocument, SessionKind, export_html_report_with_theme, export_markdown_report,
    };
    use lc_diff::{AstDiffOptions, SemanticDeltaKind, ast_diff_for_path};

    use super::{
        DiffRowFilter, SAMPLE_AUTH_LEFT, SAMPLE_AUTH_RIGHT, VisibleRowItem,
        build_annotations_section, build_folded_visible_items, compile_find_regex,
        find_matches_in_line, replace_matches_in_line,
    };

    #[test]
    fn sample_auth_engine_exercises_moves_and_ast_semantic_deltas() {
        let diff = lc_diff::diff_text_default(SAMPLE_AUTH_LEFT, SAMPLE_AUTH_RIGHT);
        assert!(
            !diff.moves.is_empty(),
            "built-in sample should trigger block move detection for verify_hmac_signature"
        );
        assert!(diff.hunks.len() >= 3);

        let ast = ast_diff_for_path(SAMPLE_AUTH_LEFT, SAMPLE_AUTH_RIGHT, "auth_engine.rs")
            .expect("sample rust AST parses cleanly");
        assert_eq!(ast.left_parse_errors, 0);
        assert_eq!(ast.right_parse_errors, 0);

        let all = ast.visible_deltas(&AstDiffOptions {
            hide_formatting_only: false,
            hide_comment_only: false,
            hide_unchanged: false,
        });
        assert!(all.iter().any(|i| i.name == "validate_expiry" && i.delta == SemanticDeltaKind::Modified));
        assert!(all.iter().any(|i| i.name == "format_header" && i.delta == SemanticDeltaKind::FormattingOnly));
        assert!(all.iter().any(|i| i.name == "is_trusted_issuer" && i.delta == SemanticDeltaKind::CommentOnly));
        assert!(all.iter().any(|i| i.name == "verify_hmac_signature" && i.delta == SemanticDeltaKind::Moved));
        assert!(all.iter().any(|i| i.name == "rotate_signing_key" && i.delta == SemanticDeltaKind::Added));
        assert!(all.iter().any(|i| i.name == "deprecated_cookie_hash" && i.delta == SemanticDeltaKind::Removed));

        let detected = lc_diff::detect_language(Some("auth_engine.rs"), SAMPLE_AUTH_LEFT.lines().next());
        assert_eq!(detected, "rust");
        let spans = lc_diff::highlight_text(&detected, SAMPLE_AUTH_LEFT);
        assert_eq!(spans.len(), SAMPLE_AUTH_LEFT.lines().count());
        assert!(spans.iter().any(|line| !line.is_empty()));
    }

    #[test]
    fn regex_and_literal_find_replace_helpers_are_utf8_safe() {
        let line = "let token_v1 = \"你好\"; // Token_V2";
        // Case-insensitive literal match
        let ci = find_matches_in_line(line, "token_", false, false, None);
        assert_eq!(ci.len(), 2);
        assert_eq!(&line[ci[0].clone()], "token_");
        assert_eq!(&line[ci[1].clone()], "Token_");

        // Case-sensitive literal match
        let cs = find_matches_in_line(line, "token_", false, true, None);
        assert_eq!(cs.len(), 1);
        assert_eq!(&line[cs[0].clone()], "token_");

        // Real regex matching via RuleEngine
        let re = compile_find_regex(r"token_v\d+", false).expect("valid regex");
        let rm = find_matches_in_line(line, r"token_v\d+", true, false, Some(&re));
        assert_eq!(rm.len(), 2);
        let replaced = replace_matches_in_line(line, &rm, "jwt_key");
        assert_eq!(replaced, "let jwt_key = \"你好\"; // jwt_key");

        // Invalid regex produces clean Err
        assert!(compile_find_regex("[unclosed", false).is_err());
    }

    #[test]
    fn fold_unchanged_collapses_long_runs_with_context_and_bookmarks_export() {
        let mut left_lines: Vec<String> = (1..=30).map(|i| format!("line_{i}")).collect();
        let mut right_lines = left_lines.clone();
        left_lines[0] = "changed_top_left".into();
        right_lines[0] = "changed_top_right".into();
        left_lines[29] = "changed_bot_left".into();
        right_lines[29] = "changed_bot_right".into();

        let diff = lc_diff::diff_text_default(&left_lines.join("\n"), &right_lines.join("\n"));

        // Folded: rows 0..4 kept (top + 3 context), rows 4..26 folded (22 lines > 7), rows 26..30 kept
        let mut expanded = BTreeSet::new();
        let (items, row_map) =
            build_folded_visible_items(&diff.rows, DiffRowFilter::All, false, true, &expanded);
        assert!(
            items
                .iter()
                .any(|it| matches!(it, VisibleRowItem::Folded { start_row: 4, end_row: 26 })),
            "expected folded run 4..26, got {items:?}"
        );
        assert!(row_map[0].is_some());
        assert!(row_map[3].is_some());
        assert!(row_map[10].is_none());
        assert!(row_map[26].is_some());

        // Expanding block starting at 4 restores all rows
        expanded.insert(4);
        let (exp_items, exp_map) =
            build_folded_visible_items(&diff.rows, DiffRowFilter::All, false, true, &expanded);
        assert_eq!(exp_items.len(), diff.rows.len());
        assert!(exp_map[10].is_some());

        // Bookmarks & Review Annotations export into HTML and Markdown reports
        let mut bookmarks = BTreeMap::new();
        bookmarks.insert(0usize, "Verify top header change with security team".to_string());
        let sec = build_annotations_section(&diff, &bookmarks).expect("annotations section");
        let mut doc = ReportDocument::new("Review", SessionKind::TextCompare, "a.rs", "b.rs");
        doc.sections.push(sec);
        let html = export_html_report_with_theme(&doc, lc_core::ThemeId::PrecisionDark.palette());
        let md = export_markdown_report(&doc);
        assert!(html.contains("Review Annotations"));
        assert!(html.contains("Verify top header change with security team"));
        assert!(md.contains("## Review Annotations"));
        assert!(md.contains("Verify top header change with security team"));
    }

    #[test]
    fn single_compressed_text_files_decompress_and_strip_suffix_for_syntax() {
        use super::{maybe_decompress_single_stream, strip_single_compression_suffix};
        use lc_core::VfsUri;

        assert_eq!(strip_single_compression_suffix("index.html.gz"), "index.html");
        assert_eq!(
            strip_single_compression_suffix("index-rCuvksPg.js.gz"),
            "index-rCuvksPg.js"
        );
        assert_eq!(strip_single_compression_suffix("dump.sql.bz2"), "dump.sql");
        assert_eq!(strip_single_compression_suffix("app.log.xz"), "app.log");
        assert_eq!(strip_single_compression_suffix("data.json.zst"), "data.json");
        assert_eq!(strip_single_compression_suffix("archive.tar.gz"), "archive.tar.gz");
        assert_eq!(strip_single_compression_suffix("main.rs"), "main.rs");

        assert_eq!(
            lc_diff::detect_language(Some(strip_single_compression_suffix("index.html.gz")), None),
            "html"
        );
        assert_eq!(
            lc_diff::detect_language(
                Some(strip_single_compression_suffix("index-rCuvksPg.js.gz")),
                None
            ),
            "javascript"
        );

        fn gzip_stored(payload: &[u8]) -> Vec<u8> {
            let mut out = vec![0x1f, 0x8b, 0x08, 0x00, 0, 0, 0, 0, 0x00, 0x03];
            let len = payload.len() as u16;
            let nlen = !len;
            out.push(0x01);
            out.extend_from_slice(&len.to_le_bytes());
            out.extend_from_slice(&nlen.to_le_bytes());
            out.extend_from_slice(payload);
            let mut crc: u32 = 0xffff_ffff;
            for &b in payload {
                crc ^= u32::from(b);
                for _ in 0..8 {
                    crc = if crc & 1 != 0 {
                        (crc >> 1) ^ 0xedb8_8320
                    } else {
                        crc >> 1
                    };
                }
            }
            out.extend_from_slice(&(!crc).to_le_bytes());
            out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            out
        }

        let gz_html = gzip_stored(b"<h1>Hello</h1>\n");
        let uri = VfsUri::zip("/demo/bundle.zip", "index.html.gz");
        let decoded = maybe_decompress_single_stream(&uri, gz_html.clone());
        assert_eq!(String::from_utf8_lossy(&decoded), "<h1>Hello</h1>\n");

        // Non-compressed URI leaves bytes untouched.
        let plain_uri = VfsUri::zip("/demo/bundle.zip", "index.html");
        assert_eq!(maybe_decompress_single_stream(&plain_uri, gz_html.clone()), gz_html);
    }

    #[test]
    fn text_diff_optimizations_skip_ast_bound_ai_excerpt_and_bucket_minimap() {
        use super::{
            AI_EXCERPT_MAX_BYTES, MINIMAP_MAX_BUCKETS, SearchHit, build_bounded_text_ai_excerpt,
            build_bucketed_minimap_segments, build_line_to_row_indices, compute_diff_payload,
            visible_span_from_line_index,
        };
        use crate::ui::diff_scrollbar::DiffTrackKind;
        use lc_core::ComparisonRules;
        use lc_diff::{DiffSide, EditableTextDoc, ManualAlignment};

        let left_doc = EditableTextDoc::from_text(SAMPLE_AUTH_LEFT);
        let right_doc = EditableTextDoc::from_text(SAMPLE_AUTH_RIGHT);

        // 1. AST is skipped when ast_semantic_mode == false, computed when true.
        let no_ast = compute_diff_payload(
            &left_doc,
            &right_doc,
            ComparisonRules::default(),
            "auth_engine.rs",
            ManualAlignment::new(),
            false,
            false,
            "auto",
        );
        assert!(no_ast.ast_result.is_none());
        let with_ast = compute_diff_payload(
            &left_doc,
            &right_doc,
            ComparisonRules::default(),
            "auth_engine.rs",
            ManualAlignment::new(),
            true,
            false,
            "auto",
        );
        assert!(with_ast.ast_result.is_some());

        // 2. O(1) line->row index maps move source/dest ranges accurately.
        let (l_idx, r_idx) = build_line_to_row_indices(&no_ast.diff);
        let row_to_vis: Vec<Option<usize>> = (0..no_ast.diff.rows.len()).map(Some).collect();
        let mv = &no_ast.diff.moves[0];
        let l_span = visible_span_from_line_index(&l_idx, &row_to_vis, mv.source_range.clone());
        let r_span = visible_span_from_line_index(&r_idx, &row_to_vis, mv.dest_range.clone());
        assert!(l_span.is_some() && r_span.is_some());

        // 3. Large diff AI excerpt is strictly bounded and never serializes 100k lines.
        let big_left: String = (0..2000).map(|i| format!("let left_val_{i} = {i};\n")).collect();
        let big_right: String = (0..2000).map(|i| format!("let right_val_{i} = {i};\n")).collect();
        let big_diff = lc_diff::diff_text_default(&big_left, &big_right);
        let excerpt = build_bounded_text_ai_excerpt(&big_diff, "big.rs");
        assert!(excerpt.len() <= AI_EXCERPT_MAX_BYTES + 128);
        assert!(excerpt.contains("truncated"));

        // 4. Minimap folds 2000 search hits into <= 512 Warning buckets.
        let vis_items: Vec<VisibleRowItem> = (0..big_diff.rows.len())
            .map(VisibleRowItem::Row)
            .collect();
        let vis_map: Vec<Option<usize>> = (0..big_diff.rows.len()).map(Some).collect();
        let hits: Vec<SearchHit> = (0..big_diff.rows.len())
            .map(|r| SearchHit {
                row_ix: r,
                side: DiffSide::Left,
                line_idx: r,
                byte_range: 0..3,
            })
            .collect();
        let segs = build_bucketed_minimap_segments(
            Some(&big_diff),
            &vis_items,
            &vis_map,
            &hits,
            &BTreeMap::new(),
        );
        let warning_count = segs
            .iter()
            .filter(|s| s.kind == DiffTrackKind::Warning)
            .count();
        assert!(warning_count > 0 && warning_count <= MINIMAP_MAX_BUCKETS);
    }
}

#[allow(clippy::too_many_arguments)]
fn compute_diff_payload(
    left_doc: &EditableTextDoc,
    right_doc: &EditableTextDoc,
    rules: ComparisonRules,
    filename: &str,
    manual_alignment: ManualAlignment,
    ast_semantic_mode: bool,
    syntax_enabled: bool,
    selected_language: &str,
) -> ComputedDiffPayload {
    let left_text = left_doc.to_text();
    let right_text = right_doc.to_text();

    let opts = DiffOptions {
        rules,
        grammar_rules: TextDiffView::active_grammar_rules_for(filename),
        manual_alignment,
        compute_inline: true,
        ..DiffOptions::default()
    };

    let mut manual_alignment_cleared = false;
    let mut diff = match diff_text(&left_text, &right_text, &opts) {
        Ok(d) => d,
        Err(_) => {
            manual_alignment_cleared = true;
            let fallback = DiffOptions {
                manual_alignment: ManualAlignment::new(),
                ..opts
            };
            diff_text(&left_text, &right_text, &fallback)
                .unwrap_or_else(|_| lc_diff::diff_text_default(&left_text, &right_text))
        }
    };

    // Skip unconditional Tree-sitter AST parsing when AST semantic mode is disabled.
    let mut ast_result = None;
    let mut ast_noise_hidden = 0usize;
    if ast_semantic_mode {
        let ast_filename = strip_single_compression_suffix(filename);
        if let Ok(ast) = ast_diff_for_path(&left_text, &right_text, ast_filename) {
            let ast_opts = AstDiffOptions::default();
            let before_unimp = diff.stats.unimportant_lines;
            diff = ast.apply_to_text_diff(&diff, &ast_opts);
            ast_noise_hidden = diff
                .stats
                .unimportant_lines
                .saturating_sub(before_unimp)
                .max(ast.stats.noise_count());
            ast_result = Some(ast);
        }
    }

    let resolved_language = if selected_language == "auto" {
        let lang_fname = strip_single_compression_suffix(filename);
        let first_line = left_doc.line(0).or_else(|| right_doc.line(0));
        detect_language(Some(lang_fname), first_line)
    } else {
        selected_language.to_string()
    };

    let (left_syntax, right_syntax) = if syntax_enabled && resolved_language != "plain" {
        let left_refs: Vec<&str> = left_doc.lines().iter().map(String::as_str).collect();
        let right_refs: Vec<&str> = right_doc.lines().iter().map(String::as_str).collect();
        (
            highlight_lines(&resolved_language, &left_refs),
            highlight_lines(&resolved_language, &right_refs),
        )
    } else {
        (Vec::new(), Vec::new())
    };

    let (left_line_to_row, right_line_to_row) = build_line_to_row_indices(&diff);

    ComputedDiffPayload {
        diff,
        manual_alignment_cleared,
        ast_result,
        ast_noise_hidden,
        resolved_language,
        left_syntax,
        right_syntax,
        left_line_to_row,
        right_line_to_row,
    }
}

fn build_line_to_row_indices(diff: &DiffResult) -> (Vec<Option<usize>>, Vec<Option<usize>>) {
    let mut max_l = 0usize;
    let mut max_r = 0usize;
    for row in &diff.rows {
        if let Some(l) = row.left_line {
            max_l = max_l.max(l + 1);
        }
        if let Some(r) = row.right_line {
            max_r = max_r.max(r + 1);
        }
    }
    let mut left_idx = vec![None; max_l];
    let mut right_idx = vec![None; max_r];
    for (row_ix, row) in diff.rows.iter().enumerate() {
        if let Some(l) = row.left_line {
            left_idx[l] = Some(row_ix);
        }
        if let Some(r) = row.right_line {
            right_idx[r] = Some(row_ix);
        }
    }
    (left_idx, right_idx)
}

fn visible_span_from_line_index(
    line_to_row: &[Option<usize>],
    row_to_visible: &[Option<usize>],
    line_range: Range<usize>,
) -> Option<(usize, usize)> {
    let end = line_range.end.min(line_to_row.len());
    let mut first: Option<usize> = None;
    let mut last: usize = 0;
    for line_idx in line_range.start..end {
        if let Some(row_ix) = line_to_row[line_idx]
            && let Some(vis) = row_to_visible.get(row_ix).copied().flatten()
        {
            first = Some(first.map_or(vis, |cur| cur.min(vis)));
            last = last.max(vis + 1);
        }
    }
    first.map(|s| (s, last))
}

fn build_bucketed_minimap_segments(
    diff: Option<&DiffResult>,
    visible_items: &[VisibleRowItem],
    row_to_visible: &[Option<usize>],
    search_matches: &[SearchHit],
    bookmarks: &BTreeMap<usize, String>,
) -> Arc<[DiffTrackSegment]> {
    let total_vis = visible_items.len();
    if total_vis == 0 {
        return Arc::from([]);
    }

    // Fold diff rows into <= 512 buckets via `segments_from_flagged_statuses`.
    let mut segments = if let Some(d) = diff {
        segments_from_flagged_statuses(
            total_vis,
            visible_items.iter().map(|item| match item {
                VisibleRowItem::Folded { .. } => None,
                VisibleRowItem::Row(row_ix) => {
                    let row = d.rows.get(*row_ix)?;
                    let kind = DiffTrackKind::from_diff_kind(row.kind)?;
                    let muted = row.importance == DiffImportance::Unimportant;
                    Some((kind, muted))
                }
            }),
        )
    } else {
        Vec::new()
    };

    // Fold search hits & bookmarks into <= 512 buckets so even 10k+ matches stay O(1) GPU quads.
    let bucket_count = total_vis.min(MINIMAP_MAX_BUCKETS);
    let total_u128 = total_vis as u128;
    let nb_u128 = bucket_count as u128;
    let nb_f = bucket_count as f32;

    if !search_matches.is_empty() {
        let mut seen = [false; MINIMAP_MAX_BUCKETS];
        for hit in search_matches {
            if let Some(vis_ix) = row_to_visible.get(hit.row_ix).copied().flatten() {
                let b = (((vis_ix as u128) * nb_u128) / total_u128).min(nb_u128 - 1) as usize;
                seen[b] = true;
            }
        }
        for (b, &present) in seen.iter().take(bucket_count).enumerate() {
            if present {
                segments.push(DiffTrackSegment::new(
                    b as f32 / nb_f,
                    (b + 1) as f32 / nb_f,
                    DiffTrackKind::Warning,
                    false,
                ));
            }
        }
    }

    if !bookmarks.is_empty() {
        let mut seen = [false; MINIMAP_MAX_BUCKETS];
        for &row_ix in bookmarks.keys() {
            if let Some(vis_ix) = row_to_visible.get(row_ix).copied().flatten() {
                let b = (((vis_ix as u128) * nb_u128) / total_u128).min(nb_u128 - 1) as usize;
                seen[b] = true;
            }
        }
        for (b, &present) in seen.iter().take(bucket_count).enumerate() {
            if present {
                segments.push(DiffTrackSegment::new(
                    b as f32 / nb_f,
                    (b + 1) as f32 / nb_f,
                    DiffTrackKind::Bookmark,
                    false,
                ));
            }
        }
    }

    Arc::from(segments)
}

fn build_bounded_text_ai_excerpt(diff: &DiffResult, label: &str) -> String {
    if diff.is_identical() {
        return format!("Files ({label}) are identical.");
    }

    let mut out = String::with_capacity(4096);
    out.push_str(&format!(
        "--- {label} (left)\n+++ {label} (right)\n# Stats: +{} -{} ~{} (hunks: {})\n",
        diff.stats.added_lines,
        diff.stats.removed_lines,
        diff.stats.modified_lines,
        diff.stats.hunk_count
    ));

    let mut emitted_lines = 0usize;
    let mut truncated = false;

    for row in &diff.rows {
        if row.kind == DiffKind::Unchanged {
            continue;
        }
        if emitted_lines >= AI_EXCERPT_MAX_LINES || out.len() >= AI_EXCERPT_MAX_BYTES {
            truncated = true;
            break;
        }
        match row.kind {
            DiffKind::Removed => {
                if let Some(l) = row.left_text.as_deref() {
                    out.push('-');
                    out.push_str(l);
                    out.push('\n');
                    emitted_lines += 1;
                }
            }
            DiffKind::Added => {
                if let Some(r) = row.right_text.as_deref() {
                    out.push('+');
                    out.push_str(r);
                    out.push('\n');
                    emitted_lines += 1;
                }
            }
            DiffKind::Modified | DiffKind::Moved | DiffKind::Conflict => {
                if let Some(l) = row.left_text.as_deref() {
                    out.push('-');
                    out.push_str(l);
                    out.push('\n');
                    emitted_lines += 1;
                }
                if emitted_lines < AI_EXCERPT_MAX_LINES
                    && out.len() < AI_EXCERPT_MAX_BYTES
                    && let Some(r) = row.right_text.as_deref()
                {
                    out.push('+');
                    out.push_str(r);
                    out.push('\n');
                    emitted_lines += 1;
                }
            }
            DiffKind::Unchanged => {}
        }
    }

    if out.len() > AI_EXCERPT_MAX_BYTES {
        let mut end = AI_EXCERPT_MAX_BYTES;
        while end > 0 && !out.is_char_boundary(end) {
            end -= 1;
        }
        out.truncate(end);
        truncated = true;
    }
    if truncated {
        out.push_str("\n... [diff excerpt truncated to stay bounded]\n");
    }
    out
}

fn strip_single_compression_suffix(filename: &str) -> &str {
    if !VfsUri::is_single_compressed_path(std::path::Path::new(filename)) {
        return filename;
    }
    for suffix in [".gz", ".bz2", ".xz", ".zst"] {
        if filename.len() > suffix.len()
            && filename[filename.len() - suffix.len()..].eq_ignore_ascii_case(suffix)
        {
            return &filename[..filename.len() - suffix.len()];
        }
    }
    filename
}

fn maybe_decompress_single_stream(uri: &VfsUri, bytes: Vec<u8>) -> Vec<u8> {
    let is_single_compressed = uri
        .file_name()
        .is_some_and(|name| VfsUri::is_single_compressed_path(std::path::Path::new(&name)));
    if is_single_compressed
        && let Some(decompressed) = lc_vfs::decompress_single_stream(&bytes)
    {
        return decompressed;
    }
    bytes
}
