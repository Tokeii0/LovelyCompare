//! Flagship Office & PDF Forensic Document Comparison View (`DocView`) built on GPUI Kit 1.1.
//!
//! Powered by `lc_docs` (100% pure Rust, zero LibreOffice / `pdftotext` CLI deps):
//! - Dual document path bars (`InputState`, Enter-to-load) with native `file_picker::pick_file_async`
//!   Browse buttons (`.docx`, `.pptx`, `.pdf`), Swap Left<->Right, background comparison executor,
//!   and instant built-in Demo buttons (`DOCX` / `PPTX` / `PDF`, auto-loading the realistic DOCX
//!   contract/bid demo deferred via `cx.spawn(...)` when opened empty).
//! - 36px precision toolbar: block filters (`All` / `Diffs Only` / `Paragraphs` / `Tables` / `Slides`),
//!   self-contained report exports (`HTML` / `MD` / `JSON`), and one-click **Send to Plagiarism**
//!   handoff (`ViewEvent::OpenCompare { kind: TabKind::PlagiarismCompare, ... }`).
//! - 3 Segmented Sub-Tabs:
//!   1. **Content & Tables**: Virtualized `uniform_list` of `DocBlockDiff` side-by-side cards with
//!      block kind badges, inline word-diff highlights (`del_word` / `add_word`), and row-click
//!      sync into Scheme B's Bottom Dock Line Detail Strip (`ViewEvent::UpdateLineDetail`).
//!   2. **Forensic Metadata**: Highlighted Author / LastModifiedBy / Created / Modified / Application /
//!      Producer tampering table plus SHA-256 & BLAKE3 chain-of-custody digests.
//!   3. **Tracked Changes & Comments**: Side-by-side audit of Word `w:ins` / `w:del` revisions
//!      (author, date, text) and `word/comments.xml` reviewer comments.

use std::fmt::Write as _;
use std::ops::Range;
use std::path::PathBuf;
use std::sync::Arc;

use gpui_kit::assets::IconName;
use gpui_kit::component::button::{Button, ButtonVariants as _};
use gpui_kit::component::input::{Input, InputEvent, InputState};
use gpui_kit::component::{Disableable as _, Sizable as _, h_flex, v_flex};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use lc_core::{Locale, SessionProfile, VfsUri};
use lc_diff::{InlineDiff, InlineTag};
use lc_docs::{
    DocBlockKind, DocBlockStatus, DocComment, DocCompareReport, DocMetadataDiff, RevisionKind,
    TrackedChange, build_demo_docx_pair, build_demo_pdf_pair, build_demo_pptx_pair,
    compare_document_bytes, compare_documents, export_doc_html, export_doc_json,
    export_doc_markdown, extract_document_file,
};
use uuid::Uuid;

use crate::state::{FocusedLineDetail, TabKind};
use crate::theme::DiffThemeColors;
use crate::ui::diff_scrollbar::{
    DiffScrollbarState, DiffTrackKind, DiffTrackSegment, render_diff_scrollbar,
    segments_from_statuses,
};
use crate::ui::file_picker::{FileFilter, pick_file_async, save_file_async};
use crate::ui::view_bridge::{ViewEvent, ViewRuntimeContext};
use crate::ui::{
    BTN_CHIP_H, BTN_SUBTAB_H, LcButtonExt as _, SideDiffStatus, hairline_h, hairline_v, icon_14,
    icon_15, icon_16, side_diff_badge, side_diff_short, status_dot,
};

const BLOCK_CARD_HEIGHT_PX: f32 = 108.0;
const BLOCK_PREVIEW_MAX_CHARS: usize = 340;

const DOC_PICK_FILTERS: &[FileFilter] = &[
    FileFilter::new("Office & PDF Documents", &["docx", "pptx", "pdf"]),
    FileFilter::new("Word Document (.docx)", &["docx"]),
    FileFilter::new("PowerPoint Presentation (.pptx)", &["pptx"]),
    FileFilter::new("PDF Document (.pdf)", &["pdf"]),
];

const HTML_SAVE_FILTERS: &[FileFilter] = &[FileFilter::new("HTML Report", &["html"])];
const MD_SAVE_FILTERS: &[FileFilter] = &[FileFilter::new("Markdown Report", &["md"])];
const JSON_SAVE_FILTERS: &[FileFilter] = &[FileFilter::new("JSON Report", &["json"])];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DocSubTab {
    ContentTables,
    ForensicMetadata,
    TrackedChangesComments,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DocBlockFilter {
    All,
    DiffsOnly,
    SameOnly,
    Paragraphs,
    Tables,
    Slides,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DemoDocKind {
    Docx,
    Pptx,
    Pdf,
}

impl DemoDocKind {
    const fn left_name(self) -> &'static str {
        match self {
            Self::Docx => "bid_contract_v1_official.docx",
            Self::Pptx => "q4_architecture_review_v1.pptx",
            Self::Pdf => "annual_audit_statement_orig.pdf",
        }
    }

    const fn right_name(self) -> &'static str {
        match self {
            Self::Docx => "bid_contract_v2_redlined.docx",
            Self::Pptx => "q4_architecture_review_v2.pptx",
            Self::Pdf => "annual_audit_statement_modified.pdf",
        }
    }

    const fn label(self) -> &'static str {
        match self {
            Self::Docx => "DOCX",
            Self::Pptx => "PPTX",
            Self::Pdf => "PDF",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExportFormat {
    Html,
    Markdown,
    Json,
}

struct LoadedDocPayload {
    report: DocCompareReport,
    demo_kind: Option<DemoDocKind>,
    left_disk_path: Option<PathBuf>,
    right_disk_path: Option<PathBuf>,
}

/// GPUI view entity for PDF, DOCX, and PPTX structural, metadata, and revision comparison.
pub struct DocView {
    pub tab_id: Uuid,
    pub profile: SessionProfile,
    pub rt: ViewRuntimeContext,

    left_path_input: Entity<InputState>,
    right_path_input: Entity<InputState>,

    active_tab: DocSubTab,
    block_filter: DocBlockFilter,

    is_loading: bool,
    load_generation: u64,
    last_error: Option<String>,
    demo_kind: Option<DemoDocKind>,
    demo_swapped: bool,
    demo_temp_paths: Option<(DemoDocKind, bool, PathBuf, PathBuf)>,

    left_disk_path: Option<PathBuf>,
    right_disk_path: Option<PathBuf>,

    report: Option<DocCompareReport>,
    filtered_block_indices: Vec<usize>,
    cached_blocks_segments: Arc<[DiffTrackSegment]>,
    selected_block_idx: Option<usize>,
    selected_block_visible_ix: Option<usize>,

    blocks_scroll: UniformListScrollHandle,
    blocks_scrollbar_state: DiffScrollbarState,

    _subscriptions: Vec<Subscription>,
}

impl EventEmitter<ViewEvent> for DocView {}

impl DocView {
    /// Backing office document comparison engine crate linked for this view.
    pub const ENGINE_CRATE: &'static str = lc_docs::CRATE_NAME;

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
                .placeholder("E:/docs/contract_v1.docx | deck.pptx | report.pdf")
                .default_value(initial_left)
        });
        let right_path_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("E:/docs/contract_v2.docx | deck.pptx | report.pdf")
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
            active_tab: DocSubTab::ContentTables,
            block_filter: DocBlockFilter::All,
            is_loading: false,
            load_generation: 0,
            last_error: None,
            demo_kind: None,
            demo_swapped: false,
            demo_temp_paths: None,
            left_disk_path: None,
            right_disk_path: None,
            report: None,
            filtered_block_indices: Vec::new(),
            cached_blocks_segments: Arc::from([]),
            selected_block_idx: None,
            selected_block_visible_ix: None,
            blocks_scroll: UniformListScrollHandle::new(),
            blocks_scrollbar_state: DiffScrollbarState::new(),
            _subscriptions: vec![sub_left, sub_right],
        };

        // Defer initial demo/file load until after shell attaches EventEmitter<ViewEvent>.
        cx.spawn(async move |this, cx| {
            let _ = this.update(cx, |view, cx| {
                if has_both_profile_paths {
                    view.load_from_inputs(cx);
                } else {
                    view.load_demo_pair(DemoDocKind::Docx, false, cx);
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

    /// Update either the Left (`is_right = false`) or Right (`is_right = true`) document path in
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

    /// Replace both Left and Right document paths in place and reload once.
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

    // ========================================================================
    // Loading, File Picker, Swap, Demo, Export & Plagiarism Handoff
    // ========================================================================

    fn browse_side(&mut self, is_left: bool, window: &Window, cx: &mut Context<Self>) {
        let i18n = self.rt.i18n();
        let title = if is_left {
            i18n.pick("选择左侧办公文档 (DOCX / PPTX / PDF)", "Select Left Office/PDF Document")
        } else {
            i18n.pick("选择右侧办公文档 (DOCX / PPTX / PDF)", "Select Right Office/PDF Document")
        };

        pick_file_async(title, DOC_PICK_FILTERS, window, cx, move |this, path, window, cx| {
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
            let both_ready = !this.left_path_input.read(cx).value().trim().is_empty()
                && !this.right_path_input.read(cx).value().trim().is_empty();
            if both_ready {
                this.load_from_inputs(cx);
            } else {
                cx.notify();
            }
        });
    }

    fn load_from_inputs(&mut self, cx: &mut Context<Self>) {
        let i18n = self.rt.i18n();
        let left_raw = self.left_path_input.read(cx).value().trim().to_string();
        let right_raw = self.right_path_input.read(cx).value().trim().to_string();

        if left_raw.is_empty() || right_raw.is_empty() {
            let msg = i18n
                .pick(
                    "请输入左侧和右侧文档路径 (.docx/.pptx/.pdf)，或点击示例按钮",
                    "Enter both left and right document paths (.docx/.pptx/.pdf), or load a demo",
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

        let left_path = parse_local_doc_path(&left_raw);
        let right_path = parse_local_doc_path(&right_raw);

        self.profile.left = Some(VfsUri::from_local_path(&left_path));
        self.profile.right = Some(VfsUri::from_local_path(&right_path));
        self.load_generation += 1;
        let generation = self.load_generation;
        self.is_loading = true;
        self.last_error = None;

        cx.emit(ViewEvent::UpdateStatus {
            tab_id: self.tab_id,
            badge: Some(i18n.pick("解析中", "Analyzing").into()),
            summary: format!(
                "{} {} <-> {}",
                i18n.pick("正在解析办公文档:", "Analyzing documents:"),
                left_path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("left"),
                right_path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("right"),
            ),
            encoding_eol: Some("DOCX / PPTX / PDF".into()),
            dirty: false,
        });
        cx.notify();

        let l_clone = left_path.clone();
        let r_clone = right_path.clone();
        let bg = cx.background_executor().spawn(async move {
            let left_doc = extract_document_file(&l_clone)?;
            let right_doc = extract_document_file(&r_clone)?;
            let report = compare_documents(&left_doc, &right_doc)?;
            Ok::<LoadedDocPayload, lc_docs::DocsError>(LoadedDocPayload {
                report,
                demo_kind: None,
                left_disk_path: Some(l_clone),
                right_disk_path: Some(r_clone),
            })
        });

        self.spawn_payload_receiver(generation, bg, cx);
    }

    fn load_demo_pair(&mut self, kind: DemoDocKind, swapped: bool, cx: &mut Context<Self>) {
        let i18n = self.rt.i18n();
        self.load_generation += 1;
        let generation = self.load_generation;
        self.is_loading = true;
        self.last_error = None;
        self.demo_swapped = swapped;

        cx.emit(ViewEvent::UpdateStatus {
            tab_id: self.tab_id,
            badge: Some(format!("{} {}", kind.label(), i18n.pick("示例", "Demo"))),
            summary: i18n
                .pick(
                    "正在构建并解析内置真实办公文档取证示例...",
                    "Building and analyzing built-in forensic office document demo...",
                )
                .into(),
            encoding_eol: Some(kind.label().into()),
            dirty: false,
        });
        cx.notify();

        let bg = cx.background_executor().spawn(async move {
            let (left_bytes, right_bytes) = build_demo_bytes(kind)?;
            let report = if swapped {
                compare_document_bytes(
                    kind.right_name(),
                    &right_bytes,
                    kind.left_name(),
                    &left_bytes,
                )?
            } else {
                compare_document_bytes(
                    kind.left_name(),
                    &left_bytes,
                    kind.right_name(),
                    &right_bytes,
                )?
            };
            Ok::<LoadedDocPayload, lc_docs::DocsError>(LoadedDocPayload {
                report,
                demo_kind: Some(kind),
                left_disk_path: None,
                right_disk_path: None,
            })
        });

        self.spawn_payload_receiver(generation, bg, cx);
    }

    fn spawn_payload_receiver(
        &self,
        generation: u64,
        bg: Task<Result<LoadedDocPayload, lc_docs::DocsError>>,
        cx: &mut Context<Self>,
    ) {
        cx.spawn(async move |this, cx| {
            let res = bg.await;
            let _ = this.update(cx, |view, cx| {
                if view.load_generation != generation {
                    return;
                }
                view.is_loading = false;
                match res {
                    Ok(payload) => view.apply_loaded_payload(payload, cx),
                    Err(err) => {
                        let msg = err.to_string();
                        view.last_error = Some(msg.clone());
                        cx.emit(ViewEvent::LogOperation(format!("Document compare error: {msg}")));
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

    fn apply_loaded_payload(&mut self, payload: LoadedDocPayload, cx: &mut Context<Self>) {
        self.demo_kind = payload.demo_kind;
        self.left_disk_path = payload.left_disk_path;
        self.right_disk_path = payload.right_disk_path;
        self.report = Some(payload.report);
        self.selected_block_idx = None;
        self.rebuild_filtered_blocks();
        self.emit_status_and_ai(cx);

        if let Some(report) = &self.report {
            let i18n = self.rt.i18n();
            cx.emit(ViewEvent::LogOperation(format!(
                "{}: {} <-> {} ({:.1}%, ~{} R+{} L-{}, metadata_flags={})",
                i18n.pick("办公文档对比完成", "Document comparison complete"),
                report.left.file_name,
                report.right.file_name,
                report.summary.overall_similarity * 100.0,
                report.summary.modified_blocks,
                report.summary.added_blocks,
                report.summary.removed_blocks,
                report.summary.forensic_tamper_flags,
            )));
        }

        cx.notify();
    }

    fn swap_sides(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.left_disk_path.is_none()
            && self.right_disk_path.is_none()
            && let Some(kind) = self.demo_kind
        {
            let next_swapped = !self.demo_swapped;
            self.load_demo_pair(kind, next_swapped, cx);
            return;
        }
        let left_val = self.left_path_input.read(cx).value().to_string();
        let right_val = self.right_path_input.read(cx).value().to_string();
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

    fn update_selected_block_visible_ix(&mut self) {
        self.selected_block_visible_ix = self
            .selected_block_idx
            .and_then(|sel| self.filtered_block_indices.iter().position(|&idx| idx == sel));
    }

    fn rebuild_filtered_blocks(&mut self) {
        self.filtered_block_indices.clear();
        let Some(report) = &self.report else {
            self.cached_blocks_segments = Arc::from([]);
            self.selected_block_visible_ix = None;
            return;
        };
        for (idx, block) in report.block_diffs.iter().enumerate() {
            let matched = match self.block_filter {
                DocBlockFilter::All => true,
                DocBlockFilter::DiffsOnly => block.status != DocBlockStatus::Equal,
                DocBlockFilter::SameOnly => block.status == DocBlockStatus::Equal,
                DocBlockFilter::Paragraphs => {
                    matches!(block.kind, DocBlockKind::Paragraph | DocBlockKind::Heading)
                }
                DocBlockFilter::Tables => block.kind == DocBlockKind::Table,
                DocBlockFilter::Slides => {
                    matches!(block.kind, DocBlockKind::Slide | DocBlockKind::Page)
                }
            };
            if matched {
                self.filtered_block_indices.push(idx);
            }
        }
        let row_count = self.filtered_block_indices.len();
        self.cached_blocks_segments = segments_from_statuses(
            row_count,
            self.filtered_block_indices.iter().map(|&idx| {
                report.block_diffs.get(idx).and_then(|bd| match bd.status {
                    DocBlockStatus::Added => Some(DiffTrackKind::Added),
                    DocBlockStatus::Removed => Some(DiffTrackKind::Removed),
                    DocBlockStatus::Modified => Some(DiffTrackKind::Modified),
                    DocBlockStatus::Equal => None,
                })
            }),
        )
        .into();
        self.update_selected_block_visible_ix();
    }

    fn select_block(&mut self, block_idx: usize, cx: &mut Context<Self>) {
        self.selected_block_idx = Some(block_idx);
        self.update_selected_block_visible_ix();
        let Some(report) = &self.report else {
            return;
        };
        let Some(bd) = report.block_diffs.get(block_idx) else {
            return;
        };

        let left_text = bd.left_text.clone().unwrap_or_default();
        let right_text = bd.right_text.clone().unwrap_or_default();
        let (left_spans, right_spans) = bd
            .inline_diff
            .as_ref()
            .map(extract_changed_byte_ranges)
            .unwrap_or_default();

        cx.emit(ViewEvent::UpdateLineDetail(Some(FocusedLineDetail {
            left_line: bd.left_block_index.map(|i| i + 1),
            right_line: bd.right_block_index.map(|i| i + 1),
            left_text: left_text.clone(),
            right_text: right_text.clone(),
            left_spans,
            right_spans,
        })));

        let label = format!(
            "Doc Block #{} [{}]: {} <-> {}",
            block_idx + 1,
            bd.kind.as_str(),
            report.left.file_name,
            report.right.file_name
        );
        cx.emit(ViewEvent::UpdateAiContext {
            label,
            diff_text: format!(
                "--- LEFT ({})\n{}\n+++ RIGHT ({})\n{}",
                report.left.file_name, left_text, report.right.file_name, right_text
            ),
        });
        cx.notify();
    }

    fn emit_status_and_ai(&self, cx: &mut Context<Self>) {
        let Some(report) = &self.report else {
            return;
        };
        let i18n = self.rt.i18n();
        let badge = if report.summary.forensic_tamper_flags > 0 {
            Some(
                i18n.pick("元数据取证告警", "Metadata Alert")
                    .to_string(),
            )
        } else if let Some(kind) = self.demo_kind {
            Some(format!("{} {}", kind.label(), i18n.pick("示例", "Demo")))
        } else {
            Some(report.left.format.as_str().to_string())
        };

        let summary = if i18n.locale() == Locale::ZhCn {
            format!(
                "{} <-> {} · 相似度 {:.1}% · 两侧改 ~{} / 右增 +{} / 左独 -{} · 元数据变更 {} · 修订 L:{}/R:{}",
                report.left.file_name,
                report.right.file_name,
                report.summary.overall_similarity * 100.0,
                report.summary.modified_blocks,
                report.summary.added_blocks,
                report.summary.removed_blocks,
                report.summary.metadata_changed_count,
                report.summary.left_tracked_changes,
                report.summary.right_tracked_changes,
            )
        } else {
            format!(
                "{} <-> {} | Sim {:.1}% | Blocks ~{} / R+{} / L-{} | Meta {} | Revs L:{}/R:{}",
                report.left.file_name,
                report.right.file_name,
                report.summary.overall_similarity * 100.0,
                report.summary.modified_blocks,
                report.summary.added_blocks,
                report.summary.removed_blocks,
                report.summary.metadata_changed_count,
                report.summary.left_tracked_changes,
                report.summary.right_tracked_changes,
            )
        };

        let fmt_label = format!(
            "{} / {}",
            report.left.format.as_str(),
            report.right.format.as_str()
        );

        cx.emit(ViewEvent::UpdateStatus {
            tab_id: self.tab_id,
            badge,
            summary,
            encoding_eol: Some(fmt_label),
            dirty: false,
        });

        cx.emit(ViewEvent::UpdateAiContext {
            label: format!(
                "Doc: {} <-> {}",
                report.left.file_name, report.right.file_name
            ),
            diff_text: build_ai_doc_summary(report),
        });
    }

    fn export_report(&self, format: ExportFormat, window: &Window, cx: &mut Context<Self>) {
        let i18n = self.rt.i18n();
        let Some(report) = self.report.clone() else {
            cx.emit(ViewEvent::Toast {
                is_error: true,
                message: i18n
                    .pick("暂无可导出的文档对比报告", "No document report available to export")
                    .into(),
            });
            return;
        };

        let theme_id = self.rt.theme_id;
        let locale = self.rt.locale;
        let (ext, filters) = match format {
            ExportFormat::Html => ("html", HTML_SAVE_FILTERS),
            ExportFormat::Markdown => ("md", MD_SAVE_FILTERS),
            ExportFormat::Json => ("json", JSON_SAVE_FILTERS),
        };

        let default_name = format!(
            "lovelycompare_doc_{}.{ext}",
            chrono::Local::now().format("%Y%m%d_%H%M%S")
        );
        let title = i18n.pick("导出办公文档取证报告", "Export Office Document Forensic Report");

        save_file_async(
            title,
            default_name,
            filters,
            window,
            cx,
            move |_this, path, _window, cx| {
                let bg = cx.background_executor().spawn(async move {
                    let content_res: Result<String, String> = match format {
                        ExportFormat::Html => Ok(export_doc_html(&report, theme_id, locale)),
                        ExportFormat::Markdown => Ok(export_doc_markdown(&report)),
                        ExportFormat::Json => export_doc_json(&report).map_err(|e| e.to_string()),
                    };
                    content_res
                        .and_then(|content| {
                            std::fs::write(&path, &content)
                                .map_err(|e| format!("Export write failed: {e}"))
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
                                    i18n.pick("已导出文档取证报告", "Exported document report"),
                                    path.display()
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
            },
        );
    }

    fn ensure_backing_doc_paths(&mut self) -> Result<(PathBuf, PathBuf), String> {
        if let (Some(l), Some(r)) = (&self.left_disk_path, &self.right_disk_path) {
            return Ok((l.clone(), r.clone()));
        }
        if let Some(kind) = self.demo_kind {
            if let Some((cached_kind, cached_swap, l, r)) = &self.demo_temp_paths
                && *cached_kind == kind
                && *cached_swap == self.demo_swapped
                && l.exists()
                && r.exists()
            {
                return Ok((l.clone(), r.clone()));
            }
            let (left_raw, right_raw) = build_demo_bytes(kind).map_err(|e| e.to_string())?;
            let (l_bytes, r_bytes, l_name, r_name) = if self.demo_swapped {
                (right_raw, left_raw, kind.right_name(), kind.left_name())
            } else {
                (left_raw, right_raw, kind.left_name(), kind.right_name())
            };
            let dir = std::env::temp_dir().join("lovelycompare_doc_demo");
            std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
            let l_path = dir.join(l_name);
            let r_path = dir.join(r_name);
            std::fs::write(&l_path, &l_bytes).map_err(|e| e.to_string())?;
            std::fs::write(&r_path, &r_bytes).map_err(|e| e.to_string())?;
            self.demo_temp_paths = Some((kind, self.demo_swapped, l_path.clone(), r_path.clone()));
            return Ok((l_path, r_path));
        }
        Err("No active document pair to send to plagiarism engine".to_string())
    }

    fn send_to_plagiarism(&mut self, cx: &mut Context<Self>) {
        let i18n = self.rt.i18n();
        let (left_path, right_path) = match self.ensure_backing_doc_paths() {
            Ok(pair) => pair,
            Err(err) => {
                cx.emit(ViewEvent::Toast {
                    is_error: true,
                    message: err,
                });
                return;
            }
        };

        let left_name = self
            .report
            .as_ref()
            .map(|r| r.left.file_name.as_str())
            .unwrap_or("left");
        let right_name = self
            .report
            .as_ref()
            .map(|r| r.right.file_name.as_str())
            .unwrap_or("right");

        let title = format!(
            "{}: {} vs {}",
            i18n.pick("文档查重", "Doc Plagiarism"),
            left_name,
            right_name
        );

        cx.emit(ViewEvent::LogOperation(format!(
            "{}: {} <-> {}",
            i18n.pick("已送入抄袭鉴定", "Sent documents to plagiarism appraisal"),
            left_path.display(),
            right_path.display()
        )));

        cx.emit(ViewEvent::OpenCompare {
            kind: TabKind::PlagiarismCompare,
            left: Some(VfsUri::from_local_path(&left_path)),
            right: Some(VfsUri::from_local_path(&right_path)),
            base: None,
            output: None,
            title: Some(title),
        });
    }

    // ========================================================================
    // Top Path Bar & 36px Precision Toolbar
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
            // Left path + Browse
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
                            .font_weight(FontWeight::SEMIBOLD)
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
                        Button::new("doc-browse-left")
                            .ghost()
                            .lc_icon()
                            .icon(IconName::FolderOpen)
                            .tooltip(i18n.pick("浏览左侧文档...", "Browse Left Document..."))
                            .disabled(loading)
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.browse_side(true, window, cx);
                            })),
                    ),
            )
            // Swap Left <-> Right
            .child(
                Button::new("doc-swap-sides")
                    .ghost()
                    .lc_icon()
                    .icon(IconName::ArrowLeftRight)
                    .tooltip(i18n.pick("交换左右文档", "Swap Left <-> Right"))
                    .disabled(loading)
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.swap_sides(window, cx);
                    })),
            )
            // Right path + Browse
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
                            .font_weight(FontWeight::SEMIBOLD)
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
                        Button::new("doc-browse-right")
                            .ghost()
                            .lc_icon()
                            .icon(IconName::FolderOpen)
                            .tooltip(i18n.pick("浏览右侧文档...", "Browse Right Document..."))
                            .disabled(loading)
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.browse_side(false, window, cx);
                            })),
                    ),
            )
            // Load / Compare
            .child(
                Button::new("doc-compare-btn")
                    .primary()
                    .lc_action()
                    .icon(IconName::Play)
                    .label(i18n.t("doc.compare_now"))
                    .disabled(loading)
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.load_from_inputs(cx);
                    })),
            )
            // Built-in Demo buttons: DOCX / PPTX / PDF
            .child(
                Button::new("doc-demo-docx")
                    .secondary()
                    .lc_toolbar()
                    .label(i18n.pick("DOCX 示例", "DOCX Demo"))
                    .disabled(loading)
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.load_demo_pair(DemoDocKind::Docx, false, cx);
                    })),
            )
            .child(
                Button::new("doc-demo-pptx")
                    .secondary()
                    .lc_toolbar()
                    .label(i18n.pick("PPTX 示例", "PPTX Demo"))
                    .disabled(loading)
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.load_demo_pair(DemoDocKind::Pptx, false, cx);
                    })),
            )
            .child(
                Button::new("doc-demo-pdf")
                    .secondary()
                    .lc_toolbar()
                    .label(i18n.pick("PDF 示例", "PDF Demo"))
                    .disabled(loading)
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.load_demo_pair(DemoDocKind::Pdf, false, cx);
                    })),
            )
    }

    fn render_toolbar(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let c = self.rt.colors;
        let i18n = self.rt.i18n();
        let locale = i18n.locale();
        let has_report = self.report.is_some();

        h_flex()
            .h(px(38.))
            .w_full()
            .flex_shrink_0()
            .px(px(10.))
            .gap(px(8.))
            .bg(c.surface_toolbar)
            .items_center()
            .justify_between()
            // Left: Block filters
            .child(
                h_flex()
                    .gap(px(5.))
                    .items_center()
                    .child(self.render_filter_pill(
                        "doc-filter-all",
                        DocBlockFilter::All,
                        i18n.pick("全部", "All"),
                        cx,
                    ))
                    .child(self.render_filter_pill(
                        "doc-filter-diffs",
                        DocBlockFilter::DiffsOnly,
                        i18n.pick("仅差异", "Diffs Only"),
                        cx,
                    ))
                    .child(self.render_filter_pill(
                        "doc-filter-same",
                        DocBlockFilter::SameOnly,
                        side_diff_short(SideDiffStatus::Same, locale),
                        cx,
                    ))
                    .child(self.render_filter_pill(
                        "doc-filter-para",
                        DocBlockFilter::Paragraphs,
                        i18n.pick("段落", "Paragraphs"),
                        cx,
                    ))
                    .child(self.render_filter_pill(
                        "doc-filter-table",
                        DocBlockFilter::Tables,
                        i18n.pick("表格", "Tables"),
                        cx,
                    ))
                    .child(self.render_filter_pill(
                        "doc-filter-slides",
                        DocBlockFilter::Slides,
                        i18n.pick("幻灯片", "Slides"),
                        cx,
                    )),
            )
            // Right: Send to Plagiarism + Export HTML/MD/JSON
            .child(
                h_flex()
                    .gap(px(5.))
                    .items_center()
                    .child(
                        Button::new("doc-send-plagiarism")
                            .secondary()
                            .lc_toolbar()
                            .icon(IconName::ScanSearch)
                            .label(i18n.pick("送入抄袭鉴定", "Send to Plagiarism"))
                            .disabled(!has_report || self.is_loading)
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.send_to_plagiarism(cx);
                            })),
                    )
                    .child(div().w(px(1.)).h(px(18.)).mx(px(2.)).bg(c.border_default))
                    .child(
                        div()
                            .text_xs()
                            .text_color(c.text_muted)
                            .px(px(2.))
                            .child(i18n.pick("导出:", "Export:")),
                    )
                    .child(
                        Button::new("doc-export-html")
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
                        Button::new("doc-export-md")
                            .ghost()
                            .lc_toolbar()
                            .label("MD")
                            .disabled(!has_report)
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.export_report(ExportFormat::Markdown, window, cx);
                            })),
                    )
                    .child(
                        Button::new("doc-export-json")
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

    fn render_subtab_bar(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let c = self.rt.colors;
        let i18n = self.rt.i18n();
        let is_zh = i18n.locale() == Locale::ZhCn;

        let block_changes = self
            .report
            .as_ref()
            .map(|r| {
                r.summary.modified_blocks + r.summary.added_blocks + r.summary.removed_blocks
            })
            .unwrap_or(0);
        let meta_flags = self
            .report
            .as_ref()
            .map(|r| r.summary.forensic_tamper_flags)
            .unwrap_or(0);
        let rev_count = self
            .report
            .as_ref()
            .map(|r| {
                r.summary.left_tracked_changes
                    + r.summary.right_tracked_changes
                    + r.summary.left_comments
                    + r.summary.right_comments
            })
            .unwrap_or(0);

        h_flex()
            .h(px(40.))
            .w_full()
            .flex_shrink_0()
            .px(px(10.))
            .gap(px(8.))
            .bg(c.surface_panel)
            .items_center()
            .justify_between()
            .child(
                h_flex()
                    .gap(px(6.))
                    .items_center()
                    .child(self.render_subtab_pill(
                        "doc-tab-content",
                        DocSubTab::ContentTables,
                        IconName::FileDiff,
                        i18n.pick("正文与表格对比", "Content & Tables"),
                        if block_changes > 0 {
                            Some((block_changes.to_string().into(), c.accent))
                        } else {
                            None
                        },
                        cx,
                    ))
                    .child(self.render_subtab_pill(
                        "doc-tab-metadata",
                        DocSubTab::ForensicMetadata,
                        IconName::ShieldCheck,
                        i18n.pick("取证元数据", "Forensic Metadata"),
                        if meta_flags > 0 {
                            Some((format!("!{meta_flags}").into(), c.warning))
                        } else {
                            None
                        },
                        cx,
                    ))
                    .child(self.render_subtab_pill(
                        "doc-tab-revisions",
                        DocSubTab::TrackedChangesComments,
                        IconName::Pencil,
                        i18n.pick("修订历史与批注", "Tracked Changes & Comments"),
                        if rev_count > 0 {
                            Some((rev_count.to_string().into(), c.info))
                        } else {
                            None
                        },
                        cx,
                    )),
            )
            .when_some(self.report.as_ref(), |el, report| {
                el.child(
                    h_flex()
                        .gap(px(10.))
                        .items_center()
                        .flex_shrink_0()
                        .text_xs()
                        .text_color(c.text_secondary)
                        .child(format!(
                            "{}: {:.1}%",
                            i18n.pick("相似度", "Sim"),
                            report.summary.overall_similarity * 100.0
                        ))
                        .child(
                            h_flex()
                                .gap(px(4.))
                                .items_center()
                                .child(status_dot(c.mod_gutter))
                                .child(
                                    div()
                                        .font_weight(FontWeight::MEDIUM)
                                        .text_color(c.mod_fg)
                                        .child(if is_zh {
                                            format!("两侧改 ~{}", report.summary.modified_blocks)
                                        } else {
                                            format!("~{}", report.summary.modified_blocks)
                                        }),
                                ),
                        )
                        .child(
                            h_flex()
                                .gap(px(4.))
                                .items_center()
                                .child(status_dot(c.add_gutter))
                                .child(
                                    div()
                                        .font_weight(FontWeight::MEDIUM)
                                        .text_color(c.add_fg)
                                        .child(if is_zh {
                                            format!("右增 +{}", report.summary.added_blocks)
                                        } else {
                                            format!("R+{}", report.summary.added_blocks)
                                        }),
                                ),
                        )
                        .child(
                            h_flex()
                                .gap(px(4.))
                                .items_center()
                                .child(status_dot(c.del_gutter))
                                .child(
                                    div()
                                        .font_weight(FontWeight::MEDIUM)
                                        .text_color(c.del_fg)
                                        .child(if is_zh {
                                            format!("左独 -{}", report.summary.removed_blocks)
                                        } else {
                                            format!("L-{}", report.summary.removed_blocks)
                                        }),
                                ),
                        ),
                )
            })
    }

    fn render_filter_pill(
        &self,
        id: &'static str,
        filter: DocBlockFilter,
        label: &'static str,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let c = self.rt.colors;
        let active = self.block_filter == filter;
        h_flex()
            .id(id)
            .h(px(BTN_CHIP_H))
            .px(px(9.))
            .flex_shrink_0()
            .rounded(px(5.))
            .bg(if active { c.accent_subtle } else { c.surface_panel })
            .border_1()
            .border_color(if active { c.accent } else { c.border_default })
            .hover(|s| s.bg(c.surface_hover))
            .cursor_pointer()
            .items_center()
            .justify_center()
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |this, _, _, cx| {
                    this.block_filter = filter;
                    this.rebuild_filtered_blocks();
                    cx.notify();
                }),
            )
            .child(
                div()
                    .text_xs()
                    .line_height(relative(1.))
                    .whitespace_nowrap()
                    .font_weight(if active {
                        FontWeight::SEMIBOLD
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

    fn render_subtab_pill(
        &self,
        id: &'static str,
        tab: DocSubTab,
        icon: IconName,
        label: &'static str,
        badge: Option<(SharedString, Hsla)>,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let c = self.rt.colors;
        let active = self.active_tab == tab;
        h_flex()
            .id(id)
            .h(px(BTN_SUBTAB_H))
            .px(px(10.))
            .gap(px(6.))
            .flex_shrink_0()
            .rounded(px(6.))
            .bg(if active { c.accent_subtle } else { c.surface_toolbar })
            .border_1()
            .border_color(if active { c.accent } else { c.border_default })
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
            .child(icon_15(icon, if active { c.accent } else { c.text_muted }))
            .child(
                div()
                    .text_size(px(12.5))
                    .line_height(relative(1.))
                    .whitespace_nowrap()
                    .font_weight(if active {
                        FontWeight::SEMIBOLD
                    } else {
                        FontWeight::MEDIUM
                    })
                    .text_color(if active {
                        c.text_primary
                    } else {
                        c.text_secondary
                    })
                    .child(label),
            )
            .when_some(badge, |el, (txt, color)| {
                el.child(
                    div()
                        .h(px(18.))
                        .px(px(5.))
                        .flex()
                        .items_center()
                        .justify_center()
                        .rounded(px(4.))
                        .bg(color.opacity(0.18))
                        .text_size(px(10.5))
                        .line_height(relative(1.))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(color)
                        .child(txt),
                )
            })
    }

    // ========================================================================
    // Sub-Tab 1: Content & Tables (Virtualized uniform_list of DocBlockDiff)
    // ========================================================================

    fn render_content_tab(
        &self,
        report: &DocCompareReport,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let c = self.rt.colors;
        let i18n = self.rt.i18n();
        let row_count = self.filtered_block_indices.len();

        v_flex()
            .flex_1()
            .min_h_0()
            .w_full()
            // Side-by-side column header bar
            .child(
                h_flex()
                    .h(px(28.))
                    .w_full()
                    .flex_shrink_0()
                    .bg(c.surface_gutter)
                    .items_center()
                    .child(
                        div()
                            .w(px(148.))
                            .flex_shrink_0()
                            .px(px(10.))
                            .text_xs()
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(c.text_muted)
                            .child(i18n.pick("结构块 / 状态", "Block / Status")),
                    )
                    .child(hairline_v(&c))
                    .child(
                        h_flex()
                            .flex_1()
                            .min_w_0()
                            .px(px(10.))
                            .gap(px(6.))
                            .items_center()
                            .child(status_dot(c.del_gutter))
                            .child(
                                div()
                                    .text_xs()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(c.del_fg)
                                    .flex_shrink_0()
                                    .child(i18n.pick("左", "L")),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(c.text_secondary)
                                    .truncate()
                                    .child(format!(
                                        "{} [{}]",
                                        report.left.file_name,
                                        report.left.format.as_str()
                                    )),
                            ),
                    )
                    .child(hairline_v(&c))
                    .child(
                        h_flex()
                            .flex_1()
                            .min_w_0()
                            .px(px(10.))
                            .gap(px(6.))
                            .items_center()
                            .child(status_dot(c.add_gutter))
                            .child(
                                div()
                                    .text_xs()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(c.add_fg)
                                    .flex_shrink_0()
                                    .child(i18n.pick("右", "R")),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(c.text_secondary)
                                    .truncate()
                                    .child(format!(
                                        "{} [{}]",
                                        report.right.file_name,
                                        report.right.format.as_str()
                                    )),
                            ),
                    ),
            )
            .child(hairline_h(&c))
            .child(if row_count == 0 {
                v_flex()
                    .flex_1()
                    .items_center()
                    .justify_center()
                    .p(px(24.))
                    .child(
                        div()
                            .text_xs()
                            .text_color(c.text_muted)
                            .child(i18n.pick(
                                "当前筛选条件下无匹配的结构块，请切换至“全部”查看完整内容",
                                "No blocks match the current filter; switch to All to inspect all blocks",
                            )),
                    )
                    .into_any_element()
            } else {
                let cursor_ratio = self
                    .selected_block_visible_ix
                    .map(|pos| ((pos as f32 + 0.5) / row_count as f32).clamp(0.0, 1.0));
                h_flex()
                    .flex_1()
                    .min_h_0()
                    .w_full()
                    .overflow_hidden()
                    .bg(c.surface_editor)
                    .child(
                        div().flex_1().min_w_0().h_full().overflow_hidden().child(
                            uniform_list(
                                "doc-blocks-uniform-list",
                                row_count,
                                cx.processor(|this, range: Range<usize>, _window, cx| {
                                    range
                                        .map(|vis_ix| this.render_block_diff_card(vis_ix, cx))
                                        .collect::<Vec<_>>()
                                }),
                            )
                            .size_full()
                            .track_scroll(&self.blocks_scroll),
                        ),
                    )
                    .child(render_diff_scrollbar(
                        "doc-blocks-scrollbar",
                        &self.blocks_scroll,
                        &self.blocks_scrollbar_state,
                        row_count,
                        BLOCK_CARD_HEIGHT_PX,
                        self.cached_blocks_segments.clone(),
                        cursor_ratio,
                        &c,
                        cx,
                    ))
                    .into_any_element()
            })
    }

    fn render_block_diff_card(&self, vis_ix: usize, cx: &mut Context<Self>) -> AnyElement {
        let c = self.rt.colors;
        let locale = self.rt.locale;

        let Some(&block_idx) = self.filtered_block_indices.get(vis_ix) else {
            return div().h(px(BLOCK_CARD_HEIGHT_PX)).into_any_element();
        };
        let Some(bd) = self.report.as_ref().and_then(|r| r.block_diffs.get(block_idx)) else {
            return div().h(px(BLOCK_CARD_HEIGHT_PX)).into_any_element();
        };

        let is_selected = self.selected_block_idx == Some(block_idx);
        let (left_bg, left_gutter, right_bg, right_gutter) =
            block_status_colors(bd.status, is_selected, &c);

        let left_styled = build_inline_block_text(
            bd.left_text.as_deref(),
            bd.inline_diff.as_ref(),
            true,
            &c,
        );
        let right_styled = build_inline_block_text(
            bd.right_text.as_deref(),
            bd.inline_diff.as_ref(),
            false,
            &c,
        );

        let kind_badge = block_kind_label(bd.kind, locale);
        let side_status = doc_block_side_status(bd.status);
        let sim_text = format!("{:.0}%", bd.similarity * 100.0);
        let block_meta = bd
            .label
            .clone()
            .unwrap_or_else(|| format!("#{}", bd.index + 1));

        let left_notes = bd.left_notes.as_deref().map(|n| truncate_chars(n, 84));
        let right_notes = bd.right_notes.as_deref().map(|n| truncate_chars(n, 84));

        h_flex()
            .id(("doc-block-row", block_idx))
            .h(px(BLOCK_CARD_HEIGHT_PX))
            .w_full()
            .border_b_1()
            .border_color(if is_selected {
                c.accent
            } else {
                c.border_subtle
            })
            .bg(if is_selected {
                c.selection_bg
            } else {
                c.surface_editor
            })
            .cursor_pointer()
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |this, _, _, cx| {
                    this.select_block(block_idx, cx);
                }),
            )
            // Left rail: index, kind badge, side-explicit status badge, similarity
            .child(
                v_flex()
                    .w(px(148.))
                    .h_full()
                    .flex_shrink_0()
                    .px(px(8.))
                    .py(px(8.))
                    .gap(px(4.))
                    .bg(c.surface_gutter)
                    .overflow_hidden()
                    .child(
                        h_flex()
                            .justify_between()
                            .items_center()
                            .child(
                                div()
                                    .text_size(px(10.5))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(c.text_muted)
                                    .child(format!("#{}", bd.index + 1)),
                            )
                            .child(
                                div()
                                    .text_size(px(10.5))
                                    .text_color(c.text_muted)
                                    .child(sim_text),
                            ),
                    )
                    .child(
                        div()
                            .px(px(6.))
                            .py(px(2.))
                            .rounded(px(4.))
                            .bg(c.surface_panel)
                            .border_1()
                            .border_color(c.border_default)
                            .text_size(px(10.5))
                            .line_height(relative(1.))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(c.text_secondary)
                            .truncate()
                            .child(kind_badge),
                    )
                    .child(side_diff_badge(side_status, locale, &c))
                    .child(
                        div()
                            .text_size(px(10.5))
                            .text_color(c.text_muted)
                            .truncate()
                            .child(block_meta),
                    ),
            )
            .child(hairline_v(&c))
            // Left content pane
            .child(
                h_flex()
                    .flex_1()
                    .w_0()
                    .min_w_0()
                    .h_full()
                    .bg(left_bg)
                    .overflow_hidden()
                    .child(div().w(px(3.)).h_full().bg(left_gutter).flex_shrink_0())
                    .child(
                        v_flex()
                            .flex_1()
                            .min_w_0()
                            .h_full()
                            .px(px(10.))
                            .py(px(7.))
                            .gap(px(4.))
                            .overflow_hidden()
                            .child(
                                div()
                                    .text_xs()
                                    .line_height(px(16.))
                                    .text_color(if bd.left_text.is_some() {
                                        c.text_primary
                                    } else {
                                        c.text_disabled
                                    })
                                    .overflow_hidden()
                                    .child(left_styled),
                            )
                            .when_some(left_notes, |el, note| {
                                el.child(
                                    div()
                                        .px(px(6.))
                                        .py(px(2.))
                                        .rounded(px(3.))
                                        .bg(c.surface_panel)
                                        .border_l_2()
                                        .border_color(c.accent)
                                        .text_size(px(10.))
                                        .text_color(c.text_muted)
                                        .truncate()
                                        .child(format!(
                                            "{}: {note}",
                                            if locale == Locale::ZhCn { "备注" } else { "Notes" }
                                        )),
                                )
                            }),
                    ),
            )
            .child(hairline_v(&c))
            // Right content pane
            .child(
                h_flex()
                    .flex_1()
                    .w_0()
                    .min_w_0()
                    .h_full()
                    .bg(right_bg)
                    .overflow_hidden()
                    .child(div().w(px(3.)).h_full().bg(right_gutter).flex_shrink_0())
                    .child(
                        v_flex()
                            .flex_1()
                            .min_w_0()
                            .h_full()
                            .px(px(10.))
                            .py(px(7.))
                            .gap(px(4.))
                            .overflow_hidden()
                            .child(
                                div()
                                    .text_xs()
                                    .line_height(px(16.))
                                    .text_color(if bd.right_text.is_some() {
                                        c.text_primary
                                    } else {
                                        c.text_disabled
                                    })
                                    .overflow_hidden()
                                    .child(right_styled),
                            )
                            .when_some(right_notes, |el, note| {
                                el.child(
                                    div()
                                        .px(px(6.))
                                        .py(px(2.))
                                        .rounded(px(3.))
                                        .bg(c.surface_panel)
                                        .border_l_2()
                                        .border_color(c.accent)
                                        .text_size(px(10.))
                                        .text_color(c.text_muted)
                                        .truncate()
                                        .child(format!(
                                            "{}: {note}",
                                            if locale == Locale::ZhCn { "备注" } else { "Notes" }
                                        )),
                                )
                            }),
                    ),
            )
            .into_any_element()
    }

    // ========================================================================
    // Sub-Tab 2: Forensic Metadata & Chain-of-Custody Digests
    // ========================================================================

    fn render_metadata_tab(&self, report: &DocCompareReport) -> impl IntoElement {
        let c = self.rt.colors;
        let i18n = self.rt.i18n();
        let locale = i18n.locale();
        let is_zh = locale == Locale::ZhCn;

        div()
            .id("doc-metadata-scroll")
            .flex_1()
            .min_h_0()
            .w_full()
            .overflow_y_scroll()
            .child(
                v_flex()
                    .w_full()
                    .p(px(14.))
                    .gap(px(12.))
                    // 1. Tamper Alert Banner (when high-signal forensic provenance fields changed)
                    .when(report.summary.forensic_tamper_flags > 0, |el| {
                        el.child(
                            h_flex()
                                .w_full()
                                .px(px(12.))
                                .py(px(10.))
                                .gap(px(10.))
                                .rounded(px(6.))
                                .bg(c.mod_bg)
                                .border_1()
                                .border_color(c.warning)
                                .items_center()
                                .justify_between()
                                .child(
                                    h_flex()
                                        .gap(px(8.))
                                        .items_center()
                                        .child(icon_16(IconName::TriangleAlert, c.warning))
                                        .child(
                                            div()
                                                .text_sm()
                                                .font_weight(FontWeight::SEMIBOLD)
                                                .text_color(c.mod_fg)
                                                .child(if is_zh {
                                                    format!(
                                                        "检测到 {} 项关键取证元数据变更（作者 / 最后修改人 / 修改时间 / 生成器 / 版本）",
                                                        report.summary.forensic_tamper_flags
                                                    )
                                                } else {
                                                    format!(
                                                        "Detected {} forensic provenance metadata changes (Author / LastModifiedBy / ModDate / Producer / Revision)",
                                                        report.summary.forensic_tamper_flags
                                                    )
                                                }),
                                        ),
                                )
                                .child(
                                    div()
                                        .h(px(22.))
                                        .px(px(7.))
                                        .flex()
                                        .items_center()
                                        .flex_shrink_0()
                                        .rounded(px(4.))
                                        .bg(c.warning.opacity(0.20))
                                        .text_size(px(11.))
                                        .line_height(relative(1.))
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(c.mod_fg)
                                        .child(if is_zh { "取证关注" } else { "PROVENANCE DIFF" }),
                                ),
                        )
                    })
                    // 2. Chain-of-Custody Digests (SHA-256 & BLAKE3)
                    .child(
                        h_flex()
                            .w_full()
                            .gap(px(12.))
                            .items_stretch()
                            .child(render_custody_card(
                                if is_zh { "左侧文档证据链" } else { "Left Chain of Custody" },
                                &report.left.file_name,
                                report.left.format.as_str(),
                                report.left.file_size,
                                &report.left_sha256,
                                &report.left_blake3,
                                c.del_gutter,
                                &c,
                            ))
                            .child(render_custody_card(
                                if is_zh { "右侧文档证据链" } else { "Right Chain of Custody" },
                                &report.right.file_name,
                                report.right.format.as_str(),
                                report.right.file_size,
                                &report.right_sha256,
                                &report.right_blake3,
                                c.add_gutter,
                                &c,
                            )),
                    )
                    // 3. Forensic Metadata Diff Table
                    .child(
                        v_flex()
                            .w_full()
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
                                            .child(icon_16(IconName::ShieldCheck, c.accent))
                                            .child(
                                                div()
                                                    .text_sm()
                                                    .font_weight(FontWeight::SEMIBOLD)
                                                    .text_color(c.text_primary)
                                                    .child(i18n.t("doc.metadata")),
                                            ),
                                    )
                                    .child(
                                        div()
                                            .text_xs()
                                            .text_color(c.text_muted)
                                            .child(format!(
                                                "{} / {} {}",
                                                report.summary.metadata_changed_count,
                                                report.metadata_diffs.len(),
                                                if is_zh { "项不同" } else { "changed" }
                                            )),
                                    ),
                            )
                            .child(hairline_h(&c))
                            .child(
                                h_flex()
                                    .h(px(28.))
                                    .px(px(12.))
                                    .bg(c.surface_gutter)
                                    .items_center()
                                    .text_xs()
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(c.text_muted)
                                    .child(div().w(px(170.)).flex_shrink_0().child(if is_zh {
                                        "属性"
                                    } else {
                                        "Property"
                                    }))
                                    .child(
                                        h_flex()
                                            .flex_1()
                                            .min_w_0()
                                            .px(px(8.))
                                            .gap(px(5.))
                                            .items_center()
                                            .child(status_dot(c.del_gutter))
                                            .child(if is_zh { "左侧值" } else { "Left Value" }),
                                    )
                                    .child(
                                        h_flex()
                                            .flex_1()
                                            .min_w_0()
                                            .px(px(8.))
                                            .gap(px(5.))
                                            .items_center()
                                            .child(status_dot(c.add_gutter))
                                            .child(if is_zh { "右侧值" } else { "Right Value" }),
                                    )
                                    .child(div().w(px(154.)).flex_shrink_0().child(if is_zh {
                                        "取证状态"
                                    } else {
                                        "Status"
                                    })),
                            )
                            .children(
                                report
                                    .metadata_diffs
                                    .iter()
                                    .map(|m| render_metadata_diff_row(m, locale, &c)),
                            ),
                    ),
            )
    }

    // ========================================================================
    // Sub-Tab 3: Word Tracked Changes (w:ins / w:del) & Reviewer Comments
    // ========================================================================

    fn render_revisions_tab(&self, report: &DocCompareReport) -> impl IntoElement {
        let c = self.rt.colors;
        let is_zh = self.rt.locale == Locale::ZhCn;

        let has_revs = report.summary.left_tracked_changes > 0
            || report.summary.right_tracked_changes > 0;
        let has_comments =
            report.summary.left_comments > 0 || report.summary.right_comments > 0;

        div()
            .id("doc-revisions-scroll")
            .flex_1()
            .min_h_0()
            .w_full()
            .overflow_y_scroll()
            .child(
                v_flex()
                    .w_full()
                    .p(px(14.))
                    .gap(px(14.))
                    // Tracked Changes Panel
                    .child(
                        v_flex()
                            .w_full()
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
                                            .child(icon_16(IconName::Pencil, c.accent))
                                            .child(
                                                div()
                                                    .text_sm()
                                                    .font_weight(FontWeight::SEMIBOLD)
                                                    .text_color(c.text_primary)
                                                    .child(if is_zh {
                                                        "Word 修订痕迹 (w:ins / w:del)"
                                                    } else {
                                                        "Word Tracked Changes (w:ins / w:del)"
                                                    }),
                                            ),
                                    )
                                    .child(
                                        div()
                                            .text_xs()
                                            .text_color(c.text_muted)
                                            .child(format!(
                                                "L: {} / R: {}",
                                                report.tracked_changes_diff.left_total,
                                                report.tracked_changes_diff.right_total
                                            )),
                                    ),
                            )
                            .child(hairline_h(&c))
                            .child(if !has_revs {
                                div()
                                    .p(px(14.))
                                    .text_xs()
                                    .text_color(c.text_muted)
                                    .child(if is_zh {
                                        "当前文档对未包含 Word 修订痕迹（w:ins / w:del 仅存在于开启修订模式的 .docx 文档中）"
                                    } else {
                                        "No Word tracked changes (w:ins / w:del) found in this document pair"
                                    })
                                    .into_any_element()
                            } else {
                                h_flex()
                                    .w_full()
                                    .items_stretch()
                                    .child(render_tracked_changes_column(
                                        if is_zh { "左侧文档修订" } else { "Left Document Revisions" },
                                        &report.left.tracked_changes,
                                        c.del_gutter,
                                        is_zh,
                                        &c,
                                    ))
                                    .child(hairline_v(&c))
                                    .child(render_tracked_changes_column(
                                        if is_zh { "右侧文档修订" } else { "Right Document Revisions" },
                                        &report.right.tracked_changes,
                                        c.add_gutter,
                                        is_zh,
                                        &c,
                                    ))
                                    .into_any_element()
                            }),
                    )
                    // Reviewer Comments Panel
                    .child(
                        v_flex()
                            .w_full()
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
                                            .child(icon_16(IconName::Info, c.info))
                                            .child(
                                                div()
                                                    .text_sm()
                                                    .font_weight(FontWeight::SEMIBOLD)
                                                    .text_color(c.text_primary)
                                                    .child(if is_zh {
                                                        "审阅批注 (word/comments.xml)"
                                                    } else {
                                                        "Reviewer Comments (word/comments.xml)"
                                                    }),
                                            ),
                                    )
                                    .child(
                                        div()
                                            .text_xs()
                                            .text_color(c.text_muted)
                                            .child(format!(
                                                "L: {} / R: {}",
                                                report.comments_diff.left_total,
                                                report.comments_diff.right_total
                                            )),
                                    ),
                            )
                            .child(hairline_h(&c))
                            .child(if !has_comments {
                                div()
                                    .p(px(14.))
                                    .text_xs()
                                    .text_color(c.text_muted)
                                    .child(if is_zh {
                                        "当前文档对未包含审阅批注记录"
                                    } else {
                                        "No reviewer comments found in this document pair"
                                    })
                                    .into_any_element()
                            } else {
                                h_flex()
                                    .w_full()
                                    .items_stretch()
                                    .child(render_comments_column(
                                        if is_zh { "左侧文档批注" } else { "Left Document Comments" },
                                        &report.left.comments,
                                        c.del_gutter,
                                        is_zh,
                                        &c,
                                    ))
                                    .child(hairline_v(&c))
                                    .child(render_comments_column(
                                        if is_zh { "右侧文档批注" } else { "Right Document Comments" },
                                        &report.right.comments,
                                        c.add_gutter,
                                        is_zh,
                                        &c,
                                    ))
                                    .into_any_element()
                            }),
                    ),
            )
    }
}

impl Render for DocView {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let c = self.rt.colors;
        let i18n = self.rt.i18n();

        let body: AnyElement = if self.is_loading {
            v_flex()
                .flex_1()
                .items_center()
                .justify_center()
                .gap(px(8.))
                .child(icon_16(IconName::FileText, c.accent))
                .child(
                    div()
                        .text_sm()
                        .text_color(c.text_secondary)
                        .child(i18n.pick(
                            "正在后台解析文档结构、表格、修订痕迹与取证元数据...",
                            "Parsing document structure, tables, revisions, and forensic metadata...",
                        )),
                )
                .into_any_element()
        } else if let Some(report) = self.report.clone() {
            match self.active_tab {
                DocSubTab::ContentTables => self.render_content_tab(&report, cx).into_any_element(),
                DocSubTab::ForensicMetadata => {
                    self.render_metadata_tab(&report).into_any_element()
                }
                DocSubTab::TrackedChangesComments => {
                    self.render_revisions_tab(&report).into_any_element()
                }
            }
        } else {
            v_flex()
                .flex_1()
                .items_center()
                .justify_center()
                .gap(px(8.))
                .p(px(24.))
                .child(icon_16(IconName::FileText, c.text_muted))
                .child(
                    div()
                        .text_sm()
                        .text_color(c.text_secondary)
                        .child(self.last_error.clone().unwrap_or_else(|| {
                            i18n.pick(
                                "选择两个 DOCX / PPTX / PDF 文件，或点击顶部示例按钮开始取证对比",
                                "Select two DOCX / PPTX / PDF files, or click a demo button above",
                            )
                            .to_string()
                        })),
                )
                .into_any_element()
        };

        v_flex()
            .size_full()
            .bg(c.surface_editor)
            .child(self.render_path_bar(cx))
            .child(hairline_h(&c))
            .child(self.render_toolbar(cx))
            .child(hairline_h(&c))
            .child(self.render_subtab_bar(cx))
            .child(hairline_h(&c))
            .child(body)
    }
}

// ============================================================================
// Pure Rendering & Utility Helpers
// ============================================================================

fn build_demo_bytes(kind: DemoDocKind) -> lc_docs::DocsResult<(Vec<u8>, Vec<u8>)> {
    match kind {
        DemoDocKind::Docx => build_demo_docx_pair(),
        DemoDocKind::Pptx => build_demo_pptx_pair(),
        DemoDocKind::Pdf => build_demo_pdf_pair(),
    }
}

fn uri_to_display_path(uri: &VfsUri) -> String {
    uri.local_path()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|| uri.to_string())
}

fn parse_local_doc_path(raw: &str) -> PathBuf {
    let trimmed = raw.trim().trim_matches('"');
    if let Ok(uri) = VfsUri::parse(trimmed)
        && let Some(local) = uri.local_path()
    {
        return local.to_path_buf();
    }
    PathBuf::from(trimmed)
}

fn block_kind_label(kind: DocBlockKind, locale: Locale) -> &'static str {
    let is_zh = locale == Locale::ZhCn;
    match kind {
        DocBlockKind::Heading => {
            if is_zh { "标题" } else { "Heading" }
        }
        DocBlockKind::Paragraph => {
            if is_zh { "段落" } else { "Paragraph" }
        }
        DocBlockKind::Table => {
            if is_zh { "表格" } else { "Table" }
        }
        DocBlockKind::Slide => {
            if is_zh { "幻灯片" } else { "Slide" }
        }
        DocBlockKind::Page => {
            if is_zh { "PDF页" } else { "PDF Page" }
        }
    }
}

const fn doc_block_side_status(status: DocBlockStatus) -> SideDiffStatus {
    match status {
        DocBlockStatus::Equal => SideDiffStatus::Same,
        DocBlockStatus::Modified => SideDiffStatus::Modified,
        DocBlockStatus::Added => SideDiffStatus::RightOnly,
        DocBlockStatus::Removed => SideDiffStatus::LeftOnly,
    }
}

fn metadata_diff_side_status(m: &DocMetadataDiff) -> SideDiffStatus {
    if !m.changed {
        SideDiffStatus::Same
    } else {
        match (
            m.left.as_deref().filter(|s| !s.is_empty()),
            m.right.as_deref().filter(|s| !s.is_empty()),
        ) {
            (Some(_), None) => SideDiffStatus::LeftOnly,
            (None, Some(_)) => SideDiffStatus::RightOnly,
            _ => SideDiffStatus::Modified,
        }
    }
}

fn block_status_colors(
    status: DocBlockStatus,
    selected: bool,
    c: &DiffThemeColors,
) -> (Hsla, Hsla, Hsla, Hsla) {
    if selected {
        return (c.selection_bg, c.accent, c.selection_bg, c.accent);
    }
    match status {
        DocBlockStatus::Equal => (
            c.surface_editor,
            c.border_subtle,
            c.surface_editor,
            c.border_subtle,
        ),
        DocBlockStatus::Modified => (c.mod_bg, c.mod_gutter, c.mod_bg, c.mod_gutter),
        DocBlockStatus::Added => (c.surface_gutter, c.border_subtle, c.add_bg, c.add_gutter),
        DocBlockStatus::Removed => (c.del_bg, c.del_gutter, c.surface_gutter, c.border_subtle),
    }
}

fn build_inline_block_text(
    text: Option<&str>,
    inline: Option<&InlineDiff>,
    is_left: bool,
    c: &DiffThemeColors,
) -> AnyElement {
    let Some(raw) = text else {
        return div().child("—").into_any_element();
    };
    let (display, prefix_bytes) = truncate_chars_with_prefix_len(raw, BLOCK_PREVIEW_MAX_CHARS);

    let Some(inl) = inline else {
        return div().child(display).into_any_element();
    };

    let spans = if is_left {
        &inl.left_spans
    } else {
        &inl.right_spans
    };
    let word_bg = if is_left { c.del_word } else { c.add_word };
    let word_fg = if is_left { c.del_fg } else { c.add_fg };

    let mut highlights: Vec<(Range<usize>, HighlightStyle)> = Vec::new();
    for sp in spans {
        if sp.tag == InlineTag::Equal || sp.byte_range.start >= prefix_bytes {
            continue;
        }
        let s = floor_char_boundary(&display, sp.byte_range.start.min(prefix_bytes));
        let e = floor_char_boundary(&display, sp.byte_range.end.min(prefix_bytes));
        if s < e {
            highlights.push((
                s..e,
                HighlightStyle {
                    color: Some(word_fg),
                    background_color: Some(word_bg),
                    ..HighlightStyle::default()
                },
            ));
        }
    }

    if highlights.is_empty() {
        div().child(display).into_any_element()
    } else {
        StyledText::new(display)
            .with_highlights(highlights)
            .into_any_element()
    }
}

fn extract_changed_byte_ranges(inl: &InlineDiff) -> (Vec<(usize, usize)>, Vec<(usize, usize)>) {
    let left_spans = inl
        .left_spans
        .iter()
        .filter(|s| s.tag != InlineTag::Equal)
        .map(|s| (s.byte_range.start, s.byte_range.end))
        .collect();
    let right_spans = inl
        .right_spans
        .iter()
        .filter(|s| s.tag != InlineTag::Equal)
        .map(|s| (s.byte_range.start, s.byte_range.end))
        .collect();
    (left_spans, right_spans)
}

#[allow(clippy::too_many_arguments)]
fn render_custody_card(
    heading: &'static str,
    file_name: &str,
    format_str: &str,
    file_size: u64,
    sha256: &str,
    blake3: &str,
    dot_color: Hsla,
    c: &DiffThemeColors,
) -> impl IntoElement {
    v_flex()
        .flex_1()
        .min_w_0()
        .p(px(10.))
        .gap(px(4.))
        .rounded(px(6.))
        .bg(c.surface_panel)
        .border_1()
        .border_color(c.border_default)
        .child(
            h_flex()
                .gap(px(6.))
                .items_center()
                .justify_between()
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
                                .child(heading),
                        ),
                )
                .child(
                    div()
                        .text_size(px(11.))
                        .text_color(c.text_muted)
                        .child(format!("{format_str} · {file_size} B")),
                ),
        )
        .child(
            div()
                .text_xs()
                .text_color(c.text_secondary)
                .truncate()
                .child(file_name.to_string()),
        )
        .child(
            div()
                .font_family("Cascadia Code")
                .text_size(px(11.))
                .text_color(c.text_muted)
                .truncate()
                .child(format!("SHA-256: {sha256}")),
        )
        .child(
            div()
                .font_family("Cascadia Code")
                .text_size(px(11.))
                .text_color(c.text_muted)
                .truncate()
                .child(format!("BLAKE3:  {blake3}")),
        )
}

fn render_metadata_diff_row(
    m: &DocMetadataDiff,
    locale: Locale,
    c: &DiffThemeColors,
) -> impl IntoElement {
    let row_bg = if m.forensic_flag {
        c.mod_bg
    } else if m.changed {
        c.accent_subtle
    } else {
        c.surface_editor
    };

    let status = metadata_diff_side_status(m);

    h_flex()
        .w_full()
        .min_h(px(30.))
        .px(px(12.))
        .py(px(5.))
        .bg(row_bg)
        .border_t_1()
        .border_color(c.border_subtle)
        .items_center()
        .child(
            div()
                .w(px(170.))
                .flex_shrink_0()
                .text_xs()
                .font_weight(FontWeight::MEDIUM)
                .text_color(c.text_primary)
                .truncate()
                .child(m.key.clone()),
        )
        .child(
            div()
                .flex_1()
                .min_w_0()
                .px(px(8.))
                .text_xs()
                .text_color(c.text_secondary)
                .truncate()
                .child(m.left.clone().unwrap_or_else(|| "—".to_string())),
        )
        .child(
            div()
                .flex_1()
                .min_w_0()
                .px(px(8.))
                .text_xs()
                .text_color(if m.changed {
                    c.text_primary
                } else {
                    c.text_secondary
                })
                .truncate()
                .child(m.right.clone().unwrap_or_else(|| "—".to_string())),
        )
        .child(
            h_flex()
                .w(px(154.))
                .flex_shrink_0()
                .gap(px(5.))
                .items_center()
                .child(side_diff_badge(status, locale, c))
                .when(m.forensic_flag, |el| {
                    el.child(icon_14(IconName::TriangleAlert, c.danger))
                }),
        )
}

fn render_tracked_changes_column(
    heading: &'static str,
    items: &[TrackedChange],
    dot_color: Hsla,
    is_zh: bool,
    c: &DiffThemeColors,
) -> impl IntoElement {
    v_flex()
        .flex_1()
        .min_w_0()
        .p(px(10.))
        .gap(px(8.))
        .bg(c.surface_editor)
        .child(
            h_flex()
                .gap(px(6.))
                .items_center()
                .child(status_dot(dot_color))
                .child(
                    div()
                        .text_xs()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(c.text_secondary)
                        .child(format!("{heading} ({})", items.len())),
                ),
        )
        .children(items.iter().map(|tc| {
            let (kind_lbl, dot, fg, bg) = match tc.kind {
                RevisionKind::Insertion => (
                    if is_zh {
                        "修订插入 (w:ins)"
                    } else {
                        "Revision Insertion (w:ins)"
                    },
                    c.add_gutter,
                    c.add_fg,
                    c.add_bg,
                ),
                RevisionKind::Deletion => (
                    if is_zh {
                        "修订删除 (w:del)"
                    } else {
                        "Revision Deletion (w:del)"
                    },
                    c.del_gutter,
                    c.del_fg,
                    c.del_bg,
                ),
            };
            v_flex()
                .w_full()
                .p(px(8.))
                .gap(px(4.))
                .rounded(px(5.))
                .bg(c.surface_panel)
                .border_1()
                .border_color(c.border_default)
                .child(
                    h_flex()
                        .gap(px(6.))
                        .items_center()
                        .justify_between()
                        .child(
                            h_flex()
                                .h(px(20.))
                                .px(px(6.))
                                .gap(px(4.))
                                .items_center()
                                .flex_shrink_0()
                                .rounded(px(4.))
                                .bg(bg)
                                .border_1()
                                .border_color(dot.opacity(0.35))
                                .child(status_dot(dot))
                                .child(
                                    div()
                                        .text_size(px(11.))
                                        .line_height(relative(1.))
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(fg)
                                        .whitespace_nowrap()
                                        .child(kind_lbl),
                                ),
                        )
                        .child(
                            div()
                                .text_size(px(10.5))
                                .text_color(c.text_muted)
                                .truncate()
                                .child(format!(
                                    "{} · {}",
                                    tc.author.as_deref().unwrap_or("Unknown"),
                                    tc.date.as_deref().unwrap_or("—")
                                )),
                        ),
                )
                .child(
                    div()
                        .text_xs()
                        .text_color(c.text_primary)
                        .child(tc.text.clone()),
                )
        }))
}

fn render_comments_column(
    heading: &'static str,
    items: &[DocComment],
    dot_color: Hsla,
    is_zh: bool,
    c: &DiffThemeColors,
) -> impl IntoElement {
    v_flex()
        .flex_1()
        .min_w_0()
        .p(px(10.))
        .gap(px(8.))
        .bg(c.surface_editor)
        .child(
            h_flex()
                .gap(px(6.))
                .items_center()
                .child(status_dot(dot_color))
                .child(
                    div()
                        .text_xs()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(c.text_secondary)
                        .child(format!("{heading} ({})", items.len())),
                ),
        )
        .children(items.iter().map(|cm| {
            v_flex()
                .w_full()
                .p(px(8.))
                .gap(px(4.))
                .rounded(px(5.))
                .bg(c.surface_panel)
                .border_1()
                .border_color(c.border_default)
                .child(
                    h_flex()
                        .gap(px(6.))
                        .items_center()
                        .justify_between()
                        .child(
                            div()
                                .text_size(px(11.))
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(c.text_primary)
                                .child(format!(
                                    "#{} {}",
                                    cm.id,
                                    cm.author.as_deref().unwrap_or(if is_zh {
                                        "未知审阅者"
                                    } else {
                                        "Unknown Reviewer"
                                    })
                                )),
                        )
                        .child(
                            div()
                                .text_size(px(10.5))
                                .text_color(c.text_muted)
                                .child(cm.date.clone().unwrap_or_else(|| "—".to_string())),
                        ),
                )
                .child(
                    div()
                        .text_xs()
                        .text_color(c.text_secondary)
                        .child(cm.text.clone()),
                )
        }))
}

fn build_ai_doc_summary(report: &DocCompareReport) -> String {
    let mut out = String::with_capacity(1024);
    let _ = writeln!(
        out,
        "Office Document Forensic Comparison: {} [{}] <-> {} [{}]",
        report.left.file_name,
        report.left.format.as_str(),
        report.right.file_name,
        report.right.format.as_str()
    );
    let _ = writeln!(
        out,
        "Overall similarity: {:.1}% | Blocks: ={} ~{} +{} -{} | Forensic metadata alerts: {}",
        report.summary.overall_similarity * 100.0,
        report.summary.equal_blocks,
        report.summary.modified_blocks,
        report.summary.added_blocks,
        report.summary.removed_blocks,
        report.summary.forensic_tamper_flags
    );
    for m in report.metadata_diffs.iter().filter(|m| m.changed).take(8) {
        let _ = writeln!(
            out,
            "META {}: {:?} -> {:?}",
            m.key, m.left, m.right
        );
    }
    for bd in report
        .block_diffs
        .iter()
        .filter(|b| b.status != DocBlockStatus::Equal)
        .take(6)
    {
        let _ = writeln!(
            out,
            "[{} {:?}] L: {} | R: {}",
            bd.kind.as_str(),
            bd.status,
            truncate_chars(bd.left_text.as_deref().unwrap_or("—"), 120),
            truncate_chars(bd.right_text.as_deref().unwrap_or("—"), 120),
        );
    }
    out
}

fn truncate_chars_with_prefix_len(s: &str, max_chars: usize) -> (String, usize) {
    let mut out = String::new();
    for (idx, ch) in s.chars().enumerate() {
        if idx >= max_chars {
            let prefix_len = out.len();
            out.push_str("...");
            return (out, prefix_len);
        }
        out.push(ch);
    }
    let len = out.len();
    (out, len)
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    truncate_chars_with_prefix_len(s, max_chars).0
}

fn floor_char_boundary(s: &str, mut idx: usize) -> usize {
    if idx >= s.len() {
        return s.len();
    }
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    idx
}
