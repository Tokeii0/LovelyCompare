//! Flagship Forensic Plagiarism & Batch Code Similarity Appraisal View (`PlagiarismView`).
//!
//! Built on GPUI Kit 1.1 and backed directly by `lc-plagiarism` + `lc-diff` universal syntax
//! highlighting:
//! - 3 Forensic Scan Modes: Snippet vs Corpus (containment-weighted), Batch N×M Directories
//!   (catching renamed & relocated files), and N×N Peer Matrix.
//! - Live parameter controls: threshold presets (`20%`..`70%`), identifier canonicalization (`$ID`),
//!   Tree-sitter AST structural analysis, comment ignoring, and `.gitignore` filtering.
//! - Parallel background execution (`cx.background_executor()`) with cooperative `Arc<AtomicBool>`
//!   cancellation, built-in real forensic demos for all 3 modes, and chain-of-custody report
//!   export (`HTML` / `MD` / `JSON` / `CSV`).
//! - Virtualized ranked suspicious matches list (`uniform_list`) + side-by-side syntax-highlighted
//!   matched passage inspector with SHA-256 & BLAKE3 evidence digests and one-click Text Diff.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use gpui_kit::assets::IconName;
use gpui_kit::component::button::{Button, ButtonVariants as _};
use gpui_kit::component::input::{Input, InputEvent, InputState, Textarea, TextareaState};
use gpui_kit::component::{Disableable as _, Sizable as _, h_flex, v_flex};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use lc_core::{Locale, SessionProfile, VfsUri};
use lc_diff::syntax::{SyntaxSpan, detect_language, highlight_lines};
use lc_plagiarism::{
    BatchSimilarityReport, CodeSource, EvidenceDigest, MatchKind, MatchedPassage,
    PairSimilarityMatch, PlagiarismError, PlagiarismRisk, SimilarityConfig, SourceLanguage,
    compare_batch_directories, compare_corpus_all_pairs, export_forensic_csv, export_forensic_html,
    export_forensic_json, export_forensic_markdown, scan_snippet_against_corpus,
};
use uuid::Uuid;

use crate::i18n::I18n;
use crate::state::TabKind;
use crate::theme::DiffThemeColors;
use crate::ui::diff_scrollbar::{
    DiffScrollbarState, DiffTrackKind, DiffTrackSegment, render_diff_scrollbar,
    segments_from_statuses,
};
use crate::ui::file_picker::{FileFilter, pick_file_async, pick_folder_async};
use crate::ui::syntax_render::build_styled_code_line;
use crate::ui::view_bridge::{ViewEvent, ViewRuntimeContext};
use crate::ui::{
    BTN_CHIP_H, BTN_SUBTAB_H, LcButtonExt as _, hairline_h, hairline_v, icon_12, icon_14, icon_15,
    icon_16, status_dot,
};

const MATCH_ROW_HEIGHT_PX: f32 = 84.0;
const MAX_RENDERED_PASSAGES: usize = 24;
const MAX_RENDERED_PASSAGE_LINES: usize = 160;

const PLAG_FILE_FILTERS: &[FileFilter] = &[
    FileFilter::new(
        "Archives (ZIP/TAR/7z/RAR/OCI), Office Docs & Source",
        &[
            "zip", "tar", "gz", "tgz", "bz2", "tbz2", "tbz", "xz", "txz", "zst", "tzst", "7z",
            "rar", "jar", "war", "ear", "aar", "apk", "dex", "docx", "pptx", "pdf", "rs", "py",
            "ts", "tsx", "js", "java", "kt", "go", "c", "cpp", "cs", "php", "swift", "smali",
            "sql", "md", "txt",
        ],
    ),
    FileFilter::new(
        "Archives (ZIP / TAR / TAR.GZ / BZ2 / XZ / ZST / 7z / RAR / JAR / APK / DEX)",
        &[
            "zip", "tar", "gz", "tgz", "bz2", "tbz2", "tbz", "xz", "txz", "zst", "tzst", "7z",
            "rar", "jar", "war", "ear", "aar", "apk", "dex",
        ],
    ),
    FileFilter::new("Office & PDF Documents", &["docx", "pptx", "pdf"]),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PlagRootTarget {
    Corpus,
    Left,
    Right,
    Peer,
}

/// Supported forensic appraisal workflows in [`PlagiarismView`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum PlagiarismScanMode {
    #[default]
    SnippetVsCorpus,
    BatchDirectories,
    PeerMatrix,
}

/// Supported forensic export formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExportFormat {
    Html,
    Markdown,
    Json,
    Csv,
}

impl ExportFormat {
    const fn extension(self) -> &'static str {
        match self {
            Self::Html => "html",
            Self::Markdown => "md",
            Self::Json => "json",
            Self::Csv => "csv",
        }
    }

    const fn label(self) -> &'static str {
        match self {
            Self::Html => "HTML",
            Self::Markdown => "MD",
            Self::Json => "JSON",
            Self::Csv => "CSV",
        }
    }
}

/// Selectable language hints for raw pasted snippets.
const SNIPPET_LANG_HINTS: [(&str, &str); 9] = [
    ("auto", "Auto"),
    ("rust", "Rust"),
    ("python", "Python"),
    ("typescript", "TypeScript"),
    ("javascript", "JavaScript"),
    ("java", "Java"),
    ("go", "Go"),
    ("c", "C"),
    ("smali", "Smali"),
];

/// Threshold percentage presets rendered in the parameter strip.
const THRESHOLD_PRESETS: [(u32, f64); 5] = [
    (20, 0.20),
    (30, 0.30),
    (40, 0.40),
    (50, 0.50),
    (70, 0.70),
];

/// Pre-highlighted syntax spans for a single [`MatchedPassage`] so `render()` performs zero lexing.
#[derive(Debug, Clone, Default)]
struct CachedPassageSyntax {
    left_lines: Vec<String>,
    right_lines: Vec<String>,
    left_total_lines: usize,
    right_total_lines: usize,
    left_spans: Vec<Vec<SyntaxSpan>>,
    right_spans: Vec<Vec<SyntaxSpan>>,
}

/// GPUI view entity for forensic code plagiarism detection & batch similarity matrices.
pub struct PlagiarismView {
    pub tab_id: Uuid,
    pub profile: SessionProfile,
    pub rt: ViewRuntimeContext,

    // Active scan mode & parameter controls
    scan_mode: PlagiarismScanMode,
    threshold: f64,
    canonicalize_identifiers: bool,
    enable_ast: bool,
    ignore_comments: bool,
    respect_gitignore: bool,
    snippet_lang_ix: usize,
    snippet_editor_expanded: bool,

    // Persistent GPUI Kit input states
    snippet_editor: Entity<TextareaState>,
    corpus_roots_input: Entity<InputState>,
    left_roots_input: Entity<InputState>,
    right_roots_input: Entity<InputState>,
    peer_roots_input: Entity<InputState>,

    // Scan results & selection
    last_report: Option<BatchSimilarityReport>,
    cached_matches_segments: Arc<[DiffTrackSegment]>,
    selected_match_ix: Option<usize>,
    cached_passage_syntax: Vec<CachedPassageSyntax>,
    passage_syntax_gen: u64,
    is_demo_result: bool,

    // Virtualized match list scroll handle
    matches_scroll: UniformListScrollHandle,
    matches_scrollbar_state: DiffScrollbarState,

    // Async execution & cancellation state
    is_scanning: bool,
    scan_generation: u64,
    cancel_flag: Arc<AtomicBool>,
    last_error: Option<String>,
}

impl EventEmitter<ViewEvent> for PlagiarismView {}

impl PlagiarismView {
    /// Backing analysis engine crate linked for this view.
    pub const ENGINE_CRATE: &'static str = lc_plagiarism::CRATE_NAME;

    pub fn new(
        tab_id: Uuid,
        profile: SessionProfile,
        rt: ViewRuntimeContext,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let left_init = profile
            .left
            .as_ref()
            .map(vfs_uri_to_input_string)
            .unwrap_or_default();
        let right_init = profile
            .right
            .as_ref()
            .map(vfs_uri_to_input_string)
            .unwrap_or_default();

        let initial_mode = if !left_init.is_empty() && !right_init.is_empty() {
            PlagiarismScanMode::BatchDirectories
        } else if !left_init.is_empty() {
            PlagiarismScanMode::PeerMatrix
        } else {
            PlagiarismScanMode::SnippetVsCorpus
        };

        let should_scan_profile = !left_init.is_empty();

        let snippet_editor = cx.new(|cx| {
            TextareaState::new(window, cx).default_value(DEMO_SNIPPET_RUST.to_string())
        });

        let corpus_roots_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder(
                "ZIP / TAR / TAR.GZ / BZ2 / XZ / ZST / 7z / RAR / Docker OCI or folder (empty = demo)",
            )
        });

        let left_roots_input = cx.new(|cx| {
            let mut s = InputState::new(window, cx).placeholder(
                "E:/left_repo; ZIP / TAR / TAR.GZ / BZ2 / XZ / ZST / 7z / RAR / Docker OCI",
            );
            if initial_mode == PlagiarismScanMode::BatchDirectories && !left_init.is_empty() {
                s.set_value(left_init.clone(), window, cx);
            }
            s
        });

        let right_roots_input = cx.new(|cx| {
            let mut s = InputState::new(window, cx).placeholder(
                "E:/right_repo; ZIP / TAR / TAR.GZ / BZ2 / XZ / ZST / 7z / RAR / Docker OCI",
            );
            if initial_mode == PlagiarismScanMode::BatchDirectories && !right_init.is_empty() {
                s.set_value(right_init.clone(), window, cx);
            }
            s
        });

        let peer_roots_input = cx.new(|cx| {
            let mut s = InputState::new(window, cx).placeholder(
                "E:/submissions; ZIP / TAR / TAR.GZ / BZ2 / XZ / ZST / 7z / RAR / Docker OCI",
            );
            if initial_mode == PlagiarismScanMode::PeerMatrix && !left_init.is_empty() {
                s.set_value(left_init.clone(), window, cx);
            }
            s
        });

        for input_entity in [
            &corpus_roots_input,
            &left_roots_input,
            &right_roots_input,
            &peer_roots_input,
        ] {
            cx.subscribe(input_entity, |this, _, event: &InputEvent, cx| {
                if matches!(event, InputEvent::PressEnter { .. }) {
                    this.run_scan(false, cx);
                }
            })
            .detach();
        }

        let respect_gitignore = profile.rules.respect_gitignore;

        let view = Self {
            tab_id,
            profile,
            rt,
            scan_mode: initial_mode,
            threshold: 0.40,
            canonicalize_identifiers: true,
            enable_ast: true,
            ignore_comments: true,
            respect_gitignore,
            snippet_lang_ix: 1, // Rust for preloaded demo snippet
            snippet_editor_expanded: true,
            snippet_editor,
            corpus_roots_input,
            left_roots_input,
            right_roots_input,
            peer_roots_input,
            last_report: None,
            cached_matches_segments: Arc::from([]),
            selected_match_ix: None,
            cached_passage_syntax: Vec::new(),
            passage_syntax_gen: 0,
            is_demo_result: false,
            matches_scroll: UniformListScrollHandle::new(),
            matches_scrollbar_state: DiffScrollbarState::new(),
            is_scanning: false,
            scan_generation: 0,
            cancel_flag: Arc::new(AtomicBool::new(false)),
            last_error: None,
        };

        // Defer initial status & scan trigger until after `LovelyCompareShell` subscribes.
        cx.spawn(async move |this, cx| {
            let _ = this.update(cx, |view, cx| {
                view.run_scan(!should_scan_profile, cx);
            });
        })
        .detach();

        view
    }

    pub fn sync_runtime(&mut self, rt: ViewRuntimeContext, cx: &mut Context<Self>) {
        self.rt = rt;
        self.emit_status(cx);
        cx.notify();
    }

    /// Update either the Left (`is_right = false`) or Right (`is_right = true`) batch corpus path
    /// in place and trigger a forensic scan when both sides are ready.
    pub fn set_side_path(
        &mut self,
        is_right: bool,
        path: PathBuf,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let display = path.to_string_lossy().into_owned();
        self.scan_mode = PlagiarismScanMode::BatchDirectories;
        if is_right {
            self.profile.right = Some(VfsUri::from_local_path(&path));
            self.right_roots_input
                .update(cx, |s, cx| s.set_value(display, window, cx));
        } else {
            self.profile.left = Some(VfsUri::from_local_path(&path));
            self.left_roots_input
                .update(cx, |s, cx| s.set_value(display, window, cx));
        }
        let has_l = !self.left_roots_input.read(cx).value().trim().is_empty();
        let has_r = !self.right_roots_input.read(cx).value().trim().is_empty();
        if has_l && has_r {
            self.run_scan(false, cx);
        } else {
            cx.notify();
        }
    }

    /// Replace both Left and Right batch corpus paths in place and run a single forensic scan.
    pub fn set_both_paths(
        &mut self,
        left: PathBuf,
        right: PathBuf,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let l_display = left.to_string_lossy().into_owned();
        let r_display = right.to_string_lossy().into_owned();
        self.scan_mode = PlagiarismScanMode::BatchDirectories;
        self.profile.left = Some(VfsUri::from_local_path(&left));
        self.profile.right = Some(VfsUri::from_local_path(&right));
        self.left_roots_input
            .update(cx, |s, cx| s.set_value(l_display, window, cx));
        self.right_roots_input
            .update(cx, |s, cx| s.set_value(r_display, window, cx));
        self.run_scan(false, cx);
    }

    fn current_config(&self) -> SimilarityConfig {
        SimilarityConfig {
            threshold: self.threshold,
            canonicalize_identifiers: self.canonicalize_identifiers,
            ignore_comments: self.ignore_comments,
            ignore_whitespace: true,
            enable_ast: self.enable_ast,
            respect_gitignore: self.respect_gitignore,
            ..SimilarityConfig::default()
        }
    }

    fn active_snippet_lang_hint(&self) -> Option<String> {
        let (id, _) = SNIPPET_LANG_HINTS
            .get(self.snippet_lang_ix)
            .copied()
            .unwrap_or(("auto", "Auto"));
        if id == "auto" {
            None
        } else {
            Some(id.to_string())
        }
    }

    fn cycle_snippet_lang(&mut self, cx: &mut Context<Self>) {
        self.snippet_lang_ix = (self.snippet_lang_ix + 1) % SNIPPET_LANG_HINTS.len();
        cx.notify();
    }

    fn set_scan_mode(&mut self, mode: PlagiarismScanMode, cx: &mut Context<Self>) {
        if self.scan_mode == mode {
            return;
        }
        self.scan_mode = mode;
        self.last_error = None;
        cx.notify();
    }

    fn cancel_scan(&mut self, cx: &mut Context<Self>) {
        if !self.is_scanning {
            return;
        }
        self.cancel_flag.store(true, Ordering::Relaxed);
        let i18n = self.rt.i18n();
        cx.emit(ViewEvent::Toast {
            is_error: false,
            message: i18n
                .pick("正在取消取证扫描…", "Cancelling forensic scan...")
                .to_string(),
        });
        cx.notify();
    }

    /// Execute the active forensic scan mode on GPUI's background executor.
    ///
    /// When `force_demo` is `true` (or when in `SnippetVsCorpus` mode with an empty target corpus
    /// input), runs real `lc_plagiarism` algorithms against the curated built-in multi-file
    /// in-memory forensic samples.
    fn run_scan(&mut self, force_demo: bool, cx: &mut Context<Self>) {
        let i18n = self.rt.i18n();
        let config = self.current_config();
        let mode = self.scan_mode;

        enum ScanJob {
            Snippet {
                name: String,
                code: String,
                lang_hint: Option<String>,
                targets: Vec<CodeSource>,
                is_demo: bool,
            },
            Batch {
                left: Vec<CodeSource>,
                right: Vec<CodeSource>,
                is_demo: bool,
            },
            Peer {
                roots: Vec<CodeSource>,
                is_demo: bool,
            },
        }

        let job = match mode {
            PlagiarismScanMode::SnippetVsCorpus => {
                let raw_targets = self.corpus_roots_input.read(cx).value().trim().to_string();
                let snippet_code = if force_demo {
                    DEMO_SNIPPET_RUST.to_string()
                } else {
                    self.snippet_editor.read(cx).value().to_string()
                };

                if snippet_code.trim().is_empty() {
                    let msg = i18n
                        .pick("请粘贴待查重的代码片段", "Paste a code snippet to scan")
                        .to_string();
                    self.last_error = Some(msg.clone());
                    cx.emit(ViewEvent::Toast {
                        is_error: true,
                        message: msg,
                    });
                    cx.notify();
                    return;
                }

                let use_demo_corpus = force_demo || raw_targets.is_empty();
                let (targets, lang_hint, snippet_name) = if use_demo_corpus {
                    (
                        build_demo_snippet_corpus(),
                        if force_demo {
                            Some("rust".to_string())
                        } else {
                            self.active_snippet_lang_hint()
                        },
                        "suspect_snippet.rs".to_string(),
                    )
                } else {
                    match parse_code_sources(&raw_targets, i18n.locale()) {
                        Ok(sources) => {
                            let hint = self.active_snippet_lang_hint();
                            let name = snippet_display_name(hint.as_deref());
                            (sources, hint, name)
                        }
                        Err(err) => {
                            self.last_error = Some(err.clone());
                            cx.emit(ViewEvent::Toast {
                                is_error: true,
                                message: err,
                            });
                            cx.notify();
                            return;
                        }
                    }
                };

                ScanJob::Snippet {
                    name: snippet_name,
                    code: snippet_code,
                    lang_hint,
                    targets,
                    is_demo: use_demo_corpus,
                }
            }
            PlagiarismScanMode::BatchDirectories => {
                let left_raw = self.left_roots_input.read(cx).value().trim().to_string();
                let right_raw = self.right_roots_input.read(cx).value().trim().to_string();
                if force_demo || (left_raw.is_empty() && right_raw.is_empty()) {
                    let (left, right) = build_demo_batch_pair();
                    ScanJob::Batch {
                        left,
                        right,
                        is_demo: true,
                    }
                } else {
                    let left = match parse_code_sources(&left_raw, i18n.locale()) {
                        Ok(s) => s,
                        Err(err) => {
                            let msg = format!("{}: {err}", i18n.pick("左侧路径无效", "Invalid left path"));
                            self.last_error = Some(msg.clone());
                            cx.emit(ViewEvent::Toast {
                                is_error: true,
                                message: msg,
                            });
                            cx.notify();
                            return;
                        }
                    };
                    let right = match parse_code_sources(&right_raw, i18n.locale()) {
                        Ok(s) => s,
                        Err(err) => {
                            let msg =
                                format!("{}: {err}", i18n.pick("右侧路径无效", "Invalid right path"));
                            self.last_error = Some(msg.clone());
                            cx.emit(ViewEvent::Toast {
                                is_error: true,
                                message: msg,
                            });
                            cx.notify();
                            return;
                        }
                    };
                    ScanJob::Batch {
                        left,
                        right,
                        is_demo: false,
                    }
                }
            }
            PlagiarismScanMode::PeerMatrix => {
                let raw = self.peer_roots_input.read(cx).value().trim().to_string();
                if force_demo || raw.is_empty() {
                    ScanJob::Peer {
                        roots: build_demo_peer_corpus(),
                        is_demo: true,
                    }
                } else {
                    match parse_code_sources(&raw, i18n.locale()) {
                        Ok(roots) => ScanJob::Peer {
                            roots,
                            is_demo: false,
                        },
                        Err(err) => {
                            self.last_error = Some(err.clone());
                            cx.emit(ViewEvent::Toast {
                                is_error: true,
                                message: err,
                            });
                            cx.notify();
                            return;
                        }
                    }
                }
            }
        };

        let is_demo = match &job {
            ScanJob::Snippet { is_demo, .. }
            | ScanJob::Batch { is_demo, .. }
            | ScanJob::Peer { is_demo, .. } => *is_demo,
        };

        // Cancel any previous in-flight scan cleanly.
        self.cancel_flag.store(true, Ordering::Relaxed);
        let cancel = Arc::new(AtomicBool::new(false));
        self.cancel_flag = cancel.clone();
        self.scan_generation += 1;
        let generation = self.scan_generation;
        self.is_scanning = true;
        self.last_error = None;

        cx.emit(ViewEvent::UpdateStatus {
            tab_id: self.tab_id,
            badge: Some(i18n.pick("取证扫描中", "Scanning").into()),
            summary: i18n
                .pick(
                    "正在并行计算 SHA-256 / BLAKE3、Winnowing 指纹与 AST 结构相似度…",
                    "Computing SHA-256/BLAKE3, Winnowing fingerprints, and AST similarity in parallel...",
                )
                .into(),
            encoding_eol: Some(mode_badge(mode, i18n)),
            dirty: false,
        });
        cx.notify();

        let bg = cx.background_executor().spawn(async move {
            let report = match job {
                ScanJob::Snippet {
                    name,
                    code,
                    lang_hint,
                    targets,
                    ..
                } => scan_snippet_against_corpus(
                    &name,
                    &code,
                    lang_hint.as_deref(),
                    &targets,
                    &config,
                    None,
                    Some(cancel.as_ref()),
                )?,
                ScanJob::Batch { left, right, .. } => compare_batch_directories(
                    &left,
                    &right,
                    &config,
                    None,
                    Some(cancel.as_ref()),
                )?,
                ScanJob::Peer { roots, .. } => compare_corpus_all_pairs(
                    &roots,
                    &config,
                    None,
                    Some(cancel.as_ref()),
                )?,
            };
            let matches_segments = compute_matches_segments(&report.matches);
            let initial_syntax = report
                .matches
                .first()
                .map(build_passage_syntax_cache)
                .unwrap_or_default();
            Ok::<_, PlagiarismError>((report, matches_segments, initial_syntax))
        });

        cx.spawn(async move |this, cx| {
            let result = bg.await;
            let _ = this.update(cx, |view, cx| {
                if view.scan_generation != generation {
                    return;
                }
                view.is_scanning = false;
                let i18n = view.rt.i18n();
                match result {
                    Ok((report, matches_segments, initial_syntax)) => {
                        view.is_demo_result = is_demo;
                        let first_sel = (!report.matches.is_empty()).then_some(0);
                        view.selected_match_ix = first_sel;
                        view.last_report = Some(report);
                        view.cached_matches_segments = matches_segments;
                        view.passage_syntax_gen = view.passage_syntax_gen.wrapping_add(1);
                        view.cached_passage_syntax = initial_syntax;
                        view.emit_status(cx);
                        view.emit_ai_context(cx);

                        if let Some(rep) = &view.last_report {
                            let log_msg = format!(
                                "[Plagiarism] {} | {} matches (Critical {}, High {}, Moderate {}) | {} ms",
                                rep.report_id,
                                rep.summary.total_matches,
                                rep.summary.critical,
                                rep.summary.high,
                                rep.summary.moderate,
                                rep.elapsed_ms
                            );
                            cx.emit(ViewEvent::LogOperation(log_msg));
                        }
                    }
                    Err(PlagiarismError::Cancelled) => {
                        let msg = i18n
                            .pick("取证扫描已取消", "Forensic scan cancelled")
                            .to_string();
                        view.last_error = Some(msg.clone());
                        cx.emit(ViewEvent::LogOperation(format!("[Plagiarism] {msg}")));
                        view.emit_status(cx);
                    }
                    Err(err) => {
                        let msg = format!(
                            "{}: {err}",
                            i18n.pick("查重分析失败", "Plagiarism scan failed")
                        );
                        view.last_error = Some(msg.clone());
                        cx.emit(ViewEvent::Toast {
                            is_error: true,
                            message: msg.clone(),
                        });
                        cx.emit(ViewEvent::LogOperation(format!("[Plagiarism] {msg}")));
                        view.emit_status(cx);
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn select_match(&mut self, index: usize, cx: &mut Context<Self>) {
        let len = self.last_report.as_ref().map_or(0, |r| r.matches.len());
        if index >= len {
            return;
        }
        if self.selected_match_ix == Some(index) {
            return;
        }
        self.selected_match_ix = Some(index);
        self.rebuild_selected_passage_syntax(cx);
        self.emit_ai_context(cx);
        cx.notify();
    }

    fn selected_match(&self) -> Option<&PairSimilarityMatch> {
        let rep = self.last_report.as_ref()?;
        let ix = self.selected_match_ix?;
        rep.matches.get(ix)
    }

    fn rebuild_selected_passage_syntax(&mut self, cx: &mut Context<Self>) {
        self.passage_syntax_gen = self.passage_syntax_gen.wrapping_add(1);
        let generation = self.passage_syntax_gen;
        self.cached_passage_syntax.clear();

        let Some(pair) = self.selected_match().cloned() else {
            return;
        };

        let bg = cx
            .background_executor()
            .spawn(async move { build_passage_syntax_cache(&pair) });

        cx.spawn(async move |this, cx| {
            let syntax = bg.await;
            let _ = this.update(cx, |view, cx| {
                if view.passage_syntax_gen != generation {
                    return;
                }
                view.cached_passage_syntax = syntax;
                cx.notify();
            });
        })
        .detach();
    }

    fn open_text_compare(&self, pair: &PairSimilarityMatch, cx: &mut Context<Self>) {
        let i18n = self.rt.i18n();
        let left_path = extract_local_path_for_diff(&pair.left_origin);
        let right_path = extract_local_path_for_diff(&pair.right_origin);

        match (left_path, right_path) {
            (Some(lp), Some(rp)) => {
                let left_uri = VfsUri::from_local_path(&lp);
                let right_uri = VfsUri::from_local_path(&rp);
                let title = format!("{} ↔ {}", pair.left_id, pair.right_id);
                cx.emit(ViewEvent::OpenCompare {
                    kind: TabKind::TextCompare,
                    left: Some(left_uri),
                    right: Some(right_uri),
                    base: None,
                    output: None,
                    title: Some(title),
                });
            }
            _ => {
                cx.emit(ViewEvent::Toast {
                    is_error: false,
                    message: i18n
                        .pick(
                            "文本对比仅支持磁盘上的真实文件对（内置示例与 ZIP 内存片段请在右侧对照区审阅）",
                            "Text Compare opens real on-disk file pairs (inspect demo/ZIP excerpts in the side-by-side pane)",
                        )
                        .to_string(),
                });
            }
        }
    }

    fn export_report(&self, format: ExportFormat, cx: &mut Context<Self>) {
        let i18n = self.rt.i18n();
        let Some(report) = self.last_report.clone() else {
            cx.emit(ViewEvent::Toast {
                is_error: true,
                message: i18n
                    .pick("请先运行查重分析后再导出报告", "Run a plagiarism scan before exporting")
                    .to_string(),
            });
            return;
        };

        let theme_id = self.rt.theme_id;
        let locale = self.rt.locale;
        let safe_id = report
            .report_id
            .chars()
            .map(|ch| if ch.is_ascii_alphanumeric() || ch == '-' { ch } else { '_' })
            .collect::<String>();
        let filename = format!(
            "lovelycompare_{safe_id}_{}.{}",
            chrono::Local::now().format("%H%M%S"),
            format.extension()
        );
        let out_path = std::env::temp_dir().join(filename);

        let bg = cx.background_executor().spawn(async move {
            let content_res: Result<String, String> = match format {
                ExportFormat::Html => Ok(export_forensic_html(&report, theme_id, locale)),
                ExportFormat::Markdown => Ok(export_forensic_markdown(&report, locale)),
                ExportFormat::Json => export_forensic_json(&report)
                    .map_err(|e| format!("JSON serialization failed: {e}")),
                ExportFormat::Csv => Ok(export_forensic_csv(&report)),
            };
            content_res
                .and_then(|content| std::fs::write(&out_path, content).map_err(|e| e.to_string()))
                .map(|()| out_path)
        });

        cx.spawn(async move |this, cx| {
            let res = bg.await;
            let _ = this.update(cx, |this, cx| {
                let i18n = this.rt.i18n();
                match res {
                    Ok(out_path) => {
                        let msg = format!(
                            "{} ({}): {}",
                            i18n.pick("已导出取证报告", "Exported forensic report"),
                            format.label(),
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
                            i18n.pick("导出取证报告失败", "Failed to write forensic report")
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
    }

    fn emit_status(&self, cx: &mut Context<Self>) {
        let i18n = self.rt.i18n();
        let Some(rep) = &self.last_report else {
            cx.emit(ViewEvent::UpdateStatus {
                tab_id: self.tab_id,
                badge: Some(i18n.pick("就绪", "Ready").into()),
                summary: i18n.t("plagiarism.title").into(),
                encoding_eol: Some(mode_badge(self.scan_mode, i18n)),
                dirty: false,
            });
            return;
        };

        let badge = if rep.summary.critical > 0 {
            format!("{} {}", rep.summary.critical, i18n.pick("极高危", "Critical"))
        } else if rep.summary.high > 0 {
            format!("{} {}", rep.summary.high, i18n.pick("高危", "High"))
        } else {
            format!("{} {}", rep.summary.total_matches, i18n.pick("命中", "hits"))
        };

        let summary = if i18n.locale() == Locale::ZhCn {
            format!(
                "{} · 左 {} / 右 {} 文件 · 候选 {} 对 · 命中 {} (极高 {} / 高危 {} / 中度 {}) · {} ms",
                rep.report_id,
                rep.left_file_count,
                rep.right_file_count,
                rep.candidate_pairs_evaluated,
                rep.summary.total_matches,
                rep.summary.critical,
                rep.summary.high,
                rep.summary.moderate,
                rep.elapsed_ms
            )
        } else {
            format!(
                "{} · L {} / R {} files · {} candidates · {} matches (Crit {} / High {} / Mod {}) · {} ms",
                rep.report_id,
                rep.left_file_count,
                rep.right_file_count,
                rep.candidate_pairs_evaluated,
                rep.summary.total_matches,
                rep.summary.critical,
                rep.summary.high,
                rep.summary.moderate,
                rep.elapsed_ms
            )
        };

        cx.emit(ViewEvent::UpdateStatus {
            tab_id: self.tab_id,
            badge: Some(badge),
            summary,
            encoding_eol: Some(format!(
                "{} | {:.0}%",
                mode_badge(self.scan_mode, i18n),
                self.threshold * 100.0
            )),
            dirty: false,
        });
    }

    fn emit_ai_context(&self, cx: &mut Context<Self>) {
        let Some(rep) = &self.last_report else {
            return;
        };
        let label = match self.selected_match() {
            Some(m) => format!("Plagiarism: {} <-> {} ({:.1}%)", m.left_id, m.right_id, m.breakdown.overall * 100.0),
            None => format!("Plagiarism Report {}", rep.report_id),
        };
        let diff_text = build_ai_forensic_context(rep, self.selected_match());
        cx.emit(ViewEvent::UpdateAiContext { label, diff_text });
    }

    // =========================================================================
    // Rendering
    // =========================================================================

    fn render_primary_toolbar(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let c = self.rt.colors;
        let i18n = self.rt.i18n();
        let has_report = self.last_report.is_some();

        h_flex()
            .h(px(40.))
            .w_full()
            .flex_shrink_0()
            .px(px(10.))
            .gap(px(8.))
            .items_center()
            .justify_between()
            .bg(c.surface_toolbar)
            // Left: 3-mode segmented switcher
            .child(
                h_flex()
                    .gap(px(3.))
                    .p(px(2.))
                    .rounded(px(7.))
                    .bg(c.surface_panel)
                    .border_1()
                    .border_color(c.border_default)
                    .items_center()
                    .child(self.render_mode_tab(
                        "plag-mode-snippet",
                        PlagiarismScanMode::SnippetVsCorpus,
                        IconName::Code,
                        i18n.pick("代码片段查重", "Snippet vs Corpus"),
                        cx,
                    ))
                    .child(self.render_mode_tab(
                        "plag-mode-batch",
                        PlagiarismScanMode::BatchDirectories,
                        IconName::Folder,
                        i18n.pick("批量目录对比", "Batch N×M"),
                        cx,
                    ))
                    .child(self.render_mode_tab(
                        "plag-mode-peer",
                        PlagiarismScanMode::PeerMatrix,
                        IconName::Grid2x2,
                        i18n.pick("语料库两两查重", "N×N Peer Matrix"),
                        cx,
                    )),
            )
            // Right: Run/Cancel, Demo, Export HTML/MD/JSON/CSV
            .child(
                h_flex()
                    .gap(px(6.))
                    .items_center()
                    .when(!self.is_scanning, |el| {
                        el.child(
                            Button::new("plag-run-scan")
                                .primary()
                                .lc_action()
                                .icon(IconName::Play)
                                .label(i18n.pick("开始取证扫描", "Run Scan"))
                                .on_click(cx.listener(|this, _, _, cx| this.run_scan(false, cx))),
                        )
                    })
                    .when(self.is_scanning, |el| {
                        el.child(
                            Button::new("plag-cancel-scan")
                                .danger()
                                .lc_toolbar()
                                .icon(IconName::Square)
                                .label(i18n.pick("取消", "Cancel"))
                                .on_click(cx.listener(|this, _, _, cx| this.cancel_scan(cx))),
                        )
                    })
                    .child(
                        Button::new("plag-load-demo")
                            .ghost()
                            .lc_toolbar()
                            .icon(IconName::RefreshCw)
                            .label(i18n.pick("加载示例", "Demo"))
                            .disabled(self.is_scanning)
                            .on_click(cx.listener(|this, _, window, cx| {
                                if this.scan_mode == PlagiarismScanMode::SnippetVsCorpus {
                                    this.snippet_lang_ix = 1;
                                    this.snippet_editor.update(cx, |s, cx| {
                                        s.set_value(DEMO_SNIPPET_RUST.to_string(), window, cx);
                                    });
                                }
                                this.run_scan(true, cx);
                            })),
                    )
                    .child(div().h(px(18.)).w(px(1.)).bg(c.border_default))
                    .child(
                        h_flex()
                            .gap(px(4.))
                            .items_center()
                            .child(icon_14(IconName::Download, c.text_muted))
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(c.text_muted)
                                    .pr(px(2.))
                                    .child(i18n.pick("导出", "Export")),
                            )
                            .children([
                                ExportFormat::Html,
                                ExportFormat::Markdown,
                                ExportFormat::Json,
                                ExportFormat::Csv,
                            ]
                            .into_iter()
                            .map(|fmt| {
                                let id_str: SharedString =
                                    format!("plag-export-{}", fmt.extension()).into();
                                Button::new(id_str)
                                    .ghost()
                                    .lc_toolbar()
                                    .label(fmt.label())
                                    .disabled(!has_report || self.is_scanning)
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.export_report(fmt, cx);
                                    }))
                            })),
                    ),
            )
    }

    fn render_mode_tab(
        &self,
        id: &'static str,
        mode: PlagiarismScanMode,
        icon: IconName,
        label: &'static str,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let c = self.rt.colors;
        let active = self.scan_mode == mode;
        h_flex()
            .id(id)
            .h(px(BTN_SUBTAB_H))
            .px(px(10.))
            .gap(px(6.))
            .flex_shrink_0()
            .items_center()
            .rounded(px(6.))
            .cursor_pointer()
            .bg(if active { c.accent_subtle } else { gpui_kit::transparent_black() })
            .border_1()
            .border_color(if active { c.accent } else { gpui_kit::transparent_black() })
            .hover(move |s| {
                if active {
                    s
                } else {
                    s.bg(c.surface_hover)
                }
            })
            .on_click(cx.listener(move |this, _, _, cx| {
                this.set_scan_mode(mode, cx);
            }))
            .child(icon_15(icon, if active { c.accent } else { c.text_secondary }))
            .child(
                div()
                    .text_size(px(12.5))
                    .line_height(relative(1.))
                    .whitespace_nowrap()
                    .font_weight(if active { FontWeight::SEMIBOLD } else { FontWeight::MEDIUM })
                    .text_color(if active { c.text_primary } else { c.text_secondary })
                    .child(label),
            )
    }

    fn render_params_strip(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let c = self.rt.colors;
        let i18n = self.rt.i18n();

        h_flex()
            .h(px(38.))
            .w_full()
            .flex_shrink_0()
            .px(px(10.))
            .gap(px(10.))
            .items_center()
            .justify_between()
            .bg(c.surface_panel)
            // Left: threshold presets
            .child(
                h_flex()
                    .gap(px(5.))
                    .items_center()
                    .child(icon_14(IconName::SlidersHorizontal, c.text_muted))
                    .child(
                        div()
                            .text_xs()
                            .text_color(c.text_secondary)
                            .pr(px(2.))
                            .child(i18n.pick("阈值", "Threshold")),
                    )
                    .children(THRESHOLD_PRESETS.into_iter().map(|(pct, val)| {
                        let active = (self.threshold - val).abs() < 0.005;
                        let pill_id: SharedString = format!("plag-thresh-{pct}").into();
                        div()
                            .id(pill_id)
                            .h(px(BTN_CHIP_H))
                            .px(px(9.))
                            .flex()
                            .items_center()
                            .justify_center()
                            .flex_shrink_0()
                            .rounded(px(5.))
                            .cursor_pointer()
                            .bg(if active { c.accent } else { c.surface_editor })
                            .border_1()
                            .border_color(if active { c.accent } else { c.border_default })
                            .text_xs()
                            .line_height(relative(1.))
                            .whitespace_nowrap()
                            .font_weight(if active {
                                FontWeight::SEMIBOLD
                            } else {
                                FontWeight::NORMAL
                            })
                            .text_color(if active { c.accent_fg } else { c.text_secondary })
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.threshold = val;
                                cx.notify();
                            }))
                            .child(format!("{pct}%"))
                    })),
            )
            // Right: Forensic toggle pills
            .child(
                h_flex()
                    .gap(px(6.))
                    .items_center()
                    .child(self.render_toggle_pill(
                        "plag-toggle-canon",
                        self.canonicalize_identifiers,
                        IconName::Tag,
                        i18n.pick("抗重命名规范化 ($ID)", "Canonical ($ID)"),
                        cx.listener(|this, _, _, cx| {
                            this.canonicalize_identifiers = !this.canonicalize_identifiers;
                            cx.notify();
                        }),
                    ))
                    .child(self.render_toggle_pill(
                        "plag-toggle-ast",
                        self.enable_ast,
                        IconName::Braces,
                        i18n.pick("AST 结构分析", "AST Structure"),
                        cx.listener(|this, _, _, cx| {
                            this.enable_ast = !this.enable_ast;
                            cx.notify();
                        }),
                    ))
                    .child(self.render_toggle_pill(
                        "plag-toggle-comments",
                        self.ignore_comments,
                        if self.ignore_comments {
                            IconName::EyeOff
                        } else {
                            IconName::Eye
                        },
                        i18n.pick("忽略注释", "Ignore Comments"),
                        cx.listener(|this, _, _, cx| {
                            this.ignore_comments = !this.ignore_comments;
                            cx.notify();
                        }),
                    ))
                    .child(self.render_toggle_pill(
                        "plag-toggle-gitignore",
                        self.respect_gitignore,
                        IconName::FolderGit2,
                        i18n.pick("遵循 .gitignore", "Respect .gitignore"),
                        cx.listener(|this, _, _, cx| {
                            this.respect_gitignore = !this.respect_gitignore;
                            cx.notify();
                        }),
                    )),
            )
    }

    fn render_toggle_pill(
        &self,
        id: &'static str,
        active: bool,
        icon: IconName,
        label: &'static str,
        on_click: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
    ) -> impl IntoElement {
        let c = self.rt.colors;
        h_flex()
            .id(id)
            .h(px(BTN_CHIP_H))
            .px(px(9.))
            .gap(px(5.))
            .flex_shrink_0()
            .items_center()
            .rounded(px(5.))
            .cursor_pointer()
            .bg(if active { c.accent_subtle } else { c.surface_editor })
            .border_1()
            .border_color(if active { c.accent } else { c.border_default })
            .hover(move |s| s.border_color(c.accent))
            .on_click(on_click)
            .child(icon_14(icon, if active { c.accent } else { c.text_muted }))
            .child(
                div()
                    .text_xs()
                    .line_height(relative(1.))
                    .whitespace_nowrap()
                    .font_weight(if active {
                        FontWeight::MEDIUM
                    } else {
                        FontWeight::NORMAL
                    })
                    .text_color(if active { c.text_primary } else { c.text_secondary })
                    .child(label),
            )
    }

    fn browse_plagiarism_root(
        &mut self,
        target: PlagRootTarget,
        folder_mode: bool,
        window: &Window,
        cx: &mut Context<Self>,
    ) {
        let i18n = self.rt.i18n();
        if folder_mode {
            let title = match target {
                PlagRootTarget::Corpus => i18n.pick("选择目标语料库文件夹", "Select Target Corpus Folder"),
                PlagRootTarget::Left => i18n.pick("选择左侧项目文件夹", "Select Left Root Folder"),
                PlagRootTarget::Right => i18n.pick("选择右侧项目文件夹", "Select Right Root Folder"),
                PlagRootTarget::Peer => i18n.pick("选择语料库文件夹", "Select Peer Corpus Folder"),
            };
            pick_folder_async(title, window, cx, move |this, path, window, cx| {
                this.append_path_to_target(target, path, window, cx);
            });
        } else {
            let title = match target {
                PlagRootTarget::Corpus => i18n.pick(
                    "选择目标文件 / 归档 (ZIP/TAR/7z/RAR/OCI) / 文档",
                    "Select Target File / Archive (ZIP/TAR/7z/RAR/OCI) / Doc",
                ),
                PlagRootTarget::Left => i18n.pick(
                    "选择左侧文件 / 归档 (ZIP/TAR/7z/RAR/OCI) / 文档",
                    "Select Left File / Archive (ZIP/TAR/7z/RAR/OCI) / Doc",
                ),
                PlagRootTarget::Right => i18n.pick(
                    "选择右侧文件 / 归档 (ZIP/TAR/7z/RAR/OCI) / 文档",
                    "Select Right File / Archive (ZIP/TAR/7z/RAR/OCI) / Doc",
                ),
                PlagRootTarget::Peer => i18n.pick(
                    "选择语料库文件 / 归档 (ZIP/TAR/7z/RAR/OCI) / 文档",
                    "Select Corpus File / Archive (ZIP/TAR/7z/RAR/OCI) / Doc",
                ),
            };
            pick_file_async(
                title,
                PLAG_FILE_FILTERS,
                window,
                cx,
                move |this, path, window, cx| {
                    this.append_path_to_target(target, path, window, cx);
                },
            );
        }
    }

    fn append_path_to_target(
        &mut self,
        target: PlagRootTarget,
        path: PathBuf,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let input = match target {
            PlagRootTarget::Corpus => &self.corpus_roots_input,
            PlagRootTarget::Left => &self.left_roots_input,
            PlagRootTarget::Right => &self.right_roots_input,
            PlagRootTarget::Peer => &self.peer_roots_input,
        };
        let addition = path.to_string_lossy().into_owned();
        let existing = input.read(cx).value().trim().to_string();
        let updated = if existing.is_empty() {
            addition
        } else if existing
            .split(';')
            .any(|part| part.trim().eq_ignore_ascii_case(&addition))
        {
            existing
        } else {
            format!("{existing}; {addition}")
        };
        input.update(cx, |s, cx| s.set_value(updated, window, cx));
        cx.notify();
    }

    fn render_inputs_panel(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let c = self.rt.colors;
        let i18n = self.rt.i18n();

        match self.scan_mode {
            PlagiarismScanMode::SnippetVsCorpus => {
                let (_, lang_label) = SNIPPET_LANG_HINTS
                    .get(self.snippet_lang_ix)
                    .copied()
                    .unwrap_or(("auto", "Auto"));
                v_flex()
                    .w_full()
                    .bg(c.surface_panel)
                    // Target corpus roots row + language selector + collapse toggle
                    .child(
                        h_flex()
                            .h(px(40.))
                            .w_full()
                            .px(px(10.))
                            .gap(px(6.))
                            .items_center()
                            .child(icon_14(IconName::Search, c.accent))
                            .child(
                                div()
                                    .text_xs()
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(c.text_secondary)
                                    .flex_shrink_0()
                                    .child(i18n.pick("目标语料库 (; 分隔)", "Target Corpus (; sep)")),
                            )
                            .child(
                                div()
                                    .flex_1()
                                    .min_w(px(160.))
                                    .child(Input::new(&self.corpus_roots_input).small().cleanable(true)),
                            )
                            .child(
                                Button::new("plag-corpus-browse-dir")
                                    .ghost()
                                    .lc_icon()
                                    .icon(IconName::FolderOpen)
                                    .tooltip(i18n.t("file.browse_folder"))
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.browse_plagiarism_root(
                                            PlagRootTarget::Corpus,
                                            true,
                                            window,
                                            cx,
                                        );
                                    })),
                            )
                            .child(
                                Button::new("plag-corpus-browse-file")
                                    .ghost()
                                    .lc_icon()
                                    .icon(IconName::FileArchive)
                                    .tooltip(i18n.pick(
                                        "浏览文件 / 归档 (ZIP/TAR/7z/RAR/OCI) / 文档...",
                                        "Browse File / Archive (ZIP/TAR/7z/RAR/OCI) / Doc...",
                                    ))
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.browse_plagiarism_root(
                                            PlagRootTarget::Corpus,
                                            false,
                                            window,
                                            cx,
                                        );
                                    })),
                            )
                            .child(
                                Button::new("plag-snippet-lang")
                                    .ghost()
                                    .lc_toolbar()
                                    .icon(IconName::Code)
                                    .label(format!("{}: {lang_label}", i18n.pick("语言", "Lang")))
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.cycle_snippet_lang(cx);
                                    })),
                            )
                            .child(
                                Button::new("plag-toggle-snippet-box")
                                    .ghost()
                                    .lc_toolbar()
                                    .icon(if self.snippet_editor_expanded {
                                        IconName::ChevronUp
                                    } else {
                                        IconName::ChevronDown
                                    })
                                    .label(if self.snippet_editor_expanded {
                                        i18n.pick("收起片段", "Hide Snippet")
                                    } else {
                                        i18n.pick("展开片段", "Edit Snippet")
                                    })
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.snippet_editor_expanded =
                                            !this.snippet_editor_expanded;
                                        cx.notify();
                                    })),
                            ),
                    )
                    .when(self.snippet_editor_expanded, |el| {
                        el.child(hairline_h(&c)).child(
                            div()
                                .w_full()
                                .px(px(10.))
                                .py(px(6.))
                                .bg(c.surface_editor)
                                .child(
                                    Textarea::new(&self.snippet_editor)
                                        .h(px(112.))
                                        .bordered(true),
                                ),
                        )
                    })
                    .into_any_element()
            }
            PlagiarismScanMode::BatchDirectories => h_flex()
                .h(px(40.))
                .w_full()
                .bg(c.surface_panel)
                .items_center()
                .child(
                    h_flex()
                        .flex_1()
                        .px(px(10.))
                        .gap(px(5.))
                        .items_center()
                        .min_w(px(0.))
                        .child(status_dot(c.del_gutter))
                        .child(
                            div()
                                .text_xs()
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(c.text_secondary)
                                .flex_shrink_0()
                                .child(i18n.pick("左侧根路径", "Left Roots")),
                        )
                        .child(
                            div()
                                .flex_1()
                                .min_w(px(0.))
                                .child(Input::new(&self.left_roots_input).small().cleanable(true)),
                        )
                        .child(
                            Button::new("plag-left-browse-dir")
                                .ghost()
                                .lc_icon()
                                .icon(IconName::FolderOpen)
                                .tooltip(i18n.t("file.browse_folder"))
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.browse_plagiarism_root(
                                        PlagRootTarget::Left,
                                        true,
                                        window,
                                        cx,
                                    );
                                })),
                        )
                        .child(
                            Button::new("plag-left-browse-file")
                                .ghost()
                                .lc_icon()
                                .icon(IconName::FileArchive)
                                .tooltip(i18n.pick(
                                        "浏览文件 / 归档 (ZIP/TAR/7z/RAR/OCI) / 文档...",
                                        "Browse File / Archive (ZIP/TAR/7z/RAR/OCI) / Doc...",
                                    ))
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.browse_plagiarism_root(
                                        PlagRootTarget::Left,
                                        false,
                                        window,
                                        cx,
                                    );
                                })),
                        ),
                )
                .child(hairline_v(&c))
                .child(
                    h_flex()
                        .flex_1()
                        .px(px(10.))
                        .gap(px(5.))
                        .items_center()
                        .min_w(px(0.))
                        .child(status_dot(c.add_gutter))
                        .child(
                            div()
                                .text_xs()
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(c.text_secondary)
                                .flex_shrink_0()
                                .child(i18n.pick("右侧根路径", "Right Roots")),
                        )
                        .child(
                            div()
                                .flex_1()
                                .min_w(px(0.))
                                .child(Input::new(&self.right_roots_input).small().cleanable(true)),
                        )
                        .child(
                            Button::new("plag-right-browse-dir")
                                .ghost()
                                .lc_icon()
                                .icon(IconName::FolderOpen)
                                .tooltip(i18n.t("file.browse_folder"))
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.browse_plagiarism_root(
                                        PlagRootTarget::Right,
                                        true,
                                        window,
                                        cx,
                                    );
                                })),
                        )
                        .child(
                            Button::new("plag-right-browse-file")
                                .ghost()
                                .lc_icon()
                                .icon(IconName::FileArchive)
                                .tooltip(i18n.pick(
                                        "浏览文件 / 归档 (ZIP/TAR/7z/RAR/OCI) / 文档...",
                                        "Browse File / Archive (ZIP/TAR/7z/RAR/OCI) / Doc...",
                                    ))
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.browse_plagiarism_root(
                                        PlagRootTarget::Right,
                                        false,
                                        window,
                                        cx,
                                    );
                                })),
                        ),
                )
                .into_any_element(),
            PlagiarismScanMode::PeerMatrix => h_flex()
                .h(px(40.))
                .w_full()
                .px(px(10.))
                .gap(px(6.))
                .items_center()
                .bg(c.surface_panel)
                .child(icon_14(IconName::Grid2x2, c.accent))
                .child(
                    div()
                        .text_xs()
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(c.text_secondary)
                        .flex_shrink_0()
                        .child(i18n.pick(
                            "语料库目录 / 归档 (; 分隔)",
                            "Corpus Roots / Archives (; sep)",
                        )),
                )
                .child(
                    div()
                        .flex_1()
                        .min_w(px(0.))
                        .child(Input::new(&self.peer_roots_input).small().cleanable(true)),
                )
                .child(
                    Button::new("plag-peer-browse-dir")
                        .ghost()
                        .lc_icon()
                        .icon(IconName::FolderOpen)
                        .tooltip(i18n.t("file.browse_folder"))
                        .on_click(cx.listener(|this, _, window, cx| {
                            this.browse_plagiarism_root(PlagRootTarget::Peer, true, window, cx);
                        })),
                )
                .child(
                    Button::new("plag-peer-browse-file")
                        .ghost()
                        .lc_icon()
                        .icon(IconName::FileArchive)
                        .tooltip(i18n.pick(
                                        "浏览文件 / 归档 (ZIP/TAR/7z/RAR/OCI) / 文档...",
                                        "Browse File / Archive (ZIP/TAR/7z/RAR/OCI) / Doc...",
                                    ))
                        .on_click(cx.listener(|this, _, window, cx| {
                            this.browse_plagiarism_root(PlagRootTarget::Peer, false, window, cx);
                        })),
                )
                .into_any_element(),
        }
    }

    fn render_summary_strip(&self) -> impl IntoElement {
        let c = self.rt.colors;
        let i18n = self.rt.i18n();
        let is_zh = i18n.locale() == Locale::ZhCn;

        if self.is_scanning {
            return h_flex()
                .h(px(34.))
                .w_full()
                .flex_shrink_0()
                .px(px(12.))
                .gap(px(8.))
                .items_center()
                .bg(c.surface_statusbar)
                .child(status_dot(c.accent))
                .child(
                    div()
                        .text_xs()
                        .text_color(c.text_primary)
                        .child(i18n.pick(
                            "正在执行并行取证扫描（SHA-256 / BLAKE3 / Winnowing / Tree-sitter AST）…",
                            "Running parallel forensic scan (SHA-256 / BLAKE3 / Winnowing / Tree-sitter AST)...",
                        )),
                )
                .into_any_element();
        }

        if let Some(err) = &self.last_error {
            return h_flex()
                .h(px(34.))
                .w_full()
                .flex_shrink_0()
                .px(px(12.))
                .gap(px(8.))
                .items_center()
                .bg(c.del_bg)
                .child(icon_14(IconName::TriangleAlert, c.danger))
                .child(
                    div()
                        .text_xs()
                        .text_color(c.del_fg)
                        .truncate()
                        .child(err.clone()),
                )
                .into_any_element();
        }

        let Some(rep) = &self.last_report else {
            return h_flex()
                .h(px(34.))
                .w_full()
                .flex_shrink_0()
                .px(px(12.))
                .gap(px(8.))
                .items_center()
                .bg(c.surface_statusbar)
                .child(icon_14(IconName::ShieldCheck, c.text_muted))
                .child(
                    div()
                        .text_xs()
                        .text_color(c.text_muted)
                        .child(i18n.pick(
                            "点击「开始取证扫描」或「加载示例」以生成链式证据报告",
                            "Click Run Scan or Demo to generate a chain-of-custody report",
                        )),
                )
                .into_any_element();
        };

        // Pick active digest badge from selected match or first evidence artifact.
        let active_digest: Option<&EvidenceDigest> = self
            .selected_match()
            .map(|m| &m.left_digest)
            .or_else(|| rep.evidence_manifest.first().map(|e| &e.digest));

        let files_value = if is_zh {
            format!("左 {} / 右 {}", rep.left_file_count, rep.right_file_count)
        } else {
            format!("L {} / R {}", rep.left_file_count, rep.right_file_count)
        };

        h_flex()
            .h(px(34.))
            .w_full()
            .flex_shrink_0()
            .px(px(10.))
            .gap(px(10.))
            .items_center()
            .justify_between()
            .bg(c.surface_statusbar)
            // Left: scan counts & risk badges
            .child(
                h_flex()
                    .gap(px(8.))
                    .items_center()
                    .overflow_hidden()
                    .when(self.is_demo_result, |el| {
                        el.child(
                            div()
                                .h(px(20.))
                                .px(px(6.))
                                .flex()
                                .items_center()
                                .flex_shrink_0()
                                .rounded(px(4.))
                                .bg(c.accent_subtle)
                                .border_1()
                                .border_color(c.accent)
                                .text_size(px(10.5))
                                .line_height(relative(1.))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(c.accent)
                                .child(i18n.pick("示例数据", "DEMO")),
                        )
                    })
                    .child(metric_chip(
                        i18n.pick("扫描文件", "Files"),
                        files_value,
                        c.text_primary,
                        &c,
                    ))
                    .child(metric_chip(
                        i18n.pick("候选对", "Candidates"),
                        rep.candidate_pairs_evaluated.to_string(),
                        c.text_primary,
                        &c,
                    ))
                    .child(metric_chip(
                        i18n.pick("耗时", "Time"),
                        format!("{} ms", rep.elapsed_ms),
                        c.text_secondary,
                        &c,
                    ))
                    .child(div().h(px(14.)).w(px(1.)).bg(c.border_default))
                    .child(risk_count_pill(
                        i18n.pick("极高", "Crit"),
                        rep.summary.critical,
                        c.danger,
                        c.del_bg,
                    ))
                    .child(risk_count_pill(
                        i18n.pick("高危", "High"),
                        rep.summary.high,
                        c.warning,
                        c.mod_bg,
                    ))
                    .child(risk_count_pill(
                        i18n.pick("中度", "Mod"),
                        rep.summary.moderate,
                        c.info,
                        c.move_bg,
                    )),
            )
            // Right: Cryptographic evidence integrity badge (SHA-256 & BLAKE3)
            .child(
                h_flex()
                    .gap(px(5.))
                    .items_center()
                    .flex_shrink_0()
                    .child(icon_12(IconName::ShieldCheck, c.success))
                    .when_some(active_digest, |el, d| {
                        el.child(
                            div()
                                .font_family("Cascadia Code")
                                .text_size(px(11.))
                                .text_color(c.text_secondary)
                                .child(format!(
                                    "SHA256:{}  B3:{}",
                                    short_hash(&d.sha256, 12),
                                    short_hash(&d.blake3, 12)
                                )),
                        )
                    }),
            )
            .into_any_element()
    }

    fn render_matches_list(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let c = self.rt.colors;
        let i18n = self.rt.i18n();
        let match_count = self.last_report.as_ref().map_or(0, |r| r.matches.len());

        v_flex()
            .w(px(420.))
            .flex_shrink_0()
            .h_full()
            .bg(c.surface_sidebar)
            .overflow_hidden()
            // Header
            .child(
                h_flex()
                    .h(px(32.))
                    .w_full()
                    .px(px(10.))
                    .items_center()
                    .justify_between()
                    .bg(c.surface_toolbar)
                    .child(
                        h_flex()
                            .gap(px(6.))
                            .items_center()
                            .child(icon_14(IconName::Layers, c.accent))
                            .child(
                                div()
                                    .text_xs()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(c.text_primary)
                                    .child(i18n.pick("可疑相似对排行", "Ranked Suspicious Pairs")),
                            ),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(c.text_muted)
                            .child(format!("{match_count}")),
                    ),
            )
            .child(hairline_h(&c))
            .child(if match_count == 0 {
                v_flex()
                    .flex_1()
                    .items_center()
                    .justify_center()
                    .p(px(20.))
                    .gap(px(8.))
                    .child(icon_16(IconName::CheckCheck, c.success))
                    .child(
                        div()
                            .text_sm()
                            .text_color(c.text_secondary)
                            .child(if self.last_report.is_some() {
                                i18n.pick(
                                    "当前阈值下未检出超过风险线的相似代码对",
                                    "No suspicious pairs exceeded the configured threshold",
                                )
                            } else {
                                i18n.pick("等待运行取证扫描", "Waiting for scan results")
                            }),
                    )
                    .into_any_element()
            } else {
                let cursor_ratio = self.selected_match_ix.and_then(|ix| {
                    (match_count > 0)
                        .then(|| ((ix as f32 + 0.5) / match_count as f32).clamp(0.0, 1.0))
                });
                h_flex()
                    .flex_1()
                    .min_h_0()
                    .w_full()
                    .overflow_hidden()
                    .child(
                        div().flex_1().min_w_0().h_full().overflow_hidden().child(
                            uniform_list(
                                "plagiarism-matches-list",
                                match_count,
                                cx.processor(|this, range: std::ops::Range<usize>, _window, cx| {
                                    let c = this.rt.colors;
                                    let i18n = this.rt.i18n();
                                    let Some(report) = &this.last_report else {
                                        return Vec::new();
                                    };
                                    let mut items = Vec::with_capacity(range.len());

                                    for idx in range {
                                        let Some(pair) = report.matches.get(idx) else {
                                            continue;
                                        };
                                        let selected = this.selected_match_ix == Some(idx);
                                        let (risk_lbl, risk_fg, risk_bg) =
                                            risk_style(pair.risk, i18n, &c);
                                        let can_open_diff =
                                            extract_local_path_for_diff(&pair.left_origin).is_some()
                                                && extract_local_path_for_diff(&pair.right_origin)
                                                    .is_some();
                                        let pair_for_diff = pair.clone();

                                        let row_bg = if selected {
                                            c.accent_subtle
                                        } else if idx % 2 == 1 {
                                            c.surface_panel
                                        } else {
                                            c.surface_sidebar
                                        };

                                        let item = v_flex()
                                            .id(("plag-match-row", idx))
                                            .h(px(MATCH_ROW_HEIGHT_PX))
                                            .w_full()
                                            .px(px(10.))
                                            .py(px(7.))
                                            .gap(px(4.))
                                            .justify_center()
                                            .bg(row_bg)
                                            .border_b_1()
                                            .border_color(c.border_subtle)
                                            .cursor_pointer()
                                            .hover(move |s| {
                                                if selected {
                                                    s
                                                } else {
                                                    s.bg(c.surface_hover)
                                                }
                                            })
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                this.select_match(idx, cx);
                                            }))
                                // Row 1: Rank + Risk badge + Overall % + Text Compare button
                                .child(
                                    h_flex()
                                        .w_full()
                                        .items_center()
                                        .justify_between()
                                        .gap(px(6.))
                                        .child(
                                            h_flex()
                                                .gap(px(6.))
                                                .items_center()
                                                .child(
                                                    div()
                                                        .text_size(px(11.))
                                                        .text_color(c.text_muted)
                                                        .child(format!("#{}", idx + 1)),
                                                )
                                                .child(
                                                    h_flex()
                                                        .h(px(20.))
                                                        .px(px(6.))
                                                        .gap(px(4.))
                                                        .items_center()
                                                        .flex_shrink_0()
                                                        .rounded(px(4.))
                                                        .bg(risk_bg)
                                                        .border_1()
                                                        .border_color(risk_fg.opacity(0.45))
                                                        .child(status_dot(risk_fg))
                                                        .child(
                                                            div()
                                                                .text_size(px(11.))
                                                                .line_height(relative(1.))
                                                                .font_weight(FontWeight::MEDIUM)
                                                                .text_color(risk_fg)
                                                                .whitespace_nowrap()
                                                                .child(risk_lbl),
                                                        ),
                                                )
                                                .child(
                                                    div()
                                                        .text_xs()
                                                        .font_weight(FontWeight::SEMIBOLD)
                                                        .text_color(c.text_primary)
                                                        .child(format!(
                                                            "{:.1}%",
                                                            pair.breakdown.overall * 100.0
                                                        )),
                                                ),
                                        )
                                        .child(
                                            Button::new(("plag-open-diff", idx))
                                                .ghost()
                                                .lc_chip()
                                                .icon(IconName::FileDiff)
                                                .label(i18n.pick("文本对比", "Text Diff"))
                                                .disabled(!can_open_diff)
                                                .on_click(cx.listener(move |this, _, _, cx| {
                                                    this.open_text_compare(&pair_for_diff, cx);
                                                })),
                                        ),
                                )
                                // Row 2: Side-explicit Left ↔ Right file IDs
                                .child(
                                    h_flex()
                                        .w_full()
                                        .gap(px(5.))
                                        .items_center()
                                        .overflow_hidden()
                                        .child(
                                            div()
                                                .font_family("Cascadia Code")
                                                .text_size(px(11.5))
                                                .text_color(c.text_primary)
                                                .truncate()
                                                .child(format!(
                                                    "L: {} ↔ R: {}",
                                                    pair.left_id, pair.right_id
                                                )),
                                        ),
                                )
                                // Row 3: Multi-signal scores + matched tokens/lines
                                .child(
                                    h_flex()
                                        .w_full()
                                        .gap(px(8.))
                                        .items_center()
                                        .text_size(px(10.5))
                                        .text_color(c.text_secondary)
                                        .child(format!(
                                            "Winnow {:.0}%",
                                            pair.breakdown.token_winnow * 100.0
                                        ))
                                        .child(format!(
                                            "AST {:.0}%",
                                            pair.breakdown.ast_structural * 100.0
                                        ))
                                        .child(format!(
                                            "L→R {:.0}%",
                                            pair.breakdown.containment_left_in_right * 100.0
                                        ))
                                        .child(format!(
                                            "{} tok · {} ln",
                                            pair.breakdown.matched_tokens,
                                            pair.breakdown.matched_lines
                                        )),
                                );

                            items.push(item);
                        }

                        items
                    }),
                )
                .track_scroll(&self.matches_scroll)
                .size_full(),
                        ),
                    )
                    .child(render_diff_scrollbar(
                        "plagiarism-matches-scrollbar",
                        &self.matches_scroll,
                        &self.matches_scrollbar_state,
                        match_count,
                        MATCH_ROW_HEIGHT_PX,
                        self.cached_matches_segments.clone(),
                        cursor_ratio,
                        &c,
                        cx,
                    ))
                    .into_any_element()
            })
    }

    fn render_passage_inspector(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let c = self.rt.colors;
        let i18n = self.rt.i18n();

        let Some(pair) = self.selected_match() else {
            return v_flex()
                .flex_1()
                .min_w(px(0.))
                .h_full()
                .items_center()
                .justify_center()
                .bg(c.surface_editor)
                .gap(px(8.))
                .p(px(24.))
                .child(icon_16(IconName::ShieldCheck, c.text_muted))
                .child(
                    div()
                        .text_sm()
                        .text_color(c.text_secondary)
                        .child(i18n.pick(
                            "在左侧选择任意可疑相似对以检查 SHA-256/BLAKE3 证据与并排代码片段",
                            "Select a suspicious pair on the left to inspect SHA-256/BLAKE3 evidence and side-by-side passages",
                        )),
                )
                .into_any_element();
        };

        let (risk_lbl, risk_fg, risk_bg) = risk_style(pair.risk, i18n, &c);
        let can_open_diff = extract_local_path_for_diff(&pair.left_origin).is_some()
            && extract_local_path_for_diff(&pair.right_origin).is_some();
        let pair_for_diff = pair.clone();

        v_flex()
            .flex_1()
            .min_w(px(0.))
            .h_full()
            .bg(c.surface_editor)
            .overflow_hidden()
            // Pair header & forensic breakdown card
            .child(
                v_flex()
                    .w_full()
                    .px(px(14.))
                    .py(px(10.))
                    .gap(px(8.))
                    .bg(c.surface_panel)
                    // Title row
                    .child(
                        h_flex()
                            .w_full()
                            .items_center()
                            .justify_between()
                            .gap(px(8.))
                            .child(
                                h_flex()
                                    .gap(px(8.))
                                    .items_center()
                                    .min_w(px(0.))
                                    .overflow_hidden()
                                    .child(
                                        h_flex()
                                            .h(px(24.))
                                            .px(px(8.))
                                            .gap(px(5.))
                                            .items_center()
                                            .flex_shrink_0()
                                            .rounded(px(5.))
                                            .bg(risk_bg)
                                            .border_1()
                                            .border_color(risk_fg.opacity(0.45))
                                            .child(status_dot(risk_fg))
                                            .child(
                                                div()
                                                    .text_xs()
                                                    .line_height(relative(1.))
                                                    .font_weight(FontWeight::SEMIBOLD)
                                                    .text_color(risk_fg)
                                                    .whitespace_nowrap()
                                                    .child(format!(
                                                        "{risk_lbl} {:.1}%",
                                                        pair.breakdown.overall * 100.0
                                                    )),
                                            ),
                                    )
                                    .child(
                                        div()
                                            .font_family("Cascadia Code")
                                            .text_xs()
                                            .font_weight(FontWeight::MEDIUM)
                                            .text_color(c.text_primary)
                                            .truncate()
                                            .child(format!(
                                                "L: {} ↔ R: {}",
                                                pair.left_id, pair.right_id
                                            )),
                                    ),
                            )
                            .child(
                                h_flex()
                                    .gap(px(6.))
                                    .items_center()
                                    .flex_shrink_0()
                                    .child(
                                        div()
                                            .h(px(22.))
                                            .px(px(7.))
                                            .flex()
                                            .items_center()
                                            .rounded(px(4.))
                                            .bg(c.surface_editor)
                                            .border_1()
                                            .border_color(c.border_default)
                                            .text_size(px(11.))
                                            .line_height(relative(1.))
                                            .text_color(c.text_secondary)
                                            .child(if pair.used_tree_sitter_ast {
                                                "Tree-sitter AST"
                                            } else {
                                                "Structural Token AST"
                                            }),
                                    )
                                    .when(can_open_diff, |el| {
                                        el.child(
                                            Button::new("plag-inspector-open-diff")
                                                .secondary()
                                                .lc_toolbar()
                                                .icon(IconName::FileDiff)
                                                .label(i18n.pick("打开文本对比", "Open Text Diff"))
                                                .on_click(cx.listener(move |this, _, _, cx| {
                                                    this.open_text_compare(&pair_for_diff, cx);
                                                })),
                                        )
                                    }),
                            ),
                    )
                    // Similarity breakdown bars
                    .child(
                        h_flex()
                            .w_full()
                            .gap(px(10.))
                            .child(score_meter(
                                i18n.pick("综合相似度", "Overall"),
                                pair.breakdown.overall,
                                risk_fg,
                                &c,
                            ))
                            .child(score_meter(
                                "Winnow",
                                pair.breakdown.token_winnow,
                                c.accent,
                                &c,
                            ))
                            .child(score_meter(
                                "AST",
                                pair.breakdown.ast_structural,
                                c.ast_symbol,
                                &c,
                            ))
                            .child(score_meter(
                                i18n.pick("行相似", "Lines"),
                                pair.breakdown.line_similarity,
                                c.info,
                                &c,
                            ))
                            .child(score_meter(
                                i18n.pick("L→R 包含", "L in R"),
                                pair.breakdown.containment_left_in_right,
                                c.warning,
                                &c,
                            ))
                            .child(score_meter(
                                i18n.pick("R→L 包含", "R in L"),
                                pair.breakdown.containment_right_in_left,
                                c.success,
                                &c,
                            )),
                    )
                    // Cryptographic chain-of-custody digests for both artifacts
                    .child(
                        h_flex()
                            .w_full()
                            .gap(px(12.))
                            .child(digest_box(
                                i18n.pick("左侧证据摘要", "Left Evidence Digest"),
                                &pair.left_id,
                                pair.left_language.display_name(),
                                &pair.left_digest,
                                c.del_gutter,
                                &c,
                            ))
                            .child(digest_box(
                                i18n.pick("右侧证据摘要", "Right Evidence Digest"),
                                &pair.right_id,
                                pair.right_language.display_name(),
                                &pair.right_digest,
                                c.add_gutter,
                                &c,
                            )),
                    ),
            )
            .child(hairline_h(&c))
            // Matched passages header
            .child(
                h_flex()
                    .h(px(32.))
                    .w_full()
                    .px(px(14.))
                    .items_center()
                    .justify_between()
                    .bg(c.surface_toolbar)
                    .child(
                        h_flex()
                            .gap(px(6.))
                            .items_center()
                            .child(icon_14(IconName::Columns2, c.accent))
                            .child(
                                div()
                                    .text_xs()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(c.text_primary)
                                    .child(format!(
                                        "{} ({})",
                                        i18n.t("plagiarism.matched_passages"),
                                        pair.passages.len()
                                    )),
                            ),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(c.text_muted)
                            .child(format!(
                                "{} {} · {} {}",
                                pair.breakdown.matched_tokens,
                                i18n.pick("匹配 Token", "matched tokens"),
                                pair.breakdown.matched_lines,
                                i18n.pick("匹配行", "matched lines")
                            )),
                    ),
            )
            .child(hairline_h(&c))
            // Scrollable side-by-side syntax-highlighted matched passages
            .child(
                div()
                    .id("plagiarism-passages-scroll")
                    .flex_1()
                    .min_h(px(0.))
                    .w_full()
                    .overflow_y_scroll()
                    .p(px(12.))
                    .child(if pair.passages.is_empty() {
                        div()
                            .p(px(16.))
                            .rounded(px(6.))
                            .bg(c.surface_panel)
                            .border_1()
                            .border_color(c.border_default)
                            .text_xs()
                            .text_color(c.text_secondary)
                            .child(i18n.pick(
                                "全局指纹/AST 分数超过阈值，但未构成达到最小 Token 长度的连续片段。",
                                "Aggregate fingerprint/AST similarity exceeded threshold without a contiguous passage meeting minimum token length.",
                            ))
                            .into_any_element()
                    } else {
                        let omitted_passages =
                            pair.passages.len().saturating_sub(MAX_RENDERED_PASSAGES);
                        v_flex()
                            .w_full()
                            .gap(px(12.))
                            .children(
                                pair.passages
                                    .iter()
                                    .take(MAX_RENDERED_PASSAGES)
                                    .enumerate()
                                    .map(|(p_ix, passage)| {
                                        let cached = self.cached_passage_syntax.get(p_ix);
                                        self.render_passage_card(p_ix, pair, passage, cached)
                                    }),
                            )
                            .when(omitted_passages > 0, |el| {
                                el.child(
                                    div()
                                        .px(px(12.))
                                        .py(px(8.))
                                        .rounded(px(6.))
                                        .bg(c.surface_panel)
                                        .border_1()
                                        .border_color(c.border_default)
                                        .text_xs()
                                        .text_color(c.text_muted)
                                        .child(if i18n.locale() == Locale::ZhCn {
                                            format!(
                                                "已显示前 {MAX_RENDERED_PASSAGES} 段匹配代码（其余 {omitted_passages} 段已省略以保持流畅，可导出报告或打开文本对比查看全部）"
                                            )
                                        } else {
                                            format!(
                                                "Showing first {MAX_RENDERED_PASSAGES} matched passages ({omitted_passages} more omitted for smooth rendering — export report or open Text Diff to inspect all)"
                                            )
                                        }),
                                )
                            })
                            .into_any_element()
                    }),
            )
            .into_any_element()
    }

    fn render_passage_card(
        &self,
        index: usize,
        pair: &PairSimilarityMatch,
        passage: &MatchedPassage,
        cached: Option<&CachedPassageSyntax>,
    ) -> impl IntoElement {
        let c = self.rt.colors;
        let i18n = self.rt.i18n();
        let (kind_lbl, kind_fg, kind_bg) = match_kind_style(passage.match_kind, i18n, &c);
        let code_font_size = px(self.rt.font_size.clamp(11.0, 14.0));

        let fallback_left: Vec<String>;
        let fallback_right: Vec<String>;
        let empty_spans: &[Vec<SyntaxSpan>] = &[];
        let (left_lines, right_lines, left_total, right_total, left_spans, right_spans) =
            if let Some(cache) = cached {
                (
                    cache.left_lines.as_slice(),
                    cache.right_lines.as_slice(),
                    cache.left_total_lines,
                    cache.right_total_lines,
                    cache.left_spans.as_slice(),
                    cache.right_spans.as_slice(),
                )
            } else {
                let l_total = passage.left_excerpt.lines().count();
                let r_total = passage.right_excerpt.lines().count();
                fallback_left = passage
                    .left_excerpt
                    .lines()
                    .take(MAX_RENDERED_PASSAGE_LINES)
                    .map(ToString::to_string)
                    .collect();
                fallback_right = passage
                    .right_excerpt
                    .lines()
                    .take(MAX_RENDERED_PASSAGE_LINES)
                    .map(ToString::to_string)
                    .collect();
                (
                    fallback_left.as_slice(),
                    fallback_right.as_slice(),
                    l_total,
                    r_total,
                    empty_spans,
                    empty_spans,
                )
            };

        v_flex()
            .w_full()
            .rounded(px(6.))
            .bg(c.surface_panel)
            .border_1()
            .border_color(c.border_default)
            .overflow_hidden()
            // Passage header
            .child(
                h_flex()
                    .h(px(34.))
                    .w_full()
                    .px(px(10.))
                    .items_center()
                    .justify_between()
                    .bg(c.surface_toolbar)
                    .child(
                        h_flex()
                            .gap(px(8.))
                            .items_center()
                            .child(
                                div()
                                    .text_xs()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(c.text_primary)
                                    .child(format!(
                                        "{} #{}",
                                        i18n.pick("匹配片段", "Passage"),
                                        index + 1
                                    )),
                            )
                            .child(
                                h_flex()
                                    .h(px(20.))
                                    .px(px(6.))
                                    .gap(px(4.))
                                    .items_center()
                                    .flex_shrink_0()
                                    .rounded(px(4.))
                                    .bg(kind_bg)
                                    .border_1()
                                    .border_color(kind_fg.opacity(0.45))
                                    .child(status_dot(kind_fg))
                                    .child(
                                        div()
                                            .text_size(px(11.))
                                            .line_height(relative(1.))
                                            .font_weight(FontWeight::MEDIUM)
                                            .text_color(kind_fg)
                                            .whitespace_nowrap()
                                            .child(kind_lbl),
                                    ),
                            )
                            .child(
                                div()
                                    .font_family("Cascadia Code")
                                    .text_size(px(11.5))
                                    .text_color(c.text_secondary)
                                    .child(format!(
                                        "L{}-{} ↔ R{}-{}",
                                        passage.left_start_line,
                                        passage.left_end_line,
                                        passage.right_start_line,
                                        passage.right_end_line
                                    )),
                            ),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(c.text_secondary)
                            .child(format!(
                                "{:.1}% · {} tokens",
                                passage.similarity * 100.0,
                                passage.matched_tokens
                            )),
                    ),
            )
            .child(hairline_h(&c))
            // Side-by-side syntax-highlighted code panes
            .child(
                h_flex()
                    .w_full()
                    .items_start()
                    .bg(c.surface_editor)
                    .child(render_code_excerpt_pane(
                        "L",
                        c.del_gutter,
                        &pair.left_id,
                        passage.left_start_line,
                        passage.left_end_line,
                        left_lines,
                        left_total,
                        left_spans,
                        code_font_size,
                        i18n,
                        &c,
                    ))
                    .child(hairline_v(&c))
                    .child(render_code_excerpt_pane(
                        "R",
                        c.add_gutter,
                        &pair.right_id,
                        passage.right_start_line,
                        passage.right_end_line,
                        right_lines,
                        right_total,
                        right_spans,
                        code_font_size,
                        i18n,
                        &c,
                    )),
            )
    }
}

impl Render for PlagiarismView {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let c = self.rt.colors;

        v_flex()
            .size_full()
            .bg(c.surface_editor)
            .overflow_hidden()
            .child(self.render_primary_toolbar(cx))
            .child(hairline_h(&c))
            .child(self.render_params_strip(cx))
            .child(hairline_h(&c))
            .child(self.render_inputs_panel(cx))
            .child(hairline_h(&c))
            .child(self.render_summary_strip())
            .child(hairline_h(&c))
            .child(
                h_flex()
                    .flex_1()
                    .min_h(px(0.))
                    .w_full()
                    .overflow_hidden()
                    .child(self.render_matches_list(cx))
                    .child(hairline_v(&c))
                    .child(self.render_passage_inspector(cx)),
            )
    }
}

// =============================================================================
// Compact UI Presentation Helpers
// =============================================================================

#[allow(clippy::too_many_arguments)]
fn render_code_excerpt_pane(
    side_prefix: &'static str,
    dot_color: Hsla,
    label: &str,
    start_line: usize,
    end_line: usize,
    lines: &[String],
    total_lines: usize,
    syntax_spans: &[Vec<SyntaxSpan>],
    font_size: Pixels,
    i18n: I18n,
    c: &DiffThemeColors,
) -> impl IntoElement {
    let empty_spans: &[SyntaxSpan] = &[];
    let omitted_lines = total_lines.saturating_sub(lines.len());
    v_flex()
        .flex_1()
        .min_w(px(0.))
        .bg(c.surface_editor)
        .overflow_hidden()
        .child(
            h_flex()
                .h(px(26.))
                .w_full()
                .px(px(8.))
                .gap(px(6.))
                .items_center()
                .justify_between()
                .bg(c.surface_gutter)
                .border_b_1()
                .border_color(c.border_subtle)
                .child(
                    h_flex()
                        .gap(px(5.))
                        .items_center()
                        .min_w(px(0.))
                        .overflow_hidden()
                        .child(status_dot(dot_color))
                        .child(
                            div()
                                .font_family("Cascadia Code")
                                .text_size(px(11.))
                                .text_color(c.text_secondary)
                                .truncate()
                                .child(format!("{side_prefix}: {label}")),
                        ),
                )
                .child(
                    div()
                        .font_family("Cascadia Code")
                        .text_size(px(10.5))
                        .text_color(c.text_muted)
                        .flex_shrink_0()
                        .child(format!("{side_prefix}{start_line}..={end_line}")),
                ),
        )
        .child(
            v_flex()
                .w_full()
                .py(px(4.))
                .children(lines.iter().enumerate().map(|(offset, line_text)| {
                    let line_no = start_line + offset;
                    let spans = syntax_spans.get(offset).map(Vec::as_slice).unwrap_or(empty_spans);
                    let styled = build_styled_code_line(
                        line_text,
                        spans,
                        &[],
                        c.text_primary,
                        &c.syntax,
                    );
                    h_flex()
                        .w_full()
                        .min_h(px(18.))
                        .items_start()
                        .child(
                            div()
                                .w(px(40.))
                                .flex_shrink_0()
                                .pr(px(8.))
                                .text_right()
                                .font_family("Cascadia Code")
                                .text_size(px(10.5))
                                .text_color(c.text_muted)
                                .child(line_no.to_string()),
                        )
                        .child(
                            div()
                                .flex_1()
                                .min_w(px(0.))
                                .pr(px(8.))
                                .font_family("Cascadia Code")
                                .text_size(font_size)
                                .text_color(c.text_primary)
                                .overflow_hidden()
                                .child(styled),
                        )
                }))
                .when(omitted_lines > 0, |el| {
                    el.child(
                        div()
                            .w_full()
                            .px(px(10.))
                            .py(px(4.))
                            .text_size(px(11.))
                            .text_color(c.text_muted)
                            .child(if i18n.locale() == Locale::ZhCn {
                                format!("… 已省略其余 {omitted_lines} 行（点击「打开文本对比」查看完整内容）")
                            } else {
                                format!("… +{omitted_lines} more lines omitted (click 'Open Text Diff' to inspect full file)")
                            }),
                    )
                }),
        )
}

fn metric_chip(
    label: &str,
    value: String,
    value_color: Hsla,
    c: &DiffThemeColors,
) -> impl IntoElement {
    h_flex()
        .gap(px(4.))
        .items_center()
        .flex_shrink_0()
        .child(
            div()
                .text_xs()
                .text_color(c.text_muted)
                .child(format!("{label}:")),
        )
        .child(
            div()
                .text_xs()
                .font_weight(FontWeight::MEDIUM)
                .text_color(value_color)
                .child(value),
        )
}

fn risk_count_pill(label: &str, count: usize, fg: Hsla, bg: Hsla) -> impl IntoElement {
    h_flex()
        .h(px(22.))
        .px(px(7.))
        .gap(px(5.))
        .items_center()
        .rounded(px(4.))
        .bg(bg)
        .border_1()
        .border_color(fg.opacity(0.45))
        .flex_shrink_0()
        .child(status_dot(fg))
        .child(
            div()
                .text_size(px(11.))
                .line_height(relative(1.))
                .text_color(fg)
                .child(label.to_string()),
        )
        .child(
            div()
                .text_size(px(11.))
                .line_height(relative(1.))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(fg)
                .child(count.to_string()),
        )
}

fn score_meter(label: &str, value: f64, bar_color: Hsla, c: &DiffThemeColors) -> impl IntoElement {
    let pct = (value.clamp(0.0, 1.0) * 100.0).round();
    let fraction = value.clamp(0.0, 1.0) as f32;
    v_flex()
        .flex_1()
        .min_w(px(68.))
        .gap(px(3.))
        .child(
            h_flex()
                .w_full()
                .justify_between()
                .items_center()
                .child(
                    div()
                        .text_size(px(10.5))
                        .text_color(c.text_muted)
                        .child(label.to_string()),
                )
                .child(
                    div()
                        .text_size(px(10.5))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(c.text_primary)
                        .child(format!("{pct:.0}%")),
                ),
        )
        .child(
            div()
                .h(px(4.))
                .w_full()
                .rounded(px(2.))
                .bg(c.surface_editor)
                .overflow_hidden()
                .child(
                    div()
                        .h_full()
                        .w(relative(fraction))
                        .bg(bar_color),
                ),
        )
}

fn digest_box(
    heading: &str,
    artifact_id: &str,
    lang: &str,
    digest: &EvidenceDigest,
    dot_color: Hsla,
    c: &DiffThemeColors,
) -> impl IntoElement {
    v_flex()
        .flex_1()
        .min_w(px(0.))
        .p(px(8.))
        .gap(px(3.))
        .rounded(px(4.))
        .bg(c.surface_editor)
        .border_1()
        .border_color(c.border_subtle)
        .child(
            h_flex()
                .w_full()
                .items_center()
                .justify_between()
                .gap(px(6.))
                .child(
                    h_flex()
                        .gap(px(5.))
                        .items_center()
                        .min_w(px(0.))
                        .overflow_hidden()
                        .child(status_dot(dot_color))
                        .child(
                            div()
                                .text_size(px(11.))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(c.text_secondary)
                                .truncate()
                                .child(format!("{heading} · {artifact_id}")),
                        ),
                )
                .child(
                    div()
                        .text_size(px(10.5))
                        .text_color(c.text_muted)
                        .flex_shrink_0()
                        .child(format!(
                            "{lang} · {} B · {} ln",
                            digest.byte_len, digest.line_count
                        )),
                ),
        )
        .child(
            div()
                .font_family("Cascadia Code")
                .text_size(px(10.5))
                .text_color(c.text_muted)
                .truncate()
                .child(format!("SHA-256: {}", digest.sha256)),
        )
        .child(
            div()
                .font_family("Cascadia Code")
                .text_size(px(10.5))
                .text_color(c.text_muted)
                .truncate()
                .child(format!("BLAKE3:  {}", digest.blake3)),
        )
}

fn risk_style(risk: PlagiarismRisk, i18n: I18n, c: &DiffThemeColors) -> (&'static str, Hsla, Hsla) {
    match risk {
        PlagiarismRisk::Critical => (i18n.pick("极高", "Critical"), c.danger, c.del_bg),
        PlagiarismRisk::High => (i18n.pick("高危", "High"), c.warning, c.mod_bg),
        PlagiarismRisk::Moderate => (i18n.pick("中度", "Moderate"), c.info, c.move_bg),
        PlagiarismRisk::Low => (i18n.pick("低", "Low"), c.success, c.add_bg),
    }
}

fn match_kind_style(kind: MatchKind, i18n: I18n, c: &DiffThemeColors) -> (&'static str, Hsla, Hsla) {
    match kind {
        MatchKind::Exact => (
            i18n.pick("精确复制 (L=R)", "Exact Copy (L=R)"),
            c.danger,
            c.del_bg,
        ),
        MatchKind::RenamedIdentifiers => (
            i18n.pick("重命名抄袭 (L≠R)", "Renamed Identifiers"),
            c.warning,
            c.mod_bg,
        ),
        MatchKind::StructuralAst => (
            i18n.pick("AST 结构相似", "Structural AST"),
            c.ast_symbol,
            c.move_bg,
        ),
    }
}

fn mode_badge(mode: PlagiarismScanMode, i18n: I18n) -> String {
    match mode {
        PlagiarismScanMode::SnippetVsCorpus => i18n.pick("片段查重", "Snippet").to_string(),
        PlagiarismScanMode::BatchDirectories => i18n.pick("批量 N×M", "Batch N×M").to_string(),
        PlagiarismScanMode::PeerMatrix => i18n.pick("两两 N×N", "Peer N×N").to_string(),
    }
}

fn short_hash(hex: &str, chars: usize) -> &str {
    hex.get(..chars).unwrap_or(hex)
}

// =============================================================================
// Parsing, Syntax Highlight Caching & AI Context Builders
// =============================================================================

fn vfs_uri_to_input_string(uri: &VfsUri) -> String {
    uri.local_path()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|| uri.to_string())
}

fn snippet_display_name(lang_hint: Option<&str>) -> String {
    match lang_hint {
        Some("rust") => "snippet.rs".into(),
        Some("python") => "snippet.py".into(),
        Some("typescript") => "snippet.ts".into(),
        Some("javascript") => "snippet.js".into(),
        Some("java") => "snippet.java".into(),
        Some("go") => "snippet.go".into(),
        Some("c") => "snippet.c".into(),
        Some("smali") => "snippet.smali".into(),
        _ => "suspect_snippet".into(),
    }
}

/// Parse semicolon-separated directory, file, or `.zip` paths (or `file://` URIs) into [`CodeSource`]s.
fn parse_code_sources(raw: &str, locale: Locale) -> Result<Vec<CodeSource>, String> {
    let mut sources = Vec::new();
    for segment in raw.split([';', '\n']) {
        let trimmed = segment.trim().trim_matches('"').trim_matches('\'');
        if trimmed.is_empty() {
            continue;
        }
        let path = if trimmed.contains("://") {
            match VfsUri::parse(trimmed) {
                Ok(uri) => match uri.local_path() {
                    Some(p) => p.to_path_buf(),
                    None => PathBuf::from(trimmed),
                },
                Err(_) => PathBuf::from(trimmed),
            }
        } else {
            PathBuf::from(trimmed)
        };

        let is_zip = path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("zip"));
        if is_zip {
            sources.push(CodeSource::ZipFile(path));
        } else if VfsUri::is_archive_file_path(&path) {
            sources.push(CodeSource::ArchiveFile(path));
        } else {
            sources.push(CodeSource::Path(path));
        }
    }

    if sources.is_empty() {
        return Err(match locale {
            Locale::ZhCn => "请输入至少一个有效的目录、文件或归档路径 (ZIP/TAR/7z/RAR/OCI)".into(),
            Locale::EnUs => {
                "Enter at least one valid directory, file, or archive path (ZIP/TAR/7z/RAR/OCI)"
                    .into()
            }
        });
    }
    Ok(sources)
}

/// Return a local disk [`PathBuf`] suitable for opening in `TextDiffView`, excluding virtual
/// `snippet://`, `memory://`, `zip://`, `tar://`, `7z://`, and `rar://` origins.
fn extract_local_path_for_diff(origin: &str) -> Option<PathBuf> {
    if origin.starts_with("memory://")
        || origin.starts_with("snippet://")
        || origin.starts_with("zip://")
        || origin.starts_with("tar://")
        || origin.starts_with("7z://")
        || origin.starts_with("rar://")
    {
        return None;
    }
    let path = Path::new(origin);
    if path.is_file() {
        Some(path.to_path_buf())
    } else {
        None
    }
}

fn source_language_to_syntax_id(lang: SourceLanguage, path_hint: &str, first_line: Option<&str>) -> String {
    match lang {
        SourceLanguage::Rust => "rust".into(),
        SourceLanguage::C => "c".into(),
        SourceLanguage::Cpp => "cpp".into(),
        SourceLanguage::Java => "java".into(),
        SourceLanguage::Kotlin => "kotlin".into(),
        SourceLanguage::JavaScript => "javascript".into(),
        SourceLanguage::TypeScript => "typescript".into(),
        SourceLanguage::Tsx => "tsx".into(),
        SourceLanguage::Python => "python".into(),
        SourceLanguage::Go => "go".into(),
        SourceLanguage::CSharp => "csharp".into(),
        SourceLanguage::Php => "php".into(),
        SourceLanguage::Swift => "swift".into(),
        SourceLanguage::Smali => "smali".into(),
        SourceLanguage::Json => "json".into(),
        SourceLanguage::Sql => "sql".into(),
        SourceLanguage::XmlHtml => "xml".into(),
        SourceLanguage::Shell => "bash".into(),
        SourceLanguage::PlainText => detect_language(Some(path_hint), first_line),
    }
}

fn compute_matches_segments(matches: &[PairSimilarityMatch]) -> Arc<[DiffTrackSegment]> {
    segments_from_statuses(
        matches.len(),
        matches.iter().map(|p| match p.risk {
            PlagiarismRisk::Critical => Some(DiffTrackKind::Removed),
            PlagiarismRisk::High => Some(DiffTrackKind::Warning),
            PlagiarismRisk::Moderate => Some(DiffTrackKind::Moved),
            PlagiarismRisk::Low => Some(DiffTrackKind::Added),
        }),
    )
    .into()
}

fn build_passage_syntax_cache(pair: &PairSimilarityMatch) -> Vec<CachedPassageSyntax> {
    pair.passages
        .iter()
        .take(MAX_RENDERED_PASSAGES)
        .map(|passage| {
            let left_total_lines = passage.left_excerpt.lines().count();
            let right_total_lines = passage.right_excerpt.lines().count();
            let left_lines: Vec<String> = passage
                .left_excerpt
                .lines()
                .take(MAX_RENDERED_PASSAGE_LINES)
                .map(ToString::to_string)
                .collect();
            let right_lines: Vec<String> = passage
                .right_excerpt
                .lines()
                .take(MAX_RENDERED_PASSAGE_LINES)
                .map(ToString::to_string)
                .collect();

            let l_refs: Vec<&str> = left_lines.iter().map(String::as_str).collect();
            let r_refs: Vec<&str> = right_lines.iter().map(String::as_str).collect();

            let l_lang = source_language_to_syntax_id(
                pair.left_language,
                &pair.left_id,
                l_refs.first().copied(),
            );
            let r_lang = source_language_to_syntax_id(
                pair.right_language,
                &pair.right_id,
                r_refs.first().copied(),
            );

            CachedPassageSyntax {
                left_spans: highlight_lines(&l_lang, &l_refs),
                right_spans: highlight_lines(&r_lang, &r_refs),
                left_lines,
                right_lines,
                left_total_lines,
                right_total_lines,
            }
        })
        .collect()
}

fn build_ai_forensic_context(
    report: &BatchSimilarityReport,
    selected: Option<&PairSimilarityMatch>,
) -> String {
    let mut out = format!(
        "Forensic Plagiarism Report: {}\nFiles: L={} / R={} | Candidates: {} | Matches: {} (Critical={}, High={}, Moderate={})\n",
        report.report_id,
        report.left_file_count,
        report.right_file_count,
        report.candidate_pairs_evaluated,
        report.summary.total_matches,
        report.summary.critical,
        report.summary.high,
        report.summary.moderate,
    );

    if let Some(m) = selected {
        out.push_str(&format!(
            "\nSelected Pair: {} <-> {}\nRisk: {} | Overall: {:.1}% | Winnow: {:.1}% | AST: {:.1}% | L->R: {:.1}%\nLeft SHA-256: {}\nRight SHA-256: {}\n",
            m.left_id,
            m.right_id,
            m.risk.label_en(),
            m.breakdown.overall * 100.0,
            m.breakdown.token_winnow * 100.0,
            m.breakdown.ast_structural * 100.0,
            m.breakdown.containment_left_in_right * 100.0,
            m.left_digest.sha256,
            m.right_digest.sha256,
        ));
        if let Some(p) = m.passages.first() {
            out.push_str(&format!(
                "\n--- Left L{}-{} ---\n{}\n--- Right R{}-{} ---\n{}\n",
                p.left_start_line,
                p.left_end_line,
                p.left_excerpt,
                p.right_start_line,
                p.right_end_line,
                p.right_excerpt
            ));
        }
    }

    out
}

// =============================================================================
// Curated Built-In Real Forensic Demo Samples (Run Through Real `lc-plagiarism`)
// =============================================================================

const DEMO_SNIPPET_RUST: &str = "\
// Suspected copied license checksum routine
pub fn verify_license_checksum(serial: &str, salt: u64) -> Result<u64, &'static str> {
    if serial.len() < 12 {
        return Err(\"serial too short\");
    }
    let mut acc: u64 = salt ^ 0x9E37_79B9_7F4A_7C15;
    let mut weight: u64 = 31;
    for (idx, byte) in serial.bytes().enumerate() {
        if byte == b'-' {
            continue;
        }
        if !byte.is_ascii_alphanumeric() {
            return Err(\"invalid character\");
        }
        let mixed = (u64::from(byte) ^ (idx as u64)).wrapping_mul(weight);
        acc = acc.rotate_left(7) ^ mixed;
        weight = weight.wrapping_mul(131).wrapping_add(17);
    }
    if acc % 97 == 0 {
        return Err(\"reserved checksum\");
    }
    let checksum = (acc >> 16) ^ (acc & 0xFFFF);
    Ok(checksum ^ salt)
}";

fn build_demo_snippet_corpus() -> Vec<CodeSource> {
    let mut large_renamed = String::new();
    for i in 1..=10 {
        large_renamed.push_str(&format!(
            "pub fn preload_bucket_{i}(input: i32) -> i32 {{\n    let v = input.wrapping_mul({m});\n    if v > 256 {{ v - {i} }} else {{ v + {i} }}\n}}\n\n",
            m = i * 3 + 1
        ));
    }
    // Embedded variable-renamed & reformatted clone inside a larger target file!
    large_renamed.push_str(
        "/* Rewritten header comment to hide provenance */\n\
pub fn check_activation_key(\n\
    code_str: &str,\n\
    seed: u64,\n\
) -> Result<u64, &'static str> {\n\
    if code_str.len() < 12 {\n\
        return Err(\"key too short\");\n\
    }\n\
    let mut state: u64 = seed ^ 0x9E37_79B9_7F4A_7C15;\n\
    let mut factor: u64 = 31;\n\
    for (pos, ch) in code_str.bytes().enumerate() {\n\
        if ch == b'-' {\n\
            continue;\n\
        }\n\
        if !ch.is_ascii_alphanumeric() {\n\
            return Err(\"bad character\");\n\
        }\n\
        let term = (u64::from(ch) ^ (pos as u64)).wrapping_mul(factor);\n\
        state = state.rotate_left(7) ^ term;\n\
        factor = factor.wrapping_mul(131).wrapping_add(17);\n\
    }\n\
    if state % 97 == 0 {\n\
        return Err(\"blocked key\");\n\
    }\n\
    let digest_val = (state >> 16) ^ (state & 0xFFFF);\n\
    Ok(digest_val ^ seed)\n\
}\n\n",
    );
    for i in 1..=10 {
        large_renamed.push_str(&format!(
            "pub fn post_cleanup_{i}(items: &[u32]) -> u32 {{\n    items.iter().fold({i}u32, |acc, &x| acc.wrapping_add(x ^ {i}))\n}}\n\n"
        ));
    }

    let exact_with_new_comment = format!(
        "// Backup copy retained in legacy module\n{}",
        DEMO_SNIPPET_RUST
            .lines()
            .skip(1)
            .collect::<Vec<_>>()
            .join("\n")
    );

    let unrelated_http = "\
use std::collections::HashMap;

pub struct HttpHead {
    pub method: String,
    pub uri: String,
    pub headers: HashMap<String, String>,
}

pub fn parse_http_headers(raw: &str) -> Option<HttpHead> {
    let mut lines = raw.lines();
    let mut first = lines.next()?.split_whitespace();
    let method = first.next()?.to_string();
    let uri = first.next()?.to_string();
    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    Some(HttpHead { method, uri, headers })
}
";

    vec![
        CodeSource::memory("core/activation_guard.rs", large_renamed, Some("rust")),
        CodeSource::memory("legacy/license_backup.rs", exact_with_new_comment, Some("rust")),
        CodeSource::memory("net/http_parser.rs", unrelated_http, Some("rust")),
    ]
}

fn build_demo_batch_pair() -> (Vec<CodeSource>, Vec<CodeSource>) {
    let jwt_left = "\
pub fn validate_session_token(raw_token: &str, secret_key: &[u8], now_epoch: u64) -> bool {
    let parts: Vec<&str> = raw_token.split('.').collect();
    if parts.len() != 3 {
        return false;
    }
    let expiry: u64 = match parts[1].parse() {
        Ok(v) => v,
        Err(_) => return false,
    };
    if expiry <= now_epoch {
        return false;
    }
    let mut sig: u64 = 0x1234_5678_9ABC_DEF0;
    for &b in parts[0].as_bytes().iter().chain(secret_key.iter()) {
        sig = sig.rotate_left(5).wrapping_add(u64::from(b) * 17);
    }
    let expected = format!(\"{sig:016x}\");
    parts[2] == expected
}
";
    let jwt_right = "\
// Relocated & variable-renamed authentication guard
pub fn verify_cookie_mac(cookie_str: &str, hmac_key: &[u8], current_ts: u64) -> bool {
    let segs: Vec<&str> = cookie_str.split('.').collect();
    if segs.len() != 3 {
        return false;
    }
    let ttl: u64 = match segs[1].parse() {
        Ok(n) => n,
        Err(_) => return false,
    };
    if ttl <= current_ts {
        return false;
    }
    let mut mac: u64 = 0x1234_5678_9ABC_DEF0;
    for &byte in segs[0].as_bytes().iter().chain(hmac_key.iter()) {
        mac = mac.rotate_left(5).wrapping_add(u64::from(byte) * 17);
    }
    let digest = format!(\"{mac:016x}\");
    segs[2] == digest
}
";
    let ts_left = "\
export function checkRateLimit(buckets: Map<string, number[]>, key: string, nowMs: number, maxHits: number): boolean {
    const windowMs = 60000;
    const history = buckets.get(key) ?? [];
    const recent = history.filter((ts) => nowMs - ts < windowMs);
    if (recent.length >= maxHits) {
        buckets.set(key, recent);
        return false;
    }
    recent.push(nowMs);
    buckets.set(key, recent);
    return true;
}
";
    let ts_right = "\
export function allowRequest(store: Map<string, number[]>, clientId: string, stamp: number, quota: number): boolean {
    const span = 60000;
    const log = store.get(clientId) ?? [];
    const active = log.filter((t) => stamp - t < span);
    if (active.length >= quota) {
        store.set(clientId, active);
        return false;
    }
    active.push(stamp);
    store.set(clientId, active);
    return true;
}
";
    let unrelated_left = "pub struct Vec2 { pub x: f64, pub y: f64 }\nimpl Vec2 { pub fn dot(&self, o: &Self) -> f64 { self.x * o.x + self.y * o.y } }\n";
    let unrelated_right = "pub fn factorial(n: u64) -> u64 { (1..=n).product() }\n";

    let left = vec![
        CodeSource::memory("src/auth/jwt_validator.rs", jwt_left, Some("rust")),
        CodeSource::memory("src/gateway/rate_limit.ts", ts_left, Some("typescript")),
        CodeSource::memory("src/math/vec2.rs", unrelated_left, Some("rust")),
    ];
    let right = vec![
        CodeSource::memory("lib/security/session_guard.rs", jwt_right, Some("rust")),
        CodeSource::memory("utils/throttle.ts", ts_right, Some("typescript")),
        CodeSource::memory("pkg/metrics.rs", unrelated_right, Some("rust")),
    ];
    (left, right)
}

fn build_demo_peer_corpus() -> Vec<CodeSource> {
    let alice = "\
def knap(weights, values, cap):
    n = len(weights)
    dp = [0] * (cap + 1)
    for i in range(n):
        w = weights[i]
        v = values[i]
        for c in range(cap, w - 1, -1):
            cand = dp[c - w] + v
            if cand > dp[c]:
                dp[c] = cand
    return dp[cap]
";
    let bob = "\
def max_bag_value(costs, profits, limit):
    total = len(costs)
    memo = [0] * (limit + 1)
    for idx in range(total):
        wt = costs[idx]
        val = profits[idx]
        for rem in range(limit, wt - 1, -1):
            best = memo[rem - wt] + val
            if best > memo[rem]:
                memo[rem] = best
    return memo[limit]
";
    let carol = "\
def topological_sort(graph):
    indeg = {u: 0 for u in graph}
    for u in graph:
        for v in graph[u]:
            indeg[v] = indeg.get(v, 0) + 1
    queue = [u for u, d in indeg.items() if d == 0]
    order = []
    while queue:
        node = queue.pop(0)
        order.append(node)
        for nxt in graph.get(node, []):
            indeg[nxt] -= 1
            if indeg[nxt] == 0:
                queue.append(nxt)
    return order
";
    let eve = "\
class RingBuffer:
    def __init__(self, size):
        self.buf = [None] * size
        self.head = 0
        self.tail = 0

    def push(self, item):
        self.buf[self.tail] = item
        self.tail = (self.tail + 1) % len(self.buf)
";

    vec![
        CodeSource::memory("student_alice/knapsack.py", alice, Some("python")),
        CodeSource::memory("student_bob/bag_solver.py", bob, Some("python")),
        CodeSource::memory("student_carol/toposort.py", carol, Some("python")),
        CodeSource::memory("student_dave/dag_order.py", carol, Some("python")),
        CodeSource::memory("student_eve/ring_buffer.py", eve, Some("python")),
    ]
}

#[cfg(test)]
mod tests {
    use lc_core::Locale;
    use lc_plagiarism::{
        CodeSource, PlagiarismRisk, SimilarityConfig, compare_batch_directories,
        compare_corpus_all_pairs, scan_snippet_against_corpus,
    };

    use super::{
        DEMO_SNIPPET_RUST, build_demo_batch_pair, build_demo_peer_corpus,
        build_demo_snippet_corpus, build_passage_syntax_cache, extract_local_path_for_diff,
        parse_code_sources,
    };

    #[test]
    fn parse_code_sources_handles_multiple_roots_zips_and_uris() {
        let parsed = parse_code_sources(
            "\"E:/repo_a\"; E:/pack/submissions.zip; file:///E:/repo_b",
            Locale::EnUs,
        )
        .unwrap();
        assert_eq!(parsed.len(), 3);
        assert!(matches!(parsed[0], CodeSource::Path(_)));
        assert!(matches!(parsed[1], CodeSource::ZipFile(_)));
        assert!(matches!(parsed[2], CodeSource::Path(_)));

        assert!(parse_code_sources("   ;  ", Locale::ZhCn).is_err());
    }

    #[test]
    fn extract_local_path_rejects_virtual_origins_and_accepts_disk_files() {
        assert!(extract_local_path_for_diff("memory://demo.rs").is_none());
        assert!(extract_local_path_for_diff("snippet://suspect.rs").is_none());
        assert!(extract_local_path_for_diff("zip://pack.zip!a.rs").is_none());

        let tmp = std::env::temp_dir().join("lc_plag_view_path_check.rs");
        std::fs::write(&tmp, "fn main() {}\n").unwrap();
        let found = extract_local_path_for_diff(&tmp.to_string_lossy());
        let _ = std::fs::remove_file(&tmp);
        assert!(found.is_some());
    }

    #[test]
    fn builtin_demo_datasets_produce_verified_matches_and_syntax_cache() {
        let cfg = SimilarityConfig::default();

        // 1. Snippet vs Corpus demo
        let snippet_rep = scan_snippet_against_corpus(
            "suspect_snippet.rs",
            DEMO_SNIPPET_RUST,
            Some("rust"),
            &build_demo_snippet_corpus(),
            &cfg,
            None,
            None,
        )
        .unwrap();
        assert_eq!(snippet_rep.matches.len(), 2);
        assert!(snippet_rep.matches[0].breakdown.overall >= 0.80);
        assert_eq!(snippet_rep.matches[0].risk, PlagiarismRisk::Critical);
        let syntax_cache = build_passage_syntax_cache(&snippet_rep.matches[0]);
        assert!(!syntax_cache.is_empty());
        assert_eq!(
            syntax_cache[0].left_lines.len(),
            syntax_cache[0].left_spans.len()
        );
        assert_eq!(
            syntax_cache[0].right_lines.len(),
            syntax_cache[0].right_spans.len()
        );

        // 2. Batch N×M demo
        let (left, right) = build_demo_batch_pair();
        let batch_rep = compare_batch_directories(&left, &right, &cfg, None, None).unwrap();
        assert_eq!(batch_rep.matches.len(), 2);
        assert!(batch_rep.matches[0].breakdown.overall >= 0.80);

        // 3. Peer N×N demo
        let peer_rep =
            compare_corpus_all_pairs(&build_demo_peer_corpus(), &cfg, None, None).unwrap();
        assert_eq!(peer_rep.matches.len(), 2);
    }
}
