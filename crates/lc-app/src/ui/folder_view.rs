//! Flagship Folder Compare & Sync View (`FolderView`) built on GPUI Kit 1.1 and `lc-vfs`.
//!
//! Features:
//! - Dual VFS URI path bars (`file://`, `zip://`, `tar://`, `sftp://`, `git://`) with live scheme badges
//! - Precision 36px toolbar: TimestampSize / BLAKE3 / RulesBasedText, `.gitignore`, presets, glob/regex filter, status pills
//! - Background parallel scanning (`lc_vfs::compare_folders_with_router`) with live cancellation (`Arc<AtomicBool>`)
//! - Virtualized hierarchical diff tree (`uniform_list`) with expand/collapse, archive drill-down, quick copy `→`/`←`, Recycle Bin delete
//! - Mandatory Dry-Run Sync Preview modal (`lc_vfs::plan_sync` -> `confirm_preview()` -> `execute_sync`) with Recycle Bin protection

use std::collections::HashSet;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, UNIX_EPOCH};

use chrono::{DateTime, Local, Utc};
use gpui_kit::assets::IconName;
use gpui_kit::component::button::{Button, ButtonVariants as _};
use gpui_kit::component::input::{Input, InputEvent, InputState};
use gpui_kit::component::{Disableable as _, Sizable as _, h_flex, v_flex};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use lc_core::{
    ComparisonMode, ComparisonRules, ItemStatus, SessionKind, SessionProfile, SyncDirection,
    SyncOptions, VfsScheme, VfsUri,
};
use lc_vfs::{
    DeletePolicy, FilterPreset, FolderCompareResult, FolderDiffNode, FolderWatchHandle, GitFs,
    ScanFilterConfig, ScanOptions, SyncAction, SyncActionKind, SyncPlan, SyncReport, VfsProvider,
    VfsRouter, WatchConfig, WatchEvent, compare_folders_with_router, detect_archive_uri_by_magic,
    execute_sync, plan_sync, promote_archive_uri, start_folder_watch,
};
use uuid::Uuid;

use crate::i18n::I18n;
use crate::state::TabKind;
use crate::theme::DiffThemeColors;
use crate::ui::diff_scrollbar::{
    DiffScrollbarState, DiffTrackKind, DiffTrackSegment, diff_scrollbar_header_cap,
    render_diff_scrollbar, segments_from_statuses,
};
use crate::ui::file_picker;
use crate::ui::view_bridge::{ViewEvent, ViewRuntimeContext};
use crate::ui::{
    BTN_CHIP_H, LcButtonExt as _, SideDiffStatus, hairline_h, hairline_v, icon_12, icon_14,
    icon_16, side_diff_badge, status_dot,
};

/// Filter controlling which rows are displayed in the virtualized folder diff tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum StatusFilter {
    #[default]
    All,
    DifferencesOnly,
    OrphansOnly,
    EqualOnly,
}

/// Flattened visible tree row built from `FolderCompareResult::root` after applying
/// expand/collapse state and the active [`StatusFilter`].
#[derive(Debug, Clone)]
struct VisibleTreeRow {
    depth: usize,
    name: String,
    relative_path: String,
    is_dir: bool,
    is_collapsed: bool,
    has_children: bool,
    status: ItemStatus,
    left_size: Option<u64>,
    right_size: Option<u64>,
    left_modified: Option<DateTime<Utc>>,
    right_modified: Option<DateTime<Utc>>,
    left_uri: Option<VfsUri>,
    right_uri: Option<VfsUri>,
    detail: String,
    is_archive: bool,
}

/// Side target for single-row copy or delete actions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RowSide {
    Left,
    Right,
}

/// Flagship Folder Compare & Sync view entity mounted in `LovelyCompareShell`.
pub struct FolderView {
    pub tab_id: Uuid,
    pub profile: SessionProfile,
    pub rt: ViewRuntimeContext,
    pub is_sync_mode: bool,
    pub last_compare: Option<FolderCompareResult>,
    pub pending_sync_plan: Option<Arc<SyncPlan>>,

    // Persistent GPUI Kit input states
    left_input: Entity<InputState>,
    right_input: Entity<InputState>,
    glob_input: Entity<InputState>,

    // Comparison & filter controls
    compare_mode: ComparisonMode,
    respect_gitignore: bool,
    filter_preset: FilterPreset,
    status_filter: StatusFilter,
    sync_direction: SyncDirection,
    use_trash: bool,
    show_sync_bar: bool,

    // Tree navigation & virtual list cache
    collapsed_dirs: HashSet<String>,
    archive_rel_paths: HashSet<String>,
    visible_rows: Vec<VisibleTreeRow>,
    cached_list_segments: Arc<[DiffTrackSegment]>,
    cached_modal_segments: Arc<[DiffTrackSegment]>,
    selected_path: Option<String>,
    selected_visible_ix: Option<usize>,
    list_scroll: UniformListScrollHandle,
    list_scrollbar_state: DiffScrollbarState,
    modal_scroll: UniformListScrollHandle,
    modal_scrollbar_state: DiffScrollbarState,

    // Async execution state
    is_scanning: bool,
    is_syncing: bool,
    scan_generation: u64,
    cancel_flag: Arc<AtomicBool>,
    last_error: Option<String>,
    last_sync_summary: Option<String>,

    // Real-time local directory watch mode
    watch_handle: Option<FolderWatchHandle>,
    watch_generation: u64,
    watch_event_count: usize,
}

impl EventEmitter<ViewEvent> for FolderView {}

impl FolderView {
    pub fn new(
        tab_id: Uuid,
        mut profile: SessionProfile,
        rt: ViewRuntimeContext,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let is_sync_mode = profile.kind == SessionKind::FolderSync;
        profile.left = profile.left.as_ref().map(promote_archive_uri);
        profile.right = profile.right.as_ref().map(promote_archive_uri);
        let initial_left = profile
            .left
            .as_ref()
            .map(ToString::to_string)
            .unwrap_or_default();
        let initial_right = profile
            .right
            .as_ref()
            .map(ToString::to_string)
            .unwrap_or_default();

        let left_input = cx.new(|cx| {
            let mut s = InputState::new(window, cx)
                .placeholder("file:///E:/left  |  zip:// | tar:// | 7z:// | rar:// | git://");
            if !initial_left.is_empty() {
                s.set_value(initial_left.clone(), window, cx);
            }
            s
        });
        let right_input = cx.new(|cx| {
            let mut s = InputState::new(window, cx)
                .placeholder("file:///E:/right  |  zip:// | tar:// | 7z:// | rar:// | sftp://");
            if !initial_right.is_empty() {
                s.set_value(initial_right.clone(), window, cx);
            }
            s
        });
        let glob_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder("*.rs; !*.log; re:^Cargo")
        });

        // Pressing Enter in any input immediately starts a scan.
        for input_entity in [&left_input, &right_input, &glob_input] {
            cx.subscribe(input_entity, |this, _, event: &InputEvent, cx| {
                if matches!(event, InputEvent::PressEnter { .. }) {
                    this.start_scan(cx);
                }
            })
            .detach();
        }

        let compare_mode = profile.rules.mode;
        let respect_gitignore = profile.rules.respect_gitignore;
        let sync_direction = profile.sync.direction;
        let use_trash = profile.sync.use_trash;
        let should_autostart = profile.left.is_some() && profile.right.is_some();

        let mut view = Self {
            tab_id,
            profile,
            rt,
            is_sync_mode,
            last_compare: None,
            pending_sync_plan: None,
            left_input,
            right_input,
            glob_input,
            compare_mode,
            respect_gitignore,
            filter_preset: FilterPreset::IgnoreBuildArtifacts,
            status_filter: StatusFilter::All,
            sync_direction,
            use_trash,
            show_sync_bar: is_sync_mode,
            collapsed_dirs: HashSet::new(),
            archive_rel_paths: HashSet::new(),
            visible_rows: Vec::new(),
            cached_list_segments: Arc::from([]),
            cached_modal_segments: Arc::from([]),
            selected_path: None,
            selected_visible_ix: None,
            list_scroll: UniformListScrollHandle::new(),
            list_scrollbar_state: DiffScrollbarState::new(),
            modal_scroll: UniformListScrollHandle::new(),
            modal_scrollbar_state: DiffScrollbarState::new(),
            is_scanning: false,
            is_syncing: false,
            scan_generation: 0,
            cancel_flag: Arc::new(AtomicBool::new(false)),
            last_error: None,
            last_sync_summary: None,
            watch_handle: None,
            watch_generation: 0,
            watch_event_count: 0,
        };

        if should_autostart {
            view.start_scan(cx);
        }

        view
    }

    pub fn sync_runtime(&mut self, rt: ViewRuntimeContext, cx: &mut Context<Self>) {
        self.rt = rt;
        cx.notify();
    }

    /// Update either the Left (`is_right = false`) or Right (`is_right = true`) folder or archive
    /// path in place and trigger a rescan when both sides are populated.
    pub fn set_side_path(
        &mut self,
        is_right: bool,
        path: PathBuf,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let uri = promote_archive_uri(&VfsUri::from_local_path(&path));
        let display = uri.to_string();
        if is_right {
            self.profile.right = Some(uri);
            self.right_input
                .update(cx, |s, cx| s.set_value(display, window, cx));
        } else {
            self.profile.left = Some(uri);
            self.left_input
                .update(cx, |s, cx| s.set_value(display, window, cx));
        }
        if self.watch_handle.is_some() {
            self.stop_watch(false, cx);
        }
        let has_l = !self.left_input.read(cx).value().trim().is_empty();
        let has_r = !self.right_input.read(cx).value().trim().is_empty();
        if has_l && has_r {
            self.start_scan(cx);
        } else {
            cx.notify();
        }
    }

    /// Replace both Left and Right folder or archive paths in place and trigger a single rescan.
    pub fn set_both_paths(
        &mut self,
        left: PathBuf,
        right: PathBuf,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let left_uri = promote_archive_uri(&VfsUri::from_local_path(&left));
        let right_uri = promote_archive_uri(&VfsUri::from_local_path(&right));
        let left_display = left_uri.to_string();
        let right_display = right_uri.to_string();
        self.profile.left = Some(left_uri);
        self.profile.right = Some(right_uri);
        self.left_input
            .update(cx, |s, cx| s.set_value(left_display, window, cx));
        self.right_input
            .update(cx, |s, cx| s.set_value(right_display, window, cx));
        if self.watch_handle.is_some() {
            self.stop_watch(false, cx);
        }
        self.start_scan(cx);
    }

    fn build_router(&self) -> VfsRouter {
        self.rt.vfs_router.clone()
    }

    fn current_scan_options(&self, cx: &App) -> ScanOptions {
        let mut rules: ComparisonRules = self.rt.rules.clone();
        rules.mode = self.compare_mode;
        rules.respect_gitignore = self.respect_gitignore;
        rules.include_patterns.clear();
        rules.exclude_patterns.clear();

        let mut filter = ScanFilterConfig {
            respect_gitignore: self.respect_gitignore,
            preset: self.filter_preset,
            include_hidden: true,
            ..Default::default()
        };

        let raw_glob = self.glob_input.read(cx).value();
        for token in raw_glob.split([',', ';']) {
            let trimmed = token.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Some(neg) = trimmed.strip_prefix('!') {
                let neg = neg.trim();
                if let Some(re) = neg.strip_prefix("re:") {
                    filter.exclude_regexes.push(re.trim().to_string());
                } else if !neg.is_empty() {
                    filter.exclude_globs.push(neg.to_string());
                }
            } else if let Some(re) = trimmed.strip_prefix("re:") {
                filter.include_regexes.push(re.trim().to_string());
            } else {
                filter.include_globs.push(trimmed.to_string());
            }
        }

        ScanOptions { rules, filter }
    }

    fn current_sync_options(&self) -> SyncOptions {
        SyncOptions {
            direction: self.sync_direction,
            use_trash: self.use_trash,
            require_dry_run_preview: true,
            preserve_timestamps: true,
            delete_orphans: matches!(
                self.sync_direction,
                SyncDirection::MirrorLeftToRight | SyncDirection::MirrorRightToLeft
            ),
        }
    }

    fn parse_input_uris(&self, cx: &App) -> Result<(VfsUri, VfsUri), String> {
        let i18n = self.rt.i18n();
        let left_raw = self.left_input.read(cx).value().trim().to_string();
        let right_raw = self.right_input.read(cx).value().trim().to_string();
        if left_raw.is_empty() || right_raw.is_empty() {
            return Err(i18n
                .pick(
                    "请输入左侧和右侧目录或虚拟文件系统 URI",
                    "Enter both left and right directory or VFS URIs",
                )
                .to_string());
        }
        let left_uri =
            promote_archive_uri(&VfsUri::parse(&left_raw).map_err(|e| format!("Left URI: {e}"))?);
        let right_uri =
            promote_archive_uri(&VfsUri::parse(&right_raw).map_err(|e| format!("Right URI: {e}"))?);
        Ok((left_uri, right_uri))
    }

    fn start_scan(&mut self, cx: &mut Context<Self>) {
        let (left_uri, right_uri) = match self.parse_input_uris(cx) {
            Ok(pair) => pair,
            Err(msg) => {
                self.last_error = Some(msg.clone());
                cx.emit(ViewEvent::Toast {
                    is_error: true,
                    message: msg,
                });
                cx.notify();
                return;
            }
        };

        // Cancel any previous in-flight scan cleanly.
        self.cancel_flag.store(true, Ordering::Relaxed);
        let cancel = Arc::new(AtomicBool::new(false));
        self.cancel_flag = cancel.clone();
        self.scan_generation += 1;
        let generation = self.scan_generation;

        self.profile.left = Some(left_uri.clone());
        self.profile.right = Some(right_uri.clone());
        self.is_scanning = true;
        self.last_error = None;
        self.pending_sync_plan = None;
        self.cached_modal_segments = Arc::from([]);

        let i18n = self.rt.i18n();
        cx.emit(ViewEvent::UpdateStatus {
            tab_id: self.tab_id,
            badge: Some(i18n.pick("扫描中", "Scanning").into()),
            summary: format!(
                "{} {} <-> {}",
                i18n.pick("正在并行扫描", "Scanning in parallel"),
                left_uri.display_short(),
                right_uri.display_short()
            ),
            encoding_eol: Some(format!("{} | {}", scheme_tag(left_uri.scheme()), mode_tag(self.compare_mode))),
            dirty: false,
        });
        cx.notify();

        let router = self.build_router();
        let options = self.current_scan_options(cx);

        let bg = cx.background_executor().spawn(async move {
            let compare = compare_folders_with_router(
                &left_uri,
                &right_uri,
                &router,
                &options,
                |_| {},
                &cancel,
            )?;
            // Precompute archive detection (including local magic-byte sniffing) ONCE off
            // the UI thread so collapse/expand/filter never touches the filesystem.
            let mut archive_rel_paths = HashSet::new();
            collect_archive_rel_paths(&compare.root, &mut archive_rel_paths);
            Ok::<_, lc_vfs::VfsError>((compare, archive_rel_paths))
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
                    Ok((compare, archive_rel_paths)) => {
                        view.apply_compare_result(compare, archive_rel_paths, None, cx);
                    }
                    Err(lc_vfs::VfsError::Cancelled) => {
                        let msg = i18n.pick("已取消目录扫描", "Folder scan cancelled").to_string();
                        view.last_error = Some(msg.clone());
                        cx.emit(ViewEvent::LogOperation(msg.clone()));
                        cx.emit(ViewEvent::UpdateStatus {
                            tab_id: view.tab_id,
                            badge: Some(i18n.pick("已取消", "Cancelled").into()),
                            summary: msg,
                            encoding_eol: None,
                            dirty: false,
                        });
                    }
                    Err(err) => {
                        let msg = err.to_string();
                        view.last_error = Some(msg.clone());
                        cx.emit(ViewEvent::Toast {
                            is_error: true,
                            message: format!(
                                "{}: {msg}",
                                i18n.pick("扫描失败", "Scan failed")
                            ),
                        });
                        cx.emit(ViewEvent::UpdateStatus {
                            tab_id: view.tab_id,
                            badge: Some(i18n.pick("错误", "Error").into()),
                            summary: msg,
                            encoding_eol: None,
                            dirty: false,
                        });
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn cancel_active_operation(&mut self, cx: &mut Context<Self>) {
        self.cancel_flag.store(true, Ordering::Relaxed);
        cx.emit(ViewEvent::LogOperation(
            self.rt
                .i18n()
                .pick("已发送取消信号", "Cancellation requested")
                .into(),
        ));
        cx.notify();
    }

    fn swap_sides(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let left_val = self.left_input.read(cx).value().to_string();
        let right_val = self.right_input.read(cx).value().to_string();
        self.left_input
            .update(cx, |s, cx| s.set_value(right_val, window, cx));
        self.right_input
            .update(cx, |s, cx| s.set_value(left_val, window, cx));
        if self.last_compare.is_some() {
            self.start_scan(cx);
        } else {
            cx.notify();
        }
    }

    fn load_workspace_demo(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        let core_src = cwd.join("crates").join("lc-core").join("src");
        let vfs_src = cwd.join("crates").join("lc-vfs").join("src");

        let (left_str, right_str) = if core_src.is_dir() && vfs_src.is_dir() {
            (
                VfsUri::from_local_path(core_src).to_string(),
                VfsUri::from_local_path(vfs_src).to_string(),
            )
        } else if let Ok(repo_root) = GitFs::discover_repo(&cwd) {
            (
                VfsUri::git(&repo_root, "HEAD", "").to_string(),
                VfsUri::git(&repo_root, lc_vfs::GIT_REV_WORKTREE, "").to_string(),
            )
        } else {
            let p = VfsUri::from_local_path(&cwd).to_string();
            (p.clone(), p)
        };

        self.left_input
            .update(cx, |s, cx| s.set_value(left_str, window, cx));
        self.right_input
            .update(cx, |s, cx| s.set_value(right_str, window, cx));
        self.start_scan(cx);
    }

    fn load_git_head_vs_worktree(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        match GitFs::discover_repo(&cwd) {
            Ok(repo_root) => {
                let left = VfsUri::git(&repo_root, "HEAD", "").to_string();
                let right = VfsUri::git(&repo_root, lc_vfs::GIT_REV_WORKTREE, "").to_string();
                self.left_input
                    .update(cx, |s, cx| s.set_value(left, window, cx));
                self.right_input
                    .update(cx, |s, cx| s.set_value(right, window, cx));
                self.start_scan(cx);
            }
            Err(err) => {
                cx.emit(ViewEvent::Toast {
                    is_error: true,
                    message: err.to_string(),
                });
            }
        }
    }

    fn apply_compare_result(
        &mut self,
        compare: FolderCompareResult,
        archive_rel_paths: HashSet<String>,
        watch_changed_count: Option<usize>,
        cx: &mut Context<Self>,
    ) {
        let i18n = self.rt.i18n();
        let c = compare.counts.clone();
        let elapsed = compare.elapsed_ms;
        let prefix = match watch_changed_count {
            Some(n) if i18n.locale() == lc_core::Locale::ZhCn => {
                format!("[实时监控 · {n} 项变更] ")
            }
            Some(n) => format!("[Watch · {n} changed] "),
            None => String::new(),
        };
        let summary_text = if i18n.locale() == lc_core::Locale::ZhCn {
            format!(
                "{prefix}共 {} 文件 · 相同 {} · 差异 {} (仅左 {} / 仅右 {} / 左新 {} / 右新 {} / 内容异 {}) · {} ms",
                c.total_files,
                c.same,
                c.total_differences(),
                c.left_only,
                c.right_only,
                c.left_newer,
                c.right_newer,
                c.different,
                elapsed
            )
        } else {
            format!(
                "{prefix}{} files · {} same · {} diffs ({} L-only / {} R-only / {} L-newer / {} R-newer / {} diff) · {} ms",
                c.total_files,
                c.same,
                c.total_differences(),
                c.left_only,
                c.right_only,
                c.left_newer,
                c.right_newer,
                c.different,
                elapsed
            )
        };

        let ai_excerpt = build_ai_folder_summary(&compare);
        let left_scheme = scheme_tag(compare.left_root.scheme());
        let right_scheme = scheme_tag(compare.right_root.scheme());
        let badge = if c.total_differences() == 0 {
            i18n.pick("完全一致", "Identical").to_string()
        } else {
            format!("{} {}", c.total_differences(), i18n.pick("差异", "diffs"))
        };

        let is_first_result = self.last_compare.is_none();
        self.profile.left = Some(compare.left_root.clone());
        self.profile.right = Some(compare.right_root.clone());
        if is_first_result
            && compare
                .root
                .children
                .iter()
                .any(|c| c.is_dir && c.relative_path == "_oci_rootfs")
        {
            self.collapsed_dirs.insert("_oci_rootfs".to_string());
        }
        self.archive_rel_paths = archive_rel_paths;
        self.last_compare = Some(compare);
        self.rebuild_visible_rows();

        cx.emit(ViewEvent::UpdateStatus {
            tab_id: self.tab_id,
            badge: Some(badge),
            summary: summary_text.clone(),
            encoding_eol: Some(format!(
                "{left_scheme}↔{right_scheme} · {}",
                mode_tag(self.compare_mode)
            )),
            dirty: false,
        });
        cx.emit(ViewEvent::UpdateAiContext {
            label: i18n.pick("文件夹对比摘要", "Folder Compare Summary").into(),
            diff_text: ai_excerpt,
        });
        cx.emit(ViewEvent::LogOperation(summary_text));
    }

    fn stop_watch(&mut self, notify_toast: bool, cx: &mut Context<Self>) {
        self.watch_generation += 1;
        if let Some(handle) = self.watch_handle.take() {
            handle.stop();
            drop(handle);
            let i18n = self.rt.i18n();
            let msg = i18n
                .pick("已停止实时监控", "Stopped Live Watch Mode")
                .to_string();
            cx.emit(ViewEvent::LogOperation(msg.clone()));
            if notify_toast {
                cx.emit(ViewEvent::Toast {
                    is_error: false,
                    message: msg,
                });
            }
        }
        cx.notify();
    }

    fn toggle_watch(&mut self, cx: &mut Context<Self>) {
        if self.watch_handle.is_some() {
            self.stop_watch(true, cx);
            return;
        }

        let i18n = self.rt.i18n();
        let left_raw = self.left_input.read(cx).value().trim().to_string();
        let right_raw = self.right_input.read(cx).value().trim().to_string();
        if left_raw.is_empty() || right_raw.is_empty() {
            cx.emit(ViewEvent::Toast {
                is_error: true,
                message: i18n
                    .pick("请先输入左右两侧本地文件夹路径", "Enter both local folder paths first")
                    .into(),
            });
            return;
        }

        let left_uri = match VfsUri::parse(&left_raw) {
            Ok(u) => u,
            Err(err) => {
                cx.emit(ViewEvent::Toast {
                    is_error: true,
                    message: format!("{}: {err}", i18n.pick("左侧路径无效", "Invalid left path")),
                });
                return;
            }
        };
        let right_uri = match VfsUri::parse(&right_raw) {
            Ok(u) => u,
            Err(err) => {
                cx.emit(ViewEvent::Toast {
                    is_error: true,
                    message: format!("{}: {err}", i18n.pick("右侧路径无效", "Invalid right path")),
                });
                return;
            }
        };

        let (Some(left_path), Some(right_path)) = (
            left_uri.local_path().map(PathBuf::from),
            right_uri.local_path().map(PathBuf::from),
        ) else {
            cx.emit(ViewEvent::Toast {
                is_error: true,
                message: i18n
                    .pick(
                        "实时监控仅支持本地文件系统文件夹 (file://)",
                        "Live Watch Mode requires local filesystem folders (file://)",
                    )
                    .into(),
            });
            return;
        };

        if !left_path.is_dir() || !right_path.is_dir() {
            cx.emit(ViewEvent::Toast {
                is_error: true,
                message: i18n
                    .pick(
                        "左右两侧路径必须均为已存在的本地文件夹",
                        "Both paths must be existing local directories",
                    )
                    .into(),
            });
            return;
        }

        let config = WatchConfig {
            debounce: Duration::from_millis(300),
            scan_options: self.current_scan_options(cx),
            recursive: true,
        };

        let handle = match start_folder_watch(left_path, right_path, config) {
            Ok(h) => h,
            Err(err) => {
                cx.emit(ViewEvent::Toast {
                    is_error: true,
                    message: format!(
                        "{}: {err}",
                        i18n.pick("启动实时监控失败", "Failed to start watch mode")
                    ),
                });
                return;
            }
        };

        self.watch_generation += 1;
        let generation = self.watch_generation;
        self.watch_event_count = 0;
        self.watch_handle = Some(handle);

        let started_msg = i18n
            .pick("已开启实时监控，文件变更将自动刷新对比树", "Live Watch Mode enabled — diff tree auto-refreshes on changes")
            .to_string();
        cx.emit(ViewEvent::LogOperation(started_msg.clone()));
        cx.emit(ViewEvent::Toast {
            is_error: false,
            message: started_msg,
        });

        if self.last_compare.is_none() && !self.is_scanning {
            self.start_scan(cx);
        }

        cx.spawn(async move |this, cx| {
            loop {
                cx.background_executor()
                    .timer(Duration::from_millis(180))
                    .await;
                let mut keep_going = false;
                let mut watch_event: Option<(WatchEvent, usize)> = None;
                let updated = this.update(cx, |view, cx| {
                    if view.watch_generation != generation {
                        return;
                    }
                    let Some(handle) = view.watch_handle.as_ref() else {
                        return;
                    };
                    if !handle.is_running() {
                        view.watch_handle = None;
                        cx.notify();
                        return;
                    }
                    keep_going = true;
                    let mut latest: Option<WatchEvent> = None;
                    let mut drained = 0usize;
                    while let Ok(ev) = handle.receiver().try_recv() {
                        drained += 1;
                        latest = Some(ev);
                    }
                    if let Some(ev) = latest {
                        watch_event = Some((ev, drained));
                    }
                });
                if let Some((ev, drained)) = watch_event {
                    let changed_len = ev.changed_paths.len();
                    let diff_tree = ev.diff_tree;
                    let (diff_tree, archive_rel_paths) = cx
                        .background_executor()
                        .spawn(async move {
                            let mut archives = HashSet::new();
                            collect_archive_rel_paths(&diff_tree.root, &mut archives);
                            (diff_tree, archives)
                        })
                        .await;
                    let _ = this.update(cx, |view, cx| {
                        if view.watch_generation != generation {
                            return;
                        }
                        view.watch_event_count += drained;
                        view.apply_compare_result(
                            diff_tree,
                            archive_rel_paths,
                            Some(changed_len),
                            cx,
                        );
                        cx.notify();
                    });
                }
                if updated.is_err() || !keep_going {
                    break;
                }
            }
        })
        .detach();

        cx.notify();
    }

    fn rebuild_visible_rows(&mut self) {
        self.visible_rows.clear();
        let Some(compare) = &self.last_compare else {
            self.cached_list_segments = Arc::from([]);
            self.selected_visible_ix = None;
            return;
        };
        for child in &compare.root.children {
            collect_visible_rows(
                child,
                0,
                &self.collapsed_dirs,
                &self.archive_rel_paths,
                self.status_filter,
                &mut self.visible_rows,
            );
        }
        self.cached_list_segments = build_folder_list_segments(&self.visible_rows);
        self.selected_visible_ix = self.selected_path.as_deref().and_then(|sel| {
            self.visible_rows
                .iter()
                .position(|r| r.relative_path == sel)
        });
    }

    fn toggle_dir_collapse(&mut self, rel_path: &str, cx: &mut Context<Self>) {
        if !self.collapsed_dirs.remove(rel_path) {
            self.collapsed_dirs.insert(rel_path.to_string());
        }
        self.rebuild_visible_rows();
        cx.notify();
    }

    fn expand_all(&mut self, cx: &mut Context<Self>) {
        self.collapsed_dirs.clear();
        self.rebuild_visible_rows();
        cx.notify();
    }

    fn collapse_all(&mut self, cx: &mut Context<Self>) {
        self.collapsed_dirs.clear();
        if let Some(compare) = &self.last_compare {
            collect_all_dir_paths(&compare.root, &mut self.collapsed_dirs);
        }
        self.rebuild_visible_rows();
        cx.notify();
    }

    fn open_row_compare(&mut self, row: &VisibleTreeRow, cx: &mut Context<Self>) {
        if row.is_dir {
            self.toggle_dir_collapse(&row.relative_path, cx);
            return;
        }

        let inferred_kind = match (&row.left_uri, &row.right_uri) {
            (Some(l), r) => TabKind::from_session_kind(SessionKind::infer_from_uris(l, r.as_ref())),
            (None, Some(r)) => TabKind::from_session_kind(SessionKind::infer_from_uris(r, None)),
            (None, None) => TabKind::TextCompare,
        };

        // Single-stream compressed text/code/config files (e.g. `index.html.gz`,
        // `index-rCuvksPg.js.gz`, `dump.sql.gz`) open directly in TextDiffView, which transparently
        // decompresses them via `lc_vfs::decompress_single_stream` with syntax highlighting.
        if is_single_compressed_text_name(&row.name) {
            cx.emit(ViewEvent::OpenCompare {
                kind: TabKind::TextCompare,
                left: row.left_uri.clone(),
                right: row.right_uri.clone(),
                base: None,
                output: None,
                title: Some(row.name.clone()),
            });
            return;
        }

        let is_specialized_forensic = matches!(
            inferred_kind,
            TabKind::BinaryCompare
                | TabKind::ApkCompare
                | TabKind::SqliteCompare
                | TabKind::DocCompare
                | TabKind::AudioCompare
                | TabKind::ImageCompare
        );
        let is_drilldown_archive = row.is_archive && !is_specialized_forensic;
        let has_virtual_side = row
            .left_uri
            .as_ref()
            .is_some_and(|u| u.local_path().is_none())
            || row
                .right_uri
                .as_ref()
                .is_some_and(|u| u.local_path().is_none());

        // Local archive drill-down: promote directly to `tar://` / `zip://` / `7z://` / `rar://`.
        if is_drilldown_archive && !has_virtual_side {
            let left = row.left_uri.as_ref().map(promote_archive_uri);
            let right = row.right_uri.as_ref().map(promote_archive_uri);
            cx.emit(ViewEvent::OpenCompare {
                kind: TabKind::FolderCompare,
                left,
                right,
                base: None,
                output: None,
                title: Some(format!("{} (Archive)", row.name)),
            });
            return;
        }

        // Virtual archive drill-down OR opening a virtual entry in a local-path session view
        // (`BinaryCompare`, `ApkCompare`, `SqliteCompare`, `DocCompare`, `AudioCompare`, `ImageCompare`):
        // stream-materialize on a background thread into deterministic temp cache.
        if has_virtual_side && (is_drilldown_archive || is_specialized_forensic) {
            let left_src = row.left_uri.clone();
            let right_src = row.right_uri.clone();
            let row_name = row.name.clone();
            let router = self.build_router();
            let i18n = self.rt.i18n();
            cx.emit(ViewEvent::LogOperation(format!(
                "{}: {row_name}",
                i18n.pick("正在从虚拟归档提取文件", "Extracting virtual archive entry")
            )));

            let bg = cx.background_executor().spawn(async move {
                let left_local = match left_src {
                    Some(uri) => Some(materialize_vfs_uri_to_cache(&router, &uri)?),
                    None => None,
                };
                let right_local = match right_src {
                    Some(uri) => Some(materialize_vfs_uri_to_cache(&router, &uri)?),
                    None => None,
                };
                Ok::<(Option<PathBuf>, Option<PathBuf>), lc_vfs::VfsError>((
                    left_local,
                    right_local,
                ))
            });

            cx.spawn(async move |this, cx| {
                let outcome = bg.await;
                let _ = this.update(cx, |view, cx| match outcome {
                    Ok((left_local, right_local)) => {
                        if is_drilldown_archive {
                            let left_promoted = left_local
                                .as_ref()
                                .map(|p| promote_archive_uri(&VfsUri::from_local_path(p)));
                            let right_promoted = right_local
                                .as_ref()
                                .map(|p| promote_archive_uri(&VfsUri::from_local_path(p)));
                            let any_archive = left_promoted
                                .as_ref()
                                .is_some_and(|u| u.scheme() != VfsScheme::File)
                                || right_promoted
                                    .as_ref()
                                    .is_some_and(|u| u.scheme() != VfsScheme::File);

                            if any_archive {
                                cx.emit(ViewEvent::OpenCompare {
                                    kind: TabKind::FolderCompare,
                                    left: left_promoted,
                                    right: right_promoted,
                                    base: None,
                                    output: None,
                                    title: Some(format!("{row_name} (Archive)")),
                                });
                            } else {
                                // Extensionless OCI blob that is plain JSON/text rather than a layer archive.
                                let fallback_kind = if left_local
                                    .as_ref()
                                    .or(right_local.as_ref())
                                    .is_some_and(|p| looks_like_json_file(p))
                                {
                                    TabKind::StructuredCompare
                                } else {
                                    TabKind::TextCompare
                                };
                                cx.emit(ViewEvent::OpenCompare {
                                    kind: fallback_kind,
                                    left: left_local.map(VfsUri::from_local_path),
                                    right: right_local.map(VfsUri::from_local_path),
                                    base: None,
                                    output: None,
                                    title: Some(row_name),
                                });
                            }
                        } else {
                            cx.emit(ViewEvent::OpenCompare {
                                kind: inferred_kind,
                                left: left_local.map(VfsUri::from_local_path),
                                right: right_local.map(VfsUri::from_local_path),
                                base: None,
                                output: None,
                                title: Some(row_name),
                            });
                        }
                    }
                    Err(err) => {
                        let i18n = view.rt.i18n();
                        cx.emit(ViewEvent::Toast {
                            is_error: true,
                            message: format!(
                                "{}: {err}",
                                i18n.pick("提取虚拟文件失败", "Failed to extract virtual entry")
                            ),
                        });
                    }
                });
            })
            .detach();
            return;
        }

        cx.emit(ViewEvent::OpenCompare {
            kind: inferred_kind,
            left: row.left_uri.clone(),
            right: row.right_uri.clone(),
            base: None,
            output: None,
            title: Some(row.name.clone()),
        });
    }

    fn selected_row(&self) -> Option<&VisibleTreeRow> {
        if let Some(ix) = self.selected_visible_ix
            && let Some(row) = self.visible_rows.get(ix)
            && self.selected_path.as_deref() == Some(row.relative_path.as_str())
        {
            return Some(row);
        }
        let sel = self.selected_path.as_deref()?;
        self.visible_rows.iter().find(|r| r.relative_path == sel)
    }

    fn copy_single_row(
        &mut self,
        rel_path: String,
        from_side: RowSide,
        cx: &mut Context<Self>,
    ) {
        let Some(compare) = &self.last_compare else {
            return;
        };
        let Some(node) = compare.root.find_by_path(&rel_path) else {
            return;
        };
        if node.is_dir {
            cx.emit(ViewEvent::Toast {
                is_error: false,
                message: self
                    .rt
                    .i18n()
                    .pick(
                        "目录同步请使用「预览同步 (Dry-Run)」以确保安全",
                        "Use 'Preview Sync (Dry-Run)' for whole-directory operations",
                    )
                    .into(),
            });
            return;
        }

        let (src_uri, dst_uri, src_mtime) = match from_side {
            RowSide::Left => {
                let Some(l) = &node.left else {
                    return;
                };
                let r_uri = node
                    .right
                    .as_ref()
                    .map(|r| r.uri.clone())
                    .unwrap_or_else(|| compare.right_root.join(&rel_path));
                (l.uri.clone(), r_uri, l.modified)
            }
            RowSide::Right => {
                let Some(r) = &node.right else {
                    return;
                };
                let l_uri = node
                    .left
                    .as_ref()
                    .map(|l| l.uri.clone())
                    .unwrap_or_else(|| compare.left_root.join(&rel_path));
                (r.uri.clone(), l_uri, r.modified)
            }
        };

        let router = self.build_router();
        let use_trash = self.use_trash;
        let bg = cx.background_executor().spawn(async move {
            let bytes = router.read_bytes(&src_uri)?;
            let dst_caps = router.capabilities_for(&dst_uri);
            if use_trash && dst_caps.recycle_bin && router.exists(&dst_uri)? {
                router.delete(&dst_uri, DeletePolicy::RecycleBin)?;
            }
            router.write_bytes(&dst_uri, &bytes)?;
            if dst_caps.preserve_mtime {
                if let Some(mt) = src_mtime {
                    let _ = router.set_mtime(&dst_uri, mt);
                }
            }
            Ok::<usize, lc_vfs::VfsError>(bytes.len())
        });

        cx.spawn(async move |this, cx| {
            let res = bg.await;
            let _ = this.update(cx, |view, cx| {
                let i18n = view.rt.i18n();
                match res {
                    Ok(n) => {
                        let arrow = if from_side == RowSide::Left { "->" } else { "<-" };
                        let msg = format!(
                            "{} {} ({arrow}, {})",
                            i18n.pick("已拷贝文件", "Copied file"),
                            rel_path,
                            format_bytes(n as u64)
                        );
                        cx.emit(ViewEvent::Toast {
                            is_error: false,
                            message: msg,
                        });
                        view.start_scan(cx);
                    }
                    Err(err) => {
                        cx.emit(ViewEvent::Toast {
                            is_error: true,
                            message: format!("{}: {err}", i18n.pick("拷贝失败", "Copy failed")),
                        });
                    }
                }
            });
        })
        .detach();
    }

    fn delete_selected_to_recycle_bin(&mut self, side: RowSide, cx: &mut Context<Self>) {
        let Some(row) = self.selected_row().cloned() else {
            return;
        };
        let target_uri = match side {
            RowSide::Left => row.left_uri,
            RowSide::Right => row.right_uri,
        };
        let Some(target) = target_uri else {
            return;
        };

        let router = self.build_router();
        // Always honor RecycleBin policy when `use_trash` is enabled (providers without
        // Recycle Bin support surface a clear error rather than silently permanent-deleting).
        let policy = if self.use_trash {
            DeletePolicy::RecycleBin
        } else {
            DeletePolicy::Permanent
        };

        let label_path = row.relative_path.clone();
        let bg = cx.background_executor().spawn(async move { router.delete(&target, policy) });

        cx.spawn(async move |this, cx| {
            let res = bg.await;
            let _ = this.update(cx, |view, cx| {
                let i18n = view.rt.i18n();
                match res {
                    Ok(()) => {
                        let msg = if policy == DeletePolicy::RecycleBin {
                            format!(
                                "{}: {}",
                                i18n.pick("已移至系统回收站", "Moved to Recycle Bin"),
                                label_path
                            )
                        } else {
                            format!("{}: {}", i18n.pick("已永久删除", "Deleted permanently"), label_path)
                        };
                        cx.emit(ViewEvent::Toast {
                            is_error: false,
                            message: msg,
                        });
                        view.start_scan(cx);
                    }
                    Err(err) => {
                        cx.emit(ViewEvent::Toast {
                            is_error: true,
                            message: format!("{}: {err}", i18n.pick("删除失败", "Delete failed")),
                        });
                    }
                }
            });
        })
        .detach();
    }

    fn open_dry_run_preview(&mut self, cx: &mut Context<Self>) {
        let i18n = self.rt.i18n();
        let Some(compare) = &self.last_compare else {
            cx.emit(ViewEvent::Toast {
                is_error: true,
                message: i18n
                    .pick("请先执行文件夹扫描后再预览同步", "Scan folders before previewing sync")
                    .into(),
            });
            return;
        };

        let sync_opts = self.current_sync_options();
        let plan = plan_sync(&compare.root, &sync_opts);
        cx.emit(ViewEvent::LogOperation(format!(
            "[Dry-Run] {}",
            plan.format_preview()
        )));
        self.cached_modal_segments = build_sync_modal_segments(&plan);
        self.pending_sync_plan = Some(Arc::new(plan));
        self.show_sync_bar = true;
        cx.notify();
    }

    fn confirm_and_execute_sync(&mut self, cx: &mut Context<Self>) {
        if self.is_syncing {
            return;
        }
        let Some(plan_arc) = self.pending_sync_plan.as_ref() else {
            return;
        };
        let mut plan = (**plan_arc).clone();
        // Explicit user confirmation of the mandatory Dry-Run preview.
        plan.confirm_preview();

        let sync_opts = self.current_sync_options();
        let router = self.build_router();
        let cancel = Arc::new(AtomicBool::new(false));
        self.cancel_flag = cancel.clone();
        self.is_syncing = true;
        cx.notify();

        let bg = cx.background_executor().spawn(async move {
            execute_sync(&plan, &router, &router, &sync_opts, |_| {}, &cancel)
        });

        cx.spawn(async move |this, cx| {
            let outcome = bg.await;
            let _ = this.update(cx, |view, cx| {
                view.is_syncing = false;
                let i18n = view.rt.i18n();
                match outcome {
                    Ok(report) => {
                        let summary = format_sync_report(&report, i18n);
                        view.last_sync_summary = Some(summary.clone());
                        view.pending_sync_plan = None;
                        view.cached_modal_segments = Arc::from([]);
                        cx.emit(ViewEvent::LogOperation(summary.clone()));
                        cx.emit(ViewEvent::Toast {
                            is_error: report.failed > 0,
                            message: summary,
                        });
                        view.start_scan(cx);
                    }
                    Err(err) => {
                        cx.emit(ViewEvent::Toast {
                            is_error: true,
                            message: format!("{}: {err}", i18n.pick("同步执行失败", "Sync execution failed")),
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

        let resolve_scheme = |raw: &str, profile_uri: Option<&VfsUri>| match VfsUri::parse(raw.trim())
        {
            Ok(VfsUri::File { .. }) => profile_uri.map(VfsUri::scheme).unwrap_or(VfsScheme::File),
            Ok(u) => u.scheme(),
            Err(_) => profile_uri.map(VfsUri::scheme).unwrap_or(VfsScheme::File),
        };
        let left_scheme = resolve_scheme(self.left_input.read(cx).value().as_ref(), self.profile.left.as_ref());
        let right_scheme = resolve_scheme(
            self.right_input.read(cx).value().as_ref(),
            self.profile.right.as_ref(),
        );

        h_flex()
            .h(px(42.))
            .w_full()
            .px(px(12.))
            .gap(px(8.))
            .bg(c.surface_panel)
            .items_center()
            // Left URI box
            .child(
                h_flex()
                    .flex_1()
                    .gap(px(6.))
                    .items_center()
                    .min_w(px(120.))
                    .child(scheme_badge(left_scheme, &c))
                    .child(
                        div()
                            .flex_1()
                            .child(Input::new(&self.left_input).small().cleanable(true)),
                    )
                    .child(
                        Button::new("folder-browse-left")
                            .ghost()
                            .lc_icon()
                            .icon(IconName::FolderOpen)
                            .tooltip(i18n.t("file.browse_folder"))
                            .on_click(cx.listener(|this, _, window, cx| {
                                let title = this
                                    .rt
                                    .i18n()
                                    .pick("选择左侧对比文件夹", "Select Left Folder")
                                    .to_string();
                                file_picker::pick_folder_async(
                                    title,
                                    window,
                                    cx,
                                    |view, path, window, cx| {
                                        view.set_side_path(false, path, window, cx);
                                    },
                                );
                            })),
                    )
                    .child(
                        Button::new("folder-browse-archive-left")
                            .ghost()
                            .lc_icon()
                            .icon(IconName::FileArchive)
                            .tooltip(i18n.pick(
                                "选择左侧压缩包 (ZIP/TAR/7z/RAR/OCI)",
                                "Select Left Archive (ZIP/TAR/7z/RAR/OCI)",
                            ))
                            .on_click(cx.listener(|this, _, window, cx| {
                                let title = this
                                    .rt
                                    .i18n()
                                    .pick(
                                        "选择左侧压缩包 (ZIP / TAR / 7z / RAR)",
                                        "Select Left Archive (ZIP / TAR / 7z / RAR)",
                                    )
                                    .to_string();
                                file_picker::pick_file_async(
                                    title,
                                    file_picker::ARCHIVE_PICK_FILTERS,
                                    window,
                                    cx,
                                    |view, path, window, cx| {
                                        view.set_side_path(false, path, window, cx);
                                    },
                                );
                            })),
                    ),
            )
            // Swap button
            .child(
                Button::new("folder-swap-sides")
                    .ghost()
                    .lc_icon()
                    .icon(IconName::ArrowLeftRight)
                    .tooltip(i18n.pick("交换左右路径", "Swap left and right"))
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.swap_sides(window, cx);
                    })),
            )
            // Right URI box
            .child(
                h_flex()
                    .flex_1()
                    .gap(px(6.))
                    .items_center()
                    .min_w(px(120.))
                    .child(scheme_badge(right_scheme, &c))
                    .child(
                        div()
                            .flex_1()
                            .child(Input::new(&self.right_input).small().cleanable(true)),
                    )
                    .child(
                        Button::new("folder-browse-right")
                            .ghost()
                            .lc_icon()
                            .icon(IconName::FolderOpen)
                            .tooltip(i18n.t("file.browse_folder"))
                            .on_click(cx.listener(|this, _, window, cx| {
                                let title = this
                                    .rt
                                    .i18n()
                                    .pick("选择右侧对比文件夹", "Select Right Folder")
                                    .to_string();
                                file_picker::pick_folder_async(
                                    title,
                                    window,
                                    cx,
                                    |view, path, window, cx| {
                                        view.set_side_path(true, path, window, cx);
                                    },
                                );
                            })),
                    )
                    .child(
                        Button::new("folder-browse-archive-right")
                            .ghost()
                            .lc_icon()
                            .icon(IconName::FileArchive)
                            .tooltip(i18n.pick(
                                "选择右侧压缩包 (ZIP/TAR/7z/RAR/OCI)",
                                "Select Right Archive (ZIP/TAR/7z/RAR/OCI)",
                            ))
                            .on_click(cx.listener(|this, _, window, cx| {
                                let title = this
                                    .rt
                                    .i18n()
                                    .pick(
                                        "选择右侧压缩包 (ZIP / TAR / 7z / RAR)",
                                        "Select Right Archive (ZIP / TAR / 7z / RAR)",
                                    )
                                    .to_string();
                                file_picker::pick_file_async(
                                    title,
                                    file_picker::ARCHIVE_PICK_FILTERS,
                                    window,
                                    cx,
                                    |view, path, window, cx| {
                                        view.set_side_path(true, path, window, cx);
                                    },
                                );
                            })),
                    ),
            )
            // Scan / Cancel primary button
            .child(if self.is_scanning {
                Button::new("folder-cancel-scan")
                    .danger()
                    .lc_action()
                    .icon(IconName::Square)
                    .label(i18n.pick("取消", "Cancel"))
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.cancel_active_operation(cx);
                    }))
            } else {
                Button::new("folder-start-scan")
                    .primary()
                    .lc_action()
                    .icon(IconName::RefreshCw)
                    .label(i18n.pick("扫描对比", "Compare"))
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.start_scan(cx);
                    }))
            })
    }

    fn render_toolbar(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let c = self.rt.colors;
        let i18n = self.rt.i18n();
        let counts = self
            .last_compare
            .as_ref()
            .map(|r| r.counts.clone())
            .unwrap_or_default();

        let mode_btn = |id: &'static str, mode: ComparisonMode, label: &'static str| {
            let active = self.compare_mode == mode;
            div()
                .id(id)
                .px(px(9.))
                .h(px(BTN_CHIP_H))
                .rounded(px(5.))
                .flex()
                .items_center()
                .flex_shrink_0()
                .cursor_pointer()
                .text_xs()
                .whitespace_nowrap()
                .bg(if active { c.accent_subtle } else { c.surface_toolbar })
                .text_color(if active { c.accent } else { c.text_secondary })
                .border_1()
                .border_color(if active { c.accent } else { c.border_subtle })
                .hover(|s| s.bg(c.surface_hover))
                .child(label)
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(move |this, _, _, cx| {
                        if this.compare_mode != mode {
                            this.compare_mode = mode;
                            if this.last_compare.is_some() {
                                this.start_scan(cx);
                            } else {
                                cx.notify();
                            }
                        }
                    }),
                )
        };

        let preset_btn = |id: &'static str, preset: FilterPreset, label: &'static str| {
            let active = self.filter_preset == preset;
            div()
                .id(id)
                .px(px(9.))
                .h(px(BTN_CHIP_H))
                .rounded(px(5.))
                .flex()
                .items_center()
                .flex_shrink_0()
                .cursor_pointer()
                .text_xs()
                .whitespace_nowrap()
                .bg(if active { c.surface_active } else { c.surface_toolbar })
                .text_color(if active { c.text_primary } else { c.text_secondary })
                .border_1()
                .border_color(if active { c.border_strong } else { c.border_subtle })
                .hover(|s| s.bg(c.surface_hover))
                .child(label)
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(move |this, _, _, cx| {
                        if this.filter_preset != preset {
                            this.filter_preset = preset;
                            if this.last_compare.is_some() {
                                this.start_scan(cx);
                            } else {
                                cx.notify();
                            }
                        }
                    }),
                )
        };

        let filter_pill = |id: &'static str, filter: StatusFilter, label: String| {
            let active = self.status_filter == filter;
            div()
                .id(id)
                .px(px(9.))
                .h(px(BTN_CHIP_H))
                .rounded(px(5.))
                .flex()
                .items_center()
                .flex_shrink_0()
                .cursor_pointer()
                .text_xs()
                .whitespace_nowrap()
                .bg(if active { c.accent_subtle } else { c.surface_panel })
                .text_color(if active { c.accent } else { c.text_secondary })
                .border_1()
                .border_color(if active { c.accent } else { c.border_subtle })
                .hover(|s| s.bg(c.surface_hover))
                .child(label)
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(move |this, _, _, cx| {
                        this.status_filter = filter;
                        this.rebuild_visible_rows();
                        cx.notify();
                    }),
                )
        };

        let diff_count = counts.total_differences();
        let orphan_count = counts.left_only + counts.right_only;

        h_flex()
            .min_h(px(40.))
            .w_full()
            .px(px(10.))
            .py(px(6.))
            .gap(px(5.))
            .bg(c.surface_toolbar)
            .items_center()
            .flex_wrap()
            // Comparison modes
            .child(
                h_flex()
                    .gap(px(4.))
                    .items_center()
                    .flex_shrink_0()
                    .child(mode_btn(
                        "mode-ts",
                        ComparisonMode::TimestampSize,
                        i18n.pick("时间+大小", "Time+Size"),
                    ))
                    .child(mode_btn(
                        "mode-b3",
                        ComparisonMode::BinaryBlake3,
                        i18n.pick("BLAKE3", "BLAKE3"),
                    ))
                    .child(mode_btn(
                        "mode-rules",
                        ComparisonMode::RulesBasedText,
                        i18n.pick("规则文本", "Rules"),
                    )),
            )
            .child(div().w(px(1.)).h(px(16.)).bg(c.border_default).flex_shrink_0())
            // .gitignore toggle
            .child(
                div()
                    .id("folder-toggle-gitignore")
                    .px(px(9.))
                    .h(px(BTN_CHIP_H))
                    .rounded(px(5.))
                    .flex()
                    .items_center()
                    .flex_shrink_0()
                    .gap(px(5.))
                    .cursor_pointer()
                    .text_xs()
                    .whitespace_nowrap()
                    .bg(if self.respect_gitignore {
                        c.accent_subtle
                    } else {
                        c.surface_toolbar
                    })
                    .text_color(if self.respect_gitignore {
                        c.accent
                    } else {
                        c.text_muted
                    })
                    .border_1()
                    .border_color(if self.respect_gitignore {
                        c.accent
                    } else {
                        c.border_subtle
                    })
                    .child(status_dot(if self.respect_gitignore {
                        c.accent
                    } else {
                        c.text_disabled
                    }))
                    .child(".gitignore")
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, _, _, cx| {
                            this.respect_gitignore = !this.respect_gitignore;
                            if this.last_compare.is_some() {
                                this.start_scan(cx);
                            } else {
                                cx.notify();
                            }
                        }),
                    ),
            )
            // Filter presets
            .child(
                h_flex()
                    .gap(px(4.))
                    .items_center()
                    .flex_shrink_0()
                    .child(preset_btn("preset-all", FilterPreset::None, i18n.pick("全部", "All")))
                    .child(preset_btn("preset-src", FilterPreset::SourceOnly, i18n.pick("仅源码", "Source")))
                    .child(preset_btn(
                        "preset-nobuild",
                        FilterPreset::IgnoreBuildArtifacts,
                        i18n.pick("忽略构建", "No Build"),
                    )),
            )
            // Glob filter input
            .child(
                div()
                    .w(px(144.))
                    .flex_shrink_0()
                    .child(Input::new(&self.glob_input).small().cleanable(true)),
            )
            .child(div().w(px(1.)).h(px(16.)).bg(c.border_default).flex_shrink_0())
            // Status filter pills
            .child(
                h_flex()
                    .gap(px(4.))
                    .items_center()
                    .flex_shrink_0()
                    .child(filter_pill(
                        "status-all",
                        StatusFilter::All,
                        format!("{} ({})", i18n.pick("全部", "All"), counts.total_files),
                    ))
                    .child(filter_pill(
                        "status-diff",
                        StatusFilter::DifferencesOnly,
                        format!("{} ({})", i18n.pick("差异", "Diffs"), diff_count),
                    ))
                    .child(filter_pill(
                        "status-orphan",
                        StatusFilter::OrphansOnly,
                        format!("{} ({})", i18n.pick("单侧", "L/R Only"), orphan_count),
                    ))
                    .child(filter_pill(
                        "status-equal",
                        StatusFilter::EqualOnly,
                        format!("{} ({})", i18n.pick("相同", "Same"), counts.same),
                    )),
            )
            .child(div().flex_1().min_w_0())
            // Tree expand/collapse & Sync drawer toggle
            .child(
                h_flex()
                    .gap(px(4.))
                    .items_center()
                    .flex_shrink_0()
                    .child(
                        Button::new("folder-expand-all")
                            .ghost()
                            .lc_icon()
                            .icon(IconName::ChevronsUpDown)
                            .tooltip(i18n.pick("全部展开", "Expand All"))
                            .on_click(cx.listener(|this, _, _, cx| this.expand_all(cx))),
                    )
                    .child(
                        Button::new("folder-collapse-all")
                            .ghost()
                            .lc_icon()
                            .icon(IconName::ChevronsDownUp)
                            .tooltip(i18n.pick("全部折叠", "Collapse All"))
                            .on_click(cx.listener(|this, _, _, cx| this.collapse_all(cx))),
                    )
                    .child(
                        div()
                            .id("folder-toggle-watch")
                            .px(px(9.))
                            .h(px(BTN_CHIP_H))
                            .rounded(px(5.))
                            .flex()
                            .items_center()
                            .flex_shrink_0()
                            .gap(px(5.))
                            .cursor_pointer()
                            .text_xs()
                            .whitespace_nowrap()
                            .bg(if self.watch_handle.is_some() {
                                c.add_bg
                            } else {
                                c.surface_toolbar
                            })
                            .text_color(if self.watch_handle.is_some() {
                                c.success
                            } else {
                                c.text_secondary
                            })
                            .border_1()
                            .border_color(if self.watch_handle.is_some() {
                                c.success
                            } else {
                                c.border_subtle
                            })
                            .hover(|s| s.bg(c.surface_hover))
                            .child(if self.watch_handle.is_some() {
                                status_dot(c.success).into_any_element()
                            } else {
                                icon_14(IconName::Eye, c.text_secondary).into_any_element()
                            })
                            .child(if self.watch_handle.is_some() {
                                if self.watch_event_count > 0 {
                                    format!(
                                        "{} ({})",
                                        i18n.pick("监控中", "Watching"),
                                        self.watch_event_count
                                    )
                                } else {
                                    i18n.pick("监控中", "Watching").to_string()
                                }
                            } else {
                                i18n.pick("实时监控", "Watch").to_string()
                            })
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, _, _, cx| {
                                    this.toggle_watch(cx);
                                }),
                            ),
                    )
                    .child(
                        Button::new("folder-toggle-sync-bar")
                            .when(self.show_sync_bar, |b| b.secondary())
                            .when(!self.show_sync_bar, |b| b.ghost())
                            .lc_toolbar()
                            .icon(IconName::FolderSync)
                            .label(i18n.pick("同步", "Sync"))
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.show_sync_bar = !this.show_sync_bar;
                                cx.notify();
                            })),
                    ),
            )
    }

    fn render_sync_strip(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let c = self.rt.colors;
        let i18n = self.rt.i18n();
        let selected = self.selected_row().cloned();

        let dir_pill = |id: &'static str, dir: SyncDirection, label: &'static str| {
            let active = self.sync_direction == dir;
            div()
                .id(id)
                .px(px(9.))
                .h(px(BTN_CHIP_H))
                .rounded(px(5.))
                .flex()
                .items_center()
                .cursor_pointer()
                .text_xs()
                .whitespace_nowrap()
                .bg(if active { c.accent_subtle } else { c.surface_panel })
                .text_color(if active { c.accent } else { c.text_secondary })
                .border_1()
                .border_color(if active { c.accent } else { c.border_subtle })
                .hover(|s| s.bg(c.surface_hover))
                .child(label)
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(move |this, _, _, cx| {
                        this.sync_direction = dir;
                        cx.notify();
                    }),
                )
        };

        let can_copy_right = selected
            .as_ref()
            .is_some_and(|r| !r.is_dir && r.left_uri.is_some());
        let can_copy_left = selected
            .as_ref()
            .is_some_and(|r| !r.is_dir && r.right_uri.is_some());
        let can_del_left = selected.as_ref().is_some_and(|r| r.left_uri.is_some());
        let can_del_right = selected.as_ref().is_some_and(|r| r.right_uri.is_some());

        let selected_rel_r = selected.as_ref().map(|r| r.relative_path.clone());
        let selected_rel_l = selected.as_ref().map(|r| r.relative_path.clone());

        h_flex()
            .min_h(px(42.))
            .w_full()
            .px(px(12.))
            .py(px(6.))
            .gap(px(8.))
            .bg(c.surface_panel)
            .items_center()
            .flex_wrap()
            .child(
                h_flex()
                    .gap(px(5.))
                    .items_center()
                    .child(icon_14(IconName::FolderSync, c.accent))
                    .child(dir_pill(
                        "sync-u-r",
                        SyncDirection::UpdateLeftToRight,
                        i18n.pick("更新 → 右", "Update -> R"),
                    ))
                    .child(dir_pill(
                        "sync-u-l",
                        SyncDirection::UpdateRightToLeft,
                        i18n.pick("更新 ← 左", "Update <- L"),
                    ))
                    .child(dir_pill(
                        "sync-m-r",
                        SyncDirection::MirrorLeftToRight,
                        i18n.pick("镜像 → 右", "Mirror -> R"),
                    ))
                    .child(dir_pill(
                        "sync-m-l",
                        SyncDirection::MirrorRightToLeft,
                        i18n.pick("镜像 ← 左", "Mirror <- L"),
                    ))
                    .child(dir_pill(
                        "sync-2w",
                        SyncDirection::TwoWay,
                        i18n.pick("双向同步", "Two-Way"),
                    )),
            )
            .child(div().w(px(1.)).h(px(16.)).bg(c.border_default))
            // Recycle Bin policy toggle
            .child(
                div()
                    .id("sync-toggle-trash")
                    .px(px(9.))
                    .h(px(BTN_CHIP_H))
                    .rounded(px(5.))
                    .flex()
                    .items_center()
                    .gap(px(5.))
                    .cursor_pointer()
                    .text_xs()
                    .whitespace_nowrap()
                    .bg(if self.use_trash {
                        c.surface_elevated
                    } else {
                        c.del_bg
                    })
                    .text_color(if self.use_trash { c.success } else { c.danger })
                    .border_1()
                    .border_color(if self.use_trash {
                        c.border_default
                    } else {
                        c.danger
                    })
                    .child(icon_14(
                        IconName::ShieldCheck,
                        if self.use_trash { c.success } else { c.danger },
                    ))
                    .child(if self.use_trash {
                        i18n.pick("回收站保护", "Recycle Bin")
                    } else {
                        i18n.pick("永久删除", "Permanent Del")
                    })
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, _, _, cx| {
                            this.use_trash = !this.use_trash;
                            cx.notify();
                        }),
                    ),
            )
            // Mandatory Dry-Run preview trigger
            .child(
                Button::new("sync-dry-run-preview")
                    .primary()
                    .lc_action()
                    .icon(IconName::Eye)
                    .label(i18n.pick("预览同步 (Dry-Run)", "Preview Sync (Dry-Run)"))
                    .disabled(self.last_compare.is_none() || self.is_scanning || self.is_syncing)
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.open_dry_run_preview(cx);
                    })),
            )
            .child(div().flex_1())
            // Selected-row actions
            .child(
                h_flex()
                    .gap(px(4.))
                    .items_center()
                    .child(
                        Button::new("row-copy-to-right")
                            .ghost()
                            .lc_toolbar()
                            .icon(IconName::ArrowRight)
                            .label(i18n.pick("拷至右", "To R"))
                            .disabled(!can_copy_right)
                            .on_click(cx.listener(move |this, _, _, cx| {
                                if let Some(rel) = &selected_rel_r {
                                    this.copy_single_row(rel.clone(), RowSide::Left, cx);
                                }
                            })),
                    )
                    .child(
                        Button::new("row-copy-to-left")
                            .ghost()
                            .lc_toolbar()
                            .icon(IconName::ArrowLeft)
                            .label(i18n.pick("拷至左", "To L"))
                            .disabled(!can_copy_left)
                            .on_click(cx.listener(move |this, _, _, cx| {
                                if let Some(rel) = &selected_rel_l {
                                    this.copy_single_row(rel.clone(), RowSide::Right, cx);
                                }
                            })),
                    )
                    .child(
                        Button::new("row-trash-left")
                            .ghost()
                            .lc_toolbar()
                            .icon(IconName::Trash)
                            .label(i18n.pick("删左", "Del L"))
                            .disabled(!can_del_left)
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.delete_selected_to_recycle_bin(RowSide::Left, cx);
                            })),
                    )
                    .child(
                        Button::new("row-trash-right")
                            .ghost()
                            .lc_toolbar()
                            .icon(IconName::Trash)
                            .label(i18n.pick("删右", "Del R"))
                            .disabled(!can_del_right)
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.delete_selected_to_recycle_bin(RowSide::Right, cx);
                            })),
                    ),
            )
    }

    fn render_table_header(&self) -> impl IntoElement {
        let c = self.rt.colors;
        let i18n = self.rt.i18n();

        h_flex()
            .h(px(28.))
            .w_full()
            .bg(c.surface_toolbar)
            .items_center()
            .text_xs()
            .font_weight(FontWeight::MEDIUM)
            .text_color(c.text_secondary)
            .child(
                h_flex()
                    .flex_1()
                    .min_w_0()
                    .px(px(12.))
                    .gap(px(6.))
                    .items_center()
                    .child(status_dot(c.del_gutter))
                    .child(
                        div()
                            .truncate()
                            .child(i18n.pick("左侧路径 / 文件名", "Left Path / Name")),
                    ),
            )
            .child(
                div()
                    .w(px(76.))
                    .flex_shrink_0()
                    .px(px(6.))
                    .text_right()
                    .whitespace_nowrap()
                    .child(i18n.pick("大小", "Size")),
            )
            .child(
                div()
                    .w(px(126.))
                    .flex_shrink_0()
                    .px(px(6.))
                    .whitespace_nowrap()
                    .child(i18n.pick("修改时间", "Modified")),
            )
            .child(hairline_v(&c))
            .child(
                div()
                    .w(px(184.))
                    .flex_shrink_0()
                    .px(px(6.))
                    .text_center()
                    .child(i18n.pick("差异状态 / 拷贝", "Diff Status / Copy")),
            )
            .child(hairline_v(&c))
            .child(
                h_flex()
                    .flex_1()
                    .min_w_0()
                    .px(px(12.))
                    .gap(px(6.))
                    .items_center()
                    .child(status_dot(c.add_gutter))
                    .child(
                        div()
                            .truncate()
                            .child(i18n.pick("右侧路径 / 文件名", "Right Path / Name")),
                    ),
            )
            .child(
                div()
                    .w(px(76.))
                    .flex_shrink_0()
                    .px(px(6.))
                    .text_right()
                    .whitespace_nowrap()
                    .child(i18n.pick("大小", "Size")),
            )
            .child(
                div()
                    .w(px(126.))
                    .flex_shrink_0()
                    .px(px(6.))
                    .whitespace_nowrap()
                    .child(i18n.pick("修改时间", "Modified")),
            )
            .child(diff_scrollbar_header_cap(&c))
    }

    fn render_empty_state(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let c = self.rt.colors;
        let i18n = self.rt.i18n();

        v_flex()
            .flex_1()
            .items_center()
            .justify_center()
            .p(px(24.))
            .bg(c.surface_editor)
            .child(
                v_flex()
                    .w(px(520.))
                    .p(px(20.))
                    .gap(px(14.))
                    .rounded(px(8.))
                    .bg(c.surface_panel)
                    .border_1()
                    .border_color(c.border_default)
                    .child(
                        h_flex()
                            .gap(px(8.))
                            .items_center()
                            .child(icon_16(
                                if self.is_sync_mode {
                                    IconName::FolderSync
                                } else {
                                    IconName::FolderOpen
                                },
                                c.accent,
                            ))
                            .child(
                                div()
                                    .text_sm()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(c.text_primary)
                                    .child(if self.is_sync_mode {
                                        i18n.pick("文件夹同步 (Dry-Run 安全引擎)", "Folder Sync (Dry-Run Engine)")
                                    } else {
                                        i18n.pick("文件夹对比与 VFS 浏览", "Folder Compare & VFS Browser")
                                    }),
                            ),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(c.text_secondary)
                            .child(i18n.pick(
                                "在上方路径栏输入本地目录、ZIP/TAR/TAR.GZ/BZ2/XZ/ZST/7z/RAR/Docker OCI 归档、SFTP 或 Git 引用，支持跨协议并行 BLAKE3 对比与回收站安全同步。",
                                "Enter local folders, ZIP/TAR/TAR.GZ/BZ2/XZ/ZST/7z/RAR/Docker OCI archives, SFTP paths, or Git refs above for parallel BLAKE3 comparison and Recycle-Bin protected sync.",
                            )),
                    )
                    .when_some(self.last_error.clone(), |el, err| {
                        el.child(
                            div()
                                .px(px(10.))
                                .py(px(8.))
                                .rounded(px(6.))
                                .bg(c.del_bg)
                                .border_1()
                                .border_color(c.danger)
                                .text_xs()
                                .text_color(c.del_fg)
                                .child(err),
                        )
                    })
                    .child(
                        h_flex()
                            .gap(px(8.))
                            .child(
                                Button::new("folder-demo-workspace")
                                    .primary()
                                    .lc_action()
                                    .icon(IconName::Play)
                                    .label(i18n.pick("快速对比工作区目录", "Compare Workspace Crates"))
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.load_workspace_demo(window, cx);
                                    })),
                            )
                            .child(
                                Button::new("folder-demo-git")
                                    .secondary()
                                    .lc_action()
                                    .icon(IconName::GitCompareArrows)
                                    .label(i18n.pick("对比 Git HEAD ↔ 工作区", "Compare Git HEAD <-> Worktree"))
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.load_git_head_vs_worktree(window, cx);
                                    })),
                            ),
                    )
                    .child(hairline_h(&c))
                    .child(
                        v_flex()
                            .gap(px(4.))
                            .text_xs()
                            .text_color(c.text_muted)
                            .child("file:///E:/project/left")
                            .child("zip:///E:/bundle.zip!/   |   tar:///E:/image.tar!/")
                            .child("7z:///E:/pack.7z!/       |   rar:///E:/backup.rar!/")
                            .child("git:///E:/repo@main!/    |   sftp://user@host:22/srv/app"),
                    ),
            )
    }

    fn render_tree_list(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let c = self.rt.colors;
        let i18n = self.rt.i18n();
        let row_count = self.visible_rows.len();

        if row_count == 0 {
            return v_flex()
                .flex_1()
                .items_center()
                .justify_center()
                .bg(c.surface_editor)
                .child(
                    div()
                        .text_xs()
                        .text_color(c.text_muted)
                        .child(if self.is_scanning {
                            i18n.pick("正在并行扫描目录树...", "Scanning folder tree in parallel...")
                        } else {
                            i18n.pick("当前筛选条件下没有匹配条目", "No items match the current filter")
                        }),
                )
                .into_any_element();
        }

        let cursor_ratio = self
            .selected_visible_ix
            .map(|ix| ((ix as f32 + 0.5) / row_count as f32).clamp(0.0, 1.0));

        h_flex()
            .flex_1()
            .w_full()
            .min_h_0()
            .overflow_hidden()
            .bg(c.surface_editor)
            .child(
                div().flex_1().min_w_0().h_full().overflow_hidden().child(
                    uniform_list(
                        "folder-diff-tree-list",
                        row_count,
                        cx.processor(|this, range: std::ops::Range<usize>, _window, cx| {
                            let c = this.rt.colors;
                            let locale = this.rt.locale;
                            let i18n = this.rt.i18n();
                            let mut items = Vec::with_capacity(range.len());

                            for idx in range {
                                let Some(row) = this.visible_rows.get(idx).cloned() else {
                                    continue;
                                };
                                let is_selected = this
                                    .selected_path
                                    .as_deref()
                                    .is_some_and(|s| s == row.relative_path);
                    let row_bg = row_background(&row, is_selected, idx, &c);
                    let status_color = item_status_color(row.status, &c);
                    let indent = px(14. * row.depth as f32);

                    let left_present = row.left_uri.is_some();
                    let right_present = row.right_uri.is_some();
                    let row_for_click = row.clone();
                    let rel_for_toggle = row.relative_path.clone();
                    let rel_for_copy_r = row.relative_path.clone();
                    let rel_for_copy_l = row.relative_path.clone();

                    let entry_icon = if row.is_dir {
                        if row.is_collapsed {
                            IconName::Folder
                        } else {
                            IconName::FolderOpen
                        }
                    } else if row.is_archive {
                        IconName::FileArchive
                    } else {
                        IconName::File
                    };

                    let show_left_chevron = row.is_dir && row.has_children && left_present;
                    let show_right_chevron =
                        row.is_dir && row.has_children && !left_present && right_present;
                    let rel_for_right_toggle = rel_for_toggle.clone();

                    let left_name_cell = h_flex()
                        .flex_1()
                        .min_w_0()
                        .h_full()
                        .px(px(8.))
                        .pl(px(8.) + indent)
                        .gap(px(5.))
                        .items_center()
                        .overflow_hidden()
                        .child(if show_left_chevron {
                            div()
                                .id(("chevron-l", idx))
                                .w(px(16.))
                                .h(px(16.))
                                .flex()
                                .items_center()
                                .justify_center()
                                .flex_shrink_0()
                                .cursor_pointer()
                                .child(icon_12(
                                    if row.is_collapsed {
                                        IconName::ChevronRight
                                    } else {
                                        IconName::ChevronDown
                                    },
                                    c.text_muted,
                                ))
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(move |view, _, _, cx| {
                                        cx.stop_propagation();
                                        view.toggle_dir_collapse(&rel_for_toggle, cx);
                                    }),
                                )
                                .into_any_element()
                        } else {
                            div().w(px(16.)).flex_shrink_0().into_any_element()
                        })
                        .when(left_present, |el| {
                            el.child(icon_14(
                                entry_icon,
                                if row.is_dir { c.accent } else { status_color },
                            ))
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(if row.status == ItemStatus::LeftOnly {
                                        c.del_fg
                                    } else {
                                        c.text_primary
                                    })
                                    .truncate()
                                    .child(row.name.clone()),
                            )
                            .when(row.is_archive, |e| {
                                e.child(archive_pill(&row.name, &row.relative_path, &c))
                            })
                        })
                        .when(!left_present, |el| {
                            el.child(
                                div()
                                    .text_xs()
                                    .text_color(c.text_disabled)
                                    .child("—"),
                            )
                        });

                    let right_name_cell = h_flex()
                        .flex_1()
                        .min_w_0()
                        .h_full()
                        .px(px(8.))
                        .pl(px(8.) + indent)
                        .gap(px(5.))
                        .items_center()
                        .overflow_hidden()
                        .child(if show_right_chevron {
                            div()
                                .id(("chevron-r", idx))
                                .w(px(16.))
                                .h(px(16.))
                                .flex()
                                .items_center()
                                .justify_center()
                                .flex_shrink_0()
                                .cursor_pointer()
                                .child(icon_12(
                                    if row.is_collapsed {
                                        IconName::ChevronRight
                                    } else {
                                        IconName::ChevronDown
                                    },
                                    c.text_muted,
                                ))
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(move |view, _, _, cx| {
                                        cx.stop_propagation();
                                        view.toggle_dir_collapse(&rel_for_right_toggle, cx);
                                    }),
                                )
                                .into_any_element()
                        } else {
                            div().w(px(16.)).flex_shrink_0().into_any_element()
                        })
                        .when(right_present, |el| {
                            el.child(icon_14(
                                entry_icon,
                                if row.is_dir { c.accent } else { status_color },
                            ))
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(if row.status == ItemStatus::RightOnly {
                                        c.add_fg
                                    } else {
                                        c.text_primary
                                    })
                                    .truncate()
                                    .child(row.name.clone()),
                            )
                            .when(row.is_archive, |e| {
                                e.child(archive_pill(&row.name, &row.relative_path, &c))
                            })
                        })
                        .when(!right_present, |el| {
                            el.child(
                                div()
                                    .text_xs()
                                    .text_color(c.text_disabled)
                                    .child("—"),
                            )
                        });

                    let can_quick_r = !row.is_dir
                        && left_present
                        && row.status.is_difference();
                    let can_quick_l = !row.is_dir
                        && right_present
                        && row.status.is_difference();

                    let center_cell = h_flex()
                        .w(px(184.))
                        .flex_shrink_0()
                        .h_full()
                        .px(px(5.))
                        .gap(px(4.))
                        .items_center()
                        .justify_between()
                        .child(if can_quick_r {
                            div()
                                .id(("qcopy-r", idx))
                                .w(px(22.))
                                .h(px(22.))
                                .rounded(px(4.))
                                .flex()
                                .items_center()
                                .justify_center()
                                .flex_shrink_0()
                                .cursor_pointer()
                                .hover(|s| s.bg(c.surface_active))
                                .child(icon_12(IconName::ArrowRight, c.accent))
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(move |view, _, _, cx| {
                                        cx.stop_propagation();
                                        view.copy_single_row(
                                            rel_for_copy_r.clone(),
                                            RowSide::Left,
                                            cx,
                                        );
                                    }),
                                )
                                .into_any_element()
                        } else {
                            div().w(px(22.)).flex_shrink_0().into_any_element()
                        })
                        .child(
                            div()
                                .flex_1()
                                .flex()
                                .items_center()
                                .justify_center()
                                .child(render_folder_status_badge(row.status, locale, i18n, &c)),
                        )
                        .child(if can_quick_l {
                            div()
                                .id(("qcopy-l", idx))
                                .w(px(22.))
                                .h(px(22.))
                                .rounded(px(4.))
                                .flex()
                                .items_center()
                                .justify_center()
                                .flex_shrink_0()
                                .cursor_pointer()
                                .hover(|s| s.bg(c.surface_active))
                                .child(icon_12(IconName::ArrowLeft, c.accent))
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(move |view, _, _, cx| {
                                        cx.stop_propagation();
                                        view.copy_single_row(
                                            rel_for_copy_l.clone(),
                                            RowSide::Right,
                                            cx,
                                        );
                                    }),
                                )
                                .into_any_element()
                        } else {
                            div().w(px(22.)).flex_shrink_0().into_any_element()
                        });

                    let el = h_flex()
                        .id(("folder-row", idx))
                        .h(px(28.))
                        .w_full()
                        .bg(row_bg)
                        .border_b_1()
                        .border_color(c.border_subtle)
                        .items_center()
                        .cursor_pointer()
                        .hover(|s| s.bg(c.surface_hover))
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(move |view, ev: &MouseDownEvent, _, cx| {
                                view.selected_path = Some(row_for_click.relative_path.clone());
                                view.selected_visible_ix = Some(idx);
                                if ev.click_count >= 2 {
                                    view.open_row_compare(&row_for_click, cx);
                                } else {
                                    cx.emit(ViewEvent::UpdateAiContext {
                                        label: row_for_click.relative_path.clone(),
                                        diff_text: format!(
                                            "Path: {}\nStatus: {:?}\nDetail: {}\nLeft size: {:?}\nRight size: {:?}",
                                            row_for_click.relative_path,
                                            row_for_click.status,
                                            row_for_click.detail,
                                            row_for_click.left_size,
                                            row_for_click.right_size
                                        ),
                                    });
                                    cx.notify();
                                }
                            }),
                        )
                        .child(left_name_cell)
                        .child(
                            div()
                                .w(px(76.))
                                .flex_shrink_0()
                                .px(px(6.))
                                .text_xs()
                                .text_right()
                                .whitespace_nowrap()
                                .text_color(c.text_muted)
                                .child(
                                    row.left_size
                                        .filter(|_| !row.is_dir)
                                        .map(format_bytes)
                                        .unwrap_or_default(),
                                ),
                        )
                        .child(
                            div()
                                .w(px(126.))
                                .flex_shrink_0()
                                .px(px(6.))
                                .text_xs()
                                .whitespace_nowrap()
                                .text_color(c.text_muted)
                                .child(format_mtime(row.left_modified)),
                        )
                        .child(hairline_v(&c))
                        .child(center_cell)
                        .child(hairline_v(&c))
                        .child(right_name_cell)
                        .child(
                            div()
                                .w(px(76.))
                                .flex_shrink_0()
                                .px(px(6.))
                                .text_xs()
                                .text_right()
                                .whitespace_nowrap()
                                .text_color(c.text_muted)
                                .child(
                                    row.right_size
                                        .filter(|_| !row.is_dir)
                                        .map(format_bytes)
                                        .unwrap_or_default(),
                                ),
                        )
                        .child(
                            div()
                                .w(px(126.))
                                .flex_shrink_0()
                                .px(px(6.))
                                .text_xs()
                                .whitespace_nowrap()
                                .text_color(c.text_muted)
                                .child(format_mtime(row.right_modified)),
                        );

                    items.push(el);
                }

                items
            }),
        )
        .track_scroll(&self.list_scroll)
        .size_full(),
                ),
            )
            .child(render_diff_scrollbar(
                "folder-diff-scrollbar",
                &self.list_scroll,
                &self.list_scrollbar_state,
                row_count,
                28.0,
                Arc::clone(&self.cached_list_segments),
                cursor_ratio,
                &c,
                cx,
            ))
            .into_any_element()
    }

    fn render_dry_run_modal(&self, plan: &SyncPlan, cx: &mut Context<Self>) -> impl IntoElement {
        let c = self.rt.colors;
        let i18n = self.rt.i18n();
        let s = &plan.summary;
        let action_count = plan.actions.len();
        let copies = s.copy_to_right + s.copy_to_left;
        let updates = s.update_right + s.update_left;
        let deletes = s.delete_right + s.delete_left;
        let can_execute = !plan.is_empty() && !self.is_syncing;

        let stat_card = |label: &'static str, value: String, tone: Hsla| {
            v_flex()
                .flex_1()
                .px(px(10.))
                .py(px(8.))
                .gap(px(2.))
                .rounded(px(6.))
                .bg(c.surface_panel)
                .border_1()
                .border_color(c.border_default)
                .child(div().text_xs().text_color(c.text_secondary).child(label))
                .child(
                    div()
                        .text_sm()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(tone)
                        .child(value),
                )
        };

        div()
            .id("sync-dry-run-scrim")
            .absolute()
            .inset_0()
            .bg(c.modal_scrim())
            .flex()
            .items_center()
            .justify_center()
            .p(px(24.))
            .on_mouse_down(MouseButton::Left, |_, _, cx| {
                cx.stop_propagation();
            })
            .child(
                v_flex()
                    .w(px(740.))
                    .max_h(px(560.))
                    .rounded(px(8.))
                    .bg(c.surface_elevated)
                    .border_1()
                    .border_color(c.border_strong)
                    .overflow_hidden()
                    // Modal Header
                    .child(
                        h_flex()
                            .h(px(44.))
                            .px(px(16.))
                            .bg(c.surface_panel)
                            .items_center()
                            .justify_between()
                            .child(
                                h_flex()
                                    .gap(px(8.))
                                    .items_center()
                                    .child(icon_16(IconName::ShieldCheck, c.accent))
                                    .child(
                                        div()
                                            .text_sm()
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(c.text_primary)
                                            .child(i18n.pick(
                                                "同步变更预览 (Dry-Run)",
                                                "Sync Change Preview (Dry-Run)",
                                            )),
                                    )
                                    .child(
                                        div()
                                            .px(px(6.))
                                            .py(px(2.))
                                            .rounded(px(4.))
                                            .bg(c.accent_subtle)
                                            .text_xs()
                                            .text_color(c.accent)
                                            .child(direction_label(plan.direction, i18n)),
                                    ),
                            )
                            .child(
                                Button::new("dry-run-close-x")
                                    .ghost()
                                    .lc_icon_sm()
                                    .icon(IconName::X)
                                    .disabled(self.is_syncing)
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.pending_sync_plan = None;
                                        this.cached_modal_segments = Arc::from([]);
                                        cx.notify();
                                    })),
                            ),
                    )
                    .child(hairline_h(&c))
                    // Safety Banner
                    .child(
                        h_flex()
                            .px(px(16.))
                            .py(px(8.))
                            .gap(px(8.))
                            .items_center()
                            .bg(if plan.use_trash { c.surface_toolbar } else { c.del_bg })
                            .child(icon_14(
                                if plan.use_trash {
                                    IconName::ShieldCheck
                                } else {
                                    IconName::TriangleAlert
                                },
                                if plan.use_trash { c.success } else { c.danger },
                            ))
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(if plan.use_trash {
                                        c.text_primary
                                    } else {
                                        c.del_fg
                                    })
                                    .child(if plan.use_trash {
                                        i18n.pick(
                                            "所有删除与覆盖的旧文件默认移至系统回收站，不会直接永久抹除。",
                                            "All deleted and overwritten files move to the OS Recycle Bin by default.",
                                        )
                                    } else {
                                        i18n.pick(
                                            "注意：当前已关闭回收站保护，删除操作将永久移除目标文件！",
                                            "Warning: Recycle Bin protection is disabled; deletions are permanent!",
                                        )
                                    }),
                            ),
                    )
                    .child(hairline_h(&c))
                    // Summary stat tiles
                    .child(
                        h_flex()
                            .p(px(12.))
                            .gap(px(8.))
                            .child(stat_card(
                                i18n.pick("新增拷贝", "Copy New"),
                                format!("{} ({})", copies, format_bytes(s.total_bytes_to_copy)),
                                c.add_fg,
                            ))
                            .child(stat_card(
                                i18n.pick("更新覆盖", "Update"),
                                format!("{updates} (+{} dir)", s.create_dirs),
                                c.mod_fg,
                            ))
                            .child(stat_card(
                                i18n.pick("删除条目", "Delete"),
                                format!("{} ({})", deletes, format_bytes(s.total_bytes_to_delete)),
                                c.del_fg,
                            ))
                            .child(stat_card(
                                i18n.pick("冲突跳过", "Conflicts"),
                                s.conflicts.to_string(),
                                if s.conflicts > 0 {
                                    c.warning
                                } else {
                                    c.text_secondary
                                },
                            )),
                    )
                    .child(hairline_h(&c))
                    // Scrollable planned actions list
                    .child(if action_count == 0 {
                        v_flex()
                            .h(px(160.))
                            .items_center()
                            .justify_center()
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(c.text_muted)
                                    .child(i18n.pick(
                                        "两侧目录已处于同步状态，无需执行变更。",
                                        "Both folders are already synchronized — no actions needed.",
                                    )),
                            )
                            .into_any_element()
                    } else {
                        h_flex()
                            .h(px(240.))
                            .w_full()
                            .overflow_hidden()
                            .bg(c.surface_editor)
                            .child(
                                div().flex_1().min_w_0().h_full().overflow_hidden().child(
                                    uniform_list(
                                        "dry-run-actions-list",
                                        action_count,
                                        cx.processor(|this, range: std::ops::Range<usize>, _window, _cx| {
                                let c = this.rt.colors;
                                let i18n = this.rt.i18n();
                                let mut rows = Vec::with_capacity(range.len());
                                let Some(plan) = &this.pending_sync_plan else {
                                    return rows;
                                };
                                for idx in range {
                                    let Some(action) = plan.actions.get(idx) else {
                                        continue;
                                    };
                                    let (tag, tone) = sync_action_style(action, i18n, &c);
                                    rows.push(
                                        h_flex()
                                            .h(px(28.))
                                            .w_full()
                                            .px(px(12.))
                                            .gap(px(8.))
                                            .items_center()
                                            .bg(if idx % 2 == 0 {
                                                c.surface_editor
                                            } else {
                                                c.surface_panel
                                            })
                                            .border_b_1()
                                            .border_color(c.border_subtle)
                                            .child(
                                                div()
                                                    .w(px(108.))
                                                    .flex_shrink_0()
                                                    .px(px(6.))
                                                    .py(px(2.))
                                                    .rounded(px(4.))
                                                    .bg(c.surface_toolbar)
                                                    .text_xs()
                                                    .whitespace_nowrap()
                                                    .text_color(tone)
                                                    .child(tag),
                                            )
                                            .child(
                                                div()
                                                    .flex_1()
                                                    .text_xs()
                                                    .text_color(c.text_primary)
                                                    .truncate()
                                                    .child(action.relative_path.clone()),
                                            )
                                            .child(
                                                div()
                                                    .w(px(72.))
                                                    .text_xs()
                                                    .text_right()
                                                    .text_color(c.text_muted)
                                                    .child(if action.is_dir {
                                                        "DIR".to_string()
                                                    } else {
                                                        format_bytes(action.bytes)
                                                    }),
                                            ),
                                    );
                                }
                                rows
                            }),
                        )
                        .track_scroll(&self.modal_scroll)
                        .size_full(),
                                ),
                            )
                            .child(render_diff_scrollbar(
                                "folder-modal-scrollbar",
                                &self.modal_scroll,
                                &self.modal_scrollbar_state,
                                action_count,
                                28.0,
                                Arc::clone(&self.cached_modal_segments),
                                None,
                                &c,
                                cx,
                            ))
                            .into_any_element()
                    })
                    .child(hairline_h(&c))
                    // Modal Footer
                    .child(
                        h_flex()
                            .h(px(48.))
                            .px(px(16.))
                            .bg(c.surface_panel)
                            .items_center()
                            .justify_between()
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(c.text_secondary)
                                    .child(if self.is_syncing {
                                        i18n.pick("正在执行同步，请稍候...", "Executing sync...")
                                            .to_string()
                                    } else {
                                        format!(
                                            "{}: {} ({})",
                                            i18n.pick("待执行操作总数", "Planned actions"),
                                            s.total_actions,
                                            format_bytes(s.total_bytes)
                                        )
                                    }),
                            )
                            .child(
                                h_flex()
                                    .gap(px(8.))
                                    .child(
                                        Button::new("dry-run-cancel")
                                            .ghost()
                                            .lc_toolbar()
                                            .label(i18n.pick("取消", "Cancel"))
                                            .disabled(self.is_syncing)
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                this.pending_sync_plan = None;
                                                this.cached_modal_segments = Arc::from([]);
                                                cx.notify();
                                            })),
                                    )
                                    .child(
                                        Button::new("dry-run-confirm-execute")
                                            .primary()
                                            .lc_action()
                                            .icon(IconName::Check)
                                            .label(i18n.pick("确认执行同步", "Confirm & Execute Sync"))
                                            .disabled(!can_execute)
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                this.confirm_and_execute_sync(cx);
                                            })),
                                    ),
                            ),
                    ),
            )
    }
}

impl Render for FolderView {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let c = self.rt.colors;
        let has_result = self.last_compare.is_some();
        let modal_plan = self.pending_sync_plan.clone();

        div()
            .relative()
            .size_full()
            .bg(c.surface_editor)
            .child(
                v_flex()
                    .size_full()
                    .child(self.render_path_bar(cx))
                    .child(hairline_h(&c))
                    .child(self.render_toolbar(cx))
                    .child(hairline_h(&c))
                    .when(self.show_sync_bar, |el| {
                        el.child(self.render_sync_strip(cx))
                            .when_some(self.last_sync_summary.clone(), |inner, summary| {
                                inner
                                    .child(hairline_h(&c))
                                    .child(
                                        h_flex()
                                            .h(px(32.))
                                            .w_full()
                                            .px(px(12.))
                                            .gap(px(6.))
                                            .bg(c.surface_toolbar)
                                            .items_center()
                                            .justify_between()
                                            .child(
                                                h_flex()
                                                    .gap(px(6.))
                                                    .items_center()
                                                    .overflow_hidden()
                                                    .child(icon_14(IconName::Check, c.success))
                                                    .child(
                                                        div()
                                                            .text_xs()
                                                            .text_color(c.text_secondary)
                                                            .truncate()
                                                            .child(summary),
                                                    ),
                                            )
                                            .child(
                                                Button::new("dismiss-sync-summary")
                                                    .ghost()
                                                    .lc_icon_sm()
                                                    .icon(IconName::X)
                                                    .on_click(cx.listener(|this, _, _, cx| {
                                                        this.last_sync_summary = None;
                                                        cx.notify();
                                                    })),
                                            ),
                                    )
                            })
                            .child(hairline_h(&c))
                    })
                    .child(if has_result {
                        v_flex()
                            .flex_1()
                            .w_full()
                            .overflow_hidden()
                            .child(self.render_table_header())
                            .child(hairline_h(&c))
                            .child(self.render_tree_list(cx))
                            .into_any_element()
                    } else {
                        self.render_empty_state(cx).into_any_element()
                    }),
            )
            .when_some(modal_plan, |el, plan| {
                el.child(self.render_dry_run_modal(&plan, cx))
            })
    }
}

fn build_folder_list_segments(rows: &[VisibleTreeRow]) -> Arc<[DiffTrackSegment]> {
    Arc::from(segments_from_statuses(
        rows.len(),
        rows.iter().map(|r| match r.status {
            ItemStatus::LeftOnly => Some(DiffTrackKind::Removed),
            ItemStatus::RightOnly => Some(DiffTrackKind::Added),
            ItemStatus::LeftNewer
            | ItemStatus::RightNewer
            | ItemStatus::Different
            | ItemStatus::BinaryDifferent => Some(DiffTrackKind::Modified),
            ItemStatus::Error => Some(DiffTrackKind::Conflict),
            ItemStatus::Equal
            | ItemStatus::ContentEqual
            | ItemStatus::Pending
            | ItemStatus::Filtered => None,
        }),
    ))
}

fn build_sync_modal_segments(plan: &SyncPlan) -> Arc<[DiffTrackSegment]> {
    Arc::from(segments_from_statuses(
        plan.actions.len(),
        plan.actions.iter().map(|a| match a.kind {
            SyncActionKind::CopyToRight
            | SyncActionKind::CopyToLeft
            | SyncActionKind::CreateDirRight
            | SyncActionKind::CreateDirLeft => Some(DiffTrackKind::Added),
            SyncActionKind::UpdateRight | SyncActionKind::UpdateLeft => {
                Some(DiffTrackKind::Modified)
            }
            SyncActionKind::DeleteRight | SyncActionKind::DeleteLeft => {
                Some(DiffTrackKind::Removed)
            }
            SyncActionKind::Conflict => Some(DiffTrackKind::Conflict),
        }),
    ))
}

fn collect_archive_rel_paths(node: &FolderDiffNode, out: &mut HashSet<String>) {
    if !node.is_dir
        && looks_like_archive(
            &node.name,
            &node.relative_path,
            node.left.as_ref().map(|l| &l.uri),
            node.right.as_ref().map(|r| &r.uri),
        )
    {
        out.insert(node.relative_path.clone());
    }
    for child in &node.children {
        collect_archive_rel_paths(child, out);
    }
}

fn collect_visible_rows(
    node: &FolderDiffNode,
    depth: usize,
    collapsed: &HashSet<String>,
    archive_rel_paths: &HashSet<String>,
    filter: StatusFilter,
    out: &mut Vec<VisibleTreeRow>,
) {
    if !node_matches_filter(node, filter) {
        return;
    }

    let is_collapsed = node.is_dir && collapsed.contains(&node.relative_path);
    let is_archive = !node.is_dir && archive_rel_paths.contains(&node.relative_path);

    out.push(VisibleTreeRow {
        depth,
        name: node.name.clone(),
        relative_path: node.relative_path.clone(),
        is_dir: node.is_dir,
        is_collapsed,
        has_children: !node.children.is_empty(),
        status: node.status,
        left_size: node.left.as_ref().map(|l| l.size),
        right_size: node.right.as_ref().map(|r| r.size),
        left_modified: node.left.as_ref().and_then(|l| l.modified),
        right_modified: node.right.as_ref().and_then(|r| r.modified),
        left_uri: node.left.as_ref().map(|l| l.uri.clone()),
        right_uri: node.right.as_ref().map(|r| r.uri.clone()),
        detail: node.detail.clone(),
        is_archive,
    });

    if node.is_dir && !is_collapsed {
        for child in &node.children {
            collect_visible_rows(child, depth + 1, collapsed, archive_rel_paths, filter, out);
        }
    }
}

fn node_matches_filter(node: &FolderDiffNode, filter: StatusFilter) -> bool {
    match filter {
        StatusFilter::All => true,
        StatusFilter::DifferencesOnly => {
            if node.is_dir {
                node.status.is_difference() || node.counts.total_differences() > 0
            } else {
                node.status.is_difference()
            }
        }
        StatusFilter::OrphansOnly => {
            if node.is_dir {
                node.status.is_orphan() || (node.counts.left_only + node.counts.right_only) > 0
            } else {
                node.status.is_orphan()
            }
        }
        StatusFilter::EqualOnly => {
            if node.is_dir {
                node.counts.same > 0 || matches!(node.status, ItemStatus::Equal | ItemStatus::ContentEqual)
            } else {
                matches!(node.status, ItemStatus::Equal | ItemStatus::ContentEqual)
            }
        }
    }
}

fn collect_all_dir_paths(node: &FolderDiffNode, out: &mut HashSet<String>) {
    for child in &node.children {
        if child.is_dir {
            out.insert(child.relative_path.clone());
            collect_all_dir_paths(child, out);
        }
    }
}

fn is_oci_sha256_blob(relative_path: &str, name: &str) -> bool {
    if name.len() != 64 || !name.bytes().all(|b| b.is_ascii_hexdigit()) {
        return false;
    }
    let norm = relative_path.replace('\\', "/");
    norm.starts_with("blobs/sha256/") || norm.contains("/blobs/sha256/")
}

fn looks_like_archive(
    name: &str,
    relative_path: &str,
    left_uri: Option<&VfsUri>,
    right_uri: Option<&VfsUri>,
) -> bool {
    let p = Path::new(name);
    if VfsUri::is_archive_file_path(p) {
        return true;
    }
    if p.extension().is_none() {
        let local_magic = left_uri
            .and_then(VfsUri::local_path)
            .is_some_and(|lp| detect_archive_uri_by_magic(lp).is_some())
            || right_uri
                .and_then(VfsUri::local_path)
                .is_some_and(|rp| detect_archive_uri_by_magic(rp).is_some());
        if local_magic {
            return true;
        }
        let is_virtual = left_uri.is_some_and(|u| u.local_path().is_none())
            || right_uri.is_some_and(|u| u.local_path().is_none());
        if is_virtual && is_oci_sha256_blob(relative_path, name) {
            return true;
        }
    }
    false
}

fn is_single_compressed_text_name(name: &str) -> bool {
    if !VfsUri::is_single_compressed_path(Path::new(name)) {
        return false;
    }
    let stripped = strip_single_compressed_suffix(name);
    if stripped == name || VfsUri::is_archive_file_path(Path::new(stripped)) {
        return false;
    }
    let Some((_, ext)) = stripped.rsplit_once('.') else {
        return false;
    };
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "html"
            | "htm"
            | "js"
            | "mjs"
            | "cjs"
            | "ts"
            | "tsx"
            | "jsx"
            | "css"
            | "scss"
            | "less"
            | "svg"
            | "xml"
            | "json"
            | "jsonc"
            | "yaml"
            | "yml"
            | "toml"
            | "sql"
            | "txt"
            | "md"
            | "log"
            | "csv"
            | "tsv"
            | "ini"
            | "conf"
            | "cfg"
            | "properties"
            | "sh"
            | "py"
            | "rs"
            | "java"
            | "kt"
            | "go"
            | "c"
            | "cpp"
            | "h"
            | "hpp"
            | "cs"
            | "php"
            | "rb"
            | "vue"
            | "map"
    )
}

fn strip_single_compressed_suffix(name: &str) -> &str {
    for suffix in [".gz", ".bz2", ".xz", ".zst"] {
        if name.len() > suffix.len()
            && name[name.len() - suffix.len()..].eq_ignore_ascii_case(suffix)
        {
            return &name[..name.len() - suffix.len()];
        }
    }
    name
}

fn looks_like_json_file(path: &Path) -> bool {
    let Ok(mut file) = std::fs::File::open(path) else {
        return false;
    };
    let mut buf = [0u8; 256];
    let Ok(n) = std::io::Read::read(&mut file, &mut buf) else {
        return false;
    };
    let slice = &buf[..n];
    let first = slice.iter().copied().find(|b| !b.is_ascii_whitespace());
    matches!(first, Some(b'{' | b'['))
}

fn fnv1a_128_hex(input: &str) -> String {
    let mut h1: u64 = 0xcbf2_9ce4_8422_2325;
    let mut h2: u64 = 0x8422_2325_cbf2_9ce4;
    for &b in input.as_bytes() {
        h1 ^= u64::from(b);
        h1 = h1.wrapping_mul(0x0100_0000_01b3);
        h2 = h2.wrapping_mul(0x0100_0000_01b3);
        h2 ^= u64::from(b);
    }
    format!("{h1:016x}{h2:016x}")
}

fn sanitize_cache_filename(raw: &str) -> String {
    let clean: String = raw
        .chars()
        .map(|ch| {
            if matches!(ch, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*') || ch.is_control()
            {
                '_'
            } else {
                ch
            }
        })
        .collect();
    let trimmed = clean.trim_matches([' ', '.']);
    if trimmed.is_empty() {
        "entry.bin".to_string()
    } else {
        trimmed.to_string()
    }
}

fn source_archive_stamp(uri: &VfsUri) -> String {
    let archive_path = match uri {
        VfsUri::Zip { archive, .. }
        | VfsUri::Tar { archive, .. }
        | VfsUri::SevenZ { archive, .. }
        | VfsUri::Rar { archive, .. } => Some(archive.as_path()),
        _ => None,
    };
    let Some(path) = archive_path else {
        return String::new();
    };
    let Ok(meta) = std::fs::metadata(path) else {
        return String::new();
    };
    let nanos = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("|{}:{nanos}", meta.len())
}

/// Stream-materialize a virtual [`VfsUri`] into a deterministic local cache path under
/// `<temp_dir>/LovelyCompare/vfs-cache/<hash>/<filename>` so nested archive drill-down and
/// local-path forensic views (`BinaryView`, `ApkView`, `SqliteView`, `DocView`, `AudioView`,
/// `ImageView`) work seamlessly on entries inside `.tar` / `.zip` / `.7z` / `.rar` containers.
fn materialize_vfs_uri_to_cache(router: &VfsRouter, uri: &VfsUri) -> lc_vfs::VfsResult<PathBuf> {
    if let Some(local) = uri.local_path() {
        return Ok(local.to_path_buf());
    }

    let expected_size = router.stat(uri).ok().map(|m| m.size);
    let key = format!("{}{}", uri, source_archive_stamp(uri));
    let dir_hash = fnv1a_128_hex(&key);
    let file_name = sanitize_cache_filename(uri.file_name().as_deref().unwrap_or("entry.bin"));

    let cache_dir = std::env::temp_dir()
        .join("LovelyCompare")
        .join("vfs-cache")
        .join(dir_hash);
    let cache_path = cache_dir.join(&file_name);

    if let Ok(existing) = std::fs::metadata(&cache_path)
        && existing.is_file()
        && expected_size.is_none_or(|sz| sz == 0 || existing.len() == sz)
    {
        return Ok(cache_path);
    }

    std::fs::create_dir_all(&cache_dir)
        .map_err(|e| lc_vfs::VfsError::from_io(cache_dir.display().to_string(), e))?;

    let mut reader = router.open_read(uri)?;
    let tmp_name = format!(
        ".{file_name}.tmp.{}.{}",
        std::process::id(),
        Uuid::new_v4().simple()
    );
    let tmp_path = cache_dir.join(tmp_name);
    {
        let mut out = std::fs::File::create(&tmp_path)
            .map_err(|e| lc_vfs::VfsError::from_io(tmp_path.display().to_string(), e))?;
        std::io::copy(&mut reader, &mut out)
            .map_err(|e| lc_vfs::VfsError::from_io(tmp_path.display().to_string(), e))?;
        out.flush()
            .map_err(|e| lc_vfs::VfsError::from_io(tmp_path.display().to_string(), e))?;
    }

    if let Err(rename_err) = std::fs::rename(&tmp_path, &cache_path) {
        if cache_path.is_file() {
            let _ = std::fs::remove_file(&tmp_path);
        } else {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(lc_vfs::VfsError::from_io(
                cache_path.display().to_string(),
                rename_err,
            ));
        }
    }

    Ok(cache_path)
}

fn scheme_tag(scheme: VfsScheme) -> &'static str {
    match scheme {
        VfsScheme::File => "LOCAL",
        VfsScheme::Zip => "ZIP",
        VfsScheme::Tar => "TAR",
        VfsScheme::SevenZ => "7Z",
        VfsScheme::Rar => "RAR",
        VfsScheme::Sftp => "SFTP",
        VfsScheme::Git => "GIT",
        VfsScheme::S3 => "S3",
        VfsScheme::WebDav => "WEBDAV",
        VfsScheme::Ftp => "FTP",
    }
}

fn mode_tag(mode: ComparisonMode) -> &'static str {
    match mode {
        ComparisonMode::TimestampSize => "Time+Size",
        ComparisonMode::BinaryBlake3 => "BLAKE3",
        ComparisonMode::RulesBasedText => "Rules",
    }
}

fn scheme_badge(scheme: VfsScheme, c: &DiffThemeColors) -> impl IntoElement {
    let is_virtual = scheme != VfsScheme::File;
    div()
        .px(px(7.))
        .h(px(24.))
        .rounded(px(4.))
        .flex()
        .items_center()
        .bg(if is_virtual {
            c.accent_subtle
        } else {
            c.surface_elevated
        })
        .border_1()
        .border_color(if is_virtual {
            c.accent
        } else {
            c.border_default
        })
        .text_xs()
        .font_weight(FontWeight::MEDIUM)
        .text_color(if is_virtual {
            c.accent
        } else {
            c.text_secondary
        })
        .flex_shrink_0()
        .child(scheme_tag(scheme))
}

fn archive_pill_label(name: &str, relative_path: &str) -> &'static str {
    let lower = name.to_ascii_lowercase();
    if lower.ends_with(".apk") || lower.ends_with(".aab") || lower.ends_with(".xapk") {
        "APK"
    } else if lower.ends_with(".jar")
        || lower.ends_with(".war")
        || lower.ends_with(".ear")
        || lower.ends_with(".aar")
    {
        "JAR"
    } else if lower.ends_with(".7z") {
        "7Z"
    } else if lower.ends_with(".rar") {
        "RAR"
    } else if VfsUri::is_tar_family_path(Path::new(name)) {
        "TAR"
    } else if lower.ends_with(".gz") {
        "GZ"
    } else if lower.ends_with(".bz2") {
        "BZ2"
    } else if lower.ends_with(".xz") {
        "XZ"
    } else if lower.ends_with(".zst") {
        "ZST"
    } else if is_oci_sha256_blob(relative_path, name) {
        "OCI"
    } else if VfsUri::is_zip_family_path(Path::new(name)) {
        "ZIP"
    } else {
        "TAR"
    }
}

fn archive_pill(name: &str, relative_path: &str, c: &DiffThemeColors) -> impl IntoElement {
    let label = archive_pill_label(name, relative_path);
    div()
        .px(px(4.))
        .rounded(px(3.))
        .bg(c.accent_subtle)
        .text_xs()
        .text_color(c.accent)
        .flex_shrink_0()
        .child(label)
}

fn row_background(
    row: &VisibleTreeRow,
    selected: bool,
    idx: usize,
    c: &DiffThemeColors,
) -> Hsla {
    if selected {
        return c.selection_bg;
    }
    if row.is_dir {
        return if idx % 2 == 0 {
            c.surface_editor
        } else {
            c.surface_panel
        };
    }
    match row.status {
        ItemStatus::LeftOnly => c.del_bg,
        ItemStatus::RightOnly => c.add_bg,
        ItemStatus::LeftNewer
        | ItemStatus::RightNewer
        | ItemStatus::Different
        | ItemStatus::BinaryDifferent => c.mod_bg,
        ItemStatus::Error => c.conflict_bg,
        _ => {
            if idx % 2 == 0 {
                c.surface_editor
            } else {
                c.surface_panel
            }
        }
    }
}

fn item_status_color(status: ItemStatus, c: &DiffThemeColors) -> Hsla {
    match status {
        ItemStatus::Equal => c.text_muted,
        ItemStatus::ContentEqual => c.success,
        ItemStatus::LeftOnly => c.del_fg,
        ItemStatus::RightOnly => c.add_fg,
        ItemStatus::LeftNewer | ItemStatus::RightNewer | ItemStatus::Different => c.mod_fg,
        ItemStatus::BinaryDifferent | ItemStatus::Error => c.danger,
        ItemStatus::Filtered | ItemStatus::Pending => c.text_disabled,
    }
}

fn render_folder_status_badge(
    status: ItemStatus,
    locale: lc_core::Locale,
    i18n: I18n,
    c: &DiffThemeColors,
) -> AnyElement {
    match status {
        ItemStatus::LeftOnly => side_diff_badge(SideDiffStatus::LeftOnly, locale, c).into_any_element(),
        ItemStatus::RightOnly => {
            side_diff_badge(SideDiffStatus::RightOnly, locale, c).into_any_element()
        }
        ItemStatus::Different => {
            side_diff_badge(SideDiffStatus::Modified, locale, c).into_any_element()
        }
        ItemStatus::Equal => side_diff_badge(SideDiffStatus::Same, locale, c).into_any_element(),
        other => {
            let (dot, bg, fg, border, label) = match other {
                ItemStatus::ContentEqual => (
                    c.success,
                    c.add_bg,
                    c.success,
                    c.success.opacity(0.35),
                    i18n.pick("内容相同", "Content ="),
                ),
                ItemStatus::LeftNewer => (
                    c.mod_gutter,
                    c.mod_bg,
                    c.mod_fg,
                    c.mod_gutter.opacity(0.35),
                    i18n.pick("左侧较新", "Left Newer"),
                ),
                ItemStatus::RightNewer => (
                    c.mod_gutter,
                    c.mod_bg,
                    c.mod_fg,
                    c.mod_gutter.opacity(0.35),
                    i18n.pick("右侧较新", "Right Newer"),
                ),
                ItemStatus::BinaryDifferent => (
                    c.danger,
                    c.conflict_bg,
                    c.danger,
                    c.danger.opacity(0.4),
                    i18n.pick("二进制异", "Bin Diff"),
                ),
                ItemStatus::Error => (
                    c.danger,
                    c.conflict_bg,
                    c.danger,
                    c.danger.opacity(0.45),
                    i18n.pick("读取错误", "Error"),
                ),
                _ => (
                    c.text_disabled,
                    c.surface_panel,
                    c.text_muted,
                    c.border_default,
                    "—",
                ),
            };
            h_flex()
                .h(px(22.))
                .px(px(7.))
                .gap(px(5.))
                .rounded(px(4.))
                .bg(bg)
                .border_1()
                .border_color(border)
                .items_center()
                .flex_shrink_0()
                .child(status_dot(dot))
                .child(
                    div()
                        .text_size(px(11.5))
                        .line_height(relative(1.))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(fg)
                        .whitespace_nowrap()
                        .child(label),
                )
                .into_any_element()
        }
    }
}

fn direction_label(dir: SyncDirection, i18n: I18n) -> &'static str {
    match dir {
        SyncDirection::UpdateLeftToRight => i18n.pick("单向更新 左 → 右", "Update Left -> Right"),
        SyncDirection::UpdateRightToLeft => i18n.pick("单向更新 右 → 左", "Update Right -> Left"),
        SyncDirection::MirrorLeftToRight => i18n.pick("镜像同步 左 → 右", "Mirror Left -> Right"),
        SyncDirection::MirrorRightToLeft => i18n.pick("镜像同步 右 → 左", "Mirror Right -> Left"),
        SyncDirection::TwoWay => i18n.pick("双向同步", "Two-Way Sync"),
    }
}

fn sync_action_style(
    action: &SyncAction,
    i18n: I18n,
    c: &DiffThemeColors,
) -> (&'static str, Hsla) {
    match action.kind {
        SyncActionKind::CopyToRight => (i18n.pick("拷贝 → 右", "Copy -> R"), c.add_fg),
        SyncActionKind::CopyToLeft => (i18n.pick("拷贝 ← 左", "Copy <- L"), c.add_fg),
        SyncActionKind::UpdateRight => (i18n.pick("更新 → 右", "Update -> R"), c.mod_fg),
        SyncActionKind::UpdateLeft => (i18n.pick("更新 ← 左", "Update <- L"), c.mod_fg),
        SyncActionKind::CreateDirRight => (i18n.pick("新建右目录", "Mkdir R"), c.accent),
        SyncActionKind::CreateDirLeft => (i18n.pick("新建左目录", "Mkdir L"), c.accent),
        SyncActionKind::DeleteRight => (i18n.pick("删除右侧", "Delete R"), c.del_fg),
        SyncActionKind::DeleteLeft => (i18n.pick("删除左侧", "Delete L"), c.del_fg),
        SyncActionKind::Conflict => (i18n.pick("冲突跳过", "Conflict"), c.warning),
    }
}

fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= GIB {
        format!("{:.2} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.1} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.1} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

fn format_mtime(dt: Option<DateTime<Utc>>) -> String {
    match dt {
        Some(ts) => ts
            .with_timezone(&Local)
            .format("%Y-%m-%d %H:%M")
            .to_string(),
        None => String::new(),
    }
}

fn format_sync_report(report: &SyncReport, i18n: I18n) -> String {
    if i18n.locale() == lc_core::Locale::ZhCn {
        format!(
            "同步完成：新增 {} · 更新 {} · 建目录 {} · 删除 {} ({}) · 跳过冲突 {} · 失败 {} · 传输 {}",
            report.copied,
            report.updated,
            report.created_dirs,
            report.deleted,
            if report.used_recycle_bin {
                "回收站"
            } else {
                "永久"
            },
            report.conflicts_skipped,
            report.failed,
            format_bytes(report.bytes_transferred)
        )
    } else {
        format!(
            "Sync done: {} copied, {} updated, {} dirs, {} deleted ({}), {} conflicts skipped, {} failed, {}",
            report.copied,
            report.updated,
            report.created_dirs,
            report.deleted,
            if report.used_recycle_bin {
                "Recycle Bin"
            } else {
                "Permanent"
            },
            report.conflicts_skipped,
            report.failed,
            format_bytes(report.bytes_transferred)
        )
    }
}

fn build_ai_folder_summary(res: &FolderCompareResult) -> String {
    let mut out = format!(
        "Folder Compare: {} <-> {}\nTotal files: {}, Same: {}, Left-only: {}, Right-only: {}, Left-newer: {}, Right-newer: {}, Different: {}\n\nTop differences:\n",
        res.left_root.display_short(),
        res.right_root.display_short(),
        res.counts.total_files,
        res.counts.same,
        res.counts.left_only,
        res.counts.right_only,
        res.counts.left_newer,
        res.counts.right_newer,
        res.counts.different
    );
    for row in res
        .rows
        .iter()
        .filter(|r| !r.is_dir && r.status.is_difference())
        .take(40)
    {
        out.push_str(&format!(
            "- [{:?}] {} ({})\n",
            row.status, row.relative_path, row.detail
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use lc_core::{VfsScheme, VfsUri};
    use lc_vfs::{VfsProvider as _, VfsRouter};
    use uuid::Uuid;

    use super::{
        archive_pill_label, is_oci_sha256_blob, is_single_compressed_text_name, looks_like_archive,
        materialize_vfs_uri_to_cache, scheme_tag,
    };

    #[test]
    fn scheme_tags_and_archive_pills_cover_all_universal_formats() {
        assert_eq!(scheme_tag(VfsScheme::File), "LOCAL");
        assert_eq!(scheme_tag(VfsScheme::Zip), "ZIP");
        assert_eq!(scheme_tag(VfsScheme::Tar), "TAR");
        assert_eq!(scheme_tag(VfsScheme::SevenZ), "7Z");
        assert_eq!(scheme_tag(VfsScheme::Rar), "RAR");

        let sha64 = "4f4fb700ef54461cfa02aac71ae042f6eb48660065642f746573743031323334";
        assert_eq!(archive_pill_label("pack.zip", "pack.zip"), "ZIP");
        assert_eq!(archive_pill_label("img.tar", "img.tar"), "TAR");
        assert_eq!(archive_pill_label("img.tar.gz", "img.tar.gz"), "TAR");
        assert_eq!(archive_pill_label("img.tar.zst", "img.tar.zst"), "TAR");
        assert_eq!(archive_pill_label("pack.7z", "pack.7z"), "7Z");
        assert_eq!(archive_pill_label("pack.rar", "pack.rar"), "RAR");
        assert_eq!(archive_pill_label("index.html.gz", "index.html.gz"), "GZ");
        assert_eq!(archive_pill_label("dump.sql.bz2", "dump.sql.bz2"), "BZ2");
        assert_eq!(archive_pill_label("app.log.xz", "app.log.xz"), "XZ");
        assert_eq!(archive_pill_label("data.json.zst", "data.json.zst"), "ZST");
        assert_eq!(archive_pill_label("app.jar", "_oci_rootfs/app/app.jar"), "JAR");
        assert_eq!(archive_pill_label("sample.apk", "sample.apk"), "APK");
        assert_eq!(
            archive_pill_label(sha64, &format!("blobs/sha256/{sha64}")),
            "OCI"
        );
    }

    #[test]
    fn looks_like_archive_recognizes_extensions_oci_blobs_and_compressed_text() {
        let sha64 = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";
        let rel_oci = format!("blobs/sha256/{sha64}");
        assert!(is_oci_sha256_blob(&rel_oci, sha64));
        assert!(!is_oci_sha256_blob("other/short", "short"));

        let virt_oci = VfsUri::tar("E:/img.tar", &rel_oci);
        assert!(looks_like_archive(sha64, &rel_oci, Some(&virt_oci), None));
        assert!(looks_like_archive("backup.tar.zst", "backup.tar.zst", None, None));
        assert!(looks_like_archive("archive.rar", "archive.rar", None, None));
        assert!(!looks_like_archive("main.rs", "src/main.rs", None, None));

        assert!(is_single_compressed_text_name("index.html.gz"));
        assert!(is_single_compressed_text_name("index-rCuvksPg.js.gz"));
        assert!(is_single_compressed_text_name("dump.sql.zst"));
        assert!(!is_single_compressed_text_name("release.tar.gz"));
        assert!(!is_single_compressed_text_name("plain.html"));
    }

    #[test]
    fn materialize_vfs_uri_streams_virtual_zip_entry_to_deterministic_cache() {
        let tmp_dir = std::env::temp_dir().join(format!("lc-folder-mat-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&tmp_dir).unwrap();
        let zip_path = tmp_dir.join("bundle.zip");

        let router = VfsRouter::new();
        let inner_uri = VfsUri::zip(&zip_path, "nested/hello.txt");
        router
            .write_bytes(&inner_uri, b"hello from virtual archive")
            .unwrap();

        let cached1 = materialize_vfs_uri_to_cache(&router, &inner_uri).unwrap();
        assert!(cached1.is_file());
        assert_eq!(
            std::fs::read(&cached1).unwrap(),
            b"hello from virtual archive"
        );
        // Deterministic cache hit returns identical path.
        let cached2 = materialize_vfs_uri_to_cache(&router, &inner_uri).unwrap();
        assert_eq!(cached1, cached2);

        let _ = std::fs::remove_dir_all(&tmp_dir);
        if let Some(parent) = cached1.parent() {
            let _ = std::fs::remove_dir_all(parent);
        }
    }
}
