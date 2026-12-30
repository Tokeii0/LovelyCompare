//! Precision Graphite Studio desktop shell (`LovelyCompareShell`) built on GPUI Kit 1.1.
//!
//! Layout composition:
//! - Unified custom `TitleBar`: LovelyCompare mascot brand mark, draggable `TabBar` (`on_reorder`),
//!   `+` new session tab, `Ctrl+K` Command Palette trigger pill, Left/Bottom dock toggles,
//!   and Settings button.
//! - Collapsible Left Dock (`Sessions` / `Git` / `AST Outline`).
//! - Main Session Canvas (Home Launcher or active Wave 3B comparison view slot).
//! - Collapsible Bottom Dock (`AI 差异解析` / `当前行字符放大镜` / `操作日志`).
//! - Crisp 28px Status Bar (`tabular-nums` stats, encoding/EOL, and icon-only Theme/Language toggles).
//! - Floating `Ctrl+K` Command Palette, Tabbed Settings Modal, and subtle Toast banner.

use std::collections::{HashMap, HashSet};
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use gpui_kit::assets::IconName;
use gpui_kit::base::Selectable as _;
use gpui_kit::component::button::{Button, ButtonVariants as _};
use gpui_kit::component::input::InputEvent;
use gpui_kit::component::tab::{Tab, TabBar};
use gpui_kit::component::{Disableable as _, Sizable as _, TitleBar, h_flex, v_flex};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use lc_ai::{
    AiClient, CredentialSource, DiffSummaryRequest, ManualInvocation, MergeAdviceRequest,
    RiskSeverity, resolve_credential,
};
use lc_cli::LaunchRequest;
use lc_core::{DiffKind, Locale, SessionKind, SessionProfile, SftpProfile, ThemeId, VfsUri};
use lc_vfs::{SftpFs, VfsRouter};
use uuid::Uuid;

use crate::i18n::I18n;
use crate::state::{
    BottomDockTab, DropSide, ExternalDropAction, FocusedLineDetail, LeftDockTab, LogLevel,
    SessionTab, ShellCommand, TabKind, WorkspaceState, concise_path_name,
    format_active_view_side_drop_toast, format_home_single_drop_toast, format_pair_drop_toast,
    plan_external_drop,
};
use crate::theme::{DiffThemeColors, apply_theme};
use crate::ui::apk_view::ApkView;
use crate::ui::audio_view::AudioView;
use crate::ui::binary_view::BinaryView;
use crate::ui::command_palette::{CommandPaletteState, render_command_palette};
use crate::ui::doc_view::DocView;
use crate::ui::folder_view::FolderView;
use crate::ui::git_dialog::GitPanelView;
use crate::ui::hex_view::HexView;
use crate::ui::home_view::{HomeInputs, render_home_view};
use crate::ui::image_view::ImageView;
use crate::ui::merge_view::MergeView;
use crate::ui::plagiarism_view::PlagiarismView;
use crate::ui::settings_dialog::{
    AiConnectionCheckState, SettingsAction, SettingsDialogState, render_settings_dialog,
};
use crate::ui::sqlite_view::SqliteView;
use crate::ui::syntax_render::cached_supported_languages;
use crate::ui::table_view::TableView;
use crate::ui::text_diff_view::TextDiffView;
use crate::ui::view_bridge::{ViewEvent, ViewRuntimeContext};
use crate::ui::{
    LcButtonExt as _, brand_mark, hairline_h, hairline_v, icon_12, icon_14, keycap, status_dot,
};

/// Maximum retention age for materialized archive cache entries under `%TEMP%/LovelyCompare/vfs-cache`.
const VFS_CACHE_MAX_AGE: Duration = Duration::from_secs(24 * 60 * 60);
/// Maximum total disk footprint for `%TEMP%/LovelyCompare/vfs-cache` (512 MiB LRU cap).
const VFS_CACHE_MAX_BYTES: u64 = 512 * 1024 * 1024;
/// Uniform row height for the virtualized Left Dock AST Outline list.
const AST_OUTLINE_ROW_HEIGHT_PX: f32 = 30.0;

actions!(
    lovelycompare,
    [
        Quit,
        OpenCommandPalette,
        CloseOverlay,
        ToggleLeftDock,
        ToggleBottomDock,
        ToggleLanguage,
        CycleTheme,
        OpenSettings,
        NewTextCompare,
        NewFolderCompare,
        CompareClipboard,
        CloseActiveTab,
        NextTab,
        PrevTab,
        PaletteMoveUp,
        PaletteMoveDown,
        PaletteConfirm,
    ]
);

/// Register all global shell keyboard shortcuts.
pub fn bind_shell_keys(cx: &mut App) {
    cx.bind_keys([
        KeyBinding::new("ctrl-q", Quit, None),
        KeyBinding::new("ctrl-k", OpenCommandPalette, None),
        KeyBinding::new("escape", CloseOverlay, None),
        KeyBinding::new("ctrl-b", ToggleLeftDock, None),
        KeyBinding::new("ctrl-j", ToggleBottomDock, None),
        KeyBinding::new("alt-l", ToggleLanguage, None),
        KeyBinding::new("ctrl-,", OpenSettings, None),
        KeyBinding::new("ctrl-n", NewTextCompare, None),
        KeyBinding::new("ctrl-shift-f", NewFolderCompare, None),
        KeyBinding::new("ctrl-shift-v", CompareClipboard, None),
        KeyBinding::new("ctrl-w", CloseActiveTab, None),
        KeyBinding::new("ctrl-tab", NextTab, None),
        KeyBinding::new("ctrl-shift-tab", PrevTab, None),
        KeyBinding::new("up", PaletteMoveUp, Some("CommandPalette")),
        KeyBinding::new("down", PaletteMoveDown, Some("CommandPalette")),
        KeyBinding::new("enter", PaletteConfirm, Some("CommandPalette")),
    ]);
}

/// Polymorphic live GPUI entity backing an open non-Home session tab.
#[derive(Clone)]
pub enum SessionViewEntity {
    TextDiff(Entity<TextDiffView>),
    Merge(Entity<MergeView>),
    Folder(Entity<FolderView>),
    Table(Entity<TableView>),
    Hex(Entity<HexView>),
    Image(Entity<ImageView>),
    Plagiarism(Entity<PlagiarismView>),
    Apk(Entity<ApkView>),
    Sqlite(Entity<SqliteView>),
    Binary(Entity<BinaryView>),
    Doc(Entity<DocView>),
    Audio(Entity<AudioView>),
}

impl SessionViewEntity {
    fn sync_runtime(&self, rt: ViewRuntimeContext, cx: &mut App) {
        match self {
            Self::TextDiff(e) => e.update(cx, |v, cx| v.sync_runtime(rt, cx)),
            Self::Merge(e) => e.update(cx, |v, cx| v.sync_runtime(rt, cx)),
            Self::Folder(e) => e.update(cx, |v, cx| v.sync_runtime(rt, cx)),
            Self::Table(e) => e.update(cx, |v, cx| v.sync_runtime(rt, cx)),
            Self::Hex(e) => e.update(cx, |v, cx| v.sync_runtime(rt, cx)),
            Self::Image(e) => e.update(cx, |v, cx| v.sync_runtime(rt, cx)),
            Self::Plagiarism(e) => e.update(cx, |v, cx| v.sync_runtime(rt, cx)),
            Self::Apk(e) => e.update(cx, |v, cx| v.sync_runtime(rt, cx)),
            Self::Sqlite(e) => e.update(cx, |v, cx| v.sync_runtime(rt, cx)),
            Self::Binary(e) => e.update(cx, |v, cx| v.sync_runtime(rt, cx)),
            Self::Doc(e) => e.update(cx, |v, cx| v.sync_runtime(rt, cx)),
            Self::Audio(e) => e.update(cx, |v, cx| v.sync_runtime(rt, cx)),
        }
    }

    fn into_any_element(&self) -> AnyElement {
        match self {
            Self::TextDiff(e) => e.clone().into_any_element(),
            Self::Merge(e) => e.clone().into_any_element(),
            Self::Folder(e) => e.clone().into_any_element(),
            Self::Table(e) => e.clone().into_any_element(),
            Self::Hex(e) => e.clone().into_any_element(),
            Self::Image(e) => e.clone().into_any_element(),
            Self::Plagiarism(e) => e.clone().into_any_element(),
            Self::Apk(e) => e.clone().into_any_element(),
            Self::Sqlite(e) => e.clone().into_any_element(),
            Self::Binary(e) => e.clone().into_any_element(),
            Self::Doc(e) => e.clone().into_any_element(),
            Self::Audio(e) => e.clone().into_any_element(),
        }
    }

    /// Update either Left (`is_right = false`) or Right (`is_right = true`) path in place and
    /// trigger load/re-compare inside the active view entity.
    pub fn set_side_path(
        &self,
        is_right: bool,
        path: PathBuf,
        window: &mut Window,
        cx: &mut App,
    ) {
        match self {
            Self::TextDiff(e) => e.update(cx, |v, cx| v.set_side_path(is_right, path, window, cx)),
            Self::Merge(e) => e.update(cx, |v, cx| v.set_side_path(is_right, path, window, cx)),
            Self::Folder(e) => e.update(cx, |v, cx| v.set_side_path(is_right, path, window, cx)),
            Self::Table(e) => e.update(cx, |v, cx| v.set_side_path(is_right, path, window, cx)),
            Self::Hex(e) => e.update(cx, |v, cx| v.set_side_path(is_right, path, window, cx)),
            Self::Image(e) => e.update(cx, |v, cx| v.set_side_path(is_right, path, window, cx)),
            Self::Plagiarism(e) => {
                e.update(cx, |v, cx| v.set_side_path(is_right, path, window, cx))
            }
            Self::Apk(e) => e.update(cx, |v, cx| v.set_side_path(is_right, path, window, cx)),
            Self::Sqlite(e) => e.update(cx, |v, cx| v.set_side_path(is_right, path, window, cx)),
            Self::Binary(e) => e.update(cx, |v, cx| v.set_side_path(is_right, path, window, cx)),
            Self::Doc(e) => e.update(cx, |v, cx| v.set_side_path(is_right, path, window, cx)),
            Self::Audio(e) => e.update(cx, |v, cx| v.set_side_path(is_right, path, window, cx)),
        }
    }

    /// Replace both Left and Right paths in place inside the active view entity with a single load.
    pub fn set_both_paths(
        &self,
        left: PathBuf,
        right: PathBuf,
        window: &mut Window,
        cx: &mut App,
    ) {
        match self {
            Self::TextDiff(e) => e.update(cx, |v, cx| v.set_both_paths(left, right, window, cx)),
            Self::Merge(e) => e.update(cx, |v, cx| v.set_both_paths(left, right, window, cx)),
            Self::Folder(e) => e.update(cx, |v, cx| v.set_both_paths(left, right, window, cx)),
            Self::Table(e) => e.update(cx, |v, cx| v.set_both_paths(left, right, window, cx)),
            Self::Hex(e) => e.update(cx, |v, cx| v.set_both_paths(left, right, window, cx)),
            Self::Image(e) => e.update(cx, |v, cx| v.set_both_paths(left, right, window, cx)),
            Self::Plagiarism(e) => e.update(cx, |v, cx| v.set_both_paths(left, right, window, cx)),
            Self::Apk(e) => e.update(cx, |v, cx| v.set_both_paths(left, right, window, cx)),
            Self::Sqlite(e) => e.update(cx, |v, cx| v.set_both_paths(left, right, window, cx)),
            Self::Binary(e) => e.update(cx, |v, cx| v.set_both_paths(left, right, window, cx)),
            Self::Doc(e) => e.update(cx, |v, cx| v.set_both_paths(left, right, window, cx)),
            Self::Audio(e) => e.update(cx, |v, cx| v.set_both_paths(left, right, window, cx)),
        }
    }
}

/// Root desktop shell entity rendered inside GPUI Kit's `Root`.
pub struct LovelyCompareShell {
    pub workspace: WorkspaceState,
    pub colors: DiffThemeColors,
    pub vfs_router: VfsRouter,
    pub focus_handle: FocusHandle,
    pub home_inputs: HomeInputs,
    pub command_palette: CommandPaletteState,
    pub settings_dialog: SettingsDialogState,
    pub git_panel: Entity<GitPanelView>,
    pub view_entities: HashMap<Uuid, SessionViewEntity>,
    ast_scroll: UniformListScrollHandle,
    external_drag_active: bool,
    external_drag_paths: Vec<PathBuf>,
    view_subscriptions: HashMap<Uuid, Subscription>,
    _subscriptions: Vec<Subscription>,
}

impl LovelyCompareShell {
    pub fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        Self::new_with_launch(LaunchRequest::Home, window, cx)
    }

    /// Initialize the desktop shell from a CLI [`LaunchRequest`] and optional startup env overrides
    /// (`LOVELYCOMPARE_INITIAL_TAB`, `LOVELYCOMPARE_INITIAL_THEME`, `LOVELYCOMPARE_INITIAL_LOCALE`).
    pub fn new_with_launch(
        launch: LaunchRequest,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let mut workspace = WorkspaceState::load_default();

        // Apply optional startup env overrides before instantiating view entities so all views
        // immediately inherit the requested theme and locale on frame 1.
        if let Ok(raw_theme) = std::env::var("LOVELYCOMPARE_INITIAL_THEME") {
            if let Some(theme_id) = parse_initial_theme(&raw_theme) {
                workspace.config.theme = theme_id;
            }
        }
        if let Ok(raw_locale) = std::env::var("LOVELYCOMPARE_INITIAL_LOCALE") {
            if let Some(locale) = parse_initial_locale(&raw_locale) {
                workspace.config.locale = locale;
                workspace.refresh_localized_tab_titles();
            }
        }

        let colors = apply_theme(workspace.theme(), cx);
        let vfs_router = build_vfs_router_with_sftp_profiles(None, &workspace.config.sftp_profiles);
        let focus_handle = cx.focus_handle();
        let home_inputs = HomeInputs::new(window, cx);
        let command_palette = CommandPaletteState::new(workspace.locale(), window, cx);
        let settings_dialog = SettingsDialogState::new();
        let ast_scroll = UniformListScrollHandle::new();

        let rt = ViewRuntimeContext::from_workspace(&workspace, colors, vfs_router.clone());
        let git_panel = cx.new(|cx| GitPanelView::new(rt, window, cx));
        let git_sub = cx.subscribe_in(
            &git_panel,
            window,
            |this, _, event: &ViewEvent, window, cx| {
                this.handle_view_event(event.clone(), window, cx);
            },
        );

        // Live-filter Command Palette on every keystroke and execute on Enter.
        let palette_sub = cx.subscribe_in(
            &command_palette.input,
            window,
            |this, _, event: &InputEvent, window, cx| match event {
                InputEvent::Change => {
                    this.command_palette.refresh_filter(this.workspace.locale(), cx);
                    cx.notify();
                }
                InputEvent::PressEnter { .. } => {
                    if let Some(cmd) = this.command_palette.selected_command() {
                        this.command_palette.close();
                        this.dispatch_command(cmd, window, cx);
                    }
                }
                _ => {}
            },
        );

        focus_handle.focus(window, cx);

        let mut shell = Self {
            workspace,
            colors,
            vfs_router,
            focus_handle,
            home_inputs,
            command_palette,
            settings_dialog,
            git_panel,
            view_entities: HashMap::new(),
            ast_scroll,
            external_drag_active: false,
            external_drag_paths: Vec::new(),
            view_subscriptions: HashMap::new(),
            _subscriptions: vec![palette_sub, git_sub],
        };

        shell.apply_launch_request(launch, window, cx);
        shell.ensure_git_panel_loaded_if_visible(cx);

        // Spawn low-priority background maintenance:
        // 1. Warm `lc_diff` `SyntaxSet` + language catalog off the UI thread so the first code
        //    comparison tab opens with zero grammar-deserialization hitch.
        let syntax_delay = if shell.workspace.active_tab().kind == TabKind::Home {
            Duration::from_millis(120)
        } else {
            Duration::ZERO
        };
        let syntax_bg = cx.background_executor().clone();
        cx.background_executor()
            .spawn_with_priority(Priority::Low, async move {
                if !syntax_delay.is_zero() {
                    syntax_bg.timer(syntax_delay).await;
                }
                let _ = cached_supported_languages();
            })
            .detach();

        // 2. Prune stale (>24h) and over-budget (>512 MiB LRU) entries from `%TEMP%/LovelyCompare/vfs-cache`.
        let cache_bg = cx.background_executor().clone();
        cx.background_executor()
            .spawn_with_priority(Priority::Low, async move {
                cache_bg.timer(Duration::from_millis(500)).await;
                let _ = prune_vfs_cache_dir(
                    &vfs_cache_root(),
                    SystemTime::now(),
                    VFS_CACHE_MAX_AGE,
                    VFS_CACHE_MAX_BYTES,
                );
            })
            .detach();

        shell
    }

    /// Lazily trigger `GitPanelView`'s initial repository discovery only when Left Dock is open
    /// and showing the `Git` tab.
    fn ensure_git_panel_loaded_if_visible(&self, cx: &mut Context<Self>) {
        if self.workspace.left_dock_open && self.workspace.left_dock_tab == LeftDockTab::Git {
            self.git_panel.update(cx, |v, cx| v.ensure_loaded(cx));
        }
    }

    fn apply_launch_request(
        &mut self,
        launch: LaunchRequest,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        match launch {
            LaunchRequest::Home => {
                if let Ok(raw_tab) = std::env::var("LOVELYCOMPARE_INITIAL_TAB") {
                    if let Some(kind) = parse_initial_tab(&raw_tab) {
                        if kind != TabKind::Home {
                            self.workspace.open_new_session(kind);
                            self.ensure_view_entity_for_active_tab(window, cx);
                        }
                    }
                }
            }
            LaunchRequest::Compare {
                kind,
                left,
                right,
                left_title,
                right_title,
                ..
            } => {
                let title = match (left_title, right_title) {
                    (Some(l), Some(r)) => Some(format!("{l} <-> {r}")),
                    (Some(l), None) => Some(l),
                    (None, Some(r)) => Some(r),
                    (None, None) => None,
                };
                let (left, right) = if kind == SessionKind::FolderCompare {
                    (
                        lc_vfs::promote_archive_uri(&left),
                        lc_vfs::promote_archive_uri(&right),
                    )
                } else {
                    (left, right)
                };
                let profile = SessionProfile {
                    kind,
                    left: Some(left),
                    right: Some(right),
                    rules: self.workspace.config.default_rules.clone(),
                    sync: self.workspace.config.default_sync.clone(),
                    ..SessionProfile::default()
                };
                self.workspace.open_profile(title, profile);
                self.ensure_view_entity_for_active_tab(window, cx);
            }
            LaunchRequest::Merge {
                left,
                right,
                base,
                output,
                output_title,
                left_title,
                right_title,
                ..
            } => {
                let title = output_title.or_else(|| match (left_title, right_title) {
                    (Some(l), Some(r)) => Some(format!("{l} <-> {r}")),
                    (Some(l), None) => Some(l),
                    (None, Some(r)) => Some(r),
                    (None, None) => None,
                });
                let profile = SessionProfile {
                    kind: SessionKind::TextMerge,
                    left: Some(left),
                    right: Some(right),
                    base,
                    output,
                    rules: self.workspace.config.default_rules.clone(),
                    sync: self.workspace.config.default_sync.clone(),
                    ..SessionProfile::default()
                };
                self.workspace.open_profile(title, profile);
                self.ensure_view_entity_for_active_tab(window, cx);
            }
            LaunchRequest::GitCompare {
                repo,
                left_ref,
                right_ref,
                path_filter,
            } => {
                let inner = path_filter.as_deref().unwrap_or("");
                let left = VfsUri::git(&repo, &left_ref, inner);
                let right = VfsUri::git(&repo, &right_ref, inner);
                let kind = if inner.is_empty() {
                    SessionKind::FolderCompare
                } else {
                    SessionKind::infer_from_uris(&left, Some(&right))
                };
                let title = Some(format!("Git: {left_ref} <-> {right_ref}"));
                let (left, right) = if kind == SessionKind::FolderCompare {
                    (
                        lc_vfs::promote_archive_uri(&left),
                        lc_vfs::promote_archive_uri(&right),
                    )
                } else {
                    (left, right)
                };
                let profile = SessionProfile {
                    kind,
                    left: Some(left),
                    right: Some(right),
                    rules: self.workspace.config.default_rules.clone(),
                    sync: self.workspace.config.default_sync.clone(),
                    ..SessionProfile::default()
                };
                self.workspace.open_profile(title, profile);
                self.ensure_view_entity_for_active_tab(window, cx);
            }
        }
    }

    pub fn runtime_context(&self) -> ViewRuntimeContext {
        ViewRuntimeContext::from_workspace(&self.workspace, self.colors, self.vfs_router.clone())
    }

    /// Instantiate the backing GPUI entity and subscribe to `ViewEvent` for a non-Home tab.
    fn ensure_view_entity_for_active_tab(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let tab = self.workspace.active_tab();
        if tab.kind == TabKind::Home || self.view_entities.contains_key(&tab.uuid) {
            return;
        }
        let tab_uuid = tab.uuid;
        let kind = tab.kind;
        let profile = tab.profile.clone();
        let rt = self.runtime_context();

        let (entity, sub) = match kind {
            TabKind::TextCompare => {
                let e = cx.new(|cx| TextDiffView::new(tab_uuid, profile, rt, window, cx));
                let s = cx.subscribe_in(&e, window, |this, _, ev: &ViewEvent, window, cx| {
                    this.handle_view_event(ev.clone(), window, cx);
                });
                (SessionViewEntity::TextDiff(e), s)
            }
            TabKind::TextMerge => {
                let e = cx.new(|cx| MergeView::new(tab_uuid, profile, rt, window, cx));
                let s = cx.subscribe_in(&e, window, |this, _, ev: &ViewEvent, window, cx| {
                    this.handle_view_event(ev.clone(), window, cx);
                });
                (SessionViewEntity::Merge(e), s)
            }
            TabKind::FolderCompare | TabKind::FolderSync => {
                let e = cx.new(|cx| FolderView::new(tab_uuid, profile, rt, window, cx));
                let s = cx.subscribe_in(&e, window, |this, _, ev: &ViewEvent, window, cx| {
                    this.handle_view_event(ev.clone(), window, cx);
                });
                (SessionViewEntity::Folder(e), s)
            }
            TabKind::TableCompare | TabKind::StructuredCompare => {
                let e = cx.new(|cx| TableView::new(tab_uuid, profile, rt, window, cx));
                let s = cx.subscribe_in(&e, window, |this, _, ev: &ViewEvent, window, cx| {
                    this.handle_view_event(ev.clone(), window, cx);
                });
                (SessionViewEntity::Table(e), s)
            }
            TabKind::HexCompare => {
                let e = cx.new(|cx| HexView::new(tab_uuid, profile, rt, window, cx));
                let s = cx.subscribe_in(&e, window, |this, _, ev: &ViewEvent, window, cx| {
                    this.handle_view_event(ev.clone(), window, cx);
                });
                (SessionViewEntity::Hex(e), s)
            }
            TabKind::ImageCompare => {
                let e = cx.new(|cx| ImageView::new(tab_uuid, profile, rt, window, cx));
                let s = cx.subscribe_in(&e, window, |this, _, ev: &ViewEvent, window, cx| {
                    this.handle_view_event(ev.clone(), window, cx);
                });
                (SessionViewEntity::Image(e), s)
            }
            TabKind::PlagiarismCompare => {
                let e = cx.new(|cx| PlagiarismView::new(tab_uuid, profile, rt, window, cx));
                let s = cx.subscribe_in(&e, window, |this, _, ev: &ViewEvent, window, cx| {
                    this.handle_view_event(ev.clone(), window, cx);
                });
                (SessionViewEntity::Plagiarism(e), s)
            }
            TabKind::ApkCompare => {
                let e = cx.new(|cx| ApkView::new(tab_uuid, profile, rt, window, cx));
                let s = cx.subscribe_in(&e, window, |this, _, ev: &ViewEvent, window, cx| {
                    this.handle_view_event(ev.clone(), window, cx);
                });
                (SessionViewEntity::Apk(e), s)
            }
            TabKind::SqliteCompare => {
                let e = cx.new(|cx| SqliteView::new(tab_uuid, profile, rt, window, cx));
                let s = cx.subscribe_in(&e, window, |this, _, ev: &ViewEvent, window, cx| {
                    this.handle_view_event(ev.clone(), window, cx);
                });
                (SessionViewEntity::Sqlite(e), s)
            }
            TabKind::BinaryCompare => {
                let e = cx.new(|cx| BinaryView::new(tab_uuid, profile, rt, window, cx));
                let s = cx.subscribe_in(&e, window, |this, _, ev: &ViewEvent, window, cx| {
                    this.handle_view_event(ev.clone(), window, cx);
                });
                (SessionViewEntity::Binary(e), s)
            }
            TabKind::DocCompare => {
                let e = cx.new(|cx| DocView::new(tab_uuid, profile, rt, window, cx));
                let s = cx.subscribe_in(&e, window, |this, _, ev: &ViewEvent, window, cx| {
                    this.handle_view_event(ev.clone(), window, cx);
                });
                (SessionViewEntity::Doc(e), s)
            }
            TabKind::AudioCompare => {
                let e = cx.new(|cx| AudioView::new(tab_uuid, profile, rt, window, cx));
                let s = cx.subscribe_in(&e, window, |this, _, ev: &ViewEvent, window, cx| {
                    this.handle_view_event(ev.clone(), window, cx);
                });
                (SessionViewEntity::Audio(e), s)
            }
            TabKind::Home => return,
        };

        self.view_entities.insert(tab_uuid, entity);
        self.view_subscriptions.insert(tab_uuid, sub);
    }

    fn prune_closed_view_entities(&mut self) {
        let open_uuids: HashSet<Uuid> = self.workspace.tabs.iter().map(|t| t.uuid).collect();
        self.view_entities.retain(|uuid, _| open_uuids.contains(uuid));
        self.view_subscriptions
            .retain(|uuid, _| open_uuids.contains(uuid));
    }

    fn sync_all_views_runtime(&mut self, cx: &mut Context<Self>) {
        let rt = self.runtime_context();
        self.git_panel.update(cx, |v, cx| v.sync_runtime(rt.clone(), cx));
        for view in self.view_entities.values() {
            view.sync_runtime(rt.clone(), cx);
        }
    }

    /// Central handler routing [`ViewEvent`] emitted by any session view or `GitPanelView`.
    pub fn handle_view_event(
        &mut self,
        event: ViewEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        match event {
            ViewEvent::OpenCompare {
                kind,
                left,
                right,
                base,
                output,
                title,
            } => {
                let profile = SessionProfile {
                    kind: kind.to_session_kind(),
                    left,
                    right,
                    base,
                    output,
                    rules: self.workspace.config.default_rules.clone(),
                    sync: self.workspace.config.default_sync.clone(),
                    ..SessionProfile::default()
                };
                self.workspace.open_profile(title, profile);
                self.ensure_view_entity_for_active_tab(window, cx);
            }
            ViewEvent::UpdateStatus {
                tab_id,
                badge,
                summary,
                encoding_eol,
                dirty,
            } => {
                if let Some(tab) = self.workspace.tab_by_uuid_mut(tab_id) {
                    tab.dirty = dirty;
                    tab.status.badge = badge;
                    tab.status.summary_note = if summary.trim().is_empty() {
                        None
                    } else {
                        Some(summary)
                    };
                    if let Some(enc_eol) = encoding_eol {
                        let trimmed = enc_eol.trim();
                        if trimmed.contains(" / ") {
                            tab.status.encoding = trimmed.to_string();
                            tab.status.eol.clear();
                        } else if let Some((enc, rest)) = trimmed.split_once(char::is_whitespace) {
                            tab.status.encoding = enc.to_string();
                            tab.status.eol = rest.trim().to_string();
                        } else {
                            tab.status.encoding = trimmed.to_string();
                            tab.status.eol.clear();
                        }
                    } else {
                        tab.status.encoding.clear();
                        tab.status.eol.clear();
                    }
                }
            }
            ViewEvent::UpdateAstOutline { tab_id, items } => {
                if let Some(tab) = self.workspace.tab_by_uuid_mut(tab_id) {
                    tab.ast_outline = items;
                }
            }
            ViewEvent::UpdateLineDetail(detail) => {
                self.workspace.active_tab_mut().focused_line = detail;
            }
            ViewEvent::UpdateAiContext { label, diff_text } => {
                let tab = self.workspace.active_tab_mut();
                tab.ai.selected_diff_snippet = Some(diff_text);
                if let Some((_, ext)) = label.rsplit_once('.') {
                    if !ext.is_empty() && !ext.contains('/') && !ext.contains('\\') {
                        tab.ai.selected_language = Some(ext.to_ascii_lowercase());
                    }
                }
            }
            ViewEvent::RequestAiMergeAdvice {
                tab_id,
                conflict_id,
                left,
                base,
                right,
            } => {
                self.trigger_manual_ai_merge_advice(tab_id, conflict_id, left, base, right, cx);
            }
            ViewEvent::LogOperation(message) => {
                self.workspace.push_log(LogLevel::Info, message);
            }
            ViewEvent::Toast { is_error, message } => {
                let level = if is_error {
                    LogLevel::Error
                } else {
                    LogLevel::Info
                };
                self.show_toast(level, message, cx);
            }
        }
        cx.notify();
    }

    /// Show a non-blocking bottom-right toast with a generation-guarded 5-second auto-dismiss timer.
    fn show_toast(&mut self, level: LogLevel, text: impl Into<String>, cx: &mut Context<Self>) {
        let toast_id = self.workspace.show_toast(level, text);
        cx.spawn(async move |this, cx| {
            let _ = cx.background_executor().timer(Duration::from_secs(5)).await;
            let _ = this.update(cx, |shell, cx| {
                if shell
                    .workspace
                    .toast
                    .as_ref()
                    .is_some_and(|t| t.id == toast_id)
                {
                    shell.workspace.toast = None;
                    cx.notify();
                }
            });
        })
        .detach();
    }

    fn clear_external_drag(&mut self) {
        self.external_drag_active = false;
        self.external_drag_paths.clear();
    }

    fn trigger_manual_ai_merge_advice(
        &mut self,
        tab_id: Uuid,
        conflict_id: usize,
        left: String,
        base: String,
        right: String,
        cx: &mut Context<Self>,
    ) {
        let i18n = self.i18n();
        let ai_cfg = self.workspace.config.ai.clone();
        if let Err(err) = resolve_credential(&ai_cfg) {
            self.show_toast(LogLevel::Warning, err.to_string(), cx);
            return;
        }

        let base_opt = if base.trim().is_empty() { None } else { Some(base) };
        let req = MergeAdviceRequest::new(left, base_opt, right, self.workspace.locale());
        let invocation = ManualInvocation::ui_click("merge.ai_suggest");
        self.workspace.push_log(
            LogLevel::Info,
            format!(
                "{} (#{conflict_id})...",
                i18n.pick("正在请求 AI 三路冲突建议", "Requesting manual AI merge advice")
            ),
        );

        let bg = cx.background_executor().spawn(async move {
            let client = AiClient::new(ai_cfg);
            client.suggest_merge(invocation, &req)
        });

        cx.spawn(async move |this, cx| {
            let outcome = bg.await;
            let _ = this.update(cx, |shell, cx| {
                let i18n = shell.i18n();
                match outcome {
                    Ok(advice) => {
                        if let Some(SessionViewEntity::Merge(mv)) = shell.view_entities.get(&tab_id) {
                            let merged = advice.merged_code.clone();
                            mv.update(cx, |v, cx| v.apply_ai_suggestion(conflict_id, merged, cx));
                        }
                        shell.show_toast(
                            LogLevel::Success,
                            format!(
                                "{} (#{conflict_id}): {}",
                                i18n.pick("AI 已生成合并建议", "AI merge suggestion ready"),
                                advice.explanation
                            ),
                            cx,
                        );
                    }
                    Err(err) => {
                        shell.show_toast(LogLevel::Error, err.to_string(), cx);
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    pub fn i18n(&self) -> I18n {
        I18n::new(self.workspace.locale())
    }

    /// Central command dispatcher invoked by toolbar, tabs, docks, Home view, Command Palette, and shortcuts.
    pub fn dispatch_command(
        &mut self,
        cmd: ShellCommand,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let i18n = self.i18n();
        match cmd {
            ShellCommand::NewSession(kind) => {
                self.workspace.open_new_session(kind);
                self.ensure_view_entity_for_active_tab(window, cx);
                let title = self.workspace.active_tab().title.clone();
                self.workspace
                    .push_log(LogLevel::Info, format!("{}: {title}", i18n.t("session.new_session")));
            }
            ShellCommand::OpenProfile { title, profile } => {
                self.workspace.open_profile(title, profile);
                self.ensure_view_entity_for_active_tab(window, cx);
            }
            ShellCommand::OpenQuickCompare {
                left,
                right,
                explicit_kind,
            } => match self.workspace.open_quick_compare(&left, &right, explicit_kind) {
                Ok(_) => self.ensure_view_entity_for_active_tab(window, cx),
                Err(err) => self.show_toast(LogLevel::Warning, err, cx),
            },
            ShellCommand::OpenSavedSession(id) => {
                if let Some(saved) = self
                    .workspace
                    .saved_sessions
                    .iter()
                    .find(|s| s.id == id)
                    .cloned()
                {
                    self.workspace
                        .open_profile(Some(saved.name), saved.profile);
                    self.ensure_view_entity_for_active_tab(window, cx);
                }
            }
            ShellCommand::DeleteSavedSession(id) => {
                self.workspace.delete_saved_session(id);
                self.show_toast(
                    LogLevel::Info,
                    i18n.pick("已删除已保存会话", "Saved session deleted"),
                    cx,
                );
            }
            ShellCommand::OpenRecent(id) => {
                if let Some(entry) = self
                    .workspace
                    .recent_history
                    .iter()
                    .find(|e| e.id == id)
                    .cloned()
                {
                    let profile = lc_core::SessionProfile {
                        kind: entry.kind,
                        left: Some(entry.left),
                        right: entry.right,
                        base: entry.base,
                        rules: self.workspace.config.default_rules.clone(),
                        sync: self.workspace.config.default_sync.clone(),
                        ..lc_core::SessionProfile::default()
                    };
                    self.workspace.open_profile(None, profile);
                    self.ensure_view_entity_for_active_tab(window, cx);
                }
            }
            ShellCommand::SaveActiveSession => match self.workspace.save_active_session() {
                Ok(saved) => self.show_toast(
                    LogLevel::Success,
                    format!("{}: {}", i18n.t("session.save_session"), saved.name),
                    cx,
                ),
                Err(err) => self.show_toast(LogLevel::Warning, err, cx),
            },
            ShellCommand::SelectTab(ix) => {
                self.workspace.select_tab_index(ix);
                self.ensure_view_entity_for_active_tab(window, cx);
            }
            ShellCommand::CloseTab(id) => {
                self.workspace.close_tab(id);
                self.prune_closed_view_entities();
            }
            ShellCommand::CloseActiveTab => {
                let id = self.workspace.active_tab_id;
                self.workspace.close_tab(id);
                self.prune_closed_view_entities();
            }
            ShellCommand::CloseOtherTabs(id) => {
                self.workspace.close_other_tabs(id);
                self.prune_closed_view_entities();
            }
            ShellCommand::ReorderTabs { from, to } => {
                self.workspace.reorder_tabs(from, to);
            }
            ShellCommand::SwitchTheme(theme_id) => {
                self.apply_theme_change(theme_id, cx);
            }
            ShellCommand::CycleTheme => {
                let next = self.workspace.theme().next();
                self.apply_theme_change(next, cx);
            }
            ShellCommand::ToggleLocale => {
                let next = self.workspace.locale().toggle();
                self.apply_locale_change(next, cx);
            }
            ShellCommand::SetLocale(locale) => {
                self.apply_locale_change(locale, cx);
            }
            ShellCommand::ToggleLeftDock => {
                self.workspace.left_dock_open = !self.workspace.left_dock_open;
                let _ = self.workspace.persist_config();
                self.ensure_git_panel_loaded_if_visible(cx);
            }
            ShellCommand::SetLeftDockTab(tab) => {
                self.workspace.left_dock_open = true;
                self.workspace.left_dock_tab = tab;
                self.ensure_git_panel_loaded_if_visible(cx);
            }
            ShellCommand::ToggleBottomDock => {
                self.workspace.bottom_dock_open = !self.workspace.bottom_dock_open;
                let _ = self.workspace.persist_config();
            }
            ShellCommand::SetBottomDockTab(tab) => {
                self.workspace.bottom_dock_open = true;
                self.workspace.bottom_dock_tab = tab;
            }
            ShellCommand::ToggleMinimap => {
                self.workspace.config.show_minimap = !self.workspace.config.show_minimap;
                let _ = self.workspace.persist_config();
                self.sync_all_views_runtime(cx);
            }
            ShellCommand::ToggleLineDetailStrip => {
                self.workspace.config.show_line_detail_strip =
                    !self.workspace.config.show_line_detail_strip;
                self.workspace.bottom_dock_open = self.workspace.config.show_line_detail_strip;
                self.workspace.bottom_dock_tab = BottomDockTab::LineDetail;
                let _ = self.workspace.persist_config();
                self.sync_all_views_runtime(cx);
            }
            ShellCommand::ToggleBezierRibbons => {
                self.workspace.config.show_bezier_ribbons =
                    !self.workspace.config.show_bezier_ribbons;
                let _ = self.workspace.persist_config();
                self.sync_all_views_runtime(cx);
            }
            ShellCommand::OpenCommandPalette => {
                self.settings_dialog.close();
                self.command_palette
                    .open(self.workspace.locale(), window, cx);
            }
            ShellCommand::CloseCommandPalette => {
                self.command_palette.close();
                self.focus_handle.focus(window, cx);
            }
            ShellCommand::OpenSettings => {
                self.command_palette.close();
                self.settings_dialog.open_from(&self.workspace, window, cx);
            }
            ShellCommand::CloseSettings => {
                self.settings_dialog.close();
                self.focus_handle.focus(window, cx);
            }
            ShellCommand::OpenGitQuickCompare => {
                self.workspace.left_dock_open = true;
                self.workspace.left_dock_tab = LeftDockTab::Git;
                self.ensure_git_panel_loaded_if_visible(cx);
                self.workspace.push_log(
                    LogLevel::Info,
                    i18n.pick("已打开 Git 快捷对比面板", "Opened Git Quick Compare panel"),
                );
            }
            ShellCommand::CompareClipboard => {
                self.handle_compare_clipboard(window, cx);
            }
            ShellCommand::HandleExternalDrop(paths) => {
                self.clear_external_drag();
                self.handle_external_drop_fallback(&paths, window, cx);
            }
            ShellCommand::DropPathsOnSide { side, paths } => {
                self.clear_external_drag();
                self.handle_external_drop_side(side, &paths, window, cx);
            }
            ShellCommand::PopulateHomePath { is_left, path } => {
                if is_left {
                    self.home_inputs
                        .left
                        .update(cx, |s, cx| s.set_value(path, window, cx));
                } else {
                    self.home_inputs
                        .right
                        .update(cx, |s, cx| s.set_value(path, window, cx));
                }
            }
            ShellCommand::TriggerAiSummary => {
                self.workspace.bottom_dock_open = true;
                self.workspace.bottom_dock_tab = BottomDockTab::AiAssistant;
                self.trigger_manual_ai_summary(cx);
            }
            ShellCommand::PreviewAiPayload => {
                self.workspace.bottom_dock_open = true;
                self.workspace.bottom_dock_tab = BottomDockTab::AiAssistant;
                self.build_local_ai_preview(cx);
            }
            ShellCommand::ClearAiPanel => {
                let ai = &mut self.workspace.active_tab_mut().ai;
                ai.summary = None;
                ai.preview = None;
                ai.error = None;
            }
            ShellCommand::ClearOperationLog => {
                self.workspace.logs.clear();
            }
            ShellCommand::DismissToast => {
                self.workspace.toast = None;
            }
        }
        cx.notify();
    }

    /// Read the OS clipboard into the rolling 2-item snapshot buffer and open an in-memory
    /// `TextCompare` tab with zero temporary files.
    fn handle_compare_clipboard(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let i18n = self.i18n();
        if let Some(clip_text) = cx.read_from_clipboard().and_then(|item| item.text()) {
            let trimmed_check = !clip_text.is_empty();
            if trimmed_check {
                self.workspace.push_clipboard_snapshot(clip_text);
            }
        }

        if self.workspace.clipboard_history.is_empty() {
            self.show_toast(LogLevel::Warning, i18n.t("clipboard.empty"), cx);
            return;
        }

        let (left_text, right_text, left_label, right_label, toast_level, toast_msg) =
            if let Some((prev, curr)) = self.workspace.clipboard_compare_pair() {
                (
                    prev,
                    curr,
                    i18n.pick("剪贴板（上一次）", "Clipboard (Previous)").to_string(),
                    i18n.pick("剪贴板（当前）", "Clipboard (Current)").to_string(),
                    LogLevel::Success,
                    i18n.t("clipboard.comparing").to_string(),
                )
            } else {
                let first = self.workspace.clipboard_history[0].clone();
                (
                    first,
                    String::new(),
                    i18n.pick("剪贴板（第 1 段）", "Clipboard (Snippet 1)").to_string(),
                    i18n.pick("剪贴板（待粘贴第 2 段）", "Clipboard (Paste Snippet 2)").to_string(),
                    LogLevel::Info,
                    i18n.t("clipboard.captured_first").to_string(),
                )
            };

        let profile = SessionProfile {
            kind: SessionKind::TextCompare,
            rules: self.workspace.config.default_rules.clone(),
            sync: self.workspace.config.default_sync.clone(),
            ..SessionProfile::default()
        };
        let title = i18n.t("clipboard.compare").to_string();
        self.workspace.open_profile(Some(title), profile);
        self.ensure_view_entity_for_active_tab(window, cx);
        let tab_uuid = self.workspace.active_tab().uuid;
        if let Some(SessionViewEntity::TextDiff(tv)) = self.view_entities.get(&tab_uuid).cloned() {
            tv.update(cx, |view, cx| {
                view.load_inline_texts(left_text, right_text, left_label, right_label, window, cx);
            });
        }
        self.show_toast(toast_level, toast_msg, cx);
    }

    /// Fallback drop handler when external files are dropped on non-canvas window chrome
    /// (title bar, left dock, status bar) outside the split L/R zones.
    fn handle_external_drop_fallback(
        &mut self,
        paths: &[PathBuf],
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if paths.is_empty() {
            return;
        }
        let side = smart_fallback_drop_side(
            self.workspace.active_tab().kind,
            self.home_inputs.left.read(cx).value().as_ref(),
            self.home_inputs.right.read(cx).value().as_ref(),
            self.workspace.active_tab().profile.left.is_some(),
            self.workspace.active_tab().profile.right.is_some(),
        );
        self.handle_external_drop_side(side, paths, window, cx);
    }

    /// Route OS file/folder drops targeted at a specific comparison side (`DropSide::Left` or
    /// `DropSide::Right`):
    /// - Home + 1 path: sets L or R input; auto-launches comparison if the opposite side is filled,
    ///   otherwise shows a concise basename toast prompting for the other side.
    /// - Active view + 1 path: updates that exact side in place (`set_side_path`) and reloads.
    /// - 2+ paths: loads both L & R in place if active tab matches inferred `SessionKind`,
    ///   otherwise launches a new auto-detected comparison tab cleanly.
    fn handle_external_drop_side(
        &mut self,
        side: DropSide,
        paths: &[PathBuf],
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let locale = self.workspace.locale();
        let active_kind = self.workspace.active_tab().kind;
        let home_left = self.home_inputs.left.read(cx).value().to_string();
        let home_right = self.home_inputs.right.read(cx).value().to_string();

        match plan_external_drop(active_kind, &home_left, &home_right, side, paths) {
            ExternalDropAction::Noop => {}
            ExternalDropAction::PopulateHomeSingle { side, path } => {
                let display = path.to_string_lossy().into_owned();
                match side {
                    DropSide::Left => {
                        self.home_inputs
                            .left
                            .update(cx, |s, cx| s.set_value(display, window, cx));
                    }
                    DropSide::Right => {
                        self.home_inputs
                            .right
                            .update(cx, |s, cx| s.set_value(display, window, cx));
                    }
                }
                self.show_toast(
                    LogLevel::Info,
                    format_home_single_drop_toast(locale, side, &path),
                    cx,
                );
            }
            ExternalDropAction::LaunchHomePair { left, right } => {
                match side {
                    DropSide::Left => {
                        self.home_inputs
                            .left
                            .update(cx, |s, cx| s.set_value(left.clone(), window, cx));
                    }
                    DropSide::Right => {
                        self.home_inputs
                            .right
                            .update(cx, |s, cx| s.set_value(right.clone(), window, cx));
                    }
                }
                match self.workspace.open_quick_compare(&left, &right, None) {
                    Ok(_) => {
                        self.ensure_view_entity_for_active_tab(window, cx);
                        let inferred = self.workspace.active_tab().profile.kind;
                        self.show_toast(
                            LogLevel::Success,
                            format_pair_drop_toast(
                                locale,
                                false,
                                inferred,
                                Path::new(&left),
                                Path::new(&right),
                            ),
                            cx,
                        );
                    }
                    Err(err) => {
                        self.show_toast(LogLevel::Warning, err, cx);
                    }
                }
            }
            ExternalDropAction::UpdateActiveViewSide { side, path } => {
                let tab_uuid = self.workspace.active_tab().uuid;
                let active_is_folder = matches!(
                    self.workspace.active_tab().kind,
                    TabKind::FolderCompare | TabKind::FolderSync
                );
                let raw_uri = VfsUri::from_local_path(&path);
                let uri = if active_is_folder {
                    lc_vfs::promote_archive_uri(&raw_uri)
                } else {
                    raw_uri
                };
                self.workspace.update_active_tab_side(side, uri);
                if let Some(view) = self.view_entities.get(&tab_uuid).cloned() {
                    view.set_side_path(side.is_right(), path.clone(), window, cx);
                }
                self.show_toast(
                    LogLevel::Success,
                    format_active_view_side_drop_toast(locale, side, &path),
                    cx,
                );
            }
            ExternalDropAction::UpdateActiveViewBoth {
                inferred,
                left,
                right,
            } => {
                let tab_uuid = self.workspace.active_tab().uuid;
                let left_raw = VfsUri::from_local_path(&left);
                let right_raw = VfsUri::from_local_path(&right);
                let (left_uri, right_uri) = if inferred == SessionKind::FolderCompare {
                    (
                        lc_vfs::promote_archive_uri(&left_raw),
                        lc_vfs::promote_archive_uri(&right_raw),
                    )
                } else {
                    (left_raw, right_raw)
                };
                self.workspace
                    .update_active_tab_both_sides(left_uri, right_uri);
                if let Some(view) = self.view_entities.get(&tab_uuid).cloned() {
                    view.set_both_paths(left.clone(), right.clone(), window, cx);
                }
                self.show_toast(
                    LogLevel::Success,
                    format_pair_drop_toast(locale, true, inferred, &left, &right),
                    cx,
                );
            }
            ExternalDropAction::OpenNewPairTab {
                inferred,
                left,
                right,
            } => {
                let left_raw = VfsUri::from_local_path(&left);
                let right_raw = VfsUri::from_local_path(&right);
                let (left_uri, right_uri) = if inferred == SessionKind::FolderCompare {
                    (
                        lc_vfs::promote_archive_uri(&left_raw),
                        lc_vfs::promote_archive_uri(&right_raw),
                    )
                } else {
                    (left_raw, right_raw)
                };
                let profile = SessionProfile {
                    kind: inferred,
                    left: Some(left_uri),
                    right: Some(right_uri),
                    rules: self.workspace.config.default_rules.clone(),
                    sync: self.workspace.config.default_sync.clone(),
                    ..SessionProfile::default()
                };
                self.workspace.open_profile(None, profile);
                self.ensure_view_entity_for_active_tab(window, cx);
                self.show_toast(
                    LogLevel::Success,
                    format_pair_drop_toast(locale, false, inferred, &left, &right),
                    cx,
                );
            }
        }
        cx.notify();
    }

    fn build_active_ai_request(&self) -> Result<DiffSummaryRequest, String> {
        let i18n = self.i18n();
        let tab = self.workspace.active_tab();
        let snippet = tab.effective_ai_diff_snippet().ok_or_else(|| {
            i18n.pick(
                "当前标签页暂无可分析的差异片段，请先打开对比会话或选中差异块",
                "No diff snippet available in the active tab; open a comparison or select a hunk first",
            )
            .to_string()
        })?;

        let mut req = DiffSummaryRequest::new(snippet, self.workspace.locale());
        if let Some(left) = &tab.profile.left {
            req = req.with_file_path(left.display_short());
        }
        if let Some(lang) = tab.ai.selected_language.clone().or_else(|| {
            tab.profile.left.as_ref().and_then(|u| u.extension())
        }) {
            req = req.with_language(lang);
        }
        Ok(req)
    }

    /// Build a strictly local-only redacted payload preview (`AiClient::preview_diff_summary`).
    /// Never opens a network socket.
    fn build_local_ai_preview(&mut self, cx: &mut Context<Self>) {
        let i18n = self.i18n();
        let req = match self.build_active_ai_request() {
            Ok(req) => req,
            Err(msg) => {
                self.workspace.active_tab_mut().ai.error = Some(msg.clone());
                self.show_toast(LogLevel::Warning, msg, cx);
                return;
            }
        };

        let client = AiClient::new(self.workspace.config.ai.clone());
        match client.preview_diff_summary(&req) {
            Ok(preview) => {
                let redactions = preview.redaction_count;
                let bytes = preview.payload_bytes;
                let tab = self.workspace.active_tab_mut();
                tab.ai.preview = Some(preview);
                tab.ai.error = None;
                self.workspace.push_log(
                    LogLevel::Info,
                    format!(
                        "{} ({bytes} B, {redactions} {})",
                        i18n.pick("已生成本地脱敏预览（未外发网络）", "Built local redacted preview (0 network)"),
                        i18n.pick("处敏感信息已脱敏", "secrets redacted"),
                    ),
                );
            }
            Err(err) => {
                let msg = err.to_string();
                self.workspace.active_tab_mut().ai.error = Some(msg.clone());
                self.show_toast(LogLevel::Warning, msg, cx);
            }
        }
    }

    /// Manually trigger remote AI diff summarization on a background thread.
    /// Consumes a fresh one-shot `ManualInvocation` proof token per click.
    fn trigger_manual_ai_summary(&mut self, cx: &mut Context<Self>) {
        let i18n = self.i18n();
        let req = match self.build_active_ai_request() {
            Ok(req) => req,
            Err(msg) => {
                self.workspace.active_tab_mut().ai.error = Some(msg.clone());
                self.show_toast(LogLevel::Warning, msg, cx);
                return;
            }
        };

        let ai_cfg = self.workspace.config.ai.clone();
        if let Err(err) = resolve_credential(&ai_cfg) {
            let msg = err.to_string();
            self.workspace.active_tab_mut().ai.error = Some(msg.clone());
            self.show_toast(LogLevel::Warning, msg, cx);
            return;
        }

        let target_tab_id = self.workspace.active_tab_id;
        {
            let ai = &mut self.workspace.active_tab_mut().ai;
            ai.loading = true;
            ai.error = None;
        }
        self.workspace.push_log(
            LogLevel::Info,
            i18n.pick(
                "已手动发起 AI 差异摘要分析...",
                "Manually started AI diff summary request...",
            ),
        );

        let invocation = ManualInvocation::ui_click("ai.summarize_diff");
        let bg = cx.background_executor().spawn(async move {
            let client = AiClient::new(ai_cfg);
            client.summarize_diff(invocation, &req)
        });

        cx.spawn(async move |this, cx| {
            let outcome = bg.await;
            let _ = this.update(cx, |shell, cx| {
                let i18n = shell.i18n();
                if let Some(tab) = shell
                    .workspace
                    .tabs
                    .iter_mut()
                    .find(|t| t.id == target_tab_id)
                {
                    tab.ai.loading = false;
                    match outcome {
                        Ok(summary) => {
                            let model = summary.model.clone();
                            let redactions = summary.redaction_count;
                            tab.ai.summary = Some(summary);
                            tab.ai.error = None;
                            shell.workspace.push_log(
                                LogLevel::Success,
                                format!(
                                    "{} ({model}, {redactions} {})",
                                    i18n.pick("AI 差异摘要已生成", "AI diff summary ready"),
                                    i18n.pick("处敏感信息已脱敏", "secrets redacted"),
                                ),
                            );
                        }
                        Err(err) => {
                            let msg = err.to_string();
                            tab.ai.error = Some(msg.clone());
                            shell.show_toast(LogLevel::Error, msg, cx);
                        }
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn apply_theme_change(&mut self, theme_id: ThemeId, cx: &mut Context<Self>) {
        self.workspace.config.theme = theme_id;
        self.colors = apply_theme(theme_id, cx);
        let _ = self.workspace.persist_config();
        self.sync_all_views_runtime(cx);
        let label = theme_id.display_name(self.workspace.locale());
        self.workspace.push_log(
            LogLevel::Info,
            format!("{}: {label}", self.i18n().t("shell.theme")),
        );
    }

    fn apply_locale_change(&mut self, locale: lc_core::Locale, cx: &mut Context<Self>) {
        self.workspace.config.locale = locale;
        self.workspace.refresh_localized_tab_titles();
        let _ = self.workspace.persist_config();
        self.sync_all_views_runtime(cx);
        self.workspace.push_log(
            LogLevel::Info,
            format!("{}: {}", self.i18n().t("shell.language"), locale.native_name()),
        );
    }

    fn handle_settings_action(
        &mut self,
        action: SettingsAction,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        match action {
            SettingsAction::Close => {
                self.settings_dialog.close();
                self.focus_handle.focus(window, cx);
            }
            SettingsAction::ResetDefaults => {
                self.settings_dialog.reset_defaults(window, cx);
            }
            SettingsAction::TestAiConnection => {
                self.settings_dialog.sync_inputs_to_draft(cx);
                let ai_cfg = self.settings_dialog.draft_config.ai.clone();
                self.settings_dialog.ai_test_state = AiConnectionCheckState::Testing;
                let invocation = ManualInvocation::ui_click("settings.ai.test_connection");
                let bg = cx.background_executor().spawn(async move {
                    let client = AiClient::new(ai_cfg);
                    client.test_connection(invocation)
                });
                cx.spawn(async move |this, cx| {
                    let result = bg.await;
                    let _ = this.update(cx, |shell, cx| {
                        let i18n = shell.i18n();
                        match result {
                            Ok(status) => {
                                shell.workspace.push_log(
                                    LogLevel::Success,
                                    format!(
                                        "{}: {} ({} ms)",
                                        i18n.pick("AI 连接测试成功", "AI connection test passed"),
                                        status.model,
                                        status.latency_ms
                                    ),
                                );
                                shell.settings_dialog.ai_test_state =
                                    AiConnectionCheckState::Success(status);
                            }
                            Err(err) => {
                                let msg = err.to_string();
                                shell.workspace.push_log(
                                    LogLevel::Error,
                                    format!(
                                        "{}: {msg}",
                                        i18n.pick("AI 连接测试失败", "AI connection test failed")
                                    ),
                                );
                                shell.settings_dialog.ai_test_state =
                                    AiConnectionCheckState::Failed(msg);
                            }
                        }
                        cx.notify();
                    });
                })
                .detach();
            }
            SettingsAction::Mutate(f) => {
                f(&mut self.settings_dialog, window, cx);
            }
            SettingsAction::Save => {
                self.settings_dialog.sync_inputs_to_draft(cx);
                let new_theme = self.settings_dialog.draft_config.theme;
                let new_locale = self.settings_dialog.draft_config.locale;
                let sftp_changed = self.workspace.config.sftp_profiles
                    != self.settings_dialog.draft_config.sftp_profiles;
                self.workspace.config = self.settings_dialog.draft_config.clone();
                self.workspace.format_rules = self.settings_dialog.draft_rules.clone();
                if sftp_changed {
                    self.vfs_router = build_vfs_router_with_sftp_profiles(
                        Some(&self.vfs_router),
                        &self.workspace.config.sftp_profiles,
                    );
                }
                self.workspace.refresh_localized_tab_titles();
                self.colors = apply_theme(new_theme, cx);
                self.sync_all_views_runtime(cx);
                let i18n = I18n::new(new_locale);
                match self.workspace.persist_config() {
                    Ok(()) => {
                        self.settings_dialog.close();
                        self.show_toast(
                            LogLevel::Success,
                            i18n.pick("设置已保存到配置文件", "Settings saved"),
                            cx,
                        );
                    }
                    Err(err) => {
                        self.show_toast(LogLevel::Error, err, cx);
                    }
                }
                self.focus_handle.focus(window, cx);
            }
        }
        cx.notify();
    }

    fn render_title_bar(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let c = self.colors;
        let i18n = self.i18n();
        let active_ix = self.workspace.active_tab_index();
        let shell_entity = cx.entity().clone();

        let tab_elements = self.workspace.tabs.iter().enumerate().map(|(ix, tab)| {
            let tab_id = tab.id;
            let show_close = !(self.workspace.tabs.len() == 1 && tab.kind == TabKind::Home);
            let mut t = Tab::new()
                .label(tab.title.clone())
                .prefix(
                    h_flex()
                        .gap(px(5.))
                        .items_center()
                        .child(icon_14(
                            tab.kind.icon(),
                            if ix == active_ix {
                                c.accent
                            } else {
                                c.text_secondary
                            },
                        ))
                        .when(tab.dirty, |el| el.child(status_dot(c.warning))),
                );

            if show_close {
                t = t.suffix(
                    div()
                        .id(("tab-close-btn", ix))
                        .ml(px(4.))
                        .w(px(18.))
                        .h(px(18.))
                        .rounded(px(4.))
                        .flex()
                        .items_center()
                        .justify_center()
                        .hover(|s| s.bg(c.surface_hover))
                        .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                        .on_click(cx.listener(move |this, _, window, cx| {
                            cx.stop_propagation();
                            this.dispatch_command(ShellCommand::CloseTab(tab_id), window, cx);
                        }))
                        .child(icon_12(IconName::X, c.text_muted)),
                );
            }
            t
        });

        TitleBar::new().child(
            h_flex()
                .w_full()
                .h_full()
                .items_center()
                .justify_between()
                .gap(px(8.))
                .pr(px(8.))
                // Brand + Draggable TabBar + New Tab + genuine empty drag spacer
                .child(
                    h_flex()
                        .flex_1()
                        .min_w_0()
                        .h_full()
                        .items_center()
                        .gap(px(8.))
                        .overflow_hidden()
                        .child(
                            h_flex()
                                .h_full()
                                .gap(px(8.))
                                .items_center()
                                .flex_shrink_0()
                                .cursor_pointer()
                                .occlude()
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(|this, _, window, cx| {
                                        cx.stop_propagation();
                                        this.dispatch_command(
                                            ShellCommand::NewSession(TabKind::Home),
                                            window,
                                            cx,
                                        );
                                    }),
                                )
                                .child(brand_mark(&c))
                                .child(
                                    div()
                                        .text_sm()
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(c.text_primary)
                                        .child(i18n.t("app.name")),
                                ),
                        )
                        .child(div().w(px(1.)).h(px(16.)).bg(c.border_default).flex_shrink_0())
                        .child(
                            div()
                                .min_w(px(120.))
                                .max_w(px(720.))
                                .overflow_hidden()
                                .occlude()
                                .on_mouse_down(MouseButton::Left, |_, _, cx| {
                                    cx.stop_propagation();
                                })
                                .child(
                                    TabBar::new("workspace-tab-bar")
                                        .underline()
                                        .small()
                                        .menu(true)
                                        .max_width(px(200.))
                                        .selected_index(active_ix)
                                        .children(tab_elements)
                                        .on_click(cx.listener(|this, ix: &usize, window, cx| {
                                            this.dispatch_command(
                                                ShellCommand::SelectTab(*ix),
                                                window,
                                                cx,
                                            );
                                        }))
                                        .on_reorder(move |from, to, window, cx| {
                                            shell_entity.update(cx, |this, cx| {
                                                this.dispatch_command(
                                                    ShellCommand::ReorderTabs { from, to },
                                                    window,
                                                    cx,
                                                );
                                            });
                                        }),
                                ),
                        )
                        .child(
                            div()
                                .h_full()
                                .flex()
                                .items_center()
                                .flex_shrink_0()
                                .occlude()
                                .on_mouse_down(MouseButton::Left, |_, _, cx| {
                                    cx.stop_propagation();
                                })
                                .child(
                                    Button::new("new-session-tab")
                                        .ghost()
                                        .lc_icon_titlebar()
                                        .icon(IconName::Plus)
                                        .tooltip(i18n.t("shell.new_tab"))
                                        .on_click(cx.listener(|this, _, window, cx| {
                                            this.dispatch_command(
                                                ShellCommand::NewSession(TabKind::Home),
                                                window,
                                                cx,
                                            );
                                        })),
                                ),
                        )
                        // Empty titlebar drag spacer (no occlude / no stop_propagation) so
                        // dragging or double-clicking empty space moves/maximizes the window.
                        .child(div().flex_1().min_w(px(24.)).h_full()),
                )
                // Right cluster: Ctrl+K pill, Left/Bottom Dock toggles, Settings
                .child(
                    h_flex()
                        .id("titlebar-right-controls")
                        .h_full()
                        .gap(px(4.))
                        .items_center()
                        .flex_shrink_0()
                        .occlude()
                        .on_mouse_down(MouseButton::Left, |_, _, cx| {
                            cx.stop_propagation();
                        })
                        // Ctrl+K Command Palette pill
                        .child(
                            h_flex()
                                .id("titlebar-cmd-palette")
                                .h(px(26.))
                                .pl(px(9.))
                                .pr(px(5.))
                                .gap(px(6.))
                                .rounded(px(6.))
                                .bg(c.surface_panel)
                                .border_1()
                                .border_color(c.border_default)
                                .hover(|s| s.bg(c.surface_hover).border_color(c.border_strong))
                                .items_center()
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.dispatch_command(
                                        ShellCommand::OpenCommandPalette,
                                        window,
                                        cx,
                                    );
                                }))
                                .child(icon_14(IconName::Search, c.text_muted))
                                .child(
                                    div()
                                        .text_xs()
                                        .text_color(c.text_secondary)
                                        .child(i18n.t("shell.command_palette")),
                                )
                                .child(keycap("Ctrl+K", &c)),
                        )
                        .child(div().w(px(1.)).h(px(14.)).mx(px(2.)).bg(c.border_default))
                        .child(
                            Button::new("titlebar-toggle-left-dock")
                                .ghost()
                                .lc_icon_titlebar()
                                .selected(self.workspace.left_dock_open)
                                .icon(IconName::PanelLeft)
                                .tooltip(i18n.t("shell.toggle_left_dock"))
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.dispatch_command(ShellCommand::ToggleLeftDock, window, cx);
                                })),
                        )
                        .child(
                            Button::new("titlebar-toggle-bottom-dock")
                                .ghost()
                                .lc_icon_titlebar()
                                .selected(self.workspace.bottom_dock_open)
                                .icon(IconName::PanelBottom)
                                .tooltip(i18n.t("shell.toggle_bottom_dock"))
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.dispatch_command(
                                        ShellCommand::ToggleBottomDock,
                                        window,
                                        cx,
                                    );
                                })),
                        )
                        .child(
                            Button::new("titlebar-open-settings")
                                .ghost()
                                .lc_icon_titlebar()
                                .icon(IconName::Settings)
                                .tooltip(i18n.t("shell.settings"))
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.dispatch_command(ShellCommand::OpenSettings, window, cx);
                                })),
                        ),
                ),
        )
    }

    fn render_left_dock(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let c = self.colors;
        let i18n = self.i18n();
        let active_tab = self.workspace.left_dock_tab;

        let dock_tabs = [
            (LeftDockTab::Sessions, IconName::Bookmark, i18n.t("session.saved")),
            (LeftDockTab::Git, IconName::GitBranch, i18n.pick("Git", "Git")),
            (LeftDockTab::Outline, IconName::ListTree, i18n.pick("AST 大纲", "AST")),
        ];

        let content: AnyElement = match active_tab {
            LeftDockTab::Sessions => div()
                .id("left-dock-sessions-scroll")
                .size_full()
                .overflow_y_scroll()
                .child(self.render_left_sessions_list(cx))
                .into_any_element(),
            LeftDockTab::Git => self.git_panel.clone().into_any_element(),
            LeftDockTab::Outline => self.render_left_ast_outline(cx).into_any_element(),
        };

        v_flex()
            .w(px(256.))
            .h_full()
            .flex_shrink_0()
            .bg(c.surface_sidebar)
            // Left dock tab header (38px)
            .child(
                h_flex()
                    .h(px(38.))
                    .px(px(6.))
                    .gap(px(4.))
                    .items_center()
                    .bg(c.surface_toolbar)
                    .children(dock_tabs.into_iter().enumerate().map(|(ix, (tab, icon, label))| {
                        let selected = active_tab == tab;
                        h_flex()
                            .id(("left-dock-tab", ix))
                            .flex_1()
                            .h(px(28.))
                            .px(px(6.))
                            .gap(px(5.))
                            .rounded(px(5.))
                            .items_center()
                            .justify_center()
                            .bg(if selected {
                                c.surface_active
                            } else {
                                rgba(0x0000_0000).into()
                            })
                            .hover(|s| s.bg(c.surface_hover))
                            .cursor_pointer()
                            .on_click(cx.listener(move |this, _, window, cx| {
                                this.dispatch_command(ShellCommand::SetLeftDockTab(tab), window, cx);
                            }))
                            .child(icon_14(
                                icon,
                                if selected { c.accent } else { c.text_secondary },
                            ))
                            .child(
                                div()
                                    .text_xs()
                                    .font_weight(if selected {
                                        FontWeight::MEDIUM
                                    } else {
                                        FontWeight::NORMAL
                                    })
                                    .text_color(if selected {
                                        c.text_primary
                                    } else {
                                        c.text_secondary
                                    })
                                    .truncate()
                                    .child(label),
                            )
                    })),
            )
            .child(hairline_h(&c))
            .child(
                div()
                    .id("left-dock-body")
                    .flex_1()
                    .min_h_0()
                    .w_full()
                    .overflow_hidden()
                    .child(content),
            )
    }

    fn render_left_sessions_list(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let c = self.colors;
        let i18n = self.i18n();

        v_flex()
            .p(px(10.))
            .gap(px(14.))
            // Quick Session Launchers
            .child(
                v_flex()
                    .gap(px(4.))
                    .child(
                        div()
                            .px(px(6.))
                            .text_xs()
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(c.text_muted)
                            .child(i18n.t("session.new_session")),
                    )
                    .children(
                        [
                            TabKind::FolderCompare,
                            TabKind::TextCompare,
                            TabKind::TextMerge,
                            TabKind::TableCompare,
                            TabKind::StructuredCompare,
                            TabKind::HexCompare,
                            TabKind::ImageCompare,
                            TabKind::PlagiarismCompare,
                            TabKind::ApkCompare,
                            TabKind::SqliteCompare,
                            TabKind::BinaryCompare,
                            TabKind::DocCompare,
                            TabKind::AudioCompare,
                        ]
                        .into_iter()
                        .enumerate()
                        .map(|(ix, kind)| {
                            h_flex()
                                .id(("dock-new-session", ix))
                                .h(px(30.))
                                .px(px(8.))
                                .gap(px(8.))
                                .rounded(px(6.))
                                .items_center()
                                .hover(|s| s.bg(c.surface_hover))
                                .cursor_pointer()
                                .on_click(cx.listener(move |this, _, window, cx| {
                                    this.dispatch_command(ShellCommand::NewSession(kind), window, cx);
                                }))
                                .child(icon_14(kind.icon(), c.text_secondary))
                                .child(
                                    div()
                                        .text_size(px(12.5))
                                        .text_color(c.text_primary)
                                        .child(i18n.t(kind.label_key())),
                                )
                        }),
                    ),
            )
            .child(hairline_h(&c))
            // Saved Sessions
            .child(
                v_flex()
                    .gap(px(4.))
                    .child(
                        h_flex()
                            .px(px(6.))
                            .items_center()
                            .justify_between()
                            .child(
                                div()
                                    .text_xs()
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(c.text_muted)
                                    .child(i18n.t("session.saved")),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(c.text_muted)
                                    .child(self.workspace.saved_sessions.len().to_string()),
                            ),
                    )
                    .children(if self.workspace.saved_sessions.is_empty() {
                        vec![
                            div()
                                .px(px(8.))
                                .py(px(6.))
                                .text_xs()
                                .text_color(c.text_muted)
                                .child(i18n.t("session.empty_saved"))
                                .into_any_element(),
                        ]
                    } else {
                        self.workspace
                            .saved_sessions
                            .iter()
                            .enumerate()
                            .map(|(ix, s)| {
                                let sid = s.id;
                                let kind = TabKind::from_session_kind(s.profile.kind);
                                h_flex()
                                    .id(("dock-saved", ix))
                                    .h(px(30.))
                                    .px(px(8.))
                                    .gap(px(8.))
                                    .rounded(px(6.))
                                    .items_center()
                                    .hover(|st| st.bg(c.surface_hover))
                                    .cursor_pointer()
                                    .on_click(cx.listener(move |this, _, window, cx| {
                                        this.dispatch_command(
                                            ShellCommand::OpenSavedSession(sid),
                                            window,
                                            cx,
                                        );
                                    }))
                                    .child(icon_14(kind.icon(), c.accent))
                                    .child(
                                        div()
                                            .text_size(px(12.5))
                                            .text_color(c.text_primary)
                                            .truncate()
                                            .child(s.name.clone()),
                                    )
                                    .into_any_element()
                            })
                            .collect()
                    }),
            )
    }

    fn render_left_ast_outline(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let c = self.colors;
        let i18n = self.i18n();
        let outline_len = self.workspace.active_tab().ast_outline.len();

        if outline_len == 0 {
            return v_flex()
                .size_full()
                .p(px(10.))
                .gap(px(4.))
                .child(
                    v_flex()
                        .p(px(8.))
                        .gap(px(6.))
                        .child(
                            div()
                                .text_xs()
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(c.text_secondary)
                                .child(i18n.t("text.ast_outline")),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(c.text_muted)
                                .child(i18n.pick(
                                    "打开代码文件对比后，此处将显示函数、结构体与类的语义变更列表",
                                    "Open a code comparison to inspect function, struct, and class AST changes",
                                )),
                        ),
                )
                .into_any_element();
        }

        div()
            .size_full()
            .px(px(6.))
            .py(px(6.))
            .overflow_hidden()
            .child(
                uniform_list(
                    "left-ast-outline-list",
                    outline_len,
                    cx.processor(|this, range: Range<usize>, _window, cx| {
                        let c = this.colors;
                        let active_tab = this.workspace.active_tab();
                        let active_uuid = active_tab.uuid;
                        let outline = &active_tab.ast_outline;
                        let mut rows = Vec::with_capacity(range.len());

                        for ix in range {
                            let Some(sym) = outline.get(ix) else {
                                continue;
                            };
                            let dot_color = match sym.diff_kind {
                                DiffKind::Added => c.add_gutter,
                                DiffKind::Removed => c.del_gutter,
                                DiffKind::Modified => c.mod_gutter,
                                DiffKind::Moved => c.move_gutter,
                                DiffKind::Conflict => c.conflict_border,
                                DiffKind::Unchanged => c.text_muted,
                            };
                            let jump_left = sym.left_line.or(Some(sym.line));
                            let jump_right = sym.right_line;
                            rows.push(
                                div()
                                    .w_full()
                                    .h(px(AST_OUTLINE_ROW_HEIGHT_PX))
                                    .py(px(1.))
                                    .child(
                                        h_flex()
                                            .id(("ast-sym", ix))
                                            .w_full()
                                            .h(px(AST_OUTLINE_ROW_HEIGHT_PX - 2.0))
                                            .px(px(8.))
                                            .gap(px(8.))
                                            .rounded(px(4.))
                                            .items_center()
                                            .justify_between()
                                            .hover(|s| s.bg(c.surface_hover))
                                            .cursor_pointer()
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                if let Some(SessionViewEntity::TextDiff(tv)) =
                                                    this.view_entities.get(&active_uuid)
                                                {
                                                    tv.update(cx, |v, cx| {
                                                        v.jump_to_line(jump_left, jump_right, cx)
                                                    });
                                                }
                                            }))
                                            .child(
                                                h_flex()
                                                    .gap(px(6.))
                                                    .items_center()
                                                    .overflow_hidden()
                                                    .child(status_dot(dot_color))
                                                    .child(
                                                        div()
                                                            .text_xs()
                                                            .text_color(c.text_primary)
                                                            .truncate()
                                                            .child(sym.name.clone()),
                                                    ),
                                            )
                                            .child(
                                                div()
                                                    .text_xs()
                                                    .text_color(c.text_muted)
                                                    .flex_shrink_0()
                                                    .child(format!("L{}", sym.line)),
                                            ),
                                    )
                                    .into_any_element(),
                            );
                        }
                        rows
                    }),
                )
                .size_full()
                .track_scroll(&self.ast_scroll),
            )
            .into_any_element()
    }

    fn render_bottom_dock(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let c = self.colors;
        let i18n = self.i18n();
        let active_tab = self.workspace.bottom_dock_tab;

        let tabs = [
            (BottomDockTab::AiAssistant, IconName::Sparkles, i18n.t("ai.panel_title")),
            (
                BottomDockTab::LineDetail,
                IconName::Columns2,
                i18n.t("text.line_detail_strip"),
            ),
            (BottomDockTab::OperationLog, IconName::Terminal, i18n.t("shell.logs")),
        ];

        let body: AnyElement = match active_tab {
            BottomDockTab::AiAssistant => self.render_bottom_ai_panel(cx).into_any_element(),
            BottomDockTab::LineDetail => self
                .render_line_detail_strip(self.workspace.active_tab())
                .into_any_element(),
            BottomDockTab::OperationLog => self.render_operation_log(cx).into_any_element(),
        };

        v_flex()
            .w_full()
            .h(px(208.))
            .flex_shrink_0()
            .bg(c.surface_panel)
            .child(hairline_h(&c))
            // Bottom dock header (36px)
            .child(
                h_flex()
                    .h(px(36.))
                    .px(px(8.))
                    .bg(c.surface_toolbar)
                    .items_center()
                    .justify_between()
                    .child(
                        h_flex()
                            .gap(px(4.))
                            .items_center()
                            .children(tabs.into_iter().enumerate().map(|(ix, (tab, icon, label))| {
                                let selected = active_tab == tab;
                                h_flex()
                                    .id(("bottom-dock-tab", ix))
                                    .h(px(28.))
                                    .px(px(9.))
                                    .gap(px(6.))
                                    .rounded(px(5.))
                                    .items_center()
                                    .bg(if selected {
                                        c.surface_active
                                    } else {
                                        rgba(0x0000_0000).into()
                                    })
                                    .hover(|s| s.bg(c.surface_hover))
                                    .cursor_pointer()
                                    .on_click(cx.listener(move |this, _, window, cx| {
                                        this.dispatch_command(
                                            ShellCommand::SetBottomDockTab(tab),
                                            window,
                                            cx,
                                        );
                                    }))
                                    .child(icon_14(
                                        icon,
                                        if selected { c.accent } else { c.text_secondary },
                                    ))
                                    .child(
                                        div()
                                            .text_xs()
                                            .font_weight(if selected {
                                                FontWeight::MEDIUM
                                            } else {
                                                FontWeight::NORMAL
                                            })
                                            .text_color(if selected {
                                                c.text_primary
                                            } else {
                                                c.text_secondary
                                            })
                                            .child(label),
                                    )
                            })),
                    )
                    .child(
                        Button::new("bottom-dock-close")
                            .ghost()
                            .lc_icon_sm()
                            .icon(IconName::X)
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.dispatch_command(ShellCommand::ToggleBottomDock, window, cx);
                            })),
                    ),
            )
            .child(hairline_h(&c))
            .child(
                div()
                    .id("bottom-dock-body")
                    .flex_1()
                    .overflow_y_scroll()
                    .child(body),
            )
    }

    fn render_bottom_ai_panel(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let c = self.colors;
        let i18n = self.i18n();
        let cred = resolve_credential(&self.workspace.config.ai);
        let (cred_dot, cred_label) = match cred {
            Ok((_, CredentialSource::Config)) => (c.success, i18n.pick("设置密钥 · 手动触发", "Settings key · Manual")),
            Ok((_, CredentialSource::EnvLovelyCompare)) => (c.success, "LOVELYCOMPARE_AI_KEY · Manual"),
            Ok((_, CredentialSource::EnvOpenAi)) => (c.success, "OPENAI_API_KEY · Manual"),
            Err(_) => (c.warning, i18n.pick("未配置密钥", "Key not configured")),
        };

        let ai_state = &self.workspace.active_tab().ai;
        let loading = ai_state.loading;
        let has_output = ai_state.summary.is_some() || ai_state.preview.is_some() || ai_state.error.is_some();

        let mut content = v_flex().p(px(12.)).gap(px(10.)).child(
            // Header toolbar with manual triggers only
            h_flex()
                .items_center()
                .justify_between()
                .gap(px(8.))
                .child(
                    h_flex()
                        .gap(px(8.))
                        .items_center()
                        .child(status_dot(cred_dot))
                        .child(
                            div()
                                .text_xs()
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(c.text_primary)
                                .child(self.workspace.config.ai.model.clone()),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(c.text_muted)
                                .child(cred_label),
                        ),
                )
                .child(
                    h_flex()
                        .gap(px(6.))
                        .items_center()
                        .when(has_output, |row| {
                            row.child(
                                Button::new("ai-dock-clear")
                                    .ghost()
                                    .lc_toolbar()
                                    .label(i18n.pick("清空", "Clear"))
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.dispatch_command(ShellCommand::ClearAiPanel, window, cx);
                                    })),
                            )
                        })
                        .child(
                            Button::new("ai-dock-config")
                                .ghost()
                                .lc_toolbar()
                                .icon(IconName::KeyRound)
                                .label(i18n.t("settings.ai"))
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.dispatch_command(ShellCommand::OpenSettings, window, cx);
                                })),
                        )
                        .child(
                            Button::new("ai-dock-preview")
                                .secondary()
                                .lc_toolbar()
                                .icon(IconName::ShieldCheck)
                                .label(i18n.pick("预览脱敏请求体", "Preview Redacted Payload"))
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.dispatch_command(
                                        ShellCommand::PreviewAiPayload,
                                        window,
                                        cx,
                                    );
                                })),
                        )
                        .child(
                            Button::new("ai-dock-trigger")
                                .primary()
                                .lc_action()
                                .icon(IconName::Sparkles)
                                .disabled(loading)
                                .label(if loading {
                                    i18n.t("ai.loading")
                                } else {
                                    i18n.pick("生成当前差异摘要", "Summarize Current Diff")
                                })
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.dispatch_command(
                                        ShellCommand::TriggerAiSummary,
                                        window,
                                        cx,
                                    );
                                })),
                        ),
                ),
        );

        // Error banner
        if let Some(err) = &ai_state.error {
            content = content.child(
                h_flex()
                    .px(px(10.))
                    .py(px(8.))
                    .gap(px(8.))
                    .rounded(px(6.))
                    .bg(c.del_bg)
                    .border_1()
                    .border_color(c.del_gutter)
                    .items_start()
                    .child(status_dot(c.danger))
                    .child(
                        div()
                            .flex_1()
                            .text_xs()
                            .text_color(c.del_fg)
                            .child(err.clone()),
                    ),
            );
        }

        // Structured DiffSummaryResponse view
        if let Some(summary) = &ai_state.summary {
            let mut card = v_flex()
                .p(px(10.))
                .gap(px(8.))
                .rounded(px(6.))
                .bg(c.surface_editor)
                .border_1()
                .border_color(c.border_default)
                .child(
                    div()
                        .text_xs()
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(c.text_primary)
                        .child(summary.overview.clone()),
                );

            if !summary.semantic_highlights.is_empty() {
                card = card.child(
                    v_flex()
                        .gap(px(4.))
                        .children(summary.semantic_highlights.iter().map(|h| {
                            h_flex()
                                .gap(px(6.))
                                .items_start()
                                .child(div().pt(px(5.)).child(status_dot(c.accent)))
                                .child(
                                    div()
                                        .flex_1()
                                        .text_xs()
                                        .text_color(c.text_secondary)
                                        .child(h.clone()),
                                )
                        })),
                );
            }

            if !summary.risk_callouts.is_empty() {
                card = card.child(
                    v_flex()
                        .gap(px(4.))
                        .children(summary.risk_callouts.iter().map(|risk| {
                            let (sev_color, sev_label) = match risk.severity {
                                RiskSeverity::High => (c.danger, i18n.pick("高风险", "High")),
                                RiskSeverity::Medium => (c.warning, i18n.pick("中风险", "Medium")),
                                RiskSeverity::Low => (c.info, i18n.pick("提示", "Low")),
                            };
                            h_flex()
                                .px(px(8.))
                                .py(px(4.))
                                .gap(px(8.))
                                .rounded(px(4.))
                                .bg(c.surface_panel)
                                .border_l_2()
                                .border_color(sev_color)
                                .items_start()
                                .child(
                                    div()
                                        .text_xs()
                                        .font_weight(FontWeight::MEDIUM)
                                        .text_color(sev_color)
                                        .flex_shrink_0()
                                        .child(sev_label),
                                )
                                .child(
                                    div()
                                        .flex_1()
                                        .text_xs()
                                        .text_color(c.text_primary)
                                        .child(format!("{}: {}", risk.title, risk.detail)),
                                )
                        })),
                );
            }

            let usage_str = summary
                .usage
                .map(|u| format!(" · {} tok", u.total_tokens))
                .unwrap_or_default();
            card = card.child(
                div()
                    .text_xs()
                    .text_color(c.text_muted)
                    .child(format!(
                        "{}{} · {} {}",
                        summary.model,
                        usage_str,
                        summary.redaction_count,
                        i18n.pick("处本地脱敏", "local redactions")
                    )),
            );

            content = content.child(card);
        }

        // Local-only redacted AiPayloadPreview inspection block
        if let Some(preview) = &ai_state.preview {
            content = content.child(
                v_flex()
                    .p(px(10.))
                    .gap(px(6.))
                    .rounded(px(6.))
                    .bg(c.surface_editor)
                    .border_1()
                    .border_color(c.border_default)
                    .child(
                        h_flex()
                            .items_center()
                            .justify_between()
                            .gap(px(8.))
                            .child(
                                div()
                                    .text_xs()
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(c.text_primary)
                                    .child(format!(
                                        "{} ({} / {} B · {} {})",
                                        i18n.pick("本地脱敏请求预览（未发送）", "Local Redacted Preview (Not Sent)"),
                                        preview.payload_bytes,
                                        preview.max_context_bytes,
                                        preview.redaction_count,
                                        i18n.pick("处已脱敏", "redacted")
                                    )),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(c.text_muted)
                                    .child(preview.endpoint.clone()),
                            ),
                    )
                    .child(
                        div()
                            .p(px(8.))
                            .rounded(px(4.))
                            .bg(c.surface_panel)
                            .text_xs()
                            .text_color(c.text_secondary)
                            .child(preview.user_prompt.clone()),
                    ),
            );
        }

        // Default calm privacy notice when idle
        if !loading && !has_output {
            content = content.child(
                div()
                    .p(px(10.))
                    .rounded(px(6.))
                    .bg(c.surface_editor)
                    .border_1()
                    .border_color(c.border_default)
                    .text_xs()
                    .text_color(c.text_secondary)
                    .child(i18n.t("ai.manual_only_notice")),
            );
        }

        content
    }

    /// Scheme B classic feature: stacked character-level line alignment strip.
    fn render_line_detail_strip(&self, tab: &SessionTab) -> impl IntoElement {
        let c = self.colors;
        let i18n = self.i18n();

        let Some(detail) = &tab.focused_line else {
            return v_flex()
                .p(px(12.))
                .gap(px(6.))
                .child(
                    div()
                        .text_xs()
                        .text_color(c.text_muted)
                        .child(i18n.pick(
                            "在文本对比或三路合并中选中任意行，此处将上下叠放并精确高亮字符级差异",
                            "Select any line in Text Compare or 3-Way Merge to inspect stacked character-level alignment",
                        )),
                )
                .into_any_element();
        };

        render_stacked_line_pair(detail, &c).into_any_element()
    }

    fn render_operation_log(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let c = self.colors;
        let i18n = self.i18n();

        v_flex()
            .p(px(10.))
            .gap(px(6.))
            .child(
                h_flex()
                    .justify_between()
                    .items_center()
                    .child(
                        div()
                            .text_xs()
                            .text_color(c.text_muted)
                            .child(format!(
                                "{} {}",
                                self.workspace.logs.len(),
                                i18n.pick("条记录", "entries")
                            )),
                    )
                    .child(
                        Button::new("clear-op-log")
                            .ghost()
                            .lc_chip()
                            .label(i18n.pick("清空日志", "Clear"))
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.dispatch_command(
                                    ShellCommand::ClearOperationLog,
                                    window,
                                    cx,
                                );
                            })),
                    ),
            )
            .child(
                v_flex()
                    .gap(px(2.))
                    .children(self.workspace.logs.iter().rev().take(60).enumerate().map(
                        |(ix, entry)| {
                            let dot = match entry.level {
                                LogLevel::Info => c.info,
                                LogLevel::Success => c.success,
                                LogLevel::Warning => c.warning,
                                LogLevel::Error => c.danger,
                            };
                            h_flex()
                                .id(("log-row", ix))
                                .h(px(22.))
                                .px(px(6.))
                                .gap(px(8.))
                                .items_center()
                                .rounded(px(4.))
                                .child(status_dot(dot))
                                .child(
                                    div()
                                        .text_xs()
                                        .text_color(c.text_muted)
                                        .flex_shrink_0()
                                        .child(entry.timestamp.clone()),
                                )
                                .child(
                                    div()
                                        .text_xs()
                                        .text_color(c.text_primary)
                                        .truncate()
                                        .child(entry.message.clone()),
                                )
                        },
                    )),
            )
    }

    fn render_status_bar(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let c = self.colors;
        let i18n = self.i18n();
        let active = self.workspace.active_tab();
        let st = &active.status;
        let theme_id = self.workspace.theme();
        let theme_tooltip = format!(
            "{} · {}",
            theme_id.display_name(i18n.locale()),
            i18n.pick("点击切换主题", "Switch Theme")
        );
        let locale_tooltip = i18n.pick("中文 · 点击切换 English", "English · Switch to 中文");
        let has_view_status = st.badge.is_some() || st.summary_note.is_some();
        let show_encoding = active.kind != TabKind::Home
            && has_view_status
            && (!st.encoding.is_empty() || !st.eol.is_empty());
        let encoding_display = match (st.encoding.is_empty(), st.eol.is_empty()) {
            (false, false) => format!("{}  {}", st.encoding, st.eol),
            (false, true) => st.encoding.clone(),
            (true, false) => st.eol.clone(),
            (true, true) => String::new(),
        };
        let show_legacy_counts = !has_view_status
            && (st.added > 0 || st.removed > 0 || st.modified > 0 || st.moved > 0);

        h_flex()
            .h(px(28.))
            .w_full()
            .flex_shrink_0()
            .px(px(12.))
            .bg(c.surface_statusbar)
            .border_t_1()
            .border_color(c.border_default)
            .items_center()
            .justify_between()
            .text_xs()
            // Left group: active mode + view-supplied encoding/EOL + badge + summary
            .child(
                h_flex()
                    .gap(px(12.))
                    .items_center()
                    .child(
                        h_flex()
                            .gap(px(6.))
                            .items_center()
                            .child(status_dot(c.accent))
                            .child(
                                div()
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(c.text_primary)
                                    .child(i18n.t(active.kind.label_key())),
                            ),
                    )
                    .when(show_encoding, |el| {
                        el.child(div().text_color(c.text_muted).child(encoding_display))
                    })
                    .when(show_legacy_counts, |el| {
                        el.child(
                            h_flex()
                                .gap(px(8.))
                                .items_center()
                                .child(
                                    div()
                                        .text_color(c.add_fg)
                                        .child(format!("+{}", st.added)),
                                )
                                .child(
                                    div()
                                        .text_color(c.del_fg)
                                        .child(format!("-{}", st.removed)),
                                )
                                .child(
                                    div()
                                        .text_color(c.mod_fg)
                                        .child(format!("~{}", st.modified)),
                                )
                                .when(st.moved > 0, |el| {
                                    el.child(
                                        div()
                                            .text_color(c.move_fg)
                                            .child(format!("M{}", st.moved)),
                                    )
                                }),
                        )
                    })
                    .when_some(st.badge.clone(), |el, badge| {
                        el.child(
                            div()
                                .h(px(20.))
                                .px(px(6.))
                                .flex()
                                .items_center()
                                .rounded(px(4.))
                                .bg(c.surface_panel)
                                .border_1()
                                .border_color(c.border_default)
                                .text_color(c.accent)
                                .child(badge),
                        )
                    })
                    .when_some(st.summary_note.clone(), |el, note| {
                        el.child(div().text_color(c.text_secondary).child(note))
                    }),
            )
            // Right group: ONLY two clean icon-only buttons (Theme + Language)
            .child(
                h_flex()
                    .gap(px(4.))
                    .items_center()
                    .child(
                        Button::new("statusbar-cycle-theme")
                            .ghost()
                            .lc_icon_sm()
                            .text_color(c.text_secondary)
                            .icon(if theme_id.is_dark() {
                                IconName::Moon
                            } else {
                                IconName::Sun
                            })
                            .tooltip(theme_tooltip)
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.dispatch_command(ShellCommand::CycleTheme, window, cx);
                            })),
                    )
                    .child(
                        Button::new("statusbar-toggle-locale")
                            .ghost()
                            .lc_icon_sm()
                            .text_color(c.text_secondary)
                            .icon(IconName::Languages)
                            .tooltip(locale_tooltip)
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.dispatch_command(ShellCommand::ToggleLocale, window, cx);
                            })),
                    ),
            )
    }

    fn render_split_drop_overlay(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let c = self.colors;
        let i18n = self.i18n();
        let drag_count = self.external_drag_paths.len();
        let is_pair_drag = drag_count >= 2;
        let dragged_label = if drag_count == 1 {
            concise_path_name(&self.external_drag_paths[0])
        } else if drag_count >= 2 {
            format!(
                "{} <-> {}",
                concise_path_name(&self.external_drag_paths[0]),
                concise_path_name(&self.external_drag_paths[1])
            )
        } else {
            String::new()
        };

        let active_is_home = self.workspace.active_tab().kind == TabKind::Home;
        let left_sub = if is_pair_drag {
            format!(
                "{} ({drag_count} {})",
                i18n.pick("释放即自动双侧对比", "Drop to auto-compare both sides"),
                i18n.pick("项", "items"),
            )
        } else if active_is_home {
            i18n.pick("填入首页左侧 (L) 路径", "Populate Home Left (L) slot")
                .to_string()
        } else {
            i18n.pick("就地更新当前视图左侧 (L) 并重新对比", "Update active view Left (L) in place")
                .to_string()
        };
        let right_sub = if is_pair_drag {
            format!(
                "{} ({drag_count} {})",
                i18n.pick("释放即自动双侧对比", "Drop to auto-compare both sides"),
                i18n.pick("项", "items"),
            )
        } else if active_is_home {
            i18n.pick("填入首页右侧 (R) 路径", "Populate Home Right (R) slot")
                .to_string()
        } else {
            i18n.pick("就地更新当前视图右侧 (R) 并重新对比", "Update active view Right (R) in place")
                .to_string()
        };

        let left_drag_bg = c.del_bg;
        let left_drag_border = c.del_gutter;
        let right_drag_bg = c.add_bg;
        let right_drag_border = c.add_gutter;
        let card_bg = c.surface_elevated;
        let zone_idle_bg = c.surface_panel.opacity(0.92);

        h_flex()
            .id("split-drop-overlay")
            .absolute()
            .inset_0()
            .occlude()
            .p(px(16.))
            .gap(px(14.))
            .bg(c.modal_scrim())
            // Left Zone (L · 左侧)
            .child(
                v_flex()
                    .id("split-drop-zone-left")
                    .flex_1()
                    .h_full()
                    .min_w_0()
                    .rounded(px(10.))
                    .bg(zone_idle_bg)
                    .border_2()
                    .border_color(c.border_strong)
                    .items_center()
                    .justify_center()
                    .p(px(20.))
                    .drag_over::<ExternalPaths>(move |style, _, _, _| {
                        style.bg(left_drag_bg).border_2().border_color(left_drag_border)
                    })
                    .on_drop(cx.listener(|this, paths: &ExternalPaths, window, cx| {
                        cx.stop_propagation();
                        this.clear_external_drag();
                        this.handle_external_drop_side(DropSide::Left, paths.paths(), window, cx);
                    }))
                    .child(
                        v_flex()
                            .max_w(px(340.))
                            .px(px(20.))
                            .py(px(16.))
                            .gap(px(8.))
                            .rounded(px(8.))
                            .bg(card_bg)
                            .border_1()
                            .border_color(c.del_gutter)
                            .shadow_md()
                            .items_center()
                            .child(
                                h_flex()
                                    .gap(px(6.))
                                    .items_center()
                                    .child(status_dot(c.del_gutter))
                                    .child(
                                        div()
                                            .px(px(6.))
                                            .py(px(2.))
                                            .rounded(px(4.))
                                            .bg(c.del_bg)
                                            .text_xs()
                                            .font_weight(FontWeight::BOLD)
                                            .text_color(c.del_fg)
                                            .child("L"),
                                    )
                                    .child(
                                        div()
                                            .text_xs()
                                            .font_weight(FontWeight::MEDIUM)
                                            .text_color(c.text_secondary)
                                            .child(i18n.pick("左侧", "Left")),
                                    ),
                            )
                            .child(
                                div()
                                    .text_sm()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(c.text_primary)
                                    .child(i18n.pick("L · 拖放至左侧", "L · Drop into Left")),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(c.text_secondary)
                                    .child(left_sub),
                            )
                            .when(!dragged_label.is_empty(), |card| {
                                card.child(
                                    div()
                                        .max_w(px(280.))
                                        .truncate()
                                        .px(px(8.))
                                        .py(px(3.))
                                        .rounded(px(4.))
                                        .bg(c.surface_panel)
                                        .border_1()
                                        .border_color(c.border_default)
                                        .text_xs()
                                        .text_color(c.text_muted)
                                        .child(dragged_label.clone()),
                                )
                            }),
                    ),
            )
            // Right Zone (R · 右侧)
            .child(
                v_flex()
                    .id("split-drop-zone-right")
                    .flex_1()
                    .h_full()
                    .min_w_0()
                    .rounded(px(10.))
                    .bg(zone_idle_bg)
                    .border_2()
                    .border_color(c.border_strong)
                    .items_center()
                    .justify_center()
                    .p(px(20.))
                    .drag_over::<ExternalPaths>(move |style, _, _, _| {
                        style
                            .bg(right_drag_bg)
                            .border_2()
                            .border_color(right_drag_border)
                    })
                    .on_drop(cx.listener(|this, paths: &ExternalPaths, window, cx| {
                        cx.stop_propagation();
                        this.clear_external_drag();
                        this.handle_external_drop_side(DropSide::Right, paths.paths(), window, cx);
                    }))
                    .child(
                        v_flex()
                            .max_w(px(340.))
                            .px(px(20.))
                            .py(px(16.))
                            .gap(px(8.))
                            .rounded(px(8.))
                            .bg(card_bg)
                            .border_1()
                            .border_color(c.add_gutter)
                            .shadow_md()
                            .items_center()
                            .child(
                                h_flex()
                                    .gap(px(6.))
                                    .items_center()
                                    .child(status_dot(c.add_gutter))
                                    .child(
                                        div()
                                            .px(px(6.))
                                            .py(px(2.))
                                            .rounded(px(4.))
                                            .bg(c.add_bg)
                                            .text_xs()
                                            .font_weight(FontWeight::BOLD)
                                            .text_color(c.add_fg)
                                            .child("R"),
                                    )
                                    .child(
                                        div()
                                            .text_xs()
                                            .font_weight(FontWeight::MEDIUM)
                                            .text_color(c.text_secondary)
                                            .child(i18n.pick("右侧", "Right")),
                                    ),
                            )
                            .child(
                                div()
                                    .text_sm()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(c.text_primary)
                                    .child(i18n.pick("R · 拖放至右侧", "R · Drop into Right")),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(c.text_secondary)
                                    .child(right_sub),
                            )
                            .when(!dragged_label.is_empty(), |card| {
                                card.child(
                                    div()
                                        .max_w(px(280.))
                                        .truncate()
                                        .px(px(8.))
                                        .py(px(3.))
                                        .rounded(px(4.))
                                        .bg(c.surface_panel)
                                        .border_1()
                                        .border_color(c.border_default)
                                        .text_xs()
                                        .text_color(c.text_muted)
                                        .child(dragged_label),
                                )
                            }),
                    ),
            )
    }

    fn render_toast(&self, cx: &mut Context<Self>) -> Option<AnyElement> {
        let toast = self.workspace.toast.as_ref()?;
        let c = self.colors;
        let dot = match toast.level {
            LogLevel::Info => c.info,
            LogLevel::Success => c.success,
            LogLevel::Warning => c.warning,
            LogLevel::Error => c.danger,
        };
        Some(
            h_flex()
                .id("shell-toast")
                .absolute()
                .right(px(16.))
                .bottom(px(40.))
                .occlude()
                .min_w(px(240.))
                .max_w(px(440.))
                .w_auto()
                .overflow_hidden()
                .shadow_md()
                .px(px(12.))
                .py(px(8.))
                .gap(px(8.))
                .rounded(px(6.))
                .bg(c.surface_elevated)
                .border_1()
                .border_color(c.border_strong)
                .items_center()
                .child(div().flex_shrink_0().child(status_dot(dot)))
                .child(
                    div()
                        .flex_auto()
                        .min_w_0()
                        .overflow_hidden()
                        .truncate()
                        .text_xs()
                        .text_color(c.text_primary)
                        .child(toast.text.clone()),
                )
                .child(
                    div().flex_shrink_0().child(
                        Button::new("toast-dismiss")
                            .ghost()
                            .lc_icon_sm()
                            .icon(IconName::X)
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.dispatch_command(ShellCommand::DismissToast, window, cx);
                            })),
                    ),
                )
                .into_any_element(),
        )
    }
}

fn render_stacked_line_pair(detail: &FocusedLineDetail, c: &DiffThemeColors) -> impl IntoElement {
    let left_ln = detail
        .left_line
        .map(|n| n.to_string())
        .unwrap_or_else(|| "-".into());
    let right_ln = detail
        .right_line
        .map(|n| n.to_string())
        .unwrap_or_else(|| "-".into());

    v_flex()
        .p(px(10.))
        .gap(px(4.))
        .child(
            h_flex()
                .px(px(8.))
                .py(px(4.))
                .gap(px(10.))
                .rounded(px(4.))
                .bg(c.del_bg)
                .border_l_2()
                .border_color(c.del_gutter)
                .child(
                    div()
                        .w(px(44.))
                        .text_right()
                        .text_xs()
                        .text_color(c.text_muted)
                        .child(left_ln),
                )
                .child(
                    div()
                        .flex_1()
                        .text_xs()
                        .text_color(c.text_primary)
                        .child(detail.left_text.clone()),
                ),
        )
        .child(
            h_flex()
                .px(px(8.))
                .py(px(4.))
                .gap(px(10.))
                .rounded(px(4.))
                .bg(c.add_bg)
                .border_l_2()
                .border_color(c.add_gutter)
                .child(
                    div()
                        .w(px(44.))
                        .text_right()
                        .text_xs()
                        .text_color(c.text_muted)
                        .child(right_ln),
                )
                .child(
                    div()
                        .flex_1()
                        .text_xs()
                        .text_color(c.text_primary)
                        .child(detail.right_text.clone()),
                ),
        )
}

impl Focusable for LovelyCompareShell {
    fn focus_handle(&self, _cx: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

impl Render for LovelyCompareShell {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        if self.external_drag_active && !cx.has_active_drag() {
            self.clear_external_drag();
        }
        let show_split_drop_overlay = self.external_drag_active && cx.has_active_drag();

        let c = self.colors;
        let i18n = self.i18n();
        let active_tab = self.workspace.active_tab();

        let active_canvas: AnyElement = if active_tab.kind == TabKind::Home {
            render_home_view(
                &self.workspace,
                &self.home_inputs,
                &c,
                i18n,
                |cmd, this: &mut Self, window, cx| this.dispatch_command(cmd, window, cx),
                cx,
            )
            .into_any_element()
        } else if let Some(view) = self.view_entities.get(&active_tab.uuid) {
            view.into_any_element()
        } else {
            div().size_full().bg(c.surface_editor).into_any_element()
        };

        let key_ctx = if self.command_palette.is_open {
            "CommandPalette"
        } else {
            "LovelyCompareShell"
        };

        v_flex()
            .id("lovelycompare-shell")
            .relative()
            .size_full()
            .bg(c.surface_window)
            .text_color(c.text_primary)
            .key_context(key_ctx)
            .track_focus(&self.focus_handle)
            .on_drag_move::<ExternalPaths>(cx.listener(
                |this, event: &DragMoveEvent<ExternalPaths>, _, cx| {
                    let dragged = event.drag(cx).paths();
                    if !this.external_drag_active || this.external_drag_paths.as_slice() != dragged
                    {
                        this.external_drag_active = true;
                        this.external_drag_paths = dragged.to_vec();
                        cx.notify();
                    }
                },
            ))
            .on_file_drop_exit(cx.listener(|this, _, _, cx| {
                if this.external_drag_active {
                    this.clear_external_drag();
                    cx.notify();
                }
            }))
            .on_drop(cx.listener(|this, paths: &ExternalPaths, window, cx| {
                this.clear_external_drag();
                this.handle_external_drop_fallback(paths.paths(), window, cx);
            }))
            .on_action(cx.listener(|_, _: &Quit, _, cx| cx.quit()))
            .on_action(cx.listener(|this, _: &OpenCommandPalette, window, cx| {
                this.dispatch_command(ShellCommand::OpenCommandPalette, window, cx);
            }))
            .on_action(cx.listener(|this, _: &CloseOverlay, window, cx| {
                if this.command_palette.is_open {
                    this.dispatch_command(ShellCommand::CloseCommandPalette, window, cx);
                } else if this.settings_dialog.is_open {
                    this.dispatch_command(ShellCommand::CloseSettings, window, cx);
                } else if this.workspace.toast.is_some() {
                    this.dispatch_command(ShellCommand::DismissToast, window, cx);
                }
            }))
            .on_action(cx.listener(|this, _: &ToggleLeftDock, window, cx| {
                this.dispatch_command(ShellCommand::ToggleLeftDock, window, cx);
            }))
            .on_action(cx.listener(|this, _: &ToggleBottomDock, window, cx| {
                this.dispatch_command(ShellCommand::ToggleBottomDock, window, cx);
            }))
            .on_action(cx.listener(|this, _: &ToggleLanguage, window, cx| {
                this.dispatch_command(ShellCommand::ToggleLocale, window, cx);
            }))
            .on_action(cx.listener(|this, _: &CycleTheme, window, cx| {
                this.dispatch_command(ShellCommand::CycleTheme, window, cx);
            }))
            .on_action(cx.listener(|this, _: &OpenSettings, window, cx| {
                this.dispatch_command(ShellCommand::OpenSettings, window, cx);
            }))
            .on_action(cx.listener(|this, _: &NewTextCompare, window, cx| {
                this.dispatch_command(ShellCommand::NewSession(TabKind::TextCompare), window, cx);
            }))
            .on_action(cx.listener(|this, _: &NewFolderCompare, window, cx| {
                this.dispatch_command(ShellCommand::NewSession(TabKind::FolderCompare), window, cx);
            }))
            .on_action(cx.listener(|this, _: &CompareClipboard, window, cx| {
                this.dispatch_command(ShellCommand::CompareClipboard, window, cx);
            }))
            .on_action(cx.listener(|this, _: &CloseActiveTab, window, cx| {
                this.dispatch_command(ShellCommand::CloseActiveTab, window, cx);
            }))
            .on_action(cx.listener(|this, _: &NextTab, _, cx| {
                this.workspace.select_next_tab();
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &PrevTab, _, cx| {
                this.workspace.select_prev_tab();
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &PaletteMoveUp, _, cx| {
                if this.command_palette.is_open {
                    this.command_palette.move_up();
                    cx.notify();
                }
            }))
            .on_action(cx.listener(|this, _: &PaletteMoveDown, _, cx| {
                if this.command_palette.is_open {
                    this.command_palette.move_down();
                    cx.notify();
                }
            }))
            .on_action(cx.listener(|this, _: &PaletteConfirm, window, cx| {
                if this.command_palette.is_open {
                    if let Some(cmd) = this.command_palette.selected_command() {
                        this.command_palette.close();
                        this.dispatch_command(cmd, window, cx);
                    }
                }
            }))
            // 1. Unified TitleBar with draggable tabs
            .child(self.render_title_bar(cx))
            // 2. Main Studio Body: Left Dock + (Session Canvas / Bottom Dock)
            .child(
                h_flex()
                    .flex_1()
                    .w_full()
                    .overflow_hidden()
                    .when(self.workspace.left_dock_open, |row| {
                        row.child(self.render_left_dock(cx)).child(hairline_v(&c))
                    })
                    .child(
                        v_flex()
                            .flex_1()
                            .min_w_0()
                            .h_full()
                            .overflow_hidden()
                            .child(
                                div()
                                    .relative()
                                    .flex_1()
                                    .w_full()
                                    .min_w_0()
                                    .overflow_hidden()
                                    .child(active_canvas)
                                    .when(show_split_drop_overlay, |canvas| {
                                        canvas.child(self.render_split_drop_overlay(cx))
                                    }),
                            )
                            .when(self.workspace.bottom_dock_open, |col| {
                                col.child(self.render_bottom_dock(cx))
                            }),
                    ),
            )
            // 3. Crisp 28px Status Bar
            .child(self.render_status_bar(cx))
            // 4. Floating Toast
            .when_some(self.render_toast(cx), |root, toast| root.child(toast))
            // 5. Floating Ctrl+K Command Palette
            .when(self.command_palette.is_open, |root| {
                root.child(render_command_palette(
                    &self.command_palette,
                    &c,
                    i18n,
                    |cmd, this: &mut Self, window, cx| {
                        this.command_palette.close();
                        this.dispatch_command(cmd, window, cx);
                    },
                    cx,
                ))
            })
            // 6. Floating Tabbed Settings Modal
            .when(self.settings_dialog.is_open, |root| {
                root.child(render_settings_dialog(
                    &self.settings_dialog,
                    &c,
                    i18n,
                    |action, this: &mut Self, window, cx| {
                        this.handle_settings_action(action, window, cx);
                    },
                    cx,
                ))
            })
    }
}

/// Build or update a shared [`VfsRouter`] with configured SFTP profiles while keeping
/// [`SftpFs`] lazily uninitialized when no profiles exist and preserving warm archive TOC/file
/// caches (`ZipFs`, `TarFs`, `SevenZFs`, `RarFs`, `GitFs`) across SFTP config updates.
fn build_vfs_router_with_sftp_profiles(
    existing: Option<&VfsRouter>,
    profiles: &[SftpProfile],
) -> VfsRouter {
    match existing {
        None => {
            let router = VfsRouter::new();
            if !profiles.is_empty() {
                let sftp = router.sftp();
                for profile in profiles {
                    sftp.register_profile(profile.clone());
                }
            }
            router
        }
        Some(prev) => {
            if profiles.is_empty() && !prev.is_sftp_initialized() {
                return prev.clone();
            }
            let sftp = SftpFs::new();
            for profile in profiles {
                sftp.register_profile(profile.clone());
            }
            prev.clone().with_sftp(Arc::new(sftp))
        }
    }
}

/// Default on-disk directory where virtual archive entries are materialized for local-path views.
pub fn vfs_cache_root() -> PathBuf {
    std::env::temp_dir()
        .join("LovelyCompare")
        .join("vfs-cache")
}

/// Prune expired entries (`age > max_age`) and enforce an LRU total-size cap (`max_bytes`)
/// inside `cache_root`, removing emptied subdirectories afterwards.
///
/// Returns `(removed_files, removed_bytes)`. Never follows symlinks.
pub fn prune_vfs_cache_dir(
    cache_root: &Path,
    now: SystemTime,
    max_age: Duration,
    max_bytes: u64,
) -> (usize, u64) {
    if !cache_root.is_dir() {
        return (0, 0);
    }

    let mut stack = vec![cache_root.to_path_buf()];
    let mut subdirs: Vec<PathBuf> = Vec::new();
    let mut survivors: Vec<(PathBuf, u64, SystemTime)> = Vec::new();
    let mut total_bytes: u64 = 0;
    let mut removed_files: usize = 0;
    let mut removed_bytes: u64 = 0;

    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() {
                continue;
            }
            if ft.is_dir() {
                subdirs.push(path.clone());
                stack.push(path);
                continue;
            }
            if !ft.is_file() {
                continue;
            }
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            let size = meta.len();
            let last_used = match (meta.accessed().ok(), meta.modified().ok()) {
                (Some(a), Some(m)) => a.max(m),
                (Some(a), None) => a,
                (None, Some(m)) => m,
                (None, None) => SystemTime::UNIX_EPOCH,
            };
            let age = now.duration_since(last_used).unwrap_or(Duration::ZERO);
            if age > max_age {
                if std::fs::remove_file(&path).is_ok() {
                    removed_files += 1;
                    removed_bytes = removed_bytes.saturating_add(size);
                }
            } else {
                total_bytes = total_bytes.saturating_add(size);
                survivors.push((path, size, last_used));
            }
        }
    }

    // Enforce LRU total-size cap (evict oldest-used files first).
    if total_bytes > max_bytes {
        survivors.sort_by(|a, b| a.2.cmp(&b.2).then_with(|| a.0.cmp(&b.0)));
        for (path, size, _) in survivors {
            if total_bytes <= max_bytes {
                break;
            }
            if std::fs::remove_file(&path).is_ok() {
                total_bytes = total_bytes.saturating_sub(size);
                removed_files += 1;
                removed_bytes = removed_bytes.saturating_add(size);
            }
        }
    }

    // Clean up now-empty cache hash subdirectories (deepest first).
    for dir in subdirs.into_iter().rev() {
        let _ = std::fs::remove_dir(dir);
    }

    (removed_files, removed_bytes)
}

/// Determine the default target side when external paths are dropped on non-canvas window chrome
/// (titlebar, left dock, or status bar) outside the split L / R drop zones.
pub fn smart_fallback_drop_side(
    active_tab_kind: TabKind,
    home_left: &str,
    home_right: &str,
    active_has_left: bool,
    active_has_right: bool,
) -> DropSide {
    if active_tab_kind == TabKind::Home {
        if home_left.trim().is_empty() {
            DropSide::Left
        } else if home_right.trim().is_empty() {
            DropSide::Right
        } else {
            DropSide::Left
        }
    } else if !active_has_left {
        DropSide::Left
    } else if !active_has_right {
        DropSide::Right
    } else {
        DropSide::Left
    }
}

/// Parse `LOVELYCOMPARE_INITIAL_TAB` into a [`TabKind`].
pub fn parse_initial_tab(raw: &str) -> Option<TabKind> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "home" => Some(TabKind::Home),
        "folder" | "folder-compare" | "folder_compare" => Some(TabKind::FolderCompare),
        "sync" | "folder-sync" | "folder_sync" => Some(TabKind::FolderSync),
        "text" | "text-compare" | "text_compare" => Some(TabKind::TextCompare),
        "merge" | "text-merge" | "text_merge" => Some(TabKind::TextMerge),
        "table" | "table-compare" | "table_compare" => Some(TabKind::TableCompare),
        "structured" | "structured-compare" | "structured_compare" => {
            Some(TabKind::StructuredCompare)
        }
        "hex" | "hex-compare" | "hex_compare" => Some(TabKind::HexCompare),
        "image" | "image-compare" | "image_compare" | "picture" => Some(TabKind::ImageCompare),
        "plagiarism" | "plagiarism-compare" | "plagiarism_compare" => {
            Some(TabKind::PlagiarismCompare)
        }
        "apk" | "apk-compare" | "apk_compare" => Some(TabKind::ApkCompare),
        "sqlite" | "sqlite-compare" | "sqlite_compare" | "db" => Some(TabKind::SqliteCompare),
        "binary" | "binary-compare" | "binary_compare" | "pe" | "elf" | "macho" | "ipa" | "jar" => {
            Some(TabKind::BinaryCompare)
        }
        "doc" | "docs" | "doc-compare" | "doc_compare" | "pdf" | "docx" | "pptx" => {
            Some(TabKind::DocCompare)
        }
        "audio" | "audio-compare" | "audio_compare" | "media" => Some(TabKind::AudioCompare),
        _ => None,
    }
}

/// Parse `LOVELYCOMPARE_INITIAL_THEME` into a [`ThemeId`].
pub fn parse_initial_theme(raw: &str) -> Option<ThemeId> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "precision-dark" | "precision_dark" | "dark" => Some(ThemeId::PrecisionDark),
        "precision-light" | "precision_light" | "light" => Some(ThemeId::PrecisionLight),
        "warm-paper" | "warm_paper" | "paper" => Some(ThemeId::WarmPaper),
        "warm-charcoal" | "warm_charcoal" | "charcoal" => Some(ThemeId::WarmCharcoal),
        _ => None,
    }
}

/// Parse `LOVELYCOMPARE_INITIAL_LOCALE` into a [`Locale`].
pub fn parse_initial_locale(raw: &str) -> Option<Locale> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "zh" | "zh-cn" | "zh_cn" | "cn" => Some(Locale::ZhCn),
        "en" | "en-us" | "en_us" => Some(Locale::EnUs),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::{Duration, SystemTime};

    use lc_core::{Locale, SftpAuthKind, SftpProfile, ThemeId};
    use uuid::Uuid;

    use super::{
        build_vfs_router_with_sftp_profiles, parse_initial_locale, parse_initial_tab,
        parse_initial_theme, prune_vfs_cache_dir, smart_fallback_drop_side,
    };
    use crate::state::{DropSide, TabKind};

    #[test]
    fn smart_fallback_drop_side_fills_empty_slots_before_replacing_left() {
        assert_eq!(
            smart_fallback_drop_side(TabKind::Home, "", "", false, false),
            DropSide::Left
        );
        assert_eq!(
            smart_fallback_drop_side(TabKind::Home, "E:/a.rs", "", false, false),
            DropSide::Right
        );
        assert_eq!(
            smart_fallback_drop_side(TabKind::Home, "E:/a.rs", "E:/b.rs", false, false),
            DropSide::Left
        );
        assert_eq!(
            smart_fallback_drop_side(TabKind::TextCompare, "", "", false, false),
            DropSide::Left
        );
        assert_eq!(
            smart_fallback_drop_side(TabKind::TextCompare, "", "", true, false),
            DropSide::Right
        );
        assert_eq!(
            smart_fallback_drop_side(TabKind::TextCompare, "", "", true, true),
            DropSide::Left
        );
    }

    #[test]
    fn startup_env_parsers_cover_all_tabs_themes_and_locales() {
        assert_eq!(parse_initial_tab("home"), Some(TabKind::Home));
        assert_eq!(parse_initial_tab("text"), Some(TabKind::TextCompare));
        assert_eq!(parse_initial_tab("merge"), Some(TabKind::TextMerge));
        assert_eq!(parse_initial_tab("folder"), Some(TabKind::FolderCompare));
        assert_eq!(parse_initial_tab("sync"), Some(TabKind::FolderSync));
        assert_eq!(parse_initial_tab("table"), Some(TabKind::TableCompare));
        assert_eq!(parse_initial_tab("structured"), Some(TabKind::StructuredCompare));
        assert_eq!(parse_initial_tab("hex"), Some(TabKind::HexCompare));
        assert_eq!(parse_initial_tab("image"), Some(TabKind::ImageCompare));
        assert_eq!(parse_initial_tab("plagiarism"), Some(TabKind::PlagiarismCompare));
        assert_eq!(parse_initial_tab("apk"), Some(TabKind::ApkCompare));
        assert_eq!(parse_initial_tab("sqlite"), Some(TabKind::SqliteCompare));
        assert_eq!(parse_initial_tab("binary"), Some(TabKind::BinaryCompare));
        assert_eq!(parse_initial_tab("doc"), Some(TabKind::DocCompare));
        assert_eq!(parse_initial_tab("audio"), Some(TabKind::AudioCompare));
        assert_eq!(parse_initial_tab("unknown"), None);

        assert_eq!(parse_initial_theme("precision-dark"), Some(ThemeId::PrecisionDark));
        assert_eq!(parse_initial_theme("precision-light"), Some(ThemeId::PrecisionLight));
        assert_eq!(parse_initial_theme("warm-paper"), Some(ThemeId::WarmPaper));
        assert_eq!(parse_initial_theme("warm-charcoal"), Some(ThemeId::WarmCharcoal));
        assert_eq!(parse_initial_theme("neon"), None);

        assert_eq!(parse_initial_locale("zh"), Some(Locale::ZhCn));
        assert_eq!(parse_initial_locale("en"), Some(Locale::EnUs));
        assert_eq!(parse_initial_locale("zh-CN"), Some(Locale::ZhCn));
        assert_eq!(parse_initial_locale("en-US"), Some(Locale::EnUs));
        assert_eq!(parse_initial_locale("fr"), None);
    }

    #[test]
    fn shared_vfs_router_preserves_archive_caches_and_lazy_sftp() {
        let initial = build_vfs_router_with_sftp_profiles(None, &[]);
        assert!(!initial.is_sftp_initialized());

        let profile = SftpProfile {
            id: "prod".into(),
            name: "prod".into(),
            host: "example.com".into(),
            port: 22,
            username: "deploy".into(),
            default_path: "/".into(),
            auth: SftpAuthKind::Agent,
            use_ssh_config: false,
        };
        let updated = build_vfs_router_with_sftp_profiles(Some(&initial), &[profile]);
        assert!(updated.is_sftp_initialized());
        assert!(Arc::ptr_eq(initial.zip(), updated.zip()));
        assert!(Arc::ptr_eq(initial.tar(), updated.tar()));
        assert!(Arc::ptr_eq(initial.seven_z(), updated.seven_z()));
        assert!(Arc::ptr_eq(initial.rar(), updated.rar()));
    }

    #[test]
    fn prune_vfs_cache_dir_enforces_ttl_and_lru_size_cap() {
        let root = std::env::temp_dir().join(format!("lc-vfs-cache-test-{}", Uuid::new_v4()));
        let bucket_a = root.join("aaaa");
        let bucket_b = root.join("bbbb");
        std::fs::create_dir_all(&bucket_a).unwrap();
        std::fs::create_dir_all(&bucket_b).unwrap();

        let file_old = bucket_a.join("old.bin");
        std::fs::write(&file_old, vec![1u8; 1024]).unwrap();
        std::thread::sleep(Duration::from_millis(25));
        let file_new = bucket_b.join("new.bin");
        std::fs::write(&file_new, vec![2u8; 1024]).unwrap();

        // 1. LRU size cap (1500 B) evicts oldest file while preserving newest file + removing empty dir.
        let now = SystemTime::now();
        let (removed, bytes) =
            prune_vfs_cache_dir(&root, now, Duration::from_secs(3600), 1500);
        assert_eq!(removed, 1);
        assert_eq!(bytes, 1024);
        assert!(!file_old.exists());
        assert!(!bucket_a.exists());
        assert!(file_new.exists());

        // 2. TTL eviction (> 24h) removes remaining file when clock advances past max_age.
        let future = now + Duration::from_secs(25 * 3600);
        let (removed_ttl, bytes_ttl) =
            prune_vfs_cache_dir(&root, future, Duration::from_secs(24 * 3600), u64::MAX);
        assert_eq!(removed_ttl, 1);
        assert_eq!(bytes_ttl, 1024);
        assert!(!file_new.exists());
        assert!(!bucket_b.exists());

        // 3. Missing directory is a clean no-op.
        let missing = root.join("does-not-exist");
        assert_eq!(
            prune_vfs_cache_dir(&missing, future, Duration::from_secs(60), 1024),
            (0, 0)
        );

        let _ = std::fs::remove_dir_all(&root);
    }
}
