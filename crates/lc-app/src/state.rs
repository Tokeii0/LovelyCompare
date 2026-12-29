//! Central workspace state, session tabs, dock slots, operation log, and persistence bridge.
//!
//! Designed with clean typed slots (`SessionTab`, `ShellCommand`, `AstOutlineItem`,
//! `FocusedLineDetail`) so Wave 3B comparison views plug straight into the shell without
//! rewriting chrome, tabs, docks, palette, or settings.

use std::path::{Path, PathBuf};

use chrono::Local;
use gpui_kit::assets::IconName;
use lc_ai::{AiPayloadPreview, DiffSummaryResponse};
use lc_core::{
    AppConfig, ConfigStore, DiffKind, FileFormatRule, Locale, RecentEntry, SavedSession,
    SessionKind, SessionProfile, ThemeId, VfsUri,
};
use lc_data::{DataInspectorValues, ImageCompareResult, StructuredDiffResult, TableDiffResult};
use lc_vfs::{FolderCompareResult, GitRepoSummary, SyncPlan};
use uuid::Uuid;

/// Stable identifier for an open workspace tab.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TabId(pub u64);

/// Session kind associated with a workspace tab (1:1 mirror of `lc_core::SessionKind`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TabKind {
    Home,
    FolderCompare,
    FolderSync,
    TextCompare,
    TextMerge,
    TableCompare,
    StructuredCompare,
    HexCompare,
    ImageCompare,
    PlagiarismCompare,
    ApkCompare,
    SqliteCompare,
    BinaryCompare,
    DocCompare,
    AudioCompare,
}

impl TabKind {
    /// Core & Data comparison modes (8 cards: 4×2 uniform Home grid).
    pub const CORE_SESSION_CARDS: [Self; 8] = [
        Self::FolderCompare,
        Self::FolderSync,
        Self::TextCompare,
        Self::TextMerge,
        Self::TableCompare,
        Self::StructuredCompare,
        Self::HexCompare,
        Self::ImageCompare,
    ];

    /// Forensics & Specialized Analysis modes (6 cards: 3×2 uniform Home grid).
    pub const FORENSIC_SESSION_CARDS: [Self; 6] = [
        Self::PlagiarismCompare,
        Self::ApkCompare,
        Self::SqliteCompare,
        Self::BinaryCompare,
        Self::DocCompare,
        Self::AudioCompare,
    ];

    /// All 14 comparison and analysis session modes.
    pub const ALL_SESSION_CARDS: [Self; 14] = [
        Self::FolderCompare,
        Self::FolderSync,
        Self::TextCompare,
        Self::TextMerge,
        Self::TableCompare,
        Self::StructuredCompare,
        Self::HexCompare,
        Self::ImageCompare,
        Self::PlagiarismCompare,
        Self::ApkCompare,
        Self::SqliteCompare,
        Self::BinaryCompare,
        Self::DocCompare,
        Self::AudioCompare,
    ];

    pub const fn to_session_kind(self) -> SessionKind {
        match self {
            Self::Home => SessionKind::Home,
            Self::FolderCompare => SessionKind::FolderCompare,
            Self::FolderSync => SessionKind::FolderSync,
            Self::TextCompare => SessionKind::TextCompare,
            Self::TextMerge => SessionKind::TextMerge,
            Self::TableCompare => SessionKind::TableCompare,
            Self::StructuredCompare => SessionKind::StructuredCompare,
            Self::HexCompare => SessionKind::HexCompare,
            Self::ImageCompare => SessionKind::ImageCompare,
            Self::PlagiarismCompare => SessionKind::PlagiarismCompare,
            Self::ApkCompare => SessionKind::ApkCompare,
            Self::SqliteCompare => SessionKind::SqliteCompare,
            Self::BinaryCompare => SessionKind::BinaryCompare,
            Self::DocCompare => SessionKind::DocCompare,
            Self::AudioCompare => SessionKind::AudioCompare,
        }
    }

    pub const fn from_session_kind(kind: SessionKind) -> Self {
        match kind {
            SessionKind::Home => Self::Home,
            SessionKind::FolderCompare => Self::FolderCompare,
            SessionKind::FolderSync => Self::FolderSync,
            SessionKind::TextCompare => Self::TextCompare,
            SessionKind::TextMerge => Self::TextMerge,
            SessionKind::TableCompare => Self::TableCompare,
            SessionKind::StructuredCompare => Self::StructuredCompare,
            SessionKind::HexCompare => Self::HexCompare,
            SessionKind::ImageCompare => Self::ImageCompare,
            SessionKind::PlagiarismCompare => Self::PlagiarismCompare,
            SessionKind::ApkCompare => Self::ApkCompare,
            SessionKind::SqliteCompare => Self::SqliteCompare,
            SessionKind::BinaryCompare => Self::BinaryCompare,
            SessionKind::DocCompare => Self::DocCompare,
            SessionKind::AudioCompare => Self::AudioCompare,
        }
    }

    pub const fn label_key(self) -> &'static str {
        self.to_session_kind().label_key()
    }

    /// Consistent 16px Lucide icon for each session mode.
    pub const fn icon(self) -> IconName {
        match self {
            Self::Home => IconName::House,
            Self::FolderCompare => IconName::FolderOpen,
            Self::FolderSync => IconName::FolderSync,
            Self::TextCompare => IconName::FileDiff,
            Self::TextMerge => IconName::GitMerge,
            Self::TableCompare => IconName::FileSpreadsheet,
            Self::StructuredCompare => IconName::Braces,
            Self::HexCompare => IconName::Binary,
            Self::ImageCompare => IconName::Images,
            Self::PlagiarismCompare => IconName::ScanSearch,
            Self::ApkCompare => IconName::Smartphone,
            Self::SqliteCompare => IconName::Database,
            Self::BinaryCompare => IconName::Cpu,
            Self::DocCompare => IconName::FileText,
            Self::AudioCompare => IconName::AudioWaveform,
        }
    }
}

/// Active tab inside the collapsible Left Dock.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum LeftDockTab {
    #[default]
    Sessions,
    Git,
    Outline,
}

/// Active tab inside the collapsible Bottom Dock.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum BottomDockTab {
    AiAssistant,
    #[default]
    LineDetail,
    OperationLog,
}

/// Severity level for status toasts and activity log entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LogLevel {
    Info,
    Success,
    Warning,
    Error,
}

/// Single entry rendered in the Bottom Dock Operation Log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperationLogEntry {
    pub timestamp: String,
    pub level: LogLevel,
    pub message: String,
}

/// Transient non-blocking toast message displayed in the bottom-right corner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToastMessage {
    pub id: u64,
    pub level: LogLevel,
    pub text: String,
}

/// Semantic symbol entry shown in the Left Dock AST Outline panel (populated by `TextDiffView`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AstOutlineItem {
    pub name: String,
    pub kind_label: String,
    pub line: usize,
    pub left_line: Option<usize>,
    pub right_line: Option<usize>,
    pub diff_kind: DiffKind,
}

/// Character-level detail for the currently focused line, feeding Scheme B's bottom Line Detail Strip.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FocusedLineDetail {
    pub left_line: Option<usize>,
    pub right_line: Option<usize>,
    pub left_text: String,
    pub right_text: String,
    /// Byte-offset ranges `(start, end)` highlighted as deleted/changed on the left line.
    pub left_spans: Vec<(usize, usize)>,
    /// Byte-offset ranges `(start, end)` highlighted as added/changed on the right line.
    pub right_spans: Vec<(usize, usize)>,
}

/// Per-session live metrics displayed in the crisp 24px Status Bar.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionStatusInfo {
    pub badge: Option<String>,
    pub encoding: String,
    pub eol: String,
    pub diff_count: usize,
    pub added: usize,
    pub removed: usize,
    pub modified: usize,
    pub moved: usize,
    pub conflicts: usize,
    pub summary_note: Option<String>,
}

impl Default for SessionStatusInfo {
    fn default() -> Self {
        Self {
            badge: None,
            encoding: "UTF-8".into(),
            eol: "LF".into(),
            diff_count: 0,
            added: 0,
            removed: 0,
            modified: 0,
            moved: 0,
            conflicts: 0,
            summary_note: None,
        }
    }
}

/// Manual-trigger-only AI panel state scoped to a single session tab.
#[derive(Debug, Clone, Default)]
pub struct AiPanelState {
    /// True while a user-initiated background AI request is in flight.
    pub loading: bool,
    /// Active selected diff excerpt supplied by the comparison view (sent only on manual click).
    pub selected_diff_snippet: Option<String>,
    /// Optional language hint for the selected diff snippet (e.g. `"rust"`, `"toml"`).
    pub selected_language: Option<String>,
    /// Structured summary returned by `lc_ai::AiClient::summarize_diff`.
    pub summary: Option<DiffSummaryResponse>,
    /// Local-only redacted payload preview returned by `lc_ai::AiClient::preview_diff_summary`.
    pub preview: Option<AiPayloadPreview>,
    /// Last error returned by local preview or remote AI call.
    pub error: Option<String>,
}

/// Strongly typed engine payload hooks populated by Wave 3B views without changing shell wiring.
#[derive(Debug, Clone, Default)]
pub struct Wave3bViewHooks {
    pub folder_compare: Option<FolderCompareResult>,
    pub sync_plan: Option<SyncPlan>,
    pub git_repo_summary: Option<GitRepoSummary>,
    pub table_diff: Option<TableDiffResult>,
    pub structured_diff: Option<StructuredDiffResult>,
    pub hex_inspector: Option<DataInspectorValues>,
    pub image_compare: Option<ImageCompareResult>,
}

/// Open session tab owned by [`WorkspaceState`].
#[derive(Debug, Clone)]
pub struct SessionTab {
    pub id: TabId,
    /// Stable UUID linking this tab to its GPUI view entity (`ViewEvent::UpdateStatus`, etc.).
    pub uuid: Uuid,
    pub kind: TabKind,
    pub title: String,
    pub dirty: bool,
    pub profile: SessionProfile,
    pub status: SessionStatusInfo,
    pub ast_outline: Vec<AstOutlineItem>,
    pub focused_line: Option<FocusedLineDetail>,
    pub ai: AiPanelState,
    pub hooks: Wave3bViewHooks,
}

impl SessionTab {
    pub fn home(id: TabId, title: impl Into<String>) -> Self {
        Self {
            id,
            uuid: Uuid::new_v4(),
            kind: TabKind::Home,
            title: title.into(),
            dirty: false,
            profile: SessionProfile::default(),
            status: SessionStatusInfo::default(),
            ast_outline: Vec::new(),
            focused_line: None,
            ai: AiPanelState::default(),
            hooks: Wave3bViewHooks::default(),
        }
    }

    pub fn new_session(id: TabId, kind: TabKind, title: impl Into<String>, profile: SessionProfile) -> Self {
        Self {
            id,
            uuid: Uuid::new_v4(),
            kind,
            title: title.into(),
            dirty: false,
            profile,
            status: SessionStatusInfo::default(),
            ast_outline: Vec::new(),
            focused_line: None,
            ai: AiPanelState::default(),
            hooks: Wave3bViewHooks::default(),
        }
    }

    /// Build the best available diff snippet from the active selection or focused line for manual AI inspection.
    pub fn effective_ai_diff_snippet(&self) -> Option<String> {
        if let Some(snippet) = self
            .ai
            .selected_diff_snippet
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Some(snippet.to_string());
        }
        if let Some(line) = &self.focused_line {
            let mut out = String::new();
            if let Some(lno) = line.left_line {
                out.push_str(&format!("--- L{lno}\n- {}\n", line.left_text));
            }
            if let Some(rno) = line.right_line {
                out.push_str(&format!("+++ R{rno}\n+ {}\n", line.right_text));
            }
            if !out.trim().is_empty() {
                return Some(out);
            }
        }
        if self.profile.left.is_some() || self.profile.right.is_some() {
            let left = self
                .profile
                .left
                .as_ref()
                .map(|u| u.display_short())
                .unwrap_or_else(|| "<none>".into());
            let right = self
                .profile
                .right
                .as_ref()
                .map(|u| u.display_short())
                .unwrap_or_else(|| "<none>".into());
            return Some(format!(
                "--- {left}\n+++ {right}\n@@ session: {:?} | +{} -{} ~{} @@",
                self.kind, self.status.added, self.status.removed, self.status.modified
            ));
        }
        None
    }
}

/// Target comparison side for split `L` / `R` drag-and-drop routing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DropSide {
    Left,
    Right,
}

impl DropSide {
    #[inline]
    pub const fn is_right(self) -> bool {
        matches!(self, Self::Right)
    }

    #[inline]
    pub const fn short_code(self) -> &'static str {
        match self {
            Self::Left => "L",
            Self::Right => "R",
        }
    }

    #[inline]
    pub const fn label(self, locale: Locale) -> &'static str {
        match (self, locale) {
            (Self::Left, Locale::ZhCn) => "左侧",
            (Self::Left, Locale::EnUs) => "Left",
            (Self::Right, Locale::ZhCn) => "右侧",
            (Self::Right, Locale::EnUs) => "Right",
        }
    }

    #[inline]
    pub const fn opposite(self) -> Self {
        match self {
            Self::Left => Self::Right,
            Self::Right => Self::Left,
        }
    }
}

/// Format a dropped local path concisely for toast notifications using its filename basename
/// (falling back to the raw string only for root paths like `E:\` or `/`).
pub fn concise_path_name(path: &Path) -> String {
    if let Some(name) = path.file_name().map(|n| n.to_string_lossy()) {
        let trimmed = name.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    let raw = path.to_string_lossy();
    let trimmed = raw.trim_end_matches(['/', '\\']);
    if let Some(last) = trimmed.rsplit(['/', '\\']).next().filter(|s| !s.is_empty()) {
        last.to_string()
    } else {
        raw.into_owned()
    }
}

/// Format a [`VfsUri`] concisely for toast notifications using its filename basename when present.
pub fn concise_uri_name(uri: &VfsUri) -> String {
    uri.file_name()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| uri.display_short())
}

/// Check whether an active comparison tab can accept a 2-file drop in place for `inferred`.
pub fn active_tab_matches_inferred_kind(active: TabKind, inferred: SessionKind) -> bool {
    if active == TabKind::Home {
        return false;
    }
    let active_sk = active.to_session_kind();
    active_sk == inferred
        || (active == TabKind::FolderSync && inferred == SessionKind::FolderCompare)
}

/// Pure routing decision for external OS file drops onto a specific `DropSide`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExternalDropAction {
    Noop,
    /// Populate one side of Home Quick Compare without launching yet (opposite side is empty).
    PopulateHomeSingle { side: DropSide, path: PathBuf },
    /// Populate one side of Home Quick Compare and immediately launch auto-detected comparison
    /// because the opposite side is already filled.
    LaunchHomePair { left: String, right: String },
    /// Update one side (`L` or `R`) of the active comparison view in place.
    UpdateActiveViewSide { side: DropSide, path: PathBuf },
    /// Load both `L` and `R` into the active comparison view in place (matching `SessionKind`).
    UpdateActiveViewBoth {
        inferred: SessionKind,
        left: PathBuf,
        right: PathBuf,
    },
    /// Open a new auto-detected comparison tab with `left` and `right`.
    OpenNewPairTab {
        inferred: SessionKind,
        left: PathBuf,
        right: PathBuf,
    },
}

/// Compute the deterministic routing plan for dropping `paths` onto `side`.
pub fn plan_external_drop(
    active_tab_kind: TabKind,
    home_left: &str,
    home_right: &str,
    side: DropSide,
    paths: &[PathBuf],
) -> ExternalDropAction {
    if paths.is_empty() {
        return ExternalDropAction::Noop;
    }

    if paths.len() >= 2 {
        let left = paths[0].clone();
        let right = paths[1].clone();
        let left_uri = VfsUri::from_local_path(&left);
        let right_uri = VfsUri::from_local_path(&right);
        let inferred = SessionKind::infer_from_uris(&left_uri, Some(&right_uri));
        if active_tab_matches_inferred_kind(active_tab_kind, inferred) {
            return ExternalDropAction::UpdateActiveViewBoth {
                inferred,
                left,
                right,
            };
        }
        return ExternalDropAction::OpenNewPairTab {
            inferred,
            left,
            right,
        };
    }

    let single = paths[0].clone();
    if active_tab_kind == TabKind::Home {
        let display = single.to_string_lossy().into_owned();
        let left_trim = home_left.trim();
        let right_trim = home_right.trim();
        match side {
            DropSide::Left => {
                if !right_trim.is_empty() {
                    ExternalDropAction::LaunchHomePair {
                        left: display,
                        right: right_trim.to_string(),
                    }
                } else {
                    ExternalDropAction::PopulateHomeSingle { side, path: single }
                }
            }
            DropSide::Right => {
                if !left_trim.is_empty() {
                    ExternalDropAction::LaunchHomePair {
                        left: left_trim.to_string(),
                        right: display,
                    }
                } else {
                    ExternalDropAction::PopulateHomeSingle { side, path: single }
                }
            }
        }
    } else {
        ExternalDropAction::UpdateActiveViewSide { side, path: single }
    }
}

/// Format a concise user-facing toast for single-side Home drop.
pub fn format_home_single_drop_toast(locale: Locale, side: DropSide, path: &Path) -> String {
    let name = concise_path_name(path);
    match (side, locale) {
        (DropSide::Left, Locale::ZhCn) => format!("已填入左侧 (L): {name}，请再拖入右侧 (R)"),
        (DropSide::Left, Locale::EnUs) => {
            format!("Loaded into Left (L): {name} — drop Right (R) to compare")
        }
        (DropSide::Right, Locale::ZhCn) => format!("已填入右侧 (R): {name}，请再拖入左侧 (L)"),
        (DropSide::Right, Locale::EnUs) => {
            format!("Loaded into Right (R): {name} — drop Left (L) to compare")
        }
    }
}

/// Format a concise user-facing toast for in-place active-view single-side drop.
pub fn format_active_view_side_drop_toast(locale: Locale, side: DropSide, path: &Path) -> String {
    let name = concise_path_name(path);
    match (side, locale) {
        (DropSide::Left, Locale::ZhCn) => format!("已更新左侧 (L): {name}"),
        (DropSide::Left, Locale::EnUs) => format!("Updated Left (L): {name}"),
        (DropSide::Right, Locale::ZhCn) => format!("已更新右侧 (R): {name}"),
        (DropSide::Right, Locale::EnUs) => format!("Updated Right (R): {name}"),
    }
}

/// Format a concise user-facing toast for 2-file pair drops (in-place or new tab).
pub fn format_pair_drop_toast(
    locale: Locale,
    in_place: bool,
    inferred: SessionKind,
    left: &Path,
    right: &Path,
) -> String {
    let left_name = concise_path_name(left);
    let right_name = concise_path_name(right);
    if in_place {
        match locale {
            Locale::ZhCn => format!("已更新双侧对比: {left_name} <-> {right_name}"),
            Locale::EnUs => format!("Updated both sides: {left_name} <-> {right_name}"),
        }
    } else {
        let mode_label = lc_core::tr(locale, inferred.label_key());
        match locale {
            Locale::ZhCn => format!("已打开 [{mode_label}]: {left_name} <-> {right_name}"),
            Locale::EnUs => format!("Opened [{mode_label}]: {left_name} <-> {right_name}"),
        }
    }
}

/// Returns true when a view path input currently displays a built-in demo/sample placeholder
/// (such as `"build_v1.elf (sample)"` or `"demo_reference_master.wav (demo)"`) rather than a
/// real user path.
pub fn is_demo_placeholder_path(raw: &str) -> bool {
    let trimmed = raw.trim();
    trimmed.ends_with("(sample)") || trimmed.ends_with("(demo)")
}

/// Pure helper capturing the `set_side_path` transition for dual-side views that pre-populate
/// demo/sample placeholders: updating one side clears any demo placeholder on the opposite side
/// and returns `(cleared_opposite, ready_to_auto_load)`.
pub fn plan_side_path_update(opposite_current_value: &str) -> (bool, bool) {
    let opposite_trim = opposite_current_value.trim();
    if opposite_trim.is_empty() {
        (false, false)
    } else if is_demo_placeholder_path(opposite_trim) {
        (true, false)
    } else {
        (false, true)
    }
}

/// Commands dispatched by the Command Palette, toolbar, menus, and Wave 3B views.
#[derive(Debug, Clone)]
pub enum ShellCommand {
    NewSession(TabKind),
    OpenProfile {
        title: Option<String>,
        profile: SessionProfile,
    },
    OpenQuickCompare {
        left: String,
        right: String,
        explicit_kind: Option<TabKind>,
    },
    OpenSavedSession(Uuid),
    DeleteSavedSession(Uuid),
    OpenRecent(Uuid),
    SaveActiveSession,
    SelectTab(usize),
    CloseTab(TabId),
    CloseActiveTab,
    CloseOtherTabs(TabId),
    ReorderTabs {
        from: usize,
        to: usize,
    },
    SwitchTheme(ThemeId),
    CycleTheme,
    ToggleLocale,
    SetLocale(Locale),
    ToggleLeftDock,
    SetLeftDockTab(LeftDockTab),
    ToggleBottomDock,
    SetBottomDockTab(BottomDockTab),
    ToggleMinimap,
    ToggleLineDetailStrip,
    ToggleBezierRibbons,
    OpenCommandPalette,
    CloseCommandPalette,
    OpenSettings,
    CloseSettings,
    OpenGitQuickCompare,
    CompareClipboard,
    HandleExternalDrop(Vec<PathBuf>),
    DropPathsOnSide {
        side: DropSide,
        paths: Vec<PathBuf>,
    },
    PopulateHomePath {
        is_left: bool,
        path: String,
    },
    TriggerAiSummary,
    PreviewAiPayload,
    ClearAiPanel,
    ClearOperationLog,
    DismissToast,
}

/// Central application workspace state persisted via `lc_core::ConfigStore`.
pub struct WorkspaceState {
    pub store: Option<ConfigStore>,
    pub config: AppConfig,
    pub saved_sessions: Vec<SavedSession>,
    pub recent_history: Vec<RecentEntry>,
    pub format_rules: Vec<FileFormatRule>,

    pub tabs: Vec<SessionTab>,
    pub active_tab_id: TabId,
    next_tab_seq: u64,

    pub left_dock_open: bool,
    pub left_dock_tab: LeftDockTab,
    pub bottom_dock_open: bool,
    pub bottom_dock_tab: BottomDockTab,

    pub git_dialog_open: bool,
    /// Rolling last-2 OS clipboard text snapshots for zero-tempfile Clipboard Quick Compare.
    pub clipboard_history: Vec<String>,
    pub logs: Vec<OperationLogEntry>,
    pub toast: Option<ToastMessage>,
    next_toast_seq: u64,
}

impl WorkspaceState {
    /// Load persisted state from the OS standard config directory (`%APPDATA%\LovelyCompare`).
    pub fn load_default() -> Self {
        match ConfigStore::new() {
            Ok(store) => Self::with_store(store),
            Err(_) => Self::in_memory(AppConfig::default()),
        }
    }

    /// Initialize workspace state backed by a specific [`ConfigStore`] (ideal for isolated tests).
    pub fn with_store(store: ConfigStore) -> Self {
        let config = store.load_config().unwrap_or_default();
        let saved_sessions = store.load_sessions().unwrap_or_default();
        let recent_history = store.load_history().unwrap_or_default();
        let format_rules = store
            .load_rules()
            .unwrap_or_else(|_| FileFormatRule::builtin_defaults());

        let mut state = Self::in_memory(config);
        state.store = Some(store);
        state.saved_sessions = saved_sessions;
        state.recent_history = recent_history;
        state.format_rules = format_rules;
        state
    }

    /// In-memory workspace state without disk backing.
    pub fn in_memory(config: AppConfig) -> Self {
        let left_dock_open = config.left_dock_open;
        let bottom_dock_open = config.bottom_dock_open;
        let home_title = lc_core::tr(config.locale, "session.home");
        let home_tab = SessionTab::home(TabId(1), home_title);

        let mut state = Self {
            store: None,
            config,
            saved_sessions: Vec::new(),
            recent_history: Vec::new(),
            format_rules: FileFormatRule::builtin_defaults(),
            tabs: vec![home_tab],
            active_tab_id: TabId(1),
            next_tab_seq: 2,
            left_dock_open,
            left_dock_tab: LeftDockTab::Sessions,
            bottom_dock_open,
            bottom_dock_tab: BottomDockTab::LineDetail,
            git_dialog_open: false,
            clipboard_history: Vec::new(),
            logs: Vec::new(),
            toast: None,
            next_toast_seq: 1,
        };
        state.push_log(
            LogLevel::Info,
            match state.config.locale {
                Locale::ZhCn => "工作台已就绪 (GPUI Kit 1.1)",
                Locale::EnUs => "Workspace ready (GPUI Kit 1.1)",
            },
        );
        state
    }

    pub fn locale(&self) -> Locale {
        self.config.locale
    }

    pub fn theme(&self) -> ThemeId {
        self.config.theme
    }

    pub fn active_tab_index(&self) -> usize {
        self.tabs
            .iter()
            .position(|t| t.id == self.active_tab_id)
            .unwrap_or(0)
    }

    pub fn active_tab(&self) -> &SessionTab {
        let idx = self.active_tab_index();
        &self.tabs[idx]
    }

    pub fn active_tab_mut(&mut self) -> &mut SessionTab {
        let idx = self.active_tab_index();
        &mut self.tabs[idx]
    }

    pub fn tab_by_uuid(&self, uuid: Uuid) -> Option<&SessionTab> {
        self.tabs.iter().find(|t| t.uuid == uuid)
    }

    pub fn tab_by_uuid_mut(&mut self, uuid: Uuid) -> Option<&mut SessionTab> {
        self.tabs.iter_mut().find(|t| t.uuid == uuid)
    }

    fn alloc_tab_id(&mut self) -> TabId {
        let id = TabId(self.next_tab_seq);
        self.next_tab_seq += 1;
        id
    }

    /// Open a new empty session tab of the requested `TabKind` (or focus Home if `TabKind::Home`).
    pub fn open_new_session(&mut self, kind: TabKind) -> TabId {
        if kind == TabKind::Home {
            if let Some(existing) = self.tabs.iter().find(|t| t.kind == TabKind::Home) {
                self.active_tab_id = existing.id;
                return existing.id;
            }
        }
        let id = self.alloc_tab_id();
        let mut profile = SessionProfile {
            kind: kind.to_session_kind(),
            rules: self.config.default_rules.clone(),
            sync: self.config.default_sync.clone(),
            ..SessionProfile::default()
        };
        profile.kind = kind.to_session_kind();
        let title = lc_core::tr(self.config.locale, kind.label_key()).to_string();
        let tab = SessionTab::new_session(id, kind, title, profile);
        self.tabs.push(tab);
        self.active_tab_id = id;
        id
    }

    /// Open a configured [`SessionProfile`] in a new tab and record it in Recent History.
    pub fn open_profile(&mut self, title: Option<String>, profile: SessionProfile) -> TabId {
        let kind = TabKind::from_session_kind(profile.kind);
        let derived_title = title.unwrap_or_else(|| derive_tab_title(kind, &profile, self.config.locale));
        let id = self.alloc_tab_id();

        if let Some(left) = profile.left.clone() {
            let entry = RecentEntry::new(
                profile.kind,
                left,
                profile.right.clone(),
                profile.base.clone(),
            );
            self.record_recent(entry);
        }

        let tab = SessionTab::new_session(id, kind, derived_title, profile);
        self.tabs.push(tab);
        self.active_tab_id = id;
        id
    }

    /// Parse quick-compare inputs, auto-detect session kind when unspecified, and open a session tab.
    pub fn open_quick_compare(
        &mut self,
        left_raw: &str,
        right_raw: &str,
        explicit_kind: Option<TabKind>,
    ) -> Result<TabId, String> {
        let left_trim = left_raw.trim();
        let right_trim = right_raw.trim();
        if left_trim.is_empty() && right_trim.is_empty() {
            return Err(match self.config.locale {
                Locale::ZhCn => "请至少输入一个文件、文件夹或 URI 路径".into(),
                Locale::EnUs => "Enter at least one file, folder, or URI path".into(),
            });
        }

        let left_uri = if left_trim.is_empty() {
            None
        } else {
            Some(VfsUri::parse(left_trim).map_err(|e| e.to_string())?)
        };
        let right_uri = if right_trim.is_empty() {
            None
        } else {
            Some(VfsUri::parse(right_trim).map_err(|e| e.to_string())?)
        };

        let inferred_kind = explicit_kind.unwrap_or_else(|| {
            let base = match (&left_uri, &right_uri) {
                (Some(l), r) => {
                    TabKind::from_session_kind(SessionKind::infer_from_uris(l, r.as_ref()))
                }
                (None, Some(r)) => TabKind::from_session_kind(SessionKind::infer_from_uris(r, None)),
                (None, None) => TabKind::TextCompare,
            };
            if base == TabKind::TextCompare {
                let magic_archive = [&left_uri, &right_uri].iter().any(|opt| {
                    opt.as_ref()
                        .and_then(VfsUri::local_path)
                        .is_some_and(|p| {
                            p.extension().is_none()
                                && lc_vfs::detect_archive_uri_by_magic(p).is_some()
                        })
                });
                if magic_archive {
                    return TabKind::FolderCompare;
                }
            }
            base
        });

        let (left_uri, right_uri) = if inferred_kind == TabKind::FolderCompare {
            (
                left_uri.map(|u| lc_vfs::promote_archive_uri(&u)),
                right_uri.map(|u| lc_vfs::promote_archive_uri(&u)),
            )
        } else {
            (left_uri, right_uri)
        };

        let profile = SessionProfile {
            kind: inferred_kind.to_session_kind(),
            left: left_uri,
            right: right_uri,
            rules: self.config.default_rules.clone(),
            sync: self.config.default_sync.clone(),
            ..SessionProfile::default()
        };

        let id = self.open_profile(None, profile);
        let msg = match self.config.locale {
            Locale::ZhCn => format!("已打开会话: {}", self.active_tab().title),
            Locale::EnUs => format!("Opened session: {}", self.active_tab().title),
        };
        self.push_log(LogLevel::Info, msg);
        Ok(id)
    }

    pub fn select_tab_index(&mut self, index: usize) {
        if let Some(tab) = self.tabs.get(index) {
            self.active_tab_id = tab.id;
        }
    }

    pub fn select_next_tab(&mut self) {
        if self.tabs.len() > 1 {
            let next = (self.active_tab_index() + 1) % self.tabs.len();
            self.active_tab_id = self.tabs[next].id;
        }
    }

    pub fn select_prev_tab(&mut self) {
        if self.tabs.len() > 1 {
            let cur = self.active_tab_index();
            let prev = if cur == 0 { self.tabs.len() - 1 } else { cur - 1 };
            self.active_tab_id = self.tabs[prev].id;
        }
    }

    /// Reorder tabs from drag-and-drop while keeping the active tab selected.
    pub fn reorder_tabs(&mut self, from: usize, to: usize) {
        if from >= self.tabs.len() || to >= self.tabs.len() || from == to {
            return;
        }
        let tab = self.tabs.remove(from);
        self.tabs.insert(to, tab);
    }

    /// Close a tab by id. Guarantees at least one tab (Home) remains open.
    pub fn close_tab(&mut self, id: TabId) {
        let Some(pos) = self.tabs.iter().position(|t| t.id == id) else {
            return;
        };
        if self.tabs.len() == 1 {
            if self.tabs[0].kind == TabKind::Home {
                return;
            }
            let home_id = self.alloc_tab_id();
            let home_title = lc_core::tr(self.config.locale, "session.home");
            self.tabs[0] = SessionTab::home(home_id, home_title);
            self.active_tab_id = home_id;
            return;
        }

        self.tabs.remove(pos);
        if self.active_tab_id == id {
            let next_ix = pos.min(self.tabs.len() - 1);
            self.active_tab_id = self.tabs[next_ix].id;
        }
    }

    /// Close all tabs except `keep_id`.
    pub fn close_other_tabs(&mut self, keep_id: TabId) {
        if self.tabs.iter().any(|t| t.id == keep_id) {
            self.tabs.retain(|t| t.id == keep_id);
            self.active_tab_id = keep_id;
        }
    }

    /// Save the active non-Home session into `sessions.json`.
    pub fn save_active_session(&mut self) -> Result<SavedSession, String> {
        let active = self.active_tab().clone();
        if active.kind == TabKind::Home {
            return Err(match self.config.locale {
                Locale::ZhCn => "主页无法保存为会话".into(),
                Locale::EnUs => "Home tab cannot be saved as a session".into(),
            });
        }
        let saved = SavedSession::new(active.title.clone(), active.profile);
        if let Some(store) = &self.store {
            match store.upsert_session(saved.clone()) {
                Ok(all) => self.saved_sessions = all,
                Err(err) => return Err(err.to_string()),
            }
        } else {
            self.saved_sessions.push(saved.clone());
        }
        Ok(saved)
    }

    pub fn delete_saved_session(&mut self, id: Uuid) {
        if let Some(store) = &self.store {
            if let Ok(true) = store.delete_session(id) {
                self.saved_sessions.retain(|s| s.id != id);
            }
        } else {
            self.saved_sessions.retain(|s| s.id != id);
        }
    }

    pub fn record_recent(&mut self, entry: RecentEntry) {
        let limit = self.config.max_recent_entries.max(1);
        if let Some(store) = &self.store {
            if let Ok(updated) = store.record_recent(entry.clone(), limit) {
                self.recent_history = updated;
                return;
            }
        }
        self.recent_history.retain(|e| {
            !(e.kind == entry.kind
                && e.left == entry.left
                && e.right == entry.right
                && e.base == entry.base)
        });
        self.recent_history.insert(0, entry);
        self.recent_history.truncate(limit);
    }

    /// Persist `self.config` and `self.format_rules` via `ConfigStore`.
    pub fn persist_config(&mut self) -> Result<(), String> {
        self.config.left_dock_open = self.left_dock_open;
        self.config.bottom_dock_open = self.bottom_dock_open;
        if let Some(store) = &self.store {
            store.save_config(&self.config).map_err(|e| e.to_string())?;
            store
                .save_rules(&self.format_rules)
                .map_err(|e| e.to_string())?;
        }
        Ok(())
    }

    /// Refresh Home tab label after switching locale.
    pub fn refresh_localized_tab_titles(&mut self) {
        let home_label = lc_core::tr(self.config.locale, "session.home");
        for tab in &mut self.tabs {
            if tab.kind == TabKind::Home {
                tab.title = home_label.to_string();
            } else if tab.profile.left.is_none() && tab.profile.right.is_none() {
                tab.title = lc_core::tr(self.config.locale, tab.kind.label_key()).to_string();
            }
        }
    }

    pub fn push_log(&mut self, level: LogLevel, message: impl Into<String>) {
        let entry = OperationLogEntry {
            timestamp: Local::now().format("%H:%M:%S").to_string(),
            level,
            message: message.into(),
        };
        self.logs.push(entry);
        if self.logs.len() > 200 {
            let overflow = self.logs.len() - 200;
            self.logs.drain(0..overflow);
        }
    }

    pub fn show_toast(&mut self, level: LogLevel, text: impl Into<String>) -> u64 {
        let text = text.into();
        let id = self.next_toast_seq;
        self.next_toast_seq += 1;
        self.push_log(level, text.clone());
        self.toast = Some(ToastMessage { id, level, text });
        id
    }

    /// Update one side (`L` or `R`) of the active non-Home tab's profile and derived tab title.
    pub fn update_active_tab_side(&mut self, side: DropSide, uri: VfsUri) {
        let locale = self.config.locale;
        let profile_snapshot = {
            let tab = self.active_tab_mut();
            if tab.kind == TabKind::Home {
                return;
            }
            match side {
                DropSide::Left => tab.profile.left = Some(uri),
                DropSide::Right => tab.profile.right = Some(uri),
            }
            tab.title = derive_tab_title(tab.kind, &tab.profile, locale);
            tab.profile.clone()
        };
        if let Some(left) = profile_snapshot.left {
            self.record_recent(RecentEntry::new(
                profile_snapshot.kind,
                left,
                profile_snapshot.right,
                profile_snapshot.base,
            ));
        }
    }

    /// Update both sides (`L` and `R`) of the active non-Home tab's profile and derived tab title.
    pub fn update_active_tab_both_sides(&mut self, left: VfsUri, right: VfsUri) {
        let locale = self.config.locale;
        let (kind, base) = {
            let tab = self.active_tab_mut();
            if tab.kind == TabKind::Home {
                return;
            }
            tab.profile.left = Some(left.clone());
            tab.profile.right = Some(right.clone());
            tab.title = derive_tab_title(tab.kind, &tab.profile, locale);
            (tab.profile.kind, tab.profile.base.clone())
        };
        self.record_recent(RecentEntry::new(kind, left, Some(right), base));
    }

    /// Record a non-empty clipboard text snapshot into the rolling 2-item comparison buffer.
    /// Returns the total number of stored snapshots (`0..=2`).
    pub fn push_clipboard_snapshot(&mut self, text: String) -> usize {
        if text.is_empty() {
            return self.clipboard_history.len();
        }
        if self.clipboard_history.last().is_some_and(|last| last == &text) {
            return self.clipboard_history.len();
        }
        self.clipboard_history.push(text);
        if self.clipboard_history.len() > 2 {
            let overflow = self.clipboard_history.len() - 2;
            self.clipboard_history.drain(0..overflow);
        }
        self.clipboard_history.len()
    }

    /// Return `(previous, current)` clipboard snippets when 2 snapshots have been captured.
    pub fn clipboard_compare_pair(&self) -> Option<(String, String)> {
        if self.clipboard_history.len() >= 2 {
            let len = self.clipboard_history.len();
            Some((
                self.clipboard_history[len - 2].clone(),
                self.clipboard_history[len - 1].clone(),
            ))
        } else {
            None
        }
    }
}

pub fn derive_tab_title(kind: TabKind, profile: &SessionProfile, locale: Locale) -> String {
    match (&profile.left, &profile.right) {
        (Some(l), Some(r)) => {
            let ln = l.file_name().unwrap_or_else(|| l.display_short());
            let rn = r.file_name().unwrap_or_else(|| r.display_short());
            if ln == rn {
                ln
            } else {
                format!("{ln} <-> {rn}")
            }
        }
        (Some(l), None) => l.file_name().unwrap_or_else(|| l.display_short()),
        (None, Some(r)) => r.file_name().unwrap_or_else(|| r.display_short()),
        (None, None) => lc_core::tr(locale, kind.label_key()).to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tabs_open_reorder_and_close_safely() {
        let mut ws = WorkspaceState::in_memory(AppConfig::default());
        assert_eq!(ws.tabs.len(), 1);
        assert_eq!(ws.active_tab().kind, TabKind::Home);

        let t1 = ws.open_new_session(TabKind::TextCompare);
        let t2 = ws.open_new_session(TabKind::FolderCompare);
        assert_eq!(ws.tabs.len(), 3);
        assert_eq!(ws.active_tab_id, t2);

        // Drag reorder moves tab 2 to index 1 while keeping active tab id stable.
        ws.reorder_tabs(2, 1);
        assert_eq!(ws.tabs[1].id, t2);
        assert_eq!(ws.active_tab_id, t2);

        ws.close_tab(t2);
        assert_eq!(ws.tabs.len(), 2);
        ws.close_tab(t1);
        assert_eq!(ws.tabs.len(), 1);
        assert_eq!(ws.tabs[0].kind, TabKind::Home);

        // Closing the final Home tab keeps Home open.
        let home_id = ws.tabs[0].id;
        ws.close_tab(home_id);
        assert_eq!(ws.tabs.len(), 1);
        assert_eq!(ws.tabs[0].kind, TabKind::Home);
    }

    #[test]
    fn quick_compare_infers_session_and_persists_with_config_store() {
        let temp_dir = std::env::temp_dir().join(format!("lc-app-state-test-{}", Uuid::new_v4()));
        let store = ConfigStore::with_root(temp_dir.clone());
        let mut ws = WorkspaceState::with_store(store);

        let id = ws
            .open_quick_compare("E:/demo/a.json", "E:/demo/b.json", None)
            .unwrap();
        assert_eq!(ws.active_tab_id, id);
        assert_eq!(ws.active_tab().kind, TabKind::StructuredCompare);
        assert_eq!(ws.recent_history.len(), 1);

        let saved = ws.save_active_session().unwrap();
        assert_eq!(ws.saved_sessions.len(), 1);

        ws.config.theme = ThemeId::WarmPaper;
        ws.persist_config().unwrap();

        // Reload in a fresh WorkspaceState to verify persistence.
        let reloaded = WorkspaceState::with_store(ConfigStore::with_root(temp_dir.clone()));
        assert_eq!(reloaded.config.theme, ThemeId::WarmPaper);
        assert_eq!(reloaded.saved_sessions.len(), 1);
        assert_eq!(reloaded.saved_sessions[0].id, saved.id);
        assert_eq!(reloaded.recent_history.len(), 1);

        let _ = std::fs::remove_dir_all(temp_dir);
    }

    #[test]
    fn quick_compare_promotes_local_archives_to_virtual_folder_compare() {
        let mut ws = WorkspaceState::in_memory(AppConfig::default());
        for (l, r, expected_scheme) in [
            ("E:/demo/a.tar.gz", "E:/demo/b.tar.gz", lc_core::VfsScheme::Tar),
            ("E:/demo/a.zip", "E:/demo/b.zip", lc_core::VfsScheme::Zip),
            ("E:/demo/a.7z", "E:/demo/b.7z", lc_core::VfsScheme::SevenZ),
            ("E:/demo/a.rar", "E:/demo/b.rar", lc_core::VfsScheme::Rar),
        ] {
            let id = ws.open_quick_compare(l, r, None).unwrap();
            assert_eq!(ws.active_tab_id, id);
            assert_eq!(ws.active_tab().kind, TabKind::FolderCompare);
            assert_eq!(
                ws.active_tab().profile.left.as_ref().map(VfsUri::scheme),
                Some(expected_scheme)
            );
            assert_eq!(
                ws.active_tab().profile.right.as_ref().map(VfsUri::scheme),
                Some(expected_scheme)
            );
        }
    }

    #[test]
    fn effective_ai_snippet_integrates_with_lc_ai_local_redaction_preview() {
        let mut ws = WorkspaceState::in_memory(AppConfig::default());
        ws.open_new_session(TabKind::TextCompare);
        ws.active_tab_mut().ai.selected_diff_snippet = Some(
            "- let api_key = \"sk-proj-secretvalue1234567890\";\n+ let api_key = env!(\"KEY\");"
                .into(),
        );
        let snippet = ws.active_tab().effective_ai_diff_snippet().unwrap();
        let req = lc_ai::DiffSummaryRequest::new(snippet, Locale::ZhCn).with_language("rust");
        let client = lc_ai::AiClient::new(ws.config.ai.clone());
        let preview = client.preview_diff_summary(&req).unwrap();
        assert!(preview.redaction_count >= 1);
        assert!(!preview.user_prompt.contains("secretvalue1234567890"));
    }

    #[test]
    fn rolling_clipboard_history_tracks_last_two_distinct_items() {
        let mut ws = WorkspaceState::in_memory(AppConfig::default());
        assert!(ws.clipboard_compare_pair().is_none());
        assert_eq!(ws.push_clipboard_snapshot("first snippet".into()), 1);
        assert!(ws.clipboard_compare_pair().is_none());

        // Consecutive duplicate does not overwrite previous slot
        assert_eq!(ws.push_clipboard_snapshot("first snippet".into()), 1);

        assert_eq!(ws.push_clipboard_snapshot("second snippet".into()), 2);
        assert_eq!(
            ws.clipboard_compare_pair(),
            Some(("first snippet".into(), "second snippet".into()))
        );

        assert_eq!(ws.push_clipboard_snapshot("third snippet".into()), 2);
        assert_eq!(
            ws.clipboard_compare_pair(),
            Some(("second snippet".into(), "third snippet".into()))
        );
    }

    #[test]
    fn tab_kind_covers_all_14_session_cards_cleanly() {
        assert_eq!(TabKind::CORE_SESSION_CARDS.len(), 8);
        assert_eq!(TabKind::FORENSIC_SESSION_CARDS.len(), 6);
        assert_eq!(TabKind::ALL_SESSION_CARDS.len(), 14);
        for kind in TabKind::ALL_SESSION_CARDS {
            let sk = kind.to_session_kind();
            assert_eq!(TabKind::from_session_kind(sk), kind);
            assert!(!lc_core::tr(Locale::ZhCn, kind.label_key()).is_empty());
            assert!(!lc_core::tr(Locale::EnUs, kind.label_key()).is_empty());
        }
    }

    #[test]
    fn concise_path_name_extracts_basename_and_handles_roots() {
        let long_path = PathBuf::from(
            r"C:\Users\Administrator\Documents\Enterprise\VeryLongFolderName\SubDirectory\audit_report_v2.rs",
        );
        assert_eq!(concise_path_name(&long_path), "audit_report_v2.rs");

        let unix_path = PathBuf::from("/var/backups/2026/release_candidate/app_signed.apk");
        assert_eq!(concise_path_name(&unix_path), "app_signed.apk");

        let root_path = PathBuf::from(r"E:\");
        assert!(!concise_path_name(&root_path).is_empty());
    }

    #[test]
    fn drop_side_routing_home_populates_and_auto_launches_when_opposite_filled() {
        let left_file = PathBuf::from("E:/very/deep/path/left_v1.rs");
        let right_file = PathBuf::from("E:/very/deep/path/right_v2.rs");

        assert_eq!(
            plan_external_drop(TabKind::Home, "", "", DropSide::Left, &[]),
            ExternalDropAction::Noop
        );

        assert_eq!(
            plan_external_drop(
                TabKind::Home,
                "",
                "",
                DropSide::Left,
                std::slice::from_ref(&left_file),
            ),
            ExternalDropAction::PopulateHomeSingle {
                side: DropSide::Left,
                path: left_file.clone(),
            }
        );

        assert_eq!(
            plan_external_drop(
                TabKind::Home,
                "",
                "",
                DropSide::Right,
                std::slice::from_ref(&right_file),
            ),
            ExternalDropAction::PopulateHomeSingle {
                side: DropSide::Right,
                path: right_file.clone(),
            }
        );

        // Dropping onto L when R is already filled immediately launches auto-detected pair.
        assert_eq!(
            plan_external_drop(
                TabKind::Home,
                "",
                "E:/existing_right.rs",
                DropSide::Left,
                std::slice::from_ref(&left_file),
            ),
            ExternalDropAction::LaunchHomePair {
                left: left_file.to_string_lossy().into_owned(),
                right: "E:/existing_right.rs".into(),
            }
        );

        // Dropping onto R when L is already filled immediately launches auto-detected pair.
        assert_eq!(
            plan_external_drop(
                TabKind::Home,
                "E:/existing_left.rs",
                "",
                DropSide::Right,
                std::slice::from_ref(&right_file),
            ),
            ExternalDropAction::LaunchHomePair {
                left: "E:/existing_left.rs".into(),
                right: right_file.to_string_lossy().into_owned(),
            }
        );

        // Dropping 2+ files on Home opens an auto-detected pair tab directly.
        assert_eq!(
            plan_external_drop(
                TabKind::Home,
                "",
                "",
                DropSide::Left,
                &[left_file.clone(), right_file.clone()],
            ),
            ExternalDropAction::OpenNewPairTab {
                inferred: SessionKind::TextCompare,
                left: left_file,
                right: right_file,
            }
        );
    }

    #[test]
    fn drop_side_routing_active_views_update_in_place_or_open_mismatched_pairs() {
        let rs_a = PathBuf::from("E:/src/a.rs");
        let rs_b = PathBuf::from("E:/src/b.rs");
        let apk_a = PathBuf::from("E:/builds/v1.apk");
        let apk_b = PathBuf::from("E:/builds/v2.apk");

        // Single drop onto L or R of any active view always updates in place (zero duplicate tabs).
        for kind in TabKind::ALL_SESSION_CARDS {
            assert_eq!(
                plan_external_drop(kind, "", "", DropSide::Left, std::slice::from_ref(&rs_a)),
                ExternalDropAction::UpdateActiveViewSide {
                    side: DropSide::Left,
                    path: rs_a.clone(),
                }
            );
            assert_eq!(
                plan_external_drop(kind, "", "", DropSide::Right, std::slice::from_ref(&rs_b)),
                ExternalDropAction::UpdateActiveViewSide {
                    side: DropSide::Right,
                    path: rs_b.clone(),
                }
            );
        }

        // 2-file drop matching active tab kind updates both sides in place.
        assert_eq!(
            plan_external_drop(
                TabKind::TextCompare,
                "",
                "",
                DropSide::Right,
                &[rs_a.clone(), rs_b.clone()],
            ),
            ExternalDropAction::UpdateActiveViewBoth {
                inferred: SessionKind::TextCompare,
                left: rs_a,
                right: rs_b,
            }
        );

        // 2-file drop whose inferred SessionKind differs from active tab opens a new tab cleanly.
        assert_eq!(
            plan_external_drop(
                TabKind::TextCompare,
                "",
                "",
                DropSide::Left,
                &[apk_a.clone(), apk_b.clone()],
            ),
            ExternalDropAction::OpenNewPairTab {
                inferred: SessionKind::ApkCompare,
                left: apk_a,
                right: apk_b,
            }
        );
    }

    #[test]
    fn basename_toast_formatting_never_leaks_long_parent_paths() {
        let deep_left = PathBuf::from(
            r"C:\Users\Administrator\Documents\ExtremelyLongDirectoryHierarchy\ProjectAlpha\SubmoduleBeta\left_config.toml",
        );
        let deep_right = PathBuf::from(
            r"C:\Users\Administrator\Documents\ExtremelyLongDirectoryHierarchy\ProjectAlpha\SubmoduleBeta\right_config.toml",
        );

        let zh_l = format_home_single_drop_toast(Locale::ZhCn, DropSide::Left, &deep_left);
        assert_eq!(zh_l, "已填入左侧 (L): left_config.toml，请再拖入右侧 (R)");
        assert!(!zh_l.contains("ExtremelyLongDirectoryHierarchy"));

        let zh_r = format_home_single_drop_toast(Locale::ZhCn, DropSide::Right, &deep_right);
        assert_eq!(zh_r, "已填入右侧 (R): right_config.toml，请再拖入左侧 (L)");

        let en_side = format_active_view_side_drop_toast(Locale::EnUs, DropSide::Right, &deep_right);
        assert_eq!(en_side, "Updated Right (R): right_config.toml");

        let zh_pair = format_pair_drop_toast(
            Locale::ZhCn,
            true,
            SessionKind::StructuredCompare,
            &deep_left,
            &deep_right,
        );
        assert_eq!(zh_pair, "已更新双侧对比: left_config.toml <-> right_config.toml");
        assert!(!zh_pair.contains("SubmoduleBeta"));
    }

    #[test]
    fn workspace_side_updates_modify_profile_title_and_toast_generations() {
        let mut ws = WorkspaceState::in_memory(AppConfig::default());
        ws.open_new_session(TabKind::TextCompare);
        let tab_count_before = ws.tabs.len();

        ws.update_active_tab_side(
            DropSide::Left,
            VfsUri::from_local_path(Path::new("E:/workspace/alpha.rs")),
        );
        assert_eq!(ws.tabs.len(), tab_count_before);
        assert!(ws.active_tab().profile.left.is_some());
        assert!(ws.active_tab().profile.right.is_none());
        assert_eq!(ws.active_tab().title, "alpha.rs");

        ws.update_active_tab_side(
            DropSide::Right,
            VfsUri::from_local_path(Path::new("E:/workspace/beta.rs")),
        );
        assert_eq!(ws.tabs.len(), tab_count_before);
        assert!(ws.active_tab().profile.left.is_some());
        assert!(ws.active_tab().profile.right.is_some());
        assert_eq!(ws.active_tab().title, "alpha.rs <-> beta.rs");

        ws.update_active_tab_both_sides(
            VfsUri::from_local_path(Path::new("E:/workspace/gamma.rs")),
            VfsUri::from_local_path(Path::new("E:/workspace/delta.rs")),
        );
        assert_eq!(ws.tabs.len(), tab_count_before);
        assert_eq!(ws.active_tab().title, "gamma.rs <-> delta.rs");

        let t1 = ws.show_toast(LogLevel::Info, "first");
        let t2 = ws.show_toast(LogLevel::Success, "second");
        assert!(t2 > t1);
        assert_eq!(ws.toast.as_ref().unwrap().id, t2);
    }

    #[test]
    fn set_side_path_logic_clears_demo_placeholders_and_auto_loads_when_ready() {
        assert!(is_demo_placeholder_path("sales_q1.csv (sample)"));
        assert!(is_demo_placeholder_path("demo_reference_master.wav (demo)"));
        assert!(!is_demo_placeholder_path("E:/real/audio.wav"));
        assert!(!is_demo_placeholder_path(""));

        // Empty opposite side: wait for second drop, nothing to clear.
        assert_eq!(plan_side_path_update(""), (false, false));
        assert_eq!(plan_side_path_update("   "), (false, false));

        // Demo/sample opposite side: clear placeholder and wait for real opposite file.
        assert_eq!(plan_side_path_update("build_v2.elf (sample)"), (true, false));
        assert_eq!(
            plan_side_path_update("demo_edited_cut.wav (demo)"),
            (true, false)
        );

        // Real opposite side already filled: keep opposite and immediately auto-load/compare!
        assert_eq!(plan_side_path_update("E:/builds/release_v2.elf"), (false, true));
    }
}
