//! Central workspace state, session tabs, dock slots, operation log, and persistence bridge.
//!
//! Designed with clean typed slots (`SessionTab`, `ShellCommand`, `AstOutlineItem`,
//! `FocusedLineDetail`) so Wave 3B comparison views plug straight into the shell without
//! rewriting chrome, tabs, docks, palette, or settings.

use std::path::PathBuf;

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

        let inferred_kind = explicit_kind.unwrap_or_else(|| match (&left_uri, &right_uri) {
            (Some(l), r) => TabKind::from_session_kind(SessionKind::infer_from_uris(l, r.as_ref())),
            (None, Some(r)) => TabKind::from_session_kind(SessionKind::infer_from_uris(r, None)),
            (None, None) => TabKind::TextCompare,
        });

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

    pub fn show_toast(&mut self, level: LogLevel, text: impl Into<String>) {
        let text = text.into();
        let id = self.next_toast_seq;
        self.next_toast_seq += 1;
        self.push_log(level, text.clone());
        self.toast = Some(ToastMessage { id, level, text });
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

fn derive_tab_title(kind: TabKind, profile: &SessionProfile, locale: Locale) -> String {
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
}
