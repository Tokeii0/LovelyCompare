use std::path::PathBuf;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::i18n::Locale;
use crate::theme::ThemeId;
use crate::vfs_uri::VfsUri;

/// All supported top-level comparison & utility session modes in LovelyCompare.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum SessionKind {
    #[default]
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

impl SessionKind {
    pub const ALL_COMPARERS: [Self; 14] = [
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

    /// Returns `true` if the extension represents an Android package archive or DEX bytecode
    /// (`.apk`, `.aab`, `.xapk`, `.dex`).
    pub fn is_apk_extension(ext: &str) -> bool {
        let lower = ext.trim_start_matches('.').to_ascii_lowercase();
        matches!(lower.as_str(), "apk" | "aab" | "xapk" | "dex")
    }

    /// Localization key for this session kind's label.
    pub const fn label_key(self) -> &'static str {
        match self {
            Self::Home => "session.home",
            Self::FolderCompare => "session.folder_compare",
            Self::FolderSync => "session.folder_sync",
            Self::TextCompare => "session.text_compare",
            Self::TextMerge => "session.text_merge",
            Self::TableCompare => "session.table_compare",
            Self::StructuredCompare => "session.structured_compare",
            Self::HexCompare => "session.hex_compare",
            Self::ImageCompare => "session.image_compare",
            Self::PlagiarismCompare => "session.plagiarism_compare",
            Self::ApkCompare => "session.apk_compare",
            Self::SqliteCompare => "session.sqlite_compare",
            Self::BinaryCompare => "session.binary_compare",
            Self::DocCompare => "session.doc_compare",
            Self::AudioCompare => "session.audio_compare",
        }
    }

    /// Infer the most appropriate comparison session kind from two target URIs.
    pub fn infer_from_uris(left: &VfsUri, right: Option<&VfsUri>) -> Self {
        let left_is_dir = left.local_path().is_some_and(|p| p.is_dir());
        let right_is_dir = right.and_then(|u| u.local_path()).is_some_and(|p| p.is_dir());
        if left_is_dir || right_is_dir {
            return Self::FolderCompare;
        }

        let ext = left
            .extension()
            .or_else(|| right.and_then(|r| r.extension()));

        if ext.as_deref().is_some_and(Self::is_apk_extension) {
            return Self::ApkCompare;
        }

        let is_archive_root = |u: &VfsUri| {
            matches!(
                u,
                VfsUri::Zip { inner, .. }
                    | VfsUri::Tar { inner, .. }
                    | VfsUri::SevenZ { inner, .. }
                    | VfsUri::Rar { inner, .. }
                    if inner.is_empty()
            )
        };
        if is_archive_root(left) || right.is_some_and(is_archive_root) {
            return Self::FolderCompare;
        }

        match ext.as_deref() {
            Some("png" | "jpg" | "jpeg" | "webp" | "gif" | "bmp" | "tif" | "tiff" | "ico") => {
                Self::ImageCompare
            }
            Some("db" | "sqlite" | "sqlite3" | "db3") => Self::SqliteCompare,
            Some("exe" | "dll" | "sys" | "so" | "dylib" | "elf" | "o" | "ipa" | "jar" | "war") => {
                Self::BinaryCompare
            }
            Some("pdf" | "docx" | "pptx") => Self::DocCompare,
            Some("wav" | "mp3" | "flac" | "ogg" | "m4a") => Self::AudioCompare,
            Some("csv" | "tsv" | "xlsx" | "xls" | "ods" | "parquet" | "ndjson" | "jsonl" | "sql") => {
                Self::TableCompare
            }
            Some("json" | "jsonc" | "yaml" | "yml" | "toml" | "xml") => Self::StructuredCompare,
            Some("bin" | "wasm" | "obj" | "dat") => Self::HexCompare,
            Some(
                "zip" | "tar" | "gz" | "tgz" | "bz2" | "tbz2" | "tbz" | "xz" | "txz" | "zst"
                | "tzst" | "lzma" | "tlz" | "7z" | "rar" | "whl" | "nupkg" | "ear" | "aar"
                | "cbz" | "xpi" | "crx",
            ) => Self::FolderCompare,
            _ => Self::TextCompare,
        }
    }
}

/// Semantic difference category for lines, cells, tree nodes, bytes, and hunks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum DiffKind {
    #[default]
    Unchanged,
    Added,
    Removed,
    Modified,
    Moved,
    Conflict,
}

/// Status of an entry in a folder or archive comparison tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ItemStatus {
    #[default]
    Pending,
    Equal,
    ContentEqual,
    LeftOnly,
    RightOnly,
    LeftNewer,
    RightNewer,
    Different,
    BinaryDifferent,
    Filtered,
    Error,
}

impl ItemStatus {
    pub const fn is_difference(self) -> bool {
        matches!(
            self,
            Self::LeftOnly
                | Self::RightOnly
                | Self::LeftNewer
                | Self::RightNewer
                | Self::Different
                | Self::BinaryDifferent
                | Self::Error
        )
    }

    pub const fn is_orphan(self) -> bool {
        matches!(self, Self::LeftOnly | Self::RightOnly)
    }
}

/// Primary comparison strategy for folder and file items.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ComparisonMode {
    #[default]
    TimestampSize,
    BinaryBlake3,
    RulesBasedText,
}

/// Text diff algorithm selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum DiffAlgorithmKind {
    Myers,
    Patience,
    #[default]
    Histogram,
}

/// Line ending normalization policy during comparison or save.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum EolPolicy {
    #[default]
    Preserve,
    Ignore,
    NormalizeLf,
    NormalizeCrlf,
}

/// Rules governing folder, text, structured, and table comparisons.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ComparisonRules {
    pub mode: ComparisonMode,
    pub algorithm: DiffAlgorithmKind,
    /// Allowed timestamp skew in seconds (e.g. 2s for FAT/SMB filesystems).
    pub timestamp_tolerance_secs: u64,
    pub ignore_whitespace: bool,
    pub ignore_leading_trailing_whitespace: bool,
    pub ignore_blank_lines: bool,
    pub ignore_comments: bool,
    pub ignore_case: bool,
    pub ignore_eol: bool,
    pub eol_policy: EolPolicy,
    pub use_ast_semantics: bool,
    pub detect_moves: bool,
    pub ignore_json_key_order: bool,
    pub numeric_tolerance: Option<f64>,
    pub respect_gitignore: bool,
    pub include_patterns: Vec<String>,
    pub exclude_patterns: Vec<String>,
}

impl Default for ComparisonRules {
    fn default() -> Self {
        Self {
            mode: ComparisonMode::TimestampSize,
            algorithm: DiffAlgorithmKind::Histogram,
            timestamp_tolerance_secs: 2,
            ignore_whitespace: false,
            ignore_leading_trailing_whitespace: false,
            ignore_blank_lines: false,
            ignore_comments: false,
            ignore_case: false,
            ignore_eol: true,
            eol_policy: EolPolicy::Preserve,
            use_ast_semantics: true,
            detect_moves: true,
            ignore_json_key_order: true,
            numeric_tolerance: None,
            respect_gitignore: true,
            include_patterns: Vec::new(),
            exclude_patterns: vec![
                ".git".into(),
                "node_modules".into(),
                "target".into(),
                ".DS_Store".into(),
            ],
        }
    }
}

/// Grammar token category used in rules-based importance classification.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GrammarElementKind {
    Comment,
    StringLiteral,
    Identifier,
    Number,
    Keyword,
    Whitespace,
    Custom(String),
}

/// A lexical/grammar rule marking whether matching text spans are important or ignorable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrammarRule {
    pub name: String,
    pub kind: GrammarElementKind,
    pub pattern: String,
    #[serde(default)]
    pub end_pattern: Option<String>,
    #[serde(default = "default_true")]
    pub important: bool,
    #[serde(default = "default_true")]
    pub case_sensitive: bool,
    #[serde(default)]
    pub multiline: bool,
}

/// File format definition associating file extensions with grammar rules, encoding, and AST language.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileFormatRule {
    pub id: String,
    pub name: String,
    pub extensions: Vec<String>,
    #[serde(default)]
    pub language_id: Option<String>,
    #[serde(default = "default_tab_width")]
    pub tab_width: u8,
    #[serde(default = "default_utf8")]
    pub default_encoding: String,
    #[serde(default)]
    pub grammars: Vec<GrammarRule>,
    #[serde(default)]
    pub builtin: bool,
}

impl FileFormatRule {
    /// Returns the curated built-in file format rules shipped with LovelyCompare.
    pub fn builtin_defaults() -> Vec<Self> {
        let c_style_comments = || {
            vec![
                GrammarRule {
                    name: "Line Comment".into(),
                    kind: GrammarElementKind::Comment,
                    pattern: "//".into(),
                    end_pattern: Some("\n".into()),
                    important: false,
                    case_sensitive: true,
                    multiline: false,
                },
                GrammarRule {
                    name: "Block Comment".into(),
                    kind: GrammarElementKind::Comment,
                    pattern: "/*".into(),
                    end_pattern: Some("*/".into()),
                    important: false,
                    case_sensitive: true,
                    multiline: true,
                },
            ]
        };

        let hash_comment = || {
            vec![GrammarRule {
                name: "Hash Comment".into(),
                kind: GrammarElementKind::Comment,
                pattern: "#".into(),
                end_pattern: Some("\n".into()),
                important: false,
                case_sensitive: true,
                multiline: false,
            }]
        };

        vec![
            Self {
                id: "rust".into(),
                name: "Rust".into(),
                extensions: vec!["rs".into()],
                language_id: Some("rust".into()),
                tab_width: 4,
                default_encoding: "UTF-8".into(),
                grammars: c_style_comments(),
                builtin: true,
            },
            Self {
                id: "typescript".into(),
                name: "TypeScript / JavaScript".into(),
                extensions: vec!["ts".into(), "tsx".into(), "js".into(), "jsx".into(), "mjs".into()],
                language_id: Some("typescript".into()),
                tab_width: 2,
                default_encoding: "UTF-8".into(),
                grammars: c_style_comments(),
                builtin: true,
            },
            Self {
                id: "python".into(),
                name: "Python".into(),
                extensions: vec!["py".into(), "pyi".into()],
                language_id: Some("python".into()),
                tab_width: 4,
                default_encoding: "UTF-8".into(),
                grammars: hash_comment(),
                builtin: true,
            },
            Self {
                id: "go".into(),
                name: "Go".into(),
                extensions: vec!["go".into()],
                language_id: Some("go".into()),
                tab_width: 4,
                default_encoding: "UTF-8".into(),
                grammars: c_style_comments(),
                builtin: true,
            },
            Self {
                id: "cpp".into(),
                name: "C / C++".into(),
                extensions: vec![
                    "c".into(),
                    "h".into(),
                    "cc".into(),
                    "cpp".into(),
                    "cxx".into(),
                    "hpp".into(),
                ],
                language_id: Some("cpp".into()),
                tab_width: 4,
                default_encoding: "UTF-8".into(),
                grammars: c_style_comments(),
                builtin: true,
            },
            Self {
                id: "json".into(),
                name: "JSON".into(),
                extensions: vec!["json".into(), "jsonc".into()],
                language_id: Some("json".into()),
                tab_width: 2,
                default_encoding: "UTF-8".into(),
                grammars: Vec::new(),
                builtin: true,
            },
            Self {
                id: "yaml".into(),
                name: "YAML".into(),
                extensions: vec!["yaml".into(), "yml".into()],
                language_id: Some("yaml".into()),
                tab_width: 2,
                default_encoding: "UTF-8".into(),
                grammars: hash_comment(),
                builtin: true,
            },
            Self {
                id: "toml".into(),
                name: "TOML".into(),
                extensions: vec!["toml".into()],
                language_id: Some("toml".into()),
                tab_width: 2,
                default_encoding: "UTF-8".into(),
                grammars: hash_comment(),
                builtin: true,
            },
            Self {
                id: "xml".into(),
                name: "XML / HTML".into(),
                extensions: vec!["xml".into(), "html".into(), "htm".into(), "svg".into()],
                language_id: Some("xml".into()),
                tab_width: 2,
                default_encoding: "UTF-8".into(),
                grammars: vec![GrammarRule {
                    name: "XML Comment".into(),
                    kind: GrammarElementKind::Comment,
                    pattern: "<!--".into(),
                    end_pattern: Some("-->".into()),
                    important: false,
                    case_sensitive: true,
                    multiline: true,
                }],
                builtin: true,
            },
        ]
    }

    /// Match the first file format rule covering a file extension (case-insensitive).
    pub fn find_for_extension<'a>(
        rules: &'a [Self],
        extension: &str,
    ) -> Option<&'a Self> {
        let lower = extension.trim_start_matches('.').to_ascii_lowercase();
        rules
            .iter()
            .find(|r| r.extensions.iter().any(|e| e.eq_ignore_ascii_case(&lower)))
    }
}

/// Direction and semantics for Folder Sync operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum SyncDirection {
    #[default]
    UpdateLeftToRight,
    UpdateRightToLeft,
    MirrorLeftToRight,
    MirrorRightToLeft,
    TwoWay,
}

/// Safety and execution options for folder synchronization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SyncOptions {
    pub direction: SyncDirection,
    /// Move deleted/overwritten files to OS Recycle Bin (`trash`) by default.
    pub use_trash: bool,
    /// Require an explicit Dry-Run preview confirmation before mutating files.
    pub require_dry_run_preview: bool,
    pub preserve_timestamps: bool,
    pub delete_orphans: bool,
}

impl Default for SyncOptions {
    fn default() -> Self {
        Self {
            direction: SyncDirection::UpdateLeftToRight,
            use_trash: true,
            require_dry_run_preview: true,
            preserve_timestamps: true,
            delete_orphans: false,
        }
    }
}

/// Complete specification of a comparison or merge session.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct SessionProfile {
    pub kind: SessionKind,
    pub left: Option<VfsUri>,
    pub right: Option<VfsUri>,
    pub base: Option<VfsUri>,
    pub output: Option<VfsUri>,
    pub rules: ComparisonRules,
    pub sync: SyncOptions,
    pub table_key_columns: Vec<String>,
    pub image_tolerance: u8,
}

impl Default for SessionProfile {
    fn default() -> Self {
        Self {
            kind: SessionKind::Home,
            left: None,
            right: None,
            base: None,
            output: None,
            rules: ComparisonRules::default(),
            sync: SyncOptions::default(),
            table_key_columns: Vec::new(),
            image_tolerance: 0,
        }
    }
}

/// A named, persisted session bookmark stored in `sessions.json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SavedSession {
    pub id: Uuid,
    pub name: String,
    #[serde(default)]
    pub group: Option<String>,
    #[serde(default)]
    pub pinned: bool,
    pub profile: SessionProfile,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl SavedSession {
    pub fn new(name: impl Into<String>, profile: SessionProfile) -> Self {
        let now = Utc::now();
        Self {
            id: Uuid::new_v4(),
            name: name.into(),
            group: None,
            pinned: false,
            profile,
            created_at: now,
            updated_at: now,
        }
    }
}

/// Recent comparison history item stored in `history.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecentEntry {
    pub id: Uuid,
    pub kind: SessionKind,
    pub label: String,
    pub left: VfsUri,
    #[serde(default)]
    pub right: Option<VfsUri>,
    #[serde(default)]
    pub base: Option<VfsUri>,
    pub opened_at: DateTime<Utc>,
}

impl RecentEntry {
    pub fn new(
        kind: SessionKind,
        left: VfsUri,
        right: Option<VfsUri>,
        base: Option<VfsUri>,
    ) -> Self {
        let label = match &right {
            Some(r) => format!("{}  ↔  {}", left.display_short(), r.display_short()),
            None => left.display_short(),
        };
        Self {
            id: Uuid::new_v4(),
            kind,
            label,
            left,
            right,
            base,
            opened_at: Utc::now(),
        }
    }
}

/// Authentication mechanism for SFTP remote profiles.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SftpAuthKind {
    /// Authenticate via SSH agent.
    Agent,
    /// Authenticate via SSH private key file (optional env var name holding passphrase).
    PrivateKey {
        key_path: PathBuf,
        #[serde(default)]
        passphrase_env: Option<String>,
    },
    /// Authenticate via password (recommended: supply via env var or prompt at connect time).
    Password {
        #[serde(default)]
        password_env: Option<String>,
    },
}

impl Default for SftpAuthKind {
    fn default() -> Self {
        Self::Agent
    }
}

/// Named SFTP connection profile for remote folder/file comparison & sync.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SftpProfile {
    pub id: String,
    pub name: String,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub default_path: String,
    pub auth: SftpAuthKind,
    pub use_ssh_config: bool,
}

impl Default for SftpProfile {
    fn default() -> Self {
        Self {
            id: Uuid::new_v4().to_string(),
            name: "New SFTP Profile".into(),
            host: String::new(),
            port: 22,
            username: String::new(),
            default_path: "/".into(),
            auth: SftpAuthKind::Agent,
            use_ssh_config: true,
        }
    }
}

/// Privacy enforcement policy for BYOK AI assistance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum AiPrivacyPolicy {
    /// Never automatically transmit files or diffs; only send explicit user-selected hunks on manual click.
    #[default]
    ManualTriggerOnly,
}

/// Provider preset for BYOK cloud or 100% offline local OpenAI-compatible LLM endpoints.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum AiProviderPreset {
    #[default]
    OpenAiCompatible,
    OllamaLocal,
    LmStudioLocal,
}

/// OpenAI-compatible BYOK AI configuration (supports cloud APIs and offline local Ollama / LM Studio).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AiConfig {
    pub enabled: bool,
    #[serde(default)]
    pub provider_preset: AiProviderPreset,
    pub base_url: String,
    pub model: String,
    #[serde(default)]
    pub api_key: Option<String>,
    pub privacy_policy: AiPrivacyPolicy,
    pub max_context_chars: usize,
    pub timeout_secs: u64,
}

impl Default for AiConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            provider_preset: AiProviderPreset::OpenAiCompatible,
            base_url: "https://api.openai.com/v1".into(),
            model: "gpt-4o-mini".into(),
            api_key: None,
            privacy_policy: AiPrivacyPolicy::ManualTriggerOnly,
            max_context_chars: 16_000,
            timeout_secs: 30,
        }
    }
}

impl AiConfig {
    pub const ENV_PRIMARY_KEY: &'static str = "LOVELYCOMPARE_AI_KEY";
    pub const ENV_FALLBACK_KEY: &'static str = "OPENAI_API_KEY";

    /// Preset configuration targeting a local offline Ollama daemon (`http://127.0.0.1:11434/v1`).
    pub fn ollama_default() -> Self {
        Self {
            provider_preset: AiProviderPreset::OllamaLocal,
            base_url: "http://127.0.0.1:11434/v1".into(),
            model: "qwen2.5-coder:7b".into(),
            ..Self::default()
        }
    }

    /// Preset configuration targeting a local offline LM Studio server (`http://127.0.0.1:1234/v1`).
    pub fn lm_studio_default() -> Self {
        Self {
            provider_preset: AiProviderPreset::LmStudioLocal,
            base_url: "http://127.0.0.1:1234/v1".into(),
            model: "local-model".into(),
            ..Self::default()
        }
    }

    /// Returns `true` when configured for an offline local LLM server (Ollama, LM Studio, or loopback host).
    pub fn is_local_offline(&self) -> bool {
        if matches!(
            self.provider_preset,
            AiProviderPreset::OllamaLocal | AiProviderPreset::LmStudioLocal
        ) {
            return true;
        }
        let lower = self.base_url.trim().to_ascii_lowercase();
        let after_scheme = lower
            .strip_prefix("http://")
            .or_else(|| lower.strip_prefix("https://"))
            .unwrap_or(&lower);
        let host_port = after_scheme.split('/').next().unwrap_or("");
        let host = if let Some(rest) = host_port.strip_prefix('[') {
            rest.split(']').next().unwrap_or("")
        } else {
            host_port.split(':').next().unwrap_or("")
        };
        matches!(host, "127.0.0.1" | "localhost" | "::1" | "0.0.0.0")
    }

    /// Resolve API key in priority order:
    /// 1. Explicit non-empty `config.api_key`
    /// 2. `LOVELYCOMPARE_AI_KEY` environment variable
    /// 3. `OPENAI_API_KEY` environment variable
    pub fn resolve_api_key(&self) -> Option<String> {
        self.resolve_api_key_with(|var| std::env::var(var).ok())
    }

    /// Testable variant accepting a custom environment lookup closure.
    pub fn resolve_api_key_with(
        &self,
        env_lookup: impl Fn(&str) -> Option<String>,
    ) -> Option<String> {
        if let Some(key) = self.api_key.as_deref().map(str::trim).filter(|k| !k.is_empty()) {
            return Some(key.to_string());
        }
        for var in [Self::ENV_PRIMARY_KEY, Self::ENV_FALLBACK_KEY] {
            if let Some(val) = env_lookup(var) {
                let trimmed = val.trim();
                if !trimmed.is_empty() {
                    return Some(trimmed.to_string());
                }
            }
        }
        None
    }

    /// LovelyCompare strictly enforces manual-trigger-only AI requests.
    pub const fn is_auto_send_allowed(&self) -> bool {
        match self.privacy_policy {
            AiPrivacyPolicy::ManualTriggerOnly => false,
        }
    }
}

/// Top-level persisted application configuration (`config.json` / `config.toml`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct AppConfig {
    pub version: u32,
    pub theme: ThemeId,
    pub locale: Locale,
    pub ui_font_family: String,
    pub mono_font_family: String,
    pub font_size: f32,
    pub editor_tab_size: u8,
    pub show_line_numbers: bool,
    pub show_minimap: bool,
    pub show_line_detail_strip: bool,
    pub show_bezier_ribbons: bool,
    pub left_dock_open: bool,
    pub bottom_dock_open: bool,
    pub default_rules: ComparisonRules,
    pub default_sync: SyncOptions,
    pub ai: AiConfig,
    pub sftp_profiles: Vec<SftpProfile>,
    pub max_recent_entries: usize,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            version: 1,
            theme: ThemeId::PrecisionDark,
            locale: Locale::ZhCn,
            ui_font_family: "Segoe UI".into(),
            mono_font_family: "Cascadia Code".into(),
            font_size: 13.0,
            editor_tab_size: 4,
            show_line_numbers: true,
            show_minimap: true,
            show_line_detail_strip: true,
            show_bezier_ribbons: true,
            left_dock_open: true,
            bottom_dock_open: false,
            default_rules: ComparisonRules::default(),
            default_sync: SyncOptions::default(),
            ai: AiConfig::default(),
            sftp_profiles: Vec::new(),
            max_recent_entries: 50,
        }
    }
}

const fn default_true() -> bool {
    true
}

const fn default_tab_width() -> u8 {
    4
}

fn default_utf8() -> String {
    "UTF-8".into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn infer_session_kind_from_extensions() {
        let img = VfsUri::from_local_path("E:/shots/a.png");
        assert_eq!(SessionKind::infer_from_uris(&img, None), SessionKind::ImageCompare);

        let tbl = VfsUri::from_local_path("E:/data/sales.xlsx");
        assert_eq!(SessionKind::infer_from_uris(&tbl, None), SessionKind::TableCompare);

        let structured = VfsUri::from_local_path("E:/cfg/settings.toml");
        assert_eq!(
            SessionKind::infer_from_uris(&structured, None),
            SessionKind::StructuredCompare
        );

        let raw_bin = VfsUri::from_local_path("E:/bin/firmware.bin");
        assert_eq!(SessionKind::infer_from_uris(&raw_bin, None), SessionKind::HexCompare);

        let dll = VfsUri::from_local_path("E:/bin/app.dll");
        assert_eq!(SessionKind::infer_from_uris(&dll, None), SessionKind::BinaryCompare);

        let jar = VfsUri::from_local_path("E:/lib/service.jar");
        assert_eq!(SessionKind::infer_from_uris(&jar, None), SessionKind::BinaryCompare);

        let ipa = VfsUri::from_local_path("E:/builds/ios-app.ipa");
        assert_eq!(SessionKind::infer_from_uris(&ipa, None), SessionKind::BinaryCompare);

        let db = VfsUri::from_local_path("E:/data/app.sqlite3");
        assert_eq!(SessionKind::infer_from_uris(&db, None), SessionKind::SqliteCompare);

        let pdf = VfsUri::from_local_path("E:/docs/spec.pdf");
        assert_eq!(SessionKind::infer_from_uris(&pdf, None), SessionKind::DocCompare);

        let docx = VfsUri::from_local_path("E:/docs/contract.docx");
        assert_eq!(SessionKind::infer_from_uris(&docx, None), SessionKind::DocCompare);

        let wav = VfsUri::from_local_path("E:/audio/master.wav");
        assert_eq!(SessionKind::infer_from_uris(&wav, None), SessionKind::AudioCompare);

        let parquet = VfsUri::from_local_path("E:/lake/events.parquet");
        assert_eq!(SessionKind::infer_from_uris(&parquet, None), SessionKind::TableCompare);

        let ndjson = VfsUri::from_local_path("E:/logs/records.jsonl");
        assert_eq!(SessionKind::infer_from_uris(&ndjson, None), SessionKind::TableCompare);

        let sql = VfsUri::from_local_path("E:/dump/schema.sql");
        assert_eq!(SessionKind::infer_from_uris(&sql, None), SessionKind::TableCompare);

        let seven_z = VfsUri::from_local_path("E:/archives/release.7z");
        assert_eq!(SessionKind::infer_from_uris(&seven_z, None), SessionKind::FolderCompare);

        let seven_z_uri = VfsUri::seven_z("E:/archives/release.7z", "");
        assert_eq!(SessionKind::infer_from_uris(&seven_z_uri, None), SessionKind::FolderCompare);

        let code = VfsUri::from_local_path("E:/src/main.rs");
        assert_eq!(SessionKind::infer_from_uris(&code, None), SessionKind::TextCompare);

        let apk = VfsUri::from_local_path("E:/builds/app-release.apk");
        assert_eq!(SessionKind::infer_from_uris(&apk, None), SessionKind::ApkCompare);

        let aab = VfsUri::from_local_path("E:/builds/app-bundle.aab");
        assert_eq!(SessionKind::infer_from_uris(&aab, None), SessionKind::ApkCompare);

        let xapk = VfsUri::zip("E:/builds/game.xapk", "");
        assert_eq!(SessionKind::infer_from_uris(&xapk, None), SessionKind::ApkCompare);

        let dex = VfsUri::from_local_path("E:/unpacked/classes.dex");
        assert_eq!(SessionKind::infer_from_uris(&dex, None), SessionKind::ApkCompare);

        let war = VfsUri::from_local_path("E:/lib/web.war");
        assert_eq!(SessionKind::infer_from_uris(&war, None), SessionKind::BinaryCompare);

        let pptx = VfsUri::from_local_path("E:/docs/deck.pptx");
        assert_eq!(SessionKind::infer_from_uris(&pptx, None), SessionKind::DocCompare);

        // Empty-inner archive URIs route to FolderCompare (except Android packages handled above)
        for uri in [
            VfsUri::zip("E:/archives/bundle.zip", ""),
            VfsUri::tar("E:/archives/backup.tar.zst", ""),
            VfsUri::seven_z("E:/archives/release.7z", ""),
            VfsUri::rar("E:/archives/pack.rar", ""),
        ] {
            assert_eq!(
                SessionKind::infer_from_uris(&uri, None),
                SessionKind::FolderCompare,
                "expected FolderCompare for archive root {uri}"
            );
        }

        // Inner file inside archive routes by inner file extension
        let rar_inner = VfsUri::rar("E:/archives/pack.rar", "src/main.rs");
        assert_eq!(SessionKind::infer_from_uris(&rar_inner, None), SessionKind::TextCompare);

        // Universal archive extensions route to FolderCompare
        for path in [
            "E:/a/data.zip",
            "E:/a/data.tar",
            "E:/a/data.gz",
            "E:/a/data.tar.gz",
            "E:/a/data.tgz",
            "E:/a/data.bz2",
            "E:/a/data.tar.bz2",
            "E:/a/data.tbz2",
            "E:/a/data.tbz",
            "E:/a/data.xz",
            "E:/a/data.tar.xz",
            "E:/a/data.txz",
            "E:/a/data.zst",
            "E:/a/data.tar.zst",
            "E:/a/data.tzst",
            "E:/a/data.lzma",
            "E:/a/data.tar.lzma",
            "E:/a/data.tlz",
            "E:/a/data.7z",
            "E:/a/data.rar",
            "E:/a/pkg.whl",
            "E:/a/pkg.nupkg",
            "E:/a/app.ear",
            "E:/a/lib.aar",
            "E:/a/comic.cbz",
            "E:/a/ext.xpi",
            "E:/a/ext.crx",
        ] {
            let uri = VfsUri::from_local_path(path);
            assert_eq!(
                SessionKind::infer_from_uris(&uri, None),
                SessionKind::FolderCompare,
                "expected FolderCompare for {path}"
            );
        }
    }

    #[test]
    fn ai_config_local_offline_presets() {
        let cloud = AiConfig::default();
        assert_eq!(cloud.provider_preset, AiProviderPreset::OpenAiCompatible);
        assert!(!cloud.is_local_offline());

        let ollama = AiConfig::ollama_default();
        assert_eq!(ollama.provider_preset, AiProviderPreset::OllamaLocal);
        assert_eq!(ollama.base_url, "http://127.0.0.1:11434/v1");
        assert_eq!(ollama.model, "qwen2.5-coder:7b");
        assert!(ollama.is_local_offline());

        let lm = AiConfig::lm_studio_default();
        assert_eq!(lm.provider_preset, AiProviderPreset::LmStudioLocal);
        assert_eq!(lm.base_url, "http://127.0.0.1:1234/v1");
        assert_eq!(lm.model, "local-model");
        assert!(lm.is_local_offline());
    }

    #[test]
    fn ai_config_key_resolution_priority_and_privacy() {
        let mut cfg = AiConfig::default();
        assert!(!cfg.is_auto_send_allowed());

        // Falls back to OPENAI_API_KEY
        let key = cfg.resolve_api_key_with(|k| match k {
            "OPENAI_API_KEY" => Some("sk-openai".into()),
            _ => None,
        });
        assert_eq!(key.as_deref(), Some("sk-openai"));

        // LOVELYCOMPARE_AI_KEY beats OPENAI_API_KEY
        let key = cfg.resolve_api_key_with(|k| match k {
            "LOVELYCOMPARE_AI_KEY" => Some("sk-lovely".into()),
            "OPENAI_API_KEY" => Some("sk-openai".into()),
            _ => None,
        });
        assert_eq!(key.as_deref(), Some("sk-lovely"));

        // Explicit config key beats both env vars
        cfg.api_key = Some("  sk-explicit  ".into());
        let key = cfg.resolve_api_key_with(|_| Some("sk-env".into()));
        assert_eq!(key.as_deref(), Some("sk-explicit"));
    }

    #[test]
    fn builtin_file_format_rules_lookup() {
        let rules = FileFormatRule::builtin_defaults();
        let rs = FileFormatRule::find_for_extension(&rules, ".RS").unwrap();
        assert_eq!(rs.id, "rust");
        assert_eq!(rs.language_id.as_deref(), Some("rust"));
        assert!(!rs.grammars.is_empty());

        let yaml = FileFormatRule::find_for_extension(&rules, "yml").unwrap();
        assert_eq!(yaml.id, "yaml");
    }

    #[test]
    fn sync_options_safe_defaults() {
        let sync = SyncOptions::default();
        assert!(sync.use_trash);
        assert!(sync.require_dry_run_preview);
        assert!(!sync.delete_orphans);
    }
}
