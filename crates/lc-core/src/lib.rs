//! Core domain models, VFS URIs, theme palettes, localization, configuration persistence,
//! and report exporters for LovelyCompare.

pub mod config_store;
pub mod error;
pub mod i18n;
pub mod model;
pub mod report;
pub mod theme;
pub mod vfs_uri;

pub use config_store::ConfigStore;
pub use error::{CoreError, CoreResult};
pub use i18n::{Locale, all_i18n_keys, tr, tr_or_key};
pub use model::{
    AiConfig, AiPrivacyPolicy, AiProviderPreset, AppConfig, ComparisonMode, ComparisonRules,
    DiffAlgorithmKind, DiffKind, EolPolicy, FileFormatRule, GrammarElementKind, GrammarRule,
    ItemStatus, RecentEntry, SavedSession, SessionKind, SessionProfile, SftpAuthKind, SftpProfile,
    SyncDirection, SyncOptions,
};
pub use report::{
    ReportDiffLine, ReportDocument, ReportFolderEntry, ReportSection, ReportSummary,
    ReportTableRow, ReportTextHunk, export_html_report, export_html_report_with_theme,
    export_json_report, export_markdown_report, export_unified_patch,
};
pub use theme::{RgbaColor, SyntaxPalette, ThemeId, ThemePalette};
pub use vfs_uri::{
    VfsScheme, VfsUri, is_archive_file_path, is_single_compressed_path, is_tar_family_path,
    is_zip_family_path,
};
