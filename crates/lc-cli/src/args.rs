//! CLI argument parsing with Beyond Compare, `git difftool`, and `git mergetool` compatibility.

use std::ffi::OsString;
use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};
use lc_core::{ComparisonMode, DiffAlgorithmKind, Locale, SessionKind, ThemeId, VfsUri};

use crate::error::{CliError, CliResult};

/// Outcome of parsing raw CLI arguments before execution.
#[derive(Debug, Clone, PartialEq)]
#[allow(clippy::large_enum_variant)]
pub enum CliParseResult {
    /// Successfully parsed into an actionable [`CliInvocation`].
    Invocation(CliInvocation),
    /// `--help` or `--version` was requested; print text to stdout and exit 0.
    DisplayHelpOrVersion(String),
}

/// Top-level parsed CLI invocation ready for dispatch.
#[derive(Debug, Clone, PartialEq)]
pub struct CliInvocation {
    pub command: CliCommand,
}

/// Actionable CLI command (either launching the desktop GUI or running a headless subcommand).
#[derive(Debug, Clone, PartialEq)]
#[allow(clippy::large_enum_variant)]
pub enum CliCommand {
    /// Launch the GPUI desktop application with a specific initial session.
    LaunchGui(LaunchRequest),
    /// Run a headless comparison and export HTML, Markdown, JSON, SQL, or Unified Patch report.
    Report(ReportRequest),
    /// Run a headless forensic plagiarism scan (snippet, batch N×M, or peer N×N) and export report.
    Plagiarism(PlagiarismRequest),
    /// Watch two local directories in real time and emit debounced diff snapshots / HTML exports.
    Watch(WatchRequest),
    /// Execute a declarative TOML automation pipeline (`[[step]]`).
    Script(ScriptRequest),
    /// Output (and optionally apply) `git difftool` / `git mergetool` configuration.
    GitSetup(GitSetupRequest),
    /// Run a headless 3-way text merge and write the merged file.
    HeadlessMerge(HeadlessMergeRequest),
}

/// Initial session request passed from `lc-cli` to `lc-app` when starting the desktop window.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)]
pub enum LaunchRequest {
    /// Open the Home Launcher.
    Home,
    /// Open a 2-way comparison session (Folder, Sync, Text, Table, Structured, Hex, or Image).
    Compare {
        kind: SessionKind,
        left: VfsUri,
        right: VfsUri,
        left_title: Option<String>,
        right_title: Option<String>,
        left_readonly: bool,
        right_readonly: bool,
    },
    /// Open a 3-way merge session (`git mergetool` & Beyond Compare compatible).
    Merge {
        left: VfsUri,
        right: VfsUri,
        base: Option<VfsUri>,
        output: Option<VfsUri>,
        left_title: Option<String>,
        right_title: Option<String>,
        base_title: Option<String>,
        output_title: Option<String>,
        readonly: bool,
    },
    /// Open a Git comparison session for two revisions in a repository.
    GitCompare {
        repo: PathBuf,
        left_ref: String,
        right_ref: String,
        path_filter: Option<String>,
    },
}

/// Mode override for interactive 2-way comparison.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Default)]
pub enum CompareModeArg {
    #[default]
    Auto,
    Folder,
    Sync,
    Text,
    Table,
    Structured,
    Hex,
    Image,
    Plagiarism,
    Apk,
    Sqlite,
    Binary,
    Doc,
    Audio,
}

impl CompareModeArg {
    /// Resolve to a concrete [`SessionKind`], auto-detecting from URIs when `Auto`.
    #[must_use]
    pub fn resolve(self, left: &VfsUri, right: &VfsUri) -> SessionKind {
        match self {
            Self::Auto => infer_session_kind(left, right),
            Self::Folder => SessionKind::FolderCompare,
            Self::Sync => SessionKind::FolderSync,
            Self::Text => SessionKind::TextCompare,
            Self::Table => SessionKind::TableCompare,
            Self::Structured => SessionKind::StructuredCompare,
            Self::Hex => SessionKind::HexCompare,
            Self::Image => SessionKind::ImageCompare,
            Self::Plagiarism => SessionKind::PlagiarismCompare,
            Self::Apk => SessionKind::ApkCompare,
            Self::Sqlite => SessionKind::SqliteCompare,
            Self::Binary => SessionKind::BinaryCompare,
            Self::Doc => SessionKind::DocCompare,
            Self::Audio => SessionKind::AudioCompare,
        }
    }
}

/// Mode override for headless `report` comparisons.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Default)]
pub enum ReportModeArg {
    #[default]
    Auto,
    Text,
    Folder,
    Table,
    Structured,
    Apk,
    Sqlite,
    Binary,
    Doc,
    Audio,
}

/// Output format for headless `report` export.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ReportFormatArg {
    Html,
    #[value(alias = "markdown")]
    Md,
    Json,
    #[value(alias = "diff", alias = "unified")]
    Patch,
    #[value(alias = "migration")]
    Sql,
}

/// Folder comparison strategy for headless `watch` mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Default)]
pub enum WatchCompareModeArg {
    #[value(alias = "timestamp")]
    Time,
    #[default]
    #[value(alias = "binary")]
    Blake3,
    #[value(alias = "text")]
    Rules,
}

impl From<WatchCompareModeArg> for ComparisonMode {
    fn from(value: WatchCompareModeArg) -> Self {
        match value {
            WatchCompareModeArg::Time => Self::TimestampSize,
            WatchCompareModeArg::Blake3 => Self::BinaryBlake3,
            WatchCompareModeArg::Rules => Self::RulesBasedText,
        }
    }
}

/// Output format for headless forensic `plagiarism` reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Default)]
pub enum PlagiarismFormatArg {
    #[default]
    Html,
    #[value(alias = "markdown")]
    Md,
    Json,
    Csv,
}

/// Locale flag for localized forensic HTML & Markdown reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Default)]
pub enum LocaleArg {
    #[value(alias = "zh-cn", alias = "zh_cn", alias = "cn")]
    Zh,
    #[default]
    #[value(alias = "en-us", alias = "en_us")]
    En,
}

impl From<LocaleArg> for Locale {
    fn from(value: LocaleArg) -> Self {
        match value {
            LocaleArg::Zh => Self::ZhCn,
            LocaleArg::En => Self::EnUs,
        }
    }
}

/// Diff algorithm CLI flag mapping to [`lc_core::DiffAlgorithmKind`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Default)]
pub enum DiffAlgoArg {
    #[default]
    Histogram,
    Patience,
    Myers,
}

impl From<DiffAlgoArg> for DiffAlgorithmKind {
    fn from(value: DiffAlgoArg) -> Self {
        match value {
            DiffAlgoArg::Histogram => Self::Histogram,
            DiffAlgoArg::Patience => Self::Patience,
            DiffAlgoArg::Myers => Self::Myers,
        }
    }
}

/// Theme selection flag for exported HTML reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Default)]
pub enum ThemeArg {
    #[value(name = "precision-dark")]
    PrecisionDark,
    #[default]
    #[value(name = "precision-light")]
    PrecisionLight,
    #[value(name = "warm-paper")]
    WarmPaper,
    #[value(name = "warm-charcoal")]
    WarmCharcoal,
}

impl From<ThemeArg> for ThemeId {
    fn from(value: ThemeArg) -> Self {
        match value {
            ThemeArg::PrecisionDark => Self::PrecisionDark,
            ThemeArg::PrecisionLight => Self::PrecisionLight,
            ThemeArg::WarmPaper => Self::WarmPaper,
            ThemeArg::WarmCharcoal => Self::WarmCharcoal,
        }
    }
}

/// Parsed request for headless `report`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportRequest {
    pub left: String,
    pub right: String,
    pub format: ReportFormatArg,
    pub output: Option<PathBuf>,
    pub mode: ReportModeArg,
    pub algo: DiffAlgorithmKind,
    pub theme: ThemeId,
    pub locale: Locale,
    pub context_lines: usize,
    pub title: Option<String>,
    pub key_columns: Vec<String>,
}

/// Scan workflow mode for the headless `plagiarism` subcommand.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlagiarismScanMode {
    /// Scan a suspect code snippet (file path or inline code) against one or more target roots.
    Snippet {
        snippet: String,
        targets: Vec<PathBuf>,
    },
    /// Cross-project N×M comparison between left and right directories/files/archives.
    BatchDirectories {
        left: PathBuf,
        right: PathBuf,
    },
    /// All-pairs N×N peer plagiarism matrix within one or more corpus roots.
    PeerCorpus {
        roots: Vec<PathBuf>,
    },
}

/// Parsed request for headless `plagiarism`.
#[derive(Debug, Clone, PartialEq)]
pub struct PlagiarismRequest {
    pub mode: PlagiarismScanMode,
    pub threshold: f64,
    pub canonicalize_identifiers: bool,
    pub enable_ast: bool,
    pub format: PlagiarismFormatArg,
    pub output: Option<PathBuf>,
    pub theme: ThemeId,
    pub locale: Locale,
}

/// Parsed request for `git-setup`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitSetupRequest {
    pub global: bool,
    pub apply: bool,
    pub exe: Option<PathBuf>,
    pub repo: Option<PathBuf>,
}

/// Parsed request for `headless-merge`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeadlessMergeRequest {
    pub left: PathBuf,
    pub right: PathBuf,
    pub base: PathBuf,
    pub output: PathBuf,
    pub auto_only: bool,
    pub algo: DiffAlgorithmKind,
    pub left_label: String,
    pub base_label: String,
    pub right_label: String,
}

/// Parsed request for headless `watch`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WatchRequest {
    pub left_dir: PathBuf,
    pub right_dir: PathBuf,
    pub debounce_ms: u64,
    pub mode: ComparisonMode,
    pub export_html: Option<PathBuf>,
    pub max_events: Option<usize>,
    pub theme: ThemeId,
    pub recursive: bool,
}

/// Parsed request for declarative TOML `script`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScriptRequest {
    pub script_path: PathBuf,
    pub dry_run_override: bool,
}

#[derive(Debug, Parser)]
#[command(
    name = "lovelycompare",
    version,
    about = "LovelyCompare — Precision File, Code, Data & Image Comparison Studio",
    args_conflicts_with_subcommands = true,
    subcommand_negates_reqs = true
)]
struct RawCli {
    #[command(subcommand)]
    subcommand: Option<RawSubcommand>,

    /// Comparison session mode (defaults to automatic detection from paths/extensions).
    #[arg(long = "mode", value_enum, default_value_t = CompareModeArg::Auto)]
    mode: CompareModeArg,

    /// Launch 3-way merge mode using positional arguments or -l/-r/-b/-o flags.
    #[arg(short = 'm', long = "merge")]
    merge: bool,

    /// Explicit left path (alternative to positional arg 1, useful for git mergetool).
    #[arg(short = 'l', long = "left", value_name = "PATH")]
    left: Option<String>,

    /// Explicit right path (alternative to positional arg 2, useful for git mergetool).
    #[arg(short = 'r', long = "right", value_name = "PATH")]
    right: Option<String>,

    /// Explicit base/ancestor path for 3-way merge.
    #[arg(short = 'b', long = "base", value_name = "PATH")]
    base: Option<String>,

    /// Explicit merge output path (also accepts Beyond Compare -mergeoutput).
    #[arg(short = 'o', long = "output", value_name = "PATH")]
    output: Option<String>,

    /// Custom title for the left pane (also accepts Beyond Compare -title1).
    #[arg(long = "left-title", value_name = "TITLE")]
    left_title: Option<String>,

    /// Custom title for the right pane (also accepts Beyond Compare -title2).
    #[arg(long = "right-title", value_name = "TITLE")]
    right_title: Option<String>,

    /// Custom title for the base pane (also accepts Beyond Compare -title3).
    #[arg(long = "base-title", value_name = "TITLE")]
    base_title: Option<String>,

    /// Custom title for the output pane (also accepts Beyond Compare -title4).
    #[arg(long = "output-title", value_name = "TITLE")]
    output_title: Option<String>,

    /// Open both panes read-only (also accepts Beyond Compare -ro).
    #[arg(long = "readonly")]
    readonly: bool,

    /// Open the left pane read-only (also accepts Beyond Compare -lro / -ro1).
    #[arg(long = "left-readonly")]
    left_readonly: bool,

    /// Open the right pane read-only (also accepts Beyond Compare -rro / -ro2).
    #[arg(long = "right-readonly")]
    right_readonly: bool,

    /// Positional targets: `<left> <right>` for compare, or `<left> <right> <base> [output]` for 3-way merge.
    #[arg(value_name = "PATHS")]
    paths: Vec<String>,
}

#[derive(Debug, Subcommand)]
enum RawSubcommand {
    /// Open interactive 3-way merge (`<left> <right> <base> [output]` or `-l/-r/-b/-o`).
    Merge(RawMergeArgs),
    /// Compare two Git revisions in a repository (`<repo> <left-ref> <right-ref>`).
    #[command(name = "git-diff")]
    GitDiff(RawGitDiffArgs),
    /// Generate a headless comparison report (HTML, Markdown, JSON, or Unified Patch).
    Report(RawReportArgs),
    /// Run a headless forensic code plagiarism scan (snippet, batch N×M, or peer N×N).
    Plagiarism(RawPlagiarismArgs),
    /// Open interactive Android APK forensic comparison (`<left.apk> <right.apk>`).
    Apk(RawPairLaunchArgs),
    /// Open interactive SQLite database schema & row comparison (`<left.db> <right.db>`).
    Sqlite(RawPairLaunchArgs),
    /// Open interactive executable / IPA / JAR / WAR binary forensics (`<left> <right>`).
    Binary(RawPairLaunchArgs),
    /// Open interactive Office & PDF document forensic comparison (`<left> <right>`).
    Doc(RawPairLaunchArgs),
    /// Open interactive audio waveform & spectrogram comparison (`<left> <right>`).
    Audio(RawPairLaunchArgs),
    /// Watch two local directories in real time and emit debounced diff updates / HTML exports.
    Watch(RawWatchArgs),
    /// Execute a declarative TOML automation pipeline (`<task.toml>`).
    Script(RawScriptArgs),
    /// Print or apply `git difftool` and `git mergetool` configuration for LovelyCompare.
    #[command(name = "git-setup")]
    GitSetup(RawGitSetupArgs),
    /// Perform a headless 3-way merge and exit 0 (clean) or 1 (unresolved conflicts).
    #[command(name = "headless-merge")]
    HeadlessMerge(RawHeadlessMergeArgs),
}

#[derive(Debug, Args)]
struct RawMergeArgs {
    /// Explicit left ("Ours") file path.
    #[arg(short = 'l', long = "left", value_name = "PATH")]
    left: Option<String>,

    /// Explicit right ("Theirs") file path.
    #[arg(short = 'r', long = "right", value_name = "PATH")]
    right: Option<String>,

    /// Explicit base ("Ancestor") file path.
    #[arg(short = 'b', long = "base", value_name = "PATH")]
    base: Option<String>,

    /// Explicit merged output file path.
    #[arg(short = 'o', long = "output", value_name = "PATH")]
    output: Option<String>,

    #[arg(long = "left-title")]
    left_title: Option<String>,

    #[arg(long = "right-title")]
    right_title: Option<String>,

    #[arg(long = "base-title")]
    base_title: Option<String>,

    #[arg(long = "output-title")]
    output_title: Option<String>,

    #[arg(long = "readonly")]
    readonly: bool,

    /// Positional paths: `<left> <right> [base] [output]`.
    #[arg(value_name = "PATHS")]
    paths: Vec<String>,
}

#[derive(Debug, Args)]
struct RawGitDiffArgs {
    /// Path to the Git repository.
    repo: PathBuf,
    /// Left revision (branch, commit, tag, HEAD, INDEX, or WORKTREE).
    left_ref: String,
    /// Right revision (branch, commit, tag, HEAD, INDEX, or WORKTREE).
    right_ref: String,
    /// Optional repository-relative path filter.
    #[arg(long = "path")]
    path_filter: Option<String>,
}

#[derive(Debug, Args)]
struct RawReportArgs {
    /// Left file, folder, or VFS URI.
    left: String,
    /// Right file, folder, or VFS URI.
    right: String,
    /// Report output format.
    #[arg(short = 'f', long = "format", value_enum)]
    format: ReportFormatArg,
    /// Write report to file instead of stdout.
    #[arg(short = 'o', long = "output")]
    output: Option<PathBuf>,
    /// Comparison engine mode.
    #[arg(long = "mode", value_enum, default_value_t = ReportModeArg::Auto)]
    mode: ReportModeArg,
    /// Text diff algorithm.
    #[arg(long = "algo", value_enum, default_value_t = DiffAlgoArg::Histogram)]
    algo: DiffAlgoArg,
    /// Visual theme used for HTML report CSS tokens.
    #[arg(long = "theme", value_enum, default_value_t = ThemeArg::PrecisionLight)]
    theme: ThemeArg,
    /// Report language for localized HTML/Markdown reports.
    #[arg(long = "locale", value_enum, default_value_t = LocaleArg::En)]
    locale: LocaleArg,
    /// Context lines around text diff hunks.
    #[arg(long = "context-lines", default_value_t = 3)]
    context_lines: usize,
    /// Custom report title.
    #[arg(long = "title")]
    title: Option<String>,
    /// Primary key column name(s) or 0-based indices for table comparisons.
    #[arg(long = "key-column")]
    key_columns: Vec<String>,
}

#[derive(Debug, Args)]
struct RawPlagiarismArgs {
    /// Suspect code snippet file path or inline raw source code (Snippet vs Corpus mode).
    #[arg(long = "snippet", value_name = "PATH_OR_CODE")]
    snippet: Option<String>,

    /// One or more target directories, files, or ZIP archives to scan in Snippet mode.
    #[arg(long = "target", value_name = "PATH", num_args = 1..)]
    targets: Vec<PathBuf>,

    /// One or more corpus directories, files, or ZIP archives for N×N peer plagiarism mode.
    #[arg(long = "peer", value_name = "PATH", num_args = 1..)]
    peer: Vec<PathBuf>,

    /// Minimum similarity threshold in `0.0..=1.0` required to report a match.
    #[arg(long = "threshold", default_value_t = 0.30)]
    threshold: f64,

    /// Disable rename-resistant identifier/string/number canonicalization.
    #[arg(long = "no-canonical")]
    no_canonical: bool,

    /// Disable Tree-sitter AST structural similarity analysis.
    #[arg(long = "no-ast")]
    no_ast: bool,

    /// Forensic report output format.
    #[arg(short = 'f', long = "format", value_enum, default_value_t = PlagiarismFormatArg::Html)]
    format: PlagiarismFormatArg,

    /// Write forensic report to file instead of stdout.
    #[arg(short = 'o', long = "output")]
    output: Option<PathBuf>,

    /// Visual theme for HTML forensic reports.
    #[arg(long = "theme", value_enum, default_value_t = ThemeArg::PrecisionLight)]
    theme: ThemeArg,

    /// Report language (`zh` or `en`).
    #[arg(long = "locale", value_enum, default_value_t = LocaleArg::En)]
    locale: LocaleArg,

    /// Positional paths for Batch N×M mode (`<left-dir-or-file> <right-dir-or-file>`).
    #[arg(value_name = "PATHS")]
    paths: Vec<PathBuf>,
}

#[derive(Debug, Args)]
struct RawPairLaunchArgs {
    /// Left file or VFS URI.
    left: String,
    /// Right file or VFS URI.
    right: String,
    /// Custom title for the left pane.
    #[arg(long = "left-title")]
    left_title: Option<String>,
    /// Custom title for the right pane.
    #[arg(long = "right-title")]
    right_title: Option<String>,
    /// Open both panes read-only.
    #[arg(long = "readonly")]
    readonly: bool,
    /// Open left pane read-only.
    #[arg(long = "left-readonly")]
    left_readonly: bool,
    /// Open right pane read-only.
    #[arg(long = "right-readonly")]
    right_readonly: bool,
}

#[derive(Debug, Args)]
struct RawWatchArgs {
    /// Left local directory to watch.
    left_dir: PathBuf,
    /// Right local directory to watch.
    right_dir: PathBuf,
    /// Quiet period (in milliseconds) after the last filesystem event before re-scanning.
    #[arg(long = "debounce-ms", default_value_t = 300)]
    debounce_ms: u64,
    /// Folder comparison mode (`time`, `blake3`, or `rules`).
    #[arg(long = "mode", value_enum, default_value_t = WatchCompareModeArg::Blake3)]
    mode: WatchCompareModeArg,
    /// Optional path to continuously write a self-contained HTML diff snapshot on every update.
    #[arg(long = "export-html")]
    export_html: Option<PathBuf>,
    /// Stop cleanly after processing this many watch change events (useful for automation/CI).
    #[arg(long = "max-events")]
    max_events: Option<usize>,
    /// Visual theme for `--export-html` output.
    #[arg(long = "theme", value_enum, default_value_t = ThemeArg::PrecisionLight)]
    theme: ThemeArg,
    /// Watch only top-level entries without recursing into subdirectories.
    #[arg(long = "non-recursive")]
    non_recursive: bool,
}

#[derive(Debug, Args)]
struct RawScriptArgs {
    /// Path to the declarative TOML automation pipeline file (`<task.toml>`).
    script_path: PathBuf,
    /// Force Dry-Run safety mode for all `sync` steps regardless of script configuration.
    #[arg(long = "dry-run")]
    dry_run: bool,
}

#[derive(Debug, Args)]
struct RawGitSetupArgs {
    /// Configure globally (`git config --global`) instead of the current repository.
    #[arg(long = "global")]
    global: bool,
    /// Execute the `git config` commands instead of only printing them.
    #[arg(long = "apply")]
    apply: bool,
    /// Override path to the `lovelycompare` executable.
    #[arg(long = "exe")]
    exe: Option<PathBuf>,
    /// Target repository directory when applying local config (`--apply` without `--global`).
    #[arg(long = "repo")]
    repo: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct RawHeadlessMergeArgs {
    /// Left ("Ours") file path.
    left: PathBuf,
    /// Right ("Theirs") file path.
    right: PathBuf,
    /// Base ("Ancestor") file path.
    base: PathBuf,
    /// Output file path to write the merged result.
    output: PathBuf,
    /// Only write output when merge succeeds with zero conflicts.
    #[arg(long = "auto-only")]
    auto_only: bool,
    /// Text diff algorithm used for 3-way merge.
    #[arg(long = "algo", value_enum, default_value_t = DiffAlgoArg::Histogram)]
    algo: DiffAlgoArg,
    /// Conflict marker label for left side.
    #[arg(long = "left-label", default_value = "LOCAL")]
    left_label: String,
    /// Conflict marker label for base side.
    #[arg(long = "base-label", default_value = "BASE")]
    base_label: String,
    /// Conflict marker label for right side.
    #[arg(long = "right-label", default_value = "REMOTE")]
    right_label: String,
}

/// Parse raw OS CLI arguments (including argv[0]) with Beyond Compare and Git compatibility.
pub fn parse_cli_args<I, T>(args: I) -> CliResult<CliParseResult>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString>,
{
    let normalized = normalize_legacy_args(args.into_iter().map(Into::into).collect());
    let parsed = match RawCli::try_parse_from(normalized) {
        Ok(cli) => cli,
        Err(err) => {
            use clap::error::ErrorKind;
            return match err.kind() {
                ErrorKind::DisplayHelp | ErrorKind::DisplayVersion => {
                    Ok(CliParseResult::DisplayHelpOrVersion(err.to_string()))
                }
                _ => Err(CliError::Usage(err.to_string())),
            };
        }
    };

    let invocation = build_invocation(parsed)?;
    Ok(CliParseResult::Invocation(invocation))
}

/// Normalize Beyond Compare single-dash (`-title1`, `-ro`, `-mergeoutput`) and Windows slash
/// (`/title1`, `/ro`, `/mergeoutput`) compatibility flags before delegating to Clap.
///
/// Only well-known compatibility flags are rewritten so Unix paths such as `/tmp/a.txt`
/// are never misinterpreted as flags.
pub fn normalize_legacy_args(raw_args: Vec<OsString>) -> Vec<OsString> {
    let mut out = Vec::with_capacity(raw_args.len());
    let mut after_double_dash = false;

    for (idx, arg) in raw_args.into_iter().enumerate() {
        if idx == 0 || after_double_dash {
            out.push(arg);
            continue;
        }
        let Some(s) = arg.to_str() else {
            out.push(arg);
            continue;
        };
        if s == "--" {
            after_double_dash = true;
            out.push(arg);
            continue;
        }

        if let Some(rewritten) = rewrite_legacy_flag(s) {
            if let Some(replacement) = rewritten {
                out.push(OsString::from(replacement));
            }
            // `Some(None)` drops benign BC no-op flags like `-solo` / `-expandall`.
        } else {
            out.push(arg);
        }
    }

    out
}

/// Returns:
/// - `None` if `arg` is not a legacy compatibility flag (leave untouched)
/// - `Some(Some(flag))` to rewrite `arg` into `flag`
/// - `Some(None)` to drop a benign compatibility no-op flag (e.g. `-solo`)
fn rewrite_legacy_flag(arg: &str) -> Option<Option<String>> {
    // Only consider single `-flag` or `/flag` (not `--flag`).
    let stripped = if let Some(rest) = arg.strip_prefix("--") {
        // Leave normal long flags untouched (except `--ro` alias if someone writes it).
        return if rest.eq_ignore_ascii_case("ro") {
            Some(Some("--readonly".to_string()))
        } else {
            None
        };
    } else if let Some(rest) = arg.strip_prefix('-') {
        rest
    } else {
        arg.strip_prefix('/')?
    };

    let (name, value) = match stripped.split_once('=') {
        Some((k, v)) => (k, Some(v)),
        None => (stripped, None),
    };

    let lower = name.to_ascii_lowercase();
    let canonical = match lower.as_str() {
        "title1" | "lefttitle" => "--left-title",
        "title2" | "righttitle" => "--right-title",
        "title3" | "centertitle" | "basetitle" => "--base-title",
        "title4" | "outputtitle" => "--output-title",
        "ro" | "readonly" => {
            return if value.is_none() {
                Some(Some("--readonly".to_string()))
            } else {
                None
            };
        }
        "lro" | "ro1" | "leftreadonly" => {
            return if value.is_none() {
                Some(Some("--left-readonly".to_string()))
            } else {
                None
            };
        }
        "rro" | "ro2" | "rightreadonly" => {
            return if value.is_none() {
                Some(Some("--right-readonly".to_string()))
            } else {
                None
            };
        }
        "mergeoutput" => "--output",
        "solo" | "expandall" | "nosplash" => {
            return if value.is_none() { Some(None) } else { None };
        }
        _ => return None,
    };

    match value {
        Some(v) => Some(Some(format!("{canonical}={v}"))),
        None => Some(Some(canonical.to_string())),
    }
}

fn build_invocation(raw: RawCli) -> CliResult<CliInvocation> {
    if let Some(sub) = raw.subcommand {
        let command = match sub {
            RawSubcommand::Merge(m) => {
                let req = resolve_merge_launch(
                    m.left,
                    m.right,
                    m.base,
                    m.output,
                    m.paths,
                    m.left_title,
                    m.right_title,
                    m.base_title,
                    m.output_title,
                    m.readonly,
                )?;
                CliCommand::LaunchGui(req)
            }
            RawSubcommand::GitDiff(g) => CliCommand::LaunchGui(LaunchRequest::GitCompare {
                repo: g.repo,
                left_ref: g.left_ref,
                right_ref: g.right_ref,
                path_filter: g.path_filter,
            }),
            RawSubcommand::Report(r) => CliCommand::Report(ReportRequest {
                left: r.left,
                right: r.right,
                format: r.format,
                output: r.output,
                mode: r.mode,
                algo: r.algo.into(),
                theme: r.theme.into(),
                locale: r.locale.into(),
                context_lines: r.context_lines,
                title: r.title,
                key_columns: r.key_columns,
            }),
            RawSubcommand::Plagiarism(p) => {
                CliCommand::Plagiarism(resolve_plagiarism_request(p)?)
            }
            RawSubcommand::Apk(a) => build_pair_launch(SessionKind::ApkCompare, a)?,
            RawSubcommand::Sqlite(a) => build_pair_launch(SessionKind::SqliteCompare, a)?,
            RawSubcommand::Binary(a) => build_pair_launch(SessionKind::BinaryCompare, a)?,
            RawSubcommand::Doc(a) => build_pair_launch(SessionKind::DocCompare, a)?,
            RawSubcommand::Audio(a) => build_pair_launch(SessionKind::AudioCompare, a)?,
            RawSubcommand::Watch(w) => CliCommand::Watch(WatchRequest {
                left_dir: w.left_dir,
                right_dir: w.right_dir,
                debounce_ms: w.debounce_ms,
                mode: w.mode.into(),
                export_html: w.export_html,
                max_events: w.max_events,
                theme: w.theme.into(),
                recursive: !w.non_recursive,
            }),
            RawSubcommand::Script(s) => CliCommand::Script(ScriptRequest {
                script_path: s.script_path,
                dry_run_override: s.dry_run,
            }),
            RawSubcommand::GitSetup(s) => CliCommand::GitSetup(GitSetupRequest {
                global: s.global,
                apply: s.apply,
                exe: s.exe,
                repo: s.repo,
            }),
            RawSubcommand::HeadlessMerge(h) => CliCommand::HeadlessMerge(HeadlessMergeRequest {
                left: h.left,
                right: h.right,
                base: h.base,
                output: h.output,
                auto_only: h.auto_only,
                algo: h.algo.into(),
                left_label: h.left_label,
                base_label: h.base_label,
                right_label: h.right_label,
            }),
        };
        return Ok(CliInvocation { command });
    }

    let is_merge_intent =
        raw.merge || raw.base.is_some() || raw.output.is_some() || raw.paths.len() >= 3;

    if is_merge_intent {
        let req = resolve_merge_launch(
            raw.left,
            raw.right,
            raw.base,
            raw.output,
            raw.paths,
            raw.left_title,
            raw.right_title,
            raw.base_title,
            raw.output_title,
            raw.readonly || (raw.left_readonly && raw.right_readonly),
        )?;
        return Ok(CliInvocation {
            command: CliCommand::LaunchGui(req),
        });
    }

    // Resolve optional -l / -r combined with positional paths for 2-way comparison.
    let mut positional = raw.paths.into_iter();
    let left_raw = raw.left.or_else(|| positional.next());
    let right_raw = raw.right.or_else(|| positional.next());

    if let Some(extra) = positional.next() {
        return Err(CliError::Usage(format!(
            "unexpected extra argument '{extra}'; use `lovelycompare merge <left> <right> <base> <output>` for 3-way merge"
        )));
    }

    match (left_raw, right_raw) {
        (None, None) => Ok(CliInvocation {
            command: CliCommand::LaunchGui(LaunchRequest::Home),
        }),
        (Some(l), Some(r)) => {
            let left = parse_uri(&l)?;
            let right = parse_uri(&r)?;
            let kind = raw.mode.resolve(&left, &right);
            Ok(CliInvocation {
                command: CliCommand::LaunchGui(LaunchRequest::Compare {
                    kind,
                    left,
                    right,
                    left_title: raw.left_title,
                    right_title: raw.right_title,
                    left_readonly: raw.readonly || raw.left_readonly,
                    right_readonly: raw.readonly || raw.right_readonly,
                }),
            })
        }
        (Some(only), None) | (None, Some(only)) => Err(CliError::Usage(format!(
            "expected two paths (<left> <right>) to compare, got only '{only}'. Run `lovelycompare --help` for usage."
        ))),
    }
}

#[allow(clippy::too_many_arguments)]
fn resolve_merge_launch(
    left_flag: Option<String>,
    right_flag: Option<String>,
    base_flag: Option<String>,
    output_flag: Option<String>,
    paths: Vec<String>,
    left_title: Option<String>,
    right_title: Option<String>,
    base_title: Option<String>,
    output_title: Option<String>,
    readonly: bool,
) -> CliResult<LaunchRequest> {
    let mut iter = paths.into_iter();
    let left_str = left_flag.or_else(|| iter.next()).ok_or_else(|| {
        CliError::Usage("merge requires at least <left> and <right> paths".into())
    })?;
    let right_str = right_flag.or_else(|| iter.next()).ok_or_else(|| {
        CliError::Usage("merge requires at least <left> and <right> paths".into())
    })?;
    let base_str = base_flag.or_else(|| iter.next());
    let output_str = output_flag.or_else(|| iter.next());

    if let Some(extra) = iter.next() {
        return Err(CliError::Usage(format!(
            "too many arguments for merge (unexpected '{extra}'); expected <left> <right> <base> <output>"
        )));
    }

    let left = parse_uri(&left_str)?;
    let right = parse_uri(&right_str)?;
    let base = match base_str {
        Some(s) => Some(parse_uri(&s)?),
        None => None,
    };
    let output = match output_str {
        Some(s) => Some(parse_uri(&s)?),
        None => None,
    };

    Ok(LaunchRequest::Merge {
        left,
        right,
        base,
        output,
        left_title,
        right_title,
        base_title,
        output_title,
        readonly,
    })
}

pub(crate) fn parse_uri(raw: &str) -> CliResult<VfsUri> {
    VfsUri::parse(raw).map_err(|err| CliError::InvalidUri {
        input: raw.to_string(),
        reason: err.to_string(),
    })
}

fn resolve_plagiarism_request(raw: RawPlagiarismArgs) -> CliResult<PlagiarismRequest> {
    if !raw.threshold.is_finite() || !(0.0..=1.0).contains(&raw.threshold) {
        return Err(CliError::Usage(format!(
            "invalid --threshold '{}': expected a number between 0.0 and 1.0",
            raw.threshold
        )));
    }

    let mode = if let Some(snippet) = raw.snippet {
        if !raw.peer.is_empty() {
            return Err(CliError::Usage(
                "--snippet cannot be combined with --peer".into(),
            ));
        }
        let mut targets = raw.targets;
        targets.extend(raw.paths);
        if targets.is_empty() {
            return Err(CliError::Usage(
                "snippet mode requires at least one --target <dir-or-zip>".into(),
            ));
        }
        PlagiarismScanMode::Snippet { snippet, targets }
    } else if !raw.peer.is_empty() {
        if !raw.targets.is_empty() {
            return Err(CliError::Usage(
                "--peer cannot be combined with --target".into(),
            ));
        }
        let mut roots = raw.peer;
        roots.extend(raw.paths);
        PlagiarismScanMode::PeerCorpus { roots }
    } else {
        if !raw.targets.is_empty() {
            return Err(CliError::Usage(
                "--target requires --snippet <path-or-raw-code>".into(),
            ));
        }
        if raw.paths.len() != 2 {
            return Err(CliError::Usage(
                "plagiarism batch mode expects exactly two paths (<left-dir-or-file> <right-dir-or-file>), or use --snippet / --peer".into(),
            ));
        }
        let mut iter = raw.paths.into_iter();
        let left = iter.next().ok_or_else(|| {
            CliError::Usage("missing left path for plagiarism batch comparison".into())
        })?;
        let right = iter.next().ok_or_else(|| {
            CliError::Usage("missing right path for plagiarism batch comparison".into())
        })?;
        PlagiarismScanMode::BatchDirectories { left, right }
    };

    Ok(PlagiarismRequest {
        mode,
        threshold: raw.threshold,
        canonicalize_identifiers: !raw.no_canonical,
        enable_ast: !raw.no_ast,
        format: raw.format,
        output: raw.output,
        theme: raw.theme.into(),
        locale: raw.locale.into(),
    })
}

/// Infer the best [`SessionKind`] for two URIs (enhancing `SessionKind::infer_from_uris`
/// with `.xlsb` and archive-root `zip://`/`tar://`/`7z://`/`rar://` handling).
#[must_use]
pub fn infer_session_kind(left: &VfsUri, right: &VfsUri) -> SessionKind {
    // Android packages & DEX bytecode (.apk / .aab / .xapk / .dex) always route to APK Compare
    // even if passed via zip://.
    let ext = left.extension().or_else(|| right.extension());
    if ext.as_deref().is_some_and(SessionKind::is_apk_extension) {
        return SessionKind::ApkCompare;
    }

    // Archive root URIs (empty inner path) or local directories always open Folder Compare.
    let is_archive_root = |u: &VfsUri| match u {
        VfsUri::Zip { inner, .. }
        | VfsUri::Tar { inner, .. }
        | VfsUri::SevenZ { inner, .. }
        | VfsUri::Rar { inner, .. } => inner.is_empty(),
        _ => false,
    };
    if is_archive_root(left) || is_archive_root(right) {
        return SessionKind::FolderCompare;
    }

    let left_is_dir = left.local_path().is_some_and(|p| p.is_dir());
    let right_is_dir = right.local_path().is_some_and(|p| p.is_dir());
    if left_is_dir || right_is_dir {
        return SessionKind::FolderCompare;
    }

    if matches!(ext.as_deref(), Some("xlsb" | "parq" | "ldjson")) {
        return SessionKind::TableCompare;
    }

    SessionKind::infer_from_uris(left, Some(right))
}

fn build_pair_launch(kind: SessionKind, a: RawPairLaunchArgs) -> CliResult<CliCommand> {
    let left = parse_uri(&a.left)?;
    let right = parse_uri(&a.right)?;
    Ok(CliCommand::LaunchGui(LaunchRequest::Compare {
        kind,
        left,
        right,
        left_title: a.left_title,
        right_title: a.right_title,
        left_readonly: a.readonly || a.left_readonly,
        right_readonly: a.readonly || a.right_readonly,
    }))
}
