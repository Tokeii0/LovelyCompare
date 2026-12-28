//! Declarative TOML automation pipeline runner (`lovelycompare script <task.toml>`).
//!
//! Supports ordered `[[step]]` pipelines combining real headless engines:
//! - `kind = "report"`: any 13-crate comparison report (Text, Folder, Table/Parquet/NDJSON/SQL,
//!   Structured, APK, SQLite, Binary, Doc, Audio)
//! - `kind = "sqlite_patch"`: transactional SQLite migration SQL script export
//! - `kind = "plagiarism"`: forensic code similarity scan (snippet, batch N×M, or peer N×N)
//! - `kind = "sync"`: safe folder synchronization with mandatory Dry-Run default (`dry_run = true`)
//!   and Recycle Bin safety default (`use_trash = true`)

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Instant;

use lc_core::{
    ComparisonMode, DiffAlgorithmKind, Locale, SyncDirection, SyncOptions, ThemeId, VfsUri,
};
use lc_vfs::{
    ScanOptions, VfsRouter, compare_folders_with_router, execute_sync, plan_sync,
};
use serde::{Deserialize, Serialize};

use crate::args::{
    PlagiarismFormatArg, PlagiarismRequest, PlagiarismScanMode, ReportFormatArg, ReportModeArg,
    ReportRequest, ScriptRequest, parse_uri,
};
use crate::error::{CliError, CliResult, EXIT_DIFFERENCES, EXIT_ERROR, EXIT_OK};
use crate::plagiarism_cmd::execute_plagiarism;
use crate::report_cmd::execute_report;

fn default_true() -> bool {
    true
}

fn default_context_lines() -> usize {
    3
}

fn default_threshold() -> f64 {
    0.30
}

/// Top-level TOML automation pipeline document.
#[derive(Debug, Clone, Deserialize)]
pub struct ScriptDocument {
    /// Human-readable pipeline name printed in structured logs.
    #[serde(default)]
    pub name: Option<String>,
    /// Continue running subsequent steps even when a step fails (default `false`).
    #[serde(default)]
    pub continue_on_error: bool,
    /// When `true`, exit with `EXIT_DIFFERENCES` (1) if any step detected differences and none failed.
    #[serde(default)]
    pub fail_on_diff: bool,
    /// Ordered automation steps (`[[step]]`).
    #[serde(rename = "step", default)]
    pub steps: Vec<ScriptStep>,
}

/// Supported automation step engines.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScriptStepKind {
    Report,
    Sync,
    Plagiarism,
    SqlitePatch,
}

impl ScriptStepKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Report => "report",
            Self::Sync => "sync",
            Self::Plagiarism => "plagiarism",
            Self::SqlitePatch => "sqlite_patch",
        }
    }
}

/// Single step definition inside a TOML automation pipeline (`[[step]]`).
#[derive(Debug, Clone, Deserialize)]
pub struct ScriptStep {
    /// Optional human-readable label for structured logs.
    #[serde(default)]
    pub name: Option<String>,
    /// Engine kind (`report`, `sync`, `plagiarism`, or `sqlite_patch`).
    pub kind: ScriptStepKind,

    // Common comparison targets & output
    #[serde(default)]
    pub left: Option<String>,
    #[serde(default)]
    pub right: Option<String>,
    #[serde(default)]
    pub output: Option<PathBuf>,

    // Report / SQLite options
    #[serde(default)]
    pub mode: Option<String>,
    #[serde(default)]
    pub format: Option<String>,
    #[serde(default)]
    pub theme: Option<String>,
    #[serde(default)]
    pub locale: Option<String>,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub algo: Option<String>,
    #[serde(default = "default_context_lines")]
    pub context_lines: usize,
    #[serde(default)]
    pub key_columns: Vec<String>,

    // Plagiarism options
    #[serde(default)]
    pub snippet: Option<String>,
    #[serde(default)]
    pub targets: Vec<PathBuf>,
    #[serde(default)]
    pub peer: Vec<PathBuf>,
    #[serde(default = "default_threshold")]
    pub threshold: f64,
    #[serde(default = "default_true")]
    pub canonicalize_identifiers: bool,
    #[serde(default = "default_true")]
    pub enable_ast: bool,

    // Safe folder sync options (safety defaults: dry_run = true, use_trash = true)
    #[serde(default)]
    pub direction: Option<String>,
    #[serde(default = "default_true")]
    pub dry_run: bool,
    #[serde(default = "default_true")]
    pub use_trash: bool,
    #[serde(default = "default_true")]
    pub preserve_timestamps: bool,
}

/// Outcome record for one executed script step.
#[derive(Debug, Clone, Serialize)]
pub struct ScriptStepResult {
    pub index: usize,
    pub name: String,
    pub kind: ScriptStepKind,
    pub succeeded: bool,
    pub has_differences: bool,
    pub duration_ms: u64,
    pub detail: String,
}

/// Aggregate result returned by [`execute_script`].
#[derive(Debug, Clone)]
pub struct ScriptRunOutput {
    pub pipeline_name: String,
    pub total_steps: usize,
    pub succeeded_steps: usize,
    pub failed_steps: usize,
    pub steps_with_differences: usize,
    pub step_results: Vec<ScriptStepResult>,
    pub exit_code: i32,
}

/// Parse and execute a declarative TOML automation pipeline from disk.
pub fn execute_script(
    req: &ScriptRequest,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> CliResult<ScriptRunOutput> {
    let raw_toml = fs::read_to_string(&req.script_path).map_err(|source| CliError::Io {
        path: req.script_path.clone(),
        source,
    })?;

    let doc: ScriptDocument = toml::from_str(&raw_toml).map_err(|e| {
        CliError::Script(format!(
            "failed to parse script '{}': {e}",
            req.script_path.display()
        ))
    })?;

    if doc.steps.is_empty() {
        return Err(CliError::Script(format!(
            "script '{}' defines zero [[step]] entries",
            req.script_path.display()
        )));
    }

    let base_dir = req
        .script_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(Path::to_path_buf);

    let pipeline_name = doc.name.clone().unwrap_or_else(|| {
        req.script_path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "automation-script".to_string())
    });

    let total_steps = doc.steps.len();
    let _ = writeln!(
        stdout,
        "[script] starting '{pipeline_name}' ({total_steps} step(s){})",
        if req.dry_run_override {
            ", global --dry-run active"
        } else {
            ""
        }
    );

    let mut step_results = Vec::with_capacity(total_steps);
    let mut succeeded_steps = 0usize;
    let mut failed_steps = 0usize;
    let mut steps_with_differences = 0usize;

    for (idx, step) in doc.steps.iter().enumerate() {
        let step_num = idx + 1;
        let step_name = step
            .name
            .clone()
            .unwrap_or_else(|| format!("step-{step_num}-{}", step.kind.as_str()));

        let _ = writeln!(
            stdout,
            "[{step_num}/{total_steps}] RUN  {step_name} (kind={})",
            step.kind.as_str()
        );
        let _ = stdout.flush();

        let started = Instant::now();
        let outcome = run_single_step(step, base_dir.as_deref(), req.dry_run_override, stderr);
        let duration_ms = started.elapsed().as_millis() as u64;

        match outcome {
            Ok((has_diff, detail)) => {
                succeeded_steps += 1;
                if has_diff {
                    steps_with_differences += 1;
                }
                let tag = if has_diff { "DIFF" } else { "OK  " };
                let _ = writeln!(
                    stdout,
                    "[{step_num}/{total_steps}] {tag} {step_name} — {detail} ({duration_ms}ms)"
                );
                let _ = stdout.flush();
                step_results.push(ScriptStepResult {
                    index: step_num,
                    name: step_name,
                    kind: step.kind,
                    succeeded: true,
                    has_differences: has_diff,
                    duration_ms,
                    detail,
                });
            }
            Err(err) => {
                failed_steps += 1;
                let msg = err.to_string();
                let _ = writeln!(
                    stdout,
                    "[{step_num}/{total_steps}] FAIL {step_name} — {msg} ({duration_ms}ms)"
                );
                let _ = writeln!(stderr, "step {step_num} ({step_name}) failed: {msg}");
                let _ = stdout.flush();
                let _ = stderr.flush();
                step_results.push(ScriptStepResult {
                    index: step_num,
                    name: step_name,
                    kind: step.kind,
                    succeeded: false,
                    has_differences: false,
                    duration_ms,
                    detail: msg,
                });
                if !doc.continue_on_error {
                    break;
                }
            }
        }
    }

    let exit_code = if failed_steps > 0 {
        EXIT_ERROR
    } else if doc.fail_on_diff && steps_with_differences > 0 {
        EXIT_DIFFERENCES
    } else {
        EXIT_OK
    };

    let _ = writeln!(
        stdout,
        "[script] finished '{pipeline_name}': succeeded={succeeded_steps}/{total_steps} diff_steps={steps_with_differences} failed={failed_steps} exit={exit_code}"
    );
    let _ = stdout.flush();

    Ok(ScriptRunOutput {
        pipeline_name,
        total_steps,
        succeeded_steps,
        failed_steps,
        steps_with_differences,
        step_results,
        exit_code,
    })
}

fn run_single_step(
    step: &ScriptStep,
    base_dir: Option<&Path>,
    dry_run_override: bool,
    stderr: &mut dyn Write,
) -> CliResult<(bool, String)> {
    match step.kind {
        ScriptStepKind::Report => run_report_step(step, base_dir, stderr),
        ScriptStepKind::SqlitePatch => run_sqlite_patch_step(step, base_dir, stderr),
        ScriptStepKind::Plagiarism => run_plagiarism_step(step, base_dir, stderr),
        ScriptStepKind::Sync => run_sync_step(step, base_dir, dry_run_override),
    }
}

fn run_report_step(
    step: &ScriptStep,
    base_dir: Option<&Path>,
    stderr: &mut dyn Write,
) -> CliResult<(bool, String)> {
    let left = require_uri_field(step.left.as_deref(), "left", "report", base_dir)?;
    let right = require_uri_field(step.right.as_deref(), "right", "report", base_dir)?;
    let mode = parse_report_mode(step.mode.as_deref().unwrap_or("auto"))?;
    let format = parse_report_format(step.format.as_deref().unwrap_or("html"))?;
    let theme = parse_theme(step.theme.as_deref().unwrap_or("precision-light"))?;
    let locale = parse_locale(step.locale.as_deref().unwrap_or("en"))?;
    let algo = parse_algo(step.algo.as_deref().unwrap_or("histogram"))?;
    let output = step.output.as_ref().map(|p| resolve_rel_path(p, base_dir));

    let req = ReportRequest {
        left,
        right,
        format,
        output: output.clone(),
        mode,
        algo,
        theme,
        locale,
        context_lines: step.context_lines,
        title: step.title.clone(),
        key_columns: step.key_columns.clone(),
    };

    let mut sink = Vec::new();
    let out = execute_report(&req, &mut sink, stderr)?;
    let target_desc = output
        .as_ref()
        .map(|p| format!("wrote {}", p.display()))
        .unwrap_or_else(|| format!("rendered {} bytes", out.rendered.len()));
    let state = if out.has_differences {
        "differences found"
    } else {
        "identical"
    };
    Ok((
        out.has_differences,
        format!("{state} ({:?}, {target_desc})", format),
    ))
}

fn run_sqlite_patch_step(
    step: &ScriptStep,
    base_dir: Option<&Path>,
    stderr: &mut dyn Write,
) -> CliResult<(bool, String)> {
    let left = require_uri_field(step.left.as_deref(), "left", "sqlite_patch", base_dir)?;
    let right = require_uri_field(step.right.as_deref(), "right", "sqlite_patch", base_dir)?;
    let output = step.output.as_ref().map(|p| resolve_rel_path(p, base_dir));

    let req = ReportRequest {
        left,
        right,
        format: ReportFormatArg::Sql,
        output: output.clone(),
        mode: ReportModeArg::Sqlite,
        algo: DiffAlgorithmKind::Histogram,
        theme: ThemeId::PrecisionLight,
        locale: Locale::EnUs,
        context_lines: 3,
        title: step.title.clone(),
        key_columns: Vec::new(),
    };

    let mut sink = Vec::new();
    let out = execute_report(&req, &mut sink, stderr)?;
    let dest = output
        .as_ref()
        .map(|p| format!("wrote {}", p.display()))
        .unwrap_or_else(|| format!("generated {} SQL bytes", out.rendered.len()));
    Ok((
        out.has_differences,
        format!(
            "SQLite patch {} ({dest})",
            if out.has_differences {
                "with changes"
            } else {
                "no-op (identical)"
            }
        ),
    ))
}

fn run_plagiarism_step(
    step: &ScriptStep,
    base_dir: Option<&Path>,
    stderr: &mut dyn Write,
) -> CliResult<(bool, String)> {
    if !step.threshold.is_finite() || !(0.0..=1.0).contains(&step.threshold) {
        return Err(CliError::Script(format!(
            "invalid plagiarism threshold '{}': expected 0.0..=1.0",
            step.threshold
        )));
    }

    let mode = if let Some(ref snippet) = step.snippet {
        if step.targets.is_empty() {
            return Err(CliError::Script(
                "plagiarism snippet step requires non-empty `targets = [...]`".into(),
            ));
        }
        let resolved_snippet = resolve_snippet_or_code(snippet, base_dir);
        let targets = step
            .targets
            .iter()
            .map(|p| resolve_rel_path(p, base_dir))
            .collect();
        PlagiarismScanMode::Snippet {
            snippet: resolved_snippet,
            targets,
        }
    } else if !step.peer.is_empty() {
        let roots = step
            .peer
            .iter()
            .map(|p| resolve_rel_path(p, base_dir))
            .collect();
        PlagiarismScanMode::PeerCorpus { roots }
    } else {
        let left_raw = step.left.as_deref().ok_or_else(|| {
            CliError::Script(
                "plagiarism step requires `left` & `right`, or `snippet` + `targets`, or `peer`"
                    .into(),
            )
        })?;
        let right_raw = step.right.as_deref().ok_or_else(|| {
            CliError::Script("plagiarism batch step requires both `left` and `right`".into())
        })?;
        PlagiarismScanMode::BatchDirectories {
            left: resolve_rel_path(Path::new(left_raw), base_dir),
            right: resolve_rel_path(Path::new(right_raw), base_dir),
        }
    };

    let format = parse_plagiarism_format(step.format.as_deref().unwrap_or("html"))?;
    let theme = parse_theme(step.theme.as_deref().unwrap_or("precision-light"))?;
    let locale = parse_locale(step.locale.as_deref().unwrap_or("en"))?;
    let output = step.output.as_ref().map(|p| resolve_rel_path(p, base_dir));

    let req = PlagiarismRequest {
        mode,
        threshold: step.threshold,
        canonicalize_identifiers: step.canonicalize_identifiers,
        enable_ast: step.enable_ast,
        format,
        output: output.clone(),
        theme,
        locale,
    };

    let mut sink = Vec::new();
    let out = execute_plagiarism(&req, &mut sink, stderr)?;
    let match_count = out.report.matches.len();
    let dest = output
        .as_ref()
        .map(|p| format!(", wrote {}", p.display()))
        .unwrap_or_default();
    Ok((
        out.has_matches,
        format!("{match_count} suspicious match(es){dest}"),
    ))
}

fn run_sync_step(
    step: &ScriptStep,
    base_dir: Option<&Path>,
    dry_run_override: bool,
) -> CliResult<(bool, String)> {
    let left_raw = require_uri_field(step.left.as_deref(), "left", "sync", base_dir)?;
    let right_raw = require_uri_field(step.right.as_deref(), "right", "sync", base_dir)?;
    let left_uri = parse_uri(&left_raw)?;
    let right_uri = parse_uri(&right_raw)?;

    let direction = parse_sync_direction(
        step.direction
            .as_deref()
            .unwrap_or("update_left_to_right"),
    )?;
    let compare_mode = parse_compare_mode(step.mode.as_deref().unwrap_or("blake3"))?;
    let effective_dry_run = dry_run_override || step.dry_run;

    let router = VfsRouter::new();
    let scan_opts = ScanOptions::default().with_mode(compare_mode);
    let cancel = Arc::new(AtomicBool::new(false));
    let compare =
        compare_folders_with_router(&left_uri, &right_uri, &router, &scan_opts, |_| {}, &cancel)?;

    let sync_opts = SyncOptions {
        direction,
        delete_orphans: matches!(
            direction,
            SyncDirection::MirrorLeftToRight | SyncDirection::MirrorRightToLeft
        ),
        use_trash: step.use_trash,
        require_dry_run_preview: true,
        preserve_timestamps: step.preserve_timestamps,
    };

    let mut plan = plan_sync(&compare.root, &sync_opts);
    let planned_actions = plan.actions.len();
    let has_diff = planned_actions > 0 || compare.counts.total_differences() > 0;

    if effective_dry_run {
        return Ok((
            has_diff,
            format!(
                "[DRY-RUN] {} (trash={})",
                plan.format_preview(),
                if step.use_trash { "recycle-bin" } else { "permanent" }
            ),
        ));
    }

    plan.confirm_preview();
    let report = execute_sync(&plan, &router, &router, &sync_opts, |_| {}, &cancel)?;
    if report.failed > 0 {
        return Err(CliError::Script(format!(
            "sync completed with {} failed action(s) (copied={}, updated={}, deleted={})",
            report.failed, report.copied, report.updated, report.deleted
        )));
    }

    Ok((
        has_diff,
        format!(
            "synced: copied={} updated={} dirs={} deleted={} ({}) skipped_conflicts={}",
            report.copied,
            report.updated,
            report.created_dirs,
            report.deleted,
            if report.used_recycle_bin {
                "recycle-bin"
            } else {
                "permanent"
            },
            report.conflicts_skipped
        ),
    ))
}

fn require_uri_field(
    raw: Option<&str>,
    field: &str,
    step_kind: &str,
    base_dir: Option<&Path>,
) -> CliResult<String> {
    let val = raw
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            CliError::Script(format!(
                "{step_kind} step is missing required `{field}` field"
            ))
        })?;
    if val.contains("://") {
        return Ok(val.to_string());
    }
    let path = resolve_rel_path(Path::new(val), base_dir);
    Ok(VfsUri::from_local_path(path).to_string())
}

fn resolve_rel_path(path: &Path, base_dir: Option<&Path>) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else if let Some(base) = base_dir {
        base.join(path)
    } else {
        path.to_path_buf()
    }
}

fn resolve_snippet_or_code(raw: &str, base_dir: Option<&Path>) -> String {
    let p = Path::new(raw);
    if p.exists() {
        return raw.to_string();
    }
    if let Some(base) = base_dir {
        let joined = base.join(p);
        if joined.exists() {
            return joined.to_string_lossy().into_owned();
        }
    }
    raw.to_string()
}

fn parse_report_mode(raw: &str) -> CliResult<ReportModeArg> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "auto" => Ok(ReportModeArg::Auto),
        "text" => Ok(ReportModeArg::Text),
        "folder" => Ok(ReportModeArg::Folder),
        "table" => Ok(ReportModeArg::Table),
        "structured" => Ok(ReportModeArg::Structured),
        "apk" => Ok(ReportModeArg::Apk),
        "sqlite" => Ok(ReportModeArg::Sqlite),
        "binary" => Ok(ReportModeArg::Binary),
        "doc" | "docs" => Ok(ReportModeArg::Doc),
        "audio" => Ok(ReportModeArg::Audio),
        other => Err(CliError::Script(format!("unknown report mode '{other}'"))),
    }
}

fn parse_report_format(raw: &str) -> CliResult<ReportFormatArg> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "html" => Ok(ReportFormatArg::Html),
        "md" | "markdown" => Ok(ReportFormatArg::Md),
        "json" => Ok(ReportFormatArg::Json),
        "patch" | "diff" | "unified" => Ok(ReportFormatArg::Patch),
        "sql" | "migration" => Ok(ReportFormatArg::Sql),
        other => Err(CliError::Script(format!("unknown report format '{other}'"))),
    }
}

fn parse_plagiarism_format(raw: &str) -> CliResult<PlagiarismFormatArg> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "html" => Ok(PlagiarismFormatArg::Html),
        "md" | "markdown" => Ok(PlagiarismFormatArg::Md),
        "json" => Ok(PlagiarismFormatArg::Json),
        "csv" => Ok(PlagiarismFormatArg::Csv),
        other => Err(CliError::Script(format!(
            "unknown plagiarism format '{other}'"
        ))),
    }
}

fn parse_theme(raw: &str) -> CliResult<ThemeId> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "precision-dark" | "precision_dark" => Ok(ThemeId::PrecisionDark),
        "precision-light" | "precision_light" => Ok(ThemeId::PrecisionLight),
        "warm-paper" | "warm_paper" => Ok(ThemeId::WarmPaper),
        "warm-charcoal" | "warm_charcoal" => Ok(ThemeId::WarmCharcoal),
        other => Err(CliError::Script(format!("unknown theme '{other}'"))),
    }
}

fn parse_locale(raw: &str) -> CliResult<Locale> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "en" | "en-us" | "en_us" => Ok(Locale::EnUs),
        "zh" | "zh-cn" | "zh_cn" | "cn" => Ok(Locale::ZhCn),
        other => Err(CliError::Script(format!("unknown locale '{other}'"))),
    }
}

fn parse_algo(raw: &str) -> CliResult<DiffAlgorithmKind> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "histogram" => Ok(DiffAlgorithmKind::Histogram),
        "patience" => Ok(DiffAlgorithmKind::Patience),
        "myers" => Ok(DiffAlgorithmKind::Myers),
        other => Err(CliError::Script(format!("unknown diff algorithm '{other}'"))),
    }
}

fn parse_compare_mode(raw: &str) -> CliResult<ComparisonMode> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "time" | "timestamp" | "timestamp_size" => Ok(ComparisonMode::TimestampSize),
        "blake3" | "binary" | "binary_blake3" => Ok(ComparisonMode::BinaryBlake3),
        "rules" | "text" | "rules_based_text" => Ok(ComparisonMode::RulesBasedText),
        other => Err(CliError::Script(format!(
            "unknown folder comparison mode '{other}'"
        ))),
    }
}

fn parse_sync_direction(raw: &str) -> CliResult<SyncDirection> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "update_left_to_right" | "update-left-to-right" | "left_to_right" => {
            Ok(SyncDirection::UpdateLeftToRight)
        }
        "update_right_to_left" | "update-right-to-left" | "right_to_left" => {
            Ok(SyncDirection::UpdateRightToLeft)
        }
        "mirror_left_to_right" | "mirror-left-to-right" => Ok(SyncDirection::MirrorLeftToRight),
        "mirror_right_to_left" | "mirror-right-to-left" => Ok(SyncDirection::MirrorRightToLeft),
        "two_way" | "two-way" => Ok(SyncDirection::TwoWay),
        other => Err(CliError::Script(format!(
            "unknown sync direction '{other}'"
        ))),
    }
}
