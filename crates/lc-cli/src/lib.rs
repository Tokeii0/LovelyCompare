//! CLI argument parsing, Beyond Compare / `git difftool` / `git mergetool` compatibility,
//! headless comparison report export, headless 3-way merge, and `git-setup`.
//!
//! `lc-app/src/main.rs` invokes [`run_cli`] before initializing GPUI:
//! - [`CliOutcome::Exit(code)`] exits immediately with the process exit code (for headless
//!   `report`, `headless-merge`, `git-setup`, `--help`, `--version`, or CLI errors).
//! - [`CliOutcome::LaunchGui(request)`] starts the desktop window with the parsed initial session.

pub mod args;
pub mod error;
pub mod git_setup;
pub mod merge_cmd;
pub mod plagiarism_cmd;
pub mod report_cmd;
pub mod script_cmd;
pub mod watch_cmd;

use std::ffi::OsString;
use std::io::{self, Write};

pub use args::{
    CliCommand, CliInvocation, CliParseResult, CompareModeArg, DiffAlgoArg, GitSetupRequest,
    HeadlessMergeRequest, LaunchRequest, LocaleArg, PlagiarismFormatArg, PlagiarismRequest,
    PlagiarismScanMode, ReportFormatArg, ReportModeArg, ReportRequest, ScriptRequest, ThemeArg,
    WatchCompareModeArg, WatchRequest, infer_session_kind, normalize_legacy_args, parse_cli_args,
};
pub use error::{CliError, CliResult, EXIT_DIFFERENCES, EXIT_ERROR, EXIT_OK};
pub use git_setup::{GitConfigEntry, GitSetupPlan, execute_git_setup};
pub use lc_core::{ReportDocument, SessionKind, VfsUri};
pub use merge_cmd::{HeadlessMergeOutput, execute_headless_merge};
pub use plagiarism_cmd::{PlagiarismRunOutput, execute_plagiarism, run_plagiarism};
pub use report_cmd::{ReportRunOutput, execute_report, generate_report};
pub use script_cmd::{
    ScriptDocument, ScriptRunOutput, ScriptStep, ScriptStepKind, ScriptStepResult, execute_script,
};
pub use watch_cmd::{WatchRunOutput, execute_watch};

/// Crate identifier marker for workspace smoke checks.
pub const CRATE_NAME: &str = "lc-cli";

/// Top-level dispatch outcome returned by [`run_cli`] and [`run_cli_with_io`].
#[derive(Debug, Clone, PartialEq)]
#[allow(clippy::large_enum_variant)]
pub enum CliOutcome {
    /// Headless command, `--help`/`--version`, or error completed with this exit code.
    Exit(i32),
    /// Launch the GPUI desktop UI with the resolved [`LaunchRequest`].
    LaunchGui(LaunchRequest),
}

/// Parse CLI arguments and execute headless commands using standard stdout/stderr,
/// or return [`CliOutcome::LaunchGui`] for interactive desktop sessions.
pub fn run_cli(args: impl IntoIterator<Item = OsString>) -> CliOutcome {
    let mut stdout = io::stdout().lock();
    let mut stderr = io::stderr().lock();
    run_cli_with_io(args, &mut stdout, &mut stderr)
}

/// Testable variant of [`run_cli`] accepting arbitrary output streams for stdout and stderr.
pub fn run_cli_with_io(
    args: impl IntoIterator<Item = OsString>,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> CliOutcome {
    let parsed = match parse_cli_args(args) {
        Ok(CliParseResult::DisplayHelpOrVersion(text)) => {
            let _ = write!(stdout, "{text}");
            let _ = stdout.flush();
            return CliOutcome::Exit(EXIT_OK);
        }
        Ok(CliParseResult::Invocation(inv)) => inv,
        Err(err) => {
            let _ = writeln!(stderr, "error: {err}");
            return CliOutcome::Exit(EXIT_ERROR);
        }
    };

    match parsed.command {
        CliCommand::LaunchGui(req) => CliOutcome::LaunchGui(req),
        CliCommand::Report(req) => match execute_report(&req, stdout, stderr) {
            Ok(out) => CliOutcome::Exit(out.exit_code),
            Err(err) => {
                let _ = writeln!(stderr, "error: {err}");
                CliOutcome::Exit(EXIT_ERROR)
            }
        },
        CliCommand::Plagiarism(req) => match execute_plagiarism(&req, stdout, stderr) {
            Ok(out) => CliOutcome::Exit(out.exit_code),
            Err(err) => {
                let _ = writeln!(stderr, "error: {err}");
                CliOutcome::Exit(EXIT_ERROR)
            }
        },
        CliCommand::Watch(req) => match execute_watch(&req, stdout, stderr) {
            Ok(out) => CliOutcome::Exit(out.exit_code),
            Err(err) => {
                let _ = writeln!(stderr, "error: {err}");
                CliOutcome::Exit(EXIT_ERROR)
            }
        },
        CliCommand::Script(req) => match execute_script(&req, stdout, stderr) {
            Ok(out) => CliOutcome::Exit(out.exit_code),
            Err(err) => {
                let _ = writeln!(stderr, "error: {err}");
                CliOutcome::Exit(EXIT_ERROR)
            }
        },
        CliCommand::GitSetup(req) => match execute_git_setup(&req, stdout) {
            Ok((_plan, code)) => CliOutcome::Exit(code),
            Err(err) => {
                let _ = writeln!(stderr, "error: {err}");
                CliOutcome::Exit(EXIT_ERROR)
            }
        },
        CliCommand::HeadlessMerge(req) => match execute_headless_merge(&req, stdout, stderr) {
            Ok(out) => CliOutcome::Exit(out.exit_code),
            Err(err) => {
                let _ = writeln!(stderr, "error: {err}");
                CliOutcome::Exit(EXIT_ERROR)
            }
        },
    }
}
