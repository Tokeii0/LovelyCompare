//! `git-setup` generator and applier for registering LovelyCompare as `git difftool`
//! and `git mergetool` (with `trustExitCode = true`).

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::args::GitSetupRequest;
use crate::error::{CliError, CliResult, EXIT_OK};

/// A single `git config` key/value entry managed by `git-setup`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitConfigEntry {
    pub key: &'static str,
    pub value: String,
}

/// Complete plan of `git config` entries and copy-pasteable shell commands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitSetupPlan {
    pub global: bool,
    pub exe_path: String,
    pub entries: Vec<GitConfigEntry>,
}

impl GitSetupPlan {
    /// Build the exact `git config` entries for LovelyCompare.
    #[must_use]
    pub fn build(global: bool, exe_path: Option<&Path>) -> Self {
        let resolved_exe = resolve_exe_path(exe_path);
        let normalized_exe = normalize_git_shell_path(&resolved_exe);

        let difftool_cmd = format!("\"{normalized_exe}\" \"$LOCAL\" \"$REMOTE\"");
        let mergetool_cmd =
            format!("\"{normalized_exe}\" merge \"$LOCAL\" \"$REMOTE\" \"$BASE\" \"$MERGED\"");

        let entries = vec![
            GitConfigEntry {
                key: "diff.tool",
                value: "lovelycompare".into(),
            },
            GitConfigEntry {
                key: "difftool.prompt",
                value: "false".into(),
            },
            GitConfigEntry {
                key: "difftool.lovelycompare.cmd",
                value: difftool_cmd,
            },
            GitConfigEntry {
                key: "merge.tool",
                value: "lovelycompare".into(),
            },
            GitConfigEntry {
                key: "mergetool.prompt",
                value: "false".into(),
            },
            GitConfigEntry {
                key: "mergetool.keepBackup",
                value: "false".into(),
            },
            GitConfigEntry {
                key: "mergetool.lovelycompare.cmd",
                value: mergetool_cmd,
            },
            GitConfigEntry {
                key: "mergetool.lovelycompare.trustExitCode",
                value: "true".into(),
            },
        ];

        Self {
            global,
            exe_path: normalized_exe,
            entries,
        }
    }

    /// Format the plan as copy-pasteable `git config` shell lines.
    #[must_use]
    pub fn format_commands(&self) -> Vec<String> {
        let scope_flag = if self.global { "--global" } else { "--local" };
        self.entries
            .iter()
            .map(|e| format!("git config {scope_flag} {} {}", e.key, shell_quote(&e.value)))
            .collect()
    }
}

/// Execute `git-setup`, printing exact `git config` commands and optionally applying them via `git`.
pub fn execute_git_setup(
    req: &GitSetupRequest,
    stdout: &mut dyn Write,
) -> CliResult<(GitSetupPlan, i32)> {
    let plan = GitSetupPlan::build(req.global, req.exe.as_deref());
    let commands = plan.format_commands();

    if req.apply {
        apply_git_config(&plan, req.repo.as_deref())?;
        let scope = if req.global {
            "global (~/.gitconfig)"
        } else {
            "local repository"
        };
        writeln!(
            stdout,
            "Applied LovelyCompare git difftool/mergetool configuration ({scope}):"
        )
        .map_err(CliError::OutputIo)?;
    } else {
        writeln!(
            stdout,
            "# Run these commands (or re-run with --apply) to configure LovelyCompare with Git:"
        )
        .map_err(CliError::OutputIo)?;
    }

    for cmd in &commands {
        writeln!(stdout, "{cmd}").map_err(CliError::OutputIo)?;
    }

    Ok((plan, EXIT_OK))
}

fn apply_git_config(plan: &GitSetupPlan, repo_dir: Option<&Path>) -> CliResult<()> {
    let scope_flag = if plan.global { "--global" } else { "--local" };

    for entry in &plan.entries {
        let mut cmd = Command::new("git");
        if let Some(dir) = repo_dir
            && !plan.global
        {
            cmd.current_dir(dir);
        }
        cmd.arg("config")
            .arg(scope_flag)
            .arg(entry.key)
            .arg(&entry.value);

        let output = cmd.output().map_err(|err| CliError::GitCommandFailed {
            command: format!("git config {scope_flag} {}", entry.key),
            detail: err.to_string(),
        })?;

        if !output.status.success() {
            let stderr_text = String::from_utf8_lossy(&output.stderr).trim().to_string();
            let detail = if stderr_text.is_empty() {
                format!("exit status {}", output.status)
            } else {
                stderr_text
            };
            return Err(CliError::GitCommandFailed {
                command: format!("git config {scope_flag} {}", entry.key),
                detail,
            });
        }
    }

    Ok(())
}

fn resolve_exe_path(override_exe: Option<&Path>) -> PathBuf {
    if let Some(path) = override_exe {
        return path.to_path_buf();
    }
    std::env::current_exe().unwrap_or_else(|_| PathBuf::from("lovelycompare"))
}

/// Convert Windows backslashes to forward slashes so Git's POSIX shell (`sh -c`) executes
/// `difftool.*.cmd` and `mergetool.*.cmd` reliably without consuming backslash escapes.
fn normalize_git_shell_path(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let stripped = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
    stripped.replace('\\', "/")
}

fn shell_quote(value: &str) -> String {
    if !value.contains(' ') && !value.contains('"') && !value.contains('$') {
        return value.to_string();
    }
    let escaped = value.replace('\'', "'\\''");
    format!("'{escaped}'")
}
