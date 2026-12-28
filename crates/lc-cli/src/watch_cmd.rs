//! Real-time headless directory watch mode (`lovelycompare watch <left-dir> <right-dir>`),
//! powered by `lc_vfs::watch` with configurable debouncing and live HTML report export.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::sync::mpsc::RecvTimeoutError;
use std::time::Duration;

use lc_core::{
    ReportDocument, ReportSection, ReportSummary, SessionKind, ThemeId, VfsUri,
    export_html_report_with_theme,
};
use lc_vfs::{
    FolderCompareResult, ScanOptions, VfsRouter, WatchConfig, compare_folders_with_router,
    start_folder_watch,
};

use crate::args::WatchRequest;
use crate::error::{CliError, CliResult, EXIT_OK};

/// Summary returned when `lovelycompare watch` finishes cleanly (e.g. after `--max-events`).
#[derive(Debug, Clone)]
pub struct WatchRunOutput {
    pub events_processed: usize,
    pub last_differences: usize,
    pub exported_html: Option<PathBuf>,
    pub exit_code: i32,
}

/// Execute headless real-time directory watch mode.
pub fn execute_watch(
    req: &WatchRequest,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> CliResult<WatchRunOutput> {
    validate_watch_dir(&req.left_dir, "left")?;
    validate_watch_dir(&req.right_dir, "right")?;

    let scan_options = ScanOptions::default().with_mode(req.mode);
    let left_uri = VfsUri::from_local_path(&req.left_dir);
    let right_uri = VfsUri::from_local_path(&req.right_dir);

    // Emit an initial baseline snapshot before watching for incremental changes.
    let router = VfsRouter::new();
    let cancel = Arc::new(AtomicBool::new(false));
    let baseline =
        compare_folders_with_router(&left_uri, &right_uri, &router, &scan_options, |_| {}, &cancel)?;
    let mut last_differences = baseline.counts.total_differences();

    let _ = writeln!(
        stdout,
        "[watch] baseline: files={} same={} diffs={} (L-only={} R-only={} L-new={} R-new={} diff={}) elapsed={}ms",
        baseline.counts.total_files,
        baseline.counts.same,
        last_differences,
        baseline.counts.left_only,
        baseline.counts.right_only,
        baseline.counts.left_newer,
        baseline.counts.right_newer,
        baseline.counts.different,
        baseline.elapsed_ms,
    );
    let _ = stdout.flush();

    if let Some(ref html_path) = req.export_html {
        write_watch_html_report(&baseline, html_path, req.theme)?;
    }

    if req.max_events == Some(0) {
        return Ok(WatchRunOutput {
            events_processed: 0,
            last_differences,
            exported_html: req.export_html.clone(),
            exit_code: EXIT_OK,
        });
    }

    let config = WatchConfig {
        debounce: Duration::from_millis(req.debounce_ms.max(20)),
        scan_options,
        recursive: req.recursive,
    };

    let handle = start_folder_watch(req.left_dir.clone(), req.right_dir.clone(), config)?;
    let _ = writeln!(
        stderr,
        "Watching '{}' <-> '{}' (debounce={}ms, mode={:?})...",
        req.left_dir.display(),
        req.right_dir.display(),
        req.debounce_ms,
        req.mode
    );
    let _ = stderr.flush();

    let mut events_processed = 0usize;
    loop {
        if let Some(max) = req.max_events
            && events_processed >= max
        {
            break;
        }

        match handle.receiver().recv_timeout(Duration::from_millis(200)) {
            Ok(event) => {
                events_processed += 1;
                let counts = &event.diff_tree.counts;
                last_differences = counts.total_differences();
                let ts = event.timestamp.format("%H:%M:%S%.3fZ");

                let _ = writeln!(
                    stdout,
                    "[watch #{events_processed} {ts}] changed={} files={} same={} diffs={} (L-only={} R-only={} L-new={} R-new={} diff={})",
                    event.changed_paths.len(),
                    counts.total_files,
                    counts.same,
                    last_differences,
                    counts.left_only,
                    counts.right_only,
                    counts.left_newer,
                    counts.right_newer,
                    counts.different,
                );
                let _ = stdout.flush();

                if let Some(ref html_path) = req.export_html {
                    write_watch_html_report(&event.diff_tree, html_path, req.theme)?;
                }
            }
            Err(RecvTimeoutError::Timeout) => {
                if !handle.is_running() {
                    break;
                }
            }
            Err(RecvTimeoutError::Disconnected) => break,
        }
    }

    handle.stop();
    drop(handle);

    Ok(WatchRunOutput {
        events_processed,
        last_differences,
        exported_html: req.export_html.clone(),
        exit_code: EXIT_OK,
    })
}

fn validate_watch_dir(path: &Path, side: &str) -> CliResult<()> {
    if !path.exists() {
        return Err(CliError::Usage(format!(
            "watch {side} directory does not exist: '{}'",
            path.display()
        )));
    }
    if !path.is_dir() {
        return Err(CliError::Usage(format!(
            "watch {side} path must be a directory: '{}'",
            path.display()
        )));
    }
    Ok(())
}

fn write_watch_html_report(
    res: &FolderCompareResult,
    output_path: &Path,
    theme: ThemeId,
) -> CliResult<()> {
    let left_label = res.left_root.display_short();
    let right_label = res.right_root.display_short();
    let title = format!("Live Watch Snapshot: {left_label} vs {right_label}");

    let mut doc = ReportDocument::new(title, SessionKind::FolderCompare, &left_label, &right_label);
    doc.summary = ReportSummary {
        total_items: res.counts.total_files,
        equal: res.counts.same,
        added: res.counts.right_only,
        removed: res.counts.left_only,
        modified: res.counts.different + res.counts.left_newer + res.counts.right_newer,
        moved: 0,
        conflicts: res.counts.errors,
    };
    doc.sections.push(ReportSection::FolderEntries {
        entries: res.to_report_entries(),
    });

    let html = export_html_report_with_theme(&doc, theme.palette());
    if let Some(parent) = output_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|source| CliError::Io {
            path: parent.to_path_buf(),
            source,
        })?;
    }
    fs::write(output_path, html.as_bytes()).map_err(|source| CliError::Io {
        path: output_path.to_path_buf(),
        source,
    })?;
    Ok(())
}
