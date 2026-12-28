//! Headless comparison report generator supporting Text, Folder, Table (CSV/TSV/Excel/ODS/
//! Parquet/NDJSON/SQL), Structured, APK, SQLite, Binary, Document, and Audio diffs exported as
//! HTML, Markdown, JSON, SQL Migration Patch, or Unified Patch.

use std::fs;
use std::io::Write;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use lc_apk::{SignatureDiffStatus, compare_apk_files, export_apk_html, export_apk_json, export_apk_markdown};
use lc_binary::{
    compare_binary_files, export_binary_html, export_binary_json, export_binary_markdown,
};
use lc_core::{
    ComparisonMode, DiffAlgorithmKind, DiffKind, ItemStatus, Locale, ReportDiffLine,
    ReportDocument, ReportSection, ReportSummary, ReportTextHunk, SessionKind, ThemeId, VfsUri,
    export_html_report_with_theme, export_json_report, export_markdown_report,
    export_unified_patch,
};
use lc_data::{
    CellDiffStatus, StructuredDiffOptions, TableCompareOptions, TableWorkbook,
    compare_parquet_schemas_files, compare_structured_files, compare_tables, is_parquet_extension,
};
use lc_diff::{DiffOptions, decode_bytes, diff_text};
use lc_docs::{compare_document_files, export_doc_html, export_doc_json, export_doc_markdown};
use lc_media::{compare_audio_files, export_audio_html, export_audio_json, export_audio_markdown};
use lc_sqlite::{
    CompareOptions as SqliteCompareOptions, compare_sqlite_files, export_sql_migration_patch,
    export_sqlite_html, export_sqlite_json, export_sqlite_markdown,
};
use lc_vfs::{ScanOptions, VfsProvider, VfsRouter, compare_folders_with_router};

use crate::args::{ReportFormatArg, ReportModeArg, ReportRequest, infer_session_kind, parse_uri};
use crate::error::{CliError, CliResult, EXIT_DIFFERENCES, EXIT_OK};

/// Output of running a headless report comparison.
#[derive(Debug, Clone)]
pub struct ReportRunOutput {
    pub document: ReportDocument,
    pub rendered: String,
    pub has_differences: bool,
    pub exit_code: i32,
}

/// Execute a headless `report` request, writing the rendered report to `--output` or `stdout`.
pub fn execute_report(
    req: &ReportRequest,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> CliResult<ReportRunOutput> {
    let run = generate_report(req)?;

    if let Some(ref output_path) = req.output {
        if let Some(parent) = output_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|source| CliError::Io {
                path: parent.to_path_buf(),
                source,
            })?;
        }
        fs::write(output_path, run.rendered.as_bytes()).map_err(|source| CliError::Io {
            path: output_path.clone(),
            source,
        })?;
        let status = if run.has_differences {
            "differences found"
        } else {
            "identical"
        };
        let _ = writeln!(
            stderr,
            "Wrote {:?} report to {} ({status}).",
            req.format,
            output_path.display()
        );
    } else {
        stdout
            .write_all(run.rendered.as_bytes())
            .map_err(CliError::OutputIo)?;
        stdout.flush().map_err(CliError::OutputIo)?;
    }

    Ok(run)
}

/// Perform the underlying comparison and render the formatted report without side effects.
pub fn generate_report(req: &ReportRequest) -> CliResult<ReportRunOutput> {
    let left_uri = parse_uri(&req.left)?;
    let right_uri = parse_uri(&req.right)?;

    let effective_mode = resolve_report_mode(req.mode, req.format, &left_uri, &right_uri);

    let (document, has_differences) = match effective_mode {
        ResolvedReportMode::Apk => {
            return build_apk_report(
                &left_uri,
                &right_uri,
                req.format,
                req.theme,
                req.locale,
                req.title.as_deref(),
            );
        }
        ResolvedReportMode::Sqlite => {
            return build_sqlite_report(
                &left_uri,
                &right_uri,
                req.format,
                req.theme,
                req.locale,
                req.title.as_deref(),
            );
        }
        ResolvedReportMode::Binary => {
            return build_binary_report(
                &left_uri,
                &right_uri,
                req.format,
                req.theme,
                req.locale,
                req.title.as_deref(),
            );
        }
        ResolvedReportMode::Doc => {
            return build_doc_report(
                &left_uri,
                &right_uri,
                req.format,
                req.theme,
                req.locale,
                req.title.as_deref(),
            );
        }
        ResolvedReportMode::Audio => {
            return build_audio_report(
                &left_uri,
                &right_uri,
                req.format,
                req.theme,
                req.locale,
                req.title.as_deref(),
            );
        }
        ResolvedReportMode::Text => build_text_report(
            &left_uri,
            &right_uri,
            req.algo,
            req.context_lines,
            req.title.as_deref(),
        )?,
        ResolvedReportMode::Folder => build_folder_report(
            &left_uri,
            &right_uri,
            req.format == ReportFormatArg::Patch,
            req.algo,
            req.context_lines,
            req.title.as_deref(),
        )?,
        ResolvedReportMode::Table => build_table_report(
            &left_uri,
            &right_uri,
            &req.key_columns,
            req.title.as_deref(),
        )?,
        ResolvedReportMode::Structured => {
            build_structured_report(&left_uri, &right_uri, req.title.as_deref())?
        }
    };

    let rendered = match req.format {
        ReportFormatArg::Html => export_html_report_with_theme(&document, req.theme.palette()),
        ReportFormatArg::Md => export_markdown_report(&document),
        ReportFormatArg::Json => export_json_report(&document)?,
        ReportFormatArg::Patch => export_unified_patch(&document),
        ReportFormatArg::Sql => {
            return Err(CliError::Usage(
                "--format sql is only supported for SQLite database comparisons (--mode sqlite or .db/.sqlite/.sqlite3/.db3 files)".into(),
            ));
        }
    };

    let exit_code = if has_differences {
        EXIT_DIFFERENCES
    } else {
        EXIT_OK
    };

    Ok(ReportRunOutput {
        document,
        rendered,
        has_differences,
        exit_code,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ResolvedReportMode {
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

fn resolve_report_mode(
    requested: ReportModeArg,
    format: ReportFormatArg,
    left: &VfsUri,
    right: &VfsUri,
) -> ResolvedReportMode {
    match requested {
        ReportModeArg::Text => ResolvedReportMode::Text,
        ReportModeArg::Folder => ResolvedReportMode::Folder,
        ReportModeArg::Table => ResolvedReportMode::Table,
        ReportModeArg::Structured => ResolvedReportMode::Structured,
        ReportModeArg::Apk => ResolvedReportMode::Apk,
        ReportModeArg::Sqlite => ResolvedReportMode::Sqlite,
        ReportModeArg::Binary => ResolvedReportMode::Binary,
        ReportModeArg::Doc => ResolvedReportMode::Doc,
        ReportModeArg::Audio => ResolvedReportMode::Audio,
        ReportModeArg::Auto => {
            let both_apk = left.extension().as_deref().is_some_and(SessionKind::is_apk_extension)
                && right
                    .extension()
                    .as_deref()
                    .is_some_and(SessionKind::is_apk_extension);
            if both_apk {
                return ResolvedReportMode::Apk;
            }
            let inferred = infer_session_kind(left, right);
            match inferred {
                SessionKind::FolderCompare | SessionKind::FolderSync => {
                    return ResolvedReportMode::Folder;
                }
                SessionKind::ApkCompare => return ResolvedReportMode::Apk,
                SessionKind::SqliteCompare => return ResolvedReportMode::Sqlite,
                SessionKind::BinaryCompare => return ResolvedReportMode::Binary,
                SessionKind::DocCompare => return ResolvedReportMode::Doc,
                SessionKind::AudioCompare => return ResolvedReportMode::Audio,
                _ => {}
            }
            if format == ReportFormatArg::Sql {
                return ResolvedReportMode::Sqlite;
            }
            // Unified patch format emits TextDiff hunks; default file-to-file patches to Text mode.
            if format == ReportFormatArg::Patch {
                return ResolvedReportMode::Text;
            }
            match inferred {
                SessionKind::TableCompare => ResolvedReportMode::Table,
                SessionKind::StructuredCompare => ResolvedReportMode::Structured,
                _ => ResolvedReportMode::Text,
            }
        }
    }
}

fn build_apk_report(
    left_uri: &VfsUri,
    right_uri: &VfsUri,
    format: ReportFormatArg,
    theme: ThemeId,
    locale: Locale,
    custom_title: Option<&str>,
) -> CliResult<ReportRunOutput> {
    if matches!(format, ReportFormatArg::Patch | ReportFormatArg::Sql) {
        return Err(CliError::Usage(
            "APK forensic reports support --format html, md, or json (unified patch / SQL patch is not supported for binary APK packages)".into(),
        ));
    }

    let left_path = require_local_path(left_uri, "APK forensic report")?;
    let right_path = require_local_path(right_uri, "APK forensic report")?;
    let apk_report = compare_apk_files(left_path, right_path)?;

    let has_differences = apk_report.forensic_verdict.repackaging_alert
        || apk_report.entry_summary.added > 0
        || apk_report.entry_summary.removed > 0
        || apk_report.entry_summary.modified > 0
        || apk_report.manifest_diff.package_changed
        || apk_report.manifest_diff.version_code_changed
        || apk_report.manifest_diff.version_name_changed
        || apk_report.manifest_diff.min_sdk_changed
        || apk_report.manifest_diff.target_sdk_changed
        || apk_report.manifest_diff.compile_sdk_changed
        || apk_report.manifest_diff.debuggable_changed
        || apk_report.manifest_diff.allow_backup_changed
        || apk_report.manifest_diff.uses_cleartext_changed
        || !apk_report.manifest_diff.added_permissions.is_empty()
        || !apk_report.manifest_diff.removed_permissions.is_empty()
        || !apk_report.manifest_diff.added_components.is_empty()
        || !apk_report.manifest_diff.removed_components.is_empty()
        || !apk_report.manifest_diff.modified_components.is_empty()
        || !apk_report.dex_diff.added_classes.is_empty()
        || !apk_report.dex_diff.removed_classes.is_empty()
        || !apk_report.dex_diff.modified_classes.is_empty()
        || !matches!(
            apk_report.signature_diff.status,
            SignatureDiffStatus::Identical | SignatureDiffStatus::Unsigned
        )
        || apk_report.left.sha256 != apk_report.right.sha256;

    let rendered = match format {
        ReportFormatArg::Html => export_apk_html(&apk_report, theme, locale),
        ReportFormatArg::Md => export_apk_markdown(&apk_report),
        ReportFormatArg::Json => export_apk_json(&apk_report)?,
        ReportFormatArg::Patch | ReportFormatArg::Sql => {
            return Err(CliError::Usage(
                "APK forensic reports support --format html, md, or json (unified patch / SQL patch is not supported for binary APK packages)".into(),
            ));
        }
    };

    let left_label = display_label(left_uri);
    let right_label = display_label(right_uri);
    let title = custom_title.map(str::to_string).unwrap_or_else(|| {
        format!(
            "APK Forensic Comparison: {} vs {}",
            left_uri.display_short(),
            right_uri.display_short()
        )
    });

    let mut document = ReportDocument::new(title, SessionKind::ApkCompare, &left_label, &right_label);
    document.summary = ReportSummary {
        total_items: apk_report.entry_summary.total,
        equal: apk_report.entry_summary.unchanged,
        added: apk_report.entry_summary.added,
        removed: apk_report.entry_summary.removed,
        modified: apk_report.entry_summary.modified,
        moved: 0,
        conflicts: usize::from(apk_report.forensic_verdict.repackaging_alert),
    };

    let exit_code = if has_differences {
        EXIT_DIFFERENCES
    } else {
        EXIT_OK
    };

    Ok(ReportRunOutput {
        document,
        rendered,
        has_differences,
        exit_code,
    })
}

fn build_sqlite_report(
    left_uri: &VfsUri,
    right_uri: &VfsUri,
    format: ReportFormatArg,
    theme: ThemeId,
    locale: Locale,
    custom_title: Option<&str>,
) -> CliResult<ReportRunOutput> {
    if format == ReportFormatArg::Patch {
        return Err(CliError::Usage(
            "SQLite forensic reports support --format html, md, json, or sql (use --format sql for SQL migration patches)".into(),
        ));
    }

    let left_path = require_local_path(left_uri, "SQLite forensic report")?;
    let right_path = require_local_path(right_uri, "SQLite forensic report")?;
    let report = compare_sqlite_files(left_path, right_path, &SqliteCompareOptions::default())?;
    let has_differences = !report.is_identical();

    let rendered = match format {
        ReportFormatArg::Html => export_sqlite_html(&report, theme, locale),
        ReportFormatArg::Md => export_sqlite_markdown(&report),
        ReportFormatArg::Json => export_sqlite_json(&report)?,
        ReportFormatArg::Sql => export_sql_migration_patch(&report),
        ReportFormatArg::Patch => {
            return Err(CliError::Usage(
                "SQLite forensic reports support --format html, md, json, or sql".into(),
            ));
        }
    };

    let left_label = display_label(left_uri);
    let right_label = display_label(right_uri);
    let title = custom_title.map(str::to_string).unwrap_or_else(|| {
        format!(
            "SQLite Forensic Comparison: {} vs {}",
            left_uri.display_short(),
            right_uri.display_short()
        )
    });

    let mut document =
        ReportDocument::new(title, SessionKind::SqliteCompare, &left_label, &right_label);
    let ds = &report.data_summary;
    document.summary = ReportSummary {
        total_items: ds.total_added_rows
            + ds.total_removed_rows
            + ds.total_modified_rows
            + ds.total_unchanged_rows,
        equal: ds.total_unchanged_rows,
        added: ds.total_added_rows,
        removed: ds.total_removed_rows,
        modified: ds.total_modified_rows,
        moved: 0,
        conflicts: usize::from(ds.any_truncated),
    };

    Ok(ReportRunOutput {
        document,
        rendered,
        has_differences,
        exit_code: if has_differences {
            EXIT_DIFFERENCES
        } else {
            EXIT_OK
        },
    })
}

fn build_binary_report(
    left_uri: &VfsUri,
    right_uri: &VfsUri,
    format: ReportFormatArg,
    theme: ThemeId,
    locale: Locale,
    custom_title: Option<&str>,
) -> CliResult<ReportRunOutput> {
    if matches!(format, ReportFormatArg::Patch | ReportFormatArg::Sql) {
        return Err(CliError::Usage(
            "Binary forensic reports support --format html, md, or json".into(),
        ));
    }

    let left_path = require_local_path(left_uri, "binary forensic report")?;
    let right_path = require_local_path(right_uri, "binary forensic report")?;
    let report = compare_binary_files(left_path, right_path)?;
    let has_differences = !report.verdict.identical_bytes;

    let rendered = match format {
        ReportFormatArg::Html => export_binary_html(&report, theme, locale),
        ReportFormatArg::Md => export_binary_markdown(&report),
        ReportFormatArg::Json => export_binary_json(&report)?,
        ReportFormatArg::Patch | ReportFormatArg::Sql => {
            return Err(CliError::Usage(
                "Binary forensic reports support --format html, md, or json".into(),
            ));
        }
    };

    let left_label = display_label(left_uri);
    let right_label = display_label(right_uri);
    let title = custom_title.map(str::to_string).unwrap_or_else(|| {
        format!(
            "Binary Forensic Comparison: {} vs {}",
            left_uri.display_short(),
            right_uri.display_short()
        )
    });

    let mut document =
        ReportDocument::new(title, SessionKind::BinaryCompare, &left_label, &right_label);
    if let Some(ref archive) = report.archive_diff {
        document.summary = ReportSummary {
            total_items: archive.added + archive.removed + archive.modified + archive.unchanged,
            equal: archive.unchanged,
            added: archive.added,
            removed: archive.removed,
            modified: archive.modified,
            moved: 0,
            conflicts: report.verdict.packing_alerts.len()
                + report.verdict.security_regressions.len(),
        };
    } else {
        let mut equal = 0usize;
        let mut added = 0usize;
        let mut removed = 0usize;
        let mut modified = 0usize;
        for sec in &report.section_diffs {
            match sec.status {
                DiffKind::Unchanged => equal += 1,
                DiffKind::Added => added += 1,
                DiffKind::Removed => removed += 1,
                DiffKind::Modified | DiffKind::Moved | DiffKind::Conflict => modified += 1,
            }
        }
        document.summary = ReportSummary {
            total_items: report.section_diffs.len(),
            equal,
            added,
            removed,
            modified,
            moved: 0,
            conflicts: report.verdict.packing_alerts.len()
                + report.verdict.security_regressions.len(),
        };
    }

    Ok(ReportRunOutput {
        document,
        rendered,
        has_differences,
        exit_code: if has_differences {
            EXIT_DIFFERENCES
        } else {
            EXIT_OK
        },
    })
}

fn build_doc_report(
    left_uri: &VfsUri,
    right_uri: &VfsUri,
    format: ReportFormatArg,
    theme: ThemeId,
    locale: Locale,
    custom_title: Option<&str>,
) -> CliResult<ReportRunOutput> {
    if matches!(format, ReportFormatArg::Patch | ReportFormatArg::Sql) {
        return Err(CliError::Usage(
            "Office/PDF document reports support --format html, md, or json".into(),
        ));
    }

    let left_path = require_local_path(left_uri, "document forensic report")?;
    let right_path = require_local_path(right_uri, "document forensic report")?;
    let report = compare_document_files(left_path, right_path)?;
    let has_differences = !report.identical_bytes
        || report.summary.modified_blocks > 0
        || report.summary.added_blocks > 0
        || report.summary.removed_blocks > 0
        || report.summary.metadata_changed_count > 0
        || report.summary.forensic_tamper_flags > 0;

    let rendered = match format {
        ReportFormatArg::Html => export_doc_html(&report, theme, locale),
        ReportFormatArg::Md => export_doc_markdown(&report),
        ReportFormatArg::Json => export_doc_json(&report)?,
        ReportFormatArg::Patch | ReportFormatArg::Sql => {
            return Err(CliError::Usage(
                "Office/PDF document reports support --format html, md, or json".into(),
            ));
        }
    };

    let left_label = display_label(left_uri);
    let right_label = display_label(right_uri);
    let title = custom_title.map(str::to_string).unwrap_or_else(|| {
        format!(
            "Document Forensic Comparison: {} vs {}",
            left_uri.display_short(),
            right_uri.display_short()
        )
    });

    let mut document =
        ReportDocument::new(title, SessionKind::DocCompare, &left_label, &right_label);
    document.summary = ReportSummary {
        total_items: report.summary.total_blocks,
        equal: report.summary.equal_blocks,
        added: report.summary.added_blocks,
        removed: report.summary.removed_blocks,
        modified: report.summary.modified_blocks,
        moved: 0,
        conflicts: report.summary.forensic_tamper_flags,
    };

    Ok(ReportRunOutput {
        document,
        rendered,
        has_differences,
        exit_code: if has_differences {
            EXIT_DIFFERENCES
        } else {
            EXIT_OK
        },
    })
}

fn build_audio_report(
    left_uri: &VfsUri,
    right_uri: &VfsUri,
    format: ReportFormatArg,
    theme: ThemeId,
    locale: Locale,
    custom_title: Option<&str>,
) -> CliResult<ReportRunOutput> {
    if matches!(format, ReportFormatArg::Patch | ReportFormatArg::Sql) {
        return Err(CliError::Usage(
            "Audio forensic reports support --format html, md, or json".into(),
        ));
    }

    let left_path = require_local_path(left_uri, "audio forensic report")?;
    let right_path = require_local_path(right_uri, "audio forensic report")?;
    let report = compare_audio_files(left_path, right_path)?;
    let tags_changed = report
        .tag_diffs
        .iter()
        .filter(|t| t.kind != DiffKind::Unchanged)
        .count();
    let has_differences =
        !report.identical_audio || !report.diff_segments.is_empty() || tags_changed > 0;

    let rendered = match format {
        ReportFormatArg::Html => export_audio_html(&report, theme, locale),
        ReportFormatArg::Md => export_audio_markdown(&report),
        ReportFormatArg::Json => export_audio_json(&report)?,
        ReportFormatArg::Patch | ReportFormatArg::Sql => {
            return Err(CliError::Usage(
                "Audio forensic reports support --format html, md, or json".into(),
            ));
        }
    };

    let left_label = display_label(left_uri);
    let right_label = display_label(right_uri);
    let title = custom_title.map(str::to_string).unwrap_or_else(|| {
        format!(
            "Audio Forensic Comparison: {} vs {}",
            left_uri.display_short(),
            right_uri.display_short()
        )
    });

    let mut document =
        ReportDocument::new(title, SessionKind::AudioCompare, &left_label, &right_label);
    document.summary = ReportSummary {
        total_items: report.diff_segments.len() + report.tag_diffs.len(),
        equal: report.tag_diffs.len().saturating_sub(tags_changed),
        added: 0,
        removed: 0,
        modified: report.diff_segments.len() + tags_changed,
        moved: 0,
        conflicts: 0,
    };

    Ok(ReportRunOutput {
        document,
        rendered,
        has_differences,
        exit_code: if has_differences {
            EXIT_DIFFERENCES
        } else {
            EXIT_OK
        },
    })
}

fn build_text_report(
    left_uri: &VfsUri,
    right_uri: &VfsUri,
    algo: DiffAlgorithmKind,
    context_lines: usize,
    custom_title: Option<&str>,
) -> CliResult<(ReportDocument, bool)> {
    let router = VfsRouter::new();
    let left_bytes = router.read_bytes(left_uri)?;
    let right_bytes = router.read_bytes(right_uri)?;

    let left_decoded = decode_bytes(&left_bytes, None);
    let right_decoded = decode_bytes(&right_bytes, None);

    let options = DiffOptions::default().with_algorithm(algo);
    let diff = diff_text(&left_decoded.text, &right_decoded.text, &options)?;
    let has_differences = !diff.is_identical();

    let left_label = display_label(left_uri);
    let right_label = display_label(right_uri);
    let title = custom_title
        .map(str::to_string)
        .unwrap_or_else(|| format!("Text Comparison: {} vs {}", left_uri.display_short(), right_uri.display_short()));

    let mut doc = ReportDocument::new(title, SessionKind::TextCompare, &left_label, &right_label);
    doc.summary = ReportSummary {
        total_items: diff.stats.total_rows,
        equal: diff.stats.equal_lines,
        added: diff.stats.added_lines,
        removed: diff.stats.removed_lines,
        modified: diff.stats.modified_lines,
        moved: diff.stats.moved_lines,
        conflicts: 0,
    };

    let hunks = diff.to_report_hunks(context_lines);
    doc.sections.push(ReportSection::TextDiff {
        left_path: patch_display_path(left_uri),
        right_path: patch_display_path(right_uri),
        hunks,
    });

    Ok((doc, has_differences))
}

fn build_folder_report(
    left_uri: &VfsUri,
    right_uri: &VfsUri,
    include_text_patches: bool,
    algo: DiffAlgorithmKind,
    context_lines: usize,
    custom_title: Option<&str>,
) -> CliResult<(ReportDocument, bool)> {
    let left_root = upgrade_archive_uri(left_uri);
    let right_root = upgrade_archive_uri(right_uri);

    let router = VfsRouter::new();
    // Validate both roots exist before scanning so missing directories fail cleanly with exit 2.
    let _ = router.stat(&left_root)?;
    let _ = router.stat(&right_root)?;

    let options = ScanOptions::default().with_mode(ComparisonMode::BinaryBlake3);
    let cancel = Arc::new(AtomicBool::new(false));
    let folder_res =
        compare_folders_with_router(&left_root, &right_root, &router, &options, |_| {}, &cancel)?;

    let has_differences = folder_res.counts.total_differences() > 0;

    let left_label = display_label(&left_root);
    let right_label = display_label(&right_root);
    let title = custom_title.map(str::to_string).unwrap_or_else(|| {
        format!(
            "Folder Comparison: {} vs {}",
            left_root.display_short(),
            right_root.display_short()
        )
    });

    let mut doc = ReportDocument::new(title, SessionKind::FolderCompare, &left_label, &right_label);
    doc.summary = ReportSummary {
        total_items: folder_res.counts.total_files,
        equal: folder_res.counts.same,
        added: folder_res.counts.right_only,
        removed: folder_res.counts.left_only,
        modified: folder_res.counts.different
            + folder_res.counts.left_newer
            + folder_res.counts.right_newer,
        moved: 0,
        conflicts: folder_res.counts.errors,
    };
    doc.sections.push(ReportSection::FolderEntries {
        entries: folder_res.to_report_entries(),
    });

    if include_text_patches {
        let diff_opts = DiffOptions::default().with_algorithm(algo);
        for row in &folder_res.rows {
            if row.is_dir || !row.status.is_difference() {
                continue;
            }
            match row.status {
                ItemStatus::Different
                | ItemStatus::BinaryDifferent
                | ItemStatus::LeftNewer
                | ItemStatus::RightNewer => {
                    if let (Some(l_uri), Some(r_uri)) = (&row.left_uri, &row.right_uri)
                        && let (Ok(lb), Ok(rb)) = (router.read_bytes(l_uri), router.read_bytes(r_uri))
                        && looks_like_text(&lb)
                        && looks_like_text(&rb)
                    {
                        let ld = decode_bytes(&lb, None);
                        let rd = decode_bytes(&rb, None);
                        if let Ok(d) = diff_text(&ld.text, &rd.text, &diff_opts) {
                            let hunks = d.to_report_hunks(context_lines);
                            if !hunks.is_empty() {
                                doc.sections.push(ReportSection::TextDiff {
                                    left_path: row.relative_path.clone(),
                                    right_path: row.relative_path.clone(),
                                    hunks,
                                });
                            }
                        }
                    }
                }
                ItemStatus::LeftOnly => {
                    if let Some(l_uri) = &row.left_uri
                        && let Ok(lb) = router.read_bytes(l_uri)
                        && looks_like_text(&lb)
                    {
                        let ld = decode_bytes(&lb, None);
                        let hunk = single_side_hunk(&ld.text, DiffKind::Removed);
                        if !hunk.lines.is_empty() {
                            doc.sections.push(ReportSection::TextDiff {
                                left_path: row.relative_path.clone(),
                                right_path: row.relative_path.clone(),
                                hunks: vec![hunk],
                            });
                        }
                    }
                }
                ItemStatus::RightOnly => {
                    if let Some(r_uri) = &row.right_uri
                        && let Ok(rb) = router.read_bytes(r_uri)
                        && looks_like_text(&rb)
                    {
                        let rd = decode_bytes(&rb, None);
                        let hunk = single_side_hunk(&rd.text, DiffKind::Added);
                        if !hunk.lines.is_empty() {
                            doc.sections.push(ReportSection::TextDiff {
                                left_path: row.relative_path.clone(),
                                right_path: row.relative_path.clone(),
                                hunks: vec![hunk],
                            });
                        }
                    }
                }
                _ => {}
            }
        }
    }

    Ok((doc, has_differences))
}

fn build_table_report(
    left_uri: &VfsUri,
    right_uri: &VfsUri,
    key_columns: &[String],
    custom_title: Option<&str>,
) -> CliResult<(ReportDocument, bool)> {
    let left_path = require_local_path(left_uri, "table report")?;
    let right_path = require_local_path(right_uri, "table report")?;

    let left_wb = TableWorkbook::from_file(left_path)?;
    let right_wb = TableWorkbook::from_file(right_path)?;

    let left_label = display_label(left_uri);
    let right_label = display_label(right_uri);
    let title = custom_title.map(str::to_string).unwrap_or_else(|| {
        format!(
            "Table Comparison: {} vs {}",
            left_uri.display_short(),
            right_uri.display_short()
        )
    });

    let mut doc = ReportDocument::new(title, SessionKind::TableCompare, &left_label, &right_label);
    let mut summary = ReportSummary::default();
    let mut has_differences = false;

    if is_parquet_extension(&left_path.to_string_lossy())
        && is_parquet_extension(&right_path.to_string_lossy())
        && let Ok(schema_diff) = compare_parquet_schemas_files(left_path, right_path)
        && !schema_diff.is_schema_identical
    {
        has_differences = true;
    }

    let sheet_count = left_wb.sheets.len().max(right_wb.sheets.len());
    let empty_sheet = lc_data::TableSheet::new("(empty)", Vec::new(), Vec::new());

    for idx in 0..sheet_count {
        let l_sheet = left_wb.sheets.get(idx).unwrap_or(&empty_sheet);
        let r_sheet = right_wb.sheets.get(idx).unwrap_or(&empty_sheet);

        let mut opts = TableCompareOptions::default();
        for key_spec in key_columns {
            if let Some(col_idx) = l_sheet
                .find_column_by_name(key_spec)
                .or_else(|| r_sheet.find_column_by_name(key_spec))
                .or_else(|| key_spec.trim().parse::<usize>().ok())
                && !opts.key_columns.contains(&col_idx)
            {
                opts.key_columns.push(col_idx);
            }
        }

        let diff = compare_tables(l_sheet, r_sheet, &opts);
        let sheet_name = if !l_sheet.name.is_empty() && l_sheet.name != "(empty)" {
            l_sheet.name.clone()
        } else {
            r_sheet.name.clone()
        };

        summary.total_items += diff.stats.total_rows;
        summary.equal += diff.stats.equal_rows;
        summary.added += diff.stats.right_only_rows;
        summary.removed += diff.stats.left_only_rows;
        summary.modified += diff.stats.changed_rows;

        if diff.stats.changed_rows > 0
            || diff.stats.left_only_rows > 0
            || diff.stats.right_only_rows > 0
            || diff.header_diffs.iter().any(|h| *h != CellDiffStatus::Equal)
        {
            has_differences = true;
        }

        doc.sections.push(diff.to_report_section(Some(sheet_name)));
    }

    doc.summary = summary;
    Ok((doc, has_differences))
}

fn build_structured_report(
    left_uri: &VfsUri,
    right_uri: &VfsUri,
    custom_title: Option<&str>,
) -> CliResult<(ReportDocument, bool)> {
    let left_path = require_local_path(left_uri, "structured report")?;
    let right_path = require_local_path(right_uri, "structured report")?;

    let diff = compare_structured_files(left_path, right_path, &StructuredDiffOptions::default())?;
    let has_differences = diff.stats.added_nodes > 0
        || diff.stats.removed_nodes > 0
        || diff.stats.modified_nodes > 0
        || diff.stats.type_changed_nodes > 0;

    let left_label = display_label(left_uri);
    let right_label = display_label(right_uri);
    let title = custom_title.map(str::to_string).unwrap_or_else(|| {
        format!(
            "Structured Comparison: {} vs {}",
            left_uri.display_short(),
            right_uri.display_short()
        )
    });

    let mut doc = ReportDocument::new(
        title,
        SessionKind::StructuredCompare,
        &left_label,
        &right_label,
    );
    doc.summary = ReportSummary {
        total_items: diff.stats.total_nodes,
        equal: diff.stats.equal_nodes,
        added: diff.stats.added_nodes,
        removed: diff.stats.removed_nodes,
        modified: diff.stats.modified_nodes + diff.stats.type_changed_nodes,
        moved: 0,
        conflicts: 0,
    };
    doc.sections
        .push(diff.to_report_section(format!("Structured Diff ({:?})", diff.format)));

    Ok((doc, has_differences))
}

fn upgrade_archive_uri(uri: &VfsUri) -> VfsUri {
    let Some(local) = uri.local_path() else {
        return uri.clone();
    };
    if local.is_dir() {
        return uri.clone();
    }
    match uri.extension().as_deref() {
        Some("zip") => VfsUri::zip(local, ""),
        Some("tar" | "gz" | "tgz") => VfsUri::tar(local, ""),
        Some("7z") => VfsUri::seven_z(local, ""),
        _ => uri.clone(),
    }
}

fn require_local_path<'a>(uri: &'a VfsUri, context: &str) -> CliResult<&'a Path> {
    uri.local_path().ok_or_else(|| {
        CliError::Usage(format!(
            "{context} currently requires local filesystem paths, got '{uri}'"
        ))
    })
}

fn display_label(uri: &VfsUri) -> String {
    match uri.local_path() {
        Some(p) => p.display().to_string(),
        None => uri.to_string(),
    }
}

fn patch_display_path(uri: &VfsUri) -> String {
    match uri {
        VfsUri::Zip { inner, .. } | VfsUri::Tar { inner, .. } | VfsUri::SevenZ { inner, .. }
            if !inner.is_empty() =>
        {
            inner.trim_start_matches('/').to_string()
        }
        VfsUri::Git { path, .. } if !path.is_empty() => path.trim_start_matches('/').to_string(),
        _ => uri
            .file_name()
            .unwrap_or_else(|| uri.display_short().replace('\\', "/")),
    }
}

fn looks_like_text(bytes: &[u8]) -> bool {
    let sample_len = bytes.len().min(8192);
    !bytes[..sample_len].contains(&0)
}

fn single_side_hunk(text: &str, kind: DiffKind) -> ReportTextHunk {
    let lines: Vec<ReportDiffLine> = text
        .lines()
        .enumerate()
        .map(|(i, line)| match kind {
            DiffKind::Removed => ReportDiffLine {
                kind,
                old_line: Some(i + 1),
                new_line: None,
                content: line.to_string(),
            },
            _ => ReportDiffLine {
                kind,
                old_line: None,
                new_line: Some(i + 1),
                content: line.to_string(),
            },
        })
        .collect();
    let count = lines.len();
    match kind {
        DiffKind::Removed => ReportTextHunk {
            old_start: usize::from(count > 0),
            old_count: count,
            new_start: 0,
            new_count: 0,
            context_header: None,
            lines,
        },
        _ => ReportTextHunk {
            old_start: 0,
            old_count: 0,
            new_start: usize::from(count > 0),
            new_count: count,
            context_header: None,
            lines,
        },
    }
}
