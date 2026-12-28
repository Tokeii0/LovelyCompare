//! Headless 3-way merge command backed by `lc_diff::merge_three_way_with_algorithm`.

use std::fs;
use std::io::Write;
use std::path::Path;

use lc_diff::{MergeStats, decode_bytes, encode_text_lossy, merge_three_way_with_algorithm};

use crate::args::HeadlessMergeRequest;
use crate::error::{CliError, CliResult, EXIT_DIFFERENCES, EXIT_OK};

/// Result summary from executing [`execute_headless_merge`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeadlessMergeOutput {
    pub stats: MergeStats,
    pub wrote_output: bool,
    pub exit_code: i32,
}

/// Run a headless 3-way text merge and write the merged output file.
///
/// - Returns exit code `0` when all regions merged cleanly with zero conflicts.
/// - Returns exit code `1` when unresolved conflicts remain. When `--auto-only` is set,
///   the output file is not written if conflicts exist; otherwise diff3 conflict markers
///   are written so the file can be inspected or resolved later.
pub fn execute_headless_merge(
    req: &HeadlessMergeRequest,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> CliResult<HeadlessMergeOutput> {
    let left_bytes = read_file(&req.left)?;
    let right_bytes = read_file(&req.right)?;
    let base_bytes = read_file(&req.base)?;

    let left_dec = decode_bytes(&left_bytes, None);
    let right_dec = decode_bytes(&right_bytes, None);
    let base_dec = decode_bytes(&base_bytes, None);

    let merge = merge_three_way_with_algorithm(
        &left_dec.text,
        &base_dec.text,
        &right_dec.text,
        req.algo,
    );
    let stats = merge.stats();

    if merge.is_fully_resolved() {
        let merged_text = merge.render_clean_output()?;
        let (encoded, _had_lossy) = encode_text_lossy(&merged_text, left_dec.encoding);
        write_file(&req.output, &encoded)?;
        let _ = writeln!(
            stdout,
            "Merged cleanly into {} (0 conflicts, {} auto-merged region(s)).",
            req.output.display(),
            stats.auto_merged_from_left
                + stats.auto_merged_from_right
                + stats.auto_merged_both_identical
        );
        return Ok(HeadlessMergeOutput {
            stats,
            wrote_output: true,
            exit_code: EXIT_OK,
        });
    }

    if req.auto_only {
        let _ = writeln!(
            stderr,
            "Merge aborted (--auto-only): {} unresolved conflict(s) remain; {} was not modified.",
            stats.unresolved_conflicts,
            req.output.display()
        );
        return Ok(HeadlessMergeOutput {
            stats,
            wrote_output: false,
            exit_code: EXIT_DIFFERENCES,
        });
    }

    let marked_text = merge.render_output_with_labels(
        &req.left_label,
        &req.base_label,
        &req.right_label,
        true,
    );
    let (encoded, _had_lossy) = encode_text_lossy(&marked_text, left_dec.encoding);
    write_file(&req.output, &encoded)?;
    let _ = writeln!(
        stderr,
        "Merged with {} unresolved conflict(s) written to {}.",
        stats.unresolved_conflicts,
        req.output.display()
    );

    Ok(HeadlessMergeOutput {
        stats,
        wrote_output: true,
        exit_code: EXIT_DIFFERENCES,
    })
}

fn read_file(path: &Path) -> CliResult<Vec<u8>> {
    fs::read(path).map_err(|source| CliError::Io {
        path: path.to_path_buf(),
        source,
    })
}

fn write_file(path: &Path, bytes: &[u8]) -> CliResult<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|source| CliError::Io {
            path: parent.to_path_buf(),
            source,
        })?;
    }
    fs::write(path, bytes).map_err(|source| CliError::Io {
        path: path.to_path_buf(),
        source,
    })
}
