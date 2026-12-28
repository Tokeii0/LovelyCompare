//! Headless forensic code plagiarism & batch similarity CLI command (`lovelycompare plagiarism`).
//!
//! Supports Snippet vs Corpus (`--snippet ... --target ...`), Batch N×M (`<left> <right>`),
//! and Peer N×N (`--peer ...`) workflows exporting self-contained HTML, Markdown, JSON, or CSV
//! chain-of-custody reports.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use lc_diff::decode_bytes;
use lc_plagiarism::{
    BatchSimilarityReport, CodeSource, SimilarityConfig, compare_batch_directories,
    compare_corpus_all_pairs, export_forensic_csv, export_forensic_html, export_forensic_json,
    export_forensic_markdown, scan_snippet_against_corpus,
};

use crate::args::{PlagiarismFormatArg, PlagiarismRequest, PlagiarismScanMode};
use crate::error::{CliError, CliResult, EXIT_DIFFERENCES, EXIT_OK};

/// Output of running a headless forensic plagiarism scan.
#[derive(Debug, Clone)]
pub struct PlagiarismRunOutput {
    pub report: BatchSimilarityReport,
    pub rendered: String,
    pub has_matches: bool,
    pub exit_code: i32,
}

/// Execute a headless `plagiarism` request, writing the rendered report to `--output` or `stdout`.
pub fn execute_plagiarism(
    req: &PlagiarismRequest,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> CliResult<PlagiarismRunOutput> {
    let run = run_plagiarism(req)?;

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
        let _ = writeln!(
            stderr,
            "Wrote {:?} forensic plagiarism report to {} ({} match(es)).",
            req.format,
            output_path.display(),
            run.report.matches.len()
        );
    } else {
        stdout
            .write_all(run.rendered.as_bytes())
            .map_err(CliError::OutputIo)?;
        stdout.flush().map_err(CliError::OutputIo)?;
    }

    Ok(run)
}

/// Run the plagiarism engine and render the requested forensic report without side effects.
pub fn run_plagiarism(req: &PlagiarismRequest) -> CliResult<PlagiarismRunOutput> {
    let config = SimilarityConfig {
        threshold: req.threshold,
        canonicalize_identifiers: req.canonicalize_identifiers,
        enable_ast: req.enable_ast,
        ..SimilarityConfig::default()
    };

    let report = match &req.mode {
        PlagiarismScanMode::Snippet { snippet, targets } => {
            let sources = build_existing_sources(targets)?;
            let (snippet_name, snippet_code, lang_hint) = resolve_snippet_input(snippet)?;
            scan_snippet_against_corpus(
                &snippet_name,
                &snippet_code,
                lang_hint.as_deref(),
                &sources,
                &config,
                None,
                None,
            )?
        }
        PlagiarismScanMode::BatchDirectories { left, right } => {
            ensure_exists(left)?;
            ensure_exists(right)?;
            let left_src = [CodeSource::path(left)];
            let right_src = [CodeSource::path(right)];
            compare_batch_directories(&left_src, &right_src, &config, None, None)?
        }
        PlagiarismScanMode::PeerCorpus { roots } => {
            let sources = build_existing_sources(roots)?;
            compare_corpus_all_pairs(&sources, &config, None, None)?
        }
    };

    let rendered = match req.format {
        PlagiarismFormatArg::Html => export_forensic_html(&report, req.theme, req.locale),
        PlagiarismFormatArg::Md => export_forensic_markdown(&report, req.locale),
        PlagiarismFormatArg::Json => export_forensic_json(&report)?,
        PlagiarismFormatArg::Csv => export_forensic_csv(&report),
    };

    let has_matches = !report.matches.is_empty();
    let exit_code = if has_matches {
        EXIT_DIFFERENCES
    } else {
        EXIT_OK
    };

    Ok(PlagiarismRunOutput {
        report,
        rendered,
        has_matches,
        exit_code,
    })
}

fn resolve_snippet_input(raw: &str) -> CliResult<(String, String, Option<String>)> {
    let candidate = Path::new(raw);
    if candidate.is_file() {
        let bytes = fs::read(candidate).map_err(|source| CliError::Io {
            path: candidate.to_path_buf(),
            source,
        })?;
        let decoded = decode_bytes(&bytes, None);
        let name = candidate
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "snippet.txt".into());
        let lang_hint = candidate
            .extension()
            .map(|e| e.to_string_lossy().to_ascii_lowercase());
        return Ok((name, decoded.text, lang_hint));
    }

    if raw.trim().is_empty() {
        return Err(CliError::Usage(
            "snippet input cannot be empty (provide a file path or raw source snippet)".into(),
        ));
    }

    Ok(("inline_snippet.txt".into(), raw.to_string(), None))
}

fn build_existing_sources(paths: &[PathBuf]) -> CliResult<Vec<CodeSource>> {
    let mut sources = Vec::with_capacity(paths.len());
    for p in paths {
        ensure_exists(p)?;
        sources.push(CodeSource::path(p));
    }
    Ok(sources)
}

fn ensure_exists(path: &Path) -> CliResult<()> {
    if !path.exists() {
        return Err(CliError::Io {
            path: path.to_path_buf(),
            source: std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("path does not exist: {}", path.display()),
            ),
        });
    }
    Ok(())
}
