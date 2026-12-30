//! Streaming NDJSON / JSON Lines (`.ndjson`, `.jsonl`, `.ldjson`) loader for `lc-data`.
//!
//! Converts line-delimited JSON records into a [`TableWorkbook`] by unioning top-level JSON
//! object keys across records in deterministic first-seen order, compact-stringifying nested
//! objects/arrays, and enforcing a bounded row cap to protect memory on huge log streams.

use std::collections::HashMap;
use std::fs::File;
use std::io::{BufRead, BufReader, Cursor};
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::{DataError, DataResult};
use crate::table::{TableFormat, TableSheet, TableWorkbook};

/// Default upper bound on loaded NDJSON records to prevent OOM on multi-gigabyte log files.
pub const DEFAULT_NDJSON_MAX_ROWS: usize = 100_000;

/// Returns `true` if `path_or_ext` has an NDJSON / JSON Lines extension (`.ndjson`, `.jsonl`, `.ldjson`).
pub fn is_ndjson_extension(path_or_ext: &str) -> bool {
    let ext = Path::new(path_or_ext)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or(path_or_ext)
        .trim_start_matches('.')
        .to_ascii_lowercase();
    matches!(ext.as_str(), "ndjson" | "jsonl" | "ldjson")
}

/// Configuration for streaming NDJSON / JSONL ingestion.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct NdjsonLoadOptions {
    /// Maximum number of JSON records to load into memory (`0` disables the cap).
    pub max_rows: usize,
    /// Sheet name assigned to the loaded [`TableSheet`].
    pub sheet_name: String,
    /// If `true`, malformed JSON lines are counted and skipped instead of failing the load.
    pub skip_malformed_lines: bool,
}

impl Default for NdjsonLoadOptions {
    fn default() -> Self {
        Self {
            max_rows: DEFAULT_NDJSON_MAX_ROWS,
            sheet_name: "NDJSON".to_string(),
            skip_malformed_lines: false,
        }
    }
}

/// Result of streaming NDJSON ingestion including truncation and line statistics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NdjsonLoadResult {
    pub workbook: TableWorkbook,
    pub loaded_rows: usize,
    pub total_lines_seen: usize,
    pub skipped_malformed_lines: usize,
    pub truncated: bool,
}

/// Load an NDJSON / JSONL file from disk using [`DEFAULT_NDJSON_MAX_ROWS`].
pub fn load_ndjson_file(path: impl AsRef<Path>) -> DataResult<TableWorkbook> {
    let path = path.as_ref();
    let sheet_name = path
        .file_stem()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("NDJSON")
        .to_string();
    let opts = NdjsonLoadOptions {
        sheet_name,
        ..Default::default()
    };
    let mut res = load_ndjson_file_with_options(path, &opts)?;
    res.workbook.source_path = Some(path.to_path_buf());
    Ok(res.workbook)
}

/// Load an NDJSON / JSONL file from disk with custom [`NdjsonLoadOptions`], returning load stats.
pub fn load_ndjson_file_with_options(
    path: impl AsRef<Path>,
    options: &NdjsonLoadOptions,
) -> DataResult<NdjsonLoadResult> {
    let path = path.as_ref();
    let file = File::open(path).map_err(|e| DataError::io_path(path, e))?;
    let reader = BufReader::new(file);
    let mut result = load_ndjson_reader(reader, options)?;
    result.workbook.source_path = Some(path.to_path_buf());
    Ok(result)
}

/// Load NDJSON / JSONL bytes into a [`TableWorkbook`] using default options.
pub fn load_ndjson_bytes(bytes: &[u8]) -> DataResult<TableWorkbook> {
    let res = load_ndjson_bytes_with_options(bytes, &NdjsonLoadOptions::default())?;
    Ok(res.workbook)
}

/// Load NDJSON / JSONL bytes with custom [`NdjsonLoadOptions`].
pub fn load_ndjson_bytes_with_options(
    bytes: &[u8],
    options: &NdjsonLoadOptions,
) -> DataResult<NdjsonLoadResult> {
    let reader = BufReader::new(Cursor::new(bytes));
    load_ndjson_reader(reader, options)
}

/// Load NDJSON / JSONL text from a `&str` using default options.
pub fn load_ndjson_str(content: &str) -> DataResult<TableWorkbook> {
    load_ndjson_bytes(content.as_bytes())
}

/// Stream-parse NDJSON / JSONL records line by line from any [`BufRead`] source.
pub fn load_ndjson_reader<R: BufRead>(
    mut reader: R,
    options: &NdjsonLoadOptions,
) -> DataResult<NdjsonLoadResult> {
    let mut headers: Vec<String> = Vec::new();
    let mut header_index: HashMap<String, usize> = HashMap::new();
    let mut parsed_rows: Vec<Vec<String>> = Vec::new();

    let mut line_buf = String::new();
    let mut line_no = 0usize;
    let mut skipped_malformed = 0usize;
    let mut truncated = false;

    loop {
        line_buf.clear();
        let bytes_read = reader.read_line(&mut line_buf)?;
        if bytes_read == 0 {
            break;
        }
        line_no += 1;

        let trimmed = if line_no == 1 {
            line_buf.trim_start_matches('\u{feff}').trim()
        } else {
            line_buf.trim()
        };
        if trimmed.is_empty() {
            continue;
        }

        if options.max_rows > 0 && parsed_rows.len() >= options.max_rows {
            truncated = true;
            break;
        }

        let value: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(err) => {
                if options.skip_malformed_lines {
                    skipped_malformed += 1;
                    continue;
                }
                return Err(DataError::Ndjson(format!(
                    "invalid JSON on line {line_no}: {err}"
                )));
            }
        };

        let mut row_cells = vec![String::new(); headers.len()];
        match value {
            Value::Object(map) => {
                for (key, val) in map {
                    let col_idx = match header_index.get(&key).copied() {
                        Some(idx) => idx,
                        None => {
                            let idx = headers.len();
                            headers.push(key.clone());
                            header_index.insert(key, idx);
                            row_cells.resize(headers.len(), String::new());
                            idx
                        }
                    };
                    row_cells[col_idx] = format_json_cell(val);
                }
            }
            other => {
                let col_idx = match header_index.get("value").copied() {
                    Some(idx) => idx,
                    None => {
                        let idx = headers.len();
                        headers.push("value".to_string());
                        header_index.insert("value".to_string(), idx);
                        row_cells.resize(headers.len(), String::new());
                        idx
                    }
                };
                row_cells[col_idx] = format_json_cell(other);
            }
        }

        parsed_rows.push(row_cells);
    }

    // Canonicalize unioned schema columns in deterministic sorted order so two NDJSON files
    // with records in different orders align identically column-for-column in `TableView`.
    let col_count = headers.len();
    let mut col_order: Vec<usize> = (0..col_count).collect();
    col_order.sort_by(|&a, &b| headers[a].cmp(&headers[b]));

    let sorted_headers: Vec<String> = col_order
        .iter()
        .map(|&idx| std::mem::take(&mut headers[idx]))
        .collect();

    let is_identity = col_order.iter().enumerate().all(|(i, &old)| i == old);
    let sorted_rows: Vec<Vec<String>> = if is_identity {
        for row in &mut parsed_rows {
            if row.len() < col_count {
                row.resize(col_count, String::new());
            }
        }
        parsed_rows
    } else {
        let mut out = Vec::with_capacity(parsed_rows.len());
        for mut row in parsed_rows {
            let mut aligned = Vec::with_capacity(col_count);
            for &old_idx in &col_order {
                aligned.push(
                    row.get_mut(old_idx)
                        .map(std::mem::take)
                        .unwrap_or_default(),
                );
            }
            out.push(aligned);
        }
        out
    };

    let loaded_rows = sorted_rows.len();
    let sheet_name = if options.sheet_name.is_empty() {
        "NDJSON".to_string()
    } else {
        options.sheet_name.clone()
    };

    let workbook = TableWorkbook {
        source_path: None,
        format: TableFormat::Ndjson,
        delimiter: None,
        sheets: vec![TableSheet::new(sheet_name, sorted_headers, sorted_rows)],
        active_sheet: 0,
    };

    Ok(NdjsonLoadResult {
        workbook,
        loaded_rows,
        total_lines_seen: line_no,
        skipped_malformed_lines: skipped_malformed,
        truncated,
    })
}

fn format_json_cell(val: Value) -> String {
    match val {
        Value::Null => String::new(),
        Value::Bool(b) => if b { "true" } else { "false" }.to_string(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => s,
        other @ (Value::Array(_) | Value::Object(_)) => {
            serde_json::to_string(&other).unwrap_or_else(|_| other.to_string())
        }
    }
}
