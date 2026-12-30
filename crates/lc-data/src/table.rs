//! Table Compare Engine for CSV, TSV, and multi-sheet Excel/ODS workbooks (`.xlsx`, `.xls`, `.xlsb`, `.ods`).
//!
//! Supports:
//! - Automatic delimiter detection for CSV/TSV/semicolon/pipe-delimited files
//! - Multi-sheet spreadsheet loading via `calamine` with active sheet selection
//! - Composite Key-Column Matching (`key_columns: Vec<usize>`) plus LCS / positional fallback
//! - Numeric tolerance comparison (`float_tolerance: Option<f64>`), ignore case/whitespace
//! - Column hiding, column reordering, and sort-before-compare
//! - Live cell editing, copy cell/row Left ↔ Right, full Undo/Redo, and CSV/TSV export

use std::borrow::Cow;
use std::cmp::Ordering;
use std::collections::{HashMap, HashSet, VecDeque};
use std::io::Cursor;
use std::path::{Path, PathBuf};

use calamine::{Data, Reader, open_workbook_auto, open_workbook_auto_from_rs};
use lc_core::{DiffAlgorithmKind, DiffKind, ReportSection, ReportTableRow};
use lc_diff::DiffOp;
use serde::{Deserialize, Serialize};

use crate::error::{DataError, DataResult};

/// Source format of a loaded table workbook.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TableFormat {
    Csv,
    Tsv,
    Delimited(u8),
    Xlsx,
    Xls,
    Xlsb,
    Ods,
    Parquet,
    Ndjson,
    SqlDump,
    InMemory,
}

/// Which side of a two-pane table comparison is referenced.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TableSide {
    Left,
    Right,
}

impl TableSide {
    pub const fn opposite(self) -> Self {
        match self {
            Self::Left => Self::Right,
            Self::Right => Self::Left,
        }
    }
}

/// A single worksheet or flat delimited table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TableSheet {
    pub name: String,
    pub headers: Vec<String>,
    pub rows: Vec<Vec<String>>,
}

impl TableSheet {
    /// Construct a new sheet, normalizing header/row lengths as needed.
    pub fn new(name: impl Into<String>, headers: Vec<String>, rows: Vec<Vec<String>>) -> Self {
        Self {
            name: name.into(),
            headers,
            rows,
        }
    }

    /// Number of columns across headers and all rows.
    pub fn column_count(&self) -> usize {
        let max_row_cols = self.rows.iter().map(Vec::len).max().unwrap_or(0);
        self.headers.len().max(max_row_cols)
    }

    /// Number of data rows (excluding header row).
    pub fn row_count(&self) -> usize {
        self.rows.len()
    }

    /// Read a cell value safely without panicking on ragged rows.
    pub fn cell(&self, row: usize, col: usize) -> Option<&str> {
        self.rows
            .get(row)
            .and_then(|r| r.get(col))
            .map(String::as_str)
    }

    /// Header label for `col`, falling back to `Col N` (1-based) if missing.
    pub fn header_label(&self, col: usize) -> String {
        self.headers
            .get(col)
            .filter(|h| !h.is_empty())
            .cloned()
            .unwrap_or_else(|| format!("Col {}", col + 1))
    }

    /// Find column index by header name (case-insensitive).
    pub fn find_column_by_name(&self, name: &str) -> Option<usize> {
        self.headers
            .iter()
            .position(|h| h.eq_ignore_ascii_case(name.trim()))
    }
}

/// Multi-sheet workbook container supporting CSV/TSV and Excel/ODS files.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TableWorkbook {
    pub source_path: Option<PathBuf>,
    pub format: TableFormat,
    pub delimiter: Option<u8>,
    pub sheets: Vec<TableSheet>,
    pub active_sheet: usize,
}

impl TableWorkbook {
    /// Load any supported tabular file (`.csv`, `.tsv`, `.xlsx`, `.xls`, `.xlsb`, `.ods`,
    /// `.parquet`, `.ndjson`, `.jsonl`, `.sql`) from disk.
    pub fn load_file(path: impl AsRef<Path>) -> DataResult<Self> {
        Self::from_file(path)
    }

    /// Load any supported tabular format from in-memory bytes using filename/extension hints
    /// and magic-byte sniffing (Parquet `PAR1`, Excel/ODS ZIP/OLE, NDJSON/JSONL, SQL dump, CSV/TSV).
    pub fn load_bytes(name_or_ext: &str, bytes: &[u8]) -> DataResult<Self> {
        let ext = Path::new(name_or_ext)
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or(name_or_ext)
            .trim_start_matches('.')
            .to_ascii_lowercase();

        if ext == "parquet" || ext == "parq" || crate::parquet_cmp::is_parquet_magic(bytes) {
            let sheet_name = Path::new(name_or_ext)
                .file_stem()
                .and_then(|s| s.to_str())
                .filter(|s| !s.is_empty());
            return crate::parquet_cmp::load_parquet_bytes(bytes, sheet_name);
        }
        if crate::ndjson::is_ndjson_extension(name_or_ext) {
            return crate::ndjson::load_ndjson_bytes(bytes);
        }
        if crate::sql_dump::is_sql_extension(name_or_ext) {
            return crate::sql_dump::load_sql_dump_bytes(bytes);
        }

        match ext.as_str() {
            "xlsx" | "xlsm" | "xlam" => Self::from_spreadsheet_bytes(bytes, TableFormat::Xlsx),
            "xls" | "xla" => Self::from_spreadsheet_bytes(bytes, TableFormat::Xls),
            "xlsb" => Self::from_spreadsheet_bytes(bytes, TableFormat::Xlsb),
            "ods" => Self::from_spreadsheet_bytes(bytes, TableFormat::Ods),
            "tsv" | "tab" => {
                let mut wb = Self::from_delimited_bytes(bytes, Some(b'\t'), true)?;
                wb.format = TableFormat::Tsv;
                Ok(wb)
            }
            "csv" => Self::from_delimited_bytes(bytes, None, true),
            _ => {
                if is_spreadsheet_magic(bytes)
                    && let Ok(wb) = Self::from_spreadsheet_bytes(bytes, TableFormat::Xlsx)
                {
                    return Ok(wb);
                }
                Self::from_delimited_bytes(bytes, None, true)
            }
        }
    }

    /// Load a CSV, TSV, `.xlsx`, `.xls`, `.xlsb`, `.ods`, `.parquet`, `.ndjson`, `.jsonl`, or
    /// `.sql` dump file from disk.
    pub fn from_file(path: impl AsRef<Path>) -> DataResult<Self> {
        let path = path.as_ref();
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .map(str::to_ascii_lowercase);

        match ext.as_deref() {
            Some("parquet" | "parq") => crate::parquet_cmp::load_parquet_file(path),
            Some("ndjson" | "jsonl" | "ldjson") => crate::ndjson::load_ndjson_file(path),
            Some("sql") => crate::sql_dump::load_sql_dump_file(path),
            Some("xlsx" | "xlsm" | "xlam" | "xls" | "xla" | "xlsb" | "ods") => {
                Self::from_spreadsheet_file(path, ext.as_deref())
            }
            Some("tsv" | "tab") => {
                let bytes = std::fs::read(path).map_err(|e| DataError::io_path(path, e))?;
                let mut wb = Self::from_delimited_bytes(&bytes, Some(b'\t'), true)?;
                wb.source_path = Some(path.to_path_buf());
                wb.format = TableFormat::Tsv;
                Ok(wb)
            }
            Some("csv") => {
                let bytes = std::fs::read(path).map_err(|e| DataError::io_path(path, e))?;
                let mut wb = Self::from_delimited_bytes(&bytes, None, true)?;
                wb.source_path = Some(path.to_path_buf());
                Ok(wb)
            }
            _ => {
                let bytes = std::fs::read(path).map_err(|e| DataError::io_path(path, e))?;
                if crate::parquet_cmp::is_parquet_magic(&bytes) {
                    return crate::parquet_cmp::load_parquet_file(path);
                }
                // Sniff ZIP (xlsx/ods) or OLE CFB (xls) magic bytes before falling back to delimited text.
                if is_spreadsheet_magic(&bytes)
                    && let Ok(mut wb) = Self::from_spreadsheet_bytes(&bytes, TableFormat::Xlsx)
                {
                    wb.source_path = Some(path.to_path_buf());
                    return Ok(wb);
                }
                let mut wb = Self::from_delimited_bytes(&bytes, None, true)?;
                wb.source_path = Some(path.to_path_buf());
                Ok(wb)
            }
        }
    }

    fn from_spreadsheet_file(path: &Path, ext: Option<&str>) -> DataResult<Self> {
        let mut workbook = open_workbook_auto(path)
            .map_err(|e| DataError::Spreadsheet(format!("failed to open '{}': {e}", path.display())))?;
        let sheet_names = workbook.sheet_names().to_owned();
        let mut sheets = Vec::with_capacity(sheet_names.len());

        for name in &sheet_names {
            let range = workbook.worksheet_range(name).map_err(|e| {
                DataError::Spreadsheet(format!("failed to read sheet '{name}': {e}"))
            })?;
            sheets.push(range_to_table_sheet(name, &range, true));
        }

        let format = match ext {
            Some("xls" | "xla") => TableFormat::Xls,
            Some("xlsb") => TableFormat::Xlsb,
            Some("ods") => TableFormat::Ods,
            _ => TableFormat::Xlsx,
        };

        Ok(Self {
            source_path: Some(path.to_path_buf()),
            format,
            delimiter: None,
            sheets,
            active_sheet: 0,
        })
    }

    /// Load an Excel/ODS workbook directly from in-memory bytes (useful for VFS/archive streams).
    pub fn from_spreadsheet_bytes(bytes: &[u8], format: TableFormat) -> DataResult<Self> {
        let cursor = Cursor::new(bytes);
        let mut workbook = open_workbook_auto_from_rs(cursor)
            .map_err(|e| DataError::Spreadsheet(format!("failed to decode spreadsheet bytes: {e}")))?;
        let sheet_names = workbook.sheet_names().to_owned();
        let mut sheets = Vec::with_capacity(sheet_names.len());

        for name in &sheet_names {
            let range = workbook.worksheet_range(name).map_err(|e| {
                DataError::Spreadsheet(format!("failed to read sheet '{name}': {e}"))
            })?;
            sheets.push(range_to_table_sheet(name, &range, true));
        }

        Ok(Self {
            source_path: None,
            format,
            delimiter: None,
            sheets,
            active_sheet: 0,
        })
    }

    /// Parse a CSV/TSV/delimited string with automatic delimiter detection when `delimiter` is `None`.
    pub fn from_delimited_str(
        content: &str,
        delimiter: Option<u8>,
        has_headers: bool,
    ) -> DataResult<Self> {
        // Strip optional UTF-8 BOM
        let stripped = content.strip_prefix('\u{feff}').unwrap_or(content);
        Self::from_delimited_bytes(stripped.as_bytes(), delimiter, has_headers)
    }

    /// Parse CSV/TSV/delimited bytes with automatic delimiter detection when `delimiter` is `None`.
    pub fn from_delimited_bytes(
        bytes: &[u8],
        delimiter: Option<u8>,
        has_headers: bool,
    ) -> DataResult<Self> {
        let bytes = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
        let sample = String::from_utf8_lossy(&bytes[..bytes.len().min(32 * 1024)]);
        let detected = delimiter.unwrap_or_else(|| detect_delimiter(&sample));

        let mut reader = csv::ReaderBuilder::new()
            .delimiter(detected)
            .flexible(true)
            .has_headers(false)
            .from_reader(bytes);

        let mut all_rows: Vec<Vec<String>> = Vec::new();
        for rec in reader.records() {
            let record = rec?;
            all_rows.push(record.iter().map(str::to_string).collect());
        }

        let (headers, rows) = if all_rows.is_empty() {
            (Vec::new(), Vec::new())
        } else if has_headers {
            let mut iter = all_rows.into_iter();
            let hdr = iter.next().unwrap_or_default();
            (hdr, iter.collect())
        } else {
            let cols = all_rows.iter().map(Vec::len).max().unwrap_or(0);
            let hdr = (0..cols).map(|i| format!("Col {}", i + 1)).collect();
            (hdr, all_rows)
        };

        let format = match detected {
            b',' => TableFormat::Csv,
            b'\t' => TableFormat::Tsv,
            other => TableFormat::Delimited(other),
        };

        Ok(Self {
            source_path: None,
            format,
            delimiter: Some(detected),
            sheets: vec![TableSheet::new("Sheet1", headers, rows)],
            active_sheet: 0,
        })
    }

    /// Wrap a single in-memory [`TableSheet`].
    pub fn from_sheet(sheet: TableSheet) -> Self {
        Self {
            source_path: None,
            format: TableFormat::InMemory,
            delimiter: None,
            sheets: vec![sheet],
            active_sheet: 0,
        }
    }

    /// Names of all available sheets in this workbook.
    pub fn sheet_names(&self) -> Vec<String> {
        self.sheets.iter().map(|s| s.name.clone()).collect()
    }

    /// Currently active sheet index (0-based).
    pub fn active_sheet_index(&self) -> usize {
        self.active_sheet
    }

    /// Select active sheet by 0-based index.
    pub fn set_active_sheet(&mut self, index: usize) -> DataResult<()> {
        if index >= self.sheets.len() {
            return Err(DataError::SheetNotFound(format!(
                "sheet index {index} out of range (total {})",
                self.sheets.len()
            )));
        }
        self.active_sheet = index;
        Ok(())
    }

    /// Select active sheet by exact name.
    pub fn set_active_sheet_by_name(&mut self, name: &str) -> DataResult<()> {
        let idx = self
            .sheets
            .iter()
            .position(|s| s.name == name)
            .ok_or_else(|| DataError::SheetNotFound(name.to_string()))?;
        self.active_sheet = idx;
        Ok(())
    }

    /// Borrow the active sheet.
    pub fn active_sheet(&self) -> Option<&TableSheet> {
        self.sheets.get(self.active_sheet)
    }

    /// Mutably borrow the active sheet.
    pub fn active_sheet_mut(&mut self) -> Option<&mut TableSheet> {
        self.sheets.get_mut(self.active_sheet)
    }

    /// Borrow a sheet by index.
    pub fn sheet(&self, index: usize) -> Option<&TableSheet> {
        self.sheets.get(index)
    }
}

/// Automatically detect the delimiter of delimited text among `,`, `\t`, `;`, and `|`.
pub fn detect_delimiter(sample: &str) -> u8 {
    let candidates = *b",\t;|";
    let lines: Vec<&str> = sample
        .lines()
        .map(str::trim_end)
        .filter(|l| !l.trim().is_empty())
        .take(25)
        .collect();

    if lines.is_empty() {
        return b',';
    }

    let mut best_delim = b',';
    let mut best_score: i64 = 0;

    for &delim in &candidates {
        let counts: Vec<usize> = lines
            .iter()
            .map(|line| count_unquoted_delimiter(line, delim))
            .collect();

        let total: usize = counts.iter().sum();
        if total == 0 {
            continue;
        }

        let first = counts[0];
        let consistent_lines = counts.iter().filter(|&&c| c == first && c > 0).count();
        let non_zero_lines = counts.iter().filter(|&&c| c > 0).count();

        // Favor high consistency across rows, then non-zero coverage, then average column count.
        let mut score = (consistent_lines as i64) * 1000
            + (non_zero_lines as i64) * 100
            + (total as i64).min(500);
        // Mild tie-breaker favoring tab/comma over semicolon/pipe when tied.
        if delim == b'\t' {
            score += 5;
        } else if delim == b',' {
            score += 4;
        }

        if score > best_score {
            best_score = score;
            best_delim = delim;
        }
    }

    best_delim
}

fn count_unquoted_delimiter(line: &str, delim: u8) -> usize {
    let mut in_quotes = false;
    let bytes = line.as_bytes();
    let mut i = 0;
    let mut count = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' {
            if in_quotes && i + 1 < bytes.len() && bytes[i + 1] == b'"' {
                i += 2;
                continue;
            }
            in_quotes = !in_quotes;
        } else if !in_quotes && b == delim {
            count += 1;
        }
        i += 1;
    }
    count
}

fn is_spreadsheet_magic(bytes: &[u8]) -> bool {
    // ZIP archive (XLSX/ODS) or OLE2 Compound File Binary (XLS)
    bytes.starts_with(&[0x50, 0x4B, 0x03, 0x04])
        || bytes.starts_with(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1])
}

fn range_to_table_sheet(name: &str, range: &calamine::Range<Data>, has_headers: bool) -> TableSheet {
    let mut all_rows: Vec<Vec<String>> = range
        .rows()
        .map(|row| row.iter().map(format_calamine_cell).collect())
        .collect();

    // Trim trailing completely empty rows from Excel used-range inflation.
    while all_rows
        .last()
        .is_some_and(|r| r.iter().all(|c| c.is_empty()))
    {
        all_rows.pop();
    }

    if all_rows.is_empty() {
        return TableSheet::new(name, Vec::new(), Vec::new());
    }

    if has_headers {
        let mut iter = all_rows.into_iter();
        let headers = iter.next().unwrap_or_default();
        TableSheet::new(name, headers, iter.collect())
    } else {
        let cols = all_rows.iter().map(Vec::len).max().unwrap_or(0);
        let headers = (0..cols).map(|i| format!("Col {}", i + 1)).collect();
        TableSheet::new(name, headers, all_rows)
    }
}

fn format_calamine_cell(cell: &Data) -> String {
    match cell {
        Data::Empty => String::new(),
        Data::String(s) => s.clone(),
        Data::Int(i) => i.to_string(),
        Data::Float(f) => {
            if f.is_finite() && f.fract() == 0.0 && f.abs() < 9_007_199_254_740_992.0 {
                format!("{}", *f as i64)
            } else {
                f.to_string()
            }
        }
        Data::Bool(b) => if *b { "true" } else { "false" }.to_string(),
        Data::DateTime(dt) => dt.to_string(),
        Data::DateTimeIso(s) => s.clone(),
        Data::DurationIso(s) => s.clone(),
        Data::Error(e) => e.to_string(),
    }
}

/// Strategy used when `key_columns` is empty.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum RowAlignmentMode {
    /// Use LCS alignment for moderate tables (<= 2000 rows per side), positional for very large tables.
    #[default]
    Auto,
    /// Align physical row `i` on the left with physical row `i` on the right.
    Positional,
    /// Align rows using Longest Common Subsequence over visible cell fingerprints.
    Lcs,
}

/// Configuration options controlling table diff alignment and cell comparison.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct TableCompareOptions {
    /// Composite primary key column indices (0-based original column indices).
    /// When non-empty, rows are matched across left/right by composite key value rather than row index.
    pub key_columns: Vec<usize>,
    /// Fallback alignment strategy when `key_columns` is empty.
    pub alignment_mode: RowAlignmentMode,
    /// Optional absolute numeric tolerance (e.g. `Some(1e-6)`).
    pub float_tolerance: Option<f64>,
    /// Ignore ASCII/Unicode case differences when comparing strings and keys.
    pub ignore_case: bool,
    /// Trim leading/trailing whitespace and collapse internal whitespace runs before comparison.
    pub ignore_whitespace: bool,
    /// Column indices to hide from diff calculation and output view.
    pub hidden_columns: Vec<usize>,
    /// Optional display & diff ordering of original column indices.
    /// Any remaining non-hidden columns not listed are appended in ascending index order.
    pub column_order: Option<Vec<usize>>,
    /// Sort rows prior to comparison.
    pub sort_before_compare: bool,
    /// Optional explicit sort column indices (defaults to `key_columns` if non-empty, else visible columns).
    pub sort_columns: Vec<usize>,
    /// Reverse sort direction when `sort_before_compare` is true.
    pub sort_descending: bool,
}

/// Difference status of a single cell in an aligned table row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CellDiffStatus {
    Equal,
    Changed,
    LeftOnly,
    RightOnly,
}

impl CellDiffStatus {
    pub const fn to_diff_kind(self) -> DiffKind {
        match self {
            Self::Equal => DiffKind::Unchanged,
            Self::Changed => DiffKind::Modified,
            Self::LeftOnly => DiffKind::Removed,
            Self::RightOnly => DiffKind::Added,
        }
    }
}

/// Difference status of an aligned table row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RowDiffStatus {
    Equal,
    Changed,
    LeftOnly,
    RightOnly,
}

impl RowDiffStatus {
    pub const fn to_diff_kind(self) -> DiffKind {
        match self {
            Self::Equal => DiffKind::Unchanged,
            Self::Changed => DiffKind::Modified,
            Self::LeftOnly => DiffKind::Removed,
            Self::RightOnly => DiffKind::Added,
        }
    }
}

/// A single compared cell inside an [`AlignedTableRow`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AlignedTableCell {
    /// Original 0-based column index in the underlying sheet.
    pub column_index: usize,
    pub left: Option<String>,
    pub right: Option<String>,
    pub status: CellDiffStatus,
    /// Numeric difference `right - left` when both sides parse as finite `f64`.
    pub numeric_delta: Option<f64>,
}

/// A row aligned across left and right tables.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AlignedTableRow {
    /// Human-readable composite key if key-column matching was used.
    pub row_key: Option<String>,
    /// Original 0-based row index in the left sheet (if present on left).
    pub left_row_index: Option<usize>,
    /// Original 0-based row index in the right sheet (if present on right).
    pub right_row_index: Option<usize>,
    pub status: RowDiffStatus,
    pub cells: Vec<AlignedTableCell>,
}

/// Summary statistics for a table diff.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TableDiffStats {
    pub total_rows: usize,
    pub equal_rows: usize,
    pub changed_rows: usize,
    pub left_only_rows: usize,
    pub right_only_rows: usize,
    pub changed_cells: usize,
    pub left_only_cells: usize,
    pub right_only_cells: usize,
}

/// Complete output of comparing two [`TableSheet`]s.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TableDiffResult {
    /// Visible column indices in display order after applying `column_order` and `hidden_columns`.
    pub visible_column_indices: Vec<usize>,
    /// Display headers corresponding 1-to-1 with `visible_column_indices`.
    pub headers: Vec<String>,
    pub left_headers: Vec<String>,
    pub right_headers: Vec<String>,
    pub header_diffs: Vec<CellDiffStatus>,
    pub rows: Vec<AlignedTableRow>,
    pub stats: TableDiffStats,
}

impl TableDiffResult {
    /// Convert this table diff into a `lc_core::ReportSection::TableDiff` for HTML/Markdown/JSON export.
    pub fn to_report_section(&self, sheet_name: Option<String>) -> ReportSection {
        let rows = self
            .rows
            .iter()
            .enumerate()
            .map(|(idx, r)| {
                let key = r
                    .row_key
                    .clone()
                    .unwrap_or_else(|| format!("#{}", idx + 1));
                let cells = r
                    .cells
                    .iter()
                    .map(|c| match c.status {
                        CellDiffStatus::Equal => c.left.clone().unwrap_or_default(),
                        CellDiffStatus::Changed => format!(
                            "{} -> {}",
                            c.left.as_deref().unwrap_or(""),
                            c.right.as_deref().unwrap_or("")
                        ),
                        CellDiffStatus::LeftOnly => c.left.clone().unwrap_or_default(),
                        CellDiffStatus::RightOnly => c.right.clone().unwrap_or_default(),
                    })
                    .collect();
                ReportTableRow {
                    key,
                    kind: r.status.to_diff_kind(),
                    cells,
                }
            })
            .collect();

        ReportSection::TableDiff {
            sheet_name,
            headers: self.headers.clone(),
            rows,
        }
    }
}

/// Compare two [`TableSheet`]s using the provided [`TableCompareOptions`].
pub fn compare_tables(
    left: &TableSheet,
    right: &TableSheet,
    options: &TableCompareOptions,
) -> TableDiffResult {
    let total_cols = left.column_count().max(right.column_count());
    let visible_cols = compute_visible_columns(total_cols, options);

    let mut headers = Vec::with_capacity(visible_cols.len());
    let mut left_headers = Vec::with_capacity(visible_cols.len());
    let mut right_headers = Vec::with_capacity(visible_cols.len());
    let mut header_diffs = Vec::with_capacity(visible_cols.len());

    for &col in &visible_cols {
        let lh = left.headers.get(col).cloned();
        let rh = right.headers.get(col).cloned();
        let display = lh
            .as_deref()
            .filter(|s| !s.is_empty())
            .or_else(|| rh.as_deref().filter(|s| !s.is_empty()))
            .map(str::to_string)
            .unwrap_or_else(|| format!("Col {}", col + 1));
        headers.push(display);
        left_headers.push(lh.clone().unwrap_or_default());
        right_headers.push(rh.clone().unwrap_or_default());
        let (status, _) = compare_optional_cell(lh.as_deref(), rh.as_deref(), options);
        header_diffs.push(status);
    }

    let mut left_indices: Vec<usize> = (0..left.rows.len()).collect();
    let mut right_indices: Vec<usize> = (0..right.rows.len()).collect();

    if options.sort_before_compare {
        let sort_cols: Vec<usize> = if !options.sort_columns.is_empty() {
            options.sort_columns.clone()
        } else if !options.key_columns.is_empty() {
            options.key_columns.clone()
        } else {
            visible_cols.clone()
        };
        sort_row_indices(left, &mut left_indices, &sort_cols, options);
        sort_row_indices(right, &mut right_indices, &sort_cols, options);
    }

    let pairs: Vec<(Option<String>, Option<usize>, Option<usize>)> =
        if !options.key_columns.is_empty() {
            align_by_key_columns(left, right, &left_indices, &right_indices, options)
        } else {
            let use_lcs = match options.alignment_mode {
                RowAlignmentMode::Positional => false,
                RowAlignmentMode::Lcs => true,
                RowAlignmentMode::Auto => {
                    left_indices.len().max(right_indices.len()) <= 20_000
                }
            };
            if use_lcs {
                align_by_lcs(left, right, &left_indices, &right_indices, &visible_cols, options)
            } else {
                align_positionally(&left_indices, &right_indices)
            }
        };

    let mut stats = TableDiffStats::default();
    let mut aligned_rows = Vec::with_capacity(pairs.len());

    for (row_key, l_idx, r_idx) in pairs {
        let mut cells = Vec::with_capacity(visible_cols.len());
        let mut any_changed = false;

        for &col in &visible_cols {
            let l_val = l_idx.map(|ri| left.cell(ri, col).unwrap_or("").to_string());
            let r_val = r_idx.map(|ri| right.cell(ri, col).unwrap_or("").to_string());

            let (status, numeric_delta) = match (&l_val, &r_val) {
                (Some(lv), Some(rv)) => compare_cell_values(lv, rv, options),
                (Some(_), None) => (CellDiffStatus::LeftOnly, None),
                (None, Some(_)) => (CellDiffStatus::RightOnly, None),
                (None, None) => (CellDiffStatus::Equal, None),
            };

            match status {
                CellDiffStatus::Changed => {
                    any_changed = true;
                    stats.changed_cells += 1;
                }
                CellDiffStatus::LeftOnly => stats.left_only_cells += 1,
                CellDiffStatus::RightOnly => stats.right_only_cells += 1,
                CellDiffStatus::Equal => {}
            }

            cells.push(AlignedTableCell {
                column_index: col,
                left: l_val,
                right: r_val,
                status,
                numeric_delta,
            });
        }

        let row_status = match (l_idx, r_idx) {
            (Some(_), Some(_)) => {
                if any_changed {
                    stats.changed_rows += 1;
                    RowDiffStatus::Changed
                } else {
                    stats.equal_rows += 1;
                    RowDiffStatus::Equal
                }
            }
            (Some(_), None) => {
                stats.left_only_rows += 1;
                RowDiffStatus::LeftOnly
            }
            (None, Some(_)) => {
                stats.right_only_rows += 1;
                RowDiffStatus::RightOnly
            }
            (None, None) => {
                stats.equal_rows += 1;
                RowDiffStatus::Equal
            }
        };

        stats.total_rows += 1;
        aligned_rows.push(AlignedTableRow {
            row_key,
            left_row_index: l_idx,
            right_row_index: r_idx,
            status: row_status,
            cells,
        });
    }

    TableDiffResult {
        visible_column_indices: visible_cols,
        headers,
        left_headers,
        right_headers,
        header_diffs,
        rows: aligned_rows,
        stats,
    }
}

fn compute_visible_columns(total_cols: usize, options: &TableCompareOptions) -> Vec<usize> {
    let hidden: HashSet<usize> = options.hidden_columns.iter().copied().collect();
    let mut result = Vec::with_capacity(total_cols);
    let mut seen = HashSet::with_capacity(total_cols);

    if let Some(order) = &options.column_order {
        for &col in order {
            if col < total_cols && !hidden.contains(&col) && seen.insert(col) {
                result.push(col);
            }
        }
    }

    for col in 0..total_cols {
        if !hidden.contains(&col) && seen.insert(col) {
            result.push(col);
        }
    }

    result
}

#[inline]
fn parse_finite_f64_fast(s: &str) -> Option<f64> {
    let t = s.trim();
    let first = *t.as_bytes().first()?;
    if !matches!(first, b'0'..=b'9' | b'-' | b'+' | b'.') {
        return None;
    }
    t.parse::<f64>().ok().filter(|v| v.is_finite())
}

fn normalize_text(input: &str, options: &TableCompareOptions) -> String {
    let mut s = if options.ignore_whitespace {
        input.split_whitespace().collect::<Vec<_>>().join(" ")
    } else {
        input.to_string()
    };
    if options.ignore_case {
        s = s.to_lowercase();
    }
    s
}

fn normalize_text_cow<'a>(input: &'a str, options: &TableCompareOptions) -> Cow<'a, str> {
    if !options.ignore_case && !options.ignore_whitespace {
        Cow::Borrowed(input)
    } else {
        Cow::Owned(normalize_text(input, options))
    }
}

fn compare_optional_cell(
    left: Option<&str>,
    right: Option<&str>,
    options: &TableCompareOptions,
) -> (CellDiffStatus, Option<f64>) {
    match (left, right) {
        (Some(l), Some(r)) => compare_cell_values(l, r, options),
        (Some(_), None) => (CellDiffStatus::LeftOnly, None),
        (None, Some(_)) => (CellDiffStatus::RightOnly, None),
        (None, None) => (CellDiffStatus::Equal, None),
    }
}

fn compare_cell_values(
    left: &str,
    right: &str,
    options: &TableCompareOptions,
) -> (CellDiffStatus, Option<f64>) {
    if left == right {
        return (CellDiffStatus::Equal, None);
    }

    let numeric_delta = match parse_finite_f64_fast(left) {
        Some(a) => parse_finite_f64_fast(right).map(|b| b - a),
        None => None,
    };

    if let (Some(tol), Some(delta)) = (options.float_tolerance, numeric_delta) {
        let status = if delta.abs() <= tol.abs() {
            CellDiffStatus::Equal
        } else {
            CellDiffStatus::Changed
        };
        return (status, Some(delta));
    }

    let equal = if !options.ignore_case && !options.ignore_whitespace {
        false
    } else if options.ignore_case && !options.ignore_whitespace && left.is_ascii() && right.is_ascii()
    {
        left.eq_ignore_ascii_case(right)
    } else {
        normalize_text(left, options) == normalize_text(right, options)
    };

    let status = if equal {
        CellDiffStatus::Equal
    } else {
        CellDiffStatus::Changed
    };
    (status, numeric_delta)
}

fn composite_key(
    sheet: &TableSheet,
    row_idx: usize,
    key_columns: &[usize],
    options: &TableCompareOptions,
) -> (String, String) {
    let mut map_key = String::new();
    let mut display_key = String::new();

    for (i, &col) in key_columns.iter().enumerate() {
        let raw = sheet.cell(row_idx, col).unwrap_or("");
        let norm = normalize_text_cow(raw, options);
        if i > 0 {
            map_key.push('\x1F');
            display_key.push_str(" | ");
        }
        map_key.push_str(&norm);
        display_key.push_str(raw.trim());
    }

    (map_key, display_key)
}

struct SortKeyCell<'a> {
    num: Option<f64>,
    norm: Cow<'a, str>,
}

impl<'a> SortKeyCell<'a> {
    #[inline]
    fn from_cell(raw: &'a str, options: &TableCompareOptions) -> Self {
        Self {
            num: parse_finite_f64_fast(raw),
            norm: normalize_text_cow(raw, options),
        }
    }

    #[inline]
    fn cmp_cell(&self, other: &Self) -> Ordering {
        if let (Some(fa), Some(fb)) = (self.num, other.num) {
            return fa.total_cmp(&fb);
        }
        self.norm.cmp(&other.norm)
    }
}

fn sort_row_indices(
    sheet: &TableSheet,
    indices: &mut [usize],
    sort_cols: &[usize],
    options: &TableCompareOptions,
) {
    if indices.len() <= 1 || sort_cols.is_empty() {
        return;
    }

    let k = sort_cols.len();
    let mut keyed: Vec<(usize, Vec<SortKeyCell<'_>>)> = Vec::with_capacity(indices.len());
    for &row_idx in indices.iter() {
        let mut cells = Vec::with_capacity(k);
        for &col in sort_cols {
            let raw = sheet.cell(row_idx, col).unwrap_or("");
            cells.push(SortKeyCell::from_cell(raw, options));
        }
        keyed.push((row_idx, cells));
    }

    let desc = options.sort_descending;
    keyed.sort_by(|(a_idx, a_cells), (b_idx, b_cells)| {
        for (ca, cb) in a_cells.iter().zip(b_cells.iter()) {
            let ord = ca.cmp_cell(cb);
            if ord != Ordering::Equal {
                return if desc { ord.reverse() } else { ord };
            }
        }
        a_idx.cmp(b_idx)
    });

    for (dst, (row_idx, _)) in indices.iter_mut().zip(keyed) {
        *dst = row_idx;
    }
}

fn align_by_key_columns(
    left: &TableSheet,
    right: &TableSheet,
    left_indices: &[usize],
    right_indices: &[usize],
    options: &TableCompareOptions,
) -> Vec<(Option<String>, Option<usize>, Option<usize>)> {
    // Map normalized key -> queue of (right_pos_in_sorted, original_right_row_idx).
    // Display keys are stored once per right position so right-only rows reuse them directly.
    let mut right_map: HashMap<String, VecDeque<(usize, usize)>> =
        HashMap::with_capacity(right_indices.len());
    let mut right_display_keys: Vec<Option<String>> = Vec::with_capacity(right_indices.len());

    for (r_pos, &r_idx) in right_indices.iter().enumerate() {
        let (mk, dk) = composite_key(right, r_idx, &options.key_columns, options);
        right_display_keys.push(Some(dk));
        right_map.entry(mk).or_default().push_back((r_pos, r_idx));
    }

    let mut matched_right_positions = vec![false; right_indices.len()];
    type KeyLeftEntry = (Option<String>, Option<usize>, Option<usize>, Option<usize>);
    let mut left_entries: Vec<KeyLeftEntry> = Vec::with_capacity(left_indices.len());

    for &l_idx in left_indices {
        let (mk, dk) = composite_key(left, l_idx, &options.key_columns, options);
        if let Some(queue) = right_map.get_mut(&mk)
            && let Some((r_pos, r_idx)) = queue.pop_front()
        {
            matched_right_positions[r_pos] = true;
            left_entries.push((Some(dk), Some(l_idx), Some(r_idx), Some(r_pos)));
            continue;
        }
        left_entries.push((Some(dk), Some(l_idx), None, None));
    }

    // Interleave right-only rows in their relative right-side positions around matched anchors.
    let mut output: Vec<(Option<String>, Option<usize>, Option<usize>)> =
        Vec::with_capacity(left_indices.len() + right_indices.len());
    let mut next_r_pos = 0usize;

    for (dk, l_idx, r_idx, matched_r_pos) in left_entries {
        if let Some(anchor_r_pos) = matched_r_pos {
            while next_r_pos < anchor_r_pos {
                if !matched_right_positions[next_r_pos] {
                    let ro_idx = right_indices[next_r_pos];
                    let r_dk = right_display_keys[next_r_pos].take().unwrap_or_default();
                    output.push((Some(r_dk), None, Some(ro_idx)));
                    matched_right_positions[next_r_pos] = true;
                }
                next_r_pos += 1;
            }
            if next_r_pos == anchor_r_pos {
                next_r_pos += 1;
            }
        }
        output.push((dk, l_idx, r_idx));
    }

    // Emit any remaining right-only rows after the last anchor.
    while next_r_pos < right_indices.len() {
        if !matched_right_positions[next_r_pos] {
            let ro_idx = right_indices[next_r_pos];
            let r_dk = right_display_keys[next_r_pos].take().unwrap_or_default();
            output.push((Some(r_dk), None, Some(ro_idx)));
            matched_right_positions[next_r_pos] = true;
        }
        next_r_pos += 1;
    }

    if options.sort_before_compare && output.len() > 1 {
        let sort_cols: Vec<usize> = if !options.sort_columns.is_empty() {
            options.sort_columns.clone()
        } else {
            options.key_columns.clone()
        };
        let k = sort_cols.len();
        let mut keyed: Vec<(usize, Vec<SortKeyCell<'_>>)> = Vec::with_capacity(output.len());
        for (pos, entry) in output.iter().enumerate() {
            let mut cells = Vec::with_capacity(k);
            for &col in &sort_cols {
                let raw = entry
                    .1
                    .map(|i| left.cell(i, col).unwrap_or(""))
                    .or_else(|| entry.2.map(|i| right.cell(i, col).unwrap_or("")))
                    .unwrap_or("");
                cells.push(SortKeyCell::from_cell(raw, options));
            }
            keyed.push((pos, cells));
        }

        let desc = options.sort_descending;
        keyed.sort_by(|(_, a_cells), (_, b_cells)| {
            for (ca, cb) in a_cells.iter().zip(b_cells.iter()) {
                let ord = ca.cmp_cell(cb);
                if ord != Ordering::Equal {
                    return if desc { ord.reverse() } else { ord };
                }
            }
            Ordering::Equal
        });

        type AlignedPair = (Option<String>, Option<usize>, Option<usize>);
        let mut slots: Vec<Option<AlignedPair>> = output.into_iter().map(Some).collect();
        output = keyed
            .into_iter()
            .filter_map(|(pos, _)| slots[pos].take())
            .collect();
    }

    output
}

fn align_positionally(
    left_indices: &[usize],
    right_indices: &[usize],
) -> Vec<(Option<String>, Option<usize>, Option<usize>)> {
    let n = left_indices.len().max(right_indices.len());
    let mut pairs = Vec::with_capacity(n);
    for i in 0..n {
        pairs.push((None, left_indices.get(i).copied(), right_indices.get(i).copied()));
    }
    pairs
}

fn encode_row_fingerprint(
    sheet: &TableSheet,
    row_idx: usize,
    visible_cols: &[usize],
    options: &TableCompareOptions,
    buf: &mut Vec<u8>,
) {
    buf.clear();
    let tol_opt = options.float_tolerance.map(f64::abs);
    for &col in visible_cols {
        let raw = sheet.cell(row_idx, col).unwrap_or("");
        if let Some(tol) = tol_opt
            && let Some(num) = parse_finite_f64_fast(raw)
        {
            if tol == 0.0 {
                let canon = if num == 0.0 { 0.0f64 } else { num };
                buf.push(1);
                buf.extend_from_slice(&canon.to_bits().to_le_bytes());
                continue;
            }
            let scaled = (num / tol).round();
            if scaled.is_finite()
                && scaled >= (i64::MIN as f64)
                && scaled < 9_223_372_036_854_775_808.0
            {
                let bucket = scaled as i64;
                buf.push(2);
                buf.extend_from_slice(&bucket.to_le_bytes());
                continue;
            }
        }
        let norm = normalize_text_cow(raw, options);
        buf.push(0);
        buf.extend_from_slice(&(norm.len() as u32).to_le_bytes());
        buf.extend_from_slice(norm.as_bytes());
    }
}

fn align_by_lcs(
    left: &TableSheet,
    right: &TableSheet,
    left_indices: &[usize],
    right_indices: &[usize],
    visible_cols: &[usize],
    options: &TableCompareOptions,
) -> Vec<(Option<String>, Option<usize>, Option<usize>)> {
    let m = left_indices.len();
    let n = right_indices.len();
    if m == 0 || n == 0 {
        return align_positionally(left_indices, right_indices);
    }

    let rows_equal = |li: usize, ri: usize| -> bool {
        visible_cols.iter().all(|&col| {
            let lv = left.cell(li, col).unwrap_or("");
            let rv = right.cell(ri, col).unwrap_or("");
            compare_cell_values(lv, rv, options).0 == CellDiffStatus::Equal
        })
    };

    // For small tables with non-zero float tolerance, exact flat DP handles boundary values
    // spanning `(k + 0.5) * tol` with 100% precision.
    let has_nonzero_tol = options.float_tolerance.is_some_and(|t| t.abs() > 0.0);
    if has_nonzero_tol && m.saturating_mul(n) <= 40_000 {
        let cols = n + 1;
        let mut dp = vec![0u32; (m + 1) * cols];
        for i in (0..m).rev() {
            let row_off = i * cols;
            let next_off = (i + 1) * cols;
            for j in (0..n).rev() {
                if rows_equal(left_indices[i], right_indices[j]) {
                    dp[row_off + j] = dp[next_off + j + 1] + 1;
                } else {
                    dp[row_off + j] = dp[next_off + j].max(dp[row_off + j + 1]);
                }
            }
        }
        let mut pairs = Vec::with_capacity(m.max(n));
        let (mut cur_l, mut cur_r) = (0usize, 0usize);
        let (mut i, mut j) = (0usize, 0usize);
        while i < m && j < n {
            if rows_equal(left_indices[i], right_indices[j]) {
                emit_gap(left_indices, right_indices, cur_l..i, cur_r..j, &mut pairs);
                pairs.push((None, Some(left_indices[i]), Some(right_indices[j])));
                i += 1;
                j += 1;
                cur_l = i;
                cur_r = j;
            } else if dp[(i + 1) * cols + j] >= dp[i * cols + j + 1] {
                i += 1;
            } else {
                j += 1;
            }
        }
        emit_gap(left_indices, right_indices, cur_l..m, cur_r..n, &mut pairs);
        return pairs;
    }

    // O(N + D) linear-space Histogram alignment over losslessly interned row fingerprints.
    let mut intern_table: HashMap<Box<[u8]>, u32> =
        HashMap::with_capacity((m + n).min(131_072));
    let mut next_id = 0u32;
    let mut key_buf: Vec<u8> = Vec::with_capacity(visible_cols.len().saturating_mul(16).max(32));

    let mut intern = |sheet: &TableSheet, row_idx: usize| -> u32 {
        encode_row_fingerprint(sheet, row_idx, visible_cols, options, &mut key_buf);
        if let Some(&id) = intern_table.get(key_buf.as_slice()) {
            id
        } else {
            let id = next_id;
            next_id = next_id.wrapping_add(1);
            intern_table.insert(key_buf.as_slice().into(), id);
            id
        }
    };

    let left_ids: Vec<u32> = left_indices.iter().map(|&li| intern(left, li)).collect();
    let right_ids: Vec<u32> = right_indices.iter().map(|&ri| intern(right, ri)).collect();
    drop(intern_table);

    let ops = lc_diff::diff_slices(DiffAlgorithmKind::Histogram, &left_ids, &right_ids);

    let mut pairs = Vec::with_capacity(m.max(n));
    let (mut cur_l, mut cur_r) = (0usize, 0usize);

    for op in ops {
        if let DiffOp::Equal {
            left: l_range,
            right: r_range,
        } = op
        {
            if !has_nonzero_tol {
                emit_gap(
                    left_indices,
                    right_indices,
                    cur_l..l_range.start,
                    cur_r..r_range.start,
                    &mut pairs,
                );
                for (lp, rp) in l_range.clone().zip(r_range.clone()) {
                    pairs.push((None, Some(left_indices[lp]), Some(right_indices[rp])));
                }
                cur_l = l_range.end;
                cur_r = r_range.end;
            } else {
                for (lp, rp) in l_range.zip(r_range) {
                    if rows_equal(left_indices[lp], right_indices[rp]) {
                        emit_gap(left_indices, right_indices, cur_l..lp, cur_r..rp, &mut pairs);
                        pairs.push((None, Some(left_indices[lp]), Some(right_indices[rp])));
                        cur_l = lp + 1;
                        cur_r = rp + 1;
                    }
                }
            }
        }
    }
    emit_gap(left_indices, right_indices, cur_l..m, cur_r..n, &mut pairs);

    pairs
}

fn emit_gap(
    left_indices: &[usize],
    right_indices: &[usize],
    l_range: std::ops::Range<usize>,
    r_range: std::ops::Range<usize>,
    out: &mut Vec<(Option<String>, Option<usize>, Option<usize>)>,
) {
    let l_len = l_range.end.saturating_sub(l_range.start);
    let r_len = r_range.end.saturating_sub(r_range.start);
    let paired = l_len.min(r_len);

    for k in 0..paired {
        out.push((
            None,
            Some(left_indices[l_range.start + k]),
            Some(right_indices[r_range.start + k]),
        ));
    }
    for k in paired..l_len {
        out.push((None, Some(left_indices[l_range.start + k]), None));
    }
    for k in paired..r_len {
        out.push((None, None, Some(right_indices[r_range.start + k])));
    }
}

/// Export a [`TableSheet`] to RFC 4180 CSV text.
pub fn export_sheet_csv(sheet: &TableSheet) -> DataResult<String> {
    export_sheet_delimited(sheet, b',')
}

/// Export a [`TableSheet`] to tab-separated (TSV) text.
pub fn export_sheet_tsv(sheet: &TableSheet) -> DataResult<String> {
    export_sheet_delimited(sheet, b'\t')
}

/// Export a [`TableSheet`] with a custom delimiter byte.
pub fn export_sheet_delimited(sheet: &TableSheet, delimiter: u8) -> DataResult<String> {
    let mut wtr = csv::WriterBuilder::new()
        .delimiter(delimiter)
        .from_writer(Vec::new());

    if !sheet.headers.is_empty() {
        wtr.write_record(&sheet.headers)?;
    }
    for row in &sheet.rows {
        wtr.write_record(row)?;
    }
    let bytes = wtr
        .into_inner()
        .map_err(|e| DataError::Io(e.into_error()))?;
    String::from_utf8(bytes).map_err(|e| DataError::InvalidOperation(e.to_string()))
}

#[derive(Debug, Clone)]
enum TableEditCommand {
    EditCell {
        side: TableSide,
        sheet: usize,
        row: usize,
        col: usize,
        old_value: String,
        new_value: String,
        old_row_len: usize,
    },
    ReplaceRow {
        side: TableSide,
        sheet: usize,
        row: usize,
        old_row: Vec<String>,
        new_row: Vec<String>,
    },
    InsertRow {
        side: TableSide,
        sheet: usize,
        row: usize,
        values: Vec<String>,
    },
    DeleteRow {
        side: TableSide,
        sheet: usize,
        row: usize,
        values: Vec<String>,
    },
}

/// Interactive stateful table comparison session supporting live cell editing,
/// Left ↔ Right cell & row copying, Undo/Redo, multi-sheet switching, and CSV/TSV export.
#[derive(Debug, Clone)]
pub struct TableCompareSession {
    pub left: TableWorkbook,
    pub right: TableWorkbook,
    pub options: TableCompareOptions,
    undo_stack: Vec<TableEditCommand>,
    redo_stack: Vec<TableEditCommand>,
    left_dirty: bool,
    right_dirty: bool,
}

impl TableCompareSession {
    /// Create a new interactive comparison session from two workbooks.
    pub fn new(left: TableWorkbook, right: TableWorkbook, options: TableCompareOptions) -> Self {
        Self {
            left,
            right,
            options,
            undo_stack: Vec::new(),
            redo_stack: Vec::new(),
            left_dirty: false,
            right_dirty: false,
        }
    }

    /// Open two files from disk and create a session.
    pub fn from_files(
        left_path: impl AsRef<Path>,
        right_path: impl AsRef<Path>,
        options: TableCompareOptions,
    ) -> DataResult<Self> {
        let left = TableWorkbook::from_file(left_path)?;
        let right = TableWorkbook::from_file(right_path)?;
        Ok(Self::new(left, right, options))
    }

    /// Compute the full table diff for the currently active left and right sheets.
    pub fn diff(&self) -> DataResult<TableDiffResult> {
        let left_sheet = self
            .left
            .active_sheet()
            .ok_or_else(|| DataError::SheetNotFound("left workbook has no active sheet".into()))?;
        let right_sheet = self
            .right
            .active_sheet()
            .ok_or_else(|| DataError::SheetNotFound("right workbook has no active sheet".into()))?;
        Ok(compare_tables(left_sheet, right_sheet, &self.options))
    }

    /// Switch the active sheet on the given side.
    pub fn set_active_sheet(&mut self, side: TableSide, index: usize) -> DataResult<()> {
        self.workbook_mut(side).set_active_sheet(index)
    }

    /// Switch the active sheet by name on the given side.
    pub fn set_active_sheet_by_name(&mut self, side: TableSide, name: &str) -> DataResult<()> {
        self.workbook_mut(side).set_active_sheet_by_name(name)
    }

    /// Edit a single cell in the active sheet of `side`, recording an undo entry.
    pub fn edit_cell(
        &mut self,
        side: TableSide,
        row: usize,
        col: usize,
        new_value: String,
    ) -> DataResult<()> {
        let sheet_idx = self.workbook(side).active_sheet_index();
        let sheet = self
            .workbook_mut(side)
            .sheets
            .get_mut(sheet_idx)
            .ok_or_else(|| DataError::SheetNotFound(format!("sheet {sheet_idx}")))?;

        let row_count = sheet.rows.len();
        let target_row = sheet.rows.get_mut(row).ok_or_else(|| {
            DataError::IndexOutOfBounds(format!(
                "row {row} out of range (rows: {row_count})"
            ))
        })?;

        let old_row_len = target_row.len();
        let old_value = target_row.get(col).cloned().unwrap_or_default();
        if old_value == new_value && col < old_row_len {
            return Ok(());
        }

        if col >= target_row.len() {
            target_row.resize(col + 1, String::new());
        }
        target_row[col] = new_value.clone();

        self.record_command(TableEditCommand::EditCell {
            side,
            sheet: sheet_idx,
            row,
            col,
            old_value,
            new_value,
            old_row_len,
        });
        Ok(())
    }

    /// Copy a single cell from `from` side to the opposite side for an aligned row.
    ///
    /// If the destination row does not exist yet (orphan row), inserts a new row containing
    /// the key columns (if configured) plus the copied cell so the row aligns on subsequent diffs.
    pub fn copy_cell(
        &mut self,
        from: TableSide,
        aligned_row: &AlignedTableRow,
        col: usize,
    ) -> DataResult<()> {
        let to = from.opposite();
        let (src_row_idx, dst_row_idx) = match from {
            TableSide::Left => (aligned_row.left_row_index, aligned_row.right_row_index),
            TableSide::Right => (aligned_row.right_row_index, aligned_row.left_row_index),
        };

        let src_row_idx = src_row_idx.ok_or_else(|| {
            DataError::InvalidOperation("source side has no row for copy_cell".into())
        })?;

        let src_sheet = self
            .workbook(from)
            .active_sheet()
            .ok_or_else(|| DataError::SheetNotFound("source active sheet missing".into()))?;
        let val = src_sheet.cell(src_row_idx, col).unwrap_or("").to_string();

        if let Some(target_row_idx) = dst_row_idx {
            self.edit_cell(to, target_row_idx, col, val)
        } else {
            // Create a new row on the destination side populated with key columns + copied cell.
            let dst_cols = self
                .workbook(to)
                .active_sheet()
                .map(TableSheet::column_count)
                .unwrap_or(0)
                .max(col + 1);
            let mut new_row = vec![String::new(); dst_cols];
            for &kc in &self.options.key_columns {
                if kc >= new_row.len() {
                    new_row.resize(kc + 1, String::new());
                }
                new_row[kc] = src_sheet.cell(src_row_idx, kc).unwrap_or("").to_string();
            }
            new_row[col] = val;
            let insert_at = self
                .workbook(to)
                .active_sheet()
                .map(TableSheet::row_count)
                .unwrap_or(0);
            self.insert_row(to, insert_at, new_row)
        }
    }

    /// Copy an entire aligned row from `from` side to the opposite side:
    /// - Both sides present -> replaces destination row values
    /// - Only source present -> inserts source row on destination side
    /// - Only destination present -> deletes destination row
    pub fn copy_row(
        &mut self,
        from: TableSide,
        aligned_row: &AlignedTableRow,
    ) -> DataResult<()> {
        let to = from.opposite();
        let (src_row_idx, dst_row_idx) = match from {
            TableSide::Left => (aligned_row.left_row_index, aligned_row.right_row_index),
            TableSide::Right => (aligned_row.right_row_index, aligned_row.left_row_index),
        };

        match (src_row_idx, dst_row_idx) {
            (Some(s_idx), Some(d_idx)) => {
                let src_row = self
                    .workbook(from)
                    .active_sheet()
                    .and_then(|s| s.rows.get(s_idx))
                    .cloned()
                    .ok_or_else(|| DataError::IndexOutOfBounds(format!("source row {s_idx}")))?;
                let dst_sheet_idx = self.workbook(to).active_sheet_index();
                let dst_sheet = self
                    .workbook_mut(to)
                    .sheets
                    .get_mut(dst_sheet_idx)
                    .ok_or_else(|| DataError::SheetNotFound(format!("sheet {dst_sheet_idx}")))?;
                let old_row = dst_sheet
                    .rows
                    .get(d_idx)
                    .cloned()
                    .ok_or_else(|| DataError::IndexOutOfBounds(format!("dest row {d_idx}")))?;
                dst_sheet.rows[d_idx] = src_row.clone();

                self.record_command(TableEditCommand::ReplaceRow {
                    side: to,
                    sheet: dst_sheet_idx,
                    row: d_idx,
                    old_row,
                    new_row: src_row,
                });
                Ok(())
            }
            (Some(s_idx), None) => {
                let src_row = self
                    .workbook(from)
                    .active_sheet()
                    .and_then(|s| s.rows.get(s_idx))
                    .cloned()
                    .ok_or_else(|| DataError::IndexOutOfBounds(format!("source row {s_idx}")))?;
                let insert_at = self
                    .workbook(to)
                    .active_sheet()
                    .map(TableSheet::row_count)
                    .unwrap_or(0);
                self.insert_row(to, insert_at, src_row)
            }
            (None, Some(d_idx)) => {
                self.delete_row(to, d_idx)?;
                Ok(())
            }
            (None, None) => Ok(()),
        }
    }

    /// Insert a new row at `row_index` in the active sheet of `side`.
    pub fn insert_row(
        &mut self,
        side: TableSide,
        row_index: usize,
        values: Vec<String>,
    ) -> DataResult<()> {
        let sheet_idx = self.workbook(side).active_sheet_index();
        let sheet = self
            .workbook_mut(side)
            .sheets
            .get_mut(sheet_idx)
            .ok_or_else(|| DataError::SheetNotFound(format!("sheet {sheet_idx}")))?;

        if row_index > sheet.rows.len() {
            return Err(DataError::IndexOutOfBounds(format!(
                "insert row {row_index} > len {}",
                sheet.rows.len()
            )));
        }

        sheet.rows.insert(row_index, values.clone());
        self.record_command(TableEditCommand::InsertRow {
            side,
            sheet: sheet_idx,
            row: row_index,
            values,
        });
        Ok(())
    }

    /// Delete row `row_index` from the active sheet of `side`.
    pub fn delete_row(&mut self, side: TableSide, row_index: usize) -> DataResult<Vec<String>> {
        let sheet_idx = self.workbook(side).active_sheet_index();
        let sheet = self
            .workbook_mut(side)
            .sheets
            .get_mut(sheet_idx)
            .ok_or_else(|| DataError::SheetNotFound(format!("sheet {sheet_idx}")))?;

        if row_index >= sheet.rows.len() {
            return Err(DataError::IndexOutOfBounds(format!(
                "delete row {row_index} >= len {}",
                sheet.rows.len()
            )));
        }

        let removed = sheet.rows.remove(row_index);
        self.record_command(TableEditCommand::DeleteRow {
            side,
            sheet: sheet_idx,
            row: row_index,
            values: removed.clone(),
        });
        Ok(removed)
    }

    /// Undo the most recent edit or copy operation.
    pub fn undo(&mut self) -> bool {
        let Some(cmd) = self.undo_stack.pop() else {
            return false;
        };
        match &cmd {
            TableEditCommand::EditCell {
                side,
                sheet,
                row,
                col,
                old_value,
                old_row_len,
                ..
            } => {
                if let Some(r) = self
                    .workbook_mut(*side)
                    .sheets
                    .get_mut(*sheet)
                    .and_then(|s| s.rows.get_mut(*row))
                {
                    if *col < *old_row_len {
                        r[*col] = old_value.clone();
                    }
                    r.truncate(*old_row_len);
                }
                self.mark_dirty(*side);
            }
            TableEditCommand::ReplaceRow {
                side,
                sheet,
                row,
                old_row,
                ..
            } => {
                if let Some(s) = self.workbook_mut(*side).sheets.get_mut(*sheet)
                    && *row < s.rows.len()
                {
                    s.rows[*row] = old_row.clone();
                }
                self.mark_dirty(*side);
            }
            TableEditCommand::InsertRow {
                side, sheet, row, ..
            } => {
                if let Some(s) = self.workbook_mut(*side).sheets.get_mut(*sheet)
                    && *row < s.rows.len()
                {
                    s.rows.remove(*row);
                }
                self.mark_dirty(*side);
            }
            TableEditCommand::DeleteRow {
                side,
                sheet,
                row,
                values,
            } => {
                if let Some(s) = self.workbook_mut(*side).sheets.get_mut(*sheet)
                    && *row <= s.rows.len()
                {
                    s.rows.insert(*row, values.clone());
                }
                self.mark_dirty(*side);
            }
        }
        self.redo_stack.push(cmd);
        true
    }

    /// Redo the most recently undone edit or copy operation.
    pub fn redo(&mut self) -> bool {
        let Some(cmd) = self.redo_stack.pop() else {
            return false;
        };
        match &cmd {
            TableEditCommand::EditCell {
                side,
                sheet,
                row,
                col,
                new_value,
                ..
            } => {
                if let Some(r) = self
                    .workbook_mut(*side)
                    .sheets
                    .get_mut(*sheet)
                    .and_then(|s| s.rows.get_mut(*row))
                {
                    if *col >= r.len() {
                        r.resize(*col + 1, String::new());
                    }
                    r[*col] = new_value.clone();
                }
                self.mark_dirty(*side);
            }
            TableEditCommand::ReplaceRow {
                side,
                sheet,
                row,
                new_row,
                ..
            } => {
                if let Some(s) = self.workbook_mut(*side).sheets.get_mut(*sheet)
                    && *row < s.rows.len()
                {
                    s.rows[*row] = new_row.clone();
                }
                self.mark_dirty(*side);
            }
            TableEditCommand::InsertRow {
                side,
                sheet,
                row,
                values,
            } => {
                if let Some(s) = self.workbook_mut(*side).sheets.get_mut(*sheet)
                    && *row <= s.rows.len()
                {
                    s.rows.insert(*row, values.clone());
                }
                self.mark_dirty(*side);
            }
            TableEditCommand::DeleteRow {
                side, sheet, row, ..
            } => {
                if let Some(s) = self.workbook_mut(*side).sheets.get_mut(*sheet)
                    && *row < s.rows.len()
                {
                    s.rows.remove(*row);
                }
                self.mark_dirty(*side);
            }
        }
        self.undo_stack.push(cmd);
        true
    }

    pub fn can_undo(&self) -> bool {
        !self.undo_stack.is_empty()
    }

    pub fn can_redo(&self) -> bool {
        !self.redo_stack.is_empty()
    }

    pub fn is_dirty(&self, side: TableSide) -> bool {
        match side {
            TableSide::Left => self.left_dirty,
            TableSide::Right => self.right_dirty,
        }
    }

    /// Export active sheet of `side` to CSV string.
    pub fn export_csv(&self, side: TableSide) -> DataResult<String> {
        self.export_delimited(side, b',')
    }

    /// Export active sheet of `side` to TSV string.
    pub fn export_tsv(&self, side: TableSide) -> DataResult<String> {
        self.export_delimited(side, b'\t')
    }

    /// Export active sheet of `side` using a custom delimiter.
    pub fn export_delimited(&self, side: TableSide, delimiter: u8) -> DataResult<String> {
        let sheet = self
            .workbook(side)
            .active_sheet()
            .ok_or_else(|| DataError::SheetNotFound("active sheet missing".into()))?;
        export_sheet_delimited(sheet, delimiter)
    }

    /// Export and save active sheet of `side` to disk as CSV/TSV, clearing dirty flag.
    pub fn save_delimited(
        &mut self,
        side: TableSide,
        path: impl AsRef<Path>,
        delimiter: u8,
    ) -> DataResult<()> {
        let content = self.export_delimited(side, delimiter)?;
        let path = path.as_ref();
        std::fs::write(path, content).map_err(|e| DataError::io_path(path, e))?;
        match side {
            TableSide::Left => self.left_dirty = false,
            TableSide::Right => self.right_dirty = false,
        }
        Ok(())
    }

    fn workbook(&self, side: TableSide) -> &TableWorkbook {
        match side {
            TableSide::Left => &self.left,
            TableSide::Right => &self.right,
        }
    }

    fn workbook_mut(&mut self, side: TableSide) -> &mut TableWorkbook {
        match side {
            TableSide::Left => &mut self.left,
            TableSide::Right => &mut self.right,
        }
    }

    fn mark_dirty(&mut self, side: TableSide) {
        match side {
            TableSide::Left => self.left_dirty = true,
            TableSide::Right => self.right_dirty = true,
        }
    }

    fn record_command(&mut self, cmd: TableEditCommand) {
        let side = match &cmd {
            TableEditCommand::EditCell { side, .. }
            | TableEditCommand::ReplaceRow { side, .. }
            | TableEditCommand::InsertRow { side, .. }
            | TableEditCommand::DeleteRow { side, .. } => *side,
        };
        self.undo_stack.push(cmd);
        self.redo_stack.clear();
        self.mark_dirty(side);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use zip::write::SimpleFileOptions;

    /// Build a genuine minimal multi-sheet `.xlsx` OOXML archive in memory.
    fn build_minimal_xlsx(sheets: &[(&str, Vec<Vec<&str>>)]) -> Vec<u8> {
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut zip = zip::ZipWriter::new(&mut cursor);
            let opts = SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated);

            // [Content_Types].xml
            let mut content_types = String::from(
                r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>"#,
            );
            for idx in 1..=sheets.len() {
                content_types.push_str(&format!(
                    "\n  <Override PartName=\"/xl/worksheets/sheet{idx}.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml\"/>"
                ));
            }
            content_types.push_str("\n</Types>");
            zip.start_file("[Content_Types].xml", opts).unwrap();
            zip.write_all(content_types.as_bytes()).unwrap();

            // _rels/.rels
            zip.start_file("_rels/.rels", opts).unwrap();
            zip.write_all(
                br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>
</Relationships>"#,
            )
            .unwrap();

            // xl/workbook.xml
            let mut wb_xml = String::from(
                r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
  <sheets>"#,
            );
            for (idx, (name, _)) in sheets.iter().enumerate() {
                let n = idx + 1;
                wb_xml.push_str(&format!(
                    "\n    <sheet name=\"{name}\" sheetId=\"{n}\" r:id=\"rId{n}\"/>"
                ));
            }
            wb_xml.push_str("\n  </sheets>\n</workbook>");
            zip.start_file("xl/workbook.xml", opts).unwrap();
            zip.write_all(wb_xml.as_bytes()).unwrap();

            // xl/_rels/workbook.xml.rels
            let mut wb_rels = String::from(
                r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">"#,
            );
            for idx in 1..=sheets.len() {
                wb_rels.push_str(&format!(
                    "\n  <Relationship Id=\"rId{idx}\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet\" Target=\"worksheets/sheet{idx}.xml\"/>"
                ));
            }
            wb_rels.push_str("\n</Relationships>");
            zip.start_file("xl/_rels/workbook.xml.rels", opts).unwrap();
            zip.write_all(wb_rels.as_bytes()).unwrap();

            // xl/worksheets/sheetN.xml
            for (idx, (_, rows)) in sheets.iter().enumerate() {
                let n = idx + 1;
                let mut sheet_xml = String::from(
                    r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <sheetData>"#,
                );
                for (r_idx, row) in rows.iter().enumerate() {
                    let row_num = r_idx + 1;
                    sheet_xml.push_str(&format!("\n    <row r=\"{row_num}\">"));
                    for (c_idx, val) in row.iter().enumerate() {
                        let col_letter = (b'A' + c_idx as u8) as char;
                        let cell_ref = format!("{col_letter}{row_num}");
                        if val.parse::<f64>().is_ok() {
                            sheet_xml.push_str(&format!(
                                "<c r=\"{cell_ref}\"><v>{val}</v></c>"
                            ));
                        } else {
                            sheet_xml.push_str(&format!(
                                "<c r=\"{cell_ref}\" t=\"inlineStr\"><is><t>{val}</t></is></c>"
                            ));
                        }
                    }
                    sheet_xml.push_str("</row>");
                }
                sheet_xml.push_str("\n  </sheetData>\n</worksheet>");
                zip.start_file(format!("xl/worksheets/sheet{n}.xml"), opts)
                    .unwrap();
                zip.write_all(sheet_xml.as_bytes()).unwrap();
            }

            zip.finish().unwrap();
        }
        cursor.into_inner()
    }

    #[test]
    fn auto_detects_csv_tsv_semicolon_delimiters() {
        let csv_wb = TableWorkbook::from_delimited_str(
            "id,name,notes\n1,Alice,\"a;b,c\"\n2,Bob,ok\n",
            None,
            true,
        )
        .unwrap();
        assert_eq!(csv_wb.delimiter, Some(b','));
        assert_eq!(csv_wb.format, TableFormat::Csv);
        assert_eq!(csv_wb.active_sheet().unwrap().cell(0, 2), Some("a;b,c"));

        let tsv_wb = TableWorkbook::from_delimited_str(
            "id\tname\tscore\n10\tCarol\t98.5\n",
            None,
            true,
        )
        .unwrap();
        assert_eq!(tsv_wb.delimiter, Some(b'\t'));
        assert_eq!(tsv_wb.format, TableFormat::Tsv);
        assert_eq!(tsv_wb.active_sheet().unwrap().cell(0, 2), Some("98.5"));

        let semi_wb =
            TableWorkbook::from_delimited_str("id;city;pop\n1;Berlin;3700000\n", None, true)
                .unwrap();
        assert_eq!(semi_wb.delimiter, Some(b';'));
    }

    #[test]
    fn key_column_matching_and_float_tolerance() {
        let left = TableWorkbook::from_delimited_str(
            "id,region,price,status\n101,US,19.990001,Active\n102,EU,42.50,Active\n103,APAC,10.00,Pending\n",
            None,
            true,
        )
        .unwrap();
        // Rows are reordered, row 102 missing, row 104 added, row 101 price differs by 2e-6
        let right = TableWorkbook::from_delimited_str(
            "id,region,price,status\n103,APAC,10.00,Done\n104,LATAM,5.00,Active\n101,us,19.990003,active\n",
            None,
            true,
        )
        .unwrap();

        let opts = TableCompareOptions {
            key_columns: vec![0, 1], // composite key: (id, region)
            float_tolerance: Some(1e-5),
            ignore_case: true,
            ..Default::default()
        };

        let diff = compare_tables(
            left.active_sheet().unwrap(),
            right.active_sheet().unwrap(),
            &opts,
        );

        assert_eq!(diff.stats.total_rows, 4);
        assert_eq!(diff.stats.equal_rows, 1); // 101 matched within 1e-5 & case-insensitive!
        assert_eq!(diff.stats.changed_rows, 1); // 103 status Pending -> Done
        assert_eq!(diff.stats.left_only_rows, 1); // 102
        assert_eq!(diff.stats.right_only_rows, 1); // 104

        let row_101 = diff
            .rows
            .iter()
            .find(|r| r.row_key.as_deref() == Some("101 | US"))
            .unwrap();
        assert_eq!(row_101.status, RowDiffStatus::Equal);
        assert!(row_101.cells[2].numeric_delta.unwrap().abs() < 1e-5);

        let row_103 = diff
            .rows
            .iter()
            .find(|r| r.row_key.as_deref() == Some("103 | APAC"))
            .unwrap();
        assert_eq!(row_103.status, RowDiffStatus::Changed);
        assert_eq!(row_103.cells[3].status, CellDiffStatus::Changed);
    }

    #[test]
    fn column_hiding_reordering_sort_and_lcs_fallback() {
        let left = TableWorkbook::from_delimited_str(
            "id,secret,name\n2,x,Bob\n1,y,Alice\n3,z,Carol\n",
            None,
            true,
        )
        .unwrap();
        let right = TableWorkbook::from_delimited_str(
            "id,secret,name\n1,DIFFERENT,Alice\n3,DIFFERENT,Carol\n4,w,Dave\n",
            None,
            true,
        )
        .unwrap();

        let opts = TableCompareOptions {
            hidden_columns: vec![1], // hide `secret`
            column_order: Some(vec![2, 0]),
            sort_before_compare: true,
            sort_columns: vec![0],
            alignment_mode: RowAlignmentMode::Lcs,
            ..Default::default()
        };

        let diff = compare_tables(
            left.active_sheet().unwrap(),
            right.active_sheet().unwrap(),
            &opts,
        );

        assert_eq!(diff.visible_column_indices, vec![2, 0]);
        assert_eq!(diff.headers, vec!["name", "id"]);
        // Alice (1) and Carol (3) match via LCS despite hidden `secret` differing!
        assert_eq!(diff.stats.equal_rows, 2);
        assert_eq!(diff.stats.left_only_rows, 1); // Bob (2)
        assert_eq!(diff.stats.right_only_rows, 1); // Dave (4)
    }

    #[test]
    fn real_multi_sheet_xlsx_fixture_and_editing_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let left_path = dir.path().join("left.xlsx");
        let right_path = dir.path().join("right.xlsx");

        let left_bytes = build_minimal_xlsx(&[
            (
                "Summary",
                vec![
                    vec!["Metric", "Value"],
                    vec!["Revenue", "1200.5"],
                    vec!["Users", "400"],
                ],
            ),
            (
                "Products",
                vec![
                    vec!["SKU", "Name", "Price"],
                    vec!["A1", "Keyboard", "99.99"],
                    vec!["B2", "Mouse", "49.5"],
                ],
            ),
        ]);
        let right_bytes = build_minimal_xlsx(&[
            (
                "Summary",
                vec![
                    vec!["Metric", "Value"],
                    vec!["Revenue", "1200.5001"],
                    vec!["Users", "450"],
                ],
            ),
            (
                "Products",
                vec![
                    vec!["SKU", "Name", "Price"],
                    vec!["B2", "Mouse", "49.5"],
                    vec!["A1", "Keyboard Pro", "109.99"],
                    vec!["C3", "Monitor", "399"],
                ],
            ),
        ]);

        std::fs::write(&left_path, &left_bytes).unwrap();
        std::fs::write(&right_path, &right_bytes).unwrap();

        let opts = TableCompareOptions {
            key_columns: vec![0],
            float_tolerance: Some(0.01),
            ..Default::default()
        };

        let mut session = TableCompareSession::from_files(&left_path, &right_path, opts).unwrap();
        assert_eq!(session.left.sheet_names(), vec!["Summary", "Products"]);
        assert_eq!(session.right.sheet_names(), vec!["Summary", "Products"]);

        // Sheet 0 (Summary): Revenue within 0.01 tolerance -> Equal; Users 400 vs 450 -> Changed
        let summary_diff = session.diff().unwrap();
        assert_eq!(summary_diff.stats.equal_rows, 1);
        assert_eq!(summary_diff.stats.changed_rows, 1);

        // Switch both sides to "Products"
        session
            .set_active_sheet_by_name(TableSide::Left, "Products")
            .unwrap();
        session
            .set_active_sheet_by_name(TableSide::Right, "Products")
            .unwrap();
        let prod_diff = session.diff().unwrap();
        assert_eq!(prod_diff.stats.equal_rows, 1); // B2 Mouse (reordered!)
        assert_eq!(prod_diff.stats.changed_rows, 1); // A1 Keyboard -> Keyboard Pro
        assert_eq!(prod_diff.stats.right_only_rows, 1); // C3 Monitor

        // Live edit + copy row right->left + undo/redo + CSV/TSV export
        let c3_row = prod_diff
            .rows
            .iter()
            .find(|r| r.row_key.as_deref() == Some("C3"))
            .unwrap()
            .clone();
        session.copy_row(TableSide::Right, &c3_row).unwrap();
        assert!(session.is_dirty(TableSide::Left));
        assert_eq!(session.diff().unwrap().stats.right_only_rows, 0);

        // Edit A1 on left to match right
        session
            .edit_cell(TableSide::Left, 0, 1, "Keyboard Pro".into())
            .unwrap();
        session
            .edit_cell(TableSide::Left, 0, 2, "109.99".into())
            .unwrap();
        let after_edit = session.diff().unwrap();
        assert_eq!(after_edit.stats.changed_rows, 0);
        assert_eq!(after_edit.stats.equal_rows, 3);

        // Undo & redo check
        assert!(session.can_undo());
        assert!(session.undo());
        assert_eq!(session.diff().unwrap().stats.changed_rows, 1);
        assert!(session.can_redo());
        assert!(session.redo());
        assert_eq!(session.diff().unwrap().stats.changed_rows, 0);

        // CSV & TSV export verification
        let exported_csv = session.export_csv(TableSide::Left).unwrap();
        assert!(exported_csv.contains("SKU,Name,Price"));
        assert!(exported_csv.contains("C3,Monitor,399"));

        let exported_tsv = session.export_tsv(TableSide::Left).unwrap();
        assert!(exported_tsv.contains("SKU\tName\tPrice"));
        assert!(exported_tsv.contains("A1\tKeyboard Pro\t109.99"));
    }

    #[test]
    fn duplicate_keys_ignore_whitespace_copy_cell_and_save_roundtrip() {
        let left = TableWorkbook::from_delimited_str(
            "k,val\nA,  hello   world  \nA,second\nB,only_left\n",
            None,
            true,
        )
        .unwrap();
        let right = TableWorkbook::from_delimited_str(
            "k,val\nA,hello world\nA,second_mod\n",
            None,
            true,
        )
        .unwrap();

        let opts = TableCompareOptions {
            key_columns: vec![0],
            ignore_whitespace: true,
            ..Default::default()
        };
        let mut session = TableCompareSession::new(left, right, opts);
        let diff = session.diff().unwrap();

        // First "A" matches under ignore_whitespace, second "A" is Changed, "B" is LeftOnly
        assert_eq!(diff.stats.equal_rows, 1);
        assert_eq!(diff.stats.changed_rows, 1);
        assert_eq!(diff.stats.left_only_rows, 1);

        // Copy single cell from changed row Left -> Right
        let changed_row = diff
            .rows
            .iter()
            .find(|r| r.status == RowDiffStatus::Changed)
            .unwrap()
            .clone();
        session.copy_cell(TableSide::Left, &changed_row, 1).unwrap();
        assert_eq!(session.diff().unwrap().stats.changed_rows, 0);

        // Copy cell from orphan row B Left -> Right inserts keyed row on right
        let orphan = diff
            .rows
            .iter()
            .find(|r| r.status == RowDiffStatus::LeftOnly)
            .unwrap()
            .clone();
        session.copy_cell(TableSide::Left, &orphan, 1).unwrap();
        assert_eq!(session.diff().unwrap().stats.left_only_rows, 0);
        assert_eq!(session.diff().unwrap().stats.equal_rows, 3);

        // Save to disk and reload
        let dir = tempfile::tempdir().unwrap();
        let out_csv = dir.path().join("saved.csv");
        session
            .save_delimited(TableSide::Right, &out_csv, b',')
            .unwrap();
        assert!(!session.is_dirty(TableSide::Right));
        let reloaded = TableWorkbook::from_file(&out_csv).unwrap();
        assert_eq!(reloaded.active_sheet().unwrap().row_count(), 3);

        // Report section conversion + clean out-of-bounds error handling
        let report_sec = diff.to_report_section(Some("Main".into()));
        assert!(matches!(report_sec, ReportSection::TableDiff { .. }));
        assert!(session.set_active_sheet(TableSide::Left, 99).is_err());
        assert!(session.edit_cell(TableSide::Left, 99, 0, "x".into()).is_err());
    }

    #[test]
    fn histogram_lcs_handles_10k_rows_without_oom_and_preserves_alignment() {
        use std::time::Instant;

        let n = 10_000usize;
        let headers = vec!["id".into(), "name".into(), "dept".into(), "score".into()];
        let mut left_rows = Vec::with_capacity(n);
        let mut right_rows = Vec::with_capacity(n + 1);

        let deleted_left = [1_000usize, 5_000usize];
        let modified_rows = [500usize, 1_500, 3_500, 6_500, 8_500];
        let insert_before = [2_500usize, 7_000, 9_000];

        for i in 0..n {
            let row = vec![
                i.to_string(),
                format!("user_{i}"),
                format!("dept_{}", i % 17),
                format!("{}.25", i % 100),
            ];
            left_rows.push(row.clone());

            if insert_before.contains(&i) {
                right_rows.push(vec![
                    format!("ins_{i}"),
                    "new_user".into(),
                    "ops".into(),
                    "99.5".into(),
                ]);
            }
            if deleted_left.contains(&i) {
                continue;
            }
            if modified_rows.contains(&i) {
                let mut m = row;
                m[1] = format!("user_{i}_edited");
                right_rows.push(m);
            } else {
                right_rows.push(row);
            }
        }

        let left_sheet = TableSheet::new("L", headers.clone(), left_rows);
        let right_sheet = TableSheet::new("R", headers, right_rows);

        let opts = TableCompareOptions {
            alignment_mode: RowAlignmentMode::Lcs,
            ..Default::default()
        };

        let t0 = Instant::now();
        let diff = compare_tables(&left_sheet, &right_sheet, &opts);
        let elapsed = t0.elapsed();

        assert_eq!(diff.stats.equal_rows, n - deleted_left.len() - modified_rows.len());
        assert_eq!(diff.stats.changed_rows, modified_rows.len());
        assert_eq!(diff.stats.left_only_rows, deleted_left.len());
        assert_eq!(diff.stats.right_only_rows, insert_before.len());
        assert!(
            elapsed.as_secs() < 5,
            "10k-row Histogram LCS should finish quickly without OOM, took {elapsed:?}"
        );
    }

    #[test]
    fn lcs_with_float_tolerance_and_schwartzian_sort_and_right_only_keys() {
        // Test LCS alignment with float_tolerance across boundary values + shifted row
        let left = TableWorkbook::from_delimited_str(
            "k,v\nA,1.000\nB,2.0049\nC,3.000\n",
            None,
            true,
        )
        .unwrap();
        let right = TableWorkbook::from_delimited_str(
            "k,v\nA,1.000\nX,9.999\nB,2.0051\nC,3.000\n",
            None,
            true,
        )
        .unwrap();
        let diff = compare_tables(
            left.active_sheet().unwrap(),
            right.active_sheet().unwrap(),
            &TableCompareOptions {
                alignment_mode: RowAlignmentMode::Lcs,
                float_tolerance: Some(0.01),
                ..Default::default()
            },
        );
        assert_eq!(diff.stats.equal_rows, 3);
        assert_eq!(diff.stats.right_only_rows, 1);

        // Test Schwartzian sort on mixed numeric/text keys + right-only display key reuse
        let l2 = TableWorkbook::from_delimited_str(
            "id,val\n10,ten\n2,two\nalpha,str\n",
            None,
            true,
        )
        .unwrap();
        let r2 = TableWorkbook::from_delimited_str(
            "id,val\n1,one\n2,two\n10,ten\n20,twenty\n",
            None,
            true,
        )
        .unwrap();
        let diff2 = compare_tables(
            l2.active_sheet().unwrap(),
            r2.active_sheet().unwrap(),
            &TableCompareOptions {
                key_columns: vec![0],
                sort_before_compare: true,
                ..Default::default()
            },
        );
        let keys: Vec<&str> = diff2
            .rows
            .iter()
            .filter_map(|r| r.row_key.as_deref())
            .collect();
        assert_eq!(keys, vec!["1", "2", "10", "20", "alpha"]);
        assert_eq!(diff2.stats.equal_rows, 2);
        assert_eq!(diff2.stats.left_only_rows, 1);
        assert_eq!(diff2.stats.right_only_rows, 2);
    }
}
