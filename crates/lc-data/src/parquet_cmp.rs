//! Pure-Rust Apache Parquet (`.parquet`) schema evolution diff and bounded/sampled table
//! loader powered by the `parquet` crate (with Snappy, Gzip/flate2, and Zstd codecs).
//!
//! Provides:
//! - [`ParquetSchemaDiff`]: detects column `Added`, `Removed`, `PhysicalTypeChanged`,
//!   `LogicalTypeChanged`, and `NullabilityChanged` along with row-group & total row deltas.
//! - Bounded / strided row loading converting Parquet [`Field`] records cleanly into a
//!   [`TableWorkbook`] / [`TableSheet`] so `TableView` can compare Parquet datasets with
//!   key-column matching and numeric float tolerance.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs::File;
use std::path::Path;

use bytes::Bytes;
use parquet::basic::{ConvertedType, Repetition};
use parquet::file::metadata::{ParquetMetaData, ParquetMetaDataReader};
use parquet::file::reader::{ChunkReader, FileReader, SerializedFileReader};
use parquet::record::{Field, List, Map, Row};
use serde::{Deserialize, Serialize};
use serde_json::{Map as JsonMap, Value as JsonValue};

use crate::error::{DataError, DataResult};
use crate::table::{
    TableCompareOptions, TableDiffResult, TableFormat, TableSheet, TableWorkbook, compare_tables,
};

/// Default maximum rows loaded from a Parquet dataset into [`TableWorkbook`].
pub const DEFAULT_PARQUET_MAX_ROWS: usize = 50_000;

/// Returns `true` if `path_or_ext` represents a Parquet file (`.parquet`, `.parq`).
pub fn is_parquet_extension(path_or_ext: &str) -> bool {
    let ext = Path::new(path_or_ext)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or(path_or_ext)
        .trim_start_matches('.')
        .to_ascii_lowercase();
    matches!(ext.as_str(), "parquet" | "parq")
}

/// Sniff Apache Parquet `PAR1` header and footer magic bytes.
pub fn is_parquet_magic(bytes: &[u8]) -> bool {
    bytes.len() >= 12 && bytes.starts_with(b"PAR1") && bytes.ends_with(b"PAR1")
}

/// Column-level schema metadata extracted from a Parquet file footer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParquetColumnSchema {
    pub name: String,
    pub path: String,
    pub physical_type: String,
    pub logical_type: Option<String>,
    pub repetition: String,
    pub nullable: bool,
}

/// High-level structural summary of a Parquet file footer (row groups, rows, schema).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParquetFileSummary {
    pub file_name: Option<String>,
    pub num_row_groups: usize,
    pub total_rows: i64,
    pub created_by: Option<String>,
    pub format_version: i32,
    pub columns: Vec<ParquetColumnSchema>,
}

/// Specific schema evolution change detected on a Parquet column.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ParquetColumnChangeKind {
    Added,
    Removed,
    PhysicalTypeChanged,
    LogicalTypeChanged,
    NullabilityChanged,
}

/// A single column schema difference entry inside [`ParquetSchemaDiff`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParquetColumnSchemaDiff {
    pub column_name: String,
    pub kind: ParquetColumnChangeKind,
    pub left: Option<ParquetColumnSchema>,
    pub right: Option<ParquetColumnSchema>,
}

/// Schema evolution & row-group metadata diff between two Apache Parquet files.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParquetSchemaDiff {
    pub left_summary: ParquetFileSummary,
    pub right_summary: ParquetFileSummary,
    pub row_group_delta: i64,
    pub total_row_delta: i64,
    pub column_changes: Vec<ParquetColumnSchemaDiff>,
    pub is_schema_identical: bool,
}

/// Configuration for bounded / sampled Parquet row loading into [`TableWorkbook`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ParquetLoadOptions {
    /// Maximum number of rows to load into the resulting [`TableSheet`] (`0` = unbounded).
    pub max_rows: usize,
    /// Sampling stride (`1` = every row, `N` = every N-th row).
    pub stride: usize,
    /// Sheet name assigned to the resulting [`TableSheet`].
    pub sheet_name: String,
}

impl Default for ParquetLoadOptions {
    fn default() -> Self {
        Self {
            max_rows: DEFAULT_PARQUET_MAX_ROWS,
            stride: 1,
            sheet_name: "Parquet".to_string(),
        }
    }
}

/// Loaded Parquet workbook paired with file footer metadata and truncation indicator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParquetLoadResult {
    pub summary: ParquetFileSummary,
    pub workbook: TableWorkbook,
    pub loaded_rows: usize,
    pub truncated: bool,
}

/// Combined Parquet Schema Evolution + Tabular Row Diff output.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ParquetCompareResult {
    pub schema_diff: ParquetSchemaDiff,
    pub table_diff: TableDiffResult,
    pub left_loaded_rows: usize,
    pub right_loaded_rows: usize,
    pub left_truncated: bool,
    pub right_truncated: bool,
}

/// Inspect Parquet footer metadata (row groups, total rows, column schemas) from disk without
/// decoding row payloads.
pub fn inspect_parquet_file(path: impl AsRef<Path>) -> DataResult<ParquetFileSummary> {
    let path = path.as_ref();
    let file = File::open(path).map_err(|e| DataError::io_path(path, e))?;
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .map(str::to_string);
    let meta = ParquetMetaDataReader::new()
        .parse_and_finish(&file)
        .map_err(|e| DataError::Parquet(format!("failed to read '{}': {e}", path.display())))?;
    Ok(extract_summary_from_metadata(&meta, name))
}

/// Inspect Parquet footer metadata directly from in-memory bytes without copying row groups.
pub fn inspect_parquet_bytes(
    bytes: &[u8],
    file_name: Option<String>,
) -> DataResult<ParquetFileSummary> {
    if bytes.len() < 12 || !bytes.starts_with(b"PAR1") || !bytes.ends_with(b"PAR1") {
        return Err(DataError::Parquet(
            "invalid parquet buffer: missing PAR1 header/footer magic".into(),
        ));
    }
    let n = bytes.len();
    let footer_len = u32::from_le_bytes([
        bytes[n - 8],
        bytes[n - 7],
        bytes[n - 6],
        bytes[n - 5],
    ]) as usize;
    if footer_len > n - 12 {
        return Err(DataError::Parquet(format!(
            "invalid parquet footer length {footer_len} for {n}-byte buffer"
        )));
    }
    let footer_slice = &bytes[n - 8 - footer_len..n - 8];
    let meta = ParquetMetaDataReader::decode_metadata(footer_slice)
        .map_err(|e| DataError::Parquet(format!("failed to parse parquet footer metadata: {e}")))?;
    Ok(extract_summary_from_metadata(&meta, file_name))
}

/// Compute a [`ParquetSchemaDiff`] between two inspected [`ParquetFileSummary`] headers.
pub fn diff_parquet_schemas(
    left: &ParquetFileSummary,
    right: &ParquetFileSummary,
) -> ParquetSchemaDiff {
    let left_map: BTreeMap<&str, &ParquetColumnSchema> = left
        .columns
        .iter()
        .map(|c| (c.path.as_str(), c))
        .collect();
    let right_map: BTreeMap<&str, &ParquetColumnSchema> = right
        .columns
        .iter()
        .map(|c| (c.path.as_str(), c))
        .collect();

    // Preserve left column order, then append any right-only columns in order.
    let mut ordered_paths: Vec<&str> = Vec::with_capacity(left.columns.len() + right.columns.len());
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    for c in &left.columns {
        if seen.insert(c.path.as_str()) {
            ordered_paths.push(c.path.as_str());
        }
    }
    for c in &right.columns {
        if seen.insert(c.path.as_str()) {
            ordered_paths.push(c.path.as_str());
        }
    }

    let mut column_changes = Vec::new();
    for path in ordered_paths {
        match (left_map.get(path), right_map.get(path)) {
            (Some(&lc), None) => {
                column_changes.push(ParquetColumnSchemaDiff {
                    column_name: path.to_string(),
                    kind: ParquetColumnChangeKind::Removed,
                    left: Some(lc.clone()),
                    right: None,
                });
            }
            (None, Some(&rc)) => {
                column_changes.push(ParquetColumnSchemaDiff {
                    column_name: path.to_string(),
                    kind: ParquetColumnChangeKind::Added,
                    left: None,
                    right: Some(rc.clone()),
                });
            }
            (Some(&lc), Some(&rc)) => {
                if lc.physical_type != rc.physical_type {
                    column_changes.push(ParquetColumnSchemaDiff {
                        column_name: path.to_string(),
                        kind: ParquetColumnChangeKind::PhysicalTypeChanged,
                        left: Some(lc.clone()),
                        right: Some(rc.clone()),
                    });
                }
                if lc.logical_type != rc.logical_type {
                    column_changes.push(ParquetColumnSchemaDiff {
                        column_name: path.to_string(),
                        kind: ParquetColumnChangeKind::LogicalTypeChanged,
                        left: Some(lc.clone()),
                        right: Some(rc.clone()),
                    });
                }
                if lc.nullable != rc.nullable {
                    column_changes.push(ParquetColumnSchemaDiff {
                        column_name: path.to_string(),
                        kind: ParquetColumnChangeKind::NullabilityChanged,
                        left: Some(lc.clone()),
                        right: Some(rc.clone()),
                    });
                }
            }
            (None, None) => {}
        }
    }

    let is_schema_identical = column_changes.is_empty();
    ParquetSchemaDiff {
        row_group_delta: right.num_row_groups as i64 - left.num_row_groups as i64,
        total_row_delta: right.total_rows - left.total_rows,
        left_summary: left.clone(),
        right_summary: right.clone(),
        column_changes,
        is_schema_identical,
    }
}

/// Compare schemas and row-group metadata of two `.parquet` files on disk (footer-only,
/// without decoding row groups).
pub fn compare_parquet_schemas_files(
    left_path: impl AsRef<Path>,
    right_path: impl AsRef<Path>,
) -> DataResult<ParquetSchemaDiff> {
    let left = inspect_parquet_file(left_path)?;
    let right = inspect_parquet_file(right_path)?;
    Ok(diff_parquet_schemas(&left, &right))
}

/// Footer-only schema evolution diff between two `.parquet` files on disk, avoiding row
/// decoding when the caller already loaded tabular rows separately.
pub fn compare_parquet_schemas_only(
    left_path: impl AsRef<Path>,
    right_path: impl AsRef<Path>,
) -> DataResult<ParquetSchemaDiff> {
    compare_parquet_schemas_files(left_path, right_path)
}

/// Compare schemas and row-group metadata of two in-memory `.parquet` buffers.
pub fn compare_parquet_schemas_bytes(
    left_bytes: &[u8],
    right_bytes: &[u8],
) -> DataResult<ParquetSchemaDiff> {
    let left = inspect_parquet_bytes(left_bytes, Some("left.parquet".into()))?;
    let right = inspect_parquet_bytes(right_bytes, Some("right.parquet".into()))?;
    Ok(diff_parquet_schemas(&left, &right))
}

/// Load a `.parquet` file from disk into a [`TableWorkbook`] using default bounded options.
pub fn load_parquet_file(path: impl AsRef<Path>) -> DataResult<TableWorkbook> {
    let path = path.as_ref();
    let sheet_name = path
        .file_stem()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("Parquet")
        .to_string();
    let opts = ParquetLoadOptions {
        sheet_name,
        ..Default::default()
    };
    let res = load_parquet_file_with_options(path, &opts)?;
    Ok(res.workbook)
}

/// Load a `.parquet` file from disk with custom bounded/sampled [`ParquetLoadOptions`].
pub fn load_parquet_file_with_options(
    path: impl AsRef<Path>,
    options: &ParquetLoadOptions,
) -> DataResult<ParquetLoadResult> {
    let path = path.as_ref();
    let file = File::open(path).map_err(|e| DataError::io_path(path, e))?;
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .map(str::to_string);
    let reader = SerializedFileReader::new(file)
        .map_err(|e| DataError::Parquet(format!("failed to open '{}': {e}", path.display())))?;
    let mut res = load_parquet_from_reader(&reader, name, options)?;
    res.workbook.source_path = Some(path.to_path_buf());
    Ok(res)
}

/// Load a `.parquet` buffer from memory into a [`TableWorkbook`] using default options.
pub fn load_parquet_bytes(bytes: &[u8], sheet_name: Option<&str>) -> DataResult<TableWorkbook> {
    let opts = ParquetLoadOptions {
        sheet_name: sheet_name.unwrap_or("Parquet").to_string(),
        ..Default::default()
    };
    let res = load_parquet_bytes_with_options(bytes, &opts)?;
    Ok(res.workbook)
}

/// Load a `.parquet` buffer from memory with custom bounded/sampled [`ParquetLoadOptions`].
pub fn load_parquet_bytes_with_options(
    bytes: &[u8],
    options: &ParquetLoadOptions,
) -> DataResult<ParquetLoadResult> {
    let reader = SerializedFileReader::new(Bytes::copy_from_slice(bytes))
        .map_err(|e| DataError::Parquet(format!("failed to parse parquet bytes: {e}")))?;
    load_parquet_from_reader(&reader, Some(options.sheet_name.clone()), options)
}

/// Perform full schema evolution + bounded/keyed table row comparison across two `.parquet` files.
pub fn compare_parquet_files(
    left_path: impl AsRef<Path>,
    right_path: impl AsRef<Path>,
    load_options: &ParquetLoadOptions,
    table_options: &TableCompareOptions,
) -> DataResult<ParquetCompareResult> {
    let left_res = load_parquet_file_with_options(left_path, load_options)?;
    let right_res = load_parquet_file_with_options(right_path, load_options)?;
    let schema_diff = diff_parquet_schemas(&left_res.summary, &right_res.summary);

    let left_sheet = left_res
        .workbook
        .active_sheet()
        .ok_or_else(|| DataError::SheetNotFound("left parquet sheet missing".into()))?;
    let right_sheet = right_res
        .workbook
        .active_sheet()
        .ok_or_else(|| DataError::SheetNotFound("right parquet sheet missing".into()))?;

    let table_diff = compare_tables(left_sheet, right_sheet, table_options);

    Ok(ParquetCompareResult {
        schema_diff,
        table_diff,
        left_loaded_rows: left_res.loaded_rows,
        right_loaded_rows: right_res.loaded_rows,
        left_truncated: left_res.truncated,
        right_truncated: right_res.truncated,
    })
}

fn extract_summary_from_metadata(
    meta: &ParquetMetaData,
    file_name: Option<String>,
) -> ParquetFileSummary {
    let file_meta = meta.file_metadata();
    let schema_descr = file_meta.schema_descr();

    let columns = schema_descr
        .columns()
        .iter()
        .map(|col| {
            let basic = col.self_type().get_basic_info();
            let repetition = if basic.has_repetition() {
                basic.repetition()
            } else {
                Repetition::OPTIONAL
            };
            let logical_type = col
                .logical_type()
                .map(|lt| format!("{lt:?}"))
                .or_else(|| match col.converted_type() {
                    ConvertedType::NONE => None,
                    other => Some(format!("{other:?}")),
                });
            let nullable = col.max_def_level() > 0 || repetition != Repetition::REQUIRED;

            ParquetColumnSchema {
                name: col.name().to_string(),
                path: col.path().string(),
                physical_type: format!("{:?}", col.physical_type()),
                logical_type,
                repetition: format!("{repetition:?}"),
                nullable,
            }
        })
        .collect();

    ParquetFileSummary {
        file_name,
        num_row_groups: meta.num_row_groups(),
        total_rows: file_meta.num_rows(),
        created_by: file_meta.created_by().map(str::to_string),
        format_version: file_meta.version(),
        columns,
    }
}

fn load_parquet_from_reader<R: ChunkReader + 'static>(
    reader: &SerializedFileReader<R>,
    file_name: Option<String>,
    options: &ParquetLoadOptions,
) -> DataResult<ParquetLoadResult> {
    let meta = reader.metadata();
    let summary = extract_summary_from_metadata(meta, file_name);
    let schema_fields = meta.file_metadata().schema().get_fields();
    let headers: Vec<String> = schema_fields
        .iter()
        .map(|f| f.name().to_string())
        .collect();

    let stride = options.stride.max(1);
    let total_rows = summary.total_rows.max(0) as usize;
    let total_sampled = if total_rows == 0 {
        0
    } else {
        (total_rows - 1) / stride + 1
    };
    let target_rows = if options.max_rows > 0 {
        total_sampled.min(options.max_rows)
    } else {
        total_sampled
    };
    let truncated = options.max_rows > 0 && total_sampled > options.max_rows;

    let mut rows: Vec<Vec<String>> = Vec::with_capacity(target_rows.min(65_536));
    let mut global_row_idx = 0usize;

    for rg_idx in 0..reader.num_row_groups() {
        if rows.len() >= target_rows {
            break;
        }
        let rg_rows = meta.row_group(rg_idx).num_rows().max(0) as usize;
        let rg_start = global_row_idx;
        let rg_end = rg_start.saturating_add(rg_rows);

        // Skip entire row groups that contain no sampled rows when stride > 1.
        let rem = rg_start % stride;
        let first_sampled = if rem == 0 {
            rg_start
        } else {
            rg_start.saturating_add(stride - rem)
        };
        if first_sampled >= rg_end {
            global_row_idx = rg_end;
            continue;
        }

        let rg_reader = reader.get_row_group(rg_idx).map_err(|e| {
            DataError::Parquet(format!("failed to read parquet row group {rg_idx}: {e}"))
        })?;
        let row_iter = rg_reader.get_row_iter(None).map_err(|e| {
            DataError::Parquet(format!(
                "failed to create parquet row iterator for row group {rg_idx}: {e}"
            ))
        })?;

        for (local_idx, row_res) in row_iter.enumerate() {
            let row_idx = rg_start + local_idx;
            let row = row_res.map_err(|e| {
                DataError::Parquet(format!("failed to decode parquet row {row_idx}: {e}"))
            })?;
            if !row_idx.is_multiple_of(stride) {
                continue;
            }
            let mut cells = Vec::with_capacity(headers.len());
            for (_, field) in row.get_column_iter() {
                cells.push(format_parquet_field(field));
            }
            if cells.len() < headers.len() {
                cells.resize(headers.len(), String::new());
            }
            rows.push(cells);
            if rows.len() >= target_rows {
                break;
            }
        }

        global_row_idx = rg_end;
    }

    let loaded_rows = rows.len();
    let sheet_name = if options.sheet_name.is_empty() {
        "Parquet".to_string()
    } else {
        options.sheet_name.clone()
    };

    let workbook = TableWorkbook {
        source_path: None,
        format: TableFormat::Parquet,
        delimiter: None,
        sheets: vec![TableSheet::new(sheet_name, headers, rows)],
        active_sheet: 0,
    };

    Ok(ParquetLoadResult {
        summary,
        workbook,
        loaded_rows,
        truncated,
    })
}

fn format_parquet_field(field: &Field) -> String {
    match field {
        Field::Null => String::new(),
        Field::Bool(v) => if *v { "true" } else { "false" }.to_string(),
        Field::Byte(v) => v.to_string(),
        Field::Short(v) => v.to_string(),
        Field::Int(v) => v.to_string(),
        Field::Long(v) => v.to_string(),
        Field::UByte(v) => v.to_string(),
        Field::UShort(v) => v.to_string(),
        Field::UInt(v) => v.to_string(),
        Field::ULong(v) => v.to_string(),
        Field::Float16(v) => v.to_f32().to_string(),
        Field::Float(v) => format_float(*v as f64),
        Field::Double(v) => format_float(*v),
        Field::Str(s) => s.clone(),
        Field::Bytes(b) => match std::str::from_utf8(b.data()) {
            Ok(s) if !s.chars().any(|c| c.is_control() && !matches!(c, '\t' | '\n' | '\r')) => {
                s.to_string()
            }
            _ => encode_hex_prefixed(b.data()),
        },
        Field::Date(days) => format_civil_date(*days),
        Field::TimestampMillis(ms) => format_timestamp_utc(*ms / 1000, (*ms % 1000) * 1000),
        Field::TimestampMicros(us) => format_timestamp_utc(*us / 1_000_000, *us % 1_000_000),
        Field::Group(row) => {
            serde_json::to_string(&row_to_json(row)).unwrap_or_else(|_| field.to_string())
        }
        Field::ListInternal(list) => {
            serde_json::to_string(&list_to_json(list)).unwrap_or_else(|_| field.to_string())
        }
        Field::MapInternal(map) => {
            serde_json::to_string(&map_to_json(map)).unwrap_or_else(|_| field.to_string())
        }
        other => other.to_string(),
    }
}

fn field_to_json(field: &Field) -> JsonValue {
    match field {
        Field::Null => JsonValue::Null,
        Field::Bool(v) => JsonValue::Bool(*v),
        Field::Byte(v) => JsonValue::from(*v),
        Field::Short(v) => JsonValue::from(*v),
        Field::Int(v) => JsonValue::from(*v),
        Field::Long(v) => JsonValue::from(*v),
        Field::UByte(v) => JsonValue::from(*v),
        Field::UShort(v) => JsonValue::from(*v),
        Field::UInt(v) => JsonValue::from(*v),
        Field::ULong(v) => JsonValue::from(*v),
        Field::Float16(v) => JsonValue::from(v.to_f32()),
        Field::Float(v) => JsonValue::from(*v),
        Field::Double(v) => JsonValue::from(*v),
        Field::Str(s) => JsonValue::String(s.clone()),
        Field::Group(row) => row_to_json(row),
        Field::ListInternal(list) => list_to_json(list),
        Field::MapInternal(map) => map_to_json(map),
        other => JsonValue::String(format_parquet_field(other)),
    }
}

fn row_to_json(row: &Row) -> JsonValue {
    let mut map = JsonMap::new();
    for (k, v) in row.get_column_iter() {
        map.insert(k.clone(), field_to_json(v));
    }
    JsonValue::Object(map)
}

fn list_to_json(list: &List) -> JsonValue {
    JsonValue::Array(list.elements().iter().map(field_to_json).collect())
}

fn map_to_json(map: &Map) -> JsonValue {
    let mut obj = JsonMap::new();
    for (k, v) in map.entries() {
        obj.insert(format_parquet_field(k), field_to_json(v));
    }
    JsonValue::Object(obj)
}

fn format_float(v: f64) -> String {
    if v.is_finite() && v.fract() == 0.0 && v.abs() < 9_007_199_254_740_992.0 {
        format!("{v:.1}")
    } else {
        v.to_string()
    }
}

fn encode_hex_prefixed(data: &[u8]) -> String {
    let mut out = String::with_capacity(2 + data.len() * 2);
    out.push_str("0x");
    for &b in data {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Convert days since Unix epoch (1970-01-01) into `YYYY-MM-DD` (Howard Hinnant's algorithm).
fn format_civil_date(days_since_epoch: i32) -> String {
    let z = days_since_epoch as i64 + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    format!("{year:04}-{m:02}-{d:02}")
}

fn format_timestamp_utc(mut secs: i64, mut micros: i64) -> String {
    if micros < 0 {
        secs -= 1;
        micros += 1_000_000;
    }
    let days = secs.div_euclid(86_400) as i32;
    let rem = secs.rem_euclid(86_400);
    let h = rem / 3600;
    let m = (rem % 3600) / 60;
    let s = rem % 60;
    let date = format_civil_date(days);
    if micros == 0 {
        format!("{date}T{h:02}:{m:02}:{s:02}Z")
    } else {
        format!("{date}T{h:02}:{m:02}:{s:02}.{micros:06}Z")
    }
}
