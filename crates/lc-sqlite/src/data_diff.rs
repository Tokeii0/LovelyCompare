//! Primary-key-aligned, typed row-level SQLite data comparison engine.
//!
//! Aligns rows across Left and Right tables using:
//! 1. The table's real Primary Key columns (single or composite PKs),
//! 2. SQLite's unshadowed internal `rowid` (when not `WITHOUT ROWID`),
//! 3. Deterministic canonical row-hash / occurrence alignment (for `WITHOUT ROWID` tables whose
//!    primary key changed incompatibly or tables shadowing all rowid aliases).
//!
//! Handles `NULL` vs empty string `""`, IEEE-754 floating-point values, arbitrary binary `BLOB`
//! columns (via BLAKE3 content hash + hex preview + bounded inline patch store), and configurable
//! `max_rows_per_table` caps so huge mobile forensic databases never OOM.

use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};

use chrono::{DateTime, Utc};
use rusqlite::Connection;
use rusqlite::types::ValueRef;
use serde::{Deserialize, Serialize};

use crate::schema::{
    DatabaseMetadata, DatabaseSchema, SchemaDiff, SchemaObjectStatus, TableSchema, compute_digests,
    compute_file_digests, diff_schemas, encode_hex_lower, encode_hex_upper, inspect_metadata,
    inspect_schema, open_readonly, quote_ident, validate_sqlite_bytes,
};
use crate::{SqliteError, SqliteResult};

static TEMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Default upper bound on identical unchanged [`RowDiff`] entries retained per table in
/// `TableDataDiff.rows` when `include_unchanged_rows == true` (exact uncapped count is always
/// reported in `TableDataDiff.unchanged_rows`).
pub const MAX_RETAINED_UNCHANGED_ROWS: usize = 2_000;

fn default_max_retained_unchanged_rows() -> usize {
    MAX_RETAINED_UNCHANGED_ROWS
}

/// Configurable safety & presentation options for SQLite database comparisons.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompareOptions {
    /// Maximum number of rows loaded per table per side (default `50_000`) to avoid OOM on
    /// multi-hundred-megabyte forensic databases.
    pub max_rows_per_table: usize,
    /// When `true` (default), unchanged rows are included in `TableDataDiff.rows` (up to
    /// `max_retained_unchanged_rows`); when `false`, only Added/Removed/Modified rows are stored
    /// while `unchanged_rows` still reflects exact counts.
    pub include_unchanged_rows: bool,
    /// Maximum number of unchanged [`RowDiff`] entries retained per table in `TableDataDiff.rows`
    /// when `include_unchanged_rows` is `true` (default `2_000`). Prevents OOM on large identical
    /// tables while keeping the "Unchanged only" UI filter functional.
    #[serde(default = "default_max_retained_unchanged_rows")]
    pub max_retained_unchanged_rows: usize,
    /// Number of leading bytes rendered into `SqlCellValue::Blob.hex_preview` (default `32`).
    pub blob_preview_bytes: usize,
    /// Maximum raw BLOB byte size cached in `SqliteCompareReport.blob_store` so SQL migration
    /// patches can emit exact `X'...'` literals (default `262_144` bytes / 256 KiB).
    pub max_inline_blob_bytes: usize,
}

impl Default for CompareOptions {
    fn default() -> Self {
        Self {
            max_rows_per_table: 50_000,
            include_unchanged_rows: true,
            max_retained_unchanged_rows: MAX_RETAINED_UNCHANGED_ROWS,
            blob_preview_bytes: 32,
            max_inline_blob_bytes: 256 * 1024,
        }
    }
}

/// Strategy used to align rows between Left and Right instances of a table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyStrategy {
    /// Aligned by the table's explicit single or composite PRIMARY KEY columns.
    PrimaryKey,
    /// Aligned by SQLite's implicit integer rowid (`rowid` / `_rowid_` / `oid`).
    RowId,
    /// Aligned by deterministic canonical BLAKE3 row-hash + occurrence ordinal.
    RowHash,
}

/// Typed SQLite cell value supporting all 5 SQLite storage classes without choking on binary BLOBs.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", content = "value", rename_all = "snake_case")]
pub enum SqlCellValue {
    Null,
    Integer(i64),
    Real(f64),
    Text(String),
    Blob {
        len: usize,
        hex_preview: String,
        blake3: String,
    },
}

impl PartialEq for SqlCellValue {
    fn eq(&self, other: &Self) -> bool {
        self.sql_eq(other)
    }
}

impl SqlCellValue {
    /// Forensic type-preserving equality: `Null != Text("")`, `Integer(1) != Text("1")`,
    /// `Blob` compares `(len, blake3)`, and `Real` handles `NaN == NaN` and `-0.0 == 0.0`.
    pub fn sql_eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Null, Self::Null) => true,
            (Self::Integer(a), Self::Integer(b)) => a == b,
            (Self::Real(a), Self::Real(b)) => {
                if a.is_nan() && b.is_nan() {
                    true
                } else {
                    a == b
                }
            }
            (Self::Text(a), Self::Text(b)) => a == b,
            (
                Self::Blob {
                    len: l1,
                    blake3: b1,
                    ..
                },
                Self::Blob {
                    len: l2,
                    blake3: b2,
                    ..
                },
            ) => l1 == l2 && b1 == b2,
            _ => false,
        }
    }

    /// Convert a `rusqlite` `ValueRef` into a typed [`SqlCellValue`], recording small/medium BLOBs
    /// into `blob_store` keyed by BLAKE3 digest for lossless SQL migration export.
    pub fn from_value_ref(
        value: ValueRef<'_>,
        preview_bytes: usize,
        max_inline_blob_bytes: usize,
        blob_store: &mut BTreeMap<String, String>,
    ) -> Self {
        let (cell, pending) = Self::from_value_ref_deferred(value, preview_bytes, max_inline_blob_bytes);
        if let Some((hash, raw)) = pending {
            blob_store
                .entry(hash)
                .or_insert_with(|| encode_hex_upper(&raw));
        }
        cell
    }

    /// Convert a `rusqlite` `ValueRef` into a typed [`SqlCellValue`] while deferring hex encoding
    /// and `blob_store` insertion until we know whether the row actually changed.
    fn from_value_ref_deferred(
        value: ValueRef<'_>,
        preview_bytes: usize,
        max_inline_blob_bytes: usize,
    ) -> (Self, Option<(String, Vec<u8>)>) {
        match value {
            ValueRef::Null => (Self::Null, None),
            ValueRef::Integer(i) => (Self::Integer(i), None),
            ValueRef::Real(f) => (Self::Real(f), None),
            ValueRef::Text(bytes) => (Self::Text(String::from_utf8_lossy(bytes).into_owned()), None),
            ValueRef::Blob(bytes) => {
                let len = bytes.len();
                let preview_len = len.min(preview_bytes);
                let hex_preview = encode_hex_lower(&bytes[..preview_len]);
                let blake3 = blake3::hash(bytes).to_hex().to_string();
                let pending = if len <= max_inline_blob_bytes {
                    Some((blake3.clone(), bytes.to_vec()))
                } else {
                    None
                };
                (
                    Self::Blob {
                        len,
                        hex_preview,
                        blake3,
                    },
                    pending,
                )
            }
        }
    }

    /// Compact human-readable rendering for UI tables and Markdown/HTML forensic reports.
    pub fn display_compact(&self) -> String {
        match self {
            Self::Null => "NULL".into(),
            Self::Integer(i) => i.to_string(),
            Self::Real(f) => format_real_display(*f),
            Self::Text(s) => s.clone(),
            Self::Blob {
                len,
                hex_preview,
                blake3,
            } => {
                let short_hash = &blake3[..blake3.len().min(12)];
                if *len == 0 {
                    format!("<BLOB 0 B b3:{short_hash}>")
                } else if hex_preview.len() < len.saturating_mul(2) {
                    format!("<BLOB {len} B 0x{hex_preview}... b3:{short_hash}>")
                } else {
                    format!("<BLOB {len} B 0x{hex_preview} b3:{short_hash}>")
                }
            }
        }
    }
}

fn format_real_display(f: f64) -> String {
    if f.is_nan() {
        "NaN".into()
    } else if f.is_infinite() {
        if f.is_sign_positive() {
            "Inf".into()
        } else {
            "-Inf".into()
        }
    } else {
        format!("{f:?}")
    }
}

/// Row-level diff status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RowDiffStatus {
    Added,
    Removed,
    Modified,
    Unchanged,
}

/// Cell-level comparison entry inside a [`RowDiff`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CellDiff {
    pub column: String,
    /// `None` when the row or column does not exist on the Left side; `Some(SqlCellValue::Null)`
    /// when the column exists and stores SQL `NULL`.
    pub left: Option<SqlCellValue>,
    /// `None` when the row or column does not exist on the Right side; `Some(SqlCellValue::Null)`
    /// when the column exists and stores SQL `NULL`.
    pub right: Option<SqlCellValue>,
    pub changed: bool,
}

/// Single aligned row diff entry inside a [`TableDataDiff`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RowDiff {
    pub status: RowDiffStatus,
    /// Human-readable primary key (or rowid / row-hash) display label.
    pub pk_key: String,
    /// Exact typed `(column_or_rowid_alias, value)` pairs identifying this row for lossless SQL
    /// `WHERE` clause emission.
    #[serde(default)]
    pub pk_values: Vec<(String, SqlCellValue)>,
    pub cells: Vec<CellDiff>,
}

/// Row-level data diff for a single table across Left and Right databases.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TableDataDiff {
    pub table_name: String,
    pub status: SchemaObjectStatus,
    pub columns: Vec<String>,
    pub pk_columns: Vec<String>,
    pub key_strategy: KeyStrategy,
    /// Exact SQLite rowid alias (`rowid` / `_rowid_` / `oid`) when `key_strategy == KeyStrategy::RowId`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rowid_alias: Option<String>,
    pub left_rows: u64,
    pub right_rows: u64,
    pub added_rows: usize,
    pub removed_rows: usize,
    pub modified_rows: usize,
    pub unchanged_rows: usize,
    pub truncated: bool,
    pub rows: Vec<RowDiff>,
}

impl TableDataDiff {
    pub fn has_data_changes(&self) -> bool {
        self.added_rows > 0 || self.removed_rows > 0 || self.modified_rows > 0
    }
}

/// Aggregate row diff counts across all compared tables.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DataDiffSummary {
    pub total_tables_compared: usize,
    pub tables_with_data_diffs: usize,
    pub total_added_rows: usize,
    pub total_removed_rows: usize,
    pub total_modified_rows: usize,
    pub total_unchanged_rows: usize,
    pub any_truncated: bool,
}

/// Full SQLite forensic comparison report combining metadata, schema diff, and aligned row diffs.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SqliteCompareReport {
    pub generated_at: DateTime<Utc>,
    pub left: DatabaseMetadata,
    pub right: DatabaseMetadata,
    pub left_schema: DatabaseSchema,
    pub right_schema: DatabaseSchema,
    pub schema_diff: SchemaDiff,
    pub table_diffs: Vec<TableDataDiff>,
    pub data_summary: DataDiffSummary,
    /// Content-addressed uppercase hex store (`blake3 -> HEX`) for inlineable BLOBs so SQL
    /// migration patches can emit exact `X'...'` literals without bloating every `SqlCellValue`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub blob_store: BTreeMap<String, String>,
}

impl SqliteCompareReport {
    /// Returns `true` if schemas and all inspected table rows match identically without truncation.
    pub fn is_identical(&self) -> bool {
        !self.schema_diff.has_changes()
            && self.data_summary.total_added_rows == 0
            && self.data_summary.total_removed_rows == 0
            && self.data_summary.total_modified_rows == 0
            && !self.data_summary.any_truncated
    }

    pub fn table_diff(&self, table_name: &str) -> Option<&TableDataDiff> {
        self.table_diffs
            .iter()
            .find(|t| t.table_name == table_name)
    }
}

/// Strongly typed, collision-free sortable alignment key (prevents `Integer(1)` vs `Text("1")`,
/// `Null` vs `Text("")`, or composite delimiter collisions).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum KeyAtom {
    Null,
    Integer(i64),
    RealBits(u64),
    Text(String),
    Blob(usize, String),
}

impl KeyAtom {
    fn from_cell(val: &SqlCellValue) -> Self {
        match val {
            SqlCellValue::Null => Self::Null,
            SqlCellValue::Integer(i) => Self::Integer(*i),
            SqlCellValue::Real(f) => {
                // Normalize -0.0 to +0.0 and all NaNs to a single canonical quiet NaN bit pattern.
                let canonical = if f.is_nan() {
                    f64::NAN.to_bits()
                } else if *f == 0.0 {
                    0.0_f64.to_bits()
                } else {
                    f.to_bits()
                };
                Self::RealBits(canonical)
            }
            SqlCellValue::Text(s) => Self::Text(s.clone()),
            SqlCellValue::Blob { len, blake3, .. } => Self::Blob(*len, blake3.clone()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RowKey(Vec<KeyAtom>);

impl Ord for RowKey {
    fn cmp(&self, other: &Self) -> Ordering {
        self.0.cmp(&other.0)
    }
}

impl PartialOrd for RowKey {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

struct FetchedRow {
    key: RowKey,
    pk_key: String,
    pk_values: Vec<(String, SqlCellValue)>,
    values: Vec<SqlCellValue>,
    /// Deferred inlineable BLOBs (`(blake3, raw_bytes)`) from this row, only hex-encoded and
    /// committed to `blob_store` if this row is Added/Modified (or PK/rebuilt-table referenced).
    pending_blobs: Vec<(String, Vec<u8>)>,
}

fn commit_pending_blobs(
    pending: Vec<(String, Vec<u8>)>,
    blob_store: &mut BTreeMap<String, String>,
) {
    for (hash, raw) in pending {
        blob_store
            .entry(hash)
            .or_insert_with(|| encode_hex_upper(&raw));
    }
}

fn commit_pk_blobs(
    pk_values: &[(String, SqlCellValue)],
    pending: Vec<(String, Vec<u8>)>,
    blob_store: &mut BTreeMap<String, String>,
) {
    if pending.is_empty() {
        return;
    }
    let has_pk_blob = pk_values
        .iter()
        .any(|(_, v)| matches!(v, SqlCellValue::Blob { .. }));
    if !has_pk_blob {
        return;
    }
    for (hash, raw) in pending {
        let needed = pk_values.iter().any(|(_, v)| {
            matches!(v, SqlCellValue::Blob { blake3, .. } if blake3 == &hash)
        });
        if needed {
            blob_store
                .entry(hash)
                .or_insert_with(|| encode_hex_upper(&raw));
        }
    }
}

/// Compare two SQLite database files on disk (opened strictly read-only).
pub fn compare_sqlite_files(
    left_path: &Path,
    right_path: &Path,
    options: &CompareOptions,
) -> SqliteResult<SqliteCompareReport> {
    let (left_res, right_res) = rayon::join(
        || -> SqliteResult<_> {
            let (size, sha256, blake3) = compute_file_digests(left_path)?;
            let conn = open_readonly(left_path)?;
            Ok((conn, size, sha256, blake3))
        },
        || -> SqliteResult<_> {
            let (size, sha256, blake3) = compute_file_digests(right_path)?;
            let conn = open_readonly(right_path)?;
            Ok((conn, size, sha256, blake3))
        },
    );
    let (mut left_conn, left_size, left_sha256, left_blake3) = left_res?;
    let (mut right_conn, right_size, right_sha256, right_blake3) = right_res?;

    let left_label = left_path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| left_path.display().to_string());
    let right_label = right_path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| right_path.display().to_string());

    compare_connections_parallel(
        ConnectionSourceMut {
            conn: &mut left_conn,
            label: left_label,
            path: Some(left_path.display().to_string()),
            file_size: left_size,
            sha256: left_sha256,
            blake3: left_blake3,
        },
        ConnectionSourceMut {
            conn: &mut right_conn,
            label: right_label,
            path: Some(right_path.display().to_string()),
            file_size: right_size,
            sha256: right_sha256,
            blake3: right_blake3,
        },
        options,
    )
}

/// Compare two SQLite databases held as in-memory byte slices (`&[u8]`).
///
/// Validates both headers, computes SHA-256 and BLAKE3 forensic digests, opens temporary read-only
/// handles, and cleans up temporary files deterministically via RAII.
pub fn compare_sqlite_bytes(
    left_label: impl Into<String>,
    left_bytes: &[u8],
    right_label: impl Into<String>,
    right_bytes: &[u8],
    options: &CompareOptions,
) -> SqliteResult<SqliteCompareReport> {
    let (left_res, right_res) = rayon::join(
        || -> SqliteResult<_> {
            validate_sqlite_bytes(left_bytes)?;
            let (sha256, blake3) = compute_digests(left_bytes);
            let tmp = TempSqliteFile::from_bytes("left", left_bytes)?;
            let conn = open_readonly(tmp.path())?;
            Ok((tmp, conn, sha256, blake3))
        },
        || -> SqliteResult<_> {
            validate_sqlite_bytes(right_bytes)?;
            let (sha256, blake3) = compute_digests(right_bytes);
            let tmp = TempSqliteFile::from_bytes("right", right_bytes)?;
            let conn = open_readonly(tmp.path())?;
            Ok((tmp, conn, sha256, blake3))
        },
    );
    let (_left_tmp, mut left_conn, left_sha256, left_blake3) = left_res?;
    let (_right_tmp, mut right_conn, right_sha256, right_blake3) = right_res?;

    compare_connections_parallel(
        ConnectionSourceMut {
            conn: &mut left_conn,
            label: left_label.into(),
            path: None,
            file_size: left_bytes.len() as u64,
            sha256: left_sha256,
            blake3: left_blake3,
        },
        ConnectionSourceMut {
            conn: &mut right_conn,
            label: right_label.into(),
            path: None,
            file_size: right_bytes.len() as u64,
            sha256: right_sha256,
            blake3: right_blake3,
        },
        options,
    )
}

/// Compare two open SQLite [`Connection`] instances directly (e.g., `:memory:` connections).
pub fn compare_connections(
    left_label: impl Into<String>,
    left_conn: &Connection,
    right_label: impl Into<String>,
    right_conn: &Connection,
    options: &CompareOptions,
) -> SqliteResult<SqliteCompareReport> {
    let left_bytes = serialize_connection_bytes(left_conn)?;
    let right_bytes = serialize_connection_bytes(right_conn)?;
    let (left_sha256, left_blake3) = compute_digests(&left_bytes);
    let (right_sha256, right_blake3) = compute_digests(&right_bytes);

    compare_connections_internal(
        ConnectionSource {
            conn: left_conn,
            label: left_label.into(),
            path: None,
            file_size: left_bytes.len() as u64,
            sha256: left_sha256,
            blake3: left_blake3,
        },
        ConnectionSource {
            conn: right_conn,
            label: right_label.into(),
            path: None,
            file_size: right_bytes.len() as u64,
            sha256: right_sha256,
            blake3: right_blake3,
        },
        options,
    )
}

/// Export an open SQLite [`Connection`] (including `:memory:`) into a clean standalone SQLite3
/// byte buffer using SQLite's atomic `VACUUM INTO` command.
pub fn serialize_connection_bytes(conn: &Connection) -> SqliteResult<Vec<u8>> {
    let tmp = TempSqliteFile::reserve_empty("vacuum")?;
    let target = tmp.path().to_string_lossy().into_owned();
    conn.execute("VACUUM INTO ?1", [&target])?;
    let bytes = std::fs::read(tmp.path())?;
    Ok(bytes)
}

struct ConnectionSourceMut<'a> {
    conn: &'a mut Connection,
    label: String,
    path: Option<String>,
    file_size: u64,
    sha256: String,
    blake3: String,
}

fn compare_connections_parallel(
    left_src: ConnectionSourceMut<'_>,
    right_src: ConnectionSourceMut<'_>,
    options: &CompareOptions,
) -> SqliteResult<SqliteCompareReport> {
    let ConnectionSourceMut {
        conn: left_conn,
        label: left_label,
        path: left_path,
        file_size: left_size,
        sha256: left_sha256,
        blake3: left_blake3,
    } = left_src;
    let ConnectionSourceMut {
        conn: right_conn,
        label: right_label,
        path: right_path,
        file_size: right_size,
        sha256: right_sha256,
        blake3: right_blake3,
    } = right_src;

    let left_conn_ref = &mut *left_conn;
    let right_conn_ref = &mut *right_conn;
    let (left_insp, right_insp) = rayon::join(
        move || -> SqliteResult<_> {
            let conn = left_conn_ref;
            let schema = inspect_schema(conn)?;
            let meta = inspect_metadata(
                conn,
                left_label,
                left_path,
                left_size,
                left_sha256,
                left_blake3,
                &schema,
            )?;
            Ok((schema, meta))
        },
        move || -> SqliteResult<_> {
            let conn = right_conn_ref;
            let schema = inspect_schema(conn)?;
            let meta = inspect_metadata(
                conn,
                right_label,
                right_path,
                right_size,
                right_sha256,
                right_blake3,
                &schema,
            )?;
            Ok((schema, meta))
        },
    );
    let (left_schema, left_meta) = left_insp?;
    let (right_schema, right_meta) = right_insp?;

    let schema_diff = diff_schemas(&left_schema, &right_schema);
    let mut blob_store = BTreeMap::new();
    let mut table_diffs = Vec::with_capacity(schema_diff.tables.len());
    let mut data_summary = DataDiffSummary::default();

    for td_schema in &schema_diff.tables {
        let lt = left_schema.table(&td_schema.name);
        let rt = right_schema.table(&td_schema.name);

        let table_diff = match (lt, rt) {
            (Some(lt), Some(rt)) => diff_both_sides_table_parallel(
                &td_schema.name,
                td_schema.status,
                left_conn,
                lt,
                right_conn,
                rt,
                options,
                &mut blob_store,
            )?,
            (Some(lt), None) => diff_single_side_table(
                &td_schema.name,
                SchemaObjectStatus::Removed,
                left_conn,
                lt,
                false,
                options,
                &mut blob_store,
            )?,
            (None, Some(rt)) => diff_single_side_table(
                &td_schema.name,
                SchemaObjectStatus::Added,
                right_conn,
                rt,
                true,
                options,
                &mut blob_store,
            )?,
            (None, None) => {
                return Err(SqliteError::Query(format!(
                    "table '{}' missing from both schemas",
                    td_schema.name
                )));
            }
        };

        data_summary.total_tables_compared += 1;
        if table_diff.has_data_changes() {
            data_summary.tables_with_data_diffs += 1;
        }
        data_summary.total_added_rows += table_diff.added_rows;
        data_summary.total_removed_rows += table_diff.removed_rows;
        data_summary.total_modified_rows += table_diff.modified_rows;
        data_summary.total_unchanged_rows += table_diff.unchanged_rows;
        if table_diff.truncated {
            data_summary.any_truncated = true;
        }

        table_diffs.push(table_diff);
    }

    Ok(SqliteCompareReport {
        generated_at: Utc::now(),
        left: left_meta,
        right: right_meta,
        left_schema,
        right_schema,
        schema_diff,
        table_diffs,
        data_summary,
        blob_store,
    })
}

struct ConnectionSource<'a> {
    conn: &'a Connection,
    label: String,
    path: Option<String>,
    file_size: u64,
    sha256: String,
    blake3: String,
}

fn compare_connections_internal(
    left_src: ConnectionSource<'_>,
    right_src: ConnectionSource<'_>,
    options: &CompareOptions,
) -> SqliteResult<SqliteCompareReport> {
    let left_schema = inspect_schema(left_src.conn)?;
    let right_schema = inspect_schema(right_src.conn)?;

    let left_meta = inspect_metadata(
        left_src.conn,
        left_src.label,
        left_src.path,
        left_src.file_size,
        left_src.sha256,
        left_src.blake3,
        &left_schema,
    )?;
    let right_meta = inspect_metadata(
        right_src.conn,
        right_src.label,
        right_src.path,
        right_src.file_size,
        right_src.sha256,
        right_src.blake3,
        &right_schema,
    )?;

    let schema_diff = diff_schemas(&left_schema, &right_schema);
    let mut blob_store = BTreeMap::new();
    let mut table_diffs = Vec::with_capacity(schema_diff.tables.len());
    let mut data_summary = DataDiffSummary::default();

    for td_schema in &schema_diff.tables {
        let lt = left_schema.table(&td_schema.name);
        let rt = right_schema.table(&td_schema.name);

        let table_diff = diff_table_data(
            &td_schema.name,
            td_schema.status,
            left_src.conn,
            lt,
            right_src.conn,
            rt,
            options,
            &mut blob_store,
        )?;

        data_summary.total_tables_compared += 1;
        if table_diff.has_data_changes() {
            data_summary.tables_with_data_diffs += 1;
        }
        data_summary.total_added_rows += table_diff.added_rows;
        data_summary.total_removed_rows += table_diff.removed_rows;
        data_summary.total_modified_rows += table_diff.modified_rows;
        data_summary.total_unchanged_rows += table_diff.unchanged_rows;
        if table_diff.truncated {
            data_summary.any_truncated = true;
        }

        table_diffs.push(table_diff);
    }

    Ok(SqliteCompareReport {
        generated_at: Utc::now(),
        left: left_meta,
        right: right_meta,
        left_schema,
        right_schema,
        schema_diff,
        table_diffs,
        data_summary,
        blob_store,
    })
}

/// Compute the primary-key-aligned [`TableDataDiff`] for a single table (present on both sides,
/// Left-only, or Right-only).
#[allow(clippy::too_many_arguments)]
pub fn diff_table_data(
    table_name: &str,
    status: SchemaObjectStatus,
    left_conn: &Connection,
    left_table: Option<&TableSchema>,
    right_conn: &Connection,
    right_table: Option<&TableSchema>,
    options: &CompareOptions,
    blob_store: &mut BTreeMap<String, String>,
) -> SqliteResult<TableDataDiff> {
    match (left_table, right_table) {
        (Some(lt), Some(rt)) => {
            diff_both_sides_table(table_name, status, left_conn, lt, right_conn, rt, options, blob_store)
        }
        (Some(lt), None) => {
            diff_single_side_table(table_name, SchemaObjectStatus::Removed, left_conn, lt, false, options, blob_store)
        }
        (None, Some(rt)) => {
            diff_single_side_table(table_name, SchemaObjectStatus::Added, right_conn, rt, true, options, blob_store)
        }
        (None, None) => Err(SqliteError::Query(format!(
            "table '{table_name}' missing from both schemas"
        ))),
    }
}

#[allow(clippy::too_many_arguments)]
fn diff_single_side_table(
    table_name: &str,
    status: SchemaObjectStatus,
    conn: &Connection,
    table: &TableSchema,
    is_right_side: bool,
    options: &CompareOptions,
    blob_store: &mut BTreeMap<String, String>,
) -> SqliteResult<TableDataDiff> {
    let columns: Vec<String> = table.columns.iter().map(|c| c.name.clone()).collect();
    let (strategy, pk_columns, rowid_alias) = choose_single_side_strategy(table);
    let (fetched, truncated) = fetch_table_rows(
        conn,
        table,
        &columns,
        strategy,
        &pk_columns,
        rowid_alias.as_deref(),
        options,
    )?;

    let row_status = if is_right_side {
        RowDiffStatus::Added
    } else {
        RowDiffStatus::Removed
    };

    let mut rows = Vec::with_capacity(fetched.len());
    for fr in fetched {
        if is_right_side {
            commit_pending_blobs(fr.pending_blobs, blob_store);
        }
        let cells = columns
            .iter()
            .zip(fr.values)
            .map(|(col, val)| {
                if is_right_side {
                    CellDiff {
                        column: col.clone(),
                        left: None,
                        right: Some(val),
                        changed: true,
                    }
                } else {
                    CellDiff {
                        column: col.clone(),
                        left: Some(val),
                        right: None,
                        changed: true,
                    }
                }
            })
            .collect();
        rows.push(RowDiff {
            status: row_status,
            pk_key: fr.pk_key,
            pk_values: fr.pk_values,
            cells,
        });
    }

    let (left_rows, right_rows, added_rows, removed_rows) = if is_right_side {
        (0, table.row_count, rows.len(), 0)
    } else {
        (table.row_count, 0, 0, rows.len())
    };

    Ok(TableDataDiff {
        table_name: table_name.to_string(),
        status,
        columns,
        pk_columns,
        key_strategy: strategy,
        rowid_alias,
        left_rows,
        right_rows,
        added_rows,
        removed_rows,
        modified_rows: 0,
        unchanged_rows: 0,
        truncated,
        rows,
    })
}

/// Shared column alignment metadata for comparing a table present on both sides.
struct TableAlignLayout {
    left_col_names: Vec<String>,
    right_col_names: Vec<String>,
    union_columns: Vec<String>,
    /// For each union column index, the corresponding column index in Left (if present).
    union_to_left: Vec<Option<usize>>,
    /// For each union column index, the corresponding column index in Right (if present).
    union_to_right: Vec<Option<usize>>,
}

impl TableAlignLayout {
    fn build(lt: &TableSchema, rt: &TableSchema) -> Self {
        let left_col_names: Vec<String> = lt.columns.iter().map(|c| c.name.clone()).collect();
        let right_col_names: Vec<String> = rt.columns.iter().map(|c| c.name.clone()).collect();
        let left_col_index: HashMap<&str, usize> = left_col_names
            .iter()
            .enumerate()
            .map(|(i, n)| (n.as_str(), i))
            .collect();
        let right_col_index: HashMap<&str, usize> = right_col_names
            .iter()
            .enumerate()
            .map(|(i, n)| (n.as_str(), i))
            .collect();

        let mut union_columns: Vec<String> = left_col_names.clone();
        for c in &right_col_names {
            if !left_col_index.contains_key(c.as_str()) {
                union_columns.push(c.clone());
            }
        }
        let union_to_left = union_columns
            .iter()
            .map(|c| left_col_index.get(c.as_str()).copied())
            .collect();
        let union_to_right = union_columns
            .iter()
            .map(|c| right_col_index.get(c.as_str()).copied())
            .collect();

        Self {
            left_col_names,
            right_col_names,
            union_columns,
            union_to_left,
            union_to_right,
        }
    }
}

struct MergeCounters {
    added_rows: usize,
    removed_rows: usize,
    modified_rows: usize,
    unchanged_rows: usize,
    retained_unchanged: usize,
    rows: Vec<RowDiff>,
}

impl MergeCounters {
    fn new() -> Self {
        Self {
            added_rows: 0,
            removed_rows: 0,
            modified_rows: 0,
            unchanged_rows: 0,
            retained_unchanged: 0,
            rows: Vec::new(),
        }
    }

    fn push_added(
        &mut self,
        rr: FetchedRow,
        layout: &TableAlignLayout,
        blob_store: &mut BTreeMap<String, String>,
    ) {
        self.added_rows += 1;
        commit_pending_blobs(rr.pending_blobs, blob_store);
        let mut r_vals: Vec<Option<SqlCellValue>> = rr.values.into_iter().map(Some).collect();
        let cells = layout
            .union_columns
            .iter()
            .zip(&layout.union_to_right)
            .map(|(col, &r_idx)| CellDiff {
                column: col.clone(),
                left: None,
                right: r_idx.and_then(|idx| r_vals.get_mut(idx).and_then(Option::take)),
                changed: true,
            })
            .collect();
        self.rows.push(RowDiff {
            status: RowDiffStatus::Added,
            pk_key: rr.pk_key,
            pk_values: rr.pk_values,
            cells,
        });
    }

    fn push_removed(
        &mut self,
        lr: FetchedRow,
        layout: &TableAlignLayout,
        blob_store: &mut BTreeMap<String, String>,
    ) {
        self.removed_rows += 1;
        commit_pk_blobs(&lr.pk_values, lr.pending_blobs, blob_store);
        let mut l_vals: Vec<Option<SqlCellValue>> = lr.values.into_iter().map(Some).collect();
        let cells = layout
            .union_columns
            .iter()
            .zip(&layout.union_to_left)
            .map(|(col, &l_idx)| CellDiff {
                column: col.clone(),
                left: l_idx.and_then(|idx| l_vals.get_mut(idx).and_then(Option::take)),
                right: None,
                changed: true,
            })
            .collect();
        self.rows.push(RowDiff {
            status: RowDiffStatus::Removed,
            pk_key: lr.pk_key,
            pk_values: lr.pk_values,
            cells,
        });
    }

    #[allow(clippy::too_many_arguments)]
    fn push_matched(
        &mut self,
        lr: FetchedRow,
        rr: FetchedRow,
        layout: &TableAlignLayout,
        status: SchemaObjectStatus,
        strategy: KeyStrategy,
        options: &CompareOptions,
        blob_store: &mut BTreeMap<String, String>,
    ) {
        let mut any_changed = false;
        for (l_idx, r_idx) in layout.union_to_left.iter().zip(&layout.union_to_right) {
            let lv = l_idx.and_then(|idx| lr.values.get(idx));
            let rv = r_idx.and_then(|idx| rr.values.get(idx));
            let changed = match (lv, rv) {
                (Some(l), Some(r)) => !l.sql_eq(r),
                (None, None) => false,
                _ => true,
            };
            if changed {
                any_changed = true;
                break;
            }
        }

        if any_changed {
            self.modified_rows += 1;
            commit_pending_blobs(rr.pending_blobs, blob_store);
            commit_pk_blobs(&lr.pk_values, lr.pending_blobs, blob_store);
            let mut l_vals: Vec<Option<SqlCellValue>> = lr.values.into_iter().map(Some).collect();
            let mut r_vals: Vec<Option<SqlCellValue>> = rr.values.into_iter().map(Some).collect();
            let cells = layout
                .union_columns
                .iter()
                .zip(layout.union_to_left.iter().zip(&layout.union_to_right))
                .map(|(col, (&l_idx, &r_idx))| {
                    let lv = l_idx.and_then(|idx| l_vals.get_mut(idx).and_then(Option::take));
                    let rv = r_idx.and_then(|idx| r_vals.get_mut(idx).and_then(Option::take));
                    let changed = match (&lv, &rv) {
                        (Some(l), Some(r)) => !l.sql_eq(r),
                        (None, None) => false,
                        _ => true,
                    };
                    CellDiff {
                        column: col.clone(),
                        left: lv,
                        right: rv,
                        changed,
                    }
                })
                .collect();
            self.rows.push(RowDiff {
                status: RowDiffStatus::Modified,
                pk_key: rr.pk_key,
                pk_values: rr.pk_values,
                cells,
            });
        } else {
            self.unchanged_rows += 1;
            if options.include_unchanged_rows
                && self.retained_unchanged < options.max_retained_unchanged_rows
            {
                self.retained_unchanged += 1;
                // Only record unchanged-row BLOBs when a schema/RowHash table rebuild may re-insert them.
                if status != SchemaObjectStatus::Unchanged || strategy == KeyStrategy::RowHash {
                    commit_pending_blobs(rr.pending_blobs, blob_store);
                }
                let mut l_vals: Vec<Option<SqlCellValue>> =
                    lr.values.into_iter().map(Some).collect();
                let mut r_vals: Vec<Option<SqlCellValue>> =
                    rr.values.into_iter().map(Some).collect();
                let cells = layout
                    .union_columns
                    .iter()
                    .zip(layout.union_to_left.iter().zip(&layout.union_to_right))
                    .map(|(col, (&l_idx, &r_idx))| CellDiff {
                        column: col.clone(),
                        left: l_idx.and_then(|idx| l_vals.get_mut(idx).and_then(Option::take)),
                        right: r_idx.and_then(|idx| r_vals.get_mut(idx).and_then(Option::take)),
                        changed: false,
                    })
                    .collect();
                self.rows.push(RowDiff {
                    status: RowDiffStatus::Unchanged,
                    pk_key: rr.pk_key,
                    pk_values: rr.pk_values,
                    cells,
                });
            }
        }
    }
}

fn build_select_sql(
    table: &TableSchema,
    columns: &[String],
    strategy: KeyStrategy,
    pk_columns: &[String],
    rowid_alias: Option<&str>,
    fetch_limit: usize,
) -> (String, bool) {
    let select_cols: Vec<String> = columns.iter().map(|c| quote_ident(c)).collect();
    let table_ident = quote_ident(&table.name);
    match strategy {
        KeyStrategy::PrimaryKey => {
            let order_cols: Vec<String> = pk_columns.iter().map(|c| quote_ident(c)).collect();
            (
                format!(
                    "SELECT {} FROM {} ORDER BY {} LIMIT {}",
                    select_cols.join(", "),
                    table_ident,
                    order_cols.join(", "),
                    fetch_limit
                ),
                false,
            )
        }
        KeyStrategy::RowId => {
            let alias = rowid_alias.unwrap_or("_rowid_");
            (
                format!(
                    "SELECT {alias}, {} FROM {} ORDER BY {alias} ASC LIMIT {}",
                    select_cols.join(", "),
                    table_ident,
                    fetch_limit
                ),
                true,
            )
        }
        // Drop SQL ORDER BY for RowHash so SQLite avoids external disk-sorting large tables;
        // rows are aligned and sorted deterministically in Rust by canonical BLAKE3 hash.
        KeyStrategy::RowHash => (
            format!(
                "SELECT {} FROM {} LIMIT {}",
                select_cols.join(", "),
                table_ident,
                fetch_limit
            ),
            false,
        ),
    }
}

fn table_has_custom_collation(lt: &TableSchema, rt: &TableSchema) -> bool {
    let check = |sql: &str| {
        sql.as_bytes()
            .windows(7)
            .any(|w| w.eq_ignore_ascii_case(b"COLLATE"))
    };
    check(&lt.sql) || check(&rt.sql)
}

struct StreamCursorState {
    has_leading_rowid: bool,
    pk_indices: Vec<usize>,
    strategy: KeyStrategy,
    pk_columns: Vec<String>,
    rowid_alias: Option<String>,
    count: usize,
    truncated: bool,
    prev_base_key: Option<RowKey>,
    dup_occ: i64,
    out_of_order: bool,
}

impl StreamCursorState {
    fn new(
        columns: &[String],
        strategy: KeyStrategy,
        pk_columns: &[String],
        rowid_alias: Option<&str>,
        has_leading_rowid: bool,
    ) -> Self {
        let col_pos: HashMap<&str, usize> = columns
            .iter()
            .enumerate()
            .map(|(i, c)| (c.as_str(), i))
            .collect();
        let pk_indices = pk_columns
            .iter()
            .map(|c| col_pos.get(c.as_str()).copied().unwrap_or(usize::MAX))
            .collect();
        Self {
            has_leading_rowid,
            pk_indices,
            strategy,
            pk_columns: pk_columns.to_vec(),
            rowid_alias: rowid_alias.map(ToString::to_string),
            count: 0,
            truncated: false,
            prev_base_key: None,
            dup_occ: 0,
            out_of_order: false,
        }
    }

    fn next_row(
        &mut self,
        rows: &mut rusqlite::Rows<'_>,
        col_count: usize,
        options: &CompareOptions,
    ) -> SqliteResult<Option<FetchedRow>> {
        let Some(row) = rows.next()? else {
            return Ok(None);
        };
        if self.count >= options.max_rows_per_table {
            self.truncated = true;
            return Ok(None);
        }
        self.count += 1;

        let offset = usize::from(self.has_leading_rowid);
        let rowid_val = if self.has_leading_rowid {
            Some(row.get::<_, i64>(0)?)
        } else {
            None
        };

        let mut values = Vec::with_capacity(col_count);
        let mut pending_blobs = Vec::new();
        for col_idx in 0..col_count {
            let val_ref = row.get_ref(offset + col_idx)?;
            let (cell, pending) = SqlCellValue::from_value_ref_deferred(
                val_ref,
                options.blob_preview_bytes,
                options.max_inline_blob_bytes,
            );
            if let Some(p) = pending {
                pending_blobs.push(p);
            }
            values.push(cell);
        }

        let (base_key, mut pk_key, pk_values) = match self.strategy {
            KeyStrategy::PrimaryKey => {
                let mut atoms = Vec::with_capacity(self.pk_columns.len());
                let mut labels = Vec::with_capacity(self.pk_columns.len());
                let mut pairs = Vec::with_capacity(self.pk_columns.len());
                for (pk_col, &idx) in self.pk_columns.iter().zip(&self.pk_indices) {
                    let val = values.get(idx).cloned().unwrap_or(SqlCellValue::Null);
                    atoms.push(KeyAtom::from_cell(&val));
                    labels.push(val.display_compact());
                    pairs.push((pk_col.clone(), val));
                }
                (RowKey(atoms), labels.join(" | "), pairs)
            }
            KeyStrategy::RowId => {
                let id = rowid_val.unwrap_or(0);
                let alias = self
                    .rowid_alias
                    .clone()
                    .unwrap_or_else(|| "rowid".to_string());
                (
                    RowKey(vec![KeyAtom::Integer(id)]),
                    id.to_string(),
                    vec![(alias, SqlCellValue::Integer(id))],
                )
            }
            KeyStrategy::RowHash => unreachable!("streaming cursor only used for PrimaryKey/RowId"),
        };

        let mut final_key = base_key.clone();
        if let Some(ref prev) = self.prev_base_key {
            match base_key.cmp(prev) {
                Ordering::Less => {
                    // SQLite ordering diverged from Rust `KeyAtom` ordering (e.g. mixed Int/Real PK).
                    self.out_of_order = true;
                    return Ok(None);
                }
                Ordering::Equal => {
                    self.dup_occ += 1;
                    final_key.0.push(KeyAtom::Integer(self.dup_occ));
                    pk_key = format!("{pk_key}#{}", self.dup_occ);
                }
                Ordering::Greater => {
                    self.dup_occ = 0;
                    self.prev_base_key = Some(base_key);
                }
            }
        } else {
            self.prev_base_key = Some(base_key);
        }

        Ok(Some(FetchedRow {
            key: final_key,
            pk_key,
            pk_values,
            values,
            pending_blobs,
        }))
    }
}

/// Attempt an O(1)-memory streaming two-cursor merge over SQLite's `ORDER BY pk / rowid` cursors.
/// Returns `Ok(None)` if SQLite's dynamic-typing sort order ever diverges from Rust `RowKey` order,
/// letting the caller transparently fall back to the exact Rust-sorted two-pointer merge.
#[allow(clippy::too_many_arguments)]
fn try_stream_diff_both_sides(
    table_name: &str,
    status: SchemaObjectStatus,
    left_conn: &Connection,
    lt: &TableSchema,
    right_conn: &Connection,
    rt: &TableSchema,
    layout: &TableAlignLayout,
    strategy: KeyStrategy,
    pk_columns: &[String],
    rowid_alias: Option<&str>,
    options: &CompareOptions,
    blob_store: &mut BTreeMap<String, String>,
) -> SqliteResult<Option<TableDataDiff>> {
    if layout.left_col_names.is_empty() || layout.right_col_names.is_empty() {
        return Ok(None);
    }

    let fetch_limit = options.max_rows_per_table.saturating_add(1);
    let (l_sql, l_has_rowid) = build_select_sql(
        lt,
        &layout.left_col_names,
        strategy,
        pk_columns,
        rowid_alias,
        fetch_limit,
    );
    let (r_sql, r_has_rowid) = build_select_sql(
        rt,
        &layout.right_col_names,
        strategy,
        pk_columns,
        rowid_alias,
        fetch_limit,
    );

    let mut l_stmt = left_conn.prepare(&l_sql)?;
    let mut r_stmt = right_conn.prepare(&r_sql)?;
    let mut l_rows = l_stmt.query([])?;
    let mut r_rows = r_stmt.query([])?;

    let mut l_cur = StreamCursorState::new(
        &layout.left_col_names,
        strategy,
        pk_columns,
        rowid_alias,
        l_has_rowid,
    );
    let mut r_cur = StreamCursorState::new(
        &layout.right_col_names,
        strategy,
        pk_columns,
        rowid_alias,
        r_has_rowid,
    );

    let mut l_next = l_cur.next_row(&mut l_rows, layout.left_col_names.len(), options)?;
    let mut r_next = r_cur.next_row(&mut r_rows, layout.right_col_names.len(), options)?;
    if l_cur.out_of_order || r_cur.out_of_order {
        return Ok(None);
    }

    // Use a local blob staging map so if we ever bail out on out-of-order, `blob_store` is untouched.
    let mut local_blobs = BTreeMap::new();
    let mut counters = MergeCounters::new();

    loop {
        match (l_next.take(), r_next.take()) {
            (Some(lr), Some(rr)) => match lr.key.cmp(&rr.key) {
                Ordering::Less => {
                    counters.push_removed(lr, layout, &mut local_blobs);
                    r_next = Some(rr);
                    l_next = l_cur.next_row(&mut l_rows, layout.left_col_names.len(), options)?;
                }
                Ordering::Greater => {
                    counters.push_added(rr, layout, &mut local_blobs);
                    l_next = Some(lr);
                    r_next = r_cur.next_row(&mut r_rows, layout.right_col_names.len(), options)?;
                }
                Ordering::Equal => {
                    counters.push_matched(
                        lr,
                        rr,
                        layout,
                        status,
                        strategy,
                        options,
                        &mut local_blobs,
                    );
                    l_next = l_cur.next_row(&mut l_rows, layout.left_col_names.len(), options)?;
                    r_next = r_cur.next_row(&mut r_rows, layout.right_col_names.len(), options)?;
                }
            },
            (Some(lr), None) => {
                counters.push_removed(lr, layout, &mut local_blobs);
                l_next = l_cur.next_row(&mut l_rows, layout.left_col_names.len(), options)?;
            }
            (None, Some(rr)) => {
                counters.push_added(rr, layout, &mut local_blobs);
                r_next = r_cur.next_row(&mut r_rows, layout.right_col_names.len(), options)?;
            }
            (None, None) => break,
        }
        if l_cur.out_of_order || r_cur.out_of_order {
            return Ok(None);
        }
    }

    for (k, v) in local_blobs {
        blob_store.entry(k).or_insert(v);
    }

    Ok(Some(TableDataDiff {
        table_name: table_name.to_string(),
        status,
        columns: layout.union_columns.clone(),
        pk_columns: pk_columns.to_vec(),
        key_strategy: strategy,
        rowid_alias: rowid_alias.map(ToString::to_string),
        left_rows: lt.row_count,
        right_rows: rt.row_count,
        added_rows: counters.added_rows,
        removed_rows: counters.removed_rows,
        modified_rows: counters.modified_rows,
        unchanged_rows: counters.unchanged_rows,
        truncated: l_cur.truncated || r_cur.truncated,
        rows: counters.rows,
    }))
}

/// Consume two `Vec<FetchedRow>`s by value: sort in Rust, disambiguate any duplicate keys in place,
/// and two-pointer merge with zero `BTreeMap`/`BTreeSet` overhead.
#[allow(clippy::too_many_arguments)]
fn merge_fetched_vecs(
    table_name: &str,
    status: SchemaObjectStatus,
    lt: &TableSchema,
    rt: &TableSchema,
    layout: TableAlignLayout,
    strategy: KeyStrategy,
    pk_columns: Vec<String>,
    rowid_alias: Option<String>,
    mut left_fetched: Vec<FetchedRow>,
    left_trunc: bool,
    mut right_fetched: Vec<FetchedRow>,
    right_trunc: bool,
    options: &CompareOptions,
    blob_store: &mut BTreeMap<String, String>,
) -> TableDataDiff {
    sort_and_disambiguate(&mut left_fetched);
    sort_and_disambiguate(&mut right_fetched);

    let mut l_iter = left_fetched.into_iter().peekable();
    let mut r_iter = right_fetched.into_iter().peekable();
    let mut counters = MergeCounters::new();

    loop {
        match (l_iter.peek(), r_iter.peek()) {
            (Some(l), Some(r)) => match l.key.cmp(&r.key) {
                Ordering::Less => {
                    if let Some(lr) = l_iter.next() {
                        counters.push_removed(lr, &layout, blob_store);
                    }
                }
                Ordering::Greater => {
                    if let Some(rr) = r_iter.next() {
                        counters.push_added(rr, &layout, blob_store);
                    }
                }
                Ordering::Equal => {
                    if let (Some(lr), Some(rr)) = (l_iter.next(), r_iter.next()) {
                        counters.push_matched(
                            lr, rr, &layout, status, strategy, options, blob_store,
                        );
                    }
                }
            },
            (Some(_), None) => {
                if let Some(lr) = l_iter.next() {
                    counters.push_removed(lr, &layout, blob_store);
                }
            }
            (None, Some(_)) => {
                if let Some(rr) = r_iter.next() {
                    counters.push_added(rr, &layout, blob_store);
                }
            }
            (None, None) => break,
        }
    }

    TableDataDiff {
        table_name: table_name.to_string(),
        status,
        columns: layout.union_columns,
        pk_columns,
        key_strategy: strategy,
        rowid_alias,
        left_rows: lt.row_count,
        right_rows: rt.row_count,
        added_rows: counters.added_rows,
        removed_rows: counters.removed_rows,
        modified_rows: counters.modified_rows,
        unchanged_rows: counters.unchanged_rows,
        truncated: left_trunc || right_trunc,
        rows: counters.rows,
    }
}

fn sort_and_disambiguate(rows: &mut [FetchedRow]) {
    rows.sort_unstable_by(|a, b| a.key.cmp(&b.key));
    let mut prev_base: Option<RowKey> = None;
    let mut dup_occ = 0i64;
    let mut any_dup = false;
    for row in rows.iter_mut() {
        if let Some(ref prev) = prev_base
            && &row.key == prev
        {
            dup_occ += 1;
            row.key.0.push(KeyAtom::Integer(dup_occ));
            row.pk_key = format!("{}#{dup_occ}", row.pk_key);
            any_dup = true;
            continue;
        }
        dup_occ = 0;
        prev_base = Some(row.key.clone());
    }
    if any_dup {
        rows.sort_unstable_by(|a, b| a.key.cmp(&b.key));
    }
}

#[allow(clippy::too_many_arguments)]
fn diff_both_sides_table(
    table_name: &str,
    status: SchemaObjectStatus,
    left_conn: &Connection,
    lt: &TableSchema,
    right_conn: &Connection,
    rt: &TableSchema,
    options: &CompareOptions,
    blob_store: &mut BTreeMap<String, String>,
) -> SqliteResult<TableDataDiff> {
    let layout = TableAlignLayout::build(lt, rt);
    let (strategy, pk_columns, rowid_alias) = choose_pair_strategy(lt, rt);

    // Fast path: O(1)-RAM streaming cursor merge for RowId and standard PrimaryKey tables.
    let can_stream = matches!(strategy, KeyStrategy::RowId)
        || (strategy == KeyStrategy::PrimaryKey && !table_has_custom_collation(lt, rt));
    if can_stream
        && let Some(diff) = try_stream_diff_both_sides(
            table_name,
            status,
            left_conn,
            lt,
            right_conn,
            rt,
            &layout,
            strategy,
            &pk_columns,
            rowid_alias.as_deref(),
            options,
            blob_store,
        )?
    {
        return Ok(diff);
    }

    let (left_fetched, left_trunc) = fetch_table_rows(
        left_conn,
        lt,
        &layout.left_col_names,
        strategy,
        &pk_columns,
        rowid_alias.as_deref(),
        options,
    )?;
    let (right_fetched, right_trunc) = fetch_table_rows(
        right_conn,
        rt,
        &layout.right_col_names,
        strategy,
        &pk_columns,
        rowid_alias.as_deref(),
        options,
    )?;

    Ok(merge_fetched_vecs(
        table_name,
        status,
        lt,
        rt,
        layout,
        strategy,
        pk_columns,
        rowid_alias,
        left_fetched,
        left_trunc,
        right_fetched,
        right_trunc,
        options,
        blob_store,
    ))
}

#[allow(clippy::too_many_arguments)]
fn diff_both_sides_table_parallel(
    table_name: &str,
    status: SchemaObjectStatus,
    left_conn: &mut Connection,
    lt: &TableSchema,
    right_conn: &mut Connection,
    rt: &TableSchema,
    options: &CompareOptions,
    blob_store: &mut BTreeMap<String, String>,
) -> SqliteResult<TableDataDiff> {
    let layout = TableAlignLayout::build(lt, rt);
    let (strategy, pk_columns, rowid_alias) = choose_pair_strategy(lt, rt);

    // Fast path: O(1)-RAM streaming cursor merge for RowId and standard PrimaryKey tables.
    let can_stream = matches!(strategy, KeyStrategy::RowId)
        || (strategy == KeyStrategy::PrimaryKey && !table_has_custom_collation(lt, rt));
    if can_stream
        && let Some(diff) = try_stream_diff_both_sides(
            table_name,
            status,
            left_conn,
            lt,
            right_conn,
            rt,
            &layout,
            strategy,
            &pk_columns,
            rowid_alias.as_deref(),
            options,
            blob_store,
        )?
    {
        return Ok(diff);
    }

    // Parallel L/R table fetches on owned connections for RowHash / custom-collation PK fallback.
    let left_c = &mut *left_conn;
    let right_c = &mut *right_conn;
    let left_cols = &layout.left_col_names;
    let right_cols = &layout.right_col_names;
    let pk_cols = &pk_columns;
    let rowid_ref = rowid_alias.as_deref();
    let (left_res, right_res) = rayon::join(
        move || {
            let conn = left_c;
            fetch_table_rows(conn, lt, left_cols, strategy, pk_cols, rowid_ref, options)
        },
        move || {
            let conn = right_c;
            fetch_table_rows(conn, rt, right_cols, strategy, pk_cols, rowid_ref, options)
        },
    );
    let (left_fetched, left_trunc) = left_res?;
    let (right_fetched, right_trunc) = right_res?;

    Ok(merge_fetched_vecs(
        table_name,
        status,
        lt,
        rt,
        layout,
        strategy,
        pk_columns,
        rowid_alias,
        left_fetched,
        left_trunc,
        right_fetched,
        right_trunc,
        options,
        blob_store,
    ))
}

fn choose_single_side_strategy(table: &TableSchema) -> (KeyStrategy, Vec<String>, Option<String>) {
    if !table.primary_key_columns.is_empty() {
        return (
            KeyStrategy::PrimaryKey,
            table.primary_key_columns.clone(),
            None,
        );
    }
    if !table.without_rowid
        && let Some(alias) = find_unshadowed_rowid_alias(&[table])
    {
        return (
            KeyStrategy::RowId,
            vec![alias.to_string()],
            Some(alias.to_string()),
        );
    }
    (KeyStrategy::RowHash, Vec::new(), None)
}

fn choose_pair_strategy(
    lt: &TableSchema,
    rt: &TableSchema,
) -> (KeyStrategy, Vec<String>, Option<String>) {
    if !lt.primary_key_columns.is_empty() && lt.primary_key_columns == rt.primary_key_columns {
        return (
            KeyStrategy::PrimaryKey,
            lt.primary_key_columns.clone(),
            None,
        );
    }
    if !lt.without_rowid
        && !rt.without_rowid
        && let Some(alias) = find_unshadowed_rowid_alias(&[lt, rt])
    {
        return (
            KeyStrategy::RowId,
            vec![alias.to_string()],
            Some(alias.to_string()),
        );
    }
    (KeyStrategy::RowHash, Vec::new(), None)
}

fn find_unshadowed_rowid_alias(tables: &[&TableSchema]) -> Option<&'static str> {
    ["rowid", "_rowid_", "oid"]
        .into_iter()
        .find(|alias| !tables.iter().any(|t| t.has_column_ci(alias)))
}

#[allow(clippy::too_many_arguments)]
fn fetch_table_rows(
    conn: &Connection,
    table: &TableSchema,
    columns: &[String],
    strategy: KeyStrategy,
    pk_columns: &[String],
    rowid_alias: Option<&str>,
    options: &CompareOptions,
) -> SqliteResult<(Vec<FetchedRow>, bool)> {
    if columns.is_empty() {
        return Ok((Vec::new(), false));
    }

    let fetch_limit = options.max_rows_per_table.saturating_add(1);
    let (sql, has_leading_rowid) =
        build_select_sql(table, columns, strategy, pk_columns, rowid_alias, fetch_limit);

    let col_positions: HashMap<&str, usize> = columns
        .iter()
        .enumerate()
        .map(|(i, c)| (c.as_str(), i))
        .collect();
    let pk_indices: Vec<usize> = pk_columns
        .iter()
        .map(|c| col_positions.get(c.as_str()).copied().unwrap_or(usize::MAX))
        .collect();

    let mut stmt = conn.prepare(&sql)?;
    let mut query_rows = stmt.query([])?;
    let mut fetched = Vec::new();
    let mut truncated = false;
    let mut hash_occurrences: HashMap<String, usize> = HashMap::new();

    while let Some(row) = query_rows.next()? {
        if fetched.len() >= options.max_rows_per_table {
            truncated = true;
            break;
        }

        let offset = usize::from(has_leading_rowid);
        let rowid_val = if has_leading_rowid {
            Some(row.get::<_, i64>(0)?)
        } else {
            None
        };

        let mut values = Vec::with_capacity(columns.len());
        let mut pending_blobs = Vec::new();
        for col_idx in 0..columns.len() {
            let val_ref = row.get_ref(offset + col_idx)?;
            let (cell, pending) = SqlCellValue::from_value_ref_deferred(
                val_ref,
                options.blob_preview_bytes,
                options.max_inline_blob_bytes,
            );
            if let Some(p) = pending {
                pending_blobs.push(p);
            }
            values.push(cell);
        }

        let (key, pk_key, pk_values) = match strategy {
            KeyStrategy::PrimaryKey => {
                let mut atoms = Vec::with_capacity(pk_columns.len());
                let mut labels = Vec::with_capacity(pk_columns.len());
                let mut pairs = Vec::with_capacity(pk_columns.len());
                for (pk_col, &idx) in pk_columns.iter().zip(&pk_indices) {
                    let val = values.get(idx).cloned().unwrap_or(SqlCellValue::Null);
                    atoms.push(KeyAtom::from_cell(&val));
                    labels.push(val.display_compact());
                    pairs.push((pk_col.clone(), val));
                }
                (RowKey(atoms), labels.join(" | "), pairs)
            }
            KeyStrategy::RowId => {
                let id = rowid_val.unwrap_or(0);
                let alias = rowid_alias.unwrap_or("rowid").to_string();
                let cell = SqlCellValue::Integer(id);
                (
                    RowKey(vec![KeyAtom::Integer(id)]),
                    id.to_string(),
                    vec![(alias, cell)],
                )
            }
            KeyStrategy::RowHash => {
                let hash_hex = hash_canonical_row(columns, &values);
                let occ = hash_occurrences.entry(hash_hex.clone()).or_insert(0);
                let ord = *occ;
                *occ += 1;
                let short = &hash_hex[..hash_hex.len().min(16)];
                let label = if ord == 0 {
                    format!("hash:{short}")
                } else {
                    format!("hash:{short}#{ord}")
                };
                (
                    RowKey(vec![
                        KeyAtom::Text(hash_hex),
                        KeyAtom::Integer(ord as i64),
                    ]),
                    label,
                    Vec::new(),
                )
            }
        };

        fetched.push(FetchedRow {
            key,
            pk_key,
            pk_values,
            values,
            pending_blobs,
        });
    }

    Ok((fetched, truncated))
}

fn hash_canonical_row(columns: &[String], values: &[SqlCellValue]) -> String {
    let mut hasher = blake3::Hasher::new();
    for (col, val) in columns.iter().zip(values.iter()) {
        hasher.update(&(col.len() as u64).to_le_bytes());
        hasher.update(col.as_bytes());
        match val {
            SqlCellValue::Null => {
                hasher.update(&[0u8]);
            }
            SqlCellValue::Integer(i) => {
                hasher.update(&[1u8]);
                hasher.update(&i.to_le_bytes());
            }
            SqlCellValue::Real(f) => {
                hasher.update(&[2u8]);
                let bits = if f.is_nan() {
                    f64::NAN.to_bits()
                } else if *f == 0.0 {
                    0.0_f64.to_bits()
                } else {
                    f.to_bits()
                };
                hasher.update(&bits.to_le_bytes());
            }
            SqlCellValue::Text(s) => {
                hasher.update(&[3u8]);
                hasher.update(&(s.len() as u64).to_le_bytes());
                hasher.update(s.as_bytes());
            }
            SqlCellValue::Blob { len, blake3, .. } => {
                hasher.update(&[4u8]);
                hasher.update(&(*len as u64).to_le_bytes());
                hasher.update(blake3.as_bytes());
            }
        }
    }
    hasher.finalize().to_hex().to_string()
}

/// Internal RAII temporary file guard in `std::env::temp_dir()` for read-only byte comparison
/// and atomic `VACUUM INTO` serialization.
pub(crate) struct TempSqliteFile {
    path: PathBuf,
}

impl TempSqliteFile {
    pub(crate) fn reserve_empty(prefix: &str) -> SqliteResult<Self> {
        let seq = TEMP_FILE_COUNTER.fetch_add(1, AtomicOrdering::Relaxed);
        let pid = std::process::id();
        let ts = Utc::now().timestamp_nanos_opt().unwrap_or(0);
        let path = std::env::temp_dir().join(format!("lc-sqlite-{prefix}-{pid}-{ts}-{seq}.db"));
        if path.exists() {
            let _ = std::fs::remove_file(&path);
        }
        Ok(Self { path })
    }

    pub(crate) fn from_bytes(prefix: &str, bytes: &[u8]) -> SqliteResult<Self> {
        let guard = Self::reserve_empty(prefix)?;
        std::fs::write(&guard.path, bytes)?;
        Ok(guard)
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempSqliteFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
        let wal = PathBuf::from(format!("{}-wal", self.path.display()));
        let shm = PathBuf::from(format!("{}-shm", self.path.display()));
        let journal = PathBuf::from(format!("{}-journal", self.path.display()));
        let _ = std::fs::remove_file(wal);
        let _ = std::fs::remove_file(shm);
        let _ = std::fs::remove_file(journal);
    }
}
