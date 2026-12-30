//! SQLite forensic schema inspector, metadata extractor, and structural schema diff engine.
//!
//! Opens target SQLite databases strictly read-only (`OpenFlags::SQLITE_OPEN_READ_ONLY` +
//! `PRAGMA query_only = ON`) so forensic evidence is never mutated, while also exposing an
//! `open_in_memory` helper for demos and automated tests.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::Read;
use std::path::Path;

use rusqlite::{Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{SqliteError, SqliteResult};

/// Standard 16-byte SQLite 3 database file header magic.
pub const SQLITE_HEADER_MAGIC: &[u8; 16] = b"SQLite format 3\0";

/// Minimum header size of a non-empty SQLite 3 database file.
const SQLITE_MIN_HEADER_LEN: usize = 100;

/// Schema object category present in `sqlite_master`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SchemaObjectKind {
    Table,
    Index,
    Trigger,
    View,
}

impl SchemaObjectKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Table => "table",
            Self::Index => "index",
            Self::Trigger => "trigger",
            Self::View => "view",
        }
    }
}

/// Comparison status of a schema object (table, index, trigger, or view).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SchemaObjectStatus {
    Unchanged,
    Added,
    Removed,
    Modified,
}

/// Comparison status of a single column within a table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ColumnDiffStatus {
    Unchanged,
    Added,
    Removed,
    Modified,
}

/// Column definition extracted via `PRAGMA table_info(...)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ColumnSchema {
    pub cid: i64,
    pub name: String,
    pub col_type: String,
    pub notnull: bool,
    pub default_value: Option<String>,
    /// 0 if not part of the primary key; 1..=N is the 1-based ordinal inside the primary key.
    pub pk_order: usize,
}

/// Foreign key constraint extracted via `PRAGMA foreign_key_list(...)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForeignKeySchema {
    pub id: i64,
    pub seq: i64,
    pub ref_table: String,
    pub from_column: String,
    pub to_column: Option<String>,
    pub on_update: String,
    pub on_delete: String,
    pub match_clause: String,
}

/// Full structural description of a user table in a SQLite database.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TableSchema {
    pub name: String,
    pub sql: String,
    pub columns: Vec<ColumnSchema>,
    /// Primary key column names ordered by `pk_order` ascending.
    pub primary_key_columns: Vec<String>,
    pub foreign_keys: Vec<ForeignKeySchema>,
    pub without_rowid: bool,
    pub is_strict: bool,
    pub row_count: u64,
}

impl TableSchema {
    /// Look up a column by exact name.
    pub fn column(&self, name: &str) -> Option<&ColumnSchema> {
        self.columns.iter().find(|c| c.name == name)
    }

    /// Return whether a column with `name` exists (case-insensitive per SQLite rules).
    pub fn has_column_ci(&self, name: &str) -> bool {
        self.columns
            .iter()
            .any(|c| c.name.eq_ignore_ascii_case(name))
    }
}

/// Explicit index definition extracted from `sqlite_master` (excludes internal `sqlite_%`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexSchema {
    pub name: String,
    pub table_name: String,
    pub sql: Option<String>,
    pub unique: bool,
}

/// Trigger definition extracted from `sqlite_master`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TriggerSchema {
    pub name: String,
    pub table_name: String,
    pub sql: String,
}

/// View definition extracted from `sqlite_master`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ViewSchema {
    pub name: String,
    pub sql: String,
    pub columns: Vec<ColumnSchema>,
}

/// Complete schema snapshot of a SQLite database (excluding `sqlite_%` internal objects).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DatabaseSchema {
    pub tables: Vec<TableSchema>,
    pub indexes: Vec<IndexSchema>,
    pub triggers: Vec<TriggerSchema>,
    pub views: Vec<ViewSchema>,
}

impl DatabaseSchema {
    pub fn table(&self, name: &str) -> Option<&TableSchema> {
        self.tables.iter().find(|t| t.name == name)
    }

    pub fn index(&self, name: &str) -> Option<&IndexSchema> {
        self.indexes.iter().find(|i| i.name == name)
    }

    pub fn trigger(&self, name: &str) -> Option<&TriggerSchema> {
        self.triggers.iter().find(|t| t.name == name)
    }

    pub fn view(&self, name: &str) -> Option<&ViewSchema> {
        self.views.iter().find(|v| v.name == name)
    }

    pub fn total_rows(&self) -> u64 {
        self.tables
            .iter()
            .fold(0u64, |acc, t| acc.saturating_add(t.row_count))
    }
}

/// Forensic metadata & chain-of-custody digests for an inspected SQLite database.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DatabaseMetadata {
    pub label: String,
    pub path: Option<String>,
    pub file_size: u64,
    pub sha256: String,
    pub blake3: String,
    pub sqlite_version: String,
    pub page_size: u64,
    pub page_count: u64,
    pub freelist_count: u64,
    pub encoding: String,
    pub user_version: i64,
    pub application_id: i64,
    pub journal_mode: String,
    pub total_tables: usize,
    pub total_indexes: usize,
    pub total_triggers: usize,
    pub total_views: usize,
    pub total_rows: u64,
}

/// Column-level difference within a modified (or added/removed) table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ColumnDiff {
    pub name: String,
    pub status: ColumnDiffStatus,
    pub left: Option<ColumnSchema>,
    pub right: Option<ColumnSchema>,
    pub changes: Vec<String>,
}

/// Structural diff for a single table across Left and Right databases.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TableSchemaDiff {
    pub name: String,
    pub status: SchemaObjectStatus,
    pub left_sql: Option<String>,
    pub right_sql: Option<String>,
    pub left_row_count: Option<u64>,
    pub right_row_count: Option<u64>,
    pub left_without_rowid: Option<bool>,
    pub right_without_rowid: Option<bool>,
    pub column_diffs: Vec<ColumnDiff>,
    pub added_columns: Vec<ColumnSchema>,
    pub removed_columns: Vec<ColumnSchema>,
    pub modified_columns: Vec<ColumnDiff>,
    pub foreign_keys_changed: bool,
    pub left_foreign_keys: Vec<ForeignKeySchema>,
    pub right_foreign_keys: Vec<ForeignKeySchema>,
    pub ddl_changed: bool,
}

/// Structural diff for an index, trigger, or view.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObjectDiff {
    pub kind: SchemaObjectKind,
    pub name: String,
    pub table_name: Option<String>,
    pub status: SchemaObjectStatus,
    pub left_sql: Option<String>,
    pub right_sql: Option<String>,
}

/// Aggregate counts across all schema object types.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchemaDiffSummary {
    pub tables_added: usize,
    pub tables_removed: usize,
    pub tables_modified: usize,
    pub tables_unchanged: usize,
    pub indexes_added: usize,
    pub indexes_removed: usize,
    pub indexes_modified: usize,
    pub indexes_unchanged: usize,
    pub triggers_added: usize,
    pub triggers_removed: usize,
    pub triggers_modified: usize,
    pub triggers_unchanged: usize,
    pub views_added: usize,
    pub views_removed: usize,
    pub views_modified: usize,
    pub views_unchanged: usize,
}

impl SchemaDiffSummary {
    pub fn total_changes(&self) -> usize {
        self.tables_added
            + self.tables_removed
            + self.tables_modified
            + self.indexes_added
            + self.indexes_removed
            + self.indexes_modified
            + self.triggers_added
            + self.triggers_removed
            + self.triggers_modified
            + self.views_added
            + self.views_removed
            + self.views_modified
    }
}

/// Complete schema-level comparison result across tables, indexes, triggers, and views.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchemaDiff {
    pub tables: Vec<TableSchemaDiff>,
    pub indexes: Vec<ObjectDiff>,
    pub triggers: Vec<ObjectDiff>,
    pub views: Vec<ObjectDiff>,
    pub summary: SchemaDiffSummary,
}

impl SchemaDiff {
    /// Returns `true` if any table, index, trigger, or view was added, removed, or modified.
    pub fn has_changes(&self) -> bool {
        self.summary.total_changes() > 0
    }

    pub fn table_diff(&self, name: &str) -> Option<&TableSchemaDiff> {
        self.tables.iter().find(|t| t.name == name)
    }
}

/// Quote a SQLite identifier safely using double quotes (`"` escaped as `""`).
///
/// Embedded NUL characters are stripped so identifier strings can never truncate C API calls.
pub fn quote_ident(name: &str) -> String {
    let sanitized = name.replace('\0', "");
    format!("\"{}\"", sanitized.replace('"', "\"\""))
}

/// Validate that a byte buffer is either an empty SQLite database (0 bytes) or carries the
/// standard `SQLite format 3\0` 16-byte header magic and minimum 100-byte database header.
pub fn validate_sqlite_bytes(bytes: &[u8]) -> SqliteResult<()> {
    if bytes.is_empty() {
        return Ok(());
    }
    if bytes.len() < SQLITE_MIN_HEADER_LEN {
        return Err(SqliteError::InvalidDatabase(format!(
            "file too small to be a SQLite 3 database ({} bytes, minimum {})",
            bytes.len(),
            SQLITE_MIN_HEADER_LEN
        )));
    }
    if &bytes[..16] != SQLITE_HEADER_MAGIC {
        return Err(SqliteError::InvalidDatabase(
            "missing 'SQLite format 3' magic header".into(),
        ));
    }
    Ok(())
}

/// Compute lowercase hex `(sha256, blake3)` forensic digests over a byte slice.
pub fn compute_digests(bytes: &[u8]) -> (String, String) {
    const PARALLEL_THRESHOLD: usize = 128 * 1024;
    let calc_sha = || {
        let mut sha = Sha256::new();
        sha.update(bytes);
        encode_hex_lower(&sha.finalize())
    };
    let calc_b3 = || {
        if bytes.len() >= PARALLEL_THRESHOLD {
            let mut h = blake3::Hasher::new();
            h.update_rayon(bytes);
            h.finalize().to_hex().to_string()
        } else {
            blake3::hash(bytes).to_hex().to_string()
        }
    };
    if bytes.len() >= PARALLEL_THRESHOLD {
        rayon::join(calc_sha, calc_b3)
    } else {
        (calc_sha(), calc_b3())
    }
}

/// Stream-hash a file on disk to compute `(file_size, sha256_hex, blake3_hex)` without loading
/// giant 500MB+ databases into RAM.
pub fn compute_file_digests(path: &Path) -> SqliteResult<(u64, String, String)> {
    let mut file = File::open(path)?;
    let mut sha = Sha256::new();
    let mut b3 = blake3::Hasher::new();
    let mut total: u64 = 0;
    let mut header = Vec::with_capacity(SQLITE_MIN_HEADER_LEN);
    let mut buf = [0u8; 64 * 1024];

    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        let chunk = &buf[..n];
        if header.len() < SQLITE_MIN_HEADER_LEN {
            let need = (SQLITE_MIN_HEADER_LEN - header.len()).min(n);
            header.extend_from_slice(&chunk[..need]);
        }
        sha.update(chunk);
        b3.update(chunk);
        total = total.saturating_add(n as u64);
    }

    if total > 0 {
        validate_sqlite_bytes(&header)?;
    }

    let sha_hex = encode_hex_lower(&sha.finalize());
    let b3_hex = b3.finalize().to_hex().to_string();
    Ok((total, sha_hex, b3_hex))
}

/// Open an existing SQLite database file strictly read-only (`SQLITE_OPEN_READ_ONLY`) with
/// `PRAGMA query_only = ON` enabled as defense-in-depth.
pub fn open_readonly(path: &Path) -> SqliteResult<Connection> {
    if !path.exists() {
        return Err(SqliteError::Io(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("SQLite database file not found: {}", path.display()),
        )));
    }

    // Validate header before handing to SQLite so non-DB files fail deterministically.
    let mut file = File::open(path)?;
    let mut header = [0u8; SQLITE_MIN_HEADER_LEN];
    let n = file.read(&mut header)?;
    if n > 0 {
        validate_sqlite_bytes(&header[..n])?;
    }

    let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    conn.pragma_update(None, "query_only", true)?;
    let _ = conn.execute_batch(
        "PRAGMA mmap_size = 268435456; PRAGMA cache_size = -65536; PRAGMA temp_store = MEMORY;",
    );
    Ok(conn)
}

/// Open a fresh in-memory SQLite database connection (for demos, migrations, and tests).
pub fn open_in_memory() -> SqliteResult<Connection> {
    Ok(Connection::open_in_memory()?)
}

/// Extract the full user schema (`Table`, `Index`, `Trigger`, `View`, columns, foreign keys, and
/// exact row counts) from an open SQLite connection, excluding internal `sqlite_%` objects.
pub fn inspect_schema(conn: &Connection) -> SqliteResult<DatabaseSchema> {
    let mut raw_tables: Vec<(String, String)> = Vec::new();
    let mut raw_indexes: Vec<(String, String, Option<String>)> = Vec::new();
    let mut raw_triggers: Vec<(String, String, String)> = Vec::new();
    let mut raw_views: Vec<(String, String)> = Vec::new();

    {
        let mut stmt = conn.prepare(
            "SELECT type, name, tbl_name, sql
             FROM sqlite_master
             WHERE name NOT LIKE 'sqlite_%'
               AND (tbl_name IS NULL OR tbl_name NOT LIKE 'sqlite_%')
             ORDER BY type ASC, name ASC",
        )?;

        let rows = stmt.query_map([], |row| {
            let obj_type: String = row.get(0)?;
            let name: String = row.get(1)?;
            let tbl_name: Option<String> = row.get(2)?;
            let sql: Option<String> = row.get(3)?;
            Ok((obj_type, name, tbl_name, sql))
        })?;

        for row in rows {
            let (obj_type, name, tbl_name, sql) = row?;
            match obj_type.as_str() {
                "table" => {
                    raw_tables.push((name, sql.unwrap_or_default()));
                }
                "index" => {
                    raw_indexes.push((name, tbl_name.unwrap_or_default(), sql));
                }
                "trigger" => {
                    raw_triggers.push((name, tbl_name.unwrap_or_default(), sql.unwrap_or_default()));
                }
                "view" => {
                    raw_views.push((name, sql.unwrap_or_default()));
                }
                _ => {}
            }
        }
    }

    let mut tables = Vec::with_capacity(raw_tables.len());
    for (name, sql) in raw_tables {
        let columns = query_table_columns(conn, &name)?;
        let foreign_keys = query_foreign_keys(conn, &name)?;

        let mut pk_pairs: Vec<(usize, String)> = columns
            .iter()
            .filter(|c| c.pk_order > 0)
            .map(|c| (c.pk_order, c.name.clone()))
            .collect();
        pk_pairs.sort_by_key(|(ord, _)| *ord);
        let primary_key_columns: Vec<String> = pk_pairs.into_iter().map(|(_, n)| n).collect();

        let without_rowid = detect_without_rowid(conn, &name, &sql, &columns);
        let is_strict = detect_strict_table(&sql);
        let row_count = query_row_count(conn, &name)?;

        tables.push(TableSchema {
            name,
            sql,
            columns,
            primary_key_columns,
            foreign_keys,
            without_rowid,
            is_strict,
            row_count,
        });
    }

    let mut indexes = Vec::with_capacity(raw_indexes.len());
    for (name, table_name, sql) in raw_indexes {
        let unique = detect_index_unique(conn, &table_name, &name, sql.as_deref());
        indexes.push(IndexSchema {
            name,
            table_name,
            sql,
            unique,
        });
    }

    let triggers = raw_triggers
        .into_iter()
        .map(|(name, table_name, sql)| TriggerSchema {
            name,
            table_name,
            sql,
        })
        .collect();

    let mut views = Vec::with_capacity(raw_views.len());
    for (name, sql) in raw_views {
        // PRAGMA table_info may fail if a view references a dropped table; degrade gracefully.
        let columns = query_table_columns(conn, &name).unwrap_or_default();
        views.push(ViewSchema { name, sql, columns });
    }

    Ok(DatabaseSchema {
        tables,
        indexes,
        triggers,
        views,
    })
}

/// Extract forensic database metadata (`page_size`, `page_count`, `freelist_count`, `encoding`,
/// `user_version`, `application_id`, `journal_mode`, SQLite version, and object counts).
pub fn inspect_metadata(
    conn: &Connection,
    label: impl Into<String>,
    path: Option<String>,
    file_size: u64,
    sha256: String,
    blake3: String,
    schema: &DatabaseSchema,
) -> SqliteResult<DatabaseMetadata> {
    let sqlite_version: String =
        conn.query_row("SELECT sqlite_version()", [], |row| row.get(0))?;
    let page_size = query_pragma_u64(conn, "page_size").unwrap_or(0);
    let page_count = query_pragma_u64(conn, "page_count").unwrap_or(0);
    let freelist_count = query_pragma_u64(conn, "freelist_count").unwrap_or(0);
    let encoding = query_pragma_string(conn, "encoding").unwrap_or_else(|| "UTF-8".into());
    let user_version = query_pragma_i64(conn, "user_version").unwrap_or(0);
    let application_id = query_pragma_i64(conn, "application_id").unwrap_or(0);
    let journal_mode = query_pragma_string(conn, "journal_mode").unwrap_or_else(|| "delete".into());

    Ok(DatabaseMetadata {
        label: label.into(),
        path,
        file_size,
        sha256,
        blake3,
        sqlite_version,
        page_size,
        page_count,
        freelist_count,
        encoding,
        user_version,
        application_id,
        journal_mode,
        total_tables: schema.tables.len(),
        total_indexes: schema.indexes.len(),
        total_triggers: schema.triggers.len(),
        total_views: schema.views.len(),
        total_rows: schema.total_rows(),
    })
}

/// Compute a structured [`SchemaDiff`] comparing Left and Right database schemas across all tables
/// (with column-level added/removed/modified deltas and foreign keys), indexes, triggers, and views.
pub fn diff_schemas(left: &DatabaseSchema, right: &DatabaseSchema) -> SchemaDiff {
    let mut summary = SchemaDiffSummary::default();

    // 1. Tables
    let left_tables: BTreeMap<&str, &TableSchema> =
        left.tables.iter().map(|t| (t.name.as_str(), t)).collect();
    let right_tables: BTreeMap<&str, &TableSchema> =
        right.tables.iter().map(|t| (t.name.as_str(), t)).collect();

    let mut all_table_names: Vec<&str> = left_tables
        .keys()
        .chain(right_tables.keys())
        .copied()
        .collect();
    all_table_names.sort_unstable();
    all_table_names.dedup();

    let mut table_diffs = Vec::with_capacity(all_table_names.len());
    for name in all_table_names {
        match (left_tables.get(name), right_tables.get(name)) {
            (None, Some(rt)) => {
                summary.tables_added += 1;
                let column_diffs = rt
                    .columns
                    .iter()
                    .map(|c| ColumnDiff {
                        name: c.name.clone(),
                        status: ColumnDiffStatus::Added,
                        left: None,
                        right: Some(c.clone()),
                        changes: vec!["column added".into()],
                    })
                    .collect();
                table_diffs.push(TableSchemaDiff {
                    name: name.to_string(),
                    status: SchemaObjectStatus::Added,
                    left_sql: None,
                    right_sql: Some(rt.sql.clone()),
                    left_row_count: None,
                    right_row_count: Some(rt.row_count),
                    left_without_rowid: None,
                    right_without_rowid: Some(rt.without_rowid),
                    column_diffs,
                    added_columns: rt.columns.clone(),
                    removed_columns: Vec::new(),
                    modified_columns: Vec::new(),
                    foreign_keys_changed: !rt.foreign_keys.is_empty(),
                    left_foreign_keys: Vec::new(),
                    right_foreign_keys: rt.foreign_keys.clone(),
                    ddl_changed: true,
                });
            }
            (Some(lt), None) => {
                summary.tables_removed += 1;
                let column_diffs = lt
                    .columns
                    .iter()
                    .map(|c| ColumnDiff {
                        name: c.name.clone(),
                        status: ColumnDiffStatus::Removed,
                        left: Some(c.clone()),
                        right: None,
                        changes: vec!["column removed".into()],
                    })
                    .collect();
                table_diffs.push(TableSchemaDiff {
                    name: name.to_string(),
                    status: SchemaObjectStatus::Removed,
                    left_sql: Some(lt.sql.clone()),
                    right_sql: None,
                    left_row_count: Some(lt.row_count),
                    right_row_count: None,
                    left_without_rowid: Some(lt.without_rowid),
                    right_without_rowid: None,
                    column_diffs,
                    added_columns: Vec::new(),
                    removed_columns: lt.columns.clone(),
                    modified_columns: Vec::new(),
                    foreign_keys_changed: !lt.foreign_keys.is_empty(),
                    left_foreign_keys: lt.foreign_keys.clone(),
                    right_foreign_keys: Vec::new(),
                    ddl_changed: true,
                });
            }
            (Some(lt), Some(rt)) => {
                let td = diff_single_table(lt, rt);
                match td.status {
                    SchemaObjectStatus::Modified => summary.tables_modified += 1,
                    SchemaObjectStatus::Unchanged => summary.tables_unchanged += 1,
                    SchemaObjectStatus::Added => summary.tables_added += 1,
                    SchemaObjectStatus::Removed => summary.tables_removed += 1,
                }
                table_diffs.push(td);
            }
            (None, None) => {}
        }
    }

    // 2. Indexes
    let indexes = diff_named_objects(
        SchemaObjectKind::Index,
        left.indexes
            .iter()
            .map(|i| (i.name.as_str(), Some(i.table_name.as_str()), i.sql.as_deref()))
            .collect(),
        right
            .indexes
            .iter()
            .map(|i| (i.name.as_str(), Some(i.table_name.as_str()), i.sql.as_deref()))
            .collect(),
        &mut summary.indexes_added,
        &mut summary.indexes_removed,
        &mut summary.indexes_modified,
        &mut summary.indexes_unchanged,
    );

    // 3. Triggers
    let triggers = diff_named_objects(
        SchemaObjectKind::Trigger,
        left.triggers
            .iter()
            .map(|t| {
                (
                    t.name.as_str(),
                    Some(t.table_name.as_str()),
                    Some(t.sql.as_str()),
                )
            })
            .collect(),
        right
            .triggers
            .iter()
            .map(|t| {
                (
                    t.name.as_str(),
                    Some(t.table_name.as_str()),
                    Some(t.sql.as_str()),
                )
            })
            .collect(),
        &mut summary.triggers_added,
        &mut summary.triggers_removed,
        &mut summary.triggers_modified,
        &mut summary.triggers_unchanged,
    );

    // 4. Views
    let views = diff_named_objects(
        SchemaObjectKind::View,
        left.views
            .iter()
            .map(|v| (v.name.as_str(), None, Some(v.sql.as_str())))
            .collect(),
        right
            .views
            .iter()
            .map(|v| (v.name.as_str(), None, Some(v.sql.as_str())))
            .collect(),
        &mut summary.views_added,
        &mut summary.views_removed,
        &mut summary.views_modified,
        &mut summary.views_unchanged,
    );

    SchemaDiff {
        tables: table_diffs,
        indexes,
        triggers,
        views,
        summary,
    }
}

fn diff_single_table(lt: &TableSchema, rt: &TableSchema) -> TableSchemaDiff {
    let left_cols: BTreeMap<&str, &ColumnSchema> =
        lt.columns.iter().map(|c| (c.name.as_str(), c)).collect();
    let right_cols: BTreeMap<&str, &ColumnSchema> =
        rt.columns.iter().map(|c| (c.name.as_str(), c)).collect();

    // Preserve natural column ordering: Left columns first, then any newly added Right columns.
    let mut ordered_names: Vec<&str> = Vec::with_capacity(lt.columns.len() + rt.columns.len());
    for c in &lt.columns {
        ordered_names.push(c.name.as_str());
    }
    for c in &rt.columns {
        if !left_cols.contains_key(c.name.as_str()) {
            ordered_names.push(c.name.as_str());
        }
    }

    let mut column_diffs = Vec::with_capacity(ordered_names.len());
    let mut added_columns = Vec::new();
    let mut removed_columns = Vec::new();
    let mut modified_columns = Vec::new();

    for col_name in ordered_names {
        match (left_cols.get(col_name), right_cols.get(col_name)) {
            (None, Some(rc)) => {
                added_columns.push((*rc).clone());
                column_diffs.push(ColumnDiff {
                    name: col_name.to_string(),
                    status: ColumnDiffStatus::Added,
                    left: None,
                    right: Some((*rc).clone()),
                    changes: vec![format!("added ({})", format_column_summary(rc))],
                });
            }
            (Some(lc), None) => {
                removed_columns.push((*lc).clone());
                column_diffs.push(ColumnDiff {
                    name: col_name.to_string(),
                    status: ColumnDiffStatus::Removed,
                    left: Some((*lc).clone()),
                    right: None,
                    changes: vec![format!("removed ({})", format_column_summary(lc))],
                });
            }
            (Some(lc), Some(rc)) => {
                let mut changes = Vec::new();
                if !lc.col_type.eq_ignore_ascii_case(&rc.col_type) {
                    changes.push(format!("type: {} -> {}", lc.col_type, rc.col_type));
                }
                if lc.notnull != rc.notnull {
                    changes.push(format!("notnull: {} -> {}", lc.notnull, rc.notnull));
                }
                if normalize_opt_sql(lc.default_value.as_deref())
                    != normalize_opt_sql(rc.default_value.as_deref())
                {
                    changes.push(format!(
                        "default: {} -> {}",
                        lc.default_value.as_deref().unwrap_or("NONE"),
                        rc.default_value.as_deref().unwrap_or("NONE")
                    ));
                }
                if lc.pk_order != rc.pk_order {
                    changes.push(format!("pk_order: {} -> {}", lc.pk_order, rc.pk_order));
                }

                let status = if changes.is_empty() {
                    ColumnDiffStatus::Unchanged
                } else {
                    ColumnDiffStatus::Modified
                };
                let cd = ColumnDiff {
                    name: col_name.to_string(),
                    status,
                    left: Some((*lc).clone()),
                    right: Some((*rc).clone()),
                    changes,
                };
                if status == ColumnDiffStatus::Modified {
                    modified_columns.push(cd.clone());
                }
                column_diffs.push(cd);
            }
            (None, None) => {}
        }
    }

    let foreign_keys_changed = normalized_fks(&lt.foreign_keys) != normalized_fks(&rt.foreign_keys);
    let ddl_changed = canonicalize_table_ddl(&lt.sql) != canonicalize_table_ddl(&rt.sql);
    let structural_changed = !added_columns.is_empty()
        || !removed_columns.is_empty()
        || !modified_columns.is_empty()
        || foreign_keys_changed
        || lt.without_rowid != rt.without_rowid
        || lt.is_strict != rt.is_strict
        || ddl_changed;

    TableSchemaDiff {
        name: lt.name.clone(),
        status: if structural_changed {
            SchemaObjectStatus::Modified
        } else {
            SchemaObjectStatus::Unchanged
        },
        left_sql: Some(lt.sql.clone()),
        right_sql: Some(rt.sql.clone()),
        left_row_count: Some(lt.row_count),
        right_row_count: Some(rt.row_count),
        left_without_rowid: Some(lt.without_rowid),
        right_without_rowid: Some(rt.without_rowid),
        column_diffs,
        added_columns,
        removed_columns,
        modified_columns,
        foreign_keys_changed,
        left_foreign_keys: lt.foreign_keys.clone(),
        right_foreign_keys: rt.foreign_keys.clone(),
        ddl_changed,
    }
}

type NamedObjEntry<'a> = (&'a str, Option<&'a str>, Option<&'a str>);

#[allow(clippy::too_many_arguments)]
fn diff_named_objects(
    kind: SchemaObjectKind,
    left: Vec<NamedObjEntry<'_>>,
    right: Vec<NamedObjEntry<'_>>,
    added_cnt: &mut usize,
    removed_cnt: &mut usize,
    modified_cnt: &mut usize,
    unchanged_cnt: &mut usize,
) -> Vec<ObjectDiff> {
    let left_map: BTreeMap<&str, (Option<&str>, Option<&str>)> = left
        .into_iter()
        .map(|(n, tbl, sql)| (n, (tbl, sql)))
        .collect();
    let right_map: BTreeMap<&str, (Option<&str>, Option<&str>)> = right
        .into_iter()
        .map(|(n, tbl, sql)| (n, (tbl, sql)))
        .collect();

    let mut names: Vec<&str> = left_map.keys().chain(right_map.keys()).copied().collect();
    names.sort_unstable();
    names.dedup();

    let mut out = Vec::with_capacity(names.len());
    for name in names {
        match (left_map.get(name), right_map.get(name)) {
            (None, Some((rtbl, rsql))) => {
                *added_cnt += 1;
                out.push(ObjectDiff {
                    kind,
                    name: name.to_string(),
                    table_name: rtbl.map(ToString::to_string),
                    status: SchemaObjectStatus::Added,
                    left_sql: None,
                    right_sql: rsql.map(ToString::to_string),
                });
            }
            (Some((ltbl, lsql)), None) => {
                *removed_cnt += 1;
                out.push(ObjectDiff {
                    kind,
                    name: name.to_string(),
                    table_name: ltbl.map(ToString::to_string),
                    status: SchemaObjectStatus::Removed,
                    left_sql: lsql.map(ToString::to_string),
                    right_sql: None,
                });
            }
            (Some((ltbl, lsql)), Some((rtbl, rsql))) => {
                let changed = normalize_opt_sql(*lsql) != normalize_opt_sql(*rsql) || ltbl != rtbl;
                let status = if changed {
                    *modified_cnt += 1;
                    SchemaObjectStatus::Modified
                } else {
                    *unchanged_cnt += 1;
                    SchemaObjectStatus::Unchanged
                };
                out.push(ObjectDiff {
                    kind,
                    name: name.to_string(),
                    table_name: rtbl.or(*ltbl).map(ToString::to_string),
                    status,
                    left_sql: lsql.map(ToString::to_string),
                    right_sql: rsql.map(ToString::to_string),
                });
            }
            (None, None) => {}
        }
    }
    out
}

fn query_table_columns(conn: &Connection, table_name: &str) -> SqliteResult<Vec<ColumnSchema>> {
    // Table-valued `pragma_table_info(?1)` safely binds any table name without SQL injection risk.
    let mut stmt = conn.prepare(
        "SELECT cid, name, type, \"notnull\", dflt_value, pk
         FROM pragma_table_info(?1)
         ORDER BY cid ASC",
    )?;
    let rows = stmt.query_map([table_name], |row| {
        let cid: i64 = row.get(0)?;
        let name: String = row.get(1)?;
        let col_type: String = row.get::<_, Option<String>>(2)?.unwrap_or_default();
        let notnull_int: i64 = row.get(3)?;
        let default_value: Option<String> = row.get(4)?;
        let pk_int: i64 = row.get(5)?;
        Ok(ColumnSchema {
            cid,
            name,
            col_type,
            notnull: notnull_int != 0,
            default_value,
            pk_order: usize::try_from(pk_int).unwrap_or(0),
        })
    })?;

    let mut cols = Vec::new();
    for r in rows {
        cols.push(r?);
    }
    Ok(cols)
}

fn query_foreign_keys(conn: &Connection, table_name: &str) -> SqliteResult<Vec<ForeignKeySchema>> {
    let mut stmt = conn.prepare(
        "SELECT id, seq, \"table\", \"from\", \"to\", on_update, on_delete, \"match\"
         FROM pragma_foreign_key_list(?1)
         ORDER BY id ASC, seq ASC",
    )?;
    let rows = stmt.query_map([table_name], |row| {
        Ok(ForeignKeySchema {
            id: row.get(0)?,
            seq: row.get(1)?,
            ref_table: row.get(2)?,
            from_column: row.get(3)?,
            to_column: row.get(4)?,
            on_update: row.get::<_, Option<String>>(5)?.unwrap_or_default(),
            on_delete: row.get::<_, Option<String>>(6)?.unwrap_or_default(),
            match_clause: row.get::<_, Option<String>>(7)?.unwrap_or_default(),
        })
    })?;

    let mut fks = Vec::new();
    for r in rows {
        fks.push(r?);
    }
    Ok(fks)
}

fn query_row_count(conn: &Connection, table_name: &str) -> SqliteResult<u64> {
    let sql = format!("SELECT COUNT(*) FROM {}", quote_ident(table_name));
    let count: i64 = conn.query_row(&sql, [], |row| row.get(0))?;
    Ok(u64::try_from(count).unwrap_or(0))
}

fn detect_without_rowid(
    conn: &Connection,
    table_name: &str,
    create_sql: &str,
    columns: &[ColumnSchema],
) -> bool {
    // Check SQLite runtime probe first using an unshadowed rowid alias if possible.
    let probe_alias = ["_rowid_", "rowid", "oid"].into_iter().find(|alias| {
        !columns
            .iter()
            .any(|c| c.name.eq_ignore_ascii_case(alias))
    });
    if let Some(alias) = probe_alias {
        let probe_sql = format!(
            "SELECT {alias} FROM {} LIMIT 0",
            quote_ident(table_name)
        );
        return conn.prepare(&probe_sql).is_err();
    }

    // Fallback when all 3 rowid aliases are user columns: check DDL suffix tokens.
    let upper = create_sql.to_ascii_uppercase();
    upper.contains("WITHOUT ROWID")
}

fn detect_strict_table(create_sql: &str) -> bool {
    let trimmed = create_sql.trim().trim_end_matches(';').trim();
    // Look only after the final closing parenthesis of the column list.
    if let Some(pos) = trimmed.rfind(')') {
        let tail = trimmed[pos + 1..].to_ascii_uppercase();
        tail.split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
            .any(|tok| tok == "STRICT")
    } else {
        false
    }
}

fn detect_index_unique(
    conn: &Connection,
    table_name: &str,
    index_name: &str,
    sql: Option<&str>,
) -> bool {
    if let Ok(mut stmt) =
        conn.prepare("SELECT name, \"unique\" FROM pragma_index_list(?1)")
        && let Ok(mut rows) = stmt.query([table_name])
    {
        while let Ok(Some(row)) = rows.next() {
            let name: Result<String, _> = row.get(0);
            let uniq: Result<i64, _> = row.get(1);
            if let (Ok(n), Ok(u)) = (name, uniq)
                && n == index_name
            {
                return u != 0;
            }
        }
    }

    sql.map(|s| {
        let upper = s.trim_start().to_ascii_uppercase();
        upper.starts_with("CREATE UNIQUE INDEX")
    })
    .unwrap_or(false)
}

fn query_pragma_u64(conn: &Connection, pragma: &str) -> Option<u64> {
    let sql = format!("PRAGMA {pragma}");
    conn.query_row(&sql, [], |row| row.get::<_, i64>(0))
        .ok()
        .and_then(|v| u64::try_from(v).ok())
}

fn query_pragma_i64(conn: &Connection, pragma: &str) -> Option<i64> {
    let sql = format!("PRAGMA {pragma}");
    conn.query_row(&sql, [], |row| row.get::<_, i64>(0)).ok()
}

fn query_pragma_string(conn: &Connection, pragma: &str) -> Option<String> {
    let sql = format!("PRAGMA {pragma}");
    conn.query_row(&sql, [], |row| row.get::<_, String>(0)).ok()
}

fn format_column_summary(c: &ColumnSchema) -> String {
    let mut parts = Vec::new();
    if !c.col_type.is_empty() {
        parts.push(c.col_type.clone());
    } else {
        parts.push("ANY".into());
    }
    if c.notnull {
        parts.push("NOT NULL".into());
    }
    if let Some(d) = &c.default_value {
        parts.push(format!("DEFAULT {d}"));
    }
    if c.pk_order > 0 {
        parts.push(format!("PK#{}", c.pk_order));
    }
    parts.join(" ")
}

type NormalizedFkTuple = (String, String, Option<String>, String, String, String);

fn normalized_fks(fks: &[ForeignKeySchema]) -> Vec<NormalizedFkTuple> {
    let mut v: Vec<NormalizedFkTuple> = fks
        .iter()
        .map(|f| {
            (
                f.ref_table.clone(),
                f.from_column.clone(),
                f.to_column.clone(),
                f.on_update.to_ascii_uppercase(),
                f.on_delete.to_ascii_uppercase(),
                f.match_clause.to_ascii_uppercase(),
            )
        })
        .collect();
    v.sort();
    v
}

pub(crate) fn normalize_sql(sql: &str) -> String {
    let mut out = String::with_capacity(sql.len());
    let chars: Vec<char> = sql.trim().trim_end_matches(';').chars().collect();
    let mut i = 0usize;
    let mut last_was_space = false;

    while i < chars.len() {
        let ch = chars[i];
        match ch {
            '\'' => {
                // Preserve single-quoted SQL string literals verbatim.
                out.push(ch);
                i += 1;
                while i < chars.len() {
                    let c = chars[i];
                    out.push(c);
                    i += 1;
                    if c == '\'' {
                        if i < chars.len() && chars[i] == '\'' {
                            out.push(chars[i]);
                            i += 1;
                        } else {
                            break;
                        }
                    }
                }
                last_was_space = false;
            }
            '"' | '`' | '[' => {
                let close = if ch == '[' { ']' } else { ch };
                let start = i + 1;
                i += 1;
                let mut inner = String::new();
                while i < chars.len() {
                    let c = chars[i];
                    i += 1;
                    if c == close {
                        if close != ']' && i < chars.len() && chars[i] == close {
                            inner.push(close);
                            i += 1;
                        } else {
                            break;
                        }
                    } else {
                        inner.push(c);
                    }
                }
                let _ = start;
                if is_simple_ascii_ident(&inner) {
                    out.push_str(&inner);
                } else {
                    out.push('"');
                    out.push_str(&inner.replace('"', "\"\""));
                    out.push('"');
                }
                last_was_space = false;
            }
            c if c.is_whitespace() => {
                if !out.is_empty() && !last_was_space {
                    out.push(' ');
                    last_was_space = true;
                }
                i += 1;
            }
            '(' => {
                out.push('(');
                last_was_space = true; // suppress space immediately after '('
                i += 1;
            }
            ')' | ',' => {
                if out.ends_with(' ') {
                    out.pop();
                }
                out.push(ch);
                if ch == ',' {
                    out.push(' ');
                    last_was_space = true;
                } else {
                    last_was_space = false;
                }
                i += 1;
            }
            other => {
                out.push(other);
                last_was_space = false;
                i += 1;
            }
        }
    }
    out.trim().to_string()
}

/// Canonicalize `CREATE TABLE` DDL so semantically equivalent column/constraint layouts
/// (e.g. after `ALTER TABLE ADD COLUMN` appends a column after a table-level `PRIMARY KEY`
/// or quotes a simple identifier) compare equal while still detecting `CHECK`, `UNIQUE`,
/// `COLLATE`, `GENERATED`, or `AUTOINCREMENT` differences.
pub(crate) fn canonicalize_table_ddl(sql: &str) -> String {
    let trimmed = sql.trim().trim_end_matches(';').trim();
    let Some(open_idx) = trimmed.find('(') else {
        return normalize_sql(trimmed);
    };
    let Some(close_idx) = trimmed.rfind(')') else {
        return normalize_sql(trimmed);
    };
    if close_idx <= open_idx {
        return normalize_sql(trimmed);
    }

    let header = normalize_sql(&trimmed[..open_idx]);
    let body = &trimmed[open_idx + 1..close_idx];
    let tail = normalize_sql(&trimmed[close_idx + 1..]);

    let items = split_top_level_sql_items(body);
    let mut col_defs = Vec::new();
    let mut table_constraints = Vec::new();
    for item in items {
        let norm = normalize_sql(&item);
        if norm.is_empty() {
            continue;
        }
        if is_table_level_constraint(&norm) {
            table_constraints.push(norm);
        } else {
            col_defs.push(norm);
        }
    }
    table_constraints.sort();

    let mut all_items = col_defs;
    all_items.extend(table_constraints);

    if tail.is_empty() {
        format!("{header} ({})", all_items.join(", "))
    } else {
        format!("{header} ({}) {tail}", all_items.join(", "))
    }
}

fn split_top_level_sql_items(body: &str) -> Vec<String> {
    let mut items = Vec::new();
    let mut current = String::new();
    let chars: Vec<char> = body.chars().collect();
    let mut i = 0usize;
    let mut depth = 0usize;

    while i < chars.len() {
        let ch = chars[i];
        match ch {
            '\'' | '"' | '`' => {
                current.push(ch);
                i += 1;
                while i < chars.len() {
                    let c = chars[i];
                    current.push(c);
                    i += 1;
                    if c == ch {
                        if i < chars.len() && chars[i] == ch {
                            current.push(chars[i]);
                            i += 1;
                        } else {
                            break;
                        }
                    }
                }
            }
            '[' => {
                current.push(ch);
                i += 1;
                while i < chars.len() {
                    let c = chars[i];
                    current.push(c);
                    i += 1;
                    if c == ']' {
                        break;
                    }
                }
            }
            '(' => {
                depth += 1;
                current.push(ch);
                i += 1;
            }
            ')' => {
                depth = depth.saturating_sub(1);
                current.push(ch);
                i += 1;
            }
            ',' if depth == 0 => {
                items.push(std::mem::take(&mut current));
                i += 1;
            }
            other => {
                current.push(other);
                i += 1;
            }
        }
    }
    if !current.trim().is_empty() {
        items.push(current);
    }
    items
}

fn is_table_level_constraint(normalized_item: &str) -> bool {
    let upper = normalized_item.to_ascii_uppercase();
    upper.starts_with("CONSTRAINT ")
        || upper.starts_with("PRIMARY KEY")
        || upper.starts_with("UNIQUE")
        || upper.starts_with("CHECK")
        || upper.starts_with("FOREIGN KEY")
}

fn is_simple_ascii_ident(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == '_') {
        return false;
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn normalize_opt_sql(sql: Option<&str>) -> Option<String> {
    sql.map(normalize_sql)
}

pub(crate) fn encode_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

pub(crate) fn encode_hex_upper(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}
