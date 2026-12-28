//! SQL migration patch generator and forensic report exporters (HTML5 with 4 themes,
//! GitHub-Flavored Markdown, and deterministic JSON) for [`SqliteCompareReport`].

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use lc_core::{Locale, ThemeId, tr};

use crate::SqliteResult;
use crate::data_diff::{
    KeyStrategy, RowDiff, RowDiffStatus, SqlCellValue, SqliteCompareReport, TableDataDiff,
};
use crate::schema::{
    ColumnDiffStatus, ColumnSchema, SchemaObjectStatus, TableSchema, TableSchemaDiff, quote_ident,
};

/// Maximum changed rows rendered per table inside HTML/Markdown report excerpts to keep
/// exported forensic reports compact and responsive in browsers.
const MAX_REPORT_ROWS_PER_TABLE: usize = 200;

/// Format a SQLite text string literal safely with SQL-injection-proof escaping.
///
/// Single quotes are doubled (`''`). If the string contains NUL (`\0`), CR (`\r`), or LF (`\n`),
/// it is emitted as a concatenated SQLite `char(...)` expression so every SQL statement stays
/// single-line and immune to C-string NUL truncation.
pub fn quote_sql_text(input: &str) -> String {
    if !input.contains(['\0', '\r', '\n']) {
        return format!("'{}'", input.replace('\'', "''"));
    }

    let mut parts: Vec<String> = Vec::new();
    let mut chunk = String::new();
    for ch in input.chars() {
        match ch {
            '\0' | '\r' | '\n' => {
                if !chunk.is_empty() {
                    parts.push(format!("'{}'", chunk.replace('\'', "''")));
                    chunk.clear();
                }
                parts.push(format!("char({})", ch as u32));
            }
            other => chunk.push(other),
        }
    }
    if !chunk.is_empty() {
        parts.push(format!("'{}'", chunk.replace('\'', "''")));
    }
    if parts.is_empty() {
        "''".into()
    } else {
        parts.join(" || ")
    }
}

/// Format a typed [`SqlCellValue`] as a safe SQLite SQL literal expression.
///
/// Returns `(sql_literal, blob_was_missing)` where `blob_was_missing` is `true` only when a huge
/// BLOB exceeded `max_inline_blob_bytes` and was omitted from `blob_store`.
pub fn quote_sql_literal(
    value: &SqlCellValue,
    blob_store: &BTreeMap<String, String>,
) -> (String, bool) {
    match value {
        SqlCellValue::Null => ("NULL".into(), false),
        SqlCellValue::Integer(i) => {
            if *i == i64::MIN {
                // Avoid SQLite parsing `-9223372036854775808` as unary minus on u64 (REAL).
                ("(-9223372036854775807 - 1)".into(), false)
            } else {
                (i.to_string(), false)
            }
        }
        SqlCellValue::Real(f) => {
            if f.is_nan() {
                ("NULL".into(), false)
            } else if f.is_infinite() {
                if f.is_sign_positive() {
                    ("9e999".into(), false)
                } else {
                    ("-9e999".into(), false)
                }
            } else {
                let mut s = format!("{f:?}");
                if !s.contains('.') && !s.contains('e') && !s.contains('E') {
                    s.push_str(".0");
                }
                (s, false)
            }
        }
        SqlCellValue::Text(s) => (quote_sql_text(s), false),
        SqlCellValue::Blob {
            len,
            hex_preview,
            blake3,
        } => {
            if let Some(full_hex) = blob_store.get(blake3) {
                (format!("X'{full_hex}'"), false)
            } else if *len == 0 {
                ("X''".into(), false)
            } else if hex_preview.len() == len.saturating_mul(2) {
                (format!("X'{}'", hex_preview.to_ascii_uppercase()), false)
            } else {
                ("NULL".into(), true)
            }
        }
    }
}

/// Generate a valid, transactional (`BEGIN TRANSACTION; ... COMMIT;`) SQL migration patch that
/// transforms the Left database into the Right database.
///
/// Handles:
/// - `PRAGMA foreign_keys = OFF` / `ON` wrapping the transaction
/// - Dropping/recreating views, triggers, and indexes in dependency-safe order (preventing
///   spurious trigger firing during DML)
/// - `CREATE TABLE` (added tables + initial rows), `DROP TABLE` (removed tables),
///   `ALTER TABLE ... ADD COLUMN ...` (pure additive table alterations), and atomic table
///   rebuilds for destructive/type/PK/FK alterations
/// - Key-aligned `DELETE`, `UPDATE`, and `INSERT` statements with SQL-injection-safe identifier
///   and literal escaping (including composite PKs, `NULL` `IS NULL` predicates, `i64::MIN`,
///   IEEE-754 floats, and `X'...'` BLOB literals).
pub fn export_sql_migration_patch(report: &SqliteCompareReport) -> String {
    let mut out = String::with_capacity(4096);
    let _ = writeln!(out, "-- LovelyCompare SQLite Migration Patch");
    let _ = writeln!(
        out,
        "-- Source (Left):  {} (SHA-256: {})",
        sanitize_sql_comment(&report.left.label),
        report.left.sha256
    );
    let _ = writeln!(
        out,
        "-- Target (Right): {} (SHA-256: {})",
        sanitize_sql_comment(&report.right.label),
        report.right.sha256
    );
    let _ = writeln!(out, "-- Generated:      {}", report.generated_at.to_rfc3339());
    let _ = writeln!(out);

    if report.is_identical() {
        let _ = writeln!(out, "-- Databases are structurally and data-wise identical. No changes required.");
        let _ = writeln!(out, "BEGIN TRANSACTION;");
        let _ = writeln!(out, "COMMIT;");
        return out;
    }

    let _ = writeln!(out, "PRAGMA foreign_keys = OFF;");
    let _ = writeln!(out, "BEGIN TRANSACTION;");
    let _ = writeln!(out);

    // 1. Drop removed or modified views before mutating underlying tables.
    let mut dropped_any_view = false;
    for view in &report.schema_diff.views {
        if matches!(
            view.status,
            SchemaObjectStatus::Removed | SchemaObjectStatus::Modified
        ) {
            let _ = writeln!(out, "DROP VIEW IF EXISTS {};", quote_ident(&view.name));
            dropped_any_view = true;
        }
    }
    if dropped_any_view {
        let _ = writeln!(out);
    }

    // 2. Drop all existing Left triggers before DML so triggers never misfire during migration;
    //    all Right triggers are recreated cleanly at the end of the transaction.
    if !report.left_schema.triggers.is_empty() {
        let _ = writeln!(out, "-- Temporarily drop existing triggers prior to schema/data migration");
        for trig in &report.left_schema.triggers {
            let _ = writeln!(out, "DROP TRIGGER IF EXISTS {};", quote_ident(&trig.name));
        }
        let _ = writeln!(out);
    }

    // 3. Drop removed or modified explicit indexes before table changes / data updates.
    let mut dropped_any_idx = false;
    for idx in &report.schema_diff.indexes {
        if matches!(
            idx.status,
            SchemaObjectStatus::Removed | SchemaObjectStatus::Modified
        ) {
            let _ = writeln!(out, "DROP INDEX IF EXISTS {};", quote_ident(&idx.name));
            dropped_any_idx = true;
        }
    }
    if dropped_any_idx {
        let _ = writeln!(out);
    }

    // Determine which tables require a full table rebuild vs ALTER TABLE ADD COLUMN vs pure DML.
    let mut rebuilt_tables: BTreeSet<String> = BTreeSet::new();
    let mut added_tables: BTreeSet<String> = BTreeSet::new();
    let mut removed_tables: BTreeSet<String> = BTreeSet::new();

    for td in &report.schema_diff.tables {
        match td.status {
            SchemaObjectStatus::Removed => {
                removed_tables.insert(td.name.clone());
                let _ = writeln!(out, "-- Removed table: {}", sanitize_sql_comment(&td.name));
                let _ = writeln!(out, "DROP TABLE IF EXISTS {};", quote_ident(&td.name));
                let _ = writeln!(out);
            }
            SchemaObjectStatus::Added => {
                added_tables.insert(td.name.clone());
                let _ = writeln!(out, "-- Added table: {}", sanitize_sql_comment(&td.name));
                if let Some(sql) = &td.right_sql {
                    let _ = writeln!(out, "{}", ensure_semicolon(sql));
                }
                if let Some(data_diff) = report.table_diff(&td.name)
                    && let Some(rt) = report.right_schema.table(&td.name)
                {
                    emit_insert_rows_for_right_table(
                        &mut out,
                        rt,
                        data_diff,
                        &report.blob_store,
                        true,
                    );
                }
                let _ = writeln!(out);
            }
            SchemaObjectStatus::Modified => {
                let lt = report.left_schema.table(&td.name);
                let rt = report.right_schema.table(&td.name);
                let data_diff = report.table_diff(&td.name);

                if let (Some(lt), Some(rt)) = (lt, rt) {
                    if can_use_alter_add_column(td, lt, rt) {
                        let _ = writeln!(
                            out,
                            "-- Altered table (ADD COLUMN): {}",
                            sanitize_sql_comment(&td.name)
                        );
                        for col in &td.added_columns {
                            let _ = writeln!(
                                out,
                                "ALTER TABLE {} ADD COLUMN {};",
                                quote_ident(&td.name),
                                format_add_column_def(col)
                            );
                        }
                        let _ = writeln!(out);
                    } else {
                        rebuilt_tables.insert(td.name.clone());
                        emit_table_rebuild(
                            &mut out,
                            lt,
                            rt,
                            data_diff,
                            &report.blob_store,
                        );
                    }
                }
            }
            SchemaObjectStatus::Unchanged => {
                // If an unchanged-schema table fell back to RowHash alignment and has row diffs,
                // rebuild it cleanly from Right rows so the migration remains 100% executable.
                if let Some(data_diff) = report.table_diff(&td.name)
                    && data_diff.key_strategy == KeyStrategy::RowHash
                    && data_diff.has_data_changes()
                    && let (Some(lt), Some(rt)) = (
                        report.left_schema.table(&td.name),
                        report.right_schema.table(&td.name),
                    )
                {
                    rebuilt_tables.insert(td.name.clone());
                    emit_table_rebuild(&mut out, lt, rt, Some(data_diff), &report.blob_store);
                }
            }
        }
    }

    // 4. Emit key-aligned row DML (DELETE -> UPDATE -> INSERT) for tables not added/removed/rebuilt.
    for table_diff in &report.table_diffs {
        if added_tables.contains(&table_diff.table_name)
            || removed_tables.contains(&table_diff.table_name)
            || rebuilt_tables.contains(&table_diff.table_name)
        {
            continue;
        }
        if !table_diff.has_data_changes() {
            continue;
        }
        let Some(rt) = report.right_schema.table(&table_diff.table_name) else {
            continue;
        };
        emit_table_row_dml(&mut out, rt, table_diff, &report.blob_store);
    }

    // 5. Recreate added, modified, or rebuild-affected indexes.
    let mut created_any_idx = false;
    for idx in &report.schema_diff.indexes {
        let on_rebuilt_table = idx
            .table_name
            .as_deref()
            .map(|t| rebuilt_tables.contains(t))
            .unwrap_or(false);
        let should_create = matches!(
            idx.status,
            SchemaObjectStatus::Added | SchemaObjectStatus::Modified
        ) || (idx.status == SchemaObjectStatus::Unchanged && on_rebuilt_table);
        if should_create && let Some(sql) = &idx.right_sql {
            let _ = writeln!(out, "{}", ensure_semicolon(sql));
            created_any_idx = true;
        }
    }
    if created_any_idx {
        let _ = writeln!(out);
    }

    // 6. Recreate added or modified views.
    let mut created_any_view = false;
    for view in &report.schema_diff.views {
        if matches!(
            view.status,
            SchemaObjectStatus::Added | SchemaObjectStatus::Modified
        ) && let Some(sql) = &view.right_sql
        {
            let _ = writeln!(out, "{}", ensure_semicolon(sql));
            created_any_view = true;
        }
    }
    if created_any_view {
        let _ = writeln!(out);
    }

    // 7. Recreate all Right triggers after all DML is complete.
    if !report.right_schema.triggers.is_empty() {
        let _ = writeln!(out, "-- Create target triggers");
        for trig in &report.right_schema.triggers {
            let _ = writeln!(out, "{}", ensure_semicolon(&trig.sql));
        }
        let _ = writeln!(out);
    }

    // 8. Synchronize PRAGMA user_version if it changed (common in Android/iOS SQLite migrations).
    if report.left.user_version != report.right.user_version {
        let _ = writeln!(out, "PRAGMA user_version = {};", report.right.user_version);
        let _ = writeln!(out);
    }

    let _ = writeln!(out, "COMMIT;");
    let _ = writeln!(out, "PRAGMA foreign_keys = ON;");
    out
}

fn can_use_alter_add_column(td: &TableSchemaDiff, lt: &TableSchema, rt: &TableSchema) -> bool {
    if !td.removed_columns.is_empty()
        || !td.modified_columns.is_empty()
        || td.added_columns.is_empty()
        || td.foreign_keys_changed
        || lt.without_rowid != rt.without_rowid
        || lt.is_strict != rt.is_strict
    {
        return false;
    }

    // All existing Left columns must remain in the exact prefix order in Right.
    if rt.columns.len() < lt.columns.len() {
        return false;
    }
    for (lc, rc) in lt.columns.iter().zip(rt.columns.iter()) {
        if lc.name != rc.name {
            return false;
        }
    }

    // Verify every added column obeys SQLite's ALTER TABLE ADD COLUMN restrictions.
    for col in &td.added_columns {
        if col.pk_order > 0 {
            return false;
        }
        if col.notnull {
            match col.default_value.as_deref() {
                Some(d) if !d.trim().eq_ignore_ascii_case("NULL") => {}
                _ => return false,
            }
        }
        if let Some(d) = col.default_value.as_deref() {
            let u = d.trim().to_ascii_uppercase();
            if u == "CURRENT_TIME"
                || u == "CURRENT_DATE"
                || u == "CURRENT_TIMESTAMP"
                || u.starts_with('(')
            {
                return false;
            }
        }
    }

    // Verify no extra CHECK / UNIQUE / GENERATED constraints changed beyond the added columns.
    let mut simulated = lt.sql.trim().trim_end_matches(';').trim().to_string();
    let Some(close_idx) = simulated.rfind(')') else {
        return false;
    };
    let mut additions = String::new();
    for col in &td.added_columns {
        additions.push_str(", ");
        additions.push_str(&format_add_column_def(col));
    }
    simulated.insert_str(close_idx, &additions);
    crate::schema::canonicalize_table_ddl(&simulated)
        == crate::schema::canonicalize_table_ddl(&rt.sql)
}

fn format_add_column_def(col: &ColumnSchema) -> String {
    let mut def = quote_ident(&col.name);
    if !col.col_type.trim().is_empty() {
        def.push(' ');
        def.push_str(col.col_type.trim());
    }
    if col.notnull {
        def.push_str(" NOT NULL");
    }
    if let Some(default_expr) = &col.default_value {
        def.push_str(" DEFAULT ");
        def.push_str(default_expr.trim());
    }
    def
}

fn emit_table_rebuild(
    out: &mut String,
    lt: &TableSchema,
    rt: &TableSchema,
    data_diff: Option<&TableDataDiff>,
    blob_store: &BTreeMap<String, String>,
) {
    let _ = writeln!(
        out,
        "-- Rebuilding table due to structural change: {}",
        sanitize_sql_comment(&rt.name)
    );

    let can_replace_all_rows = data_diff.is_some_and(|dd| {
        if dd.truncated {
            return false;
        }
        let right_rows_available = dd
            .rows
            .iter()
            .filter(|r| {
                matches!(
                    r.status,
                    RowDiffStatus::Added | RowDiffStatus::Modified | RowDiffStatus::Unchanged
                )
            })
            .count();
        right_rows_available as u64 == rt.row_count
    });

    if can_replace_all_rows && let Some(dd) = data_diff {
        let _ = writeln!(out, "DROP TABLE IF EXISTS {};", quote_ident(&rt.name));
        let _ = writeln!(out, "{}", ensure_semicolon(&rt.sql));
        emit_insert_rows_for_right_table(out, rt, dd, blob_store, false);
        let _ = writeln!(out);
        return;
    }

    // Fallback for truncated or unchanged-omitted tables: rename, recreate, copy common columns.
    let tmp_name = format!("__lc_migrate_old_{}", rt.name);
    let _ = writeln!(
        out,
        "ALTER TABLE {} RENAME TO {};",
        quote_ident(&lt.name),
        quote_ident(&tmp_name)
    );
    let _ = writeln!(out, "{}", ensure_semicolon(&rt.sql));

    let left_names: BTreeSet<&str> = lt.columns.iter().map(|c| c.name.as_str()).collect();
    let common_cols: Vec<String> = rt
        .columns
        .iter()
        .filter(|c| left_names.contains(c.name.as_str()))
        .map(|c| quote_ident(&c.name))
        .collect();
    if !common_cols.is_empty() {
        let joined = common_cols.join(", ");
        let _ = writeln!(
            out,
            "INSERT INTO {} ({joined}) SELECT {joined} FROM {};",
            quote_ident(&rt.name),
            quote_ident(&tmp_name)
        );
    }
    let _ = writeln!(out, "DROP TABLE {};", quote_ident(&tmp_name));

    if let Some(dd) = data_diff {
        if dd.truncated {
            let _ = writeln!(
                out,
                "-- WARNING: Table {} was truncated at {} rows; verify remaining rows manually.",
                sanitize_sql_comment(&rt.name),
                dd.rows.len()
            );
        }
        emit_table_row_dml(out, rt, dd, blob_store);
    }
    let _ = writeln!(out);
}

fn emit_insert_rows_for_right_table(
    out: &mut String,
    rt: &TableSchema,
    table_diff: &TableDataDiff,
    blob_store: &BTreeMap<String, String>,
    added_only: bool,
) {
    let right_col_names: Vec<&str> = rt.columns.iter().map(|c| c.name.as_str()).collect();
    let include_rowid = table_diff.key_strategy == KeyStrategy::RowId
        && table_diff.rowid_alias.is_some();

    for row in &table_diff.rows {
        let keep = if added_only {
            row.status == RowDiffStatus::Added
        } else {
            matches!(
                row.status,
                RowDiffStatus::Added | RowDiffStatus::Modified | RowDiffStatus::Unchanged
            )
        };
        if !keep {
            continue;
        }
        emit_single_insert(
            out,
            &rt.name,
            &right_col_names,
            row,
            if include_rowid {
                table_diff.rowid_alias.as_deref()
            } else {
                None
            },
            blob_store,
        );
    }
}

fn emit_table_row_dml(
    out: &mut String,
    rt: &TableSchema,
    table_diff: &TableDataDiff,
    blob_store: &BTreeMap<String, String>,
) {
    let _ = writeln!(
        out,
        "-- Row changes for table: {} (+{} / -{} / ~{})",
        sanitize_sql_comment(&table_diff.table_name),
        table_diff.added_rows,
        table_diff.removed_rows,
        table_diff.modified_rows
    );
    if table_diff.truncated {
        let _ = writeln!(
            out,
            "-- WARNING: Table {} exceeded max_rows_per_table; patch covers only aligned prefix.",
            sanitize_sql_comment(&table_diff.table_name)
        );
    }

    let table_ident = quote_ident(&table_diff.table_name);
    let right_col_names: Vec<&str> = rt.columns.iter().map(|c| c.name.as_str()).collect();
    let right_col_set: BTreeSet<&str> = right_col_names.iter().copied().collect();
    let pk_set: BTreeSet<&str> = table_diff.pk_columns.iter().map(|s| s.as_str()).collect();
    let rowid_alias = if table_diff.key_strategy == KeyStrategy::RowId {
        table_diff.rowid_alias.as_deref()
    } else {
        None
    };

    // 1. DELETE removed rows first to avoid unique-key collisions on subsequent updates/inserts.
    for row in &table_diff.rows {
        if row.status != RowDiffStatus::Removed {
            continue;
        }
        if let Some((where_clause, blob_missing)) =
            build_where_clause(row, table_diff.key_strategy, blob_store)
        {
            if blob_missing {
                let _ = writeln!(
                    out,
                    "-- WARNING: Key BLOB for row '{}' exceeded inline threshold; verify WHERE clause.",
                    sanitize_sql_comment(&row.pk_key)
                );
            }
            let _ = writeln!(out, "DELETE FROM {table_ident} WHERE {where_clause};");
        }
    }

    // 2. UPDATE modified rows (only changed columns present in Right schema).
    for row in &table_diff.rows {
        if row.status != RowDiffStatus::Modified {
            continue;
        }
        let mut assignments = Vec::new();
        let mut any_blob_missing = false;
        for cell in &row.cells {
            if !cell.changed || !right_col_set.contains(cell.column.as_str()) {
                continue;
            }
            // Do not redundantly re-assign immutable PK key columns in SET when PK-aligned.
            if table_diff.key_strategy == KeyStrategy::PrimaryKey
                && pk_set.contains(cell.column.as_str())
            {
                continue;
            }
            let val = cell.right.as_ref().unwrap_or(&SqlCellValue::Null);
            let (lit, missing) = quote_sql_literal(val, blob_store);
            if missing {
                any_blob_missing = true;
            }
            assignments.push(format!("{} = {lit}", quote_ident(&cell.column)));
        }
        if assignments.is_empty() {
            continue;
        }
        if let Some((where_clause, where_blob_missing)) =
            build_where_clause(row, table_diff.key_strategy, blob_store)
        {
            if any_blob_missing || where_blob_missing {
                let _ = writeln!(
                    out,
                    "-- WARNING: BLOB column in row '{}' exceeded inline threshold (emitted NULL).",
                    sanitize_sql_comment(&row.pk_key)
                );
            }
            let _ = writeln!(
                out,
                "UPDATE {table_ident} SET {} WHERE {where_clause};",
                assignments.join(", ")
            );
        }
    }

    // 3. INSERT added rows.
    for row in &table_diff.rows {
        if row.status != RowDiffStatus::Added {
            continue;
        }
        emit_single_insert(
            out,
            &table_diff.table_name,
            &right_col_names,
            row,
            rowid_alias,
            blob_store,
        );
    }

    let _ = writeln!(out);
}

fn emit_single_insert(
    out: &mut String,
    table_name: &str,
    right_col_names: &[&str],
    row: &RowDiff,
    rowid_alias: Option<&str>,
    blob_store: &BTreeMap<String, String>,
) {
    let cell_map: BTreeMap<&str, &SqlCellValue> = row
        .cells
        .iter()
        .filter_map(|c| c.right.as_ref().map(|v| (c.column.as_str(), v)))
        .collect();

    let mut cols_sql = Vec::with_capacity(right_col_names.len() + 1);
    let mut vals_sql = Vec::with_capacity(right_col_names.len() + 1);
    let mut any_blob_missing = false;

    if let Some(alias) = rowid_alias
        && let Some((_, val)) = row.pk_values.first()
    {
        cols_sql.push(alias.to_string());
        let (lit, missing) = quote_sql_literal(val, blob_store);
        if missing {
            any_blob_missing = true;
        }
        vals_sql.push(lit);
    }

    for &col in right_col_names {
        cols_sql.push(quote_ident(col));
        let val = cell_map.get(col).copied().unwrap_or(&SqlCellValue::Null);
        let (lit, missing) = quote_sql_literal(val, blob_store);
        if missing {
            any_blob_missing = true;
        }
        vals_sql.push(lit);
    }

    if any_blob_missing {
        let _ = writeln!(
            out,
            "-- WARNING: BLOB value in inserted row '{}' exceeded inline threshold (emitted NULL).",
            sanitize_sql_comment(&row.pk_key)
        );
    }

    let _ = writeln!(
        out,
        "INSERT INTO {} ({}) VALUES ({});",
        quote_ident(table_name),
        cols_sql.join(", "),
        vals_sql.join(", ")
    );
}

fn build_where_clause(
    row: &RowDiff,
    strategy: KeyStrategy,
    blob_store: &BTreeMap<String, String>,
) -> Option<(String, bool)> {
    if row.pk_values.is_empty() {
        return None;
    }
    let mut predicates = Vec::with_capacity(row.pk_values.len());
    let mut any_missing = false;
    for (col, val) in &row.pk_values {
        let col_expr = if strategy == KeyStrategy::RowId {
            col.clone()
        } else {
            quote_ident(col)
        };
        if matches!(val, SqlCellValue::Null) {
            predicates.push(format!("{col_expr} IS NULL"));
        } else {
            let (lit, missing) = quote_sql_literal(val, blob_store);
            if missing {
                any_missing = true;
            }
            predicates.push(format!("{col_expr} = {lit}"));
        }
    }
    Some((predicates.join(" AND "), any_missing))
}

fn ensure_semicolon(sql: &str) -> String {
    let trimmed = sql.trim();
    if trimmed.ends_with(';') {
        trimmed.to_string()
    } else {
        format!("{trimmed};")
    }
}

fn sanitize_sql_comment(s: &str) -> String {
    s.replace(['\r', '\n', '\0'], " ")
}

/// Export a self-contained HTML5 SQLite forensic comparison report styled with any of the 4
/// [`ThemeId`] palettes and localized in [`Locale`] (`zh-CN` / `en-US`).
///
/// Includes zero external CDN assets, full XSS escaping on all database-supplied strings,
/// SHA-256 + BLAKE3 chain-of-custody digests, `freelist_count` forensic indicators, schema diff
/// tables, per-table row diff excerpts, and the generated SQL migration patch.
pub fn export_sqlite_html(
    report: &SqliteCompareReport,
    theme: ThemeId,
    locale: Locale,
) -> String {
    let palette = theme.palette();
    let title = tr(locale, "sqlite.title");
    let is_zh = locale == Locale::ZhCn;

    let mut out = String::with_capacity(8192);
    let _ = writeln!(out, "<!DOCTYPE html>");
    let _ = writeln!(out, "<html lang=\"{}\">", locale.code());
    let _ = writeln!(out, "<head>");
    let _ = writeln!(out, "  <meta charset=\"UTF-8\">");
    let _ = writeln!(
        out,
        "  <meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\">"
    );
    let _ = writeln!(
        out,
        "  <title>{} — {} vs {}</title>",
        escape_html(title),
        escape_html(&report.left.label),
        escape_html(&report.right.label)
    );
    let _ = writeln!(out, "  <style>");
    let _ = writeln!(
        out,
        "    :root {{ --bg: {}; --panel: {}; --editor: {}; --border: {}; --text: {}; --muted: {}; --accent: {}; --danger: {}; --warn: {}; --ok: {}; --add-bg: {}; --add-fg: {}; --del-bg: {}; --del-fg: {}; --mod-bg: {}; --mod-fg: {}; }}",
        palette.window_bg.to_css(),
        palette.panel_bg.to_css(),
        palette.editor_bg.to_css(),
        palette.border.to_css(),
        palette.text_primary.to_css(),
        palette.text_secondary.to_css(),
        palette.accent.to_css(),
        palette.danger.to_css(),
        palette.warning.to_css(),
        palette.success.to_css(),
        palette.diff_add_bg.to_css(),
        palette.diff_add_fg.to_css(),
        palette.diff_del_bg.to_css(),
        palette.diff_del_fg.to_css(),
        palette.diff_mod_bg.to_css(),
        palette.diff_mod_fg.to_css(),
    );
    let _ = writeln!(
        out,
        "    * {{ box-sizing: border-box; }}
    body {{ margin: 0; padding: 24px; background: var(--bg); color: var(--text); font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; font-size: 13px; line-height: 1.5; }}
    .container {{ max-width: 1360px; margin: 0 auto; }}
    header {{ background: var(--panel); border: 1px solid var(--border); border-radius: 6px; padding: 18px 20px; margin-bottom: 16px; }}
    h1 {{ margin: 0 0 8px 0; font-size: 19px; font-weight: 600; }}
    .meta {{ color: var(--muted); font-size: 12px; display: flex; flex-wrap: wrap; gap: 16px; }}
    .mono {{ font-family: 'Cascadia Code', 'JetBrains Mono', Consolas, monospace; font-size: 12px; word-break: break-all; }}
    .kpis {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(175px, 1fr)); gap: 10px; margin-top: 14px; }}
    .kpi {{ background: var(--bg); border: 1px solid var(--border); border-radius: 5px; padding: 10px 12px; font-variant-numeric: tabular-nums; }}
    .kpi-label {{ color: var(--muted); font-size: 11px; }}
    .kpi-val {{ font-size: 16px; font-weight: 600; margin-top: 2px; }}
    section {{ background: var(--panel); border: 1px solid var(--border); border-radius: 6px; margin-bottom: 16px; overflow: hidden; }}
    .section-head {{ padding: 10px 16px; border-bottom: 1px solid var(--border); font-weight: 600; font-size: 13px; display: flex; justify-content: space-between; align-items: center; }}
    .table-wrap {{ overflow-x: auto; }}
    table {{ width: 100%; border-collapse: collapse; font-variant-numeric: tabular-nums; }}
    th, td {{ padding: 6px 10px; border-bottom: 1px solid var(--border); text-align: left; vertical-align: top; }}
    th {{ background: var(--bg); color: var(--muted); font-weight: 600; font-size: 12px; }}
    .badge {{ display: inline-block; padding: 1px 7px; border-radius: 4px; font-size: 11px; font-weight: 600; border: 1px solid var(--border); }}
    .badge.added {{ background: var(--add-bg); color: var(--add-fg); }}
    .badge.removed {{ background: var(--del-bg); color: var(--del-fg); }}
    .badge.modified {{ background: var(--mod-bg); color: var(--mod-fg); }}
    .badge.unchanged {{ background: var(--bg); color: var(--muted); }}
    tr.added {{ background: var(--add-bg); }}
    tr.removed {{ background: var(--del-bg); }}
    tr.modified {{ background: var(--mod-bg); }}
    td.cell-changed {{ background: var(--mod-bg); color: var(--mod-fg); font-weight: 500; }}
    pre.sql {{ margin: 0; padding: 14px 16px; background: var(--editor); color: var(--text); font-family: 'Cascadia Code', 'JetBrains Mono', Consolas, monospace; font-size: 12px; overflow-x: auto; white-space: pre; }}"
    );
    let _ = writeln!(out, "  </style>");
    let _ = writeln!(out, "</head>");
    let _ = writeln!(out, "<body>");
    let _ = writeln!(out, "<div class=\"container\">");

    // 1. Header & Chain-of-Custody
    let _ = writeln!(out, "  <header>");
    let _ = writeln!(out, "    <h1>{}</h1>", escape_html(title));
    let _ = writeln!(
        out,
        "    <div class=\"meta\"><span>{}: <strong>{}</strong> ({})</span><span>{}: <strong>{}</strong> ({})</span><span>{}: {}</span></div>",
        if is_zh { "左侧数据库" } else { "Left DB" },
        escape_html(&report.left.label),
        format_bytes(report.left.file_size),
        if is_zh { "右侧数据库" } else { "Right DB" },
        escape_html(&report.right.label),
        format_bytes(report.right.file_size),
        if is_zh { "生成时间" } else { "Generated" },
        report.generated_at.to_rfc3339()
    );
    let _ = writeln!(
        out,
        "    <div class=\"meta mono\" style=\"margin-top:6px;\"><span>L SHA-256: {}</span><span>R SHA-256: {}</span></div>",
        escape_html(&report.left.sha256),
        escape_html(&report.right.sha256)
    );
    let _ = writeln!(
        out,
        "    <div class=\"meta mono\" style=\"margin-top:4px;\"><span>L BLAKE3: {}</span><span>R BLAKE3: {}</span></div>",
        escape_html(&report.left.blake3),
        escape_html(&report.right.blake3)
    );
    let _ = writeln!(
        out,
        "    <div class=\"meta\" style=\"margin-top:4px;\"><span>SQLite: {}</span><span>user_version: {} &rarr; {}</span><span>freelist pages: {} &rarr; {}</span><span>encoding: {}</span></div>",
        escape_html(&report.right.sqlite_version),
        report.left.user_version,
        report.right.user_version,
        report.left.freelist_count,
        report.right.freelist_count,
        escape_html(&report.right.encoding)
    );

    let s = &report.schema_diff.summary;
    let d = &report.data_summary;
    let _ = writeln!(out, "    <div class=\"kpis\">");
    write_kpi(
        &mut out,
        tr(locale, "sqlite.tables"),
        &format!(
            "+{} / -{} / ~{} ({})",
            s.tables_added, s.tables_removed, s.tables_modified, report.right.total_tables
        ),
    );
    write_kpi(
        &mut out,
        tr(locale, "sqlite.rows"),
        &format!(
            "+{} / -{} / ~{}",
            d.total_added_rows, d.total_removed_rows, d.total_modified_rows
        ),
    );
    write_kpi(
        &mut out,
        tr(locale, "sqlite.indexes"),
        &format!(
            "+{} / -{} / ~{}",
            s.indexes_added, s.indexes_removed, s.indexes_modified
        ),
    );
    write_kpi(
        &mut out,
        tr(locale, "sqlite.triggers"),
        &format!(
            "+{} / -{} / ~{}",
            s.triggers_added, s.triggers_removed, s.triggers_modified
        ),
    );
    write_kpi(
        &mut out,
        tr(locale, "sqlite.views"),
        &format!(
            "+{} / -{} / ~{}",
            s.views_added, s.views_removed, s.views_modified
        ),
    );
    write_kpi(
        &mut out,
        tr(locale, "sqlite.row_count"),
        &format!("{} -> {}", report.left.total_rows, report.right.total_rows),
    );
    let _ = writeln!(out, "    </div>");
    let _ = writeln!(out, "  </header>");

    // 2. Schema Diff Summary Section
    let _ = writeln!(out, "  <section>");
    let _ = writeln!(
        out,
        "    <div class=\"section-head\"><span>{}</span><span class=\"mono\">{}</span></div>",
        escape_html(tr(locale, "sqlite.schema")),
        if is_zh {
            format!("{} 处结构变更", s.total_changes())
        } else {
            format!("{} schema change(s)", s.total_changes())
        }
    );
    let _ = writeln!(out, "    <div class=\"table-wrap\"><table><thead><tr><th>{}</th><th>{}</th><th>{}</th><th>{}</th><th>{}</th></tr></thead><tbody>",
        if is_zh { "数据表" } else { "Table" },
        if is_zh { "状态" } else { "Status" },
        if is_zh { "行数 (左 -> 右)" } else { "Rows (L -> R)" },
        if is_zh { "列结构变更" } else { "Column Changes" },
        if is_zh { "外键变更" } else { "Foreign Keys" },
    );
    for td in &report.schema_diff.tables {
        let cls = schema_status_class(td.status);
        let row_str = format!(
            "{} -> {}",
            td.left_row_count
                .map(|n| n.to_string())
                .unwrap_or_else(|| "-".into()),
            td.right_row_count
                .map(|n| n.to_string())
                .unwrap_or_else(|| "-".into())
        );
        let col_summary: Vec<String> = td
            .column_diffs
            .iter()
            .filter(|c| c.status != ColumnDiffStatus::Unchanged)
            .map(|c| format!("{} ({})", c.name, c.changes.join("; ")))
            .collect();
        let col_text = if col_summary.is_empty() {
            "-".to_string()
        } else {
            col_summary.join(", ")
        };
        let fk_text = if td.foreign_keys_changed {
            format!(
                "{} -> {}",
                td.left_foreign_keys.len(),
                td.right_foreign_keys.len()
            )
        } else {
            format!("{}", td.right_foreign_keys.len())
        };
        let _ = writeln!(
            out,
            "      <tr class=\"{cls}\"><td class=\"mono\">{}</td><td><span class=\"badge {cls}\">{:?}</span></td><td class=\"mono\">{}</td><td>{}</td><td class=\"mono\">{}</td></tr>",
            escape_html(&td.name),
            td.status,
            escape_html(&row_str),
            escape_html(&col_text),
            escape_html(&fk_text),
        );
    }
    let _ = writeln!(out, "    </tbody></table></div>");
    let _ = writeln!(out, "  </section>");

    // 3. Indexes / Triggers / Views Diff Section (if any exist)
    let aux_objects: Vec<_> = report
        .schema_diff
        .indexes
        .iter()
        .chain(report.schema_diff.triggers.iter())
        .chain(report.schema_diff.views.iter())
        .collect();
    if !aux_objects.is_empty() {
        let _ = writeln!(out, "  <section>");
        let _ = writeln!(
            out,
            "    <div class=\"section-head\">{} / {} / {}</div>",
            escape_html(tr(locale, "sqlite.indexes")),
            escape_html(tr(locale, "sqlite.triggers")),
            escape_html(tr(locale, "sqlite.views"))
        );
        let _ = writeln!(
            out,
            "    <div class=\"table-wrap\"><table><thead><tr><th>Kind</th><th>Name</th><th>Table</th><th>Status</th><th>DDL</th></tr></thead><tbody>"
        );
        for obj in aux_objects {
            let cls = schema_status_class(obj.status);
            let ddl = obj
                .right_sql
                .as_deref()
                .or(obj.left_sql.as_deref())
                .unwrap_or("-");
            let _ = writeln!(
                out,
                "      <tr class=\"{cls}\"><td>{}</td><td class=\"mono\">{}</td><td class=\"mono\">{}</td><td><span class=\"badge {cls}\">{:?}</span></td><td class=\"mono\">{}</td></tr>",
                obj.kind.as_str(),
                escape_html(&obj.name),
                escape_html(obj.table_name.as_deref().unwrap_or("-")),
                obj.status,
                escape_html(ddl)
            );
        }
        let _ = writeln!(out, "    </tbody></table></div>");
        let _ = writeln!(out, "  </section>");
    }

    // 4. Per-Table Row Data Diff Excerpts
    for td in &report.table_diffs {
        let changed_rows: Vec<&RowDiff> = td
            .rows
            .iter()
            .filter(|r| r.status != RowDiffStatus::Unchanged)
            .collect();
        if changed_rows.is_empty() {
            continue;
        }
        let _ = writeln!(out, "  <section>");
        let pk_label = if td.pk_columns.is_empty() {
            format!("{:?}", td.key_strategy)
        } else {
            td.pk_columns.join(", ")
        };
        let _ = writeln!(
            out,
            "    <div class=\"section-head\"><span class=\"mono\">{}</span><span class=\"mono\">PK: {} | +{} / -{} / ~{} / ={}</span></div>",
            escape_html(&td.table_name),
            escape_html(&pk_label),
            td.added_rows,
            td.removed_rows,
            td.modified_rows,
            td.unchanged_rows
        );
        let _ = writeln!(out, "    <div class=\"table-wrap\"><table><thead><tr><th>Status</th><th>Key</th>");
        for col in &td.columns {
            let _ = write!(out, "<th>{}</th>", escape_html(col));
        }
        let _ = writeln!(out, "</tr></thead><tbody>");

        for row in changed_rows.iter().take(MAX_REPORT_ROWS_PER_TABLE) {
            let cls = row_status_class(row.status);
            let _ = write!(
                out,
                "      <tr class=\"{cls}\"><td><span class=\"badge {cls}\">{:?}</span></td><td class=\"mono\">{}</td>",
                row.status,
                escape_html(&row.pk_key)
            );
            for cell in &row.cells {
                let rendered = format_cell_diff_text(row.status, cell.left.as_ref(), cell.right.as_ref(), cell.changed);
                let td_cls = if row.status == RowDiffStatus::Modified && cell.changed {
                    " class=\"cell-changed mono\""
                } else {
                    " class=\"mono\""
                };
                let _ = write!(out, "<td{td_cls}>{}</td>", escape_html(&rendered));
            }
            let _ = writeln!(out, "</tr>");
        }
        let _ = writeln!(out, "    </tbody></table></div>");
        if changed_rows.len() > MAX_REPORT_ROWS_PER_TABLE {
            let _ = writeln!(
                out,
                "    <div style=\"padding:8px 16px;color:var(--muted);font-size:12px;\">Showing first {} of {} changed rows.</div>",
                MAX_REPORT_ROWS_PER_TABLE,
                changed_rows.len()
            );
        }
        let _ = writeln!(out, "  </section>");
    }

    // 5. SQL Migration Patch Section
    let patch_sql = export_sql_migration_patch(report);
    let _ = writeln!(out, "  <section>");
    let _ = writeln!(
        out,
        "    <div class=\"section-head\">{}</div>",
        escape_html(tr(locale, "sqlite.migration_sql"))
    );
    let _ = writeln!(
        out,
        "    <pre class=\"sql\">{}</pre>",
        escape_html(&patch_sql)
    );
    let _ = writeln!(out, "  </section>");

    let _ = writeln!(out, "</div>");
    let _ = writeln!(out, "</body>");
    let _ = writeln!(out, "</html>");
    out
}

/// Export a clean GitHub-Flavored Markdown SQLite forensic comparison report.
pub fn export_sqlite_markdown(report: &SqliteCompareReport) -> String {
    let mut out = String::with_capacity(4096);
    let _ = writeln!(
        out,
        "# SQLite Forensic Compare: `{}` vs `{}`\n",
        escape_md(&report.left.label),
        escape_md(&report.right.label)
    );
    let _ = writeln!(out, "- **Generated**: `{}`", report.generated_at.to_rfc3339());
    let _ = writeln!(
        out,
        "- **Left DB**: `{}` ({}, SHA-256: `{}`, BLAKE3: `{}`, freelist: `{}`)",
        escape_md(&report.left.label),
        format_bytes(report.left.file_size),
        report.left.sha256,
        report.left.blake3,
        report.left.freelist_count
    );
    let _ = writeln!(
        out,
        "- **Right DB**: `{}` ({}, SHA-256: `{}`, BLAKE3: `{}`, freelist: `{}`)",
        escape_md(&report.right.label),
        format_bytes(report.right.file_size),
        report.right.sha256,
        report.right.blake3,
        report.right.freelist_count
    );
    let s = &report.schema_diff.summary;
    let d = &report.data_summary;
    let _ = writeln!(
        out,
        "- **Schema Summary**: tables `+{}/-{}/~{}`, indexes `+{}/-{}/~{}`, triggers `+{}/-{}/~{}`, views `+{}/-{}/~{}`",
        s.tables_added,
        s.tables_removed,
        s.tables_modified,
        s.indexes_added,
        s.indexes_removed,
        s.indexes_modified,
        s.triggers_added,
        s.triggers_removed,
        s.triggers_modified,
        s.views_added,
        s.views_removed,
        s.views_modified,
    );
    let _ = writeln!(
        out,
        "- **Row Summary**: added `{}`, removed `{}`, modified `{}`, unchanged `{}`\n",
        d.total_added_rows, d.total_removed_rows, d.total_modified_rows, d.total_unchanged_rows
    );

    let _ = writeln!(out, "## Schema Diff\n");
    let _ = writeln!(out, "| Table | Status | Rows (L -> R) | Column Deltas |");
    let _ = writeln!(out, "| --- | --- | --- | --- |");
    for td in &report.schema_diff.tables {
        let rows = format!(
            "{} -> {}",
            td.left_row_count
                .map(|n| n.to_string())
                .unwrap_or_else(|| "-".into()),
            td.right_row_count
                .map(|n| n.to_string())
                .unwrap_or_else(|| "-".into())
        );
        let cols: Vec<String> = td
            .column_diffs
            .iter()
            .filter(|c| c.status != ColumnDiffStatus::Unchanged)
            .map(|c| format!("`{}` ({})", c.name, c.changes.join("; ")))
            .collect();
        let col_cell = if cols.is_empty() {
            "-".to_string()
        } else {
            escape_md(&cols.join(", "))
        };
        let _ = writeln!(
            out,
            "| `{}` | `{:?}` | `{}` | {} |",
            escape_md(&td.name),
            td.status,
            rows,
            col_cell
        );
    }
    let _ = writeln!(out);

    let aux_changed: Vec<_> = report
        .schema_diff
        .indexes
        .iter()
        .chain(report.schema_diff.triggers.iter())
        .chain(report.schema_diff.views.iter())
        .filter(|o| o.status != SchemaObjectStatus::Unchanged)
        .collect();
    if !aux_changed.is_empty() {
        let _ = writeln!(out, "## Indexes, Triggers & Views\n");
        let _ = writeln!(out, "| Kind | Name | Table | Status |");
        let _ = writeln!(out, "| --- | --- | --- | --- |");
        for o in aux_changed {
            let _ = writeln!(
                out,
                "| `{}` | `{}` | `{}` | `{:?}` |",
                o.kind.as_str(),
                escape_md(&o.name),
                escape_md(o.table_name.as_deref().unwrap_or("-")),
                o.status
            );
        }
        let _ = writeln!(out);
    }

    for td in &report.table_diffs {
        let changed_rows: Vec<&RowDiff> = td
            .rows
            .iter()
            .filter(|r| r.status != RowDiffStatus::Unchanged)
            .collect();
        if changed_rows.is_empty() {
            continue;
        }
        let _ = writeln!(
            out,
            "## Table `{}` (+{} / -{} / ~{})\n",
            escape_md(&td.table_name),
            td.added_rows,
            td.removed_rows,
            td.modified_rows
        );
        let _ = write!(out, "| Status | Key |");
        for col in &td.columns {
            let _ = write!(out, " {} |", escape_md(col));
        }
        let _ = writeln!(out);
        let _ = write!(out, "| --- | --- |");
        for _ in &td.columns {
            let _ = write!(out, " --- |");
        }
        let _ = writeln!(out);
        for row in changed_rows.iter().take(MAX_REPORT_ROWS_PER_TABLE) {
            let _ = write!(
                out,
                "| `{:?}` | `{}` |",
                row.status,
                escape_md(&row.pk_key)
            );
            for cell in &row.cells {
                let text = format_cell_diff_text(
                    row.status,
                    cell.left.as_ref(),
                    cell.right.as_ref(),
                    cell.changed,
                );
                let _ = write!(out, " {} |", escape_md(&text));
            }
            let _ = writeln!(out);
        }
        let _ = writeln!(out);
    }

    let _ = writeln!(out, "## SQL Migration Patch\n");
    let _ = writeln!(out, "```sql");
    let _ = write!(out, "{}", export_sql_migration_patch(report));
    let _ = writeln!(out, "```");
    out
}

/// Export deterministic pretty-printed JSON for [`SqliteCompareReport`].
pub fn export_sqlite_json(report: &SqliteCompareReport) -> SqliteResult<String> {
    Ok(serde_json::to_string_pretty(report)?)
}

fn format_cell_diff_text(
    row_status: RowDiffStatus,
    left: Option<&SqlCellValue>,
    right: Option<&SqlCellValue>,
    changed: bool,
) -> String {
    match row_status {
        RowDiffStatus::Added => right
            .map(SqlCellValue::display_compact)
            .unwrap_or_else(|| "-".into()),
        RowDiffStatus::Removed => left
            .map(SqlCellValue::display_compact)
            .unwrap_or_else(|| "-".into()),
        RowDiffStatus::Modified => {
            if changed {
                format!(
                    "{} -> {}",
                    left.map(SqlCellValue::display_compact)
                        .unwrap_or_else(|| "<absent>".into()),
                    right
                        .map(SqlCellValue::display_compact)
                        .unwrap_or_else(|| "<absent>".into())
                )
            } else {
                right
                    .or(left)
                    .map(SqlCellValue::display_compact)
                    .unwrap_or_else(|| "-".into())
            }
        }
        RowDiffStatus::Unchanged => right
            .or(left)
            .map(SqlCellValue::display_compact)
            .unwrap_or_else(|| "-".into()),
    }
}

fn write_kpi(out: &mut String, label: &str, value: &str) {
    let _ = writeln!(
        out,
        "      <div class=\"kpi\"><div class=\"kpi-label\">{}</div><div class=\"kpi-val\">{}</div></div>",
        escape_html(label),
        escape_html(value)
    );
}

fn schema_status_class(status: SchemaObjectStatus) -> &'static str {
    match status {
        SchemaObjectStatus::Added => "added",
        SchemaObjectStatus::Removed => "removed",
        SchemaObjectStatus::Modified => "modified",
        SchemaObjectStatus::Unchanged => "unchanged",
    }
}

fn row_status_class(status: RowDiffStatus) -> &'static str {
    match status {
        RowDiffStatus::Added => "added",
        RowDiffStatus::Removed => "removed",
        RowDiffStatus::Modified => "modified",
        RowDiffStatus::Unchanged => "unchanged",
    }
}

fn format_bytes(bytes: u64) -> String {
    if bytes >= 1024 * 1024 {
        format!("{:.2} MiB", bytes as f64 / (1024.0 * 1024.0))
    } else if bytes >= 1024 {
        format!("{:.1} KiB", bytes as f64 / 1024.0)
    } else {
        format!("{bytes} B")
    }
}

fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            other => out.push(other),
        }
    }
    out
}

fn escape_md(input: &str) -> String {
    input.replace('|', "\\|").replace(['\r', '\n'], " ")
}
