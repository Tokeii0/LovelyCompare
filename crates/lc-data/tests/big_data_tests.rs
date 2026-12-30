use std::fs::File;
use std::path::Path;
use std::sync::Arc;

use lc_data::{
    CellDiffStatus, NdjsonLoadOptions, ParquetColumnChangeKind, ParquetLoadOptions, RowDiffStatus,
    TableCompareOptions, TableCompareSession, TableFormat, TableSide, TableWorkbook,
    compare_parquet_files, compare_parquet_schemas_bytes, compare_parquet_schemas_files,
    compare_tables, inspect_parquet_file, is_ndjson_extension, is_parquet_extension,
    is_parquet_magic, is_sql_extension, load_ndjson_bytes_with_options, parse_sql_dump,
};
use parquet::basic::Compression;
use parquet::column::writer::ColumnWriter;
use parquet::data_type::ByteArray;
use parquet::file::properties::WriterProperties;
use parquet::file::writer::SerializedFileWriter;
use parquet::schema::parser::parse_message_type;

#[test]
fn ndjson_streaming_union_schema_nested_json_and_row_cap() {
    assert!(is_ndjson_extension("events.ndjson"));
    assert!(is_ndjson_extension("audit.JSONL"));
    assert!(is_ndjson_extension(".ldjson"));
    assert!(!is_ndjson_extension("report.json"));
    assert!(!is_ndjson_extension("data.csv"));

    let left_ndjson = concat!(
        "\u{feff}",
        r#"{"id": 1, "user": "Alice", "score": 98.5}"#,
        "\n",
        "\n",
        r#"{"id": 2, "user": "Bob", "role": "admin", "meta": {"tier": "pro"}, "tags": [1, 2]}"#,
        "\n",
        r#"{"id": 3, "user": null, "role": "guest", "active": true}"#,
        "\n"
    );

    let right_ndjson = concat!(
        r#"{"id": 2, "user": "Bob", "role": "admin", "meta": {"tier": "pro"}, "tags": [1, 2]}"#,
        "\n",
        r#"{"id": 1, "user": "Alice", "score": 98.5002}"#,
        "\n",
        r#"{"id": 4, "user": "Dave", "role": "ops", "active": false}"#,
        "\n"
    );

    let dir = tempfile::tempdir().unwrap();
    let left_path = dir.path().join("events_left.ndjson");
    let right_path = dir.path().join("events_right.jsonl");
    std::fs::write(&left_path, left_ndjson).unwrap();
    std::fs::write(&right_path, right_ndjson).unwrap();

    // Verify automatic wiring through TableWorkbook::load_file & TableWorkbook::load_bytes
    let left_wb = TableWorkbook::load_file(&left_path).unwrap();
    let right_wb = TableWorkbook::load_file(&right_path).unwrap();
    assert_eq!(left_wb.format, TableFormat::Ndjson);
    assert_eq!(right_wb.format, TableFormat::Ndjson);

    let left_sheet = left_wb.active_sheet().unwrap();
    let right_sheet = right_wb.active_sheet().unwrap();
    assert_eq!(
        left_sheet.headers,
        vec!["active", "id", "meta", "role", "score", "tags", "user"]
    );
    // Both sides canonicalize unioned keys identically despite different record arrival order!
    assert_eq!(left_sheet.headers, right_sheet.headers);
    assert_eq!(left_sheet.row_count(), 3);
    assert_eq!(left_sheet.cell(1, 2), Some(r#"{"tier":"pro"}"#));
    assert_eq!(left_sheet.cell(1, 5), Some("[1,2]"));
    assert_eq!(left_sheet.cell(2, 6), Some("")); // null -> ""
    assert_eq!(left_sheet.cell(2, 0), Some("true"));

    // Load from bytes API
    let from_bytes = TableWorkbook::load_bytes("stream.jsonl", left_ndjson.as_bytes()).unwrap();
    assert_eq!(from_bytes.format, TableFormat::Ndjson);
    assert_eq!(from_bytes.active_sheet().unwrap().row_count(), 3);

    // Key-column diff with float tolerance across reordered NDJSON logs
    let id_col = left_sheet.find_column_by_name("id").unwrap();
    let opts = TableCompareOptions {
        key_columns: vec![id_col],
        float_tolerance: Some(0.001),
        ..Default::default()
    };
    let diff = compare_tables(left_sheet, right_sheet, &opts);
    assert_eq!(diff.stats.total_rows, 4);
    assert_eq!(diff.stats.equal_rows, 2); // id=1 (within 0.001 float tol!) and id=2 (reordered!)
    assert_eq!(diff.stats.changed_rows, 0);
    assert_eq!(diff.stats.left_only_rows, 1); // id=3
    assert_eq!(diff.stats.right_only_rows, 1); // id=4

    // Verify bounded row cap & malformed line handling
    let capped = load_ndjson_bytes_with_options(
        left_ndjson.as_bytes(),
        &NdjsonLoadOptions {
            max_rows: 2,
            sheet_name: "CappedLogs".into(),
            skip_malformed_lines: false,
        },
    )
    .unwrap();
    assert_eq!(capped.loaded_rows, 2);
    assert!(capped.truncated);
    assert_eq!(capped.workbook.active_sheet().unwrap().name, "CappedLogs");

    let with_bad = "{\"id\": 1}\n{not valid json}\n{\"id\": 2}\n";
    assert!(
        load_ndjson_bytes_with_options(with_bad.as_bytes(), &NdjsonLoadOptions::default()).is_err()
    );
    let skipped = load_ndjson_bytes_with_options(
        with_bad.as_bytes(),
        &NdjsonLoadOptions {
            skip_malformed_lines: true,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(skipped.loaded_rows, 2);
    assert_eq!(skipped.skipped_malformed_lines, 1);
}

#[test]
fn sql_dump_multi_table_create_and_insert_parsing_and_pk_diff() {
    assert!(is_sql_extension("backup.sql"));
    assert!(is_sql_extension("dump.SQL"));
    assert!(!is_sql_extension("data.sqlite"));

    let left_sql = r#"
-- MySQL / PostgreSQL style multi-table dump
/* Header comment with ; semicolon inside */
SET NAMES utf8mb4;
DROP TABLE IF EXISTS `users`;

CREATE TABLE IF NOT EXISTS `mydb`.`users` (
    `id` INT NOT NULL PRIMARY KEY,
    `name` VARCHAR(100) NOT NULL,
    `bio` TEXT,
    `balance` DECIMAL(10, 2) DEFAULT 0.00,
    CONSTRAINT `uq_name` UNIQUE (`name`)
) ENGINE=InnoDB;

# Insert multiple rows including doubled '' quotes, backslash \' escapes, and NULL
INSERT INTO `users` (`id`, `name`, `bio`, `balance`) VALUES
    (1, 'Alice O''Brien', 'Lead dev, team (core)', 1250.50),
    (2, 'Bob', 'It\'s fine\nLine 2', NULL),
    (3, 'Carol', 'Legacy account', -42.25);

CREATE TABLE "public"."orders" (
    "order_id" INT,
    "user_id" INT,
    "amount" NUMERIC(12, 2),
    PRIMARY KEY ("order_id")
);

INSERT INTO "public"."orders" VALUES (1001, 1, 59.99), (1002, 2, 120.00);
"#;

    let right_sql = r#"
CREATE TABLE `users` (
    `id` INT PRIMARY KEY,
    `name` VARCHAR(100) NOT NULL,
    `bio` TEXT,
    `balance` DECIMAL(10, 2)
);

-- Reordered rows + column-subset INSERT + updated row + added row
INSERT INTO `users` (`id`, `name`, `bio`, `balance`) VALUES
    (2, 'Bob', 'It\'s fine\nLine 2', NULL),
    (1, 'Alice O''Brien', 'Principal engineer', 1250.50);
INSERT INTO `users` (`id`, `name`) VALUES (4, 'Dave');

CREATE TABLE "public"."orders" (
    "order_id" INT PRIMARY KEY,
    "user_id" INT,
    "amount" NUMERIC(12, 2)
);

INSERT INTO "public"."orders" VALUES (1002, 2, 120.004), (1001, 1, 69.99), (1003, 4, 15.00);
"#;

    let parsed = parse_sql_dump(left_sql).unwrap();
    assert_eq!(parsed.workbook.format, TableFormat::SqlDump);
    assert_eq!(parsed.workbook.sheet_names(), vec!["users", "orders"]);
    assert_eq!(parsed.schemas.len(), 2);
    assert_eq!(parsed.schemas[0].primary_keys, vec!["id"]);
    assert_eq!(parsed.schemas[1].primary_keys, vec!["order_id"]);

    let users_sheet = parsed.workbook.sheet(0).unwrap();
    assert_eq!(users_sheet.headers, vec!["id", "name", "bio", "balance"]);
    assert_eq!(users_sheet.cell(0, 1), Some("Alice O'Brien"));
    assert_eq!(users_sheet.cell(0, 2), Some("Lead dev, team (core)"));
    assert_eq!(users_sheet.cell(1, 2), Some("It's fine\nLine 2"));
    assert_eq!(users_sheet.cell(1, 3), Some("")); // NULL -> ""
    assert_eq!(users_sheet.cell(2, 3), Some("-42.25"));

    // Wire through files + TableCompareSession for multi-table PK comparison
    let dir = tempfile::tempdir().unwrap();
    let left_path = dir.path().join("dump_v1.sql");
    let right_path = dir.path().join("dump_v2.sql");
    std::fs::write(&left_path, left_sql).unwrap();
    std::fs::write(&right_path, right_sql).unwrap();

    let mut session = TableCompareSession::from_files(
        &left_path,
        &right_path,
        TableCompareOptions {
            key_columns: vec![0],
            float_tolerance: Some(0.01),
            ..Default::default()
        },
    )
    .unwrap();

    // Active sheet 0: `users`
    let users_diff = session.diff().unwrap();
    assert_eq!(users_diff.stats.equal_rows, 1); // Bob (id=2, reordered!)
    assert_eq!(users_diff.stats.changed_rows, 1); // Alice (id=1, bio changed)
    assert_eq!(users_diff.stats.left_only_rows, 1); // Carol (id=3)
    assert_eq!(users_diff.stats.right_only_rows, 1); // Dave (id=4, inserted via partial column list)

    // Switch both sides to sheet `orders`
    session
        .set_active_sheet_by_name(TableSide::Left, "orders")
        .unwrap();
    session
        .set_active_sheet_by_name(TableSide::Right, "orders")
        .unwrap();
    let orders_diff = session.diff().unwrap();
    assert_eq!(orders_diff.stats.equal_rows, 1); // 1002 matches within float_tolerance 0.01
    assert_eq!(orders_diff.stats.changed_rows, 1); // 1001 amount 59.99 -> 69.99
    assert_eq!(orders_diff.stats.right_only_rows, 1); // 1003 added

    // Also verify TableWorkbook::load_bytes(".sql", ...)
    let wb_bytes = TableWorkbook::load_bytes("snapshot.sql", right_sql.as_bytes()).unwrap();
    assert_eq!(wb_bytes.sheet_names(), vec!["users", "orders"]);
}

/// Write a real multi-row-group Apache Parquet file (`v1` schema) with Snappy compression.
fn write_parquet_v1(path: &Path) {
    let message_type = "
        message schema {
            REQUIRED INT32 id;
            REQUIRED BYTE_ARRAY name (UTF8);
            REQUIRED FLOAT amount;
            OPTIONAL INT32 created_day (DATE);
            OPTIONAL BOOLEAN legacy_flag;
        }
    ";
    let schema = Arc::new(parse_message_type(message_type).unwrap());
    let props = Arc::new(
        WriterProperties::builder()
            .set_compression(Compression::SNAPPY)
            .set_created_by("LovelyCompare Parquet Test v1".to_string())
            .build(),
    );
    let file = File::create(path).unwrap();
    let mut writer = SerializedFileWriter::new(file, schema, props).unwrap();

    // Row group 1 (2 rows)
    {
        let mut rg = writer.next_row_group().unwrap();
        let mut col = rg.next_column().unwrap().unwrap();
        if let ColumnWriter::Int32ColumnWriter(w) = col.untyped() {
            w.write_batch(&[101, 102], None, None).unwrap();
        }
        col.close().unwrap();

        let mut col = rg.next_column().unwrap().unwrap();
        if let ColumnWriter::ByteArrayColumnWriter(w) = col.untyped() {
            w.write_batch(&[ByteArray::from("Alice"), ByteArray::from("Bob")], None, None)
                .unwrap();
        }
        col.close().unwrap();

        let mut col = rg.next_column().unwrap().unwrap();
        if let ColumnWriter::FloatColumnWriter(w) = col.untyped() {
            w.write_batch(&[19.5f32, 42.25f32], None, None).unwrap();
        }
        col.close().unwrap();

        let mut col = rg.next_column().unwrap().unwrap();
        if let ColumnWriter::Int32ColumnWriter(w) = col.untyped() {
            // 2026-01-01 = 20454 days since 1970-01-01; second row NULL
            w.write_batch(&[20454], Some(&[1, 0]), None).unwrap();
        }
        col.close().unwrap();

        let mut col = rg.next_column().unwrap().unwrap();
        if let ColumnWriter::BoolColumnWriter(w) = col.untyped() {
            w.write_batch(&[true, false], Some(&[1, 1]), None).unwrap();
        }
        col.close().unwrap();
        rg.close().unwrap();
    }

    // Row group 2 (1 row)
    {
        let mut rg = writer.next_row_group().unwrap();
        let mut col = rg.next_column().unwrap().unwrap();
        if let ColumnWriter::Int32ColumnWriter(w) = col.untyped() {
            w.write_batch(&[103], None, None).unwrap();
        }
        col.close().unwrap();

        let mut col = rg.next_column().unwrap().unwrap();
        if let ColumnWriter::ByteArrayColumnWriter(w) = col.untyped() {
            w.write_batch(&[ByteArray::from("Carol")], None, None)
                .unwrap();
        }
        col.close().unwrap();

        let mut col = rg.next_column().unwrap().unwrap();
        if let ColumnWriter::FloatColumnWriter(w) = col.untyped() {
            w.write_batch(&[100.0f32], None, None).unwrap();
        }
        col.close().unwrap();

        let mut col = rg.next_column().unwrap().unwrap();
        if let ColumnWriter::Int32ColumnWriter(w) = col.untyped() {
            w.write_batch(&[20455], Some(&[1]), None).unwrap();
        }
        col.close().unwrap();

        let mut col = rg.next_column().unwrap().unwrap();
        if let ColumnWriter::BoolColumnWriter(w) = col.untyped() {
            w.write_batch(&[true], Some(&[1]), None).unwrap();
        }
        col.close().unwrap();
        rg.close().unwrap();
    }

    writer.close().unwrap();
}

/// Write an evolved Apache Parquet file (`v2` schema) with Zstd compression exercising ALL
/// 5 schema evolution change kinds (Added, Removed, PhysicalTypeChanged, LogicalTypeChanged,
/// NullabilityChanged) AND row-level PK diffs.
fn write_parquet_v2_evolved(path: &Path) {
    let message_type = "
        message schema {
            REQUIRED INT32 id;
            OPTIONAL BYTE_ARRAY name (UTF8);
            REQUIRED DOUBLE amount;
            OPTIONAL INT32 created_day;
            OPTIONAL BYTE_ARRAY region (UTF8);
        }
    ";
    let schema = Arc::new(parse_message_type(message_type).unwrap());
    let props = Arc::new(
        WriterProperties::builder()
            .set_compression(Compression::ZSTD(Default::default()))
            .set_created_by("LovelyCompare Parquet Test v2".to_string())
            .build(),
    );
    let file = File::create(path).unwrap();
    let mut writer = SerializedFileWriter::new(file, schema, props).unwrap();

    // Single row group with 3 rows (reordered PKs, 102 modified, 103 removed, 104 added)
    let mut rg = writer.next_row_group().unwrap();

    let mut col = rg.next_column().unwrap().unwrap();
    if let ColumnWriter::Int32ColumnWriter(w) = col.untyped() {
        w.write_batch(&[102, 101, 104], None, None).unwrap();
    }
    col.close().unwrap();

    let mut col = rg.next_column().unwrap().unwrap();
    if let ColumnWriter::ByteArrayColumnWriter(w) = col.untyped() {
        w.write_batch(
            &[
                ByteArray::from("Bob"),
                ByteArray::from("Alice"),
                ByteArray::from("Dave"),
            ],
            Some(&[1, 1, 1]),
            None,
        )
        .unwrap();
    }
    col.close().unwrap();

    let mut col = rg.next_column().unwrap().unwrap();
    if let ColumnWriter::DoubleColumnWriter(w) = col.untyped() {
        // 102 changed from 42.25 -> 55.0; 101 within tolerance (19.5002 vs 19.5)
        w.write_batch(&[55.0f64, 19.5002f64, 7.75f64], None, None)
            .unwrap();
    }
    col.close().unwrap();

    let mut col = rg.next_column().unwrap().unwrap();
    if let ColumnWriter::Int32ColumnWriter(w) = col.untyped() {
        w.write_batch(&[20454, 20460], Some(&[0, 1, 1]), None)
            .unwrap();
    }
    col.close().unwrap();

    let mut col = rg.next_column().unwrap().unwrap();
    if let ColumnWriter::ByteArrayColumnWriter(w) = col.untyped() {
        w.write_batch(
            &[
                ByteArray::from("EU"),
                ByteArray::from("US"),
                ByteArray::from("APAC"),
            ],
            Some(&[1, 1, 1]),
            None,
        )
        .unwrap();
    }
    col.close().unwrap();

    rg.close().unwrap();
    writer.close().unwrap();
}

#[test]
fn parquet_schema_evolution_pk_diff_sampling_and_workbook_wiring() {
    assert!(is_parquet_extension("warehouse.parquet"));
    assert!(is_parquet_extension("part-000.PARQ"));
    assert!(!is_parquet_extension("table.csv"));

    let dir = tempfile::tempdir().unwrap();
    let left_path = dir.path().join("sales_v1.parquet");
    let right_path = dir.path().join("sales_v2.parquet");
    write_parquet_v1(&left_path);
    write_parquet_v2_evolved(&right_path);

    // 1. Footer inspection & schema evolution diff (Snappy 2 row groups vs Zstd 1 row group)
    let left_meta = inspect_parquet_file(&left_path).unwrap();
    assert_eq!(left_meta.num_row_groups, 2);
    assert_eq!(left_meta.total_rows, 3);
    assert_eq!(left_meta.columns.len(), 5);

    let schema_diff = compare_parquet_schemas_files(&left_path, &right_path).unwrap();
    assert!(!schema_diff.is_schema_identical);
    assert_eq!(schema_diff.row_group_delta, -1); // 1 - 2
    assert_eq!(schema_diff.total_row_delta, 0); // 3 - 3

    let has_change = |col: &str, kind: ParquetColumnChangeKind| {
        schema_diff
            .column_changes
            .iter()
            .any(|c| c.column_name == col && c.kind == kind)
    };
    assert!(has_change("name", ParquetColumnChangeKind::NullabilityChanged));
    assert!(has_change("amount", ParquetColumnChangeKind::PhysicalTypeChanged));
    assert!(has_change("created_day", ParquetColumnChangeKind::LogicalTypeChanged));
    assert!(has_change("legacy_flag", ParquetColumnChangeKind::Removed));
    assert!(has_change("region", ParquetColumnChangeKind::Added));

    // Identical bytes schema diff -> identical
    let left_bytes = std::fs::read(&left_path).unwrap();
    assert!(is_parquet_magic(&left_bytes));
    let same_schema = compare_parquet_schemas_bytes(&left_bytes, &left_bytes).unwrap();
    assert!(same_schema.is_schema_identical);
    assert!(same_schema.column_changes.is_empty());

    // 2. Full PK row diff with float tolerance across Parquet files
    let cmp = compare_parquet_files(
        &left_path,
        &right_path,
        &ParquetLoadOptions::default(),
        &TableCompareOptions {
            key_columns: vec![0], // PK = id
            float_tolerance: Some(0.01),
            hidden_columns: vec![3, 4], // focus on shared (id, name, amount)
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(cmp.left_loaded_rows, 3);
    assert_eq!(cmp.right_loaded_rows, 3);
    assert!(!cmp.left_truncated);
    assert_eq!(cmp.table_diff.stats.total_rows, 4);
    assert_eq!(cmp.table_diff.stats.equal_rows, 1); // id=101 Alice (19.5 vs 19.5002 within 0.01!)
    assert_eq!(cmp.table_diff.stats.changed_rows, 1); // id=102 Bob (42.25 -> 55.0)
    assert_eq!(cmp.table_diff.stats.left_only_rows, 1); // id=103 Carol
    assert_eq!(cmp.table_diff.stats.right_only_rows, 1); // id=104 Dave

    let row_102 = cmp
        .table_diff
        .rows
        .iter()
        .find(|r| r.row_key.as_deref() == Some("102"))
        .unwrap();
    assert_eq!(row_102.status, RowDiffStatus::Changed);
    assert_eq!(row_102.cells[2].status, CellDiffStatus::Changed);

    // 3. Bounded & strided sampling test
    let sampled = compare_parquet_files(
        &left_path,
        &right_path,
        &ParquetLoadOptions {
            max_rows: 1,
            stride: 2,
            sheet_name: "Sample".into(),
        },
        &TableCompareOptions::default(),
    )
    .unwrap();
    assert_eq!(sampled.left_loaded_rows, 1);
    assert!(sampled.left_truncated);

    // 4. Wiring through TableWorkbook::load_file and TableWorkbook::load_bytes (incl. PAR1 sniffing!)
    let wb_file = TableWorkbook::load_file(&left_path).unwrap();
    assert_eq!(wb_file.format, TableFormat::Parquet);
    let sheet = wb_file.active_sheet().unwrap();
    assert_eq!(
        sheet.headers,
        vec!["id", "name", "amount", "created_day", "legacy_flag"]
    );
    assert_eq!(sheet.cell(0, 1), Some("Alice"));
    assert_eq!(sheet.cell(0, 3), Some("2026-01-01"));
    assert_eq!(sheet.cell(1, 3), Some("")); // optional NULL date -> ""

    // Magic-byte sniffing even when filename lacks `.parquet` extension!
    let wb_sniffed = TableWorkbook::load_bytes("opaque_blob", &left_bytes).unwrap();
    assert_eq!(wb_sniffed.format, TableFormat::Parquet);
    assert_eq!(wb_sniffed.active_sheet().unwrap().row_count(), 3);
}

#[test]
fn big_data_edge_cases_gzip_parquet_timestamps_insert_without_create_and_errors() {
    // 1. Gzip-compressed Parquet with INT64 + TIMESTAMP_MILLIS + raw binary bytes
    let dir = tempfile::tempdir().unwrap();
    let gz_path = dir.path().join("metrics_gz.parquet");
    let msg = "
        message metrics {
            REQUIRED INT64 event_id;
            OPTIONAL INT64 ts (TIMESTAMP_MILLIS);
            OPTIONAL BYTE_ARRAY payload;
        }
    ";
    let schema = Arc::new(parse_message_type(msg).unwrap());
    let props = Arc::new(
        WriterProperties::builder()
            .set_compression(Compression::GZIP(Default::default()))
            .build(),
    );
    {
        let file = File::create(&gz_path).unwrap();
        let mut writer = SerializedFileWriter::new(file, schema, props).unwrap();
        let mut rg = writer.next_row_group().unwrap();

        let mut col = rg.next_column().unwrap().unwrap();
        if let ColumnWriter::Int64ColumnWriter(w) = col.untyped() {
            w.write_batch(&[9_000_000_001i64, 9_000_000_002i64], None, None)
                .unwrap();
        }
        col.close().unwrap();

        let mut col = rg.next_column().unwrap().unwrap();
        if let ColumnWriter::Int64ColumnWriter(w) = col.untyped() {
            // 2026-01-01T00:00:00.500Z = 1767225600500 ms
            w.write_batch(&[1_767_225_600_500i64], Some(&[1, 0]), None)
                .unwrap();
        }
        col.close().unwrap();

        let mut col = rg.next_column().unwrap().unwrap();
        if let ColumnWriter::ByteArrayColumnWriter(w) = col.untyped() {
            w.write_batch(
                &[
                    ByteArray::from("ok_text"),
                    ByteArray::from(vec![0x00, 0xFF, 0x10]),
                ],
                Some(&[1, 1]),
                None,
            )
            .unwrap();
        }
        col.close().unwrap();

        rg.close().unwrap();
        writer.close().unwrap();
    }

    let wb = TableWorkbook::load_file(&gz_path).unwrap();
    let sheet = wb.active_sheet().unwrap();
    assert_eq!(sheet.cell(0, 0), Some("9000000001"));
    assert_eq!(sheet.cell(0, 1), Some("2026-01-01T00:00:00.500000Z"));
    assert_eq!(sheet.cell(0, 2), Some("ok_text"));
    assert_eq!(sheet.cell(1, 1), Some(""));
    assert_eq!(sheet.cell(1, 2), Some("0x00ff10"));

    // 2. Corrupt parquet fails gracefully without panicking
    assert!(TableWorkbook::load_bytes("broken.parquet", b"not parquet").is_err());

    // 3. SQL dump with INSERT without preceding CREATE TABLE & REPLACE INTO / INSERT OR REPLACE
    let insert_only_sql = r#"
        INSERT OR REPLACE INTO audit_events (id, msg) VALUES (1, 'boot'), (2, 'ready');
        REPLACE INTO raw_kv VALUES ('k1', 42), ('k2', TRUE);
    "#;
    let sql_wb = TableWorkbook::load_bytes("events.sql", insert_only_sql.as_bytes()).unwrap();
    assert_eq!(sql_wb.sheet_names(), vec!["audit_events", "raw_kv"]);
    assert_eq!(sql_wb.sheet(0).unwrap().headers, vec!["id", "msg"]);
    assert_eq!(sql_wb.sheet(0).unwrap().row_count(), 2);
    assert_eq!(sql_wb.sheet(1).unwrap().headers, vec!["col_1", "col_2"]);
    assert_eq!(sql_wb.sheet(1).unwrap().cell(1, 1), Some("true"));

    // 4. Empty NDJSON stream loads cleanly as an empty sheet
    let empty_ndjson = TableWorkbook::load_bytes("empty.ndjson", b"   \n\n").unwrap();
    assert_eq!(empty_ndjson.format, TableFormat::Ndjson);
    assert_eq!(empty_ndjson.active_sheet().unwrap().row_count(), 0);

    // 5. UTF-8 non-ASCII double-quoted SQL identifiers (PostgreSQL/SQLite style)
    let utf8_sql = r#"
        CREATE TABLE "用户" ("编号" INT PRIMARY KEY, "姓名" TEXT, "备注" TEXT);
        INSERT INTO "用户" ("编号", "姓名", "备注") VALUES (1, '张伟', '工程师'), (2, '李娜', '测试');
    "#;
    let utf8_wb = TableWorkbook::load_bytes("utf8_pg.sql", utf8_sql.as_bytes()).unwrap();
    assert_eq!(utf8_wb.sheet_names(), vec!["用户"]);
    let utf8_sheet = utf8_wb.active_sheet().unwrap();
    assert_eq!(utf8_sheet.headers, vec!["编号", "姓名", "备注"]);
    assert_eq!(utf8_sheet.cell(0, 1), Some("张伟"));
    assert_eq!(utf8_sheet.cell(1, 2), Some("测试"));
}

#[test]
fn real_world_mysql8_sql_dump_smoke() {
    use std::collections::BTreeMap;
    use std::time::Instant;

    let sample_sql = Path::new(r"E:\相似性\样本\attendance_db.sql");
    let evidence_sql = Path::new(r"E:\相似性\检材\init.sql");
    if !sample_sql.exists() || !evidence_sql.exists() {
        return;
    }

    let t0 = Instant::now();
    let left_text = std::fs::read_to_string(sample_sql).expect("read attendance_db.sql");
    let right_text = std::fs::read_to_string(evidence_sql).expect("read init.sql");
    let left_parsed = parse_sql_dump(&left_text).expect("parse attendance_db.sql");
    let right_parsed = parse_sql_dump(&right_text).expect("parse init.sql");

    let left_wb = lc_data::load_sql_dump_file(sample_sql).expect("load_sql_dump_file left");
    let right_wb = lc_data::load_sql_dump_file(evidence_sql).expect("load_sql_dump_file right");
    assert_eq!(left_wb.sheets.len(), left_parsed.workbook.sheets.len());
    assert_eq!(right_wb.sheets.len(), right_parsed.workbook.sheets.len());

    let left_map: BTreeMap<String, usize> = left_wb
        .sheets
        .iter()
        .enumerate()
        .map(|(i, s)| (s.name.to_ascii_lowercase(), i))
        .collect();
    let right_map: BTreeMap<String, usize> = right_wb
        .sheets
        .iter()
        .enumerate()
        .map(|(i, s)| (s.name.to_ascii_lowercase(), i))
        .collect();

    let mut total_left_rows = 0usize;
    let mut total_right_rows = 0usize;
    let mut equal_rows = 0usize;
    let mut changed_rows = 0usize;
    let mut left_only_rows = 0usize;
    let mut right_only_rows = 0usize;
    let mut tables_with_diffs = 0usize;

    for (key, &l_idx) in &left_map {
        let l_sheet = &left_wb.sheets[l_idx];
        total_left_rows += l_sheet.row_count();
        if let Some(&r_idx) = right_map.get(key) {
            let r_sheet = &right_wb.sheets[r_idx];
            total_right_rows += r_sheet.row_count();
            let pk_cols: Vec<usize> = left_parsed.schemas[l_idx]
                .primary_keys
                .iter()
                .filter_map(|pk| l_sheet.find_column_by_name(pk))
                .collect();
            let opts = TableCompareOptions {
                key_columns: pk_cols,
                ..Default::default()
            };
            let diff = compare_tables(l_sheet, r_sheet, &opts);
            equal_rows += diff.stats.equal_rows;
            changed_rows += diff.stats.changed_rows;
            left_only_rows += diff.stats.left_only_rows;
            right_only_rows += diff.stats.right_only_rows;
            if diff.stats.changed_rows > 0
                || diff.stats.left_only_rows > 0
                || diff.stats.right_only_rows > 0
            {
                tables_with_diffs += 1;
                eprintln!(
                    "  [SQL TABLE DIFF] {} (cols={}): L={} R={} | eq={} chg={} L-only={} R-only={}",
                    l_sheet.name,
                    l_sheet.headers.len(),
                    l_sheet.row_count(),
                    r_sheet.row_count(),
                    diff.stats.equal_rows,
                    diff.stats.changed_rows,
                    diff.stats.left_only_rows,
                    diff.stats.right_only_rows,
                );
            }
        } else {
            eprintln!("  [SQL TABLE LEFT ONLY] {}", l_sheet.name);
        }
    }
    for (key, &r_idx) in &right_map {
        if !left_map.contains_key(key) {
            let r_sheet = &right_wb.sheets[r_idx];
            total_right_rows += r_sheet.row_count();
            eprintln!("  [SQL TABLE RIGHT ONLY] {}", r_sheet.name);
        }
    }

    eprintln!(
        "[REAL MYSQL8 SQL] {:?} | L tables={} rows={} | R tables={} rows={} | diff_tables={} | eq={} chg={} L-only={} R-only={}",
        t0.elapsed(),
        left_wb.sheets.len(),
        total_left_rows,
        right_wb.sheets.len(),
        total_right_rows,
        tables_with_diffs,
        equal_rows,
        changed_rows,
        left_only_rows,
        right_only_rows,
    );

    assert!(left_wb.sheets.len() >= 30, "expected >=30 tables in attendance_db.sql, got {}", left_wb.sheets.len());
    assert!(right_wb.sheets.len() >= 30, "expected >=30 tables in init.sql, got {}", right_wb.sheets.len());
    assert_eq!(left_wb.sheets.len(), 50);
    assert_eq!(right_wb.sheets.len(), 50);
    assert!(total_left_rows > 100);
    assert!(total_right_rows > 100);

    // Verify zero fallback `col_N` headers across all 50 tables and valid unescaping on JSON/escaped quotes
    for sheet in &left_wb.sheets {
        assert!(!sheet.headers.is_empty(), "table {} must have columns", sheet.name);
        assert!(
            !sheet.headers.iter().any(|h| h.starts_with("col_")),
            "table {} unexpectedly fell back to synthetic headers: {:?}",
            sheet.name,
            sheet.headers
        );
    }

    let wf_tpl = left_wb
        .sheets
        .iter()
        .find(|s| s.name == "wf_template")
        .expect("wf_template sheet");
    assert!(
        wf_tpl
            .rows
            .iter()
            .any(|r| r.iter().any(|c| c.contains(r#"{"roleId":1,"roleName":"管理员"}"#))),
        "wf_template escaped JSON quotes must unescape cleanly"
    );

    let sys_job = left_wb
        .sheets
        .iter()
        .find(|s| s.name == "sys_job")
        .expect("sys_job sheet");
    assert!(
        sys_job
            .rows
            .iter()
            .any(|r| r.iter().any(|c| c == "ryTask.ryParams('ry')")),
        "sys_job escaped single quotes must unescape cleanly"
    );
}

#[test]
fn mysql8_syntax_edge_cases_conditional_comments_charsets_and_quoted_pk_comments() {
    let sql = r#"
/*!40101 SET @OLD_CHARACTER_SET_CLIENT=@@CHARACTER_SET_CLIENT */;
/*!50503 SET NAMES utf8mb4 */;
LOCK TABLES `edge_tbl` WRITE;
/*!40000 ALTER TABLE `edge_tbl` DISABLE KEYS */;
CREATE   TABLE `edge_tbl` (
  `id` bigint NOT NULL AUTO_INCREMENT COMMENT 'not the primary key comment',
  `ref_note` varchar(128) CHARACTER SET utf8mb4 COLLATE utf8mb4_general_ci DEFAULT '' COMMENT 'references primary key of parent',
  `payload` text,
  PRIMARY KEY (`id`) USING BTREE
) ENGINE=InnoDB AUTO_INCREMENT=10 DEFAULT CHARSET=utf8mb4;
INSERT INTO `edge_tbl` VALUES (1, _utf8mb4'hello \"world\"', _binary 'line1\nline2'), (2, 'it\'s ok', NULL);
/*!40000 ALTER TABLE `edge_tbl` ENABLE KEYS */;
UNLOCK TABLES;
"#;

    let parsed = parse_sql_dump(sql).expect("MySQL 8 edge-case SQL must parse");
    assert_eq!(parsed.schemas.len(), 1);
    assert_eq!(
        parsed.schemas[0].primary_keys,
        vec!["id"],
        "COMMENT text containing 'primary key' must not falsely add column to primary_keys"
    );
    let sheet = parsed.workbook.sheet(0).unwrap();
    assert_eq!(sheet.headers, vec!["id", "ref_note", "payload"]);
    assert_eq!(sheet.row_count(), 2);
    assert_eq!(sheet.cell(0, 1), Some("hello \"world\""));
    assert_eq!(sheet.cell(0, 2), Some("line1\nline2"));
    assert_eq!(sheet.cell(1, 1), Some("it's ok"));
    assert_eq!(sheet.cell(1, 2), Some(""));
}

#[test]
fn sql_dump_load_options_row_cap_and_single_pass_parser_parity() {
    use lc_data::{
        DEFAULT_SQL_MAX_ROWS, SqlLoadOptions, load_sql_dump_bytes_with_options,
        load_sql_dump_file_with_options, load_sql_dump_str_with_options,
        parse_sql_dump_with_options,
    };

    assert_eq!(DEFAULT_SQL_MAX_ROWS, 100_000);
    assert_eq!(SqlLoadOptions::default().max_rows, 100_000);

    let sql = r#"
-- Leading line comment
/* Leading block ; comment */
CREATE TABLE `items` (
    `id` INT PRIMARY KEY,
    `label` TEXT,
    `note` TEXT
);
# Hash comment before insert
INSERT INTO `items` (`ID`, `Label`, `Note`) VALUES
    (1, 'first', COALESCE(NULL, 'a,b')),
    (2, /* inline comment */ 'second''s', 'c(d,e)'),
    (3, 'third', 'plain')
    ON DUPLICATE KEY UPDATE label = VALUES(label);
INSERT INTO `items` (`id`, `label`) VALUES (4, 'fourth');
INSERT INTO `items` (`id`, `label`, `extra_col`) VALUES (5, 'fifth', 'bonus');
INSERT INTO `items` (`id`, `label`) VALUES (6, 'sixth');
CREATE TABLE `second_tbl` (`k` INT);
INSERT INTO `second_tbl` VALUES (10), (20);
"#;

    // 1. Unbounded (`max_rows: 0`) parses all 8 rows across both tables with exact unescaping/comments.
    let full = parse_sql_dump_with_options(sql, &SqlLoadOptions { max_rows: 0 }).unwrap();
    assert_eq!(full.workbook.sheet_names(), vec!["items", "second_tbl"]);
    let items = full.workbook.sheet(0).unwrap();
    assert_eq!(items.headers, vec!["id", "label", "note", "extra_col"]);
    assert_eq!(items.row_count(), 6);
    assert_eq!(items.cell(0, 2), Some("COALESCE(NULL, 'a,b')"));
    assert_eq!(items.cell(1, 1), Some("second's"));
    assert_eq!(items.cell(1, 2), Some("c(d,e)"));
    assert_eq!(items.cell(4, 3), Some("bonus"));
    assert_eq!(full.workbook.sheet(1).unwrap().row_count(), 2);

    // 2. Bounded cap (`max_rows: 4`) stops cleanly at 4 total rows across all tables.
    let cap_opts = SqlLoadOptions { max_rows: 4 };
    let capped = parse_sql_dump_with_options(sql, &cap_opts).unwrap();
    let total_rows: usize = capped.workbook.sheets.iter().map(|s| s.row_count()).sum();
    assert_eq!(total_rows, 4);
    assert_eq!(capped.workbook.sheet(0).unwrap().row_count(), 4);
    // Schema of later CREATE TABLE is still discovered even after row cap is reached.
    assert_eq!(capped.workbook.sheet(1).unwrap().name, "second_tbl");
    assert_eq!(capped.workbook.sheet(1).unwrap().row_count(), 0);

    // 3. Verify _with_options file / bytes / str wrappers match.
    let wb_str = load_sql_dump_str_with_options(sql, &cap_opts).unwrap();
    let wb_bytes = load_sql_dump_bytes_with_options(sql.as_bytes(), &cap_opts).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let sql_path = dir.path().join("capped.sql");
    std::fs::write(&sql_path, sql).unwrap();
    let wb_file = load_sql_dump_file_with_options(&sql_path, &cap_opts).unwrap();

    assert_eq!(wb_str.sheet(0).unwrap().row_count(), 4);
    assert_eq!(wb_bytes.sheet(0).unwrap().row_count(), 4);
    assert_eq!(wb_file.sheet(0).unwrap().row_count(), 4);
    assert_eq!(wb_file.source_path.as_deref(), Some(sql_path.as_path()));
}

#[test]
fn parquet_metadata_only_schema_compare_and_strided_row_group_skip() {
    use lc_data::{
        compare_parquet_schemas_only, inspect_parquet_bytes, load_parquet_file_with_options,
    };

    let dir = tempfile::tempdir().unwrap();
    let multi_rg_path = dir.path().join("multi_rg.parquet");
    let v2_path = dir.path().join("v2.parquet");
    write_parquet_v2_evolved(&v2_path);

    // Write 5 row groups of 10 rows each = 50 rows total.
    let schema = Arc::new(
        parse_message_type("message schema { REQUIRED INT32 id; REQUIRED INT32 val; }").unwrap(),
    );
    let props = Arc::new(
        WriterProperties::builder()
            .set_compression(Compression::SNAPPY)
            .build(),
    );
    {
        let file = File::create(&multi_rg_path).unwrap();
        let mut writer = SerializedFileWriter::new(file, schema, props).unwrap();
        for rg_idx in 0..5i32 {
            let mut rg = writer.next_row_group().unwrap();
            let ids: Vec<i32> = (0..10).map(|i| rg_idx * 10 + i).collect();
            let vals: Vec<i32> = ids.iter().map(|&id| id * 100).collect();

            let mut col = rg.next_column().unwrap().unwrap();
            if let ColumnWriter::Int32ColumnWriter(w) = col.untyped() {
                w.write_batch(&ids, None, None).unwrap();
            }
            col.close().unwrap();

            let mut col = rg.next_column().unwrap().unwrap();
            if let ColumnWriter::Int32ColumnWriter(w) = col.untyped() {
                w.write_batch(&vals, None, None).unwrap();
            }
            col.close().unwrap();
            rg.close().unwrap();
        }
        writer.close().unwrap();
    }

    // Footer-only schema compare API parity (file vs only vs zero-copy bytes).
    let schema_only = compare_parquet_schemas_only(&multi_rg_path, &v2_path).unwrap();
    let schema_files = compare_parquet_schemas_files(&multi_rg_path, &v2_path).unwrap();
    assert_eq!(schema_only, schema_files);
    assert_eq!(schema_only.left_summary.num_row_groups, 5);
    assert_eq!(schema_only.left_summary.total_rows, 50);

    let raw_bytes = std::fs::read(&multi_rg_path).unwrap();
    let from_bytes = inspect_parquet_bytes(&raw_bytes, Some("multi_rg.parquet".into())).unwrap();
    assert_eq!(from_bytes, schema_only.left_summary);
    assert!(inspect_parquet_bytes(b"PAR1badPAR1", None).is_err());

    // Stride 15 across 5 row groups of 10 rows skips row groups that have no multiple of 15
    // (row group 2 covers [20..30) and has NO multiple of 15!) and samples [0, 15, 30, 45].
    let strided = load_parquet_file_with_options(
        &multi_rg_path,
        &ParquetLoadOptions {
            max_rows: 100,
            stride: 15,
            sheet_name: "Strided".into(),
        },
    )
    .unwrap();
    assert!(!strided.truncated);
    assert_eq!(strided.loaded_rows, 4);
    let ids: Vec<&str> = strided
        .workbook
        .active_sheet()
        .unwrap()
        .rows
        .iter()
        .map(|r| r[0].as_str())
        .collect();
    assert_eq!(ids, vec!["0", "15", "30", "45"]);

    // Stride 15 with max_rows 2 truncates cleanly at [0, 15].
    let capped = load_parquet_file_with_options(
        &multi_rg_path,
        &ParquetLoadOptions {
            max_rows: 2,
            stride: 15,
            sheet_name: "Capped".into(),
        },
    )
    .unwrap();
    assert!(capped.truncated);
    assert_eq!(capped.loaded_rows, 2);
    assert_eq!(capped.workbook.active_sheet().unwrap().cell(0, 0), Some("0"));
    assert_eq!(capped.workbook.active_sheet().unwrap().cell(1, 0), Some("15"));
}
