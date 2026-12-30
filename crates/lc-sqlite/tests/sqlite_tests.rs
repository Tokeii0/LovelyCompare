use lc_core::{Locale, ThemeId};
use lc_sqlite::{
    ColumnDiffStatus, CompareOptions, KeyStrategy, RowDiffStatus, SchemaObjectStatus, SqlCellValue,
    SqliteCompareReport, SqliteError, build_demo_sqlite_pair, compare_connections,
    compare_demo_sqlite, compare_sqlite_bytes, compare_sqlite_files, export_sql_migration_patch,
    export_sqlite_html, export_sqlite_json, export_sqlite_markdown, inspect_schema, open_in_memory,
    open_readonly, serialize_connection_bytes,
};
use rusqlite::{Connection, params};
use tempfile::tempdir;

fn apply_patch_to_bytes(left_bytes: &[u8], patch_sql: &str) -> Vec<u8> {
    let dir = tempdir().expect("create temp dir");
    let db_path = dir.path().join("patched.db");
    std::fs::write(&db_path, left_bytes).expect("write left db copy");
    let conn = Connection::open(&db_path).expect("open writable copy");
    conn.execute_batch(patch_sql)
        .unwrap_or_else(|e| panic!("SQL migration patch failed: {e}\n--- PATCH ---\n{patch_sql}"));
    let integrity: String = conn
        .query_row("PRAGMA integrity_check", [], |r| r.get(0))
        .expect("integrity check");
    assert_eq!(integrity, "ok", "patched database failed integrity_check");
    serialize_connection_bytes(&conn).expect("serialize patched db")
}

#[test]
fn schema_inspector_extracts_all_objects_and_excludes_sqlite_internals() {
    let conn = open_in_memory().expect("in-memory db");
    conn.execute_batch(
        "CREATE TABLE parents (
             id INTEGER PRIMARY KEY AUTOINCREMENT,
             code TEXT NOT NULL UNIQUE
         );
         CREATE TABLE children (
             parent_id INTEGER NOT NULL REFERENCES parents(id) ON DELETE CASCADE,
             seq INTEGER NOT NULL,
             note TEXT DEFAULT 'n/a',
             PRIMARY KEY (parent_id, seq)
         );
         CREATE TABLE kv_compact (
             k TEXT PRIMARY KEY,
             v BLOB
         ) WITHOUT ROWID;
         CREATE INDEX idx_children_note ON children (note);
         CREATE VIEW v_parent_codes AS SELECT id, code FROM parents;
         CREATE TRIGGER trg_parent_touch AFTER INSERT ON parents
         BEGIN
             SELECT 1;
         END;
         INSERT INTO parents (code) VALUES ('A1'), ('B2');
         INSERT INTO children (parent_id, seq, note) VALUES (1, 1, 'hello');",
    )
    .expect("seed schema");

    let schema = inspect_schema(&conn).expect("inspect schema");

    // sqlite_sequence (created by AUTOINCREMENT) and sqlite_autoindex_* must be excluded!
    assert!(
        schema
            .tables
            .iter()
            .all(|t| !t.name.starts_with("sqlite_")),
        "internal sqlite_% tables leaked into schema"
    );
    assert!(
        schema
            .indexes
            .iter()
            .all(|i| !i.name.starts_with("sqlite_")),
        "internal sqlite_% indexes leaked into schema"
    );

    assert_eq!(schema.tables.len(), 3);
    assert_eq!(schema.indexes.len(), 1);
    assert_eq!(schema.views.len(), 1);
    assert_eq!(schema.triggers.len(), 1);

    let children = schema.table("children").expect("children table");
    assert_eq!(children.primary_key_columns, vec!["parent_id", "seq"]);
    assert_eq!(children.foreign_keys.len(), 1);
    assert_eq!(children.foreign_keys[0].ref_table, "parents");
    assert_eq!(children.foreign_keys[0].from_column, "parent_id");
    assert_eq!(children.foreign_keys[0].on_delete.to_ascii_uppercase(), "CASCADE");
    assert!(!children.without_rowid);
    assert_eq!(children.row_count, 1);

    let note_col = children.column("note").expect("note column");
    assert_eq!(note_col.col_type, "TEXT");
    assert!(!note_col.notnull);
    assert_eq!(note_col.default_value.as_deref(), Some("'n/a'"));

    let kv = schema.table("kv_compact").expect("kv_compact table");
    assert!(kv.without_rowid);
    assert_eq!(kv.primary_key_columns, vec!["k"]);

    let parents = schema.table("parents").expect("parents table");
    assert_eq!(parents.row_count, 2);
}

#[test]
fn schema_diff_detects_table_column_index_trigger_and_view_changes() {
    let left = open_in_memory().expect("left");
    let right = open_in_memory().expect("right");

    left.execute_batch(
        "CREATE TABLE users (
             id INTEGER PRIMARY KEY,
             username TEXT NOT NULL,
             age INTEGER,
             legacy_flag INTEGER
         );
         CREATE TABLE deprecated_cache (k TEXT PRIMARY KEY, v TEXT);
         CREATE INDEX idx_users_age ON users (age);
         CREATE INDEX idx_legacy ON deprecated_cache (v);
         CREATE VIEW v_users AS SELECT id, username FROM users;
         CREATE TRIGGER trg_old AFTER INSERT ON users BEGIN SELECT 1; END;",
    )
    .expect("seed left");

    right.execute_batch(
        "CREATE TABLE users (
             id INTEGER PRIMARY KEY,
             username TEXT NOT NULL,
             age TEXT NOT NULL DEFAULT '0',
             email TEXT DEFAULT ''
         );
         CREATE TABLE sessions (
             sid TEXT PRIMARY KEY,
             user_id INTEGER NOT NULL REFERENCES users(id)
         );
         CREATE INDEX idx_users_age ON users (age, username);
         CREATE INDEX idx_sessions_user ON sessions (user_id);
         CREATE VIEW v_users AS SELECT id, username, email FROM users;
         CREATE VIEW v_sessions AS SELECT sid, user_id FROM sessions;
         CREATE TRIGGER trg_new AFTER DELETE ON users BEGIN SELECT 2; END;",
    )
    .expect("seed right");

    let report =
        compare_connections("left.db", &left, "right.db", &right, &CompareOptions::default())
            .expect("compare");

    let s = &report.schema_diff.summary;
    assert_eq!(s.tables_added, 1); // sessions
    assert_eq!(s.tables_removed, 1); // deprecated_cache
    assert_eq!(s.tables_modified, 1); // users
    assert_eq!(s.indexes_added, 1); // idx_sessions_user
    assert_eq!(s.indexes_removed, 1); // idx_legacy
    assert_eq!(s.indexes_modified, 1); // idx_users_age
    assert_eq!(s.views_added, 1); // v_sessions
    assert_eq!(s.views_modified, 1); // v_users
    assert_eq!(s.triggers_added, 1); // trg_new
    assert_eq!(s.triggers_removed, 1); // trg_old

    let users_diff = report
        .schema_diff
        .table_diff("users")
        .expect("users schema diff");
    assert_eq!(users_diff.status, SchemaObjectStatus::Modified);
    assert_eq!(users_diff.added_columns.len(), 1);
    assert_eq!(users_diff.added_columns[0].name, "email");
    assert_eq!(users_diff.removed_columns.len(), 1);
    assert_eq!(users_diff.removed_columns[0].name, "legacy_flag");
    assert_eq!(users_diff.modified_columns.len(), 1);
    assert_eq!(users_diff.modified_columns[0].name, "age");
    assert_eq!(users_diff.modified_columns[0].status, ColumnDiffStatus::Modified);
    assert!(
        users_diff.modified_columns[0]
            .changes
            .iter()
            .any(|c| c.contains("INTEGER -> TEXT"))
    );
}

#[test]
fn composite_pk_blobs_null_vs_empty_and_floats_diff_accurately() {
    let left = open_in_memory().expect("left");
    let right = open_in_memory().expect("right");

    let ddl = "CREATE TABLE telemetry (
        tenant TEXT NOT NULL,
        device_id INTEGER NOT NULL,
        label TEXT,
        reading REAL,
        payload BLOB,
        PRIMARY KEY (tenant, device_id)
    );";
    left.execute_batch(ddl).expect("left ddl");
    right.execute_batch(ddl).expect("right ddl");

    // Two BLOBs larger than 32-byte preview sharing the exact same 40-byte prefix,
    // differing only in the very last byte -> MUST be caught by BLAKE3!
    let mut blob_a = vec![0xABu8; 64];
    let mut blob_b = vec![0xABu8; 64];
    blob_a[63] = 0x01;
    blob_b[63] = 0x02;

    // Left rows (inserted out-of-order relative to Right to prove PK alignment)
    left.execute(
        "INSERT INTO telemetry VALUES (?1, ?2, ?3, ?4, ?5)",
        params!["beta", 2, "", std::f64::consts::PI, blob_a.as_slice()],
    )
    .unwrap();
    left.execute(
        "INSERT INTO telemetry VALUES (?1, ?2, ?3, ?4, ?5)",
        params!["alpha", 1, Option::<&str>::None, 0.0_f64, &[0x00u8, 0xFF, 0x10][..]],
    )
    .unwrap();
    left.execute(
        "INSERT INTO telemetry VALUES (?1, ?2, ?3, ?4, ?5)",
        params!["gamma", 9, "removed-device", -42.5_f64, &[][..]],
    )
    .unwrap();

    // Right rows:
    // - ("alpha", 1): label NULL -> "" (MUST be detected as changed!)
    // - ("beta", 2): payload tail byte changed (0x01 -> 0x02), reading slightly changed
    // - ("gamma", 9): removed
    // - ("alpha", 2): added with empty blob
    right
        .execute(
            "INSERT INTO telemetry VALUES (?1, ?2, ?3, ?4, ?5)",
            params!["alpha", 1, "", 0.0_f64, &[0x00u8, 0xFF, 0x10][..]],
        )
        .unwrap();
    right
        .execute(
            "INSERT INTO telemetry VALUES (?1, ?2, ?3, ?4, ?5)",
            params!["beta", 2, "", std::f64::consts::PI + 1e-12, blob_b.as_slice()],
        )
        .unwrap();
    right
        .execute(
            "INSERT INTO telemetry VALUES (?1, ?2, ?3, ?4, ?5)",
            params!["alpha", 2, "new-node", 1e-9_f64, &[][..]],
        )
        .unwrap();

    let report =
        compare_connections("l.db", &left, "r.db", &right, &CompareOptions::default())
            .expect("compare");

    let td = report.table_diff("telemetry").expect("telemetry diff");
    assert_eq!(td.key_strategy, KeyStrategy::PrimaryKey);
    assert_eq!(td.pk_columns, vec!["tenant", "device_id"]);
    assert_eq!(td.added_rows, 1);
    assert_eq!(td.removed_rows, 1);
    assert_eq!(td.modified_rows, 2);
    assert_eq!(td.unchanged_rows, 0);

    // Check NULL vs empty string on ("alpha", 1)
    let alpha1 = td
        .rows
        .iter()
        .find(|r| r.pk_key == "alpha | 1")
        .expect("alpha | 1 row");
    assert_eq!(alpha1.status, RowDiffStatus::Modified);
    let label_cell = alpha1
        .cells
        .iter()
        .find(|c| c.column == "label")
        .expect("label cell");
    assert!(label_cell.changed);
    assert_eq!(label_cell.left, Some(SqlCellValue::Null));
    assert_eq!(label_cell.right, Some(SqlCellValue::Text(String::new())));

    // Check BLOB tail-byte diff & float diff on ("beta", 2)
    let beta2 = td
        .rows
        .iter()
        .find(|r| r.pk_key == "beta | 2")
        .expect("beta | 2 row");
    assert_eq!(beta2.status, RowDiffStatus::Modified);
    let payload_cell = beta2
        .cells
        .iter()
        .find(|c| c.column == "payload")
        .expect("payload cell");
    assert!(payload_cell.changed, "identical-prefix BLOBs with different tails must diff");
    match (&payload_cell.left, &payload_cell.right) {
        (
            Some(SqlCellValue::Blob {
                len: l1,
                hex_preview: p1,
                blake3: b1,
            }),
            Some(SqlCellValue::Blob {
                len: l2,
                hex_preview: p2,
                blake3: b2,
            }),
        ) => {
            assert_eq!(*l1, 64);
            assert_eq!(*l2, 64);
            assert_eq!(p1, p2, "32-byte hex previews should match");
            assert_ne!(b1, b2, "BLAKE3 digests must differ");
        }
        other => panic!("expected Blob cells, got {other:?}"),
    }
    let reading_cell = beta2
        .cells
        .iter()
        .find(|c| c.column == "reading")
        .expect("reading cell");
    assert!(reading_cell.changed);
}

#[test]
fn rowid_fallback_and_max_rows_truncation_cap() {
    let left = open_in_memory().expect("left");
    let right = open_in_memory().expect("right");

    // Table with NO explicit PRIMARY KEY -> falls back cleanly to SQLite rowid
    left.execute_batch("CREATE TABLE logs (level TEXT, msg TEXT);")
        .unwrap();
    right
        .execute_batch("CREATE TABLE logs (level TEXT, msg TEXT);")
        .unwrap();

    for i in 1..=30_i64 {
        left.execute(
            "INSERT INTO logs (level, msg) VALUES (?1, ?2)",
            params!["INFO", format!("event-{i}")],
        )
        .unwrap();
        let msg = if i == 5 {
            "event-5-tampered".to_string()
        } else {
            format!("event-{i}")
        };
        right
            .execute("INSERT INTO logs (level, msg) VALUES (?1, ?2)", params!["INFO", msg])
            .unwrap();
    }

    let opts = CompareOptions {
        max_rows_per_table: 10,
        include_unchanged_rows: false,
        ..CompareOptions::default()
    };
    let report = compare_connections("l.db", &left, "r.db", &right, &opts).expect("compare");
    let td = report.table_diff("logs").expect("logs diff");

    assert_eq!(td.key_strategy, KeyStrategy::RowId);
    assert_eq!(td.left_rows, 30);
    assert_eq!(td.right_rows, 30);
    assert!(td.truncated);
    assert!(report.data_summary.any_truncated);
    assert_eq!(td.modified_rows, 1);
    assert_eq!(td.unchanged_rows, 9);
    // Because include_unchanged_rows == false, only the 1 modified row is stored
    assert_eq!(td.rows.len(), 1);
    assert_eq!(td.rows[0].pk_key, "5");
}

#[test]
fn sql_migration_patch_is_injection_safe_and_transforms_left_db_to_match_right_db() {
    let left = open_in_memory().expect("left");
    let right = open_in_memory().expect("right");

    // Left DB includes:
    // - Table with composite PK, BLOBs, NULL vs "", floats, i64::MIN, SQL injection text
    // - Table that gets ALTER TABLE ADD COLUMN
    // - Table that gets a destructive schema change (column dropped + type changed -> table rebuild)
    // - Table that gets removed
    // - Table with no explicit PK (rowid alignment)
    // - Indexes, trigger, and view
    left.execute_batch(
        "PRAGMA user_version = 1;

         CREATE TABLE records (
             ns TEXT NOT NULL,
             rec_id INTEGER NOT NULL,
             note TEXT,
             score REAL,
             raw BLOB,
             PRIMARY KEY (ns, rec_id)
         );

         CREATE TABLE profiles (
             id INTEGER PRIMARY KEY,
             name TEXT NOT NULL
         );

         CREATE TABLE metrics (
             id INTEGER PRIMARY KEY,
             val INTEGER,
             obsolete TEXT
         );

         CREATE TABLE obsolete_tmp (
             k TEXT PRIMARY KEY
         );

         CREATE TABLE unkeyed_notes (
             body TEXT
         );

         CREATE INDEX idx_records_note ON records (note);
         CREATE INDEX idx_metrics_val ON metrics (val);
         CREATE VIEW v_profiles AS SELECT id, name FROM profiles;
         CREATE TRIGGER trg_profiles_ins AFTER INSERT ON profiles
         BEGIN
             INSERT INTO unkeyed_notes (body) VALUES ('trigger-fired-left');
         END;",
    )
    .expect("left schema");

    left.execute(
        "INSERT INTO records VALUES (?1, ?2, ?3, ?4, ?5)",
        params!["sec", 1, Option::<&str>::None, 1.5_f64, &[0x00u8, 0x01, 0xFE, 0xFF][..]],
    )
    .unwrap();
    left.execute(
        "INSERT INTO records VALUES (?1, ?2, ?3, ?4, ?5)",
        params!["sec", 2, "to-be-deleted", -0.25_f64, &[][..]],
    )
    .unwrap();
    left.execute("INSERT INTO profiles VALUES (1, 'Alice')", [])
        .unwrap();
    left.execute("INSERT INTO metrics VALUES (10, 42, 'drop-me')", [])
        .unwrap();
    left.execute("INSERT INTO obsolete_tmp VALUES ('old')", [])
        .unwrap();
    // Clear the side-effect inserted by trigger on left so we start clean
    left.execute("DELETE FROM unkeyed_notes", []).unwrap();
    left.execute("INSERT INTO unkeyed_notes (rowid, body) VALUES (1, 'keep')", [])
        .unwrap();
    left.execute("INSERT INTO unkeyed_notes (rowid, body) VALUES (2, 'edit-me')", [])
        .unwrap();

    // Right DB with hostile SQL-injection-style strings, multiline text, NUL char, i64::MIN,
    // ALTER TABLE ADD COLUMN, rebuilt table, new table, modified index/view/trigger
    let hostile_pk = "x'; DROP TABLE profiles; --";
    let hostile_note = "O'Brien's \"quoted\";\nDELETE FROM records;\r\n-- end";
    let binary_blob: Vec<u8> = (0u8..=255u8).collect();

    right
        .execute_batch(
            "PRAGMA user_version = 2;

             CREATE TABLE records (
                 ns TEXT NOT NULL,
                 rec_id INTEGER NOT NULL,
                 note TEXT,
                 score REAL,
                 raw BLOB,
                 PRIMARY KEY (ns, rec_id)
             );

             CREATE TABLE profiles (
                 id INTEGER PRIMARY KEY,
                 name TEXT NOT NULL,
                 role TEXT NOT NULL DEFAULT 'guest'
             );

             CREATE TABLE metrics (
                 id INTEGER PRIMARY KEY,
                 val TEXT NOT NULL
             );

             CREATE TABLE fresh_audit (
                 aid INTEGER PRIMARY KEY,
                 msg TEXT NOT NULL
             );

             CREATE TABLE unkeyed_notes (
                 body TEXT
             );

             CREATE INDEX idx_records_note ON records (note, score);
             CREATE INDEX idx_metrics_val ON metrics (val);
             CREATE INDEX idx_fresh_audit_msg ON fresh_audit (msg);
             CREATE VIEW v_profiles AS SELECT id, name, role FROM profiles;
             CREATE TRIGGER trg_profiles_ins AFTER INSERT ON profiles
             BEGIN
                 INSERT INTO fresh_audit (msg) VALUES (NEW.name);
             END;",
        )
        .expect("right schema");

    right
        .execute(
            "INSERT INTO records VALUES (?1, ?2, ?3, ?4, ?5)",
            params!["sec", 1, "", std::f64::consts::E, binary_blob.as_slice()],
        )
        .unwrap();
    right
        .execute(
            "INSERT INTO records VALUES (?1, ?2, ?3, ?4, ?5)",
            params![hostile_pk, i64::MIN, hostile_note, -1e-12_f64, &[0xDEu8, 0xAD, 0xBE, 0xEF][..]],
        )
        .unwrap();
    // Insert profile directly (trigger fires -> remove auto audit row and insert known audit row)
    right
        .execute("INSERT INTO profiles VALUES (1, 'Alice', 'admin')", [])
        .unwrap();
    right
        .execute("INSERT INTO profiles VALUES (2, 'Bob''s Admin', 'auditor')", [])
        .unwrap();
    right.execute("DELETE FROM fresh_audit", []).unwrap();
    right
        .execute(
            "INSERT INTO fresh_audit VALUES (100, 'verified migration')",
            [],
        )
        .unwrap();
    right
        .execute("INSERT INTO metrics VALUES (10, 'forty-two')", [])
        .unwrap();
    right
        .execute("INSERT INTO unkeyed_notes (rowid, body) VALUES (1, 'keep')", [])
        .unwrap();
    right
        .execute(
            "INSERT INTO unkeyed_notes (rowid, body) VALUES (2, 'edited-safely')",
            [],
        )
        .unwrap();
    right
        .execute(
            "INSERT INTO unkeyed_notes (rowid, body) VALUES (3, 'brand-new-rowid')",
            [],
        )
        .unwrap();

    let left_bytes = serialize_connection_bytes(&left).expect("left bytes");
    let right_bytes = serialize_connection_bytes(&right).expect("right bytes");

    let report = compare_sqlite_bytes(
        "left.db",
        &left_bytes,
        "right.db",
        &right_bytes,
        &CompareOptions::default(),
    )
    .expect("compare");

    let patch = export_sql_migration_patch(&report);

    // Structural patch assertions
    assert!(patch.contains("BEGIN TRANSACTION;"));
    assert!(patch.contains("COMMIT;"));
    assert!(patch.contains("DROP TABLE IF EXISTS \"obsolete_tmp\";"));
    assert!(patch.contains("ALTER TABLE \"profiles\" ADD COLUMN \"role\" TEXT NOT NULL DEFAULT 'guest';"));
    assert!(patch.contains("CREATE TABLE fresh_audit"));
    assert!(patch.contains("(-9223372036854775807 - 1)"));
    assert!(patch.contains("X'DEADBEEF'"));
    // Hostile PK must be single-quote escaped, never executed as bare DROP TABLE statement
    assert!(patch.contains("'x''; DROP TABLE profiles; --'"));
    assert!(
        !patch
            .lines()
            .any(|line| line.trim_start().starts_with("DROP TABLE profiles")),
        "hostile PK must never emit a standalone DROP TABLE profiles statement"
    );

    // Actually execute the generated SQL migration patch against a copy of Left DB!
    let patched_bytes = apply_patch_to_bytes(&left_bytes, &patch);

    // Confirm hostile PK value survived intact and profiles table was NOT dropped
    {
        let dir = tempdir().expect("temp dir");
        let check_path = dir.path().join("check.db");
        std::fs::write(&check_path, &patched_bytes).unwrap();
        let check_conn = open_readonly(&check_path).expect("open patched");
        let prof_count: i64 = check_conn
            .query_row("SELECT COUNT(*) FROM profiles", [], |r| r.get(0))
            .expect("profiles table must still exist");
        assert_eq!(prof_count, 2);
        let stored_note: String = check_conn
            .query_row(
                "SELECT note FROM records WHERE ns = ?1 AND rec_id = ?2",
                params![hostile_pk, i64::MIN],
                |r| r.get(0),
            )
            .expect("hostile PK row must exist with exact i64::MIN");
        assert_eq!(stored_note, hostile_note);
    }

    // Compare patched Left DB vs Right DB: MUST be 100% structurally & data-wise identical!
    let verify_report = compare_sqlite_bytes(
        "patched_left.db",
        &patched_bytes,
        "right.db",
        &right_bytes,
        &CompareOptions::default(),
    )
    .expect("verify compare");

    assert!(
        !verify_report.schema_diff.has_changes(),
        "schema diff remained after migration: {:#?}",
        verify_report.schema_diff
    );
    assert_eq!(verify_report.data_summary.total_added_rows, 0);
    assert_eq!(verify_report.data_summary.total_removed_rows, 0);
    assert_eq!(verify_report.data_summary.total_modified_rows, 0);
    assert!(
        verify_report.is_identical(),
        "patched Left DB did not match Right DB identically!\nTable diffs: {:#?}",
        verify_report.table_diffs
    );
    assert_eq!(verify_report.left.user_version, 2);
}

#[test]
fn demo_forensic_dbs_compare_migrate_and_export_all_formats() {
    let (left_bytes, right_bytes) = build_demo_sqlite_pair().expect("demo pair");
    let report = compare_demo_sqlite().expect("compare demo");

    assert!(!report.is_identical());
    assert_eq!(report.left.sha256.len(), 64);
    assert_eq!(report.left.blake3.len(), 64);
    assert_ne!(report.left.sha256, report.right.sha256);
    assert_eq!(report.left.user_version, 4);
    assert_eq!(report.right.user_version, 5);

    // Expected forensic schema changes
    assert_eq!(report.schema_diff.summary.tables_added, 1); // audit_log
    assert_eq!(report.schema_diff.summary.tables_modified, 1); // contacts (+trust_level)
    assert_eq!(report.schema_diff.summary.indexes_added, 1); // idx_audit_event_time
    assert_eq!(report.schema_diff.summary.views_modified, 1); // v_recent_chats
    assert_eq!(report.schema_diff.summary.triggers_added, 1); // trg_audit_contact_delete

    // Expected forensic row changes
    let chats = report.table_diff("chat_messages").expect("chat_messages");
    assert_eq!(chats.removed_rows, 2); // msgs 102, 104 deleted
    assert_eq!(chats.modified_rows, 1); // msg 103 edited
    assert_eq!(chats.added_rows, 1); // msg 106 added

    let contacts = report.table_diff("contacts").expect("contacts");
    assert_eq!(contacts.added_rows, 1); // Burner-09
    assert_eq!(contacts.modified_rows, 3); // new trust_level + changed phone/avatar

    let history = report.table_diff("browser_history").expect("browser_history");
    assert_eq!(history.removed_rows, 2); // cleared visits 2, 3
    assert_eq!(history.modified_rows, 1); // visit 1 count 4 -> 6
    assert_eq!(history.added_rows, 1); // visit 5

    let kv = report.table_diff("device_kv").expect("device_kv");
    assert_eq!(kv.pk_columns, vec!["namespace", "key"]);
    assert_eq!(kv.added_rows, 1);
    assert_eq!(kv.modified_rows, 2);

    let audit = report.table_diff("audit_log").expect("audit_log");
    assert_eq!(audit.status, SchemaObjectStatus::Added);
    assert_eq!(audit.added_rows, 3);

    // Prove the demo migration patch transforms Left demo DB into an exact match with Right demo DB!
    let patch = export_sql_migration_patch(&report);
    let patched_bytes = apply_patch_to_bytes(&left_bytes, &patch);
    let verify = compare_sqlite_bytes(
        "demo_patched.db",
        &patched_bytes,
        "demo_right.db",
        &right_bytes,
        &CompareOptions::default(),
    )
    .expect("verify demo patch");
    assert!(verify.is_identical(), "demo migration patch must achieve exact parity");

    // HTML export across all 4 themes & both locales
    for theme in ThemeId::ALL {
        for locale in Locale::ALL {
            let html = export_sqlite_html(&report, theme, locale);
            assert!(html.starts_with("<!DOCTYPE html>"));
            assert!(html.contains(&report.left.sha256));
            assert!(html.contains(&report.right.sha256));
            assert!(html.contains(&report.left.blake3));
            assert!(html.contains(&report.right.blake3));
            assert!(html.contains("chat_messages"));
            assert!(html.contains("audit_log"));
            assert!(html.contains("BEGIN TRANSACTION;"));
            assert!(html.contains(&theme.palette().window_bg.to_css()));
        }
    }

    // Markdown export
    let md = export_sqlite_markdown(&report);
    assert!(md.contains("# SQLite Forensic Compare:"));
    assert!(md.contains(&report.left.sha256));
    assert!(md.contains(&report.right.blake3));
    assert!(md.contains("```sql"));
    assert!(md.contains("audit_log"));

    // JSON round-trip export
    let json = export_sqlite_json(&report).expect("json export");
    let decoded: SqliteCompareReport = serde_json::from_str(&json).expect("json decode");
    assert_eq!(decoded.left.sha256, report.left.sha256);
    assert_eq!(decoded.right.sha256, report.right.sha256);
    assert_eq!(decoded.schema_diff, report.schema_diff);
    assert_eq!(decoded.data_summary, report.data_summary);
}

#[test]
fn html_export_escapes_xss_in_labels_tables_and_cells() {
    let left = open_in_memory().expect("left");
    let right = open_in_memory().expect("right");

    left.execute_batch("CREATE TABLE \"<img src=x onerror=alert(1)>\" (id INTEGER PRIMARY KEY, v TEXT);")
        .unwrap();
    right
        .execute_batch("CREATE TABLE \"<img src=x onerror=alert(1)>\" (id INTEGER PRIMARY KEY, v TEXT);")
        .unwrap();
    right
        .execute(
            "INSERT INTO \"<img src=x onerror=alert(1)>\" VALUES (1, '<script>alert(\"xss\")</script>')",
            [],
        )
        .unwrap();

    let report = compare_connections(
        "<script>left</script>.db",
        &left,
        "right\"&'.db",
        &right,
        &CompareOptions::default(),
    )
    .expect("compare");

    let html = export_sqlite_html(&report, ThemeId::PrecisionDark, Locale::EnUs);
    assert!(!html.contains("<script>alert("));
    assert!(!html.contains("<script>left</script>"));
    assert!(!html.contains("<img src=x onerror=alert(1)>"));
    assert!(html.contains("&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;"));
    assert!(html.contains("&lt;img src=x onerror=alert(1)&gt;"));
}

#[test]
fn readonly_file_open_prevents_mutation_and_rejects_corrupt_files() {
    let dir = tempdir().expect("temp dir");
    let good_left = dir.path().join("good_left.sqlite");
    let good_right = dir.path().join("good_right.sqlite");
    let corrupt_file = dir.path().join("corrupt.db");

    let (left_bytes, right_bytes) = build_demo_sqlite_pair().expect("demo pair");
    std::fs::write(&good_left, &left_bytes).unwrap();
    std::fs::write(&good_right, &right_bytes).unwrap();
    std::fs::write(&corrupt_file, b"NOT A SQLITE DATABASE AT ALL 1234567890").unwrap();

    // Open read-only and verify writes are strictly rejected
    let ro = open_readonly(&good_left).expect("open read-only");
    assert!(
        ro.execute("CREATE TABLE should_fail (x INT)", []).is_err(),
        "read-only forensic handle must reject writes"
    );

    // Real file-to-file comparison works and captures paths + digests
    let file_report =
        compare_sqlite_files(&good_left, &good_right, &CompareOptions::default())
            .expect("compare files");
    assert_eq!(file_report.left.label, "good_left.sqlite");
    assert_eq!(file_report.right.label, "good_right.sqlite");
    assert!(file_report.left.path.is_some());
    assert_eq!(file_report.left.file_size, left_bytes.len() as u64);

    // Corrupt file fails cleanly with InvalidDatabase
    let err = open_readonly(&corrupt_file).expect_err("corrupt db must fail");
    assert!(
        matches!(err, SqliteError::InvalidDatabase(_)),
        "expected InvalidDatabase, got {err:?}"
    );
}

#[test]
fn hostile_identifiers_unicode_nul_without_rowid_and_rowhash_roundtrip() {
    let left = open_in_memory().expect("left");
    let right = open_in_memory().expect("right");

    // 1. Table & column names containing spaces, double quotes, semicolons, SQL keywords
    // 2. WITHOUT ROWID table with composite PK
    // 3. Table shadowing all three rowid aliases (rowid, _rowid_, oid) -> RowHash fallback
    let ddl = r#"
        CREATE TABLE "order ""quoted""; -- tbl" (
            "select" INTEGER PRIMARY KEY,
            "from ""col""" TEXT
        );
        CREATE TABLE kv_norowid (
            k1 TEXT NOT NULL,
            k2 INTEGER NOT NULL,
            val TEXT,
            PRIMARY KEY (k1, k2)
        ) WITHOUT ROWID;
        CREATE TABLE shadowed_rowid (
            rowid TEXT,
            _rowid_ TEXT,
            oid TEXT
        );
    "#;
    left.execute_batch(ddl).expect("left ddl");
    right.execute_batch(ddl).expect("right ddl");

    left.execute(
        r#"INSERT INTO "order ""quoted""; -- tbl" VALUES (1, 'old')"#,
        [],
    )
    .unwrap();
    left.execute("INSERT INTO kv_norowid VALUES ('a', 1, 'v1')", [])
        .unwrap();
    left.execute("INSERT INTO kv_norowid VALUES ('a', 2, 'remove-me')", [])
        .unwrap();
    left.execute(
        "INSERT INTO shadowed_rowid VALUES ('r1', 'r2', 'r3')",
        [],
    )
    .unwrap();
    // Duplicate row to verify occurrence-disambiguated RowHash
    left.execute(
        "INSERT INTO shadowed_rowid VALUES ('r1', 'r2', 'r3')",
        [],
    )
    .unwrap();

    // Right DB: text containing NUL, CR, LF, quotes, and CJK UTF-8
    let tricky_text = "中文测试\0null-safe\r\nline2 'single' \"double\"";
    right
        .execute(
            r#"INSERT INTO "order ""quoted""; -- tbl" VALUES (1, ?1)"#,
            params![tricky_text],
        )
        .unwrap();
    right
        .execute("INSERT INTO kv_norowid VALUES ('a', 1, 'v1-updated')", [])
        .unwrap();
    right
        .execute("INSERT INTO kv_norowid VALUES ('b', 9, 'added')", [])
        .unwrap();
    right
        .execute(
            "INSERT INTO shadowed_rowid VALUES ('r1', 'r2', 'r3')",
            [],
        )
        .unwrap();
    right
        .execute(
            "INSERT INTO shadowed_rowid VALUES ('x1', 'x2', 'x3')",
            [],
        )
        .unwrap();

    let left_bytes = serialize_connection_bytes(&left).unwrap();
    let right_bytes = serialize_connection_bytes(&right).unwrap();
    let report = compare_sqlite_bytes(
        "left.db",
        &left_bytes,
        "right.db",
        &right_bytes,
        &CompareOptions::default(),
    )
    .expect("compare");

    let shadowed = report.table_diff("shadowed_rowid").expect("shadowed_rowid");
    assert_eq!(shadowed.key_strategy, KeyStrategy::RowHash);
    assert_eq!(shadowed.unchanged_rows, 1);
    assert_eq!(shadowed.removed_rows, 1);
    assert_eq!(shadowed.added_rows, 1);

    let kv = report.table_diff("kv_norowid").expect("kv_norowid");
    assert_eq!(kv.key_strategy, KeyStrategy::PrimaryKey);
    assert_eq!(kv.added_rows, 1);
    assert_eq!(kv.removed_rows, 1);
    assert_eq!(kv.modified_rows, 1);

    let patch = export_sql_migration_patch(&report);
    assert!(patch.contains("char(0)"));
    let patched_bytes = apply_patch_to_bytes(&left_bytes, &patch);
    let verify = compare_sqlite_bytes(
        "patched.db",
        &patched_bytes,
        "right.db",
        &right_bytes,
        &CompareOptions::default(),
    )
    .expect("verify");
    assert!(verify.is_identical(), "tricky edge-case migration must match identically");
}

#[test]
fn identical_empty_dbs_and_oversized_blob_warning_handled_gracefully() {
    // 1. Empty 0-byte SQLite DBs compare cleanly as identical
    let empty_report = compare_sqlite_bytes(
        "empty_l.db",
        &[],
        "empty_r.db",
        &[],
        &CompareOptions::default(),
    )
    .expect("empty compare");
    assert!(empty_report.is_identical());
    let noop_patch = export_sql_migration_patch(&empty_report);
    assert!(noop_patch.contains("No changes required"));
    assert!(noop_patch.contains("BEGIN TRANSACTION;"));
    assert!(noop_patch.contains("COMMIT;"));

    // 2. Oversized BLOB beyond max_inline_blob_bytes is hashed cleanly & emits patch warning
    let left = open_in_memory().unwrap();
    let right = open_in_memory().unwrap();
    left.execute_batch("CREATE TABLE media (id INTEGER PRIMARY KEY, data BLOB);")
        .unwrap();
    right
        .execute_batch("CREATE TABLE media (id INTEGER PRIMARY KEY, data BLOB);")
        .unwrap();
    left.execute("INSERT INTO media VALUES (1, ?1)", params![vec![1u8; 64]])
        .unwrap();
    right
        .execute("INSERT INTO media VALUES (1, ?1)", params![vec![2u8; 64]])
        .unwrap();

    let opts = CompareOptions {
        max_inline_blob_bytes: 16,
        blob_preview_bytes: 8,
        ..CompareOptions::default()
    };
    let report = compare_connections("l.db", &left, "r.db", &right, &opts).expect("compare");
    assert!(report.blob_store.is_empty());
    let media = report.table_diff("media").expect("media");
    assert_eq!(media.modified_rows, 1);

    let patch = export_sql_migration_patch(&report);
    assert!(patch.contains("WARNING: BLOB"));
}

#[test]
fn streaming_merge_caps_retained_unchanged_rows_and_skips_unchanged_blobs() {
    let dir = tempfile::tempdir().expect("tempdir");
    let left_path = dir.path().join("big_left.db");
    let right_path = dir.path().join("big_right.db");

    let build_db = |path: &std::path::Path, modify: bool| {
        let conn = rusqlite::Connection::open(path).expect("open db");
        conn.execute_batch(
            "CREATE TABLE attachments (id INTEGER PRIMARY KEY, label TEXT, payload BLOB);",
        )
        .unwrap();
        let tx = conn.unchecked_transaction().unwrap();
        {
            let mut stmt = tx
                .prepare("INSERT INTO attachments (id, label, payload) VALUES (?1, ?2, ?3)")
                .unwrap();
            for i in 1..=2_500i64 {
                let mut blob = vec![(i & 0xFF) as u8; 32];
                blob[0..8].copy_from_slice(&i.to_le_bytes());
                let label = if modify && i == 1_234 {
                    blob[8] ^= 0xFF;
                    "modified_item".to_string()
                } else {
                    format!("item_{i}")
                };
                stmt.execute(params![i, label, blob]).unwrap();
            }
            if modify {
                stmt.execute(params![2_501i64, "added_item", vec![0xDEu8, 0xAD, 0xBE, 0xEF]])
                    .unwrap();
            }
        }
        tx.commit().unwrap();
    };

    build_db(&left_path, false);
    build_db(&right_path, true);

    let report =
        compare_sqlite_files(&left_path, &right_path, &CompareOptions::default()).expect("compare");
    let td = report.table_diff("attachments").expect("attachments diff");

    // Exact unchanged count preserved, while retained unchanged rows in `td.rows` are bounded at 2,000.
    assert_eq!(td.unchanged_rows, 2_499);
    assert_eq!(td.modified_rows, 1);
    assert_eq!(td.added_rows, 1);
    assert_eq!(td.removed_rows, 0);
    let retained_unchanged = td
        .rows
        .iter()
        .filter(|r| r.status == RowDiffStatus::Unchanged)
        .count();
    assert_eq!(retained_unchanged, CompareOptions::default().max_retained_unchanged_rows);
    assert_eq!(td.rows.len(), 2_000 + 1 + 1);

    // `blob_store` must contain ONLY the Added + Modified BLOBs (NOT all 2,499 unchanged BLOBs!).
    assert_eq!(report.blob_store.len(), 2);

    // Generated SQL migration patch must still transform a copy of Left into an exact match with Right!
    let patch = export_sql_migration_patch(&report);
    let migrated_path = dir.path().join("migrated.db");
    std::fs::copy(&left_path, &migrated_path).unwrap();
    {
        let conn = rusqlite::Connection::open(&migrated_path).unwrap();
        conn.execute_batch(&patch).expect("apply migration patch");
    }
    let verify = compare_sqlite_files(&migrated_path, &right_path, &CompareOptions::default())
        .expect("verify");
    assert!(verify.is_identical());
}
