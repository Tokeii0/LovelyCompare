//! Built-in realistic mobile forensics SQLite demo pair builder.
//!
//! Produces two authentic SQLite 3 database images (`device_backup_0800.db` vs
//! `device_seized_1430.db`) simulating a mobile forensic timeline:
//! - `contacts`: added `trust_level` column (`ALTER TABLE ADD COLUMN`), modified phone number &
//!   avatar thumbnail BLOB, and a newly added burner contact.
//! - `chat_messages`: deleted incriminating messages, edited bodies/timestamps, binary BLOB
//!   attachments, and newly inserted decoy messages.
//! - `browser_history`: cleared sensitive visits, incremented visit counts, and new history entries.
//! - `device_kv`: composite primary key `(namespace, key)` showing modified & added device flags.
//! - `audit_log` + `idx_audit_event_time`: newly added table & index in the seized database.
//! - `v_recent_chats` (modified view) & `trg_audit_contact_delete` (added trigger).

use rusqlite::params;

use crate::SqliteResult;
use crate::data_diff::{
    CompareOptions, SqliteCompareReport, compare_sqlite_bytes, serialize_connection_bytes,
};
use crate::schema::open_in_memory;

/// Synthetic PNG-signature avatar thumbnail bytes (Left backup).
const AVATAR_LEFT_PNG: &[u8] = &[
    0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52,
    0x01, 0x02, 0x03, 0x04, 0xDE, 0xAD, 0xBE, 0xEF,
];

/// Synthetic modified PNG-signature avatar thumbnail bytes (Right seized device).
const AVATAR_RIGHT_PNG: &[u8] = &[
    0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52,
    0x01, 0x02, 0x03, 0x04, 0xCA, 0xFE, 0xBA, 0xBE, 0x99, 0x88,
];

/// Synthetic encrypted voice-note attachment payload.
const VOICE_NOTE_BLOB: &[u8] = &[
    0x4F, 0x67, 0x67, 0x53, 0x00, 0x02, 0x00, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
    0xAA, 0xBB, 0xCC, 0xDD,
];

type DemoChatRow<'a> = (i64, i64, i64, Option<&'a str>, &'a str, i64, Option<&'a [u8]>);

/// Build two authentic SQLite 3 database byte images `(left_db_bytes, right_db_bytes)` simulating
/// a mobile device forensic acquisition before and after evidence tampering.
pub fn build_demo_sqlite_pair() -> SqliteResult<(Vec<u8>, Vec<u8>)> {
    let left_conn = open_in_memory()?;
    let right_conn = open_in_memory()?;

    // Populate Left DB: Morning Cloud Backup (08:00 UTC)
    left_conn.execute_batch(
        "PRAGMA user_version = 4;

         CREATE TABLE contacts (
             contact_id INTEGER PRIMARY KEY,
             display_name TEXT NOT NULL,
             phone TEXT,
             email TEXT,
             avatar_thumb BLOB
         );

         CREATE TABLE chat_messages (
             msg_id INTEGER PRIMARY KEY,
             thread_id INTEGER NOT NULL,
             sender_id INTEGER NOT NULL REFERENCES contacts(contact_id),
             body TEXT,
             sent_at TEXT NOT NULL,
             is_deleted INTEGER NOT NULL DEFAULT 0,
             attachment BLOB
         );

         CREATE TABLE browser_history (
             visit_id INTEGER PRIMARY KEY,
             url TEXT NOT NULL,
             title TEXT,
             visited_at TEXT NOT NULL,
             visit_count INTEGER NOT NULL DEFAULT 1
         );

         CREATE TABLE device_kv (
             namespace TEXT NOT NULL,
             key TEXT NOT NULL,
             value TEXT,
             PRIMARY KEY (namespace, key)
         );

         CREATE INDEX idx_chat_thread_time ON chat_messages (thread_id, sent_at);
         CREATE INDEX idx_browser_url ON browser_history (url);

         CREATE VIEW v_recent_chats AS
         SELECT m.msg_id, c.display_name, m.body, m.sent_at
         FROM chat_messages m
         JOIN contacts c ON c.contact_id = m.sender_id
         WHERE m.is_deleted = 0;",
    )?;

    // Left contacts
    left_conn.execute(
        "INSERT INTO contacts (contact_id, display_name, phone, email, avatar_thumb) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![1, "Alice Chen", "+1-415-555-0101", "alice@acme-sec.example", AVATAR_LEFT_PNG],
    )?;
    left_conn.execute(
        "INSERT INTO contacts (contact_id, display_name, phone, email, avatar_thumb) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![2, "Marcus Vance", "+1-415-555-0142", "mvance@proxy-mail.example", Option::<&[u8]>::None],
    )?;
    left_conn.execute(
        "INSERT INTO contacts (contact_id, display_name, phone, email, avatar_thumb) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![3, "Elena Rostova", "+44-20-7946-0911", "elena@ops.example", Option::<&[u8]>::None],
    )?;

    // Left chat_messages
    let left_msgs: &[DemoChatRow<'_>] = &[
        (101, 10, 1, Some("Quarterly audit export is ready on staging."), "2026-04-12T07:15:00Z", 0, None),
        (102, 10, 2, Some("Send the unencrypted payroll dump to dropsite #4."), "2026-04-12T07:22:18Z", 0, Some(VOICE_NOTE_BLOB)),
        (103, 10, 1, Some("Uploading archive now, wipe logs right after."), "2026-04-12T07:28:44Z", 0, None),
        (104, 10, 2, Some("Confirmed receipt. Burn SIM before noon."), "2026-04-12T07:35:09Z", 0, None),
        (105, 20, 3, Some("Lunch at 12:30 near the pier?"), "2026-04-12T07:50:00Z", 0, None),
    ];
    for &(id, thread, sender, body, ts, deleted, att) in left_msgs {
        left_conn.execute(
            "INSERT INTO chat_messages (msg_id, thread_id, sender_id, body, sent_at, is_deleted, attachment)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![id, thread, sender, body, ts, deleted, att],
        )?;
    }

    // Left browser_history
    let left_history: &[(i64, &str, &str, &str, i64)] = &[
        (1, "https://docs.rs/rusqlite", "rusqlite - Rust", "2026-04-12T06:40:00Z", 4),
        (2, "https://drop4.onion.invalid/upload", "Anon Drop Upload", "2026-04-12T07:25:12Z", 2),
        (3, "https://wipe-tool.example/secure-erase", "Mobile History Wiper", "2026-04-12T07:41:30Z", 1),
        (4, "https://weather.example/san-francisco", "SF Forecast", "2026-04-12T07:55:00Z", 1),
    ];
    for &(id, url, title, ts, cnt) in left_history {
        left_conn.execute(
            "INSERT INTO browser_history (visit_id, url, title, visited_at, visit_count)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![id, url, title, ts, cnt],
        )?;
    }

    // Left device_kv (composite PK)
    let left_kv: &[(&str, &str, &str)] = &[
        ("security", "disk_encryption", "enabled"),
        ("security", "last_wipe_attempt", "none"),
        ("sync", "cloud_backup_state", "ok"),
    ];
    for &(ns, k, v) in left_kv {
        left_conn.execute(
            "INSERT INTO device_kv (namespace, key, value) VALUES (?1, ?2, ?3)",
            params![ns, k, v],
        )?;
    }

    // Populate Right DB: Seized Device Image (14:30 UTC — post-tampering!)
    right_conn.execute_batch(
        "PRAGMA user_version = 5;

         CREATE TABLE contacts (
             contact_id INTEGER PRIMARY KEY,
             display_name TEXT NOT NULL,
             phone TEXT,
             email TEXT,
             avatar_thumb BLOB,
             trust_level TEXT NOT NULL DEFAULT 'unknown'
         );

         CREATE TABLE chat_messages (
             msg_id INTEGER PRIMARY KEY,
             thread_id INTEGER NOT NULL,
             sender_id INTEGER NOT NULL REFERENCES contacts(contact_id),
             body TEXT,
             sent_at TEXT NOT NULL,
             is_deleted INTEGER NOT NULL DEFAULT 0,
             attachment BLOB
         );

         CREATE TABLE browser_history (
             visit_id INTEGER PRIMARY KEY,
             url TEXT NOT NULL,
             title TEXT,
             visited_at TEXT NOT NULL,
             visit_count INTEGER NOT NULL DEFAULT 1
         );

         CREATE TABLE device_kv (
             namespace TEXT NOT NULL,
             key TEXT NOT NULL,
             value TEXT,
             PRIMARY KEY (namespace, key)
         );

         CREATE TABLE audit_log (
             log_id INTEGER PRIMARY KEY,
             event_type TEXT NOT NULL,
             actor TEXT NOT NULL,
             detail TEXT,
             created_at TEXT NOT NULL
         );

         CREATE INDEX idx_chat_thread_time ON chat_messages (thread_id, sent_at);
         CREATE INDEX idx_browser_url ON browser_history (url);
         CREATE INDEX idx_audit_event_time ON audit_log (event_type, created_at);

         CREATE VIEW v_recent_chats AS
         SELECT m.msg_id, c.display_name, c.trust_level, m.body, m.sent_at
         FROM chat_messages m
         JOIN contacts c ON c.contact_id = m.sender_id
         WHERE m.is_deleted = 0;

         CREATE TRIGGER trg_audit_contact_delete
         AFTER DELETE ON contacts
         BEGIN
             INSERT INTO audit_log (event_type, actor, detail, created_at)
             VALUES ('contact_deleted', 'system', OLD.display_name, '2026-04-12T14:30:00Z');
         END;",
    )?;

    // Right contacts: phone & avatar changed for Marcus/Alice, new burner contact #4 added
    right_conn.execute(
        "INSERT INTO contacts (contact_id, display_name, phone, email, avatar_thumb, trust_level) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![1, "Alice Chen", "+1-415-555-0101", "alice@acme-sec.example", AVATAR_RIGHT_PNG, "verified"],
    )?;
    right_conn.execute(
        "INSERT INTO contacts (contact_id, display_name, phone, email, avatar_thumb, trust_level) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![2, "Marcus Vance", "+1-917-555-0199", "mvance@proxy-mail.example", Option::<&[u8]>::None, "flagged"],
    )?;
    right_conn.execute(
        "INSERT INTO contacts (contact_id, display_name, phone, email, avatar_thumb, trust_level) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![3, "Elena Rostova", "+44-20-7946-0911", "elena@ops.example", Option::<&[u8]>::None, "verified"],
    )?;
    right_conn.execute(
        "INSERT INTO contacts (contact_id, display_name, phone, email, avatar_thumb, trust_level) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![4, "Burner-09", "+1-646-555-0188", Option::<&str>::None, Option::<&[u8]>::None, "suspect"],
    )?;

    // Right chat_messages: msg 102 & 104 deleted, msg 103 edited & timestamp backdated, msg 106 added
    let right_msgs: &[DemoChatRow<'_>] = &[
        (101, 10, 1, Some("Quarterly audit export is ready on staging."), "2026-04-12T07:15:00Z", 0, None),
        (103, 10, 1, Some("Archived routine status memo."), "2026-04-12T07:29:00Z", 1, None),
        (105, 20, 3, Some("Lunch at 12:30 near the pier?"), "2026-04-12T07:50:00Z", 0, None),
        (106, 10, 4, Some("Switch to encrypted channel 7 immediately."), "2026-04-12T13:48:22Z", 0, None),
    ];
    for &(id, thread, sender, body, ts, deleted, att) in right_msgs {
        right_conn.execute(
            "INSERT INTO chat_messages (msg_id, thread_id, sender_id, body, sent_at, is_deleted, attachment)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![id, thread, sender, body, ts, deleted, att],
        )?;
    }

    // Right browser_history: visits 2 & 3 cleared, visit 1 count incremented, visit 5 added
    let right_history: &[(i64, &str, &str, &str, i64)] = &[
        (1, "https://docs.rs/rusqlite", "rusqlite - Rust", "2026-04-12T06:40:00Z", 6),
        (4, "https://weather.example/san-francisco", "SF Forecast", "2026-04-12T07:55:00Z", 1),
        (5, "https://maps.example/airport-terminal-2", "Airport Terminal 2", "2026-04-12T13:55:10Z", 1),
    ];
    for &(id, url, title, ts, cnt) in right_history {
        right_conn.execute(
            "INSERT INTO browser_history (visit_id, url, title, visited_at, visit_count)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![id, url, title, ts, cnt],
        )?;
    }

    // Right device_kv: modified last_wipe_attempt, added sim_swap_detected
    let right_kv: &[(&str, &str, &str)] = &[
        ("security", "disk_encryption", "enabled"),
        ("security", "last_wipe_attempt", "2026-04-12T14:02:11Z"),
        ("security", "sim_swap_detected", "true"),
        ("sync", "cloud_backup_state", "paused"),
    ];
    for &(ns, k, v) in right_kv {
        right_conn.execute(
            "INSERT INTO device_kv (namespace, key, value) VALUES (?1, ?2, ?3)",
            params![ns, k, v],
        )?;
    }

    // Right audit_log (brand new table)
    let audit_rows: &[(i64, &str, &str, &str, &str)] = &[
        (1, "history_clear", "user", "Cleared 2 browser_history rows", "2026-04-12T13:50:00Z"),
        (2, "message_delete", "user", "Deleted msg_id 102, 104 from thread 10", "2026-04-12T13:51:15Z"),
        (3, "contact_edit", "user", "Updated phone for Marcus Vance", "2026-04-12T13:54:02Z"),
    ];
    for &(id, ev, actor, detail, ts) in audit_rows {
        right_conn.execute(
            "INSERT INTO audit_log (log_id, event_type, actor, detail, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![id, ev, actor, detail, ts],
        )?;
    }

    let left_bytes = serialize_connection_bytes(&left_conn)?;
    let right_bytes = serialize_connection_bytes(&right_conn)?;
    Ok((left_bytes, right_bytes))
}

/// Build and immediately compare the built-in mobile forensic SQLite demo pair, ready for
/// `SqliteView` or CLI demos.
pub fn compare_demo_sqlite() -> SqliteResult<SqliteCompareReport> {
    let (left_bytes, right_bytes) = build_demo_sqlite_pair()?;
    compare_sqlite_bytes(
        "device_backup_0800.db",
        &left_bytes,
        "device_seized_1430.db",
        &right_bytes,
        &CompareOptions::default(),
    )
}
