//! Pure-Rust SQL Dump (`.sql`) parser extracting `CREATE TABLE` schemas and multi-row
//! `INSERT INTO ... VALUES (...), (...);` statements into a multi-sheet [`TableWorkbook`]
//! (one sheet per SQL table) for table-by-table primary-key comparison in `TableView`.

use std::borrow::Cow;
use std::collections::HashMap;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::{DataError, DataResult};
use crate::table::{TableFormat, TableSheet, TableWorkbook};

/// Default upper bound on loaded SQL dump rows across all tables to prevent OOM on huge dumps.
pub const DEFAULT_SQL_MAX_ROWS: usize = 100_000;

/// Configuration for bounded SQL dump loading.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SqlLoadOptions {
    /// Maximum total number of data rows to load across all tables (`0` disables the cap).
    pub max_rows: usize,
}

impl Default for SqlLoadOptions {
    fn default() -> Self {
        Self {
            max_rows: DEFAULT_SQL_MAX_ROWS,
        }
    }
}

/// Returns `true` if `path_or_ext` represents a SQL dump file (`.sql`).
pub fn is_sql_extension(path_or_ext: &str) -> bool {
    let ext = Path::new(path_or_ext)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or(path_or_ext)
        .trim_start_matches('.')
        .to_ascii_lowercase();
    ext == "sql"
}

/// Column schema metadata extracted from a `CREATE TABLE` statement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SqlColumnDef {
    pub name: String,
    pub data_type: String,
    pub not_null: bool,
}

/// Parsed schema definition for a single SQL table encountered in a dump.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SqlTableSchema {
    pub table_name: String,
    pub columns: Vec<SqlColumnDef>,
    pub primary_keys: Vec<String>,
}

/// Complete result of parsing a `.sql` dump file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SqlDumpParseResult {
    pub workbook: TableWorkbook,
    pub schemas: Vec<SqlTableSchema>,
    pub statements_parsed: usize,
}

/// Load a `.sql` dump file from disk into a multi-sheet [`TableWorkbook`] using default options.
pub fn load_sql_dump_file(path: impl AsRef<Path>) -> DataResult<TableWorkbook> {
    load_sql_dump_file_with_options(path, &SqlLoadOptions::default())
}

/// Load a `.sql` dump file from disk with custom [`SqlLoadOptions`].
pub fn load_sql_dump_file_with_options(
    path: impl AsRef<Path>,
    options: &SqlLoadOptions,
) -> DataResult<TableWorkbook> {
    let path = path.as_ref();
    let bytes = std::fs::read(path).map_err(|e| DataError::io_path(path, e))?;
    let mut wb = load_sql_dump_bytes_with_options(&bytes, options)?;
    wb.source_path = Some(path.to_path_buf());
    Ok(wb)
}

/// Parse `.sql` dump bytes into a multi-sheet [`TableWorkbook`] using default options.
pub fn load_sql_dump_bytes(bytes: &[u8]) -> DataResult<TableWorkbook> {
    load_sql_dump_bytes_with_options(bytes, &SqlLoadOptions::default())
}

/// Parse `.sql` dump bytes with custom [`SqlLoadOptions`].
pub fn load_sql_dump_bytes_with_options(
    bytes: &[u8],
    options: &SqlLoadOptions,
) -> DataResult<TableWorkbook> {
    let bytes = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    let content = String::from_utf8_lossy(bytes);
    Ok(parse_sql_dump_with_options(&content, options)?.workbook)
}

/// Parse a `.sql` dump string into a multi-sheet [`TableWorkbook`] using default options.
pub fn load_sql_dump_str(content: &str) -> DataResult<TableWorkbook> {
    load_sql_dump_str_with_options(content, &SqlLoadOptions::default())
}

/// Parse a `.sql` dump string with custom [`SqlLoadOptions`].
pub fn load_sql_dump_str_with_options(
    content: &str,
    options: &SqlLoadOptions,
) -> DataResult<TableWorkbook> {
    Ok(parse_sql_dump_with_options(content, options)?.workbook)
}

/// Parse a `.sql` dump string into both a multi-sheet [`TableWorkbook`] and structured
/// [`SqlTableSchema`] metadata using default [`SqlLoadOptions`].
pub fn parse_sql_dump(content: &str) -> DataResult<SqlDumpParseResult> {
    parse_sql_dump_with_options(content, &SqlLoadOptions::default())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SqlStmtKind {
    CreateTable,
    Insert,
    Other,
}

fn classify_sql_statement(stmt: &str) -> SqlStmtKind {
    let mut words = stmt.split_whitespace();
    let Some(w0) = words.next() else {
        return SqlStmtKind::Other;
    };
    if w0.eq_ignore_ascii_case("CREATE") {
        if let Some(w1) = words.next() {
            if w1.eq_ignore_ascii_case("TABLE") {
                return SqlStmtKind::CreateTable;
            }
            if (w1.eq_ignore_ascii_case("TEMPORARY") || w1.eq_ignore_ascii_case("TEMP"))
                && words.next().is_some_and(|w2| w2.eq_ignore_ascii_case("TABLE"))
            {
                return SqlStmtKind::CreateTable;
            }
        }
        return SqlStmtKind::Other;
    }
    if w0.eq_ignore_ascii_case("INSERT") {
        return SqlStmtKind::Insert;
    }
    if w0.eq_ignore_ascii_case("REPLACE")
        && words.next().is_some_and(|w1| w1.eq_ignore_ascii_case("INTO"))
    {
        return SqlStmtKind::Insert;
    }
    SqlStmtKind::Other
}

/// Parse a `.sql` dump string with custom [`SqlLoadOptions`] into both a multi-sheet
/// [`TableWorkbook`] and structured [`SqlTableSchema`] metadata.
pub fn parse_sql_dump_with_options(
    content: &str,
    options: &SqlLoadOptions,
) -> DataResult<SqlDumpParseResult> {
    let content = content.strip_prefix('\u{feff}').unwrap_or(content);

    let mut table_index: HashMap<String, usize> = HashMap::new();
    let mut sheets: Vec<TableSheet> = Vec::new();
    let mut header_maps: Vec<HashMap<String, usize>> = Vec::new();
    let mut schemas: Vec<SqlTableSchema> = Vec::new();
    let mut statements_parsed = 0usize;
    let mut total_rows_loaded = 0usize;

    for raw_stmt in SqlStatementIter::new(content) {
        let stmt = raw_stmt.trim();
        if stmt.is_empty() {
            continue;
        }
        statements_parsed += 1;

        match classify_sql_statement(stmt) {
            SqlStmtKind::CreateTable => {
                if let Some(schema) = parse_create_table(stmt)? {
                    let key = schema.table_name.to_ascii_lowercase();
                    let headers: Vec<String> = schema.columns.iter().map(|c| c.name.clone()).collect();
                    if let Some(&idx) = table_index.get(&key) {
                        if sheets[idx].headers.is_empty() {
                            header_maps[idx] = build_header_map(&headers);
                            sheets[idx].headers = headers;
                        }
                        schemas[idx] = schema;
                    } else {
                        let idx = sheets.len();
                        let hmap = build_header_map(&headers);
                        table_index.insert(key, idx);
                        sheets.push(TableSheet::new(schema.table_name.clone(), headers, Vec::new()));
                        header_maps.push(hmap);
                        schemas.push(schema);
                    }
                }
            }
            SqlStmtKind::Insert => {
                let row_limit = if options.max_rows > 0 {
                    let remaining = options.max_rows.saturating_sub(total_rows_loaded);
                    if remaining == 0 {
                        continue;
                    }
                    Some(remaining)
                } else {
                    None
                };

                if let Some(parsed_insert) = parse_insert_statement(stmt, row_limit)? {
                    let key = parsed_insert.table_name.to_ascii_lowercase();
                    let idx = if let Some(&existing) = table_index.get(&key) {
                        existing
                    } else {
                        let idx = sheets.len();
                        let inferred_headers = if let Some(cols) = &parsed_insert.columns {
                            cols.clone()
                        } else {
                            let max_cols = parsed_insert
                                .rows
                                .iter()
                                .map(Vec::len)
                                .max()
                                .unwrap_or(0);
                            (0..max_cols).map(|i| format!("col_{}", i + 1)).collect()
                        };
                        let col_defs = inferred_headers
                            .iter()
                            .map(|name| SqlColumnDef {
                                name: name.clone(),
                                data_type: "UNKNOWN".to_string(),
                                not_null: false,
                            })
                            .collect();
                        let hmap = build_header_map(&inferred_headers);
                        table_index.insert(key, idx);
                        sheets.push(TableSheet::new(
                            parsed_insert.table_name.clone(),
                            inferred_headers,
                            Vec::new(),
                        ));
                        header_maps.push(hmap);
                        schemas.push(SqlTableSchema {
                            table_name: parsed_insert.table_name.clone(),
                            columns: col_defs,
                            primary_keys: Vec::new(),
                        });
                        idx
                    };

                    let sheet = &mut sheets[idx];
                    let hmap = &mut header_maps[idx];
                    let added_rows = parsed_insert.rows.len();

                    if let Some(insert_cols) = &parsed_insert.columns {
                        // O(1) cached header lookup per column.
                        let mut col_positions = Vec::with_capacity(insert_cols.len());
                        for col_name in insert_cols {
                            let pos = if col_name.bytes().all(|b| !b.is_ascii_uppercase()) {
                                hmap.get(col_name.as_str()).copied()
                            } else {
                                let lower = col_name.to_ascii_lowercase();
                                hmap.get(lower.as_str()).copied()
                            };
                            if let Some(pos) = pos {
                                col_positions.push(pos);
                            } else {
                                let pos = sheet.headers.len();
                                hmap.insert(col_name.to_ascii_lowercase(), pos);
                                sheet.headers.push(col_name.clone());
                                col_positions.push(pos);
                            }
                        }

                        let width = sheet.headers.len();
                        sheet.rows.reserve(added_rows);
                        for raw_row in parsed_insert.rows {
                            let mut aligned = vec![String::new(); width];
                            for (val_idx, val) in raw_row.into_iter().enumerate() {
                                if let Some(&target_col) = col_positions.get(val_idx) {
                                    aligned[target_col] = val;
                                }
                            }
                            sheet.rows.push(aligned);
                        }
                    } else {
                        sheet.rows.reserve(added_rows);
                        for mut raw_row in parsed_insert.rows {
                            let width = sheet.headers.len();
                            if raw_row.len() < width {
                                raw_row.resize(width, String::new());
                            } else if raw_row.len() > width {
                                for i in width..raw_row.len() {
                                    let hdr = format!("col_{}", i + 1);
                                    hmap.insert(hdr.to_ascii_lowercase(), i);
                                    sheet.headers.push(hdr);
                                }
                            }
                            sheet.rows.push(raw_row);
                        }
                    }

                    total_rows_loaded += added_rows;
                }
            }
            SqlStmtKind::Other => {}
        }
    }

    // Normalize ragged row lengths per sheet so TableView sees rectangular tables.
    for sheet in &mut sheets {
        let width = sheet.column_count();
        for row in &mut sheet.rows {
            if row.len() < width {
                row.resize(width, String::new());
            }
        }
    }

    let workbook = TableWorkbook {
        source_path: None,
        format: TableFormat::SqlDump,
        delimiter: None,
        sheets,
        active_sheet: 0,
    };

    Ok(SqlDumpParseResult {
        workbook,
        schemas,
        statements_parsed,
    })
}

fn build_header_map(headers: &[String]) -> HashMap<String, usize> {
    let mut map = HashMap::with_capacity(headers.len());
    for (idx, h) in headers.iter().enumerate() {
        map.entry(h.to_ascii_lowercase()).or_insert(idx);
    }
    map
}

/// Zero-copy streaming iterator yielding top-level semicolon-terminated SQL statements as
/// `Cow::Borrowed(&str)` slices when free of internal comments, and falling back to bulk-sliced
/// `Cow::Owned(String)` only when comments appear mid-statement.
struct SqlStatementIter<'a> {
    input: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> SqlStatementIter<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            input,
            bytes: input.as_bytes(),
            pos: 0,
        }
    }

    fn skip_leading_ws_and_comments(&mut self) {
        let len = self.bytes.len();
        while self.pos < len {
            let b = self.bytes[self.pos];
            if b.is_ascii_whitespace() || b == b';' {
                self.pos += 1;
            } else if (b == b'-' && self.pos + 1 < len && self.bytes[self.pos + 1] == b'-')
                || b == b'#'
            {
                if let Some(rel) = memchr::memchr(b'\n', &self.bytes[self.pos..]) {
                    self.pos += rel + 1;
                } else {
                    self.pos = len;
                }
            } else if b == b'/' && self.pos + 1 < len && self.bytes[self.pos + 1] == b'*' {
                self.pos += 2;
                while self.pos + 1 < len {
                    if let Some(rel) = memchr::memchr(b'*', &self.bytes[self.pos..len - 1]) {
                        self.pos += rel;
                        if self.bytes[self.pos + 1] == b'/' {
                            self.pos += 2;
                            break;
                        }
                        self.pos += 1;
                    } else {
                        self.pos = len;
                        break;
                    }
                }
                if self.pos + 1 == len {
                    self.pos = len;
                }
            } else {
                break;
            }
        }
    }
}

impl<'a> Iterator for SqlStatementIter<'a> {
    type Item = Cow<'a, str>;

    fn next(&mut self) -> Option<Self::Item> {
        let len = self.bytes.len();
        loop {
            self.skip_leading_ws_and_comments();
            if self.pos >= len {
                return None;
            }

            let stmt_start = self.pos;
            let mut seg_start = stmt_start;
            let mut owned: Option<String> = None;

            let mut in_single = false;
            let mut in_double = false;
            let mut in_backtick = false;
            let mut i = stmt_start;

            while i < len {
                let b = self.bytes[i];

                if in_single {
                    if b == b'\\' && i + 1 < len {
                        i += if self.bytes[i + 1] < 0x80 { 2 } else { 1 };
                        continue;
                    }
                    if b == b'\'' {
                        if i + 1 < len && self.bytes[i + 1] == b'\'' {
                            i += 2;
                            continue;
                        }
                        in_single = false;
                    }
                    i += 1;
                    continue;
                }

                if in_double {
                    if b == b'\\' && i + 1 < len {
                        i += if self.bytes[i + 1] < 0x80 { 2 } else { 1 };
                        continue;
                    }
                    if b == b'"' {
                        if i + 1 < len && self.bytes[i + 1] == b'"' {
                            i += 2;
                            continue;
                        }
                        in_double = false;
                    }
                    i += 1;
                    continue;
                }

                if in_backtick {
                    if b == b'`' {
                        if i + 1 < len && self.bytes[i + 1] == b'`' {
                            i += 2;
                            continue;
                        }
                        in_backtick = false;
                    }
                    i += 1;
                    continue;
                }

                // Inline line comments: -- ... or # ...
                if (b == b'-' && i + 1 < len && self.bytes[i + 1] == b'-') || b == b'#' {
                    let buf = owned.get_or_insert_with(String::new);
                    buf.push_str(&self.input[seg_start..i]);
                    buf.push('\n');
                    if let Some(rel) = memchr::memchr(b'\n', &self.bytes[i..]) {
                        i += rel;
                    } else {
                        i = len;
                    }
                    seg_start = i;
                    continue;
                }

                // Inline block comments: /* ... */
                if b == b'/' && i + 1 < len && self.bytes[i + 1] == b'*' {
                    let buf = owned.get_or_insert_with(String::new);
                    buf.push_str(&self.input[seg_start..i]);
                    buf.push(' ');
                    i += 2;
                    while i + 1 < len && !(self.bytes[i] == b'*' && self.bytes[i + 1] == b'/') {
                        i += 1;
                    }
                    i = (i + 2).min(len);
                    seg_start = i;
                    continue;
                }

                match b {
                    b'\'' => {
                        in_single = true;
                        i += 1;
                    }
                    b'"' => {
                        in_double = true;
                        i += 1;
                    }
                    b'`' => {
                        in_backtick = true;
                        i += 1;
                    }
                    b';' => {
                        self.pos = i + 1;
                        if let Some(mut buf) = owned.take() {
                            buf.push_str(&self.input[seg_start..i]);
                            let trimmed = buf.trim();
                            if !trimmed.is_empty() {
                                return Some(Cow::Owned(trimmed.to_string()));
                            }
                        } else {
                            let slice = self.input[stmt_start..i].trim();
                            if !slice.is_empty() {
                                return Some(Cow::Borrowed(slice));
                            }
                        }
                        break;
                    }
                    _ => i += 1,
                }
            }

            if i >= len {
                self.pos = len;
                if let Some(mut buf) = owned.take() {
                    buf.push_str(&self.input[seg_start..len]);
                    let trimmed = buf.trim();
                    if !trimmed.is_empty() {
                        return Some(Cow::Owned(trimmed.to_string()));
                    }
                } else {
                    let slice = self.input[stmt_start..len].trim();
                    if !slice.is_empty() {
                        return Some(Cow::Borrowed(slice));
                    }
                }
                return None;
            }
        }
    }
}

fn parse_create_table(stmt: &str) -> DataResult<Option<SqlTableSchema>> {
    let open_paren = match find_unquoted_byte(stmt, b'(', 0) {
        Some(pos) => pos,
        None => return Ok(None),
    };
    let close_paren = match find_matching_paren(stmt, open_paren) {
        Some(pos) => pos,
        None => {
            return Err(DataError::SqlDump(
                "unterminated '(' in CREATE TABLE statement".into(),
            ));
        }
    };

    let header = stmt[..open_paren].trim();
    let table_name = extract_table_name_after_keyword(header, "TABLE")
        .ok_or_else(|| DataError::SqlDump(format!("could not parse table name in '{header}'")))?;

    let body = &stmt[open_paren + 1..close_paren];
    let items = split_top_level_commas(body);

    let mut columns = Vec::new();
    let mut primary_keys = Vec::new();

    for raw_item in items {
        let item = raw_item.trim();
        if item.is_empty() {
            continue;
        }

        let upper = item.to_ascii_uppercase();
        if upper.starts_with("PRIMARY KEY") {
            if let Some(p0) = find_unquoted_byte(item, b'(', 0)
                && let Some(p1) = find_matching_paren(item, p0)
            {
                for pk in split_top_level_commas(&item[p0 + 1..p1]) {
                    let pk_name = clean_identifier(pk.trim());
                    if !pk_name.is_empty() {
                        primary_keys.push(pk_name);
                    }
                }
            }
            continue;
        }

        if is_table_constraint_clause(&upper) {
            // Also extract PRIMARY KEY inside `CONSTRAINT pk_x PRIMARY KEY (id)`
            if let Some(pk_pos) = upper.find("PRIMARY KEY")
                && let Some(p0) = find_unquoted_byte(item, b'(', pk_pos)
                && let Some(p1) = find_matching_paren(item, p0)
            {
                for pk in split_top_level_commas(&item[p0 + 1..p1]) {
                    let pk_name = clean_identifier(pk.trim());
                    if !pk_name.is_empty() {
                        primary_keys.push(pk_name);
                    }
                }
            }
            continue;
        }

        let (col_ident, rest) = take_leading_identifier(item);
        if col_ident.is_empty() {
            continue;
        }
        let rest_trimmed = rest.trim();
        let data_type = extract_column_type(rest_trimmed);
        let has_inline_pk = has_keyword_pair_outside_quotes(rest_trimmed, "PRIMARY", "KEY");
        let not_null =
            has_inline_pk || has_keyword_pair_outside_quotes(rest_trimmed, "NOT", "NULL");
        if has_inline_pk && !primary_keys.contains(&col_ident) {
            primary_keys.push(col_ident.clone());
        }

        columns.push(SqlColumnDef {
            name: col_ident,
            data_type,
            not_null,
        });
    }

    Ok(Some(SqlTableSchema {
        table_name,
        columns,
        primary_keys,
    }))
}

struct ParsedInsert {
    table_name: String,
    columns: Option<Vec<String>>,
    rows: Vec<Vec<String>>,
}

fn parse_insert_statement(
    stmt: &str,
    row_limit: Option<usize>,
) -> DataResult<Option<ParsedInsert>> {
    let values_pos = match find_keyword_outside_quotes(stmt, "VALUES") {
        Some(pos) => pos,
        None => return Ok(None), // e.g., INSERT INTO ... SELECT ... (skip cleanly)
    };

    let head = stmt[..values_pos].trim();
    let into_pos = find_keyword_outside_quotes(head, "INTO").ok_or_else(|| {
        DataError::SqlDump(format!("missing INTO keyword in INSERT statement '{head}'"))
    })?;

    let after_into = head[into_pos + 4..].trim();
    let (table_name, columns) = if let Some(col_open) = find_unquoted_byte(after_into, b'(', 0) {
        let col_close = find_matching_paren(after_into, col_open).ok_or_else(|| {
            DataError::SqlDump("unterminated column list '(' in INSERT statement".into())
        })?;
        let raw_table = after_into[..col_open].trim();
        let table = normalize_table_name(raw_table);
        let cols: Vec<String> = split_top_level_commas(&after_into[col_open + 1..col_close])
            .into_iter()
            .map(|c| clean_identifier(c.trim()))
            .filter(|c| !c.is_empty())
            .collect();
        (table, Some(cols))
    } else {
        (normalize_table_name(after_into), None)
    };

    if table_name.is_empty() {
        return Err(DataError::SqlDump(
            "empty table name in INSERT statement".into(),
        ));
    }

    let expected_cols = columns.as_ref().map_or(0, Vec::len);
    let values_part = stmt[values_pos + 6..].trim();
    let rows = parse_values_tuples(values_part, expected_cols, row_limit)?;

    Ok(Some(ParsedInsert {
        table_name,
        columns,
        rows,
    }))
}

/// Single-pass tuple and cell parser scanning `VALUES (...), (...), ...` once without
/// pre-scanning each tuple for its closing parenthesis.
fn parse_values_tuples(
    values_str: &str,
    expected_cols: usize,
    row_limit: Option<usize>,
) -> DataResult<Vec<Vec<String>>> {
    let bytes = values_str.as_bytes();
    let len = bytes.len();
    let mut rows = Vec::new();
    let mut i = 0usize;

    while i < len {
        if let Some(limit) = row_limit
            && rows.len() >= limit
        {
            break;
        }
        // Skip whitespace and commas between tuples.
        while i < len && (bytes[i].is_ascii_whitespace() || bytes[i] == b',') {
            i += 1;
        }
        if i >= len {
            break;
        }
        if bytes[i] != b'(' {
            // Trailing clauses like `ON DUPLICATE KEY UPDATE ...` or `ON CONFLICT ...` stop tuple scanning.
            break;
        }

        i += 1; // skip '('
        let mut depth = 1usize;
        let mut field_start = i;
        let mut in_single = false;
        let mut in_double = false;
        let mut in_backtick = false;
        let mut row = Vec::with_capacity(expected_cols);

        while i < len {
            let b = bytes[i];
            if in_single {
                if b == b'\\' && i + 1 < len {
                    i += if bytes[i + 1] < 0x80 { 2 } else { 1 };
                    continue;
                }
                if b == b'\'' {
                    if i + 1 < len && bytes[i + 1] == b'\'' {
                        i += 2;
                        continue;
                    }
                    in_single = false;
                }
                i += 1;
                continue;
            }
            if in_double {
                if b == b'"' {
                    in_double = false;
                }
                i += 1;
                continue;
            }
            if in_backtick {
                if b == b'`' {
                    in_backtick = false;
                }
                i += 1;
                continue;
            }

            match b {
                b'\'' => in_single = true,
                b'"' => in_double = true,
                b'`' => in_backtick = true,
                b'(' => depth += 1,
                b',' if depth == 1 => {
                    row.push(parse_sql_literal(values_str[field_start..i].trim()));
                    field_start = i + 1;
                }
                b')' => {
                    depth -= 1;
                    if depth == 0 {
                        let tail = values_str[field_start..i].trim();
                        if !tail.is_empty() {
                            row.push(parse_sql_literal(tail));
                        }
                        i += 1;
                        break;
                    }
                }
                _ => {}
            }
            i += 1;
        }

        if depth != 0 {
            return Err(DataError::SqlDump(
                "unterminated tuple '(' in INSERT VALUES clause".into(),
            ));
        }
        rows.push(row);
    }

    Ok(rows)
}

fn parse_sql_literal(raw: &str) -> String {
    if raw.is_empty() || raw.eq_ignore_ascii_case("NULL") {
        return String::new();
    }
    if raw.eq_ignore_ascii_case("TRUE") {
        return "true".to_string();
    }
    if raw.eq_ignore_ascii_case("FALSE") {
        return "false".to_string();
    }

    // Handle PostgreSQL E'...' or MySQL N'...' / charset introducers (`_utf8mb4'...'`,
    // `_binary '...'`, etc.) prefixed string literals.
    let literal = if let Some(stripped) = strip_string_literal_prefix(raw) {
        stripped
    } else {
        raw
    };

    if literal.starts_with('\'') && literal.ends_with('\'') && literal.len() >= 2 {
        let inner = &literal[1..literal.len() - 1];
        return unescape_sql_string(inner);
    }

    raw.to_string()
}

fn strip_string_literal_prefix(raw: &str) -> Option<&str> {
    if !raw.ends_with('\'') {
        return None;
    }
    if (raw.starts_with("E'")
        || raw.starts_with("e'")
        || raw.starts_with("N'")
        || raw.starts_with("n'"))
        && raw.len() >= 3
    {
        return Some(&raw[1..]);
    }
    // MySQL charset introducer: `_utf8mb4'...'`, `_utf8'...'`, `_binary '...'`
    if raw.starts_with('_')
        && let Some(quote_pos) = raw.find('\'')
    {
        let prefix = raw[1..quote_pos].trim_end();
        if !prefix.is_empty()
            && prefix
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
            && quote_pos + 1 < raw.len()
        {
            return Some(&raw[quote_pos..]);
        }
    }
    None
}

fn has_keyword_pair_outside_quotes(s: &str, first: &str, second: &str) -> bool {
    let mut offset = 0usize;
    while offset < s.len() {
        let Some(rel) = find_keyword_outside_quotes(&s[offset..], first) else {
            return false;
        };
        let after_first = offset + rel + first.len();
        let tail = s[after_first..].trim_start();
        let sec_len = second.len();
        if tail.len() >= sec_len
            && tail.as_bytes()[..sec_len]
                .iter()
                .zip(second.as_bytes().iter())
                .all(|(a, b)| a.eq_ignore_ascii_case(b))
            && (tail.len() == sec_len || !is_ident_byte(tail.as_bytes()[sec_len]))
        {
            return true;
        }
        offset = after_first;
    }
    false
}

fn unescape_sql_string(inner: &str) -> String {
    if memchr::memchr2(b'\'', b'\\', inner.as_bytes()).is_none() {
        return inner.to_string();
    }
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\'' && chars.peek() == Some(&'\'') {
            out.push('\'');
            chars.next();
        } else if ch == '\\' {
            match chars.peek().copied() {
                Some('\'') => {
                    out.push('\'');
                    chars.next();
                }
                Some('"') => {
                    out.push('"');
                    chars.next();
                }
                Some('\\') => {
                    out.push('\\');
                    chars.next();
                }
                Some('n') => {
                    out.push('\n');
                    chars.next();
                }
                Some('r') => {
                    out.push('\r');
                    chars.next();
                }
                Some('t') => {
                    out.push('\t');
                    chars.next();
                }
                Some('0') => {
                    out.push('\0');
                    chars.next();
                }
                Some('b') => {
                    out.push('\x08');
                    chars.next();
                }
                Some('Z') => {
                    out.push('\x1A');
                    chars.next();
                }
                _ => out.push('\\'),
            }
        } else {
            out.push(ch);
        }
    }
    out
}

fn is_table_constraint_clause(upper: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "PRIMARY ",
        "PRIMARY(",
        "UNIQUE ",
        "UNIQUE(",
        "KEY ",
        "KEY(",
        "INDEX ",
        "INDEX(",
        "FULLTEXT ",
        "SPATIAL ",
        "CONSTRAINT ",
        "FOREIGN ",
        "CHECK ",
        "CHECK(",
        "EXCLUDE ",
        "LIKE ",
    ];
    PREFIXES.iter().any(|p| upper.starts_with(p))
}

fn extract_table_name_after_keyword(header: &str, keyword: &str) -> Option<String> {
    let pos = find_keyword_outside_quotes(header, keyword)?;
    let mut rest = header[pos + keyword.len()..].trim();

    // Strip optional `IF NOT EXISTS`
    let rest_upper = rest.to_ascii_uppercase();
    if rest_upper.starts_with("IF NOT EXISTS") {
        rest = rest[13..].trim();
    }

    let name = normalize_table_name(rest);
    if name.is_empty() { None } else { Some(name) }
}

fn normalize_table_name(raw: &str) -> String {
    // Strip optional trailing keywords and take unqualified table identifier after `.` if schema-qualified.
    let trimmed = raw.trim();
    // Split schema.table outside quotes
    let mut segments = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;

    for ch in trimmed.chars() {
        if let Some(q) = quote {
            if (q == '[' && ch == ']') || (q != '[' && ch == q) {
                quote = None;
            } else {
                cur.push(ch);
            }
            continue;
        }
        match ch {
            '`' | '"' | '[' => quote = Some(ch),
            '.' => {
                if !cur.trim().is_empty() {
                    segments.push(cur.trim().to_string());
                }
                cur.clear();
            }
            c if c.is_ascii_whitespace() => {
                if !cur.trim().is_empty() {
                    break;
                }
            }
            _ => cur.push(ch),
        }
    }
    if !cur.trim().is_empty() {
        segments.push(cur.trim().to_string());
    }

    segments.pop().unwrap_or_default()
}

fn clean_identifier(raw: &str) -> String {
    let s = raw.trim();
    if s.len() >= 2
        && ((s.starts_with('`') && s.ends_with('`'))
            || (s.starts_with('"') && s.ends_with('"'))
            || (s.starts_with('[') && s.ends_with(']')))
    {
        return s[1..s.len() - 1].to_string();
    }
    // Strip optional ordering / length suffix like `id(20)` or `id DESC`
    let base = s.split(|c: char| c.is_ascii_whitespace() || c == '(').next().unwrap_or("");
    base.trim_matches(|c| matches!(c, '`' | '"' | '[' | ']'))
        .to_string()
}

fn take_leading_identifier(s: &str) -> (String, &str) {
    let trimmed = s.trim_start();
    let first = match trimmed.chars().next() {
        Some(c) => c,
        None => return (String::new(), ""),
    };

    if matches!(first, '`' | '"' | '[') {
        let end_delim = if first == '[' { ']' } else { first };
        let after_open = &trimmed[first.len_utf8()..];
        if let Some(end_idx) = after_open.find(end_delim) {
            let ident = after_open[..end_idx].to_string();
            let rest = &after_open[end_idx + end_delim.len_utf8()..];
            return (ident, rest);
        }
    }

    let split_idx = trimmed
        .find(|c: char| c.is_ascii_whitespace())
        .unwrap_or(trimmed.len());
    (trimmed[..split_idx].to_string(), &trimmed[split_idx..])
}

fn extract_column_type(rest: &str) -> String {
    if rest.is_empty() {
        return "UNKNOWN".to_string();
    }
    let mut end = 0usize;
    let mut depth = 0usize;
    for (idx, ch) in rest.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            c if c.is_ascii_whitespace() && depth == 0 => {
                end = idx;
                break;
            }
            _ => {}
        }
        end = idx + ch.len_utf8();
    }
    rest[..end].trim().to_string()
}

fn find_unquoted_byte(s: &str, target: u8, start: usize) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut i = start;
    let mut in_single = false;
    let mut in_double = false;
    let mut in_backtick = false;

    while i < bytes.len() {
        let b = bytes[i];
        if in_single {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == b'\'' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                    i += 2;
                    continue;
                }
                in_single = false;
            }
        } else if in_double {
            if b == b'"' {
                in_double = false;
            }
        } else if in_backtick {
            if b == b'`' {
                in_backtick = false;
            }
        } else {
            if b == target {
                return Some(i);
            }
            match b {
                b'\'' => in_single = true,
                b'"' => in_double = true,
                b'`' => in_backtick = true,
                _ => {}
            }
        }
        i += 1;
    }
    None
}

fn find_matching_paren(s: &str, open_pos: usize) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut i = open_pos;
    let mut depth = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut in_backtick = false;

    while i < bytes.len() {
        let b = bytes[i];
        if in_single {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == b'\'' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                    i += 2;
                    continue;
                }
                in_single = false;
            }
        } else if in_double {
            if b == b'"' {
                in_double = false;
            }
        } else if in_backtick {
            if b == b'`' {
                in_backtick = false;
            }
        } else {
            match b {
                b'\'' => in_single = true,
                b'"' => in_double = true,
                b'`' => in_backtick = true,
                b'(' => depth += 1,
                b')' => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        return Some(i);
                    }
                }
                _ => {}
            }
        }
        i += 1;
    }
    None
}

fn split_top_level_commas(s: &str) -> Vec<&str> {
    let bytes = s.as_bytes();
    let mut out = Vec::new();
    let mut start = 0usize;
    let mut i = 0usize;
    let mut depth = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut in_backtick = false;

    while i < bytes.len() {
        let b = bytes[i];
        if in_single {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == b'\'' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                    i += 2;
                    continue;
                }
                in_single = false;
            }
        } else if in_double {
            if b == b'"' {
                in_double = false;
            }
        } else if in_backtick {
            if b == b'`' {
                in_backtick = false;
            }
        } else {
            match b {
                b'\'' => in_single = true,
                b'"' => in_double = true,
                b'`' => in_backtick = true,
                b'(' => depth += 1,
                b')' => depth = depth.saturating_sub(1),
                b',' if depth == 0 => {
                    out.push(&s[start..i]);
                    start = i + 1;
                }
                _ => {}
            }
        }
        i += 1;
    }

    if start <= s.len() {
        let tail = &s[start..];
        if !tail.trim().is_empty() {
            out.push(tail);
        }
    }
    out
}

fn find_keyword_outside_quotes(s: &str, keyword: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let kw = keyword.as_bytes();
    let kw_len = kw.len();
    if kw_len == 0 || bytes.len() < kw_len {
        return None;
    }

    let mut i = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut in_backtick = false;

    while i + kw_len <= bytes.len() {
        let b = bytes[i];
        if in_single {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == b'\'' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                    i += 2;
                    continue;
                }
                in_single = false;
            }
            i += 1;
            continue;
        }
        if in_double {
            if b == b'"' {
                in_double = false;
            }
            i += 1;
            continue;
        }
        if in_backtick {
            if b == b'`' {
                in_backtick = false;
            }
            i += 1;
            continue;
        }

        match b {
            b'\'' => {
                in_single = true;
                i += 1;
                continue;
            }
            b'"' => {
                in_double = true;
                i += 1;
                continue;
            }
            b'`' => {
                in_backtick = true;
                i += 1;
                continue;
            }
            _ => {}
        }

        let prev_ok = i == 0 || !is_ident_byte(bytes[i - 1]);
        let next_ok = i + kw_len == bytes.len() || !is_ident_byte(bytes[i + kw_len]);
        if prev_ok
            && next_ok
            && bytes[i..i + kw_len]
                .iter()
                .zip(kw.iter())
                .all(|(a, b)| a.eq_ignore_ascii_case(b))
        {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}
