use std::fs;
use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use lc_core::{Locale, ThemeId};
use lc_plagiarism::{
    BatchMode, BatchSimilarityReport, CodeSource, MatchKind, PlagiarismError, PlagiarismRisk,
    ScanPhase, ScanProgress, SimilarityConfig, SourceLanguage, TokenKind, TokenizerOptions,
    compare_batch_directories, compare_code_pair, compare_corpus_all_pairs,
    compare_snippet_to_code, compute_digest_bytes, compute_digest_file, compute_digest_str,
    export_forensic_csv, export_forensic_html, export_forensic_json, export_forensic_markdown,
    scan_snippet_against_corpus, tokenize, verify_digest_bytes, winnow_tokens,
};
use tempfile::tempdir;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

// =============================================================================
// 1. Cryptographic Evidence Integrity (SHA-256 & BLAKE3)
// =============================================================================

#[test]
fn evidence_digest_known_vectors_and_streaming_parity() {
    // Empty input known vectors:
    // SHA-256("") = e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
    // BLAKE3("")  = af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262
    let empty = compute_digest_bytes(b"");
    assert_eq!(
        empty.sha256,
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        empty.blake3,
        "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
    );
    assert_eq!(empty.byte_len, 0);
    assert_eq!(empty.line_count, 0);

    // Known SHA-256("abc"): ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
    let abc = compute_digest_str("abc");
    assert_eq!(
        abc.sha256,
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(abc.blake3.len(), 64);
    assert_eq!(abc.byte_len, 3);
    assert_eq!(abc.line_count, 1);
    assert!(verify_digest_bytes(b"abc", &abc));
    assert!(!verify_digest_bytes(b"abd", &abc));

    // Streaming file digest matches in-memory bytes digest on multi-chunk content.
    let dir = tempdir().unwrap();
    let file_path = dir.path().join("sample.rs");
    let payload: String = (1..=3000)
        .map(|i| format!("let v_{i} = {i} * 2;\n"))
        .collect();
    fs::write(&file_path, &payload).unwrap();

    let mem_digest = compute_digest_str(&payload);
    let file_digest = compute_digest_file(&file_path).unwrap();
    assert_eq!(mem_digest, file_digest);
    assert_eq!(file_digest.line_count, 3000);
    assert_eq!(file_digest.byte_len, payload.len() as u64);
}

// =============================================================================
// 2. Tokenizer: Comments, Lifetimes, Operators, Exact Line Tracking, Smali
// =============================================================================

#[test]
fn tokenizer_strips_comments_preserves_keywords_and_tracks_exact_lines() {
    let rust_code = "\
// Header comment
/* outer /* nested block comment */ still comment */
pub fn compute<'a>(input: &'a str, limit: usize) -> usize {
    let tag = r#\"raw string\"#;
    let ch = 'x';
    input.len().min(limit) + tag.len() + (ch as usize)
}
";
    let tokens = tokenize(rust_code, SourceLanguage::Rust, TokenizerOptions::default());
    assert!(!tokens.iter().any(|t| t.kind == TokenKind::Comment));
    assert!(!tokens.iter().any(|t| t.kind == TokenKind::Whitespace));

    let fn_tok = tokens.iter().find(|t| t.raw(rust_code) == "fn").unwrap();
    assert_eq!(fn_tok.kind, TokenKind::Keyword);
    assert_eq!(fn_tok.canonical, "fn");
    assert_eq!(fn_tok.line, 3);

    let ident_tok = tokens
        .iter()
        .find(|t| t.raw(rust_code) == "compute")
        .unwrap();
    assert_eq!(ident_tok.kind, TokenKind::Identifier);
    assert_eq!(ident_tok.canonical, "$ID");
    assert_eq!(ident_tok.line, 3);

    // Rust lifetime `'a` must NOT swallow the rest of the line as a char literal!
    let lt_tok = tokens.iter().find(|t| t.raw(rust_code) == "'a").unwrap();
    assert_eq!(lt_tok.line, 3);
    assert!(
        tokens
            .iter()
            .any(|t| t.raw(rust_code) == "limit" && t.line == 3)
    );

    // Raw string and char literal both canonicalize to `$STR`.
    let raw_str = tokens
        .iter()
        .find(|t| t.raw(rust_code).contains("raw string"))
        .unwrap();
    assert_eq!(raw_str.canonical, "$STR");
    assert_eq!(raw_str.line, 4);

    let char_lit = tokens.iter().find(|t| t.raw(rust_code) == "'x'").unwrap();
    assert_eq!(char_lit.canonical, "$STR");
    assert_eq!(char_lit.line, 5);

    // Python: `#` is comment, `//` is floor division operator (NOT a comment!).
    let py_code = "# comment\ndef mid(a, b):\n    return (a + b) // 2\n";
    let py_toks = tokenize(py_code, SourceLanguage::Python, TokenizerOptions::default());
    assert!(
        py_toks
            .iter()
            .any(|t| t.raw(py_code) == "//" && t.kind == TokenKind::Operator)
    );
    assert!(
        py_toks
            .iter()
            .any(|t| t.raw(py_code) == "2" && t.canonical == "$NUM" && t.line == 3)
    );

    // SQL `--` comments and XML `<!-- -->` comments stripped cleanly.
    let sql_toks = tokenize(
        "-- audit query\nSELECT id FROM users WHERE score > 10;",
        SourceLanguage::Sql,
        TokenizerOptions::default(),
    );
    assert_eq!(sql_toks[0].canonical, "select");
    assert_eq!(sql_toks[0].line, 2);

    let xml_code = "<!-- hidden -->\n<node attr=\"1\">ok</node>";
    let xml_toks = tokenize(xml_code, SourceLanguage::XmlHtml, TokenizerOptions::default());
    assert_eq!(xml_toks[0].raw(xml_code), "<");
    assert_eq!(xml_toks[0].line, 2);
}

#[test]
fn tokenizer_handles_smali_opcodes_and_register_canonicalization() {
    let smali_a = "\
.class public Lcom/orig/CryptoHelper;
.super Ljava/lang/Object;

# Original Dalvik routine
.method public static hashPin(Ljava/lang/String;)I
    .locals 3
    invoke-virtual {p0}, Ljava/lang/String;->length()I
    move-result v0
    const/4 v1, 0x0
    if-eqz v0, :cond_empty
    add-int/lit8 v1, v0, 0x7
    :cond_empty
    return v1
.end method
";
    let smali_b = "\
.class public Lcom/clone/DigestUtil;
.super Ljava/lang/Object;

# Obfuscated Dalvik clone
.method public static computeCode(Ljava/lang/String;)I
    .locals 3
    invoke-virtual {p0}, Ljava/lang/String;->length()I
    move-result v4
    const/4 v5, 0x0
    if-eqz v4, :label_zero
    add-int/lit8 v5, v4, 0x7
    :label_zero
    return v5
.end method
";
    let cfg = SimilarityConfig::default();
    let res = compare_code_pair(
        "CryptoHelper.smali",
        smali_a,
        Some("smali"),
        "DigestUtil.smali",
        smali_b,
        Some("smali"),
        &cfg,
    );
    assert!(
        res.breakdown.overall >= 0.80,
        "renamed Smali methods should score Critical (>=0.80), got {:.3}",
        res.breakdown.overall
    );
    assert_eq!(res.risk, PlagiarismRisk::Critical);
}

// =============================================================================
// 3. Exact Copy, Renamed+Reformatted+Comments-Changed Copies, and Unrelated Code
// =============================================================================

#[test]
fn exact_copy_scores_near_one_critical() {
    let src = r#"
pub fn dijkstra(adj: &[Vec<(usize, u64)>], start: usize) -> Vec<u64> {
    let mut dist = vec![u64::MAX; adj.len()];
    let mut visited = vec![false; adj.len()];
    dist[start] = 0;

    for _ in 0..adj.len() {
        let mut best = None;
        for u in 0..adj.len() {
            if !visited[u] && dist[u] < u64::MAX {
                if best.is_none_or(|b| dist[u] < dist[b]) {
                    best = Some(u);
                }
            }
        }
        let Some(u) = best else { break };
        visited[u] = true;
        for &(v, w) in &adj[u] {
            let cand = dist[u].saturating_add(w);
            if cand < dist[v] {
                dist[v] = cand;
            }
        }
    }
    dist
}
"#;
    let cfg = SimilarityConfig::default();
    let m = compare_code_pair("orig.rs", src, Some("rust"), "copy.rs", src, Some("rust"), &cfg);

    assert!(m.breakdown.overall >= 0.99, "got {}", m.breakdown.overall);
    assert_eq!(m.risk, PlagiarismRisk::Critical);
    assert!(m.used_tree_sitter_ast);
    assert!(!m.passages.is_empty());
    assert_eq!(m.passages[0].match_kind, MatchKind::Exact);
}

#[test]
fn renamed_reformatted_and_recommented_copies_score_high_across_languages() {
    let cfg = SimilarityConfig::default();

    // --- Rust ---
    let rust_orig = r#"
// Compute exponential moving average with clamping
pub fn smooth_series(values: &[f64], alpha: f64, floor_val: f64) -> Vec<f64> {
    let mut output = Vec::with_capacity(values.len());
    let mut prev = floor_val;
    for &item in values {
        let clamped = if item < floor_val { floor_val } else { item };
        let next = alpha * clamped + (1.0 - alpha) * prev;
        output.push(next);
        prev = next;
    }
    output
}
"#;
    let rust_plag = r#"
/* Completely rewritten documentation header
   to disguise provenance */
pub fn filter_signal(
    samples: &[f64],
    weight: f64,
    min_bound: f64,
) -> Vec<f64>
{
    let mut result = Vec::with_capacity(samples.len());
    let mut state = min_bound;
    for &reading in samples
    {
        let bounded = if reading < min_bound {
            min_bound
        } else {
            reading
        };
        let smoothed = weight * bounded + (1.0 - weight) * state;
        result.push(smoothed);
        state = smoothed;
    }
    result
}
"#;
    let rust_res = compare_code_pair(
        "orig.rs",
        rust_orig,
        Some("rust"),
        "plag.rs",
        rust_plag,
        Some("rust"),
        &cfg,
    );
    assert!(
        rust_res.breakdown.overall >= 0.75,
        "Rust renamed+reformatted copy scored too low: {:?}",
        rust_res.breakdown
    );
    assert!(rust_res.used_tree_sitter_ast);
    assert!(rust_res.risk >= PlagiarismRisk::High);
    assert!(
        rust_res
            .passages
            .iter()
            .any(|p| p.match_kind == MatchKind::RenamedIdentifiers)
    );

    // --- Python ---
    let py_orig = r#"
# Invoice discount & tax engine
def calculate_invoice(items, tax_rate, member_tier):
    subtotal = 0.0
    for entry in items:
        price = entry["price"]
        qty = entry["qty"]
        if qty > 10:
            subtotal += price * qty * 0.90
        else:
            subtotal += price * qty
    if member_tier == "gold":
        subtotal = subtotal * 0.85
    elif member_tier == "silver":
        subtotal = subtotal * 0.92
    tax = subtotal * tax_rate
    return round(subtotal + tax, 2)
"#;
    let py_plag = r#"
# Completely different comment about billing
def compute_order_total(
    cart_rows,
    vat_pct,
    vip_level,
):
    running_sum = 0.0
    for row in cart_rows:
        unit_cost = row["unit"]
        count = row["amount"]
        if count > 10:
            running_sum += unit_cost * count * 0.90
        else:
            running_sum += unit_cost * count

    if vip_level == "platinum":
        running_sum = running_sum * 0.85
    elif vip_level == "bronze":
        running_sum = running_sum * 0.92
    vat = running_sum * vat_pct
    return round(running_sum + vat, 2)
"#;
    let py_res = compare_code_pair(
        "billing.py",
        py_orig,
        Some("python"),
        "checkout.py",
        py_plag,
        Some("python"),
        &cfg,
    );
    assert!(
        py_res.breakdown.overall >= 0.75,
        "Python renamed+reformatted copy scored too low: {:?}",
        py_res.breakdown
    );
    assert!(py_res.used_tree_sitter_ast);

    // --- TypeScript / JavaScript ---
    let ts_orig = r#"
// Sliding window rate limiter
export function checkRateLimit(buckets: Map<string, number[]>, key: string, nowMs: number, maxHits: number): boolean {
    const windowMs = 60000;
    const history = buckets.get(key) ?? [];
    const recent = history.filter((ts) => nowMs - ts < windowMs);
    if (recent.length >= maxHits) {
        buckets.set(key, recent);
        return false;
    }
    recent.push(nowMs);
    buckets.set(key, recent);
    return true;
}
"#;
    let ts_plag = r#"
/* Throttle guard for API gateway */
export function allowRequest(
    store: Map<string, number[]>,
    clientId: string,
    timestamp: number,
    quota: number
): boolean
{
    const span = 60000;
    const log = store.get(clientId) ?? [];
    const active = log.filter((t) => timestamp - t < span);
    if (active.length >= quota)
    {
        store.set(clientId, active);
        return false;
    }
    active.push(timestamp);
    store.set(clientId, active);
    return true;
}
"#;
    let ts_res = compare_code_pair(
        "limiter.ts",
        ts_orig,
        Some("ts"),
        "throttle.ts",
        ts_plag,
        Some("ts"),
        &cfg,
    );
    assert!(
        ts_res.breakdown.overall >= 0.75,
        "TS renamed+reformatted copy scored too low: {:?}",
        ts_res.breakdown
    );
    assert!(ts_res.used_tree_sitter_ast);

    // --- Java (structural token skeleton fallback) ---
    let java_orig = r#"
// Merge two sorted integer arrays
public class ArrayMerger {
    public static int[] mergeSorted(int[] left, int[] right) {
        int[] merged = new int[left.length + right.length];
        int i = 0, j = 0, k = 0;
        while (i < left.length && j < right.length) {
            if (left[i] <= right[j]) {
                merged[k++] = left[i++];
            } else {
                merged[k++] = right[j++];
            }
        }
        while (i < left.length) {
            merged[k++] = left[i++];
        }
        while (j < right.length) {
            merged[k++] = right[j++];
        }
        return merged;
    }
}
"#;
    let java_plag = r#"
/* Utility to combine sorted vectors */
public class SequenceJoiner
{
    public static int[] combineArrays(
        int[] first,
        int[] second
    )
    {
        int[] result = new int[first.length + second.length];
        int a = 0, b = 0, out = 0;
        while (a < first.length && b < second.length)
        {
            if (first[a] <= second[b])
            {
                result[out++] = first[a++];
            }
            else
            {
                result[out++] = second[b++];
            }
        }
        while (a < first.length)
        {
            result[out++] = first[a++];
        }
        while (b < second.length)
        {
            result[out++] = second[b++];
        }
        return result;
    }
}
"#;
    let java_res = compare_code_pair(
        "ArrayMerger.java",
        java_orig,
        Some("java"),
        "SequenceJoiner.java",
        java_plag,
        Some("java"),
        &cfg,
    );
    assert!(
        java_res.breakdown.overall >= 0.75,
        "Java renamed+reformatted copy scored too low: {:?}",
        java_res.breakdown
    );
    assert!(!java_res.used_tree_sitter_ast);
}

#[test]
fn unrelated_code_in_same_language_scores_low() {
    let cfg = SimilarityConfig::default();

    let rust_http = r#"
use std::collections::HashMap;

pub struct HttpRequest {
    pub method: String,
    pub path: String,
    pub headers: HashMap<String, String>,
}

pub fn parse_http_head(raw: &str) -> Option<HttpRequest> {
    let mut lines = raw.lines();
    let first = lines.next()?;
    let mut parts = first.split_whitespace();
    let method = parts.next()?.to_string();
    let path = parts.next()?.to_string();
    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    Some(HttpRequest { method, path, headers })
}
"#;

    let rust_matrix = r#"
pub fn multiply_dense(a: &[f64], b: &[f64], n: usize) -> Vec<f64> {
    let mut c = vec![0.0f64; n * n];
    for row in 0..n {
        for mid in 0..n {
            let factor = a[row * n + mid];
            if factor.abs() < 1e-12 {
                continue;
            }
            for col in 0..n {
                c[row * n + col] += factor * b[mid * n + col];
            }
        }
    }
    c
}
"#;

    let res = compare_code_pair(
        "http.rs",
        rust_http,
        Some("rust"),
        "matrix.rs",
        rust_matrix,
        Some("rust"),
        &cfg,
    );
    assert!(
        res.breakdown.overall < 0.15,
        "Unrelated Rust files scored too high: {:?}",
        res.breakdown
    );
    assert_eq!(res.risk, PlagiarismRisk::Low);

    // Unrelated Python files
    let py_a = r#"
import csv

def load_prices(path):
    table = {}
    with open(path, "r", encoding="utf-8") as fh:
        reader = csv.DictReader(fh)
        for row in reader:
            sku = row["sku"].strip()
            table[sku] = float(row["usd"])
    return table
"#;
    let py_b = r#"
def binary_search_left(nums, target):
    lo = 0
    hi = len(nums)
    while lo < hi:
        mid = (lo + hi) // 2
        if nums[mid] < target:
            lo = mid + 1
        else:
            hi = mid
    return lo
"#;
    let py_res = compare_code_pair(
        "prices.py",
        py_a,
        Some("python"),
        "bsearch.py",
        py_b,
        Some("python"),
        &cfg,
    );
    assert!(
        py_res.breakdown.overall < 0.15,
        "Unrelated Python files scored too high: {:?}",
        py_res.breakdown
    );
    assert_eq!(py_res.risk, PlagiarismRisk::Low);
}

// =============================================================================
// 4. Snippet-vs-Large-File Containment & Exact Line Number Pinpointing
// =============================================================================

#[test]
fn snippet_embedded_inside_500_line_file_has_high_containment_and_exact_lines() {
    let stolen_snippet = "\
pub fn verify_license_checksum(serial: &str, salt: u64) -> Result<u64, &'static str> {
    if serial.len() < 12 {
        return Err(\"serial too short\");
    }
    let mut acc: u64 = salt ^ 0x9E37_79B9_7F4A_7C15;
    let mut weight: u64 = 31;
    for (idx, byte) in serial.bytes().enumerate() {
        if byte == b'-' {
            continue;
        }
        if !byte.is_ascii_alphanumeric() {
            return Err(\"invalid character\");
        }
        let mixed = (u64::from(byte) ^ (idx as u64)).wrapping_mul(weight);
        acc = acc.rotate_left(7) ^ mixed;
        weight = weight.wrapping_mul(131).wrapping_add(17);
    }
    if acc % 97 == 0 {
        return Err(\"reserved checksum\");
    }
    let checksum = (acc >> 16) ^ (acc & 0xFFFF);
    Ok(checksum ^ salt)
}";
    let snippet_lines = stolen_snippet.lines().count();
    assert!(snippet_lines >= 20, "snippet has {snippet_lines} lines");

    // Build a 500+ line target file with unrelated code before and after, embedding a
    // variable-renamed version of `stolen_snippet` at an exact known line offset!
    let mut large_file = String::new();
    for i in 0..48 {
        large_file.push_str(&format!(
            "pub fn helper_before_{i}(x: i32) -> i32 {{\n    let a = x + {i};\n    let b = a * 3 - {j};\n    if b > 100 {{ b - 10 }} else {{ b + 5 }}\n}}\n",
            j = i + 1
        ));
    }
    let embedded_start_line = large_file.lines().count() + 1;
    let renamed_embed = "\
pub fn check_activation_key(code_str: &str, seed: u64) -> Result<u64, &'static str> {
    if code_str.len() < 12 {
        return Err(\"key too short\");
    }
    let mut state: u64 = seed ^ 0x9E37_79B9_7F4A_7C15;
    let mut mul: u64 = 31;
    for (pos, ch) in code_str.bytes().enumerate() {
        if ch == b'-' {
            continue;
        }
        if !ch.is_ascii_alphanumeric() {
            return Err(\"bad byte\");
        }
        let term = (u64::from(ch) ^ (pos as u64)).wrapping_mul(mul);
        state = state.rotate_left(7) ^ term;
        mul = mul.wrapping_mul(131).wrapping_add(17);
    }
    if state % 97 == 0 {
        return Err(\"blocked key\");
    }
    let final_val = (state >> 16) ^ (state & 0xFFFF);
    Ok(final_val ^ seed)
}\n";
    large_file.push_str(renamed_embed);
    let embedded_end_line = large_file.lines().count();

    for i in 0..56 {
        large_file.push_str(&format!(
            "pub fn helper_after_{i}(v: &[u32]) -> u32 {{\n    let mut s = {i}u32;\n    for &n in v {{\n        s = s.wrapping_add(n ^ {i});\n    }}\n    s\n}}\n"
        ));
    }
    assert!(
        large_file.lines().count() >= 500,
        "target file lines = {}",
        large_file.lines().count()
    );

    let cfg = SimilarityConfig::default();
    let direct = compare_snippet_to_code(
        "stolen.rs",
        stolen_snippet,
        Some("rust"),
        "monolith.rs",
        &large_file,
        Some("rust"),
        &cfg,
    );

    assert!(
        direct.breakdown.containment_left_in_right >= 0.85,
        "Expected high left-in-right containment, got {:?}",
        direct.breakdown
    );
    assert!(
        direct.breakdown.overall >= 0.80,
        "Snippet mode must not be diluted by 500-line target file: {:?}",
        direct.breakdown
    );
    assert_eq!(direct.risk, PlagiarismRisk::Critical);
    assert!(!direct.passages.is_empty());

    let p = &direct.passages[0];
    assert!(
        p.right_start_line >= embedded_start_line.saturating_sub(1)
            && p.right_start_line <= embedded_start_line + 1,
        "Expected right_start_line near {embedded_start_line}, got {}",
        p.right_start_line
    );
    assert!(
        p.right_end_line >= embedded_end_line.saturating_sub(1)
            && p.right_end_line <= embedded_end_line + 1,
        "Expected right_end_line near {embedded_end_line}, got {}",
        p.right_end_line
    );
    assert!(p.right_excerpt.contains("check_activation_key"));
    assert!(p.left_excerpt.contains("verify_license_checksum"));

    // Also test via `scan_snippet_against_corpus` with NO lang_hint (auto-language alignment) on disk!
    let dir = tempdir().unwrap();
    fs::write(dir.path().join("monolith.rs"), &large_file).unwrap();
    fs::write(
        dir.path().join("unrelated.rs"),
        "pub fn greet(name: &str) -> String { format!(\"hi {name}\") }\n",
    )
    .unwrap();

    let report = scan_snippet_against_corpus(
        "suspect_paste",
        stolen_snippet,
        None,
        &[CodeSource::path(dir.path())],
        &cfg,
        None,
        None,
    )
    .unwrap();
    assert_eq!(report.mode, BatchMode::SnippetVsCorpus);
    assert_eq!(report.matches.len(), 1);
    assert_eq!(report.matches[0].right_id, "monolith.rs");
    assert!(report.matches[0].breakdown.overall >= 0.80);
}

// =============================================================================
// 5. Batch N×M Cross-Directory Matrix (Renamed & Relocated Files + .gitignore)
// =============================================================================

#[test]
fn batch_cross_directory_catches_renamed_moved_files_and_respects_gitignore() {
    let dir = tempdir().unwrap();
    let left_dir = dir.path().join("project_a");
    let right_dir = dir.path().join("project_b");
    fs::create_dir_all(left_dir.join("src/auth")).unwrap();
    fs::create_dir_all(right_dir.join("lib/security")).unwrap();
    fs::create_dir_all(right_dir.join("ignored_build")).unwrap();

    let auth_orig = r#"
pub fn validate_session_token(raw_token: &str, secret_key: &[u8], now_epoch: u64) -> bool {
    let parts: Vec<&str> = raw_token.split('.').collect();
    if parts.len() != 3 {
        return false;
    }
    let expiry: u64 = match parts[1].parse() {
        Ok(v) => v,
        Err(_) => return false,
    };
    if expiry <= now_epoch {
        return false;
    }
    let mut sig: u64 = 0x1234_5678_9ABC_DEF0;
    for &b in parts[0].as_bytes().iter().chain(secret_key.iter()) {
        sig = sig.rotate_left(5).wrapping_add(u64::from(b) * 17);
    }
    let expected = format!("{sig:016x}");
    parts[2] == expected
}
"#;
    // Copied into a different folder, renamed file, renamed symbols & comments!
    let auth_stolen = r#"
// Relocated security check
pub fn verify_jwt_cookie(cookie_val: &str, hmac_seed: &[u8], current_ts: u64) -> bool {
    let segs: Vec<&str> = cookie_val.split('.').collect();
    if segs.len() != 3 {
        return false;
    }
    let ttl: u64 = match segs[1].parse() {
        Ok(n) => n,
        Err(_) => return false,
    };
    if ttl <= current_ts {
        return false;
    }
    let mut mac: u64 = 0x1234_5678_9ABC_DEF0;
    for &byte in segs[0].as_bytes().iter().chain(hmac_seed.iter()) {
        mac = mac.rotate_left(5).wrapping_add(u64::from(byte) * 17);
    }
    let digest_hex = format!("{mac:016x}");
    segs[2] == digest_hex
}
"#;
    let unrelated = r#"
pub struct Point3D { pub x: f64, pub y: f64, pub z: f64 }
impl Point3D {
    pub fn norm(&self) -> f64 {
        (self.x * self.x + self.y * self.y + self.z * self.z).sqrt()
    }
}
"#;

    fs::write(left_dir.join("src/auth/token_validator.rs"), auth_orig).unwrap();
    fs::write(left_dir.join("src/geom.rs"), unrelated).unwrap();

    fs::write(right_dir.join(".gitignore"), "ignored_build/\n").unwrap();
    fs::write(right_dir.join("lib/security/jwt_check.rs"), auth_stolen).unwrap();
    fs::write(right_dir.join("ignored_build/token_validator.rs"), auth_orig).unwrap();

    let cfg = SimilarityConfig {
        threshold: 0.50,
        respect_gitignore: true,
        ..SimilarityConfig::default()
    };

    let report = compare_batch_directories(
        &[CodeSource::path(&left_dir)],
        &[CodeSource::path(&right_dir)],
        &cfg,
        None,
        None,
    )
    .unwrap();

    assert_eq!(report.mode, BatchMode::CrossDirectoryMatrix);
    assert_eq!(report.left_file_count, 2);
    // `ignored_build/token_validator.rs` must be excluded by `.gitignore`!
    assert_eq!(report.right_file_count, 1);
    assert_eq!(report.matches.len(), 1);
    let m = &report.matches[0];
    assert_eq!(m.left_id, "src/auth/token_validator.rs");
    assert_eq!(m.right_id, "lib/security/jwt_check.rs");
    assert!(m.breakdown.overall >= 0.80, "got {:.3}", m.breakdown.overall);
    assert_eq!(m.risk, PlagiarismRisk::Critical);
    assert_eq!(report.summary.critical, 1);
}

// =============================================================================
// 6. Batch N×N All-Pairs Peer Plagiarism
// =============================================================================

#[test]
fn batch_all_pairs_peer_corpus_detects_clusters_without_self_or_duplicate_pairs() {
    let dir = tempdir().unwrap();

    let algo_a = r#"
def knap(weights, values, cap):
    n = len(weights)
    dp = [0] * (cap + 1)
    for i in range(n):
        w = weights[i]
        v = values[i]
        for c in range(cap, w - 1, -1):
            cand = dp[c - w] + v
            if cand > dp[c]:
                dp[c] = cand
    return dp[cap]
"#;
    let algo_b_clone = r#"
def max_bag_value(costs, profits, limit):
    total = len(costs)
    memo = [0] * (limit + 1)
    for idx in range(total):
        wt = costs[idx]
        val = profits[idx]
        for rem in range(limit, wt - 1, -1):
            best = memo[rem - wt] + val
            if best > memo[rem]:
                memo[rem] = best
    return memo[limit]
"#;
    let algo_c = r#"
def topological_sort(graph):
    indeg = {u: 0 for u in graph}
    for u in graph:
        for v in graph[u]:
            indeg[v] = indeg.get(v, 0) + 1
    queue = [u for u, d in indeg.items() if d == 0]
    order = []
    while queue:
        node = queue.pop(0)
        order.append(node)
        for nxt in graph.get(node, []):
            indeg[nxt] -= 1
            if indeg[nxt] == 0:
                queue.append(nxt)
    return order
"#;
    let algo_e_unique = r#"
class RingBuffer:
    def __init__(self, size):
        self.buf = [None] * size
        self.head = 0
        self.tail = 0
        self.count = 0

    def push(self, item):
        self.buf[self.tail] = item
        self.tail = (self.tail + 1) % len(self.buf)
        self.count = min(self.count + 1, len(self.buf))
"#;

    fs::write(dir.path().join("student_a.py"), algo_a).unwrap();
    fs::write(dir.path().join("student_b.py"), algo_b_clone).unwrap();
    fs::write(dir.path().join("student_c.py"), algo_c).unwrap();
    fs::write(dir.path().join("student_d.py"), algo_c).unwrap(); // exact copy of C
    fs::write(dir.path().join("student_e.py"), algo_e_unique).unwrap();

    let cfg = SimilarityConfig {
        threshold: 0.60,
        ..SimilarityConfig::default()
    };
    let report = compare_corpus_all_pairs(&[CodeSource::path(dir.path())], &cfg, None, None).unwrap();

    assert_eq!(report.mode, BatchMode::AllPairsPeerCorpus);
    assert_eq!(report.left_file_count, 5);
    assert_eq!(report.matches.len(), 2, "Expected exactly 2 plagiarized pairs, got: {:?}", report.matches.iter().map(|m| (&m.left_id, &m.right_id, m.breakdown.overall)).collect::<Vec<_>>());

    for m in &report.matches {
        assert_ne!(m.left_id, m.right_id);
        assert!(m.left_id < m.right_id);
    }

    let pairs: Vec<(&str, &str)> = report
        .matches
        .iter()
        .map(|m| (m.left_id.as_str(), m.right_id.as_str()))
        .collect();
    assert!(pairs.contains(&("student_a.py", "student_b.py")));
    assert!(pairs.contains(&("student_c.py", "student_d.py")));
}

// =============================================================================
// 7. ZIP Corpus Scanning (including traversal rejection & in-memory ZIP)
// =============================================================================

fn build_zip_bytes(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut cursor = std::io::Cursor::new(Vec::new());
    {
        let mut writer = ZipWriter::new(&mut cursor);
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        for &(name, data) in entries {
            writer.start_file(name, opts).unwrap();
            writer.write_all(data).unwrap();
        }
        writer.finish().unwrap();
    }
    cursor.into_inner()
}

#[test]
fn zip_corpus_scan_extracts_nested_sources_and_blocks_path_traversal() {
    let snippet = r#"
function computeLevenshtein(a, b) {
    const dp = Array.from({ length: a.length + 1 }, () => new Array(b.length + 1).fill(0));
    for (let i = 0; i <= a.length; i++) dp[i][0] = i;
    for (let j = 0; j <= b.length; j++) dp[0][j] = j;
    for (let i = 1; i <= a.length; i++) {
        for (let j = 1; j <= b.length; j++) {
            const cost = a[i - 1] === b[j - 1] ? 0 : 1;
            dp[i][j] = Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost);
        }
    }
    return dp[a.length][b.length];
}
"#;
    let renamed_in_zip = r#"
function editDistance(src, dst) {
    const grid = Array.from({ length: src.length + 1 }, () => new Array(dst.length + 1).fill(0));
    for (let r = 0; r <= src.length; r++) grid[r][0] = r;
    for (let c = 0; c <= dst.length; c++) grid[0][c] = c;
    for (let r = 1; r <= src.length; r++) {
        for (let c = 1; c <= dst.length; c++) {
            const penalty = src[r - 1] === dst[c - 1] ? 0 : 1;
            grid[r][c] = Math.min(grid[r - 1][c] + 1, grid[r][c - 1] + 1, grid[r - 1][c - 1] + penalty);
        }
    }
    return grid[src.length][dst.length];
}
"#;

    let inner_zip = build_zip_bytes(&[("nested/dist.js", renamed_in_zip.as_bytes())]);
    let outer_zip = build_zip_bytes(&[
        ("src/unrelated.js", b"export const VERSION = '1.0.0';\n"),
        ("../escape.js", snippet.as_bytes()), // unsafe traversal must be rejected!
        ("archives/bundle.zip", &inner_zip),
    ]);

    let cfg = SimilarityConfig::default();
    let report = scan_snippet_against_corpus(
        "levenshtein.js",
        snippet,
        Some("js"),
        &[CodeSource::zip_bytes("submission.zip", outer_zip)],
        &cfg,
        None,
        None,
    )
    .unwrap();

    assert!(
        report
            .skipped_files
            .iter()
            .any(|s| s.contains("unsafe archive path")),
        "Expected path traversal rejection in skipped_files: {:?}",
        report.skipped_files
    );
    assert_eq!(report.matches.len(), 1);
    assert!(report.matches[0].right_id.contains("nested/dist.js"));
    assert!(report.matches[0].breakdown.overall >= 0.80);
}

// =============================================================================
// 8. Progress Reporting & Cooperative Cancellation
// =============================================================================

#[test]
fn progress_phases_and_cancellation_work_cleanly() {
    let dir = tempdir().unwrap();
    let sample = "pub fn f(x: i32) -> i32 { let y = x * 2 + 1; if y > 10 { y - 3 } else { y + 7 } }\n";
    fs::write(dir.path().join("a.rs"), sample).unwrap();
    fs::write(dir.path().join("b.rs"), sample).unwrap();

    let cfg = SimilarityConfig::default();

    // 1. Pre-cancelled flag returns `PlagiarismError::Cancelled`.
    let cancel_now = AtomicBool::new(true);
    let err = compare_corpus_all_pairs(
        &[CodeSource::path(dir.path())],
        &cfg,
        None,
        Some(&cancel_now),
    )
    .unwrap_err();
    assert!(matches!(err, PlagiarismError::Cancelled));

    // 2. Normal run emits ordered progress phases ending in Complete.
    let phases: Arc<Mutex<Vec<ScanPhase>>> = Arc::new(Mutex::new(Vec::new()));
    let phases_clone = Arc::clone(&phases);
    let cb = move |p: ScanProgress| {
        phases_clone.lock().unwrap().push(p.phase);
    };
    let report = compare_corpus_all_pairs(&[CodeSource::path(dir.path())], &cfg, Some(&cb), None).unwrap();
    assert_eq!(report.matches.len(), 1);
    let recorded = phases.lock().unwrap();
    assert!(recorded.contains(&ScanPhase::Discovering));
    assert!(recorded.contains(&ScanPhase::Fingerprinting));
    assert!(recorded.contains(&ScanPhase::Indexing));
    assert!(recorded.contains(&ScanPhase::Comparing));
    assert_eq!(recorded.last(), Some(&ScanPhase::Complete));

    // 3. Mid-scan cancellation triggered from progress callback aborts cleanly.
    let mid_cancel = Arc::new(AtomicBool::new(false));
    let mid_cancel_cb = Arc::clone(&mid_cancel);
    let abort_cb = move |p: ScanProgress| {
        if p.phase == ScanPhase::Indexing {
            mid_cancel_cb.store(true, Ordering::Relaxed);
        }
    };
    let mid_err = compare_corpus_all_pairs(
        &[CodeSource::path(dir.path())],
        &cfg,
        Some(&abort_cb),
        Some(mid_cancel.as_ref()),
    )
    .unwrap_err();
    assert!(matches!(mid_err, PlagiarismError::Cancelled));
}

// =============================================================================
// 9. Forensic Report Exporters (HTML, Markdown, JSON, CSV)
// =============================================================================

#[test]
fn forensic_reports_export_valid_html_markdown_json_and_csv() {
    let code_with_html = r#"
pub fn render_badge(label: &str, count: usize) -> String {
    let safe = label.replace("<script>", "&lt;script&gt;");
    let mut buf = String::with_capacity(safe.len() + 32);
    buf.push_str("<span>");
    buf.push_str(&safe);
    buf.push_str("</span>");
    if count > 0 {
        buf.push_str(&format!(" ({count})"));
    }
    buf
}
"#;
    let cfg = SimilarityConfig::default();
    let report = scan_snippet_against_corpus(
        "badge_orig.rs",
        code_with_html,
        Some("rust"),
        &[CodeSource::memory(
            "badge_copy.rs",
            code_with_html,
            Some("rust"),
        )],
        &cfg,
        None,
        None,
    )
    .unwrap();
    assert_eq!(report.matches.len(), 1);

    // HTML export across all 4 themes & both locales, ensuring XSS escaping & digests present.
    for theme in ThemeId::ALL {
        for locale in Locale::ALL {
            let html = export_forensic_html(&report, theme, locale);
            assert!(html.starts_with("<!DOCTYPE html>"));
            assert!(html.contains(&report.report_id));
            assert!(html.contains(&report.matches[0].left_digest.sha256));
            assert!(html.contains(&report.matches[0].left_digest.blake3));
            assert!(html.contains(&report.generated_at.to_rfc3339()));
            // Raw `<script>` inside code excerpt must be HTML-escaped!
            assert!(!html.contains("\"<script>\""));
            assert!(html.contains("&lt;script&gt;"));
        }
    }

    // Markdown export in both locales.
    let md_en = export_forensic_markdown(&report, Locale::EnUs);
    assert!(md_en.contains("# Forensic Code Plagiarism & Similarity Audit Report"));
    assert!(md_en.contains(&report.matches[0].left_digest.sha256));
    assert!(md_en.contains(&report.matches[0].right_digest.blake3));
    assert!(md_en.contains("```"));

    let md_zh = export_forensic_markdown(&report, Locale::ZhCn);
    assert!(md_zh.contains("代码查重与相似性取证审计报告"));

    // JSON round-trip.
    let json = export_forensic_json(&report).unwrap();
    let parsed: BatchSimilarityReport = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed.report_id, report.report_id);
    assert_eq!(parsed.matches.len(), 1);
    assert_eq!(
        parsed.evidence_manifest[0].digest,
        report.evidence_manifest[0].digest
    );

    // CSV export.
    let csv = export_forensic_csv(&report);
    let csv_lines: Vec<&str> = csv.lines().collect();
    assert_eq!(csv_lines.len(), 2);
    assert!(csv_lines[0].starts_with("rank,risk,overall_score,"));
    assert!(csv_lines[1].contains(&report.matches[0].left_digest.sha256));
    assert!(csv_lines[1].contains(&report.matches[0].right_digest.blake3));
}

// =============================================================================
// 10. Winnowing Guarantee Property Check
// =============================================================================

#[test]
fn winnowing_guarantees_shared_fingerprint_for_matching_token_run() {
    let prefix: String = (0..25)
        .map(|i| format!("let a{i} = {i} + 1;\n"))
        .collect();
    let shared_block = "\
if total > threshold && enabled {
    let delta = (total - threshold) * scale;
    result.push(delta);
}
";
    let suffix: String = (0..25)
        .map(|i| format!("let z{i} = {i} * 3;\n"))
        .collect();

    let doc1 = format!("{prefix}{shared_block}");
    let doc2 = format!("{shared_block}{suffix}");

    let t1 = tokenize(&doc1, SourceLanguage::Rust, TokenizerOptions::default());
    let t2 = tokenize(&doc2, SourceLanguage::Rust, TokenizerOptions::default());
    let w1 = winnow_tokens(&t1, 5, 4);
    let w2 = winnow_tokens(&t2, 5, 4);

    let shared = lc_plagiarism::compare_winnow_profiles(&w1, &w2);
    assert!(
        shared.shared_hashes >= 1,
        "MOSS winnowing guarantee violated: expected >=1 shared fingerprint"
    );
}

// =============================================================================
// 11. Configuration Toggles, Additional Languages, Filters, ZipFile & Edge Cases
// =============================================================================

#[test]
fn config_toggles_change_sensitivity_as_expected() {
    let a = r#"
// original comment
pub fn calc_sum(alpha: i32, beta: i32) -> i32 {
    let gamma = alpha + beta;
    if gamma > 100 { gamma - 10 } else { gamma * 2 }
}
"#;
    let b = r#"
// totally different comment text here
pub fn run_total(x_val: i32, y_val: i32) -> i32 {
    let z_val = x_val + y_val;
    if z_val > 100 { z_val - 10 } else { z_val * 2 }
}
"#;

    let canon_cfg = SimilarityConfig::default();
    let canon_match = compare_code_pair("a.rs", a, Some("rs"), "b.rs", b, Some("rs"), &canon_cfg);

    let strict_cfg = SimilarityConfig {
        canonicalize_identifiers: false,
        ignore_comments: false,
        enable_ast: false,
        ..SimilarityConfig::default()
    };
    let strict_match = compare_code_pair("a.rs", a, Some("rs"), "b.rs", b, Some("rs"), &strict_cfg);

    assert!(
        canon_match.breakdown.overall > strict_match.breakdown.overall + 0.30,
        "Canonicalized score ({:.3}) should significantly exceed strict raw score ({:.3})",
        canon_match.breakdown.overall,
        strict_match.breakdown.overall
    );
    assert!(!strict_match.used_tree_sitter_ast);
}

#[test]
fn multi_language_renamed_copies_c_go_kotlin_csharp_php_swift() {
    let cfg = SimilarityConfig::default();

    // Go (Tree-sitter AST)
    let go_a = r#"
package calc
func SumEven(nums []int) int {
    total := 0
    for _, v := range nums {
        if v%2 == 0 {
            total += v
        }
    }
    return total
}
"#;
    let go_b = r#"
package util
func AddEvens(items []int) int {
    acc := 0
    for _, n := range items {
        if n%2 == 0 {
            acc += n
        }
    }
    return acc
}
"#;
    let go_res = compare_code_pair("a.go", go_a, Some("go"), "b.go", go_b, Some("go"), &cfg);
    assert!(go_res.breakdown.overall >= 0.80, "Go: {:?}", go_res.breakdown);
    assert!(go_res.used_tree_sitter_ast);

    // C (Tree-sitter AST)
    let c_a = r#"
int gcd_iter(int a, int b) {
    while (b != 0) {
        int tmp = a % b;
        a = b;
        b = tmp;
    }
    return a;
}
"#;
    let c_b = r#"
int greatest_divisor(int x, int y) {
    while (y != 0) {
        int rem = x % y;
        x = y;
        y = rem;
    }
    return x;
}
"#;
    let c_res = compare_code_pair("a.c", c_a, Some("c"), "b.c", c_b, Some("c"), &cfg);
    assert!(c_res.breakdown.overall >= 0.80, "C: {:?}", c_res.breakdown);
    assert!(c_res.used_tree_sitter_ast);

    // Kotlin (fallback structural skeleton)
    let kt_a = r#"
fun clampRange(values: List<Int>, low: Int, high: Int): List<Int> {
    val out = mutableListOf<Int>()
    for (v in values) {
        if (v < low) out.add(low)
        else if (v > high) out.add(high)
        else out.add(v)
    }
    return out
}
"#;
    let kt_b = r#"
fun boundItems(nums: List<Int>, minV: Int, maxV: Int): List<Int> {
    val res = mutableListOf<Int>()
    for (x in nums) {
        if (x < minV) res.add(minV)
        else if (x > maxV) res.add(maxV)
        else res.add(x)
    }
    return res
}
"#;
    let kt_res = compare_code_pair("a.kt", kt_a, Some("kt"), "b.kt", kt_b, Some("kt"), &cfg);
    assert!(kt_res.breakdown.overall >= 0.80, "Kotlin: {:?}", kt_res.breakdown);

    // PHP
    let php_a = r#"
<?php
function discountTotal($items, $rate) {
    $sum = 0;
    foreach ($items as $row) {
        if ($row > 10) {
            $sum += $row * (1 - $rate);
        } else {
            $sum += $row;
        }
    }
    return $sum;
}
"#;
    let php_b = r#"
<?php
function netPrice($prices, $pct) {
    $acc = 0;
    foreach ($prices as $val) {
        if ($val > 10) {
            $acc += $val * (1 - $pct);
        } else {
            $acc += $val;
        }
    }
    return $acc;
}
"#;
    let php_res = compare_code_pair("a.php", php_a, Some("php"), "b.php", php_b, Some("php"), &cfg);
    assert!(php_res.breakdown.overall >= 0.80, "PHP: {:?}", php_res.breakdown);

    // C#
    let cs_a = r#"
public static class MathOps {
    public static int ClampSum(int[] arr, int maxVal) {
        int total = 0;
        foreach (int item in arr) {
            if (item > maxVal) total += maxVal;
            else if (item > 0) total += item;
        }
        return total;
    }
}
"#;
    let cs_b = r#"
public static class NumberUtil {
    public static int BoundedTotal(int[] nums, int limit) {
        int acc = 0;
        foreach (int v in nums) {
            if (v > limit) acc += limit;
            else if (v > 0) acc += v;
        }
        return acc;
    }
}
"#;
    let cs_res = compare_code_pair("a.cs", cs_a, Some("cs"), "b.cs", cs_b, Some("cs"), &cfg);
    assert!(cs_res.breakdown.overall >= 0.80, "C#: {:?}", cs_res.breakdown);

    // Swift
    let swift_a = r#"
func movingAverage(samples: [Double], factor: Double) -> [Double] {
    var result: [Double] = []
    var prev = 0.0
    for val in samples {
        let next = factor * val + (1.0 - factor) * prev
        result.append(next)
        prev = next
    }
    return result
}
"#;
    let swift_b = r#"
func smoothValues(inputs: [Double], weight: Double) -> [Double] {
    var output: [Double] = []
    var last = 0.0
    for x in inputs {
        let cur = weight * x + (1.0 - weight) * last
        output.append(cur)
        last = cur
    }
    return output
}
"#;
    let swift_res = compare_code_pair(
        "a.swift",
        swift_a,
        Some("swift"),
        "b.swift",
        swift_b,
        Some("swift"),
        &cfg,
    );
    assert!(
        swift_res.breakdown.overall >= 0.80,
        "Swift: {:?}",
        swift_res.breakdown
    );
}

#[test]
fn filters_zip_on_disk_binary_skip_and_error_handling() {
    let dir = tempdir().unwrap();
    let src_code = "\
pub fn hash_window(buf: &[u8], seed: u64) -> u64 {
    let mut h = seed ^ 0x517C_C1B7_2722_0A95;
    for &b in buf {
        h = h.rotate_left(9).wrapping_mul(131).wrapping_add(u64::from(b));
    }
    h ^ (h >> 29)
}
";
    // Write a normal file, a binary file, an oversized file, and a `.zip` file on disk.
    fs::write(dir.path().join("keep.rs"), src_code).unwrap();
    fs::write(dir.path().join("ignore_ext.py"), "def x(): return 1\n").unwrap();
    fs::write(dir.path().join("binary.rs"), b"\x00\x01\x02\x03not text").unwrap();
    fs::write(dir.path().join("huge.rs"), "a".repeat(2048)).unwrap();

    let zip_path = dir.path().join("archive.zip");
    let zip_bytes = build_zip_bytes(&[("archived/copy.rs", src_code.as_bytes())]);
    fs::write(&zip_path, &zip_bytes).unwrap();

    let cfg = SimilarityConfig {
        include_extensions: vec!["rs".into()],
        max_file_bytes: 1024,
        ..SimilarityConfig::default()
    };

    // Scanning the directory discovers BOTH `keep.rs` and `archive.zip!archived/copy.rs`,
    // while skipping `ignore_ext.py`, `binary.rs`, and `huge.rs`!
    let report = scan_snippet_against_corpus(
        "probe.rs",
        src_code,
        Some("rs"),
        &[CodeSource::path(dir.path())],
        &cfg,
        None,
        None,
    )
    .unwrap();
    assert_eq!(report.right_file_count, 2);
    assert_eq!(report.matches.len(), 2);
    assert!(report.skipped_files.iter().any(|s| s.contains("binary.rs")));
    assert!(report.skipped_files.iter().any(|s| s.contains("huge.rs")));

    // Direct `CodeSource::ZipFile` also works cleanly.
    let zip_report = scan_snippet_against_corpus(
        "probe.rs",
        src_code,
        Some("rs"),
        &[CodeSource::zip_file(&zip_path)],
        &cfg,
        None,
        None,
    )
    .unwrap();
    assert_eq!(zip_report.matches.len(), 1);
    assert!(zip_report.matches[0].right_id.contains("archived/copy.rs"));

    // Grouping helper
    let grouped = lc_plagiarism::group_matches_by_left(&report);
    assert_eq!(grouped.get("probe.rs").map(|v| v.len()), Some(2));

    // Error paths: empty snippet and nonexistent path
    let empty_err = scan_snippet_against_corpus(
        "empty.rs",
        "   \n\t ",
        Some("rs"),
        &[CodeSource::path(dir.path())],
        &cfg,
        None,
        None,
    )
    .unwrap_err();
    assert!(matches!(empty_err, PlagiarismError::InvalidInput(_)));

    let missing_err = compare_corpus_all_pairs(
        &[CodeSource::path(dir.path().join("does_not_exist"))],
        &cfg,
        None,
        None,
    )
    .unwrap_err();
    assert!(matches!(missing_err, PlagiarismError::InvalidInput(_)));
}

#[test]
fn risk_thresholds_inverted_index_and_excerpt_truncation() {
    assert_eq!(PlagiarismRisk::from_score(0.80), PlagiarismRisk::Critical);
    assert_eq!(PlagiarismRisk::from_score(0.799), PlagiarismRisk::High);
    assert_eq!(PlagiarismRisk::from_score(0.60), PlagiarismRisk::High);
    assert_eq!(PlagiarismRisk::from_score(0.599), PlagiarismRisk::Moderate);
    assert_eq!(PlagiarismRisk::from_score(0.40), PlagiarismRisk::Moderate);
    assert_eq!(PlagiarismRisk::from_score(0.399), PlagiarismRisk::Low);

    // InvertedIndex unit test
    let mut index = lc_plagiarism::InvertedIndex::new();
    index.insert(0, &[10, 20, 30]);
    index.insert(1, &[20, 30, 40]);
    index.insert(2, &[50, 60]);
    assert_eq!(index.doc_count(), 3);
    assert_eq!(index.distinct_fingerprints(), 6);
    let hits = index.query_candidates(&[20, 30, 40], 2);
    assert_eq!(hits, vec![(1, 3), (0, 2)]);

    // Excerpt truncation on 120-line span
    let owned: Vec<String> = (1..=120).map(|i| format!("let line_{i} = {i};")).collect();
    let refs: Vec<&str> = owned.iter().map(String::as_str).collect();
    let excerpt = lc_plagiarism::passages::extract_excerpt(&refs, 1, 120);
    assert!(excerpt.contains("... (+40 more lines)"));
}

#[test]
fn structural_ast_passage_detected_even_when_token_canonicalization_disabled() {
    let fn_a = r#"
pub fn score_portfolio(prices: &[f64], weights: &[f64], cap: f64) -> f64 {
    let mut sum = 0.0;
    let mut idx = 0;
    while idx < prices.len() && idx < weights.len() {
        let term = prices[idx] * weights[idx];
        if term > cap {
            sum += cap;
        } else {
            sum += term;
        }
        idx += 1;
    }
    sum
}
"#;
    let fn_b = r#"
pub fn eval_basket(rates: &[f64], ratios: &[f64], ceiling: f64) -> f64 {
    let mut acc = 0.0;
    let mut pos = 0;
    while pos < rates.len() && pos < ratios.len() {
        let part = rates[pos] * ratios[pos];
        if part > ceiling {
            acc += ceiling;
        } else {
            acc += part;
        }
        pos += 1;
    }
    acc
}
"#;
    // With identifier canonicalization OFF, raw token k-grams break at every renamed variable,
    // yet Tree-sitter AST subtree matching still surfaces a `StructuralAst` passage!
    let cfg = SimilarityConfig {
        canonicalize_identifiers: false,
        enable_ast: true,
        ..SimilarityConfig::default()
    };
    let m = compare_code_pair("a.rs", fn_a, Some("rs"), "b.rs", fn_b, Some("rs"), &cfg);
    assert!(m.used_tree_sitter_ast);
    assert!(
        m.breakdown.ast_structural >= 0.90,
        "Expected Tree-sitter AST structural similarity >= 0.90, got {:.3}",
        m.breakdown.ast_structural
    );
    assert!(
        m.passages
            .iter()
            .any(|p| p.match_kind == MatchKind::StructuralAst),
        "Expected at least one StructuralAst passage, got {:?}",
        m.passages
    );
}

#[test]
fn tokenizer_and_engine_never_panic_on_truncated_malformed_or_unicode_inputs() {
    let tricky_inputs = [
        "",
        " ",
        "\"",
        "\"unterminated \\中",
        "'unterminated \\中",
        "'''unterminated \\中",
        "\"\"\"triple \\🚀",
        "`backtick \\中",
        "/* nested /* unterminated",
        "<!-- unterminated html comment",
        "// trailing comment",
        "# trailing hash",
        "-- trailing sql",
        "r###\"unterminated raw string",
        "'a",
        "'\\u{1F600}'",
        "'\\",
        "0x",
        "1e+",
        "1e-",
        ".",
        "...",
        "函数名(参数_α) + 🦀",
        ".method",
        ".end",
    ];
    let langs = [
        SourceLanguage::Rust,
        SourceLanguage::C,
        SourceLanguage::Cpp,
        SourceLanguage::Java,
        SourceLanguage::Kotlin,
        SourceLanguage::JavaScript,
        SourceLanguage::TypeScript,
        SourceLanguage::Tsx,
        SourceLanguage::Python,
        SourceLanguage::Go,
        SourceLanguage::CSharp,
        SourceLanguage::Php,
        SourceLanguage::Swift,
        SourceLanguage::Smali,
        SourceLanguage::Json,
        SourceLanguage::Sql,
        SourceLanguage::XmlHtml,
        SourceLanguage::Shell,
        SourceLanguage::PlainText,
    ];
    let cfg = SimilarityConfig::default();
    for lang in langs {
        for &inp in &tricky_inputs {
            let toks = tokenize(inp, lang, TokenizerOptions::default());
            let _ = winnow_tokens(&toks, 5, 4);
            let _ = tokenize(
                inp,
                lang,
                TokenizerOptions {
                    canonicalize_identifiers: false,
                    ignore_comments: false,
                    ignore_whitespace: false,
                },
            );
        }
        let _ = compare_code_pair(
            "a",
            "函数名(参数_α) + \"\\中",
            Some(lang.display_name()),
            "b",
            "/* unterminated",
            Some(lang.display_name()),
            &cfg,
        );
    }
}

// =============================================================================
// 11. Office & PDF Document Plagiarism Ingestion Bridge (DOCX / PPTX / PDF)
// =============================================================================

#[test]
fn batch_plagiarism_detects_similar_docx_files_on_disk() {
    let (left_docx, right_docx) = lc_docs::build_demo_docx_pair().expect("demo docx pair");

    let dir = tempdir().expect("tempdir");
    let left_dir = dir.path().join("bid_a");
    let right_dir = dir.path().join("bid_b");
    fs::create_dir_all(&left_dir).expect("mkdir left");
    fs::create_dir_all(&right_dir).expect("mkdir right");

    let left_file = left_dir.join("proposal_original.docx");
    let right_file = right_dir.join("proposal_vendor_copy.docx");
    fs::write(&left_file, &left_docx).expect("write left docx");
    fs::write(&right_file, &right_docx).expect("write right docx");

    let cfg = SimilarityConfig {
        threshold: 0.30,
        ..SimilarityConfig::default()
    };

    // 1. Cross-directory batch scan automatically discovers & extracts .docx files
    let report = compare_batch_directories(
        &[CodeSource::path(&left_dir)],
        &[CodeSource::path(&right_dir)],
        &cfg,
        None,
        None,
    )
    .expect("batch compare docx directories");

    assert_eq!(report.left_file_count, 1);
    assert_eq!(report.right_file_count, 1);
    assert!(
        !report.matches.is_empty(),
        "expected similar .docx files to produce a plagiarism match"
    );
    let top = &report.matches[0];
    assert!(
        top.breakdown.overall >= 0.50,
        "expected high similarity between revised contract DOCX files, got {:.3}",
        top.breakdown.overall
    );
    assert!(!top.passages.is_empty(), "expected matched passages from extracted DOCX text");
    assert_eq!(top.left_digest.byte_len, left_docx.len() as u64);
    assert_eq!(top.right_digest.byte_len, right_docx.len() as u64);

    // 2. Direct single-file CodeSource::Path on .docx files works identically
    let direct = compare_batch_directories(
        &[CodeSource::path(&left_file)],
        &[CodeSource::path(&right_file)],
        &cfg,
        None,
        None,
    )
    .expect("direct single-file docx compare");
    assert_eq!(direct.matches.len(), 1);
    assert!(direct.matches[0].breakdown.overall >= 0.50);
}

#[test]
fn batch_plagiarism_ingests_pptx_and_pdf_from_directories_and_zip_archives() {
    let (pptx_left, pptx_right) = lc_docs::build_demo_pptx_pair().expect("demo pptx pair");
    let (pdf_left, pdf_right) = lc_docs::build_demo_pdf_pair().expect("demo pdf pair");

    let dir = tempdir().expect("tempdir");
    let left_dir = dir.path().join("submissions_left");
    fs::create_dir_all(&left_dir).expect("mkdir left");
    fs::write(left_dir.join("review_deck.pptx"), &pptx_left).expect("write pptx");
    fs::write(left_dir.join("audit_report.pdf"), &pdf_left).expect("write pdf");

    // Pack the right-hand PPTX & PDF inside a ZIP archive to verify ZIP ingestion too!
    let zip_path = dir.path().join("submissions_right.zip");
    {
        let file = fs::File::create(&zip_path).expect("create zip");
        let mut zip = ZipWriter::new(file);
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        zip.start_file("nested/review_deck_copy.pptx", opts)
            .expect("start pptx");
        zip.write_all(&pptx_right).expect("write pptx zip");
        zip.start_file("nested/audit_report_copy.pdf", opts)
            .expect("start pdf");
        zip.write_all(&pdf_right).expect("write pdf zip");
        zip.finish().expect("finish zip");
    }

    let cfg = SimilarityConfig {
        threshold: 0.25,
        ..SimilarityConfig::default()
    };
    let report = compare_batch_directories(
        &[CodeSource::path(&left_dir)],
        &[CodeSource::zip_file(&zip_path)],
        &cfg,
        None,
        None,
    )
    .expect("batch compare pptx+pdf dir vs zip");

    assert_eq!(report.left_file_count, 2);
    assert_eq!(report.right_file_count, 2);
    assert!(
        report
            .matches
            .iter()
            .any(|m| m.left_id.ends_with(".pptx") && m.right_id.ends_with(".pptx") && m.breakdown.overall >= 0.40),
        "expected PPTX pair match in batch report: {:?}",
        report
            .matches
            .iter()
            .map(|m| (&m.left_id, &m.right_id, m.breakdown.overall))
            .collect::<Vec<_>>()
    );
    assert!(
        report
            .matches
            .iter()
            .any(|m| m.left_id.ends_with(".pdf") && m.right_id.ends_with(".pdf") && m.breakdown.overall >= 0.40),
        "expected PDF pair match in batch report"
    );
}

// =============================================================================
// 12. Universal Archive Ingestion (TAR*, 7z, RAR5, .gz/.xz/.zst, GBK ZIP, OCI)
// =============================================================================

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320u32 & mask);
        }
    }
    !crc
}

fn build_tar_bytes(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut builder = tar::Builder::new(Vec::new());
    for &(name, data) in entries {
        let mut header = tar::Header::new_gnu();
        header.set_size(data.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        builder
            .append_data(&mut header, name, data)
            .expect("append tar entry");
    }
    builder.into_inner().expect("finish tar")
}

fn gzip_bytes(data: &[u8]) -> Vec<u8> {
    use flate2::Compression;
    use flate2::write::GzEncoder;

    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(data).expect("gzip write");
    enc.finish().expect("gzip finish")
}

fn xz_bytes(data: &[u8]) -> Vec<u8> {
    let mut writer =
        lzma_rust2::XzWriter::new(Vec::new(), lzma_rust2::XzOptions::default()).expect("xz init");
    writer.write_all(data).expect("xz write");
    writer.finish().expect("xz finish")
}

fn zstd_bytes(data: &[u8]) -> Vec<u8> {
    ruzstd::encoding::compress_to_vec(data, ruzstd::encoding::CompressionLevel::Fastest)
}

/// Build a minimal valid ZIP (stored, UTF-8 bit 11 CLEARED) with arbitrary raw filename bytes
/// (e.g., GBK/GB18030 Chinese Windows ZIP filenames).
fn build_raw_name_zip_bytes(raw_filename: &[u8], payload: &[u8]) -> Vec<u8> {
    let crc = crc32_ieee(payload);
    let len = payload.len() as u32;
    let name_len = raw_filename.len() as u16;

    let mut out = Vec::new();
    // Local file header
    out.extend_from_slice(&0x0403_4B50u32.to_le_bytes());
    out.extend_from_slice(&20u16.to_le_bytes()); // version needed
    out.extend_from_slice(&0u16.to_le_bytes()); // flags = 0 (UTF-8 flag NOT set!)
    out.extend_from_slice(&0u16.to_le_bytes()); // method = Store
    out.extend_from_slice(&0u16.to_le_bytes()); // mod time
    out.extend_from_slice(&0u16.to_le_bytes()); // mod date
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&name_len.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // extra len
    out.extend_from_slice(raw_filename);
    out.extend_from_slice(payload);

    let cd_offset = out.len() as u32;
    // Central directory header
    out.extend_from_slice(&0x0201_4B50u32.to_le_bytes());
    out.extend_from_slice(&20u16.to_le_bytes()); // version made by
    out.extend_from_slice(&20u16.to_le_bytes()); // version needed
    out.extend_from_slice(&0u16.to_le_bytes()); // flags = 0 (UTF-8 flag NOT set!)
    out.extend_from_slice(&0u16.to_le_bytes()); // method = Store
    out.extend_from_slice(&0u16.to_le_bytes()); // mod time
    out.extend_from_slice(&0u16.to_le_bytes()); // mod date
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&name_len.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // extra len
    out.extend_from_slice(&0u16.to_le_bytes()); // comment len
    out.extend_from_slice(&0u16.to_le_bytes()); // disk number
    out.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
    out.extend_from_slice(&0u32.to_le_bytes()); // external attrs
    out.extend_from_slice(&0u32.to_le_bytes()); // local header offset
    out.extend_from_slice(raw_filename);

    let cd_size = out.len() as u32 - cd_offset;
    // End of central directory
    out.extend_from_slice(&0x0605_4B50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // disk num
    out.extend_from_slice(&0u16.to_le_bytes()); // cd start disk
    out.extend_from_slice(&1u16.to_le_bytes()); // entries on disk
    out.extend_from_slice(&1u16.to_le_bytes()); // total entries
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // comment len
    out
}

fn rar5_vint(mut v: u64) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let mut byte = (v & 0x7F) as u8;
        v >>= 7;
        if v != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if v == 0 {
            break;
        }
    }
    out
}

fn rar5_block(header_type: u64, common_flags: u64, data_size: Option<u64>, type_body: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&rar5_vint(header_type));
    body.extend_from_slice(&rar5_vint(common_flags));
    if let Some(ds) = data_size {
        body.extend_from_slice(&rar5_vint(ds));
    }
    body.extend_from_slice(type_body);
    let size_bytes = rar5_vint(body.len() as u64);
    let mut crc_input = Vec::with_capacity(size_bytes.len() + body.len());
    crc_input.extend_from_slice(&size_bytes);
    crc_input.extend_from_slice(&body);
    let crc = crc32_ieee(&crc_input);

    let mut out = Vec::new();
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&size_bytes);
    out.extend_from_slice(&body);
    out
}

fn build_stored_rar5_bytes(filename: &str, content: &[u8]) -> Vec<u8> {
    let mut archive = Vec::new();
    archive.extend_from_slice(&[0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x01, 0x00]); // RAR5 sig
    archive.extend_from_slice(&rar5_block(1, 0, None, &rar5_vint(0))); // Main header

    let data_crc = crc32_ieee(content);
    let mut file_body = Vec::new();
    file_body.extend_from_slice(&rar5_vint(0x0004)); // CRC32_PRESENT
    file_body.extend_from_slice(&rar5_vint(content.len() as u64)); // unpacked_size
    file_body.extend_from_slice(&rar5_vint(0o644)); // attributes
    file_body.extend_from_slice(&data_crc.to_le_bytes()); // data CRC32
    file_body.extend_from_slice(&rar5_vint(0)); // compression info: store
    file_body.extend_from_slice(&rar5_vint(1)); // host_os: Unix
    file_body.extend_from_slice(&rar5_vint(filename.len() as u64));
    file_body.extend_from_slice(filename.as_bytes());

    archive.extend_from_slice(&rar5_block(2, 0x0002, Some(content.len() as u64), &file_body));
    archive.extend_from_slice(content);
    archive.extend_from_slice(&rar5_block(5, 0, None, &rar5_vint(0))); // End header
    archive
}

/// Deterministic real `.tar.bz2` fixture containing `src/checksum.rs` (328 bytes, generated with bzip2).
const SAMPLE_TAR_BZ2: &[u8] = &[
    0x42, 0x5A, 0x68, 0x39, 0x31, 0x41, 0x59, 0x26, 0x53, 0x59, 0x20, 0x56, 0x6C, 0x58, 0x00, 0x01,
    0x07, 0x5F, 0x88, 0xCC, 0x90, 0x41, 0x67, 0xFF, 0x9B, 0x20, 0x00, 0x20, 0x0B, 0xFF, 0xEF, 0xDF,
    0xCA, 0x02, 0x00, 0x08, 0x08, 0x30, 0x01, 0x1B, 0x66, 0xC8, 0x69, 0x02, 0x41, 0x93, 0xD3, 0x6A,
    0x99, 0x01, 0xA6, 0x40, 0x69, 0xEA, 0x1E, 0xA0, 0x01, 0xA0, 0x1A, 0x29, 0xA3, 0x13, 0x20, 0x35,
    0x19, 0x06, 0x80, 0x01, 0xA0, 0x00, 0x69, 0x90, 0x4A, 0x25, 0x32, 0x3D, 0x20, 0xD1, 0x91, 0xE9,
    0x1A, 0x00, 0x34, 0x00, 0x0D, 0x34, 0x34, 0xD3, 0xC4, 0x35, 0x2A, 0xA2, 0x01, 0x61, 0xE0, 0x04,
    0x24, 0xF2, 0xE6, 0x8E, 0xB5, 0x05, 0x82, 0xD8, 0x8A, 0x22, 0x03, 0x11, 0x88, 0xB4, 0xE3, 0x5A,
    0x55, 0x83, 0x01, 0xBA, 0x02, 0x20, 0x51, 0x90, 0x15, 0x5F, 0x93, 0x52, 0x5B, 0x95, 0x19, 0xB8,
    0x56, 0x40, 0xD3, 0xFA, 0xB7, 0x95, 0xF1, 0x67, 0xE9, 0x07, 0x12, 0x3A, 0x3E, 0xD9, 0x2A, 0x56,
    0xB6, 0x53, 0x78, 0x3A, 0xF9, 0xF7, 0x6A, 0x58, 0x3C, 0x3E, 0xEB, 0xD5, 0xAC, 0x3C, 0x2F, 0x14,
    0x2D, 0xCA, 0x72, 0xDC, 0x91, 0x69, 0xE9, 0x11, 0x82, 0x46, 0x54, 0x82, 0x10, 0x49, 0x0D, 0x8D,
    0x66, 0xA7, 0x5A, 0x52, 0x80, 0x35, 0xFB, 0x02, 0xB9, 0xD4, 0xB7, 0xF3, 0xE4, 0x51, 0xDE, 0x90,
    0x4F, 0x33, 0x11, 0x30, 0xA9, 0xC0, 0x55, 0x04, 0xE4, 0x69, 0x47, 0x0A, 0x18, 0x4B, 0xEC, 0x54,
    0x22, 0x23, 0x16, 0x1A, 0x53, 0x43, 0x55, 0x06, 0x29, 0x2B, 0x1F, 0xEF, 0x00, 0x46, 0x2A, 0x4E,
    0x50, 0x34, 0x0A, 0x08, 0x9F, 0x45, 0xC2, 0x93, 0x3E, 0x4E, 0xB3, 0x42, 0x3C, 0x43, 0x66, 0x59,
    0xDB, 0xB8, 0x0D, 0xA3, 0x40, 0x7E, 0x0B, 0x04, 0x27, 0x89, 0x12, 0x46, 0x16, 0x23, 0xA3, 0x4B,
    0x19, 0x65, 0x01, 0x32, 0x99, 0x9B, 0x42, 0xCF, 0x8B, 0x9C, 0x41, 0x2F, 0x20, 0xE6, 0x25, 0x95,
    0xC6, 0xC4, 0xDA, 0x47, 0x4C, 0xB1, 0xC4, 0xE0, 0xD8, 0x54, 0x1F, 0x2B, 0x92, 0xF2, 0x8E, 0x87,
    0x3D, 0x70, 0x50, 0x4C, 0xD1, 0x11, 0x48, 0xD0, 0x04, 0xE4, 0x95, 0x95, 0xB1, 0xE0, 0x24, 0x80,
    0xC5, 0x2D, 0x4F, 0x36, 0x27, 0x26, 0x63, 0x84, 0x23, 0xE9, 0x43, 0x80, 0x43, 0xF8, 0xBB, 0x92,
    0x29, 0xC2, 0x84, 0x81, 0x02, 0xB3, 0x62, 0xC0,
];

#[test]
fn default_extension_filter_accepts_all_forensic_code_web_config_and_doc_types() {
    let required_text_exts = [
        "sql", "js", "jsx", "mjs", "cjs", "ts", "tsx", "vue", "html", "htm", "css", "scss",
        "less", "java", "kt", "kts", "xml", "yml", "yaml", "json", "properties", "conf", "sh",
        "py", "go", "rs", "c", "h", "cpp", "cs", "php", "rb", "swift", "dart", "md", "txt",
    ];
    for ext in required_text_exts {
        assert!(
            SourceLanguage::is_default_scannable_extension(ext),
            "expected .{ext} to be accepted by default"
        );
    }

    // Verify all of them plus .docx/.pptx/.pdf are actually collected in a default directory scan.
    let dir = tempdir().expect("tempdir");
    let body = "function verifyRule(a, b) { const total = a + b * 7; return total > 42 ? total : 0; }\n";
    for ext in required_text_exts {
        fs::write(dir.path().join(format!("sample.{ext}")), body).expect("write sample");
    }
    let (docx, _) = lc_docs::build_demo_docx_pair().expect("demo docx");
    let (pptx, _) = lc_docs::build_demo_pptx_pair().expect("demo pptx");
    let (pdf, _) = lc_docs::build_demo_pdf_pair().expect("demo pdf");
    fs::write(dir.path().join("doc.docx"), docx).expect("write docx");
    fs::write(dir.path().join("deck.pptx"), pptx).expect("write pptx");
    fs::write(dir.path().join("report.pdf"), pdf).expect("write pdf");

    let report = compare_corpus_all_pairs(
        &[CodeSource::path(dir.path())],
        &SimilarityConfig::default(),
        None,
        None,
    )
    .expect("scan all default extensions");

    assert_eq!(
        report.left_file_count,
        required_text_exts.len() + 3,
        "all 36 text/code/config extensions + 3 Office/PDF extensions must be collected; skipped={:?}",
        report.skipped_files
    );
}

#[test]
fn tar_family_archives_plagiarism_detection() {
    let orig_code = "\
pub fn rolling_checksum(values: &[u32], seed: u32) -> u32 {
    let mut state = seed ^ 0xA5A5_5A5A;
    for (idx, &item) in values.iter().enumerate() {
        let mixed = item.wrapping_mul(31).wrapping_add(idx as u32);
        state = state.rotate_left(5) ^ mixed;
    }
    if state == 0 {
        return seed.wrapping_add(1);
    }
    state ^ (state >> 16)
}
";
    let renamed_copy = "\
// Renamed clone for archive plagiarism test
pub fn compute_digest_v2(items: &[u32], init: u32) -> u32 {
    let mut acc = init ^ 0xA5A5_5A5A;
    for (pos, &val) in items.iter().enumerate() {
        let term = val.wrapping_mul(31).wrapping_add(pos as u32);
        acc = acc.rotate_left(5) ^ term;
    }
    if acc == 0 {
        return init.wrapping_add(1);
    }
    acc ^ (acc >> 16)
}
";

    let raw_tar = build_tar_bytes(&[("src/checksum.rs", orig_code.as_bytes())]);
    let dir = tempdir().expect("tempdir");

    let tar_path = dir.path().join("pkg.tar");
    let tgz_path = dir.path().join("pkg.tar.gz");
    let tbz2_path = dir.path().join("pkg.tar.bz2");
    let txz_path = dir.path().join("pkg.tar.xz");
    let tzst_path = dir.path().join("pkg.tar.zst");

    fs::write(&tar_path, &raw_tar).expect("write .tar");
    fs::write(&tgz_path, gzip_bytes(&raw_tar)).expect("write .tar.gz");
    fs::write(&tbz2_path, SAMPLE_TAR_BZ2).expect("write .tar.bz2");
    fs::write(&txz_path, xz_bytes(&raw_tar)).expect("write .tar.xz");
    fs::write(&tzst_path, zstd_bytes(&raw_tar)).expect("write .tar.zst");

    let cfg = SimilarityConfig::default();

    for archive_path in [&tar_path, &tgz_path, &tbz2_path, &txz_path, &tzst_path] {
        // Test BOTH `CodeSource::ArchiveFile` AND auto-dispatch via `CodeSource::Path`!
        for source in [
            CodeSource::archive_file(archive_path),
            CodeSource::path(archive_path),
        ] {
            let report = compare_batch_directories(
                &[CodeSource::memory("clone.rs", renamed_copy, Some("rs"))],
                &[source],
                &cfg,
                None,
                None,
            )
            .expect("tar family batch scan");

            assert_eq!(
                report.right_file_count,
                1,
                "expected 1 extracted source file from {}, skipped={:?}",
                archive_path.display(),
                report.skipped_files
            );
            assert_eq!(
                report.matches.len(),
                1,
                "expected match for {}",
                archive_path.display()
            );
            assert!(
                report.matches[0].breakdown.overall >= 0.80,
                "expected Critical similarity for {}, got {:.3}",
                archive_path.display(),
                report.matches[0].breakdown.overall
            );
        }
    }
}

#[test]
fn seven_z_and_rar5_archives_plagiarism_detection() {
    let orig_py = r#"
def rebalance_portfolio(holdings, target_weights, cash_reserve):
    total_value = cash_reserve
    for sym, shares, price in holdings:
        total_value += shares * price
    orders = []
    for sym, shares, price in holdings:
        desired = total_value * target_weights.get(sym, 0.0)
        delta = desired - shares * price
        if abs(delta) >= price * 0.5:
            orders.append((sym, round(delta / price, 2)))
    return orders
"#;
    let renamed_py = r#"
def adjust_positions(assets, ratios, liquidity):
    equity = liquidity
    for ticker, qty, quote in assets:
        equity += qty * quote
    trades = []
    for ticker, qty, quote in assets:
        goal = equity * ratios.get(ticker, 0.0)
        diff = goal - qty * quote
        if abs(diff) >= quote * 0.5:
            trades.append((ticker, round(diff / quote, 2)))
    return trades
"#;

    let dir = tempdir().expect("tempdir");

    // 1. Build a real .7z archive via sevenz-rust2
    let sevenz_path = dir.path().join("portfolio.7z");
    {
        let mut writer =
            sevenz_rust2::ArchiveWriter::create(&sevenz_path).expect("create 7z writer");
        let entry = sevenz_rust2::ArchiveEntry::new_file("quant/rebalance.py");
        writer
            .push_archive_entry(entry, Some(orig_py.as_bytes()))
            .expect("push 7z entry");
        writer.finish().expect("finish 7z");
    }

    // 2. Build a real RAR5 archive
    let rar_path = dir.path().join("portfolio.rar");
    fs::write(
        &rar_path,
        build_stored_rar5_bytes("quant/rebalance.py", orig_py.as_bytes()),
    )
    .expect("write rar5");

    let cfg = SimilarityConfig::default();
    for archive_path in [&sevenz_path, &rar_path] {
        let report = compare_batch_directories(
            &[CodeSource::memory("adjust.py", renamed_py, Some("py"))],
            &[CodeSource::path(archive_path)],
            &cfg,
            None,
            None,
        )
        .expect("7z/rar batch scan");

        assert_eq!(
            report.right_file_count,
            1,
            "expected 1 file from {}, skipped={:?}",
            archive_path.display(),
            report.skipped_files
        );
        assert_eq!(report.matches.len(), 1);
        assert!(
            report.matches[0].breakdown.overall >= 0.75,
            "expected high similarity for {}, got {:.3}",
            archive_path.display(),
            report.matches[0].breakdown.overall
        );
        assert_eq!(report.matches[0].right_language, SourceLanguage::Python);
    }
}

#[test]
fn nested_gzip_web_bundles_inside_zip_and_single_compressed_files() {
    let orig_js = r#"
export function buildAttendanceGrid(records, monthDays, holidaySet) {
    const matrix = [];
    for (const emp of records) {
        const row = { id: emp.uid, name: emp.fullName, cells: [] };
        for (let day = 1; day <= monthDays; day++) {
            const key = `${emp.uid}-${day}`;
            if (holidaySet.has(day)) {
                row.cells.push("HOLIDAY");
            } else if (emp.punches && emp.punches[key]) {
                row.cells.push(emp.punches[key].status);
            } else {
                row.cells.push("ABSENT");
            }
        }
        matrix.push(row);
    }
    return matrix;
}
"#;
    let renamed_js = r#"
export function renderCheckinTable(staffList, totalDays, offDays) {
    const grid = [];
    for (const member of staffList) {
        const item = { id: member.code, name: member.label, cells: [] };
        for (let d = 1; d <= totalDays; d++) {
            const k = `${member.code}-${d}`;
            if (offDays.has(d)) {
                item.cells.push("OFF");
            } else if (member.logs && member.logs[k]) {
                item.cells.push(member.logs[k].state);
            } else {
                item.cells.push("MISS");
            }
        }
        grid.push(item);
    }
    return grid;
}
"#;
    let html_doc = r#"<!DOCTYPE html>
<html lang="zh-CN">
<head><meta charset="utf-8"><title>Attendance Portal</title></head>
<body><div id="app" data-theme="light"><h1>Dashboard</h1><script src="/static/js/app.js"></script></div></body>
</html>
"#;

    let dir = tempdir().expect("tempdir");

    // Pack standalone `.html.gz` + standalone `.js.gz` (no plain sibling), an identical pre-compressed
    // sibling pair (`attendance-A1B2.js` + `attendance-A1B2.js.gz`), and a diverging sibling pair!
    let js_gz = gzip_bytes(orig_js.as_bytes());
    let renamed_js_gz = gzip_bytes(renamed_js.as_bytes());
    let html_gz = gzip_bytes(html_doc.as_bytes());
    let zip_bytes = build_zip_bytes(&[
        ("html/index.html.gz", &html_gz),
        ("html/static/js/standalone-C3D4.js.gz", &js_gz),
        ("html/static/js/attendance-A1B2.js.gz", &js_gz),
        ("html/static/js/attendance-A1B2.js", orig_js.as_bytes()),
        ("html/static/js/diverging-E5F6.js", orig_js.as_bytes()),
        ("html/static/js/diverging-E5F6.js.gz", &renamed_js_gz),
    ]);
    let zip_path = dir.path().join("web_bundle.zip");
    fs::write(&zip_path, &zip_bytes).expect("write zip");

    // Also create standalone `.js.gz`, `.js.xz`, `.js.zst` files on disk.
    let single_gz = dir.path().join("bundle.js.gz");
    let single_xz = dir.path().join("bundle.js.xz");
    let single_zst = dir.path().join("bundle.js.zst");
    fs::write(&single_gz, gzip_bytes(renamed_js.as_bytes())).expect("write .js.gz");
    fs::write(&single_xz, xz_bytes(renamed_js.as_bytes())).expect("write .js.xz");
    fs::write(&single_zst, zstd_bytes(renamed_js.as_bytes())).expect("write .js.zst");

    let cfg = SimilarityConfig::default();

    // Compare standalone `.js.gz` against `web_bundle.zip`!
    let report = compare_batch_directories(
        &[CodeSource::path(&single_gz)],
        &[CodeSource::path(&zip_path)],
        &cfg,
        None,
        None,
    )
    .expect("single .js.gz vs zip with nested .js.gz");

    assert_eq!(report.left_file_count, 1);
    assert_eq!(
        report.right_file_count, 5,
        "expected identical attendance-A1B2.js.gz sibling deduplicated while keeping index.html.gz, standalone.js.gz, attendance.js, and both diverging files"
    );
    // Identical pre-compressed sibling must be recorded in skipped_files and NOT duplicated in manifest.
    assert!(
        report
            .skipped_files
            .iter()
            .any(|s| s.contains("attendance-A1B2.js.gz!") && s.contains("sibling")),
        "expected identical pre-compressed sibling skip record: {:?}",
        report.skipped_files
    );
    assert!(
        !report
            .evidence_manifest
            .iter()
            .any(|e| e.id.contains("attendance-A1B2.js.gz!")),
        "identical pre-compressed sibling should not be duplicated in manifest"
    );
    // Verify inner language inference: standalone `.js.gz` -> JavaScript, `.html.gz` -> XmlHtml,
    // and diverging `.js.gz` -> retained!
    assert!(
        report.evidence_manifest.iter().any(|e| {
            e.id.contains("standalone-C3D4.js.gz!") && e.language == SourceLanguage::JavaScript
        }),
        "expected standalone nested .js.gz to infer JavaScript language: {:?}",
        report.evidence_manifest
    );
    assert!(
        report
            .evidence_manifest
            .iter()
            .any(|e| e.id.contains("diverging-E5F6.js.gz!") && e.language == SourceLanguage::JavaScript),
        "expected diverging .js.gz sibling to be retained"
    );
    assert!(
        report
            .evidence_manifest
            .iter()
            .any(|e| e.id.contains("index.html.gz!") && e.language == SourceLanguage::XmlHtml),
        "expected nested .html.gz to infer XmlHtml language"
    );
    assert!(
        report
            .matches
            .iter()
            .any(|m| m.right_id.contains("standalone-C3D4.js.gz!") && m.breakdown.overall >= 0.75),
        "expected high similarity match against decompressed nested .js.gz: {:?}",
        report.matches
    );

    // Verify standalone `.js.xz` and `.js.zst` also decompress and match!
    for single_path in [&single_xz, &single_zst] {
        let single_rep = compare_batch_directories(
            &[CodeSource::path(single_path)],
            &[CodeSource::memory("orig.js", orig_js, Some("js"))],
            &cfg,
            None,
            None,
        )
        .expect("single compressed stream compare");
        assert_eq!(single_rep.left_file_count, 1);
        assert_eq!(single_rep.matches.len(), 1);
        assert!(single_rep.matches[0].breakdown.overall >= 0.75);
        assert_eq!(single_rep.matches[0].left_language, SourceLanguage::JavaScript);
    }
}

#[test]
fn gbk_encoded_zip_filename_decodes_cleanly_to_chinese_utf8() {
    let notes = "\
脱壳说明文档：
1. classes.dex 包含主应用启动与核心认证逻辑。
2. classes2.dex 包含网络请求拦截器与本地缓存服务。
3. classes3.dex 包含考勤定位与打卡上报模块。
请使用反编译工具核对包名与接口签名一致性。
";
    let (gbk_name, _, had_errors) = encoding_rs::GB18030.encode("说明.txt");
    assert!(!had_errors);
    assert!(
        std::str::from_utf8(&gbk_name).is_err(),
        "GBK-encoded '说明.txt' must not be valid UTF-8"
    );

    let zip_bytes = build_raw_name_zip_bytes(&gbk_name, notes.as_bytes());
    let dir = tempdir().expect("tempdir");
    let zip_path = dir.path().join("gbk_sample.zip");
    fs::write(&zip_path, &zip_bytes).expect("write gbk zip");

    let report = compare_batch_directories(
        &[CodeSource::path(&zip_path)],
        &[CodeSource::memory("说明.txt", notes, Some("txt"))],
        &SimilarityConfig::default(),
        None,
        None,
    )
    .expect("gbk zip scan");

    assert_eq!(report.left_file_count, 1);
    assert_eq!(report.matches.len(), 1);
    assert!(
        report.matches[0].left_id.contains("说明.txt"),
        "expected GBK filename decoded cleanly to '说明.txt', got '{}'",
        report.matches[0].left_id
    );
    assert!(report.matches[0].breakdown.overall >= 0.99);
}

#[test]
fn docker_oci_tar_and_extracted_oci_directory_streaming_plagiarism_detection() {
    let nginx_conf = r#"
server {
    listen 80;
    server_name attendance.internal;
    gzip on;
    gzip_static on;
    location / {
        root /usr/share/nginx/html;
        try_files $uri $uri/ /index.html;
    }
    location /prod-api/ {
        proxy_pass http://yb-backend:8080/;
        proxy_set_header Host $http_host;
        proxy_set_header X-Real-IP $remote_addr;
    }
}
"#;
    let init_sql = r#"
CREATE TABLE sys_attendance_record (
    record_id BIGINT NOT NULL AUTO_INCREMENT,
    user_id BIGINT NOT NULL,
    dept_id BIGINT DEFAULT NULL,
    check_in_time DATETIME NOT NULL,
    check_out_time DATETIME DEFAULT NULL,
    location_lat DECIMAL(10, 6) DEFAULT NULL,
    location_lng DECIMAL(10, 6) DEFAULT NULL,
    status CHAR(1) DEFAULT '0',
    PRIMARY KEY (record_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
"#;
    let app_js = r#"
export function verifyCheckinFence(lat, lng, centerLat, centerLng, radiusMeters) {
    const earthRadius = 6371000;
    const toRad = (deg) => (deg * Math.PI) / 180;
    const dLat = toRad(lat - centerLat);
    const dLng = toRad(lng - centerLng);
    const a =
        Math.sin(dLat / 2) * Math.sin(dLat / 2) +
        Math.cos(toRad(centerLat)) *
            Math.cos(toRad(lat)) *
            Math.sin(dLng / 2) *
            Math.sin(dLng / 2);
    const dist = 2 * earthRadius * Math.atan2(Math.sqrt(a), Math.sqrt(1 - a));
    return dist <= radiusMeters;
}
"#;

    // Layer 1: UNCOMPRESSED TAR containing nginx.conf, app.js.gz, and a 256 KiB ELF binary blob.
    let mut fake_elf = vec![0x7F, b'E', b'L', b'F', 2, 1, 1, 0];
    fake_elf.resize(256 * 1024, 0u8);
    let app_js_gz = gzip_bytes(app_js.as_bytes());
    let layer1_tar = build_tar_bytes(&[
        ("etc/nginx/conf.d/default.conf", nginx_conf.as_bytes()),
        ("usr/share/nginx/html/static/js/fence.js.gz", &app_js_gz),
        ("usr/sbin/nginx", &fake_elf),
    ]);

    // Layer 2: GZIP-COMPRESSED TAR containing init.sql.
    let layer2_tar_gz = gzip_bytes(&build_tar_bytes(&[
        ("docker-entrypoint-initdb.d/init.sql", init_sql.as_bytes()),
    ]));

    let oci_layout = br#"{"imageLayoutVersion":"1.0.0"}"#;
    let config_blob = br#"{"architecture":"amd64","os":"linux"}"#;
    let manifest = br#"[{"Config":"blobs/sha256/0000config","Layers":["blobs/sha256/1111layer1","blobs/sha256/2222layer2"]}]"#;

    let oci_tar = build_tar_bytes(&[
        ("oci-layout", oci_layout),
        ("manifest.json", manifest),
        ("blobs/sha256/0000config", config_blob),
        ("blobs/sha256/1111layer1", &layer1_tar),
        ("blobs/sha256/2222layer2", &layer2_tar_gz),
    ]);

    let dir = tempdir().expect("tempdir");
    let oci_tar_path = dir.path().join("service-image-1.0.tar");
    fs::write(&oci_tar_path, &oci_tar).expect("write OCI tar");

    // Also materialize the extracted OCI directory layout on disk!
    let extracted_dir = dir.path().join("service-image-1.0");
    fs::create_dir_all(extracted_dir.join("blobs/sha256")).expect("mkdir blobs");
    fs::write(extracted_dir.join("oci-layout"), oci_layout).expect("write oci-layout");
    fs::write(extracted_dir.join("manifest.json"), manifest).expect("write manifest");
    fs::write(extracted_dir.join("blobs/sha256/0000config"), config_blob).expect("write cfg");
    fs::write(extracted_dir.join("blobs/sha256/1111layer1"), &layer1_tar).expect("write layer1");
    fs::write(extracted_dir.join("blobs/sha256/2222layer2"), &layer2_tar_gz).expect("write layer2");

    let suspect_dir = dir.path().join("suspect");
    fs::create_dir_all(&suspect_dir).expect("mkdir suspect");
    fs::write(suspect_dir.join("copied_nginx.conf"), nginx_conf).expect("write conf");
    fs::write(suspect_dir.join("copied_fence.js"), app_js).expect("write js");
    fs::write(suspect_dir.join("copied_schema.sql"), init_sql).expect("write sql");

    let cfg = SimilarityConfig::default();

    // 1. Test streaming OCI `.tar` archive directly.
    let tar_report = compare_batch_directories(
        &[CodeSource::path(&suspect_dir)],
        &[CodeSource::path(&oci_tar_path)],
        &cfg,
        None,
        None,
    )
    .expect("OCI tar scan");

    assert!(
        tar_report
            .matches
            .iter()
            .any(|m| m.left_id.ends_with("copied_nginx.conf")
                && m.right_id.contains("default.conf")
                && m.breakdown.overall >= 0.95),
        "expected nginx default.conf match inside OCI tar: {:?}",
        tar_report
            .matches
            .iter()
            .map(|m| (&m.left_id, &m.right_id, m.breakdown.overall))
            .collect::<Vec<_>>()
    );
    assert!(
        tar_report
            .matches
            .iter()
            .any(|m| m.left_id.ends_with("copied_fence.js")
                && m.right_id.contains("fence.js.gz!fence.js")
                && m.breakdown.overall >= 0.95),
        "expected nested .js.gz match inside OCI tar layer"
    );
    assert!(
        tar_report
            .matches
            .iter()
            .any(|m| m.left_id.ends_with("copied_schema.sql")
                && m.right_id.contains("init.sql")
                && m.breakdown.overall >= 0.95),
        "expected gzip-tar layer init.sql match inside OCI tar"
    );

    // 2. Test extracted OCI directory (`oci-layout` + `blobs/sha256/*`).
    let dir_report = compare_batch_directories(
        &[CodeSource::path(&suspect_dir)],
        &[CodeSource::path(&extracted_dir)],
        &cfg,
        None,
        None,
    )
    .expect("extracted OCI dir scan");

    assert_eq!(dir_report.matches.len(), 3);
    assert!(
        dir_report
            .matches
            .iter()
            .all(|m| m.breakdown.overall >= 0.95)
    );
}

#[test]
fn jar_archive_extracts_configs_sql_and_skips_binary_classes() {
    let app_yml = "\
spring:
  application:
    name: attendance-service
  datasource:
    driver-class-name: com.mysql.cj.jdbc.Driver
    url: jdbc:mysql://db:3306/attendance_db?useUnicode=true
mybatis:
  mapperLocations: classpath*:mapper/**/*Mapper.xml
";
    let messages_props = "\
user.login.success=Login successful
user.login.locked=Account is temporarily locked after repeated failures
attendance.punch.outside=Location is outside the configured geofence radius
attendance.punch.duplicate=Duplicate punch within cooldown window
";
    let fake_class = [0xCA, 0xFE, 0xBA, 0xBE, 0x00, 0x00, 0x00, 0x3D, 0x00, 0x10];

    let jar_bytes = build_zip_bytes(&[
        ("BOOT-INF/classes/application.yml", app_yml.as_bytes()),
        ("BOOT-INF/classes/i18n/messages.properties", messages_props.as_bytes()),
        ("BOOT-INF/classes/com/example/Main.class", &fake_class),
    ]);

    let dir = tempdir().expect("tempdir");
    let jar_path = dir.path().join("service.jar");
    fs::write(&jar_path, &jar_bytes).expect("write jar");

    let report = compare_batch_directories(
        &[CodeSource::path(&jar_path)],
        &[
            CodeSource::memory("application.yml", app_yml, None),
            CodeSource::memory("messages.properties", messages_props, None),
        ],
        &SimilarityConfig::default(),
        None,
        None,
    )
    .expect("jar scan");

    assert_eq!(report.left_file_count, 2);
    assert!(
        report
            .matches
            .iter()
            .any(|m| m.left_id.contains("application.yml") && m.breakdown.overall >= 0.99)
    );
    assert!(
        report
            .matches
            .iter()
            .any(|m| m.left_id.contains("messages.properties") && m.breakdown.overall >= 0.99)
    );
}

#[test]
fn real_corpus_e_similarity_integration_smoke() {
    let corpus_root = std::path::Path::new(r"E:\相似性");
    if !corpus_root.exists() {
        return;
    }

    let cfg = SimilarityConfig::default();

    // 1. html.zip vs html.zip (contains minified .js, .js.gz, .html.gz)
    let left_html = corpus_root.join(r"样本\html.zip");
    let right_html = corpus_root.join(r"检材\html.zip");
    if left_html.is_file() && right_html.is_file() {
        let rep = compare_batch_directories(
            &[CodeSource::path(&left_html)],
            &[CodeSource::path(&right_html)],
            &cfg,
            None,
            None,
        )
        .expect("scan html.zip vs html.zip");
        eprintln!(
            "[E:\\相似性] html.zip vs html.zip: left={} right={} matches={} top={:.3} elapsed={}ms",
            rep.left_file_count,
            rep.right_file_count,
            rep.matches.len(),
            rep.matches.first().map_or(0.0, |m| m.breakdown.overall),
            rep.elapsed_ms
        );
        assert!(
            rep.left_file_count >= 10 && rep.right_file_count >= 10,
            "expected html.zip to extract web bundle files"
        );
        assert!(
            rep.skipped_files
                .iter()
                .any(|s| s.contains(".js.gz!") || s.contains(".html.gz!"))
                || rep
                    .evidence_manifest
                    .iter()
                    .any(|e| e.id.contains(".js.gz!") || e.id.contains(".html.gz!")),
            "expected .js.gz / .html.gz pre-compressed siblings in html.zip to be inspected and deduplicated cleanly"
        );
        assert!(
            rep.matches.iter().all(|m| m.passages.len() <= 20),
            "expected every match to be bounded to <= 20 coalesced passages"
        );
        assert!(
            !rep.matches.is_empty() && rep.matches[0].breakdown.overall >= 0.80,
            "expected high-similarity matches between 样本\\html.zip and 检材\\html.zip"
        );
    }

    // 2. YB-web-1.0.tar vs JC-web-1.0.tar (73 MB Docker/OCI image tar streaming!)
    let left_web_tar = corpus_root.join(r"样本\YB-web-1.0.tar");
    let right_web_tar = corpus_root.join(r"检材\JC-web-1.0.tar");
    if left_web_tar.is_file() && right_web_tar.is_file() {
        let rep = compare_batch_directories(
            &[CodeSource::path(&left_web_tar)],
            &[CodeSource::path(&right_web_tar)],
            &cfg,
            None,
            None,
        )
        .expect("scan YB-web-1.0.tar vs JC-web-1.0.tar");
        eprintln!(
            "[E:\\相似性] YB-web-1.0.tar vs JC-web-1.0.tar: left={} right={} matches={} top={:.3} elapsed={}ms",
            rep.left_file_count,
            rep.right_file_count,
            rep.matches.len(),
            rep.matches.first().map_or(0.0, |m| m.breakdown.overall),
            rep.elapsed_ms
        );
        assert!(
            rep.left_file_count >= 20 && rep.right_file_count >= 20,
            "expected OCI tar layers to yield web/nginx files"
        );
        assert!(
            rep.matches
                .iter()
                .any(|m| m.left_id.contains("nginx") && m.breakdown.overall >= 0.70),
            "expected matching nginx/web files inside OCI tar layers"
        );
    }

    // 3. attendance_db.sql vs init.sql
    let left_sql = corpus_root.join(r"样本\attendance_db.sql");
    let right_sql = corpus_root.join(r"检材\init.sql");
    if left_sql.is_file() && right_sql.is_file() {
        let rep = compare_batch_directories(
            &[CodeSource::path(&left_sql)],
            &[CodeSource::path(&right_sql)],
            &cfg,
            None,
            None,
        )
        .expect("scan attendance_db.sql vs init.sql");
        eprintln!(
            "[E:\\相似性] attendance_db.sql vs init.sql: matches={} top={:.3} elapsed={}ms",
            rep.matches.len(),
            rep.matches.first().map_or(0.0, |m| m.breakdown.overall),
            rep.elapsed_ms
        );
        assert_eq!(rep.matches.len(), 1);
        assert!(
            rep.matches[0].breakdown.overall >= 0.80,
            "expected high SQL similarity between attendance_db.sql and init.sql, got {:.3}",
            rep.matches[0].breakdown.overall
        );
    }

    // 4. 样本脱壳.zip vs 检材脱壳.zip (verifies Chinese filename decoding & binary .dex skip)
    let left_unpack = corpus_root.join(r"样本\样本脱壳.zip");
    let right_unpack = corpus_root.join(r"检材\检材脱壳.zip");
    if left_unpack.is_file() && right_unpack.is_file() {
        let rep = compare_batch_directories(
            &[CodeSource::path(&left_unpack)],
            &[CodeSource::path(&right_unpack)],
            &cfg,
            None,
            None,
        )
        .expect("scan 样本脱壳.zip vs 检材脱壳.zip");
        eprintln!(
            "[E:\\相似性] 样本脱壳.zip vs 检材脱壳.zip: left={} right={} matches={} elapsed={}ms",
            rep.left_file_count,
            rep.right_file_count,
            rep.matches.len(),
            rep.elapsed_ms
        );
        assert!(
            rep.evidence_manifest.iter().any(|e| e.id.contains("说明.txt")),
            "expected '说明.txt' decoded cleanly from 样本脱壳.zip: {:?}",
            rep.evidence_manifest
                .iter()
                .map(|e| &e.id)
                .collect::<Vec<_>>()
        );
    }

    // 5. Extracted OCI directories: 样本\YB-web-1.0 vs 检材\JC-web-1.0 (nginx conf + html)
    let left_web_dir = corpus_root.join(r"样本\YB-web-1.0");
    let right_web_dir = corpus_root.join(r"检材\JC-web-1.0");
    if left_web_dir.is_dir() && right_web_dir.is_dir() {
        let oci_cfg = SimilarityConfig {
            include_extensions: vec!["conf".into(), "html".into()],
            ..cfg.clone()
        };
        let rep = compare_batch_directories(
            &[CodeSource::path(&left_web_dir)],
            &[CodeSource::path(&right_web_dir)],
            &oci_cfg,
            None,
            None,
        )
        .expect("scan extracted OCI dir YB-web-1.0 vs JC-web-1.0");
        eprintln!(
            "[E:\\相似性] YB-web-1.0/ vs JC-web-1.0/ (conf+html): left={} right={} matches={} top={:.3} elapsed={}ms",
            rep.left_file_count,
            rep.right_file_count,
            rep.matches.len(),
            rep.matches.first().map_or(0.0, |m| m.breakdown.overall),
            rep.elapsed_ms
        );
        assert!(
            rep.matches
                .iter()
                .any(|m| m.left_id.contains("default.conf") && m.breakdown.overall >= 0.80),
            "expected nginx default.conf match in extracted OCI directory"
        );
    }
}

#[test]
fn minified_single_line_js_coalesces_passages_and_slices_utf8_safely() {
    // Build two 12 KB single-line minified JS bundles containing 40 repeated/reordered function blocks
    // plus multi-byte CJK/emoji string literals to verify coalescing, Top-20 cap, and UTF-8 slicing.
    let mut left_js = String::from("/* 头部注释🚀 */");
    let mut right_js = String::from("/* 变更注释🎯 */");
    for i in 0..40 {
        let l_fn = format!(
            "function fn_{i}(a,b,c){{const msg=\"中文消息_{i}_🚀\";let x=a*b+c+{i};if(x>10){{return msg.length+x;}}return x-1;}}"
        );
        left_js.push_str(&l_fn);
    }
    // Reverse block order on right side so runs sit on distinct diagonals (preventing diag_delta merge!).
    for i in (0..40).rev() {
        let r_fn = format!(
            "function renamed_{i}(p,q,r){{const txt=\"中文文本_{i}_🎯\";let y=p*q+r+{i};if(y>10){{return txt.length+y;}}return y-1;}}"
        );
        right_js.push_str(&r_fn);
    }
    assert!(!left_js.contains('\n') && left_js.len() > 4000);

    let cfg = SimilarityConfig {
        threshold: 0.30,
        ..SimilarityConfig::default()
    };
    let m = compare_code_pair(
        "bundle_a.min.js",
        &left_js,
        Some("js"),
        "bundle_b.min.js",
        &right_js,
        Some("js"),
        &cfg,
    );
    assert!(m.breakdown.overall >= 0.50, "got {:.3}", m.breakdown.overall);
    assert!(
        m.passages.len() == 1,
        "all single-line L1..L1 <-> R1..R1 spans must coalesce into 1 passage, got {}",
        m.passages.len()
    );
    let p = &m.passages[0];
    assert_eq!(p.left_start_line, 1);
    assert_eq!(p.left_end_line, 1);
    assert!(
        p.left_excerpt.len() <= 600 && p.right_excerpt.len() <= 600,
        "minified line excerpt must be sliced compactly around matched bytes, got left={} right={}",
        p.left_excerpt.len(),
        p.right_excerpt.len()
    );
    assert!(p.left_excerpt.contains("..."));
    assert!(p.right_excerpt.contains("..."));
}

#[test]
fn trivial_vite_svg_stubs_do_not_explode_cartesian_matrix_and_exact_still_matches() {
    let mut left_sources = Vec::new();
    let mut right_sources = Vec::new();
    for i in 0..30 {
        let l_svg = format!(
            "const t=\"data:image/svg+xml,%3csvg%20id='{i}'%3e%3cpath%20d='M{i}'/%3e%3c/svg%3e\";export{{t as default}};"
        );
        left_sources.push(CodeSource::memory(
            format!("icon_l_{i}.js"),
            l_svg.clone(),
            Some("js"),
        ));
        // Only icon 0 is byte-identical on right; icons 1..30 have different SVG payloads!
        let r_svg = if i == 0 {
            l_svg
        } else {
            format!(
                "const e=\"data:image/svg+xml,%3csvg%20id='diff_{i}'%3e%3cpath%20d='L{i}'/%3e%3c/svg%3e\";export{{e as default}};"
            )
        };
        right_sources.push(CodeSource::memory(
            format!("icon_r_{i}.js"),
            r_svg,
            Some("js"),
        ));
    }

    let cfg = SimilarityConfig {
        threshold: 0.30,
        ..SimilarityConfig::default()
    };
    let rep = compare_batch_directories(&left_sources, &right_sources, &cfg, None, None)
        .expect("stub batch scan");
    assert_eq!(rep.left_file_count, 30);
    assert_eq!(rep.right_file_count, 30);
    // Must match ONLY the single exact BLAKE3 match (icon 0), NOT 30x30 = 900 bogus stub pairs!
    assert_eq!(
        rep.matches.len(),
        1,
        "expected only 1 exact SVG stub match instead of Cartesian blowup, got {}",
        rep.matches.len()
    );
    assert!(rep.matches[0].left_id.contains("icon_l_0.js"));
    assert!(rep.matches[0].right_id.contains("icon_r_0.js"));
}

#[test]
fn inverted_index_df_pruning_and_streaming_json_writer_parity() {
    // Verify DF pruning drops boilerplate hash appearing in >64 docs while keeping rare hashes.
    let mut profiles = Vec::new();
    for i in 0..80usize {
        let code = format!(
            "pub fn common_header(x: i32) -> i32 {{ x + 1 }}\npub fn unique_fn_{i}(a: i32, b: i32) -> i32 {{ let v = a * {c1} + b * {c2}; if v > {c3} {{ v - {c1} }} else {{ v + {c2} }} }}",
            c1 = i + 1,
            c2 = i + 7,
            c3 = i + 13
        );
        let toks = tokenize(&code, SourceLanguage::Rust, TokenizerOptions::default());
        profiles.push(winnow_tokens(&toks, 5, 4));
    }
    let refs: Vec<&lc_plagiarism::WinnowProfile> = profiles.iter().collect();
    let idx = lc_plagiarism::InvertedIndex::build(&refs);
    assert!(
        idx.pruned_postings_count() >= 1,
        "expected boilerplate postings appearing in all 80 docs to be pruned"
    );

    // Verify `write_forensic_json` produces identical JSON to `export_forensic_json`.
    let report = compare_batch_directories(
        &[CodeSource::memory(
            "a.rs",
            "pub fn compute(a: i32, b: i32) -> i32 { let mut s = 0; for i in 0..a { s += i * b; } s }",
            Some("rs"),
        )],
        &[CodeSource::memory(
            "b.rs",
            "pub fn calc(x: i32, y: i32) -> i32 { let mut t = 0; for k in 0..x { t += k * y; } t }",
            Some("rs"),
        )],
        &SimilarityConfig::default(),
        None,
        None,
    )
    .expect("batch report");

    let json_str = export_forensic_json(&report).expect("export json");
    let mut streamed = Vec::new();
    lc_plagiarism::write_forensic_json(&mut streamed, &report).expect("stream json");
    assert_eq!(String::from_utf8(streamed).unwrap(), json_str);
}

#[test]
#[ignore = "Release-mode performance benchmark against E:\\相似性\\样本\\html.zip vs 检材\\html.zip at th=0.30"]
fn bench_real_corpus_html_zip_th030() {
    let left = std::path::Path::new(r"E:\相似性\样本\html.zip");
    let right = std::path::Path::new(r"E:\相似性\检材\html.zip");
    if !left.is_file() || !right.is_file() {
        return;
    }
    let cfg = SimilarityConfig {
        threshold: 0.30,
        ..SimilarityConfig::default()
    };
    let rep = compare_batch_directories(
        &[CodeSource::path(left)],
        &[CodeSource::path(right)],
        &cfg,
        None,
        None,
    )
    .expect("html.zip th=0.30");
    let total_passages: usize = rep.matches.iter().map(|m| m.passages.len()).sum();
    let max_passages: usize = rep.matches.iter().map(|m| m.passages.len()).max().unwrap_or(0);
    let json = export_forensic_json(&rep).expect("json");
    let html = export_forensic_html(&rep, ThemeId::default(), Locale::EnUs);
    eprintln!(
        "[BENCH html.zip th=0.30] left={} right={} candidates={} matches={} passages={} (max/pair={}) json={}KB html={}KB elapsed={}ms",
        rep.left_file_count,
        rep.right_file_count,
        rep.candidate_pairs_evaluated,
        rep.matches.len(),
        total_passages,
        max_passages,
        json.len() / 1024,
        html.len() / 1024,
        rep.elapsed_ms
    );
    assert!(max_passages <= 20);
    assert!(!rep.matches.is_empty());
}

#[test]
#[ignore = "Release-mode performance benchmark against E:\\相似性\\样本\\project vs 检材\\project at th=1.0"]
fn bench_real_corpus_project_th100() {
    let left = std::path::Path::new(r"E:\相似性\样本\project");
    let right = std::path::Path::new(r"E:\相似性\检材\project");
    if !left.is_dir() || !right.is_dir() {
        return;
    }
    let cfg = SimilarityConfig {
        threshold: 1.0,
        enable_ast: false,
        ..SimilarityConfig::default()
    };
    let rep = compare_batch_directories(
        &[CodeSource::path(left)],
        &[CodeSource::path(right)],
        &cfg,
        None,
        None,
    )
    .expect("project th=1.0 --no-ast");
    let total_passages: usize = rep.matches.iter().map(|m| m.passages.len()).sum();
    eprintln!(
        "[BENCH project th=1.0 --no-ast] left={} right={} candidates={} matches={} passages={} elapsed={}ms",
        rep.left_file_count,
        rep.right_file_count,
        rep.candidate_pairs_evaluated,
        rep.matches.len(),
        total_passages,
        rep.elapsed_ms
    );
    assert!(!rep.matches.is_empty());
}

#[test]
#[ignore = "Release-mode performance benchmark against E:\\相似性\\样本\\project vs 检材\\project at th=0.30"]
fn bench_real_corpus_project_th030() {
    let left = std::path::Path::new(r"E:\相似性\样本\project");
    let right = std::path::Path::new(r"E:\相似性\检材\project");
    if !left.is_dir() || !right.is_dir() {
        return;
    }
    let cfg = SimilarityConfig {
        threshold: 0.30,
        ..SimilarityConfig::default()
    };
    let rep = compare_batch_directories(
        &[CodeSource::path(left)],
        &[CodeSource::path(right)],
        &cfg,
        None,
        None,
    )
    .expect("project th=0.30");
    let total_passages: usize = rep.matches.iter().map(|m| m.passages.len()).sum();
    eprintln!(
        "[BENCH project th=0.30] left={} right={} candidates={} matches={} passages={} elapsed={}ms",
        rep.left_file_count,
        rep.right_file_count,
        rep.candidate_pairs_evaluated,
        rep.matches.len(),
        total_passages,
        rep.elapsed_ms
    );
    assert!(!rep.matches.is_empty());
}

#[test]
#[ignore = "Release-mode performance benchmark against YB-web-1.0.tar vs JC-web-1.0.tar at th=0.30"]
fn bench_real_corpus_yb_web_tar_th030() {
    let left = std::path::Path::new(r"E:\相似性\样本\YB-web-1.0.tar");
    let right = std::path::Path::new(r"E:\相似性\检材\JC-web-1.0.tar");
    if !left.is_file() || !right.is_file() {
        return;
    }
    let cfg = SimilarityConfig {
        threshold: 0.30,
        ..SimilarityConfig::default()
    };
    let rep = compare_batch_directories(
        &[CodeSource::path(left)],
        &[CodeSource::path(right)],
        &cfg,
        None,
        None,
    )
    .expect("YB-web-1.0.tar th=0.30");
    let total_passages: usize = rep.matches.iter().map(|m| m.passages.len()).sum();
    eprintln!(
        "[BENCH YB-web-1.0.tar th=0.30] left={} right={} candidates={} matches={} passages={} elapsed={}ms",
        rep.left_file_count,
        rep.right_file_count,
        rep.candidate_pairs_evaluated,
        rep.matches.len(),
        total_passages,
        rep.elapsed_ms
    );
    assert!(!rep.matches.is_empty());
}

#[test]
#[ignore = "Release-mode performance benchmark against YB-bk-1.0.tar vs JC-bk-1.0.tar at th=0.30"]
fn bench_real_corpus_yb_bk_tar_th030() {
    let left = std::path::Path::new(r"E:\相似性\样本\YB-bk-1.0.tar");
    let right = std::path::Path::new(r"E:\相似性\检材\JC-bk-1.0.tar");
    if !left.is_file() || !right.is_file() {
        return;
    }
    let cfg = SimilarityConfig {
        threshold: 0.30,
        ..SimilarityConfig::default()
    };
    let rep = compare_batch_directories(
        &[CodeSource::path(left)],
        &[CodeSource::path(right)],
        &cfg,
        None,
        None,
    )
    .expect("YB-bk-1.0.tar th=0.30");
    let total_passages: usize = rep.matches.iter().map(|m| m.passages.len()).sum();
    eprintln!(
        "[BENCH YB-bk-1.0.tar th=0.30] left={} right={} candidates={} matches={} passages={} elapsed={}ms",
        rep.left_file_count,
        rep.right_file_count,
        rep.candidate_pairs_evaluated,
        rep.matches.len(),
        total_passages,
        rep.elapsed_ms
    );
    assert!(!rep.matches.is_empty());
}


