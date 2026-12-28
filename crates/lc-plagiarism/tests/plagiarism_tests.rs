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

    let fn_tok = tokens.iter().find(|t| t.raw == "fn").unwrap();
    assert_eq!(fn_tok.kind, TokenKind::Keyword);
    assert_eq!(fn_tok.canonical, "fn");
    assert_eq!(fn_tok.line, 3);

    let ident_tok = tokens.iter().find(|t| t.raw == "compute").unwrap();
    assert_eq!(ident_tok.kind, TokenKind::Identifier);
    assert_eq!(ident_tok.canonical, "$ID");
    assert_eq!(ident_tok.line, 3);

    // Rust lifetime `'a` must NOT swallow the rest of the line as a char literal!
    let lt_tok = tokens.iter().find(|t| t.raw == "'a").unwrap();
    assert_eq!(lt_tok.line, 3);
    assert!(tokens.iter().any(|t| t.raw == "limit" && t.line == 3));

    // Raw string and char literal both canonicalize to `$STR`.
    let raw_str = tokens.iter().find(|t| t.raw.contains("raw string")).unwrap();
    assert_eq!(raw_str.canonical, "$STR");
    assert_eq!(raw_str.line, 4);

    let char_lit = tokens.iter().find(|t| t.raw == "'x'").unwrap();
    assert_eq!(char_lit.canonical, "$STR");
    assert_eq!(char_lit.line, 5);

    // Python: `#` is comment, `//` is floor division operator (NOT a comment!).
    let py_code = "# comment\ndef mid(a, b):\n    return (a + b) // 2\n";
    let py_toks = tokenize(py_code, SourceLanguage::Python, TokenizerOptions::default());
    assert!(py_toks.iter().any(|t| t.raw == "//" && t.kind == TokenKind::Operator));
    assert!(py_toks.iter().any(|t| t.raw == "2" && t.canonical == "$NUM" && t.line == 3));

    // SQL `--` comments and XML `<!-- -->` comments stripped cleanly.
    let sql_toks = tokenize(
        "-- audit query\nSELECT id FROM users WHERE score > 10;",
        SourceLanguage::Sql,
        TokenizerOptions::default(),
    );
    assert_eq!(sql_toks[0].canonical, "select");
    assert_eq!(sql_toks[0].line, 2);

    let xml_toks = tokenize(
        "<!-- hidden -->\n<node attr=\"1\">ok</node>",
        SourceLanguage::XmlHtml,
        TokenizerOptions::default(),
    );
    assert_eq!(xml_toks[0].raw, "<");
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

