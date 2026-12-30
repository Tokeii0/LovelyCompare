use std::time::Instant;

use lc_core::{
    ComparisonRules, DiffAlgorithmKind, DiffKind, EolPolicy, FileFormatRule, GrammarElementKind,
    GrammarRule, ReportDocument, ReportSection, SessionKind, export_unified_patch,
};
use lc_diff::{
    AstDiffOptions, AstLanguage, DiffError, DiffImportance, DiffOptions, DiffSide, EditableTextDoc,
    InlineTag, LineEnding, ManualAlignment, MergeOrigin, MergeRegion, MoveDetectionConfig,
    ResolveChoice, SemanticDeltaKind, SymbolKind, TextEncoding, ast_diff, ast_diff_for_path,
    build_line_detail_strip, convert_line_endings, copy_hunk_left_to_right,
    copy_hunk_right_to_left, decode_bytes, delete_hunk, detect_encoding, detect_line_ending,
    detect_moves, diff_inline_chars, diff_inline_words, diff_slices, diff_text, diff_text_default,
    diff_text_with_algorithm, encode_text, encode_text_lossy, merge_three_way,
    merge_three_way_with_algorithm, split_lines_content,
};

/// Verify that every left and right line appears exactly once in strictly ascending order
/// and that every `Unchanged` row has identical content (when rules are exact).
fn assert_valid_alignment(left: &str, right: &str, res: &lc_diff::DiffResult, exact_equal: bool) {
    let left_lines = split_lines_content(left);
    let right_lines = split_lines_content(right);
    assert_eq!(res.stats.left_lines, left_lines.len());
    assert_eq!(res.stats.right_lines, right_lines.len());

    let mut expected_l = 0usize;
    let mut expected_r = 0usize;

    for row in &res.rows {
        if let Some(l) = row.left_line {
            assert_eq!(l, expected_l, "left line indices must be contiguous and ascending");
            assert_eq!(row.left_text.as_deref(), Some(left_lines[l]));
            expected_l += 1;
        }
        if let Some(r) = row.right_line {
            assert_eq!(r, expected_r, "right line indices must be contiguous and ascending");
            assert_eq!(row.right_text.as_deref(), Some(right_lines[r]));
            expected_r += 1;
        }
        if exact_equal && row.kind == DiffKind::Unchanged {
            assert_eq!(row.left_text, row.right_text);
        }
    }

    assert_eq!(expected_l, left_lines.len());
    assert_eq!(expected_r, right_lines.len());
}

// =============================================================================
// 1. Multi-Algorithm Line Diff (Myers, Patience, Histogram)
// =============================================================================

#[test]
fn all_three_algorithms_handle_edge_cases_and_reconstruct_cleanly() {
    let cases = [
        ("", ""),
        ("hello\n", ""),
        ("", "world\n"),
        ("same\nline\n", "same\nline\n"),
        ("a\nb\nc\n", "a\nX\nc\n"),
        ("a\nb\nc\nd\n", "b\nc\ne\nf\n"),
        ("x\nx\nx\ny\nx\n", "x\nz\nx\nx\n"),
    ];

    for algo in [
        DiffAlgorithmKind::Myers,
        DiffAlgorithmKind::Patience,
        DiffAlgorithmKind::Histogram,
    ] {
        for (l, r) in cases {
            let res = diff_text_with_algorithm(l, r, algo);
            assert_eq!(res.algorithm, algo);
            assert_valid_alignment(l, r, &res, true);
            if l == r {
                assert!(res.is_identical());
                assert_eq!(res.hunks.len(), 0);
            } else {
                assert!(!res.is_identical());
                assert!(!res.hunks.is_empty());
            }
        }
    }
}

#[test]
fn randomized_property_invariants_across_myers_patience_histogram() {
    // Deterministic LCG for reproducible property testing.
    let mut seed: u64 = 0x5EED_CAFE_1234_5678;
    let mut next_u32 = || -> u32 {
        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        (seed >> 32) as u32
    };

    for trial in 0..60 {
        let alphabet = 4 + (trial % 12) as u32;
        let n = (next_u32() % 45) as usize;
        let m = (next_u32() % 45) as usize;
        let a: Vec<u32> = (0..n).map(|_| next_u32() % alphabet).collect();
        let b: Vec<u32> = (0..m).map(|_| next_u32() % alphabet).collect();

        for algo in [
            DiffAlgorithmKind::Myers,
            DiffAlgorithmKind::Patience,
            DiffAlgorithmKind::Histogram,
        ] {
            let ops = diff_slices(algo, &a, &b);
            let mut reconstructed_a = Vec::new();
            let mut reconstructed_b = Vec::new();
            let mut cur_a = 0usize;
            let mut cur_b = 0usize;

            for op in ops {
                match op {
                    lc_diff::DiffOp::Equal { left, right } => {
                        assert_eq!(left.start, cur_a);
                        assert_eq!(right.start, cur_b);
                        assert_eq!(left.len(), right.len());
                        assert_eq!(&a[left.clone()], &b[right.clone()]);
                        reconstructed_a.extend_from_slice(&a[left.clone()]);
                        reconstructed_b.extend_from_slice(&b[right.clone()]);
                        cur_a = left.end;
                        cur_b = right.end;
                    }
                    lc_diff::DiffOp::Delete { left, right_pos } => {
                        assert_eq!(left.start, cur_a);
                        assert_eq!(right_pos, cur_b);
                        reconstructed_a.extend_from_slice(&a[left.clone()]);
                        cur_a = left.end;
                    }
                    lc_diff::DiffOp::Insert { left_pos, right } => {
                        assert_eq!(left_pos, cur_a);
                        assert_eq!(right.start, cur_b);
                        reconstructed_b.extend_from_slice(&b[right.clone()]);
                        cur_b = right.end;
                    }
                    lc_diff::DiffOp::Replace { left, right } => {
                        assert_eq!(left.start, cur_a);
                        assert_eq!(right.start, cur_b);
                        reconstructed_a.extend_from_slice(&a[left.clone()]);
                        reconstructed_b.extend_from_slice(&b[right.clone()]);
                        cur_a = left.end;
                        cur_b = right.end;
                    }
                }
            }
            assert_eq!(cur_a, a.len(), "trial {trial} algo {algo:?} left length mismatch");
            assert_eq!(cur_b, b.len(), "trial {trial} algo {algo:?} right length mismatch");
            assert_eq!(reconstructed_a, a);
            assert_eq!(reconstructed_b, b);
        }
    }
}

#[test]
fn patience_and_histogram_align_repeated_brace_functions_cleanly() {
    let left = "\
fn alpha() {
    let x = 1;
}

fn gamma() {
    let z = 3;
}
";
    let right = "\
fn alpha() {
    let x = 1;
}

fn beta() {
    let y = 2;
}

fn gamma() {
    let z = 3;
}
";

    for algo in [DiffAlgorithmKind::Patience, DiffAlgorithmKind::Histogram] {
        let res = diff_text_with_algorithm(left, right, algo);
        assert_valid_alignment(left, right, &res, true);
        assert_eq!(res.hunks.len(), 1, "{algo:?} should produce a single clean insertion hunk");
        assert_eq!(res.hunks[0].kind, DiffKind::Added);
        assert_eq!(res.stats.added_lines, 4);
    }
}

#[test]
fn hunk_navigation_and_report_export_integration() {
    let left = "l1\nl2\nl3\nl4\nl5\nl6\nl7\nl8\n";
    let right = "l1\nL2\nl3\nl4\nl5\nl6\nL7\nl8\n";
    let res = diff_text_default(left, right);
    assert_eq!(res.hunks.len(), 2);

    let first = res.next_hunk(0, true).expect("first hunk");
    assert_eq!(first.id, 0);
    let second = res.next_hunk(first.row_range.start, true).expect("second hunk");
    assert_eq!(second.id, 1);
    assert!(res.next_hunk(second.row_range.start, true).is_none());

    let back = res.prev_hunk(second.row_range.start, true).expect("prev hunk");
    assert_eq!(back.id, 0);

    let report_hunks = res.to_report_hunks(1);
    assert_eq!(report_hunks.len(), 2);

    let mut doc = ReportDocument::new("Patch Test", SessionKind::TextCompare, "a.txt", "b.txt");
    doc.sections.push(ReportSection::TextDiff {
        left_path: "a.txt".into(),
        right_path: "b.txt".into(),
        hunks: report_hunks,
    });
    let patch = export_unified_patch(&doc);
    assert!(patch.contains("-l2"));
    assert!(patch.contains("+L2"));
    assert!(patch.contains("-l7"));
    assert!(patch.contains("+L7"));
}

// =============================================================================
// 2. Intra-Line Word & Character Diff + Line Detail Alignment Strip
// =============================================================================

#[test]
fn inline_word_diff_highlights_identifiers_and_cjk() {
    let left = "let timeout_ms = compute_delay(old_val);";
    let right = "let timeout_ms = compute_delay(new_val, true);";
    let inline = diff_inline_words(left, right);

    let left_reconstructed: String = inline.left_spans.iter().map(|s| s.text.as_str()).collect();
    let right_reconstructed: String = inline.right_spans.iter().map(|s| s.text.as_str()).collect();
    assert_eq!(left_reconstructed, left);
    assert_eq!(right_reconstructed, right);

    for span in &inline.left_spans {
        assert_eq!(&left[span.byte_range.clone()], span.text);
    }
    for span in &inline.right_spans {
        assert_eq!(&right[span.byte_range.clone()], span.text);
    }

    assert!(inline.left_spans.iter().any(|s| s.tag == InlineTag::Delete && s.text == "old_val"));
    assert!(inline.right_spans.iter().any(|s| s.tag == InlineTag::Insert && s.text.contains("new_val")));
    assert!(inline.similarity > 0.7 && inline.similarity < 1.0);

    // CJK characters split finely instead of marking the entire phrase changed.
    let cn = diff_inline_words("欢迎使用文件对比工具", "欢迎使用文本对比工具");
    assert!(cn.left_spans.iter().any(|s| s.tag == InlineTag::Delete && s.text == "件"));
    assert!(cn.right_spans.iter().any(|s| s.tag == InlineTag::Insert && s.text == "本"));
}

#[test]
fn line_detail_alignment_strip_preserves_columns_and_exact_characters() {
    let left = "pub fn render_view(width: u32) -> bool";
    let right = "pub fn render_canvas(width: usize) -> bool";
    let strip = build_line_detail_strip(left, right);

    assert_eq!(strip.left_cells.len(), strip.right_cells.len());

    let reconstructed_left: String = strip.left_cells.iter().filter_map(|c| c.ch).collect();
    let reconstructed_right: String = strip.right_cells.iter().filter_map(|c| c.ch).collect();
    assert_eq!(reconstructed_left, left);
    assert_eq!(reconstructed_right, right);

    assert!(strip.left_cells.iter().any(|c| c.tag == InlineTag::Equal));
    assert!(strip.left_cells.iter().any(|c| c.tag == InlineTag::Delete));
    assert!(strip.right_cells.iter().any(|c| c.tag == InlineTag::Insert));

    // Character diff wrapper agrees on spans and handles long lines safely.
    let char_diff = diff_inline_chars("abcdef", "abXYef");
    assert!(char_diff.left_spans.iter().any(|s| s.tag == InlineTag::Delete && s.text == "cd"));
    assert!(char_diff.right_spans.iter().any(|s| s.tag == InlineTag::Insert && s.text == "XY"));

    let huge_a = "a".repeat(6000) + "OLD" + &"z".repeat(6000);
    let huge_b = "a".repeat(6000) + "NEW" + &"z".repeat(6000);
    let huge_strip = build_line_detail_strip(&huge_a, &huge_b);
    assert_eq!(huge_strip.left_cells.len(), huge_strip.right_cells.len());
    assert!(huge_strip.similarity > 0.99);
}

// =============================================================================
// 3. Block Move Detection
// =============================================================================

#[test]
fn detects_exact_and_slightly_edited_moved_code_blocks() {
    let left = "\
fn relocated_helper(x: i32) -> i32 {
    let doubled = x * 2;
    let offset = doubled + 10;
    offset * 3
}

fn anchor_one() {
    println!(\"staying put 1\");
}

fn anchor_two() {
    println!(\"staying put 2\");
}

fn fuzzy_moved(name: &str) -> String {
    let trimmed = name.trim();
    let upper = trimmed.to_uppercase();
    let prefix = \"USER:\";
    format!(\"{prefix}{upper}\")
}
";

    let right = "\
fn fuzzy_moved(name: &str) -> String {
    let trimmed = name.trim();
    let upper = trimmed.to_uppercase();
    let prefix = \"ACCOUNT:\";
    format!(\"{prefix}{upper}\")
}

fn anchor_one() {
    println!(\"staying put 1\");
}

fn anchor_two() {
    println!(\"staying put 2\");
}

fn relocated_helper(x: i32) -> i32 {
    let doubled = x * 2;
    let offset = doubled + 10;
    offset * 3
}
";

    let res = diff_text_default(left, right);
    assert_valid_alignment(left, right, &res, true);
    assert!(
        res.moves.len() >= 2,
        "expected both exact and fuzzy moved functions, got {:?}",
        res.moves
    );

    let exact = res
        .moves
        .iter()
        .find(|m| m.source_range.start == 0)
        .expect("exact moved helper should be detected");
    assert!((exact.similarity - 1.0).abs() < 1e-5);
    assert!(exact.dest_range.start >= 10);

    let fuzzy = res
        .moves
        .iter()
        .find(|m| m.source_range.start >= 12)
        .expect("slightly edited moved function should be detected");
    assert!(fuzzy.similarity >= 0.75 && fuzzy.similarity < 1.0);
    assert_eq!(res.stats.moved_blocks, res.moves.len());
    assert!(res.stats.moved_lines > 0);
    assert!(res.rows.iter().any(|r| r.move_id == Some(exact.id)));
}

#[test]
fn move_detection_ignores_trivial_blocks() {
    let left = "{\n}\nfn a() {}\nfn b() {}\n";
    let right = "fn a() {}\nfn b() {}\n{\n}\n";
    let res = diff_text_default(left, right);
    let moves = detect_moves(
        &split_lines_content(left),
        &split_lines_content(right),
        &res.hunks,
        &MoveDetectionConfig::default(),
    );
    assert!(moves.is_empty(), "trivial brace blocks should not trigger move detection");
}

// =============================================================================
// 4. Manual Line Alignment
// =============================================================================

#[test]
fn manual_alignment_forces_anchor_pair_and_diffs_segments_independently() {
    let left = "header\nold_section_title\nline_a\nline_b\nfooter\n";
    let right = "header\nextra_intro\nnew_section_title\nline_a\nline_b\nfooter\n";

    let mut alignment = ManualAlignment::new();
    // Anchor left line 1 ("old_section_title") to right line 2 ("new_section_title").
    alignment.add_anchor(1, 2).expect("valid anchor");

    let opts = DiffOptions::default().with_manual_alignment(alignment);
    let res = diff_text(left, right, &opts).expect("diff with anchor");
    assert_valid_alignment(left, right, &res, true);

    let anchored_row = res
        .rows
        .iter()
        .find(|r| r.left_line == Some(1))
        .expect("left line 1 present");
    assert_eq!(anchored_row.right_line, Some(2));
    assert_eq!(anchored_row.kind, DiffKind::Modified);
    assert!(anchored_row.inline.is_some());

    // Line 0 ("header") matched before anchor; "extra_intro" is Added before anchor.
    assert!(res.rows.iter().any(|r| r.left_line.is_none() && r.right_line == Some(1)));
    // Lines after anchor ("line_a", "line_b", "footer") remain Unchanged.
    assert!(res.rows.iter().any(|r| r.left_line == Some(2) && r.right_line == Some(3) && r.kind == DiffKind::Unchanged));
}

#[test]
fn manual_alignment_rejects_crossing_and_out_of_bounds_anchors() {
    let mut alignment = ManualAlignment::new();
    alignment.add_anchor(5, 2).expect("first anchor");
    let err = alignment.add_anchor(2, 5).expect_err("crossing anchors must fail");
    assert!(matches!(err, DiffError::InvalidAnchor { .. }));

    let oob = ManualAlignment::from_pairs(vec![(10, 0)]);
    let err = diff_text("a\nb\n", "a\nb\n", &DiffOptions::default().with_manual_alignment(oob))
        .expect_err("out-of-bounds anchor must fail");
    assert!(matches!(err, DiffError::InvalidAnchor { .. }));
}

// =============================================================================
// 5. Comparison Rules & Grammar Filtering
// =============================================================================

#[test]
fn comparison_rules_classify_whitespace_blank_case_and_eol() {
    // 1. Ignore leading/trailing whitespace.
    let rules = ComparisonRules {
        ignore_leading_trailing_whitespace: true,
        ..Default::default()
    };
    let res = diff_text(
        "    let x = 1;\nlet y = 2;\n",
        "let x = 1;  \nlet  y  =  2;\n",
        &DiffOptions::default().with_rules(rules),
    )
    .unwrap();
    assert_eq!(res.rows[0].importance, DiffImportance::Unimportant);
    assert_eq!(res.rows[1].importance, DiffImportance::Important);

    // 2. Ignore all whitespace + case.
    let rules = ComparisonRules {
        ignore_whitespace: true,
        ignore_case: true,
        ..Default::default()
    };
    let res = diff_text(
        "SELECT id, name FROM users;\n",
        "select id,name from USERS;\n",
        &DiffOptions::default().with_rules(rules),
    )
    .unwrap();
    assert!(res.is_semantically_identical());
    assert_eq!(res.stats.unimportant_lines, 1);

    // 3. Ignore blank lines while preserving full line index coverage.
    let rules = ComparisonRules {
        ignore_blank_lines: true,
        ..Default::default()
    };
    let left_blanks = "fn a() {}\n\n\nfn b() {}\n";
    let right_blanks = "fn a() {}\nfn b() {}\n\n";
    let res = diff_text(left_blanks, right_blanks, &DiffOptions::default().with_rules(rules)).unwrap();
    assert_valid_alignment(left_blanks, right_blanks, &res, false);
    assert!(res.is_semantically_identical());

    // 4. EOL sensitive vs EOL ignored.
    let eol_strict = ComparisonRules {
        ignore_eol: false,
        eol_policy: EolPolicy::Preserve,
        ..Default::default()
    };
    let strict_res = diff_text(
        "line1\r\nline2\r\n",
        "line1\nline2\n",
        &DiffOptions::default().with_rules(eol_strict),
    )
    .unwrap();
    assert!(!strict_res.is_semantically_identical());

    let eol_ignore = ComparisonRules {
        ignore_eol: true,
        ..Default::default()
    };
    let ignore_res = diff_text(
        "line1\r\nline2\r\n",
        "line1\nline2\n",
        &DiffOptions::default().with_rules(eol_ignore),
    )
    .unwrap();
    assert!(ignore_res.is_identical());
}

#[test]
fn grammar_rules_filter_comments_and_custom_regex_while_protecting_strings() {
    let builtin = FileFormatRule::builtin_defaults();
    let rust_rule = FileFormatRule::find_for_extension(&builtin, "rs").expect("rust rule");

    let left = "\
// Copyright 2025
let url = \"https://old.example.com\";
let x = 1; /* old note */
";
    let right = "\
// Copyright 2026
let url = \"https://new.example.com\";
let x = 1; /* updated multiline
   comment */
";

    let rules = ComparisonRules {
        ignore_comments: true,
        ..Default::default()
    };
    let opts = DiffOptions::default()
        .with_rules(rules)
        .with_grammar_rules(rust_rule.grammars.clone());
    let res = diff_text(left, right, &opts).unwrap();

    // Line 0 comment change is Unimportant.
    assert_eq!(res.rows[0].importance, DiffImportance::Unimportant);
    // Line 1 string URL change MUST remain Important ("//" inside string is NOT a comment!).
    assert_eq!(res.rows[1].importance, DiffImportance::Important);
    // Line 2 & multiline comment continuation are Unimportant.
    assert_eq!(res.rows[2].importance, DiffImportance::Unimportant);
    assert_eq!(res.stats.important_hunk_count, 1);

    // Custom regex grammar rule: ignore ISO-8601 timestamps in logs.
    let ts_rule = GrammarRule {
        name: "ISO Timestamp".into(),
        kind: GrammarElementKind::Custom("timestamp".into()),
        pattern: r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z".into(),
        end_pattern: None,
        important: false,
        case_sensitive: true,
        multiline: false,
    };
    let log_res = diff_text(
        "[2026-01-01T10:00:00Z] INFO server started\n",
        "[2026-12-28T23:59:59Z] INFO server started\n",
        &DiffOptions::default().with_grammar_rules(vec![ts_rule]),
    )
    .unwrap();
    assert!(log_res.is_semantically_identical());

    // Invalid regex returns a clean typed error instead of panicking.
    let bad_rule = GrammarRule {
        name: "Broken".into(),
        kind: GrammarElementKind::Custom("broken".into()),
        pattern: "[unclosed".into(),
        end_pattern: None,
        important: false,
        case_sensitive: true,
        multiline: false,
    };
    let err = diff_text("a", "b", &DiffOptions::default().with_grammar_rules(vec![bad_rule]))
        .expect_err("invalid regex must error");
    assert!(matches!(err, DiffError::InvalidRegex { .. }));
}

// =============================================================================
// 6. Tree-sitter AST Semantic Diff (Rust, TS/JS, Python, JSON, C, Go)
// =============================================================================

#[test]
fn ast_diff_rust_classifies_all_semantic_deltas_and_hides_noise() {
    let left = r#"
use std::fmt;

// Original header comment
struct Point {
    x: f64,
    y: f64,
}

impl Point {
    fn distance(&self) -> f64 {
        (self.x * self.x + self.y * self.y).sqrt()
    }

    fn format_only(&self) -> f64 {
        self.x + self.y
    }

    fn comment_only(&self) -> f64 {
        // old note
        self.x - self.y
    }
}

fn moved_fn(a: i32) -> i32 {
    a + 1
}

fn removed_fn() {}
"#;

    let right = r#"
use std::fmt;

// Updated header comment
struct Point {
    x: f64,
    y: f64,
}

fn added_fn() -> bool {
    true
}

impl Point {
    fn distance(&self) -> f64 {
        (self.x.powi(2) + self.y.powi(2)).sqrt()
    }

    fn format_only(&self) -> f64 {
        self.x
            + self.y
    }

    fn comment_only(&self) -> f64 {
        // brand new comment explaining subtraction
        self.x - self.y
    }
}

fn moved_fn(a: i32) -> i32 {
    a + 1
}
"#;

    let ast = ast_diff(left, right, AstLanguage::Rust).expect("rust ast diff");
    assert_eq!(ast.left_parse_errors, 0);
    assert_eq!(ast.right_parse_errors, 0);

    let all_items = ast.visible_deltas(&AstDiffOptions {
        hide_formatting_only: false,
        hide_comment_only: false,
        hide_unchanged: false,
    });

    assert!(all_items.iter().any(|i| i.name == "added_fn" && i.delta == SemanticDeltaKind::Added));
    assert!(all_items.iter().any(|i| i.name == "removed_fn" && i.delta == SemanticDeltaKind::Removed));
    assert!(all_items.iter().any(|i| i.name == "distance" && i.delta == SemanticDeltaKind::Modified));
    assert!(
        all_items
            .iter()
            .any(|i| i.name == "format_only" && i.delta == SemanticDeltaKind::FormattingOnly)
    );
    assert!(
        all_items
            .iter()
            .any(|i| i.name == "comment_only" && i.delta == SemanticDeltaKind::CommentOnly)
    );

    // AST Semantic Mode default hides FormattingOnly and CommentOnly noise!
    let semantic_items = ast.visible_deltas(&AstDiffOptions::default());
    assert!(!semantic_items.iter().any(|i| i.name == "format_only"));
    assert!(!semantic_items.iter().any(|i| i.name == "comment_only"));
    assert!(semantic_items.iter().any(|i| i.name == "distance" && i.kind == SymbolKind::Method));

    // Applying AST Semantic Mode to line diff downgrades formatting/comment rows to Unimportant.
    let raw_diff = diff_text_default(left, right);
    let filtered = ast.apply_to_text_diff(&raw_diff, &AstDiffOptions::default());
    assert!(filtered.stats.unimportant_lines > raw_diff.stats.unimportant_lines);
}

#[test]
fn ast_diff_detects_moved_functions_in_rust() {
    let left = "fn first() -> i32 { 1 }\nfn second() -> i32 { 2 }\nfn third() -> i32 { 3 }\n";
    let right = "fn third() -> i32 { 3 }\nfn first() -> i32 { 1 }\nfn second() -> i32 { 2 }\n";
    let ast = ast_diff(left, right, AstLanguage::Rust).unwrap();
    let items = ast.visible_deltas(&AstDiffOptions::default());
    assert!(items.iter().any(|i| i.name == "third" && i.delta == SemanticDeltaKind::Moved));
    assert_eq!(ast.stats.moved, 1);
}

#[test]
fn ast_diff_supports_typescript_javascript_python_json_c_and_go() {
    // TypeScript
    let ts_l = "export interface User { id: number; }\nexport class Svc {\n  get(id: number) { return id; }\n}\n";
    let ts_r = "export interface User {\n  id: number;\n}\nexport class Svc {\n  get(id: number) { return id + 1; }\n}\n";
    let ts = ast_diff_for_path(ts_l, ts_r, "src/service.ts").expect("ts ast");
    assert_eq!(ts.left_parse_errors, 0);
    let ts_all = ts.visible_deltas(&AstDiffOptions {
        hide_formatting_only: false,
        hide_comment_only: false,
        hide_unchanged: false,
    });
    assert!(ts_all.iter().any(|i| i.name == "User" && i.delta == SemanticDeltaKind::FormattingOnly));
    assert!(ts_all.iter().any(|i| i.name == "get" && i.delta == SemanticDeltaKind::Modified));

    // JavaScript
    let js = ast_diff_for_path(
        "function greet(n) { return 'hi ' + n; }\n",
        "function greet(n) {\n  // greeting\n  return 'hi ' + n;\n}\n",
        "index.js",
    )
    .expect("js ast");
    assert!(js.semantically_equal_ignoring_noise);
    assert_eq!(js.stats.comment_only, 1);

    // Python (comment-only vs real semantic change)
    let py = ast_diff_for_path(
        "class Calc:\n    def add(self, a, b):\n        return a + b\n",
        "class Calc:\n    def add(self, a, b):\n        # sum two numbers\n        return a + b\n\n    def sub(self, a, b):\n        return a - b\n",
        "calc.py",
    )
    .expect("python ast");
    let py_all = py.visible_deltas(&AstDiffOptions {
        hide_formatting_only: false,
        hide_comment_only: false,
        hide_unchanged: false,
    });
    assert!(py_all.iter().any(|i| i.name == "add" && i.delta == SemanticDeltaKind::CommentOnly));
    assert!(py_all.iter().any(|i| i.name == "sub" && i.delta == SemanticDeltaKind::Added));

    // JSON (formatting-only vs modified key vs unchanged key)
    let json = ast_diff_for_path(
        r#"{"server":{"port":8080,"host":"localhost","tls": true}}"#,
        "{\n  \"server\": {\n    \"port\": 9090,\n    \"host\": \"localhost\",\n    \"tls\": true\n  }\n}\n",
        "config.json",
    )
    .expect("json ast");
    let json_all = json.visible_deltas(&AstDiffOptions {
        hide_formatting_only: false,
        hide_comment_only: false,
        hide_unchanged: false,
    });
    assert!(json_all.iter().any(|i| i.name == "port" && i.delta == SemanticDeltaKind::Modified));
    assert!(json_all.iter().any(|i| i.name == "host" && i.delta == SemanticDeltaKind::FormattingOnly));
    assert!(json_all.iter().any(|i| i.name == "tls" && i.delta == SemanticDeltaKind::Unchanged));
    let json_semantic = json.visible_deltas(&AstDiffOptions::default());
    assert!(!json_semantic.iter().any(|i| i.name == "host"));

    // C
    let c = ast_diff_for_path(
        "#include <stdio.h>\nstruct Vec2 { int x; int y; };\nint* create(int n) { return 0; }\n",
        "#include <stdio.h>\nstruct Vec2 {\n    int x;\n    int y;\n};\nint* create(int n) { return (int*)1; }\n",
        "vec.c",
    )
    .expect("c ast");
    let c_all = c.visible_deltas(&AstDiffOptions {
        hide_formatting_only: false,
        hide_comment_only: false,
        hide_unchanged: false,
    });
    assert!(c_all.iter().any(|i| i.name == "Vec2" && i.delta == SemanticDeltaKind::FormattingOnly));
    assert!(c_all.iter().any(|i| i.name == "create" && i.delta == SemanticDeltaKind::Modified));

    // Go
    let go = ast_diff_for_path(
        "package main\nfunc main() { println(1) }\n",
        "package main\nfunc main() { println(2) }\nfunc helper() {}\n",
        "main.go",
    )
    .expect("go ast");
    let go_items = go.visible_deltas(&AstDiffOptions::default());
    assert!(go_items.iter().any(|i| i.name == "main" && i.delta == SemanticDeltaKind::Modified));
    assert!(go_items.iter().any(|i| i.name == "helper" && i.delta == SemanticDeltaKind::Added));

    // Unsupported language returns typed error
    let unsupported = ast_diff_for_path("a", "b", "notes.unknownext");
    assert!(matches!(unsupported, Err(DiffError::UnsupportedLanguage(_))));
}

// =============================================================================
// 7. 3-Way Text Merge Engine
// =============================================================================

#[test]
fn three_way_merge_auto_merges_non_conflicting_and_convergent_edits() {
    let base = "line1\nline2\nline3\nline4\nline5\n";
    let left = "line1_LEFT\nline2\nline3_BOTH\nline4\nline5\n";
    let right = "line1\nline2\nline3_BOTH\nline4\nline5_RIGHT\n";

    let merge = merge_three_way(left, base, right);
    assert!(merge.is_fully_resolved());
    assert_eq!(merge.unresolved_conflict_count(), 0);
    let stats = merge.stats();
    assert_eq!(stats.auto_merged_from_left, 1);
    assert_eq!(stats.auto_merged_from_right, 1);
    assert_eq!(stats.auto_merged_both_identical, 1);

    let out = merge.render_clean_output().expect("clean merge");
    assert_eq!(out, "line1_LEFT\nline2\nline3_BOTH\nline4\nline5_RIGHT\n");
    assert!(merge.regions.iter().any(|r| matches!(
        r,
        MergeRegion::Clean {
            origin: MergeOrigin::BothIdentical,
            ..
        }
    )));
}

#[test]
fn three_way_merge_conflicts_and_all_resolve_choices() {
    let base = "top\nval = 1\nmid\nflag = false\nbottom\n";
    let left = "top\nval = 10\nmid\nflag = true\nbottom\n";
    let right = "top\nval = 20\nmid\nflag = maybe\nbottom\n";

    let mut merge = merge_three_way_with_algorithm(left, base, right, DiffAlgorithmKind::Myers);
    assert_eq!(merge.unresolved_conflict_count(), 2);
    assert_eq!(merge.conflict_ids(), vec![0, 1]);
    assert_eq!(merge.next_unresolved_conflict(None), Some(0));
    assert_eq!(merge.next_unresolved_conflict(Some(0)), Some(1));
    assert_eq!(merge.prev_unresolved_conflict(Some(1)), Some(0));

    // Clean render blocked while unresolved; marker render emits diff3 markers.
    assert!(matches!(
        merge.render_clean_output(),
        Err(DiffError::UnresolvedConflicts(2))
    ));
    let marked = merge.render_output();
    assert!(marked.contains("<<<<<<< LEFT"));
    assert!(marked.contains("||||||| BASE"));
    assert!(marked.contains("======="));
    assert!(marked.contains(">>>>>>> RIGHT"));

    // Test every ResolveChoice variant.
    merge.resolve(0, ResolveChoice::TakeLeft).unwrap();
    assert_eq!(merge.unresolved_conflict_count(), 1);
    merge.resolve(1, ResolveChoice::TakeRight).unwrap();
    assert_eq!(
        merge.render_clean_output().unwrap(),
        "top\nval = 10\nmid\nflag = maybe\nbottom\n"
    );

    merge.resolve(0, ResolveChoice::TakeBothLeftFirst).unwrap();
    merge.resolve(1, ResolveChoice::TakeBothRightFirst).unwrap();
    assert_eq!(
        merge.render_clean_output().unwrap(),
        "top\nval = 10\nval = 20\nmid\nflag = maybe\nflag = true\nbottom\n"
    );

    merge.resolve(0, ResolveChoice::TakeBase).unwrap();
    merge
        .resolve(1, ResolveChoice::Custom("flag = custom_override".into()))
        .unwrap();
    assert_eq!(
        merge.render_clean_output().unwrap(),
        "top\nval = 1\nmid\nflag = custom_override\nbottom\n"
    );

    // Unresolve + resolve_all_unresolved + invalid conflict ID check.
    merge.unresolve(0).unwrap();
    assert_eq!(merge.unresolved_conflict_count(), 1);
    merge.resolve_all_unresolved(ResolveChoice::TakeLeft);
    assert!(merge.is_fully_resolved());
    assert!(matches!(
        merge.resolve(999, ResolveChoice::TakeBase),
        Err(DiffError::ConflictNotFound(999))
    ));
}

#[test]
fn three_way_merge_handles_simultaneous_insertion_conflict() {
    let base = "a\nb\n";
    let left = "a\nleft_added\nb\n";
    let right = "a\nright_added\nb\n";
    let mut merge = merge_three_way(left, base, right);
    assert_eq!(merge.unresolved_conflict_count(), 1);
    merge.resolve(0, ResolveChoice::TakeBothLeftFirst).unwrap();
    assert_eq!(
        merge.render_clean_output().unwrap(),
        "a\nleft_added\nright_added\nb\n"
    );
}

// =============================================================================
// 8. Editable Text Document, Hunk Operations & Undo/Redo
// =============================================================================

#[test]
fn editable_doc_live_edits_undo_redo_dirty_and_hunk_copy_delete() {
    let mut left = EditableTextDoc::from_text("alpha\nbeta_left\ngamma\ndelta_left\n");
    let mut right = EditableTextDoc::from_text("alpha\nbeta_right\ngamma\n");

    assert!(!left.is_dirty());
    assert!(!right.is_dirty());

    // Live edit + undo restores clean state.
    left.replace_line(0, "ALPHA").unwrap();
    assert!(left.is_dirty());
    assert!(left.can_undo());
    assert!(left.undo());
    assert!(!left.is_dirty(), "undoing back to saved revision clears dirty flag");
    assert!(left.can_redo());
    assert!(left.redo());
    assert!(left.is_dirty());
    left.undo();

    // Diff and copy hunks Left -> Right (apply in reverse hunk order to preserve indices).
    let diff = diff_text_default(&left.to_text(), &right.to_text());
    assert_eq!(diff.hunks.len(), 2);
    for hunk in diff.hunks.iter().rev() {
        copy_hunk_left_to_right(&left, &mut right, hunk).unwrap();
    }
    assert!(right.is_dirty());
    assert!(diff_text_default(&left.to_text(), &right.to_text()).is_identical());

    // Undo both hunk copies and test Right -> Left + delete_hunk.
    assert!(right.undo());
    assert!(right.undo());
    assert!(!right.is_dirty());

    let diff2 = diff_text_default(&left.to_text(), &right.to_text());
    copy_hunk_right_to_left(&mut left, &right, &diff2.hunks[0]).unwrap();
    assert_eq!(left.line(1), Some("beta_right"));

    let diff3 = diff_text_default(&left.to_text(), &right.to_text());
    assert_eq!(diff3.hunks.len(), 1);
    delete_hunk(&mut left, DiffSide::Left, &diff3.hunks[0]).unwrap();
    assert!(diff_text_default(&left.to_text(), &right.to_text()).is_identical());

    // Mark saved clears dirty flag; out-of-bounds edit returns typed error.
    left.mark_saved();
    assert!(!left.is_dirty());
    assert!(matches!(
        left.replace_line(99, "nope"),
        Err(DiffError::InvalidLineRange { .. })
    ));
}

// =============================================================================
// 9. Encoding & EOL Engine
// =============================================================================

#[test]
fn encoding_detect_decode_encode_roundtrips_all_supported_encodings() {
    let utf8_sample = "Hello LovelyCompare 你好世界\nSecond line\n";
    let gb_sample = "简体中文文件对比引擎测试内容，支持完整编码自动检测与无损保存。\n第二行代码注释说明。\n";
    let gb18030_sample = "GB18030四字节扩展测试：𠮷𠮟😀 以及常规简体中文内容。\n";
    let sjis_sample = "日本語の差分比較テストです。カタカナと漢字を含みます。\nファイル比較エンジン。\n";

    // UTF-8
    let b_utf8 = encode_text(utf8_sample, TextEncoding::Utf8).unwrap();
    assert_eq!(detect_encoding(&b_utf8), TextEncoding::Utf8);
    let d_utf8 = decode_bytes(&b_utf8, None);
    assert_eq!(d_utf8.text, utf8_sample);
    assert!(!d_utf8.had_bom);

    // UTF-8 with BOM
    let b_bom = encode_text(utf8_sample, TextEncoding::Utf8Bom).unwrap();
    assert!(b_bom.starts_with(&[0xEF, 0xBB, 0xBF]));
    assert_eq!(detect_encoding(&b_bom), TextEncoding::Utf8Bom);
    let d_bom = decode_bytes(&b_bom, None);
    assert_eq!(d_bom.text, utf8_sample);
    assert!(d_bom.had_bom);

    // UTF-16 LE (with BOM and BOM-less)
    let b_u16le = encode_text(utf8_sample, TextEncoding::Utf16Le).unwrap();
    assert!(b_u16le.starts_with(&[0xFF, 0xFE]));
    assert_eq!(detect_encoding(&b_u16le), TextEncoding::Utf16Le);
    assert_eq!(decode_bytes(&b_u16le, None).text, utf8_sample);
    let ascii_u16le_nobom = &encode_text("fn main() { println!(\"ok\"); }\n", TextEncoding::Utf16Le).unwrap()[2..];
    assert_eq!(detect_encoding(ascii_u16le_nobom), TextEncoding::Utf16Le);

    // UTF-16 BE (with BOM and BOM-less)
    let b_u16be = encode_text(utf8_sample, TextEncoding::Utf16Be).unwrap();
    assert!(b_u16be.starts_with(&[0xFE, 0xFF]));
    assert_eq!(detect_encoding(&b_u16be), TextEncoding::Utf16Be);
    assert_eq!(decode_bytes(&b_u16be, None).text, utf8_sample);
    let ascii_u16be_nobom = &encode_text("fn main() { println!(\"ok\"); }\n", TextEncoding::Utf16Be).unwrap()[2..];
    assert_eq!(detect_encoding(ascii_u16be_nobom), TextEncoding::Utf16Be);

    // GBK
    let b_gbk = encode_text(gb_sample, TextEncoding::Gbk).unwrap();
    let detected_gbk = detect_encoding(&b_gbk);
    assert!(matches!(detected_gbk, TextEncoding::Gbk | TextEncoding::Gb18030));
    assert_eq!(decode_bytes(&b_gbk, None).text, gb_sample);

    // GB18030 (4-byte sequences)
    let b_gb18030 = encode_text(gb18030_sample, TextEncoding::Gb18030).unwrap();
    assert_eq!(detect_encoding(&b_gb18030), TextEncoding::Gb18030);
    assert_eq!(decode_bytes(&b_gb18030, None).text, gb18030_sample);

    // Shift-JIS
    let b_sjis = encode_text(sjis_sample, TextEncoding::ShiftJis).unwrap();
    assert_eq!(detect_encoding(&b_sjis), TextEncoding::ShiftJis);
    assert_eq!(decode_bytes(&b_sjis, None).text, sjis_sample);

    // Unmappable character returns strict error, while lossy succeeds cleanly.
    assert!(matches!(
        encode_text("emoji 🚀 not in sjis", TextEncoding::ShiftJis),
        Err(DiffError::EncodingUnmappable { .. })
    ));
    let (_, had_unmappable) = encode_text_lossy("emoji 🚀 not in sjis", TextEncoding::ShiftJis);
    assert!(had_unmappable);
}

#[test]
fn line_ending_detection_and_conversion() {
    assert_eq!(detect_line_ending("a\nb\nc\n"), LineEnding::Lf);
    assert_eq!(detect_line_ending("a\r\nb\r\n"), LineEnding::Crlf);
    assert_eq!(detect_line_ending("a\rb\r"), LineEnding::Cr);
    assert_eq!(detect_line_ending("a\r\nb\nc\r"), LineEnding::Mixed);

    let mixed = "one\r\ntwo\nthree\rfour";
    assert_eq!(
        convert_line_endings(mixed, LineEnding::Lf),
        "one\ntwo\nthree\nfour"
    );
    assert_eq!(
        convert_line_endings(mixed, LineEnding::Crlf),
        "one\r\ntwo\r\nthree\r\nfour"
    );
    assert_eq!(
        convert_line_endings(mixed, LineEnding::Cr),
        "one\rtwo\rthree\rfour"
    );
}

// =============================================================================
// 10. 100,000-Line Diff Performance Benchmark Test
// =============================================================================

#[test]
fn benchmark_100k_line_diff_performance() {
    const TOTAL_LINES: usize = 100_000;
    let mut left = String::with_capacity(TOTAL_LINES * 48);
    let mut right = String::with_capacity(TOTAL_LINES * 48);

    let mut expected_modified = 0usize;
    let mut expected_deleted = 0usize;
    let mut expected_inserted = 0usize;

    for i in 0..TOTAL_LINES {
        let line = format!("    let item_{i:06} = compute_metric({i}, \"bucket_{}\");\n", i % 64);
        left.push_str(&line);

        if i % 1000 == 123 {
            // 100 scattered modifications across 100k lines.
            right.push_str(&format!(
                "    let item_{i:06} = compute_metric_v2({i}, \"bucket_{}\");\n",
                i % 64
            ));
            expected_modified += 1;
        } else if i % 2000 == 456 {
            // 50 scattered deletions.
            expected_deleted += 1;
        } else {
            right.push_str(&line);
            if i % 2000 == 789 {
                // 50 scattered insertions.
                right.push_str(&format!("    // inserted audit line after {i}\n"));
                expected_inserted += 1;
            }
        }
    }

    for algo in [
        DiffAlgorithmKind::Histogram,
        DiffAlgorithmKind::Patience,
        DiffAlgorithmKind::Myers,
    ] {
        let mut opts = DiffOptions::default().with_algorithm(algo);
        opts.rules.detect_moves = true;

        let t0 = Instant::now();
        let res = diff_text(&left, &right, &opts).expect("100k line diff");
        let elapsed = t0.elapsed();

        assert_eq!(res.stats.left_lines, TOTAL_LINES);
        assert_eq!(
            res.stats.right_lines,
            TOTAL_LINES - expected_deleted + expected_inserted
        );
        assert_eq!(res.stats.modified_lines, expected_modified);
        assert_eq!(res.stats.removed_lines, expected_deleted);
        assert_eq!(res.stats.added_lines, expected_inserted);
        assert_eq!(
            res.stats.hunk_count,
            expected_modified + expected_deleted + expected_inserted
        );

        eprintln!(
            "[100k-line benchmark] {algo:?}: {:?} (rows={}, hunks={})",
            elapsed, res.stats.total_rows, res.stats.hunk_count
        );

        // Even under unoptimized debug builds, 100k lines should complete well under 3 seconds.
        assert!(
            elapsed.as_secs_f64() < 3.0,
            "{algo:?} 100k-line diff was too slow: {elapsed:?}"
        );
    }
}

// =============================================================================
// 11. Additional Edge-Case & Resilience Tests
// =============================================================================

#[test]
fn sub_block_move_detected_inside_larger_hunks() {
    let left = "\
// unrelated deleted banner
let moved_step_1 = init_pipeline(cfg);
let moved_step_2 = run_stage(moved_step_1);
let moved_step_3 = finalize_stage(moved_step_2);
// another deleted tail
fn middle_anchor_one() { work(1); }
fn middle_anchor_two() { work(2); }
fn middle_anchor_three() { work(3); }
fn middle_anchor_four() { work(4); }
";
    let right = "\
fn middle_anchor_one() { work(1); }
fn middle_anchor_two() { work(2); }
fn middle_anchor_three() { work(3); }
fn middle_anchor_four() { work(4); }
// brand new wrapper intro
let moved_step_1 = init_pipeline(cfg);
let moved_step_2 = run_stage(moved_step_1);
let moved_step_3 = finalize_stage(moved_step_2);
// brand new wrapper outro
";

    let res = diff_text_default(left, right);
    assert_valid_alignment(left, right, &res, true);
    assert!(
        res.moves.iter().any(|m| m.source_range == (1..4) && m.dest_range == (5..8)),
        "expected sub-block move (1..4 -> 5..8), got {:?}",
        res.moves
    );
}

#[test]
fn ast_diff_handles_tsx_and_syntax_error_resilience() {
    let tsx_left = "export function Badge({ label }: { label: string }) {\n  return <span>{label}</span>;\n}\n";
    let tsx_right = "export function Badge({ label }: { label: string }) {\n  return <strong>{label}</strong>;\n}\n";
    let tsx = ast_diff_for_path(tsx_left, tsx_right, "Badge.tsx").expect("tsx ast");
    assert_eq!(tsx.language, AstLanguage::Tsx);
    assert_eq!(tsx.left_parse_errors, 0);
    assert!(
        tsx.visible_deltas(&AstDiffOptions::default())
            .iter()
            .any(|i| i.name == "Badge" && i.delta == SemanticDeltaKind::Modified)
    );

    // Broken syntax must never panic and should report parse error counts accurately.
    let broken = ast_diff("fn broken( {", "fn ok() -> i32 { 1 }", AstLanguage::Rust)
        .expect("broken syntax still returns AstDiffResult");
    assert!(broken.left_parse_errors > 0);
    assert_eq!(broken.right_parse_errors, 0);
}

#[test]
fn editable_doc_encoding_and_eol_conversion_roundtrip() {
    let gbk_crlf = encode_text("第一行内容\r\n第二行内容\r\n", TextEncoding::Gbk).unwrap();
    let mut doc = EditableTextDoc::from_bytes(&gbk_crlf, None);
    assert!(matches!(doc.encoding(), TextEncoding::Gbk | TextEncoding::Gb18030));
    assert_eq!(doc.line_ending(), LineEnding::Crlf);
    assert!(!doc.is_dirty());

    doc.replace_line(1, "第二行已修改").unwrap();
    doc.set_encoding(TextEncoding::Utf8Bom);
    doc.set_line_ending(LineEnding::Lf);
    assert!(doc.is_dirty());

    let out_bytes = doc.to_bytes().unwrap();
    assert!(out_bytes.starts_with(&[0xEF, 0xBB, 0xBF]));
    let decoded = decode_bytes(&out_bytes, None);
    assert_eq!(decoded.encoding, TextEncoding::Utf8Bom);
    assert_eq!(decoded.line_ending, LineEnding::Lf);
    assert_eq!(decoded.text, "第一行内容\n第二行已修改\n");
}

#[test]
fn three_way_merge_preserves_crlf_and_custom_output_override() {
    let base = "a\r\nb\r\nc\r\n";
    let left = "a\r\nL\r\nc\r\n";
    let right = "a\r\nR\r\nc\r\n";

    let mut merge = merge_three_way(left, base, right);
    assert_eq!(merge.line_ending, LineEnding::Crlf);

    let two_way_markers = merge.render_output_with_labels("OURS", "BASE", "THEIRS", false);
    assert!(two_way_markers.contains("<<<<<<< OURS\r\nL\r\n=======\r\nR\r\n>>>>>>> THEIRS"));
    assert!(!two_way_markers.contains("|||||||"));

    merge.set_custom_output("a\r\nMANUAL\r\nc\r\n");
    assert_eq!(merge.render_clean_output().unwrap(), "a\r\nMANUAL\r\nc\r\n");
}

#[test]
fn worst_case_completely_disjoint_files_remain_fast_and_valid() {
    let mut left = String::new();
    let mut right = String::new();
    for i in 0..15_000 {
        left.push_str(&format!("left_only_unique_line_{i}\n"));
        right.push_str(&format!("right_only_unique_line_{i}\n"));
    }

    for algo in [
        DiffAlgorithmKind::Histogram,
        DiffAlgorithmKind::Patience,
        DiffAlgorithmKind::Myers,
    ] {
        let opts = DiffOptions::default()
            .with_algorithm(algo)
            .with_inline(false);
        let t0 = Instant::now();
        let res = diff_text(&left, &right, &opts).unwrap();
        let elapsed = t0.elapsed();
        assert_eq!(res.stats.left_lines, 15_000);
        assert_eq!(res.stats.right_lines, 15_000);
        assert_eq!(res.stats.equal_lines, 0);
        assert!(
            elapsed.as_secs_f64() < 3.0,
            "worst-case disjoint diff for {algo:?} took too long: {elapsed:?}"
        );
    }
}

#[test]
fn huge_minified_js_line_inline_diff_and_detail_strip_stay_instant() {
    // Simulate a 1.7 MB minified JavaScript bundle line differing in the middle.
    let prefix = "function a(x){return x+1;}".repeat(32_000); // ~832 KB
    let suffix = ";var z=b(c,d,e);".repeat(52_000); // ~832 KB
    let left = format!("{prefix}const OLD_TOKEN=12345;{suffix}");
    let right = format!("{prefix}const NEW_TOKEN=98765;{suffix}");
    assert!(left.len() > 1_600_000);

    let t0 = Instant::now();
    let inline = diff_inline_words(&left, &right);
    let elapsed = t0.elapsed();

    assert!(
        elapsed.as_millis() < 500,
        "1.7 MB minified diff_inline_words took {:?} (expected < 500ms)",
        elapsed
    );
    let left_rebuilt: String = inline.left_spans.iter().map(|s| s.text.as_str()).collect();
    let right_rebuilt: String = inline.right_spans.iter().map(|s| s.text.as_str()).collect();
    assert_eq!(left_rebuilt, left);
    assert_eq!(right_rebuilt, right);
    for span in &inline.left_spans {
        assert_eq!(&left[span.byte_range.clone()], span.text);
    }
    for span in &inline.right_spans {
        assert_eq!(&right[span.byte_range.clone()], span.text);
    }
    assert!(inline.similarity > 0.999);

    // UTF-8 multi-byte boundary safety in prefix/suffix byte trim fallback.
    let u_prefix = "前缀🚀".repeat(2_000);
    let u_left = format!("{u_prefix}€旧值™");
    let u_right = format!("{u_prefix}™新值€");
    let u_inline = diff_inline_words(&u_left, &u_right);
    assert_eq!(
        u_inline.left_spans.iter().map(|s| s.text.as_str()).collect::<String>(),
        u_left
    );
    assert_eq!(
        u_inline.right_spans.iter().map(|s| s.text.as_str()).collect::<String>(),
        u_right
    );
    let u_strip = build_line_detail_strip(&u_left, &u_right);
    assert_eq!(u_strip.left_cells.len(), u_strip.right_cells.len());
    assert_eq!(
        u_strip.left_cells.iter().filter_map(|c| c.ch).collect::<String>(),
        u_left
    );
    assert_eq!(
        u_strip.right_cells.iter().filter_map(|c| c.ch).collect::<String>(),
        u_right
    );
}

#[test]
fn iterative_histogram_and_patience_handle_non_unique_repeating_sequences_without_stack_overflow() {
    // Every token repeats many times (zero unique anchors) to stress Phase 2 and iterative stacks.
    let n = 12_000usize;
    let mut a = Vec::with_capacity(n);
    let mut b = Vec::with_capacity(n);
    for i in 0..n {
        a.push((i % 7) as u32);
        b.push(((i * 3 + 1) % 7) as u32);
    }

    for algo in [
        DiffAlgorithmKind::Histogram,
        DiffAlgorithmKind::Patience,
        DiffAlgorithmKind::Myers,
    ] {
        let t0 = Instant::now();
        let ops = diff_slices(algo, &a, &b);
        let elapsed = t0.elapsed();
        assert!(
            elapsed.as_secs_f64() < 2.0,
            "{algo:?} on repeating 12k sequence took too long: {elapsed:?}"
        );

        let mut cur_a = 0usize;
        let mut cur_b = 0usize;
        for op in ops {
            match op {
                lc_diff::DiffOp::Equal { left, right } => {
                    assert_eq!(left.start, cur_a);
                    assert_eq!(right.start, cur_b);
                    assert_eq!(&a[left.clone()], &b[right.clone()]);
                    cur_a = left.end;
                    cur_b = right.end;
                }
                lc_diff::DiffOp::Delete { left, right_pos } => {
                    assert_eq!(left.start, cur_a);
                    assert_eq!(right_pos, cur_b);
                    cur_a = left.end;
                }
                lc_diff::DiffOp::Insert { left_pos, right } => {
                    assert_eq!(left_pos, cur_a);
                    assert_eq!(right.start, cur_b);
                    cur_b = right.end;
                }
                lc_diff::DiffOp::Replace { left, right } => {
                    assert_eq!(left.start, cur_a);
                    assert_eq!(right.start, cur_b);
                    cur_a = left.end;
                    cur_b = right.end;
                }
            }
        }
        assert_eq!(cur_a, a.len());
        assert_eq!(cur_b, b.len());
    }
}

#[test]
fn ast_diff_size_guard_compact_hashes_and_deep_nesting_resilience() {
    // 1. Oversized input (> 4 MiB) returns clean typed error instead of stalling Tree-sitter.
    let huge = "fn a() {}\n".repeat(450_000); // ~4.5 MB
    let err = ast_diff(&huge, "fn a() {}", AstLanguage::Rust).expect_err("oversized AST must error");
    assert!(matches!(err, DiffError::AstParseFailed { .. }));

    // 2. Canonical fields are compact 32-hex-char 128-bit digests (not multi-KB S-expressions).
    let src = "pub mod m {\n  pub fn compute(x: i32) -> i32 { x + 1 }\n}\n";
    let (syms, errors, whole) = lc_diff::parse_symbols(src, AstLanguage::Rust).unwrap();
    assert_eq!(errors, 0);
    assert_eq!(whole.len(), 32);
    assert_eq!(syms[0].canonical_ast.len(), 32);
    assert_eq!(syms[0].canonical_with_comments.len(), 32);

    // 3. Large multi-MB Shift-JIS buffer detects cleanly via 64 KiB sampling without OOM/slowdown.
    let sjis_unit = encode_text("日本語のテスト文字列です。\n", TextEncoding::ShiftJis).unwrap();
    let large_sjis = sjis_unit.repeat(10_000); // > 200 KB
    let t0 = Instant::now();
    assert_eq!(detect_encoding(&large_sjis), TextEncoding::ShiftJis);
    assert!(t0.elapsed().as_millis() < 250);
}
