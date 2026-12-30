//! Tree-sitter AST structural similarity engine reusing `lc_diff::ast_diff` grammars,
//! with a canonical structural token skeleton fallback for languages without a Tree-sitter grammar.

use lc_diff::ast_diff::AstLanguage;
use serde::{Deserialize, Serialize};
use tree_sitter::{Node, Parser};

use crate::tokenizer::{
    CANON_IDENT, CANON_NUMBER, CANON_STRING, SourceLanguage, SourceToken, TokenKind,
};
use crate::winnow::{
    WinnowSimilarity, compare_sorted_hash_sets, hash_prefixed_str_64, hash_str_64,
    hash_two_parts_64, rolling_kgram_hashes,
};

/// Skip full Tree-sitter AST traversal on giant single-line minified bundles (> 256 KiB),
/// falling back cleanly to the rename-resistant canonical structural token skeleton.
const MAX_TREE_SITTER_BYTES: usize = 256 * 1024;
/// Maximum structural subtrees retained per document (matches `find_similar_ast_subtrees` cap).
const MAX_SUBTREES_PER_DOC: usize = 256;
/// Maximum structural events allowed in a single extracted subtree to avoid quadratic wrapper hashing.
const MAX_SUBTREE_EVENTS: usize = 16_384;

/// Structural fingerprint of a single AST subtree (function, method, class, impl, struct).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AstSubtreeSignature {
    /// Tree-sitter node kind or fallback block kind (e.g. `function_item`, `class_declaration`).
    pub kind: String,
    /// 1-based starting line number (inclusive).
    pub start_line: usize,
    /// 1-based ending line number (inclusive).
    pub end_line: usize,
    /// Count of structural events captured within this subtree.
    pub node_count: usize,
    /// Sorted unique structural n-gram hashes for this subtree.
    pub sorted_ngram_hashes: Vec<u64>,
}

/// Precomputed structural AST profile for a single document (computed once per file in batch scans).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AstProfile {
    /// Whether a Tree-sitter grammar from `lc-diff` was used.
    pub used_tree_sitter: bool,
    /// Tree-sitter grammar family if parsed by Tree-sitter.
    pub ast_language: Option<AstLanguage>,
    /// Number of Tree-sitter syntax errors encountered (0 for clean parses or fallback).
    pub parse_errors: usize,
    /// Total structural events extracted for the primary profile.
    pub structural_event_count: usize,
    /// Sorted unique n-gram hashes from Tree-sitter Euler-tour linearization (when available).
    pub ts_ngram_hashes: Option<Vec<u64>>,
    /// Sorted unique n-gram hashes from canonical structural token skeleton (always computed for fallback/cross-lang).
    pub fallback_ngram_hashes: Vec<u64>,
    /// Extracted function/method/class/impl subtrees for `StructuralAst` passage detection.
    pub subtrees: Vec<AstSubtreeSignature>,
}

/// Result of comparing two [`AstProfile`]s.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct AstSimilarity {
    pub jaccard: f64,
    pub containment_left_in_right: f64,
    pub containment_right_in_left: f64,
    pub used_tree_sitter: bool,
}

/// Pair of structurally similar AST subtrees discovered between two documents.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AstSubtreeMatch {
    pub left_start_line: usize,
    pub left_end_line: usize,
    pub right_start_line: usize,
    pub right_end_line: usize,
    pub similarity: f64,
    pub matched_events: usize,
    pub kind: String,
}

/// Build an [`AstProfile`] for `source` using Tree-sitter when `language` is supported by `lc-diff`,
/// always computing a structural token skeleton fallback as well.
pub fn build_ast_profile(
    source: &str,
    tokens: &[SourceToken],
    language: SourceLanguage,
    ignore_comments: bool,
    kgram_size: usize,
) -> AstProfile {
    let mut parser = Parser::new();
    build_ast_profile_with_parser(
        &mut parser,
        source,
        tokens,
        language,
        ignore_comments,
        kgram_size,
    )
}

/// Build an [`AstProfile`] reusing an existing thread-local [`tree_sitter::Parser`] instance.
pub fn build_ast_profile_with_parser(
    parser: &mut Parser,
    source: &str,
    tokens: &[SourceToken],
    language: SourceLanguage,
    ignore_comments: bool,
    kgram_size: usize,
) -> AstProfile {
    let fallback_k = (kgram_size + 1).max(6);

    if source.len() <= MAX_TREE_SITTER_BYTES
        && let Some(ast_lang) = language.to_ast_language()
        && parser.set_language(&ast_lang.tree_sitter_language()).is_ok()
        && let Some(tree) = parser.parse(source, None)
    {
        let root = tree.root_node();
        let parse_errors = if root.has_error() {
            count_parse_errors(root)
        } else {
            0
        };
        let ts_k = (kgram_size + 2).max(7);
        let mut events: Vec<u64> = Vec::with_capacity(tokens.len().saturating_mul(2));
        let mut subtrees = Vec::new();
        collect_ts_event_hashes(
            root,
            source,
            ignore_comments,
            ts_k,
            &mut events,
            &mut subtrees,
        );

        if !events.is_empty() {
            let ts_ngram_hashes = sorted_unique_ngrams_from_hashes(&events, ts_k);
            let fallback_events = build_token_skeleton_event_hashes(source, tokens);
            let fallback_ngram_hashes = sorted_unique_ngrams_from_hashes(&fallback_events, fallback_k);
            return AstProfile {
                used_tree_sitter: true,
                ast_language: Some(ast_lang),
                parse_errors,
                structural_event_count: events.len(),
                ts_ngram_hashes: Some(ts_ngram_hashes),
                fallback_ngram_hashes,
                subtrees,
            };
        }
    }

    // Fallback: compute structural skeleton event hashes and brace/smali subtrees in one zero-clone pass.
    let (fallback_events, fallback_subtrees) =
        build_fallback_events_and_subtrees(source, tokens, fallback_k);
    let fallback_ngram_hashes = sorted_unique_ngrams_from_hashes(&fallback_events, fallback_k);

    AstProfile {
        used_tree_sitter: false,
        ast_language: None,
        parse_errors: 0,
        structural_event_count: fallback_events.len(),
        ts_ngram_hashes: None,
        fallback_ngram_hashes,
        subtrees: fallback_subtrees,
    }
}

/// Compare two precomputed [`AstProfile`]s, using Tree-sitter AST hashes whenever both documents
/// were parsed in compatible Tree-sitter grammar families, or falling back seamlessly to canonical
/// structural token n-grams otherwise.
pub fn compare_ast_profiles(left: &AstProfile, right: &AstProfile) -> AstSimilarity {
    let compatible_ts = match (left.ast_language, right.ast_language) {
        (Some(a), Some(b)) => ast_languages_compatible(a, b),
        _ => false,
    };

    if compatible_ts
        && let (Some(l_ts), Some(r_ts)) = (&left.ts_ngram_hashes, &right.ts_ngram_hashes)
    {
        let sim: WinnowSimilarity = compare_sorted_hash_sets(l_ts, r_ts);
        return AstSimilarity {
            jaccard: sim.jaccard,
            containment_left_in_right: sim.containment_left_in_right,
            containment_right_in_left: sim.containment_right_in_left,
            used_tree_sitter: true,
        };
    }

    let sim = compare_sorted_hash_sets(&left.fallback_ngram_hashes, &right.fallback_ngram_hashes);
    AstSimilarity {
        jaccard: sim.jaccard,
        containment_left_in_right: sim.containment_left_in_right,
        containment_right_in_left: sim.containment_right_in_left,
        used_tree_sitter: false,
    }
}

/// Find pairs of high-similarity AST subtrees (functions, methods, classes) across two profiles.
pub fn find_similar_ast_subtrees(
    left: &AstProfile,
    right: &AstProfile,
    min_similarity: f64,
) -> Vec<AstSubtreeMatch> {
    if left.subtrees.is_empty() || right.subtrees.is_empty() {
        return Vec::new();
    }
    // Only compare subtrees produced by compatible representations.
    if left.used_tree_sitter != right.used_tree_sitter {
        return Vec::new();
    }
    if left.used_tree_sitter
        && let (Some(la), Some(ra)) = (left.ast_language, right.ast_language)
        && !ast_languages_compatible(la, ra)
    {
        return Vec::new();
    }

    let mut matches = Vec::new();
    let l_slice = &left.subtrees[..left.subtrees.len().min(MAX_SUBTREES_PER_DOC)];
    let r_slice = &right.subtrees[..right.subtrees.len().min(MAX_SUBTREES_PER_DOC)];

    for ls in l_slice {
        if ls.sorted_ngram_hashes.len() < 4 {
            continue;
        }
        let mut best: Option<(&AstSubtreeSignature, f64, usize)> = None;
        for rs in r_slice {
            if rs.sorted_ngram_hashes.len() < 4 {
                continue;
            }
            let sim = compare_sorted_hash_sets(&ls.sorted_ngram_hashes, &rs.sorted_ngram_hashes);
            let score = sim.jaccard;
            if score >= min_similarity {
                let replace = match best {
                    None => true,
                    Some((_, best_score, _)) => score > best_score,
                };
                if replace {
                    best = Some((rs, score, sim.shared_hashes));
                }
            }
        }
        if let Some((rs, score, shared)) = best {
            matches.push(AstSubtreeMatch {
                left_start_line: ls.start_line,
                left_end_line: ls.end_line,
                right_start_line: rs.start_line,
                right_end_line: rs.end_line,
                similarity: score,
                matched_events: shared,
                kind: ls.kind.clone(),
            });
        }
    }

    matches.sort_by(|a, b| {
        b.similarity
            .total_cmp(&a.similarity)
            .then_with(|| a.left_start_line.cmp(&b.left_start_line))
    });
    matches
}

fn ast_languages_compatible(a: AstLanguage, b: AstLanguage) -> bool {
    if a == b {
        return true;
    }
    matches!(
        (a, b),
        (
            AstLanguage::JavaScript | AstLanguage::TypeScript | AstLanguage::Tsx,
            AstLanguage::JavaScript | AstLanguage::TypeScript | AstLanguage::Tsx
        )
    )
}

/// Compute sorted, deduplicated rolling k-gram hashes directly from pre-hashed `u64` events
/// with zero intermediate `String` or `HashSet` allocations.
fn sorted_unique_ngrams_from_hashes(event_hashes: &[u64], k: usize) -> Vec<u64> {
    if event_hashes.is_empty() {
        return Vec::new();
    }
    let eff_k = k.max(1).min(event_hashes.len());
    let mut hashes = rolling_kgram_hashes(event_hashes, eff_k);
    hashes.sort_unstable();
    hashes.dedup();
    if hashes.capacity() > hashes.len().saturating_add(32) {
        hashes.shrink_to_fit();
    }
    hashes
}

fn collect_ts_event_hashes(
    node: Node<'_>,
    source: &str,
    ignore_comments: bool,
    ngram_k: usize,
    out: &mut Vec<u64>,
    subtrees: &mut Vec<AstSubtreeSignature>,
) {
    let kind = node.kind();
    if ignore_comments && is_ts_comment_kind(kind) {
        return;
    }

    let is_subtree_root = is_ts_structural_subtree(kind);
    let start_event_idx = out.len();

    if node.is_named() {
        if node.named_child_count() == 0 {
            out.push(hash_ts_leaf(node, source));
        } else {
            out.push(hash_prefixed_str_64(b">", kind));
            let mut cursor = node.walk();
            for child in node.children(&mut cursor) {
                if child.is_named() {
                    collect_ts_event_hashes(child, source, ignore_comments, ngram_k, out, subtrees);
                } else if let Some(op_hash) = hash_ts_unnamed_token(child, source) {
                    out.push(op_hash);
                }
            }
            out.push(hash_prefixed_str_64(b"<", kind));
        }
    } else if let Some(op_hash) = hash_ts_unnamed_token(node, source) {
        out.push(op_hash);
    }

    if is_subtree_root && subtrees.len() < MAX_SUBTREES_PER_DOC {
        let slice = &out[start_event_idx..];
        let (start_line, end_line) = ts_node_lines_1based(node);
        if slice.len() >= 12
            && slice.len() <= MAX_SUBTREE_EVENTS
            && end_line >= start_line.saturating_add(1)
        {
            let sorted_ngram_hashes = sorted_unique_ngrams_from_hashes(slice, ngram_k);
            if !sorted_ngram_hashes.is_empty() {
                subtrees.push(AstSubtreeSignature {
                    kind: kind.to_string(),
                    start_line,
                    end_line,
                    node_count: slice.len(),
                    sorted_ngram_hashes,
                });
            }
        }
    }
}

#[inline]
fn hash_ts_leaf(node: Node<'_>, source: &str) -> u64 {
    let kind = node.kind();
    if is_ts_canonical_ident_or_literal(kind) {
        hash_str_64(kind)
    } else {
        let txt = node_text(node, source).trim();
        if txt.is_empty() || txt.len() > 24 {
            hash_str_64(kind)
        } else {
            hash_two_parts_64(kind, b':', txt)
        }
    }
}

#[inline]
fn hash_ts_unnamed_token(node: Node<'_>, source: &str) -> Option<u64> {
    let txt = node_text(node, source).trim();
    if txt.is_empty() {
        return None;
    }
    // Discard pure syntax delimiters (nesting is already captured by Euler-tour `>kind` / `<kind`).
    if matches!(
        txt,
        "(" | ")" | "{" | "}" | "[" | "]" | "," | ";" | ":" | "." | "\"" | "'" | "`"
    ) {
        return None;
    }
    if txt.len() <= 16 {
        Some(hash_prefixed_str_64(b"op:", txt))
    } else {
        None
    }
}

fn is_ts_comment_kind(kind: &str) -> bool {
    matches!(kind, "comment" | "line_comment" | "block_comment")
}

fn is_ts_canonical_ident_or_literal(kind: &str) -> bool {
    matches!(
        kind,
        "identifier"
            | "type_identifier"
            | "field_identifier"
            | "property_identifier"
            | "shorthand_property_identifier"
            | "shorthand_property_identifier_pattern"
            | "package_identifier"
            | "label_name"
            | "lifetime"
            | "string"
            | "string_literal"
            | "string_content"
            | "string_fragment"
            | "raw_string_literal"
            | "interpreted_string_literal"
            | "char_literal"
            | "rune_literal"
            | "integer"
            | "integer_literal"
            | "int_literal"
            | "float"
            | "float_literal"
            | "number"
            | "number_literal"
    )
}

fn is_ts_structural_subtree(kind: &str) -> bool {
    matches!(
        kind,
        "function_item"
            | "function_declaration"
            | "function_definition"
            | "generator_function_declaration"
            | "method_definition"
            | "method_declaration"
            | "class_declaration"
            | "class_definition"
            | "impl_item"
            | "trait_item"
            | "struct_item"
            | "enum_item"
    )
}

fn ts_node_lines_1based(node: Node<'_>) -> (usize, usize) {
    let start = node.start_position().row + 1;
    let end_pos = node.end_position();
    let end = if end_pos.column == 0 && end_pos.row > node.start_position().row {
        end_pos.row
    } else {
        end_pos.row + 1
    };
    (start, end.max(start))
}

fn node_text<'a>(node: Node<'_>, source: &'a str) -> &'a str {
    let start = node.start_byte().min(source.len());
    let end = node.end_byte().min(source.len());
    if start <= end && source.is_char_boundary(start) && source.is_char_boundary(end) {
        &source[start..end]
    } else {
        ""
    }
}

fn count_parse_errors(node: Node<'_>) -> usize {
    if !node.has_error() {
        return 0;
    }
    let mut count = usize::from(node.is_error() || node.is_missing());
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if child.has_error() {
            count += count_parse_errors(child);
        }
    }
    count
}

#[inline]
fn token_skeleton_event_hash(source: &str, tok: &SourceToken) -> Option<u64> {
    match tok.kind {
        TokenKind::Comment | TokenKind::Whitespace => None,
        TokenKind::Keyword => Some(hash_prefixed_str_64(b"kw:", tok.canonical.as_ref())),
        TokenKind::Operator => Some(hash_prefixed_str_64(b"op:", tok.canonical.as_ref())),
        TokenKind::Identifier => Some(hash_str_64(CANON_IDENT)),
        TokenKind::StringLiteral => Some(hash_str_64(CANON_STRING)),
        TokenKind::NumberLiteral => Some(hash_str_64(CANON_NUMBER)),
        TokenKind::Punctuation => {
            let raw = tok.raw(source);
            if matches!(raw, "{" | "}" | "(" | ")" | "[" | "]" | ";" | ":") {
                Some(hash_prefixed_str_64(b"p:", raw))
            } else {
                None
            }
        }
    }
}

/// Build canonical structural token skeleton hashes directly into `Vec<u64>` with zero heap
/// `String` allocations. Always abstracts identifiers/strings/numbers for rename resistance.
fn build_token_skeleton_event_hashes(source: &str, tokens: &[SourceToken]) -> Vec<u64> {
    let mut events = Vec::with_capacity(tokens.len());
    for tok in tokens {
        if let Some(h) = token_skeleton_event_hash(source, tok) {
            events.push(h);
        }
    }
    events
}

/// Compute canonical structural skeleton event hashes AND extract brace-delimited (`{ ... }`) or
/// Smali (`.method ... .end method`) structural subtrees in one zero-clone pass.
fn build_fallback_events_and_subtrees(
    source: &str,
    tokens: &[SourceToken],
    ngram_k: usize,
) -> (Vec<u64>, Vec<AstSubtreeSignature>) {
    let mut events = Vec::with_capacity(tokens.len());
    // Store `(token_index, event_start_pos, event_end_pos)` for non-comment/whitespace code tokens.
    let mut code_tok_meta: Vec<(usize, usize, usize)> = Vec::with_capacity(tokens.len());

    for (tok_idx, tok) in tokens.iter().enumerate() {
        if matches!(tok.kind, TokenKind::Comment | TokenKind::Whitespace) {
            continue;
        }
        let ev_start = events.len();
        if let Some(h) = token_skeleton_event_hash(source, tok) {
            events.push(h);
        }
        let ev_end = events.len();
        code_tok_meta.push((tok_idx, ev_start, ev_end));
    }

    if code_tok_meta.len() < 12 {
        return (events, Vec::new());
    }

    let mut subtrees = Vec::new();
    let mut stack: Vec<(usize, usize)> = Vec::new(); // (open_code_idx, header_start_idx)

    for (code_idx, &(tok_idx, _, ev_end)) in code_tok_meta.iter().enumerate() {
        if subtrees.len() >= MAX_SUBTREES_PER_DOC {
            break;
        }
        let tok = &tokens[tok_idx];
        let raw = tok.raw(source);
        if raw == "{" {
            let header_start = code_idx.saturating_sub(8);
            stack.push((code_idx, header_start));
        } else if raw == "}"
            && let Some((_open_idx, header_start)) = stack.pop()
        {
            // Keep top-level & second-level method/class blocks (depth 0 or 1).
            let span = code_idx.saturating_sub(header_start);
            if stack.len() <= 1 && (12..=MAX_SUBTREE_EVENTS).contains(&span) {
                let (hdr_tok_idx, ev_start, _) = code_tok_meta[header_start];
                let start_line = tokens[hdr_tok_idx].line as usize;
                let end_line = (tok.end_line as usize).max(start_line);
                if end_line >= start_line.saturating_add(1) {
                    let ev_slice = &events[ev_start..ev_end];
                    let hashes = sorted_unique_ngrams_from_hashes(ev_slice, ngram_k);
                    if !hashes.is_empty() {
                        subtrees.push(AstSubtreeSignature {
                            kind: if stack.is_empty() {
                                "block_decl".to_string()
                            } else {
                                "member_block".to_string()
                            },
                            start_line,
                            end_line,
                            node_count: ev_slice.len(),
                            sorted_ngram_hashes: hashes,
                        });
                    }
                }
            }
        }
    }

    // Also support Smali `.method ... .end method` blocks when no braces are present.
    if subtrees.is_empty() {
        let mut method_start: Option<usize> = None;
        for (code_idx, &(tok_idx, _, _)) in code_tok_meta.iter().enumerate() {
            let raw = tokens[tok_idx].raw(source);
            if raw == ".method" {
                method_start = Some(code_idx);
            } else if raw == ".end"
                && code_idx + 1 < code_tok_meta.len()
                && tokens[code_tok_meta[code_idx + 1].0].raw(source) == "method"
                && let Some(start_code_idx) = method_start.take()
                && code_idx + 1 - start_code_idx >= 8
            {
                let (start_tok_idx, ev_start, _) = code_tok_meta[start_code_idx];
                let (end_tok_idx, _, ev_end) = code_tok_meta[code_idx + 1];
                let start_line = tokens[start_tok_idx].line as usize;
                let end_line = (tokens[end_tok_idx].end_line as usize).max(start_line);
                let ev_slice = &events[ev_start..ev_end];
                let hashes = sorted_unique_ngrams_from_hashes(ev_slice, ngram_k);
                if !hashes.is_empty() {
                    subtrees.push(AstSubtreeSignature {
                        kind: "smali_method".to_string(),
                        start_line,
                        end_line,
                        node_count: ev_slice.len(),
                        sorted_ngram_hashes: hashes,
                    });
                }
            }
        }
    }

    (events, subtrees)
}
