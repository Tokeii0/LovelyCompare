//! Matched passage extraction, adjacent span merging, line-level similarity,
//! and bounded side-by-side source excerpt formatting.

use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::ast_sim::{AstProfile, find_similar_ast_subtrees};
use crate::tokenizer::{SourceToken, TokenKind};
use crate::winnow::{WinnowProfile, hash_str_64, rolling_kgram_hashes};

/// Maximum number of lines included verbatim in a single passage excerpt before appending a summary trailer.
const MAX_EXCERPT_LINES: usize = 80;
/// Maximum byte cap for a single passage excerpt to keep forensic reports compact and responsive.
const MAX_EXCERPT_BYTES: usize = 6144;
/// Maximum seed-pair cross-product expanded per hash to prevent quadratic blowup on repetitive boilerplate.
const MAX_SEED_PAIRS_PER_HASH: usize = 128;
/// Maximum total seed pairs examined in `extract_matched_passages` (distinctive/rare hashes prioritized first).
const MAX_TOTAL_SEEDS: usize = 4096;
/// Maximum non-subsumed runs retained before merging (prevents O(N^2) blowup on minified JS bundles).
const MAX_PRUNED_RUNS: usize = 512;

/// Classification of how a matched passage relates between left and right sources.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MatchKind {
    /// Identical or near-identical code tokens (ignoring configured whitespace/comment noise).
    Exact,
    /// Same canonical token structure with renamed identifiers and/or substituted literals.
    RenamedIdentifiers,
    /// Structurally equivalent AST subtree (e.g. function/class shape) despite token-level edits.
    StructuralAst,
}

/// A contiguous matched passage spanning exact 1-based inclusive line ranges on both sides.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MatchedPassage {
    /// 1-based inclusive start line in the left document.
    pub left_start_line: usize,
    /// 1-based inclusive end line in the left document.
    pub left_end_line: usize,
    /// 1-based inclusive start line in the right document.
    pub right_start_line: usize,
    /// 1-based inclusive end line in the right document.
    pub right_end_line: usize,
    /// Number of matched tokens contributing to this passage.
    pub matched_tokens: usize,
    /// Local passage similarity score in `0.0..=1.0`.
    pub similarity: f64,
    /// Match classification (`Exact`, `RenamedIdentifiers`, or `StructuralAst`).
    pub match_kind: MatchKind,
    /// Source excerpt from `left_start_line..=left_end_line`.
    pub left_excerpt: String,
    /// Source excerpt from `right_start_line..=right_end_line`.
    pub right_excerpt: String,
}

/// Line-level similarity breakdown computed over normalized non-trivial source lines.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct LineSimilarityStats {
    pub jaccard: f64,
    pub containment_left_in_right: f64,
    pub containment_right_in_left: f64,
    pub shared_lines: usize,
}

/// Full output of passage & token-coverage extraction for a single document pair.
#[derive(Debug, Clone, PartialEq)]
pub struct PassageExtraction {
    pub passages: Vec<MatchedPassage>,
    pub matched_tokens: usize,
    pub matched_lines: usize,
    pub token_coverage_left: f64,
    pub token_coverage_right: f64,
}

/// Precomputed per-line canonical signature multiset for fast batch line similarity.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LineSignatureProfile {
    /// Map from canonicalized non-trivial line hash to occurrence count.
    pub canonical_line_counts: HashMap<u64, usize>,
    pub total_significant_lines: usize,
}

/// Build a [`LineSignatureProfile`] from already-tokenized source tokens.
///
/// Excludes comments, whitespace, and trivially short single-delimiter lines (such as lone `{` or `}`)
/// so unrelated files do not accrue spurious line matches.
pub fn build_line_signature_profile(tokens: &[SourceToken]) -> LineSignatureProfile {
    let mut by_line: HashMap<usize, Vec<&SourceToken>> = HashMap::new();
    for tok in tokens {
        if matches!(tok.kind, TokenKind::Comment | TokenKind::Whitespace) {
            continue;
        }
        by_line.entry(tok.line).or_default().push(tok);
    }

    let mut canonical_line_counts: HashMap<u64, usize> = HashMap::new();
    let mut total_significant_lines: usize = 0;

    for toks in by_line.values() {
        // Skip trivial 1-token punctuation-only lines like `{`, `}`, `);`, etc.
        let non_punct = toks
            .iter()
            .filter(|t| t.kind != TokenKind::Punctuation)
            .count();
        if non_punct == 0 {
            continue;
        }
        let mut sig = String::with_capacity(toks.len() * 6);
        for (idx, t) in toks.iter().enumerate() {
            if idx > 0 {
                sig.push(' ');
            }
            sig.push_str(&t.canonical);
        }
        let h = hash_str_64(&sig);
        *canonical_line_counts.entry(h).or_insert(0) += 1;
        total_significant_lines += 1;
    }

    LineSignatureProfile {
        canonical_line_counts,
        total_significant_lines,
    }
}

/// Compare two [`LineSignatureProfile`]s using multiset Jaccard and asymmetric containment.
pub fn compare_line_profiles(
    left: &LineSignatureProfile,
    right: &LineSignatureProfile,
) -> LineSimilarityStats {
    if left.total_significant_lines == 0 || right.total_significant_lines == 0 {
        return LineSimilarityStats {
            jaccard: 0.0,
            containment_left_in_right: 0.0,
            containment_right_in_left: 0.0,
            shared_lines: 0,
        };
    }

    let mut shared: usize = 0;
    let (smaller, larger) = if left.canonical_line_counts.len() <= right.canonical_line_counts.len()
    {
        (&left.canonical_line_counts, &right.canonical_line_counts)
    } else {
        (&right.canonical_line_counts, &left.canonical_line_counts)
    };

    for (&h, &c1) in smaller {
        if let Some(&c2) = larger.get(&h) {
            shared += c1.min(c2);
        }
    }

    let union = left.total_significant_lines + right.total_significant_lines - shared;
    let jaccard = if union == 0 {
        0.0
    } else {
        shared as f64 / union as f64
    };
    let containment_left_in_right = shared as f64 / left.total_significant_lines as f64;
    let containment_right_in_left = shared as f64 / right.total_significant_lines as f64;

    LineSimilarityStats {
        jaccard,
        containment_left_in_right,
        containment_right_in_left,
        shared_lines: shared,
    }
}

#[derive(Debug, Clone)]
struct TokenRun {
    l_start: usize,
    l_end: usize, // exclusive
    r_start: usize,
    r_end: usize, // exclusive
    matched_tokens: usize,
    exact_raw_tokens: usize,
}

/// Extract merged [`MatchedPassage`] spans and token/line coverage between two tokenized documents.
#[allow(clippy::too_many_arguments)]
pub fn extract_matched_passages(
    left_source: &str,
    right_source: &str,
    left_tokens: &[SourceToken],
    right_tokens: &[SourceToken],
    left_winnow: &WinnowProfile,
    right_winnow: &WinnowProfile,
    left_ast: Option<&AstProfile>,
    right_ast: Option<&AstProfile>,
    kgram_size: usize,
    min_matched_tokens: usize,
) -> PassageExtraction {
    if left_tokens.is_empty() || right_tokens.is_empty() {
        return PassageExtraction {
            passages: Vec::new(),
            matched_tokens: 0,
            matched_lines: 0,
            token_coverage_left: 0.0,
            token_coverage_right: 0.0,
        };
    }

    let eff_k = kgram_size
        .max(1)
        .min(left_tokens.len())
        .min(right_tokens.len());

    let mut seeds = collect_winnow_seeds(left_winnow, right_winnow);
    // For short snippets where window boundaries may diverge, fall back to direct k-gram seeds.
    if seeds.is_empty()
        && (left_tokens.len() <= 256 || right_tokens.len() <= 256)
        && eff_k >= 1
    {
        seeds = collect_direct_kgram_seeds(left_tokens, right_tokens, eff_k);
    }

    // Seed-and-extend each shared k-gram into maximal matching token runs along its diagonal.
    // Bounded total extension work prevents quadratic blowup on highly periodic inputs (e.g., 500+
    // identical-structure SQL `INSERT INTO ... VALUES (...)` rows) while prioritizing unique anchors.
    let max_extension_work = (left_tokens.len().saturating_add(right_tokens.len()))
        .saturating_mul(4)
        .max(32_768);
    let mut extension_work: usize = 0;
    let mut visited_diags: HashMap<isize, Vec<(usize, usize)>> = HashMap::new();
    let mut runs: Vec<TokenRun> = Vec::new();

    for (l_seed, r_seed) in seeds {
        if extension_work >= max_extension_work {
            break;
        }
        if l_seed + eff_k > left_tokens.len() || r_seed + eff_k > right_tokens.len() {
            continue;
        }
        // Guard against hash collisions by confirming canonical tokens actually match.
        let verified = (0..eff_k)
            .all(|offset| left_tokens[l_seed + offset].canonical == right_tokens[r_seed + offset].canonical);
        if !verified {
            continue;
        }

        let diag = r_seed as isize - l_seed as isize;
        if let Some(existing) = visited_diags.get(&diag)
            && existing
                .iter()
                .any(|&(s, e)| l_seed >= s && l_seed < e)
        {
            continue;
        }

        let mut ls = l_seed;
        let mut rs = r_seed;
        while ls > 0
            && rs > 0
            && left_tokens[ls - 1].canonical == right_tokens[rs - 1].canonical
        {
            ls -= 1;
            rs -= 1;
        }

        let mut le = l_seed + eff_k;
        let mut re = r_seed + eff_k;
        while le < left_tokens.len()
            && re < right_tokens.len()
            && left_tokens[le].canonical == right_tokens[re].canonical
        {
            le += 1;
            re += 1;
        }

        visited_diags.entry(diag).or_default().push((ls, le));

        let len = le - ls;
        extension_work = extension_work.saturating_add(len);
        let exact_raw_tokens = (0..len)
            .filter(|&off| left_tokens[ls + off].raw == right_tokens[rs + off].raw)
            .count();

        runs.push(TokenRun {
            l_start: ls,
            l_end: le,
            r_start: rs,
            r_end: re,
            matched_tokens: len,
            exact_raw_tokens,
        });
    }

    // Sort longest first to drop strictly redundant runs that are subsets of larger runs.
    runs.sort_by(|a, b| {
        b.matched_tokens
            .cmp(&a.matched_tokens)
            .then_with(|| a.l_start.cmp(&b.l_start))
            .then_with(|| a.r_start.cmp(&b.r_start))
    });

    let mut pruned: Vec<TokenRun> = Vec::with_capacity(runs.len().min(MAX_PRUNED_RUNS));
    for run in runs {
        if pruned.len() >= MAX_PRUNED_RUNS {
            break;
        }
        let subsumed = pruned.iter().any(|kept| {
            let l_ov = overlap_len(run.l_start, run.l_end, kept.l_start, kept.l_end);
            let r_ov = overlap_len(run.r_start, run.r_end, kept.r_start, kept.r_end);
            let rlen = run.l_end - run.l_start;
            // Subsumed if heavily overlapping on BOTH sides with an already-kept longer run.
            l_ov * 10 >= rlen * 8 && r_ov * 10 >= rlen * 8
        });
        if !subsumed {
            pruned.push(run);
        }
    }

    // Sort by left position, then right position, and merge adjacent/slightly-gapped monotonic runs.
    pruned.sort_by(|a, b| a.l_start.cmp(&b.l_start).then_with(|| a.r_start.cmp(&b.r_start)));
    let merged = merge_adjacent_runs(pruned, left_tokens, right_tokens);

    // Filter merged passages against `min_matched_tokens`.
    // For very short snippets whose entire length is below `min_matched_tokens`, allow full matches.
    let min_doc_tokens = left_tokens.len().min(right_tokens.len());
    let effective_min = if min_doc_tokens < min_matched_tokens {
        min_doc_tokens.max(1)
    } else {
        min_matched_tokens.max(1)
    };

    let left_lines: Vec<&str> = left_source.lines().collect();
    let right_lines: Vec<&str> = right_source.lines().collect();

    let mut passages: Vec<MatchedPassage> = Vec::new();
    let mut covered_left = vec![false; left_tokens.len()];
    let mut covered_right = vec![false; right_tokens.len()];
    let mut covered_left_lines: HashSet<usize> = HashSet::new();

    for run in &merged {
        if run.matched_tokens < effective_min {
            continue;
        }
        let l_span = run.l_end.saturating_sub(run.l_start).max(1);
        let r_span = run.r_end.saturating_sub(run.r_start).max(1);
        let denom = l_span.max(r_span);
        let similarity = (run.matched_tokens as f64 / denom as f64).clamp(0.0, 1.0);

        covered_left[run.l_start..run.l_end].fill(true);
        covered_right[run.r_start..run.r_end].fill(true);

        let left_start_line = left_tokens[run.l_start].line;
        let left_end_line = left_tokens[run.l_end - 1].end_line.max(left_start_line);
        let right_start_line = right_tokens[run.r_start].line;
        let right_end_line = right_tokens[run.r_end - 1].end_line.max(right_start_line);

        for ln in left_start_line..=left_end_line {
            covered_left_lines.insert(ln);
        }

        let exact_ratio = if run.matched_tokens == 0 {
            0.0
        } else {
            run.exact_raw_tokens as f64 / run.matched_tokens as f64
        };
        let match_kind = if exact_ratio >= 0.98 && similarity >= 0.95 {
            MatchKind::Exact
        } else {
            MatchKind::RenamedIdentifiers
        };

        passages.push(MatchedPassage {
            left_start_line,
            left_end_line,
            right_start_line,
            right_end_line,
            matched_tokens: run.matched_tokens,
            similarity,
            match_kind,
            left_excerpt: extract_excerpt(&left_lines, left_start_line, left_end_line),
            right_excerpt: extract_excerpt(&right_lines, right_start_line, right_end_line),
        });
    }

    let covered_left_count = covered_left.iter().filter(|&&b| b).count();
    let covered_right_count = covered_right.iter().filter(|&&b| b).count();
    let token_coverage_left = covered_left_count as f64 / left_tokens.len() as f64;
    let token_coverage_right = covered_right_count as f64 / right_tokens.len() as f64;

    // Supplement with `StructuralAst` passages for matching AST subtrees not already covered by token runs.
    // Skip when token passages already cover almost the entire document pair.
    if (token_coverage_left < 0.85 || token_coverage_right < 0.85)
        && let (Some(l_ast), Some(r_ast)) = (left_ast, right_ast)
    {
        let ast_matches = find_similar_ast_subtrees(l_ast, r_ast, 0.72);
        for am in ast_matches {
            let already_covered = passages.iter().any(|p| {
                let l_len = (am.left_end_line - am.left_start_line + 1).max(1);
                let r_len = (am.right_end_line - am.right_start_line + 1).max(1);
                let l_ov = overlap_inclusive(
                    am.left_start_line,
                    am.left_end_line,
                    p.left_start_line,
                    p.left_end_line,
                );
                let r_ov = overlap_inclusive(
                    am.right_start_line,
                    am.right_end_line,
                    p.right_start_line,
                    p.right_end_line,
                );
                l_ov * 10 >= l_len * 6 && r_ov * 10 >= r_len * 6
            });
            if !already_covered {
                for ln in am.left_start_line..=am.left_end_line {
                    covered_left_lines.insert(ln);
                }
                passages.push(MatchedPassage {
                    left_start_line: am.left_start_line,
                    left_end_line: am.left_end_line,
                    right_start_line: am.right_start_line,
                    right_end_line: am.right_end_line,
                    matched_tokens: am.matched_events,
                    similarity: am.similarity.clamp(0.0, 1.0),
                    match_kind: MatchKind::StructuralAst,
                    left_excerpt: extract_excerpt(&left_lines, am.left_start_line, am.left_end_line),
                    right_excerpt: extract_excerpt(
                        &right_lines,
                        am.right_start_line,
                        am.right_end_line,
                    ),
                });
            }
        }
    }

    // Order passages cleanly by left_start_line, then descending matched_tokens.
    passages.sort_by(|a, b| {
        a.left_start_line
            .cmp(&b.left_start_line)
            .then_with(|| a.right_start_line.cmp(&b.right_start_line))
            .then_with(|| b.matched_tokens.cmp(&a.matched_tokens))
    });

    let matched_tokens = covered_left_count.min(covered_right_count);

    PassageExtraction {
        passages,
        matched_tokens,
        matched_lines: covered_left_lines.len(),
        token_coverage_left: token_coverage_left.clamp(0.0, 1.0),
        token_coverage_right: token_coverage_right.clamp(0.0, 1.0),
    }
}

fn collect_winnow_seeds(
    left_winnow: &WinnowProfile,
    right_winnow: &WinnowProfile,
) -> Vec<(usize, usize)> {
    let mut right_by_hash: HashMap<u64, Vec<usize>> = HashMap::new();
    for fp in &right_winnow.fingerprints {
        right_by_hash.entry(fp.hash).or_default().push(fp.token_start);
    }

    let mut left_by_hash: HashMap<u64, Vec<usize>> = HashMap::new();
    for fp in &left_winnow.fingerprints {
        if right_by_hash.contains_key(&fp.hash) {
            left_by_hash.entry(fp.hash).or_default().push(fp.token_start);
        }
    }

    // Prioritize rarest (most distinctive) shared fingerprints first so true alignment anchors
    // are always extended before repetitive boilerplate (e.g., SQL `INSERT` rows).
    let mut shared_entries: Vec<(usize, Vec<usize>, &Vec<usize>)> = left_by_hash
        .into_iter()
        .filter_map(|(hash, l_starts)| {
            let r_starts = right_by_hash.get(&hash)?;
            let product = l_starts.len().saturating_mul(r_starts.len());
            Some((product, l_starts, r_starts))
        })
        .collect();
    shared_entries.sort_unstable_by_key(|(product, _, _)| *product);

    let mut seeds = Vec::with_capacity(shared_entries.len().min(MAX_TOTAL_SEEDS));
    for (product, l_starts, r_starts) in shared_entries {
        if seeds.len() >= MAX_TOTAL_SEEDS {
            break;
        }
        if product <= MAX_SEED_PAIRS_PER_HASH {
            for &ls in &l_starts {
                for &rs in r_starts {
                    seeds.push((ls, rs));
                    if seeds.len() >= MAX_TOTAL_SEEDS {
                        return seeds;
                    }
                }
            }
        } else {
            // Subsample evenly to stay fast on pathological repetitive boilerplate.
            let l_step = (l_starts.len() / 12).max(1);
            let r_step = (r_starts.len() / 10).max(1);
            for &ls in l_starts.iter().step_by(l_step).take(12) {
                for &rs in r_starts.iter().step_by(r_step).take(10) {
                    seeds.push((ls, rs));
                    if seeds.len() >= MAX_TOTAL_SEEDS {
                        return seeds;
                    }
                }
            }
        }
    }
    seeds
}

fn collect_direct_kgram_seeds(
    left_tokens: &[SourceToken],
    right_tokens: &[SourceToken],
    k: usize,
) -> Vec<(usize, usize)> {
    let l_tok_h: Vec<u64> = left_tokens.iter().map(|t| hash_str_64(&t.canonical)).collect();
    let r_tok_h: Vec<u64> = right_tokens.iter().map(|t| hash_str_64(&t.canonical)).collect();
    let l_kg = rolling_kgram_hashes(&l_tok_h, k);
    let r_kg = rolling_kgram_hashes(&r_tok_h, k);

    let mut r_map: HashMap<u64, Vec<usize>> = HashMap::new();
    for (idx, &h) in r_kg.iter().enumerate() {
        r_map.entry(h).or_default().push(idx);
    }

    let mut seeds = Vec::new();
    for (l_idx, &h) in l_kg.iter().enumerate() {
        if let Some(r_list) = r_map.get(&h) {
            for &r_idx in r_list.iter().take(8) {
                seeds.push((l_idx, r_idx));
            }
        }
    }
    seeds
}

fn merge_adjacent_runs(
    runs: Vec<TokenRun>,
    left_tokens: &[SourceToken],
    right_tokens: &[SourceToken],
) -> Vec<TokenRun> {
    if runs.is_empty() {
        return Vec::new();
    }

    let mut merged: Vec<TokenRun> = Vec::with_capacity(runs.len());

    for run in runs {
        let mut merged_into_existing = false;
        for prev in merged.iter_mut().rev().take(4) {
            if can_merge_runs(prev, &run, left_tokens, right_tokens) {
                let new_l_end = prev.l_end.max(run.l_end);
                let new_r_end = prev.r_end.max(run.r_end);
                // Avoid double-counting overlapping tokens.
                let l_overlap = prev.l_end.saturating_sub(run.l_start);
                let r_overlap = prev.r_end.saturating_sub(run.r_start);
                let overlap = l_overlap.min(r_overlap).min(run.matched_tokens);
                let added_matched = run.matched_tokens.saturating_sub(overlap);
                let added_exact = run.exact_raw_tokens.saturating_sub(overlap);

                let cand_matched = prev.matched_tokens + added_matched;
                let cand_span = (new_l_end - prev.l_start).max(new_r_end - prev.r_start).max(1);
                if cand_matched * 2 >= cand_span {
                    prev.l_end = new_l_end;
                    prev.r_end = new_r_end;
                    prev.matched_tokens = cand_matched.min(cand_span);
                    prev.exact_raw_tokens = (prev.exact_raw_tokens + added_exact).min(prev.matched_tokens);
                    merged_into_existing = true;
                    break;
                }
            }
        }
        if !merged_into_existing {
            merged.push(run);
        }
    }

    merged
}

fn can_merge_runs(
    prev: &TokenRun,
    next: &TokenRun,
    left_tokens: &[SourceToken],
    right_tokens: &[SourceToken],
) -> bool {
    if next.l_start < prev.l_start || next.r_start < prev.r_start {
        return false;
    }
    let l_tok_gap = next.l_start.saturating_sub(prev.l_end);
    let r_tok_gap = next.r_start.saturating_sub(prev.r_end);
    let tok_close = l_tok_gap <= 10 && r_tok_gap <= 10;

    let prev_l_line = left_tokens[prev.l_end - 1].end_line;
    let next_l_line = left_tokens[next.l_start].line;
    let prev_r_line = right_tokens[prev.r_end - 1].end_line;
    let next_r_line = right_tokens[next.r_start].line;
    let line_close = next_l_line <= prev_l_line.saturating_add(2)
        && next_r_line <= prev_r_line.saturating_add(2);

    // Ensure diagonal doesn't jump wildly between merged fragments.
    let diag_prev = prev.r_end as isize - prev.l_end as isize;
    let diag_next = next.r_start as isize - next.l_start as isize;
    let diag_delta = (diag_next - diag_prev).unsigned_abs();

    (tok_close || line_close) && diag_delta <= 16
}

fn overlap_len(a_start: usize, a_end: usize, b_start: usize, b_end: usize) -> usize {
    let start = a_start.max(b_start);
    let end = a_end.min(b_end);
    end.saturating_sub(start)
}

fn overlap_inclusive(a_start: usize, a_end: usize, b_start: usize, b_end: usize) -> usize {
    let start = a_start.max(b_start);
    let end = a_end.min(b_end);
    if end >= start {
        end - start + 1
    } else {
        0
    }
}

/// Extract a clean 1-based inclusive line range excerpt, gracefully capping very long passages.
pub fn extract_excerpt(lines: &[&str], start_line: usize, end_line: usize) -> String {
    if lines.is_empty() || start_line == 0 || end_line < start_line {
        return String::new();
    }
    let start_idx = start_line.saturating_sub(1).min(lines.len());
    let end_idx = end_line.min(lines.len());
    if start_idx >= end_idx {
        return String::new();
    }

    let total_lines = end_idx - start_idx;
    let take_lines = total_lines.min(MAX_EXCERPT_LINES);
    let mut out = String::new();

    for (offset, line) in lines[start_idx..start_idx + take_lines].iter().enumerate() {
        if offset > 0 {
            out.push('\n');
        }
        if out.len() + line.len() > MAX_EXCERPT_BYTES {
            let remaining = total_lines.saturating_sub(offset);
            out.push_str(&format!("... (+{remaining} more lines)"));
            return out;
        }
        out.push_str(line);
    }

    if total_lines > take_lines {
        let omitted = total_lines - take_lines;
        out.push_str(&format!("\n... (+{omitted} more lines)"));
    }

    out
}
