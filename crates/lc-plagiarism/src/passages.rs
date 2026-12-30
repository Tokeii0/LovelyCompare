//! Matched passage extraction, adjacent span merging, line-level similarity,
//! and bounded side-by-side source excerpt formatting.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::ops::Range;

use memchr::{memchr, memchr_iter, memrchr};
use serde::{Deserialize, Serialize};

use crate::ast_sim::{AstProfile, find_similar_ast_subtrees};
use crate::tokenizer::{SourceToken, TokenKind};
use crate::winnow::{
    FNV_OFFSET, FNV_PRIME, WinnowProfile, fnv1a_update, hash_str_64, mix64, rolling_kgram_hashes,
};

/// Maximum number of surviving matched passages kept per document pair (Top-K longest / highest-similarity).
pub(crate) const MAX_PASSAGES_PER_PAIR: usize = 20;
/// Maximum number of lines included verbatim in a single passage excerpt before appending a summary trailer.
const MAX_EXCERPT_LINES: usize = 80;
/// Maximum byte cap for a single passage excerpt to keep forensic reports compact and responsive.
const MAX_EXCERPT_BYTES: usize = 2048;
/// Byte length above which a single source line is treated as minified/long and sliced around the matched token range.
const LONG_LINE_BYTE_THRESHOLD: usize = 512;
/// Context bytes preserved before and after the matched token byte span on minified/long lines.
const LONG_LINE_CONTEXT_BYTES: usize = 64;
/// Maximum byte span emitted for a minified/long line excerpt (centered on the matched token anchor).
const MAX_LONG_LINE_EXCERPT_BYTES: usize = 512;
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

/// Lightweight passage span computed without allocating source excerpts so rejected pairs
/// incur zero excerpt or line-splitting allocations.
#[derive(Debug, Clone)]
pub(crate) struct RawPassageSpan {
    pub left_start_line: usize,
    pub left_end_line: usize,
    pub right_start_line: usize,
    pub right_end_line: usize,
    pub left_byte_start: usize,
    pub left_byte_end: usize,
    pub right_byte_start: usize,
    pub right_byte_end: usize,
    pub matched_tokens: usize,
    pub similarity: f64,
    pub match_kind: MatchKind,
}

/// Internal passage-extraction result carrying unmaterialized spans for deferred excerpt building.
#[derive(Debug, Clone)]
pub(crate) struct RawPassageExtraction {
    pub spans: Vec<RawPassageSpan>,
    pub matched_tokens: usize,
    pub matched_lines: usize,
    pub token_coverage_left: f64,
    pub token_coverage_right: f64,
}

/// Precomputed per-line canonical signature multiset for fast batch line similarity.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LineSignatureProfile {
    /// Sorted `(canonical_line_hash, occurrence_count)` pairs for zero-alloc two-pointer comparison.
    pub sorted_line_counts: Vec<(u64, u32)>,
    pub total_significant_lines: usize,
}

/// Build a [`LineSignatureProfile`] from already-tokenized source tokens in one linear pass
/// with zero intermediate `HashMap` or `String` allocations.
///
/// Excludes comments, whitespace, and trivially short single-delimiter lines (such as lone `{` or `}`)
/// so unrelated files do not accrue spurious line matches.
pub fn build_line_signature_profile(tokens: &[SourceToken]) -> LineSignatureProfile {
    if tokens.is_empty() {
        return LineSignatureProfile::default();
    }

    let mut line_hashes: Vec<u64> = Vec::with_capacity((tokens.len() / 6).max(8));
    let mut cur_line: u32 = 0;
    let mut h: u64 = FNV_OFFSET;
    let mut sig_bytes: u64 = 0;
    let mut has_tok = false;
    let mut has_non_punct = false;

    for tok in tokens {
        if matches!(tok.kind, TokenKind::Comment | TokenKind::Whitespace) {
            continue;
        }
        if !has_tok {
            cur_line = tok.line;
            h = FNV_OFFSET;
            sig_bytes = 0;
            has_tok = true;
            has_non_punct = false;
        } else if tok.line != cur_line {
            if has_non_punct {
                line_hashes.push(mix64(h ^ sig_bytes));
            }
            cur_line = tok.line;
            h = FNV_OFFSET;
            sig_bytes = 0;
            has_non_punct = false;
        } else {
            // Separate tokens on the same line with a single space, matching `hash_str_64(&sig)`.
            h ^= u64::from(b' ');
            h = h.wrapping_mul(FNV_PRIME);
            sig_bytes += 1;
        }

        if tok.kind != TokenKind::Punctuation {
            has_non_punct = true;
        }
        let bytes = tok.canonical.as_bytes();
        h = fnv1a_update(h, bytes);
        sig_bytes += bytes.len() as u64;
    }

    if has_tok && has_non_punct {
        line_hashes.push(mix64(h ^ sig_bytes));
    }

    let total_significant_lines = line_hashes.len();
    if total_significant_lines == 0 {
        return LineSignatureProfile::default();
    }

    line_hashes.sort_unstable();
    let mut sorted_line_counts: Vec<(u64, u32)> = Vec::with_capacity(line_hashes.len());
    let mut iter = line_hashes.into_iter();
    if let Some(mut prev) = iter.next() {
        let mut count: u32 = 1;
        for lh in iter {
            if lh == prev {
                count = count.saturating_add(1);
            } else {
                sorted_line_counts.push((prev, count));
                prev = lh;
                count = 1;
            }
        }
        sorted_line_counts.push((prev, count));
    }
    if sorted_line_counts.capacity() > sorted_line_counts.len().saturating_add(16) {
        sorted_line_counts.shrink_to_fit();
    }

    LineSignatureProfile {
        sorted_line_counts,
        total_significant_lines,
    }
}

/// Compare two [`LineSignatureProfile`]s using multiset Jaccard and asymmetric containment
/// via a cache-friendly two-pointer merge.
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

    let a = &left.sorted_line_counts;
    let b = &right.sorted_line_counts;
    let mut i = 0;
    let mut j = 0;
    let mut shared: usize = 0;

    while i < a.len() && j < b.len() {
        match a[i].0.cmp(&b[j].0) {
            std::cmp::Ordering::Equal => {
                shared += a[i].1.min(b[j].1) as usize;
                i += 1;
                j += 1;
            }
            std::cmp::Ordering::Less => i += 1,
            std::cmp::Ordering::Greater => j += 1,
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

/// Extract merged [`MatchedPassage`] spans and token/line coverage between two tokenized documents,
/// coalescing overlapping spans, capping to Top-20 longest/highest-similarity passages, and
/// slicing long/minified lines cleanly around the matched token byte range.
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
    let raw = extract_matched_passage_spans(
        left_source,
        right_source,
        left_tokens,
        right_tokens,
        left_winnow,
        right_winnow,
        left_ast,
        right_ast,
        kgram_size,
        min_matched_tokens,
    );
    let passages = materialize_passages(left_source, right_source, raw.spans);
    PassageExtraction {
        passages,
        matched_tokens: raw.matched_tokens,
        matched_lines: raw.matched_lines,
        token_coverage_left: raw.token_coverage_left,
        token_coverage_right: raw.token_coverage_right,
    }
}

/// Extract deduplicated, Top-20-capped [`RawPassageSpan`]s and token/line coverage WITHOUT
/// materializing any string excerpts. Call [`materialize_passages`] only after the pair passes
/// the configured similarity threshold.
#[allow(clippy::too_many_arguments)]
pub(crate) fn extract_matched_passage_spans(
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
) -> RawPassageExtraction {
    if left_tokens.is_empty() || right_tokens.is_empty() {
        return RawPassageExtraction {
            spans: Vec::new(),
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
        let verified = (0..eff_k).all(|offset| {
            left_tokens[l_seed + offset].canonical == right_tokens[r_seed + offset].canonical
        });
        if !verified {
            continue;
        }

        let diag = r_seed as isize - l_seed as isize;
        if let Some(existing) = visited_diags.get(&diag)
            && existing.iter().any(|&(s, e)| l_seed >= s && l_seed < e)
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
            .filter(|&off| {
                left_tokens[ls + off].raw(left_source) == right_tokens[rs + off].raw(right_source)
            })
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
    pruned.sort_by(|a, b| {
        a.l_start
            .cmp(&b.l_start)
            .then_with(|| a.r_start.cmp(&b.r_start))
    });
    let merged = merge_adjacent_runs(pruned, left_tokens, right_tokens);

    // Filter merged passages against `min_matched_tokens`.
    // For very short snippets whose entire length is below `min_matched_tokens`, allow full matches.
    let min_doc_tokens = left_tokens.len().min(right_tokens.len());
    let effective_min = if min_doc_tokens < min_matched_tokens {
        min_doc_tokens.max(1)
    } else {
        min_matched_tokens.max(1)
    };

    let mut candidate_spans: Vec<RawPassageSpan> = Vec::new();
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

        let l_first = &left_tokens[run.l_start];
        let l_last = &left_tokens[run.l_end - 1];
        let r_first = &right_tokens[run.r_start];
        let r_last = &right_tokens[run.r_end - 1];

        let left_start_line = l_first.line as usize;
        let left_end_line = (l_last.end_line as usize).max(left_start_line);
        let right_start_line = r_first.line as usize;
        let right_end_line = (r_last.end_line as usize).max(right_start_line);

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

        candidate_spans.push(RawPassageSpan {
            left_start_line,
            left_end_line,
            right_start_line,
            right_end_line,
            left_byte_start: l_first.byte_start as usize,
            left_byte_end: l_last.byte_end as usize,
            right_byte_start: r_first.byte_start as usize,
            right_byte_end: r_last.byte_end as usize,
            matched_tokens: run.matched_tokens,
            similarity,
            match_kind,
        });
    }

    let covered_left_count = covered_left.iter().filter(|&&b| b).count();
    let covered_right_count = covered_right.iter().filter(|&&b| b).count();
    let token_coverage_left = covered_left_count as f64 / left_tokens.len() as f64;
    let token_coverage_right = covered_right_count as f64 / right_tokens.len() as f64;

    // Deduplicate and coalesce overlapping `(left_start..=left_end, right_start..=right_end)` spans
    // so minified 1-3 line bundles never produce hundreds of duplicate `L1..L1 <-> R1..R1` passages.
    let mut spans = coalesce_overlapping_spans(candidate_spans);

    // Supplement with `StructuralAst` passages for matching AST subtrees not already covered by token runs.
    // Skip when token passages already cover almost the entire document pair.
    if (token_coverage_left < 0.85 || token_coverage_right < 0.85)
        && let (Some(l_ast), Some(r_ast)) = (left_ast, right_ast)
    {
        let ast_matches = find_similar_ast_subtrees(l_ast, r_ast, 0.72);
        for am in ast_matches {
            let already_covered = spans.iter().any(|p| {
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
                spans.push(RawPassageSpan {
                    left_start_line: am.left_start_line,
                    left_end_line: am.left_end_line,
                    right_start_line: am.right_start_line,
                    right_end_line: am.right_end_line,
                    left_byte_start: 0,
                    left_byte_end: 0,
                    right_byte_start: 0,
                    right_byte_end: 0,
                    matched_tokens: am.matched_events,
                    similarity: am.similarity.clamp(0.0, 1.0),
                    match_kind: MatchKind::StructuralAst,
                });
            }
        }
    }

    // Cap surviving passages to Top-20 longest/highest-similarity per pair.
    if spans.len() > MAX_PASSAGES_PER_PAIR {
        spans.sort_by(|a, b| {
            b.matched_tokens
                .cmp(&a.matched_tokens)
                .then_with(|| b.similarity.total_cmp(&a.similarity))
                .then_with(|| a.left_start_line.cmp(&b.left_start_line))
                .then_with(|| a.right_start_line.cmp(&b.right_start_line))
        });
        spans.truncate(MAX_PASSAGES_PER_PAIR);
    }

    // Order surviving passages cleanly by left_start_line, right_start_line, then descending matched_tokens.
    spans.sort_by(|a, b| {
        a.left_start_line
            .cmp(&b.left_start_line)
            .then_with(|| a.right_start_line.cmp(&b.right_start_line))
            .then_with(|| b.matched_tokens.cmp(&a.matched_tokens))
    });

    let matched_tokens = covered_left_count.min(covered_right_count);

    RawPassageExtraction {
        spans,
        matched_tokens,
        matched_lines: covered_left_lines.len(),
        token_coverage_left: token_coverage_left.clamp(0.0, 1.0),
        token_coverage_right: token_coverage_right.clamp(0.0, 1.0),
    }
}

/// Deduplicate and coalesce overlapping `(left_start..=left_end, right_start..=right_end)` spans,
/// prioritizing the longest and highest-similarity spans as canonical anchors.
fn coalesce_overlapping_spans(mut candidates: Vec<RawPassageSpan>) -> Vec<RawPassageSpan> {
    if candidates.len() <= 1 {
        return candidates;
    }

    // Longest & highest-similarity first so each coalesced cluster anchors its excerpt on its best run.
    candidates.sort_by(|a, b| {
        b.matched_tokens
            .cmp(&a.matched_tokens)
            .then_with(|| b.similarity.total_cmp(&a.similarity))
            .then_with(|| a.left_start_line.cmp(&b.left_start_line))
            .then_with(|| a.right_start_line.cmp(&b.right_start_line))
    });

    let mut kept: Vec<RawPassageSpan> = Vec::with_capacity(candidates.len().min(MAX_PASSAGES_PER_PAIR * 2));

    for cand in candidates {
        let mut merged_into_existing = false;
        for existing in &mut kept {
            let l_ov = overlap_inclusive(
                cand.left_start_line,
                cand.left_end_line,
                existing.left_start_line,
                existing.left_end_line,
            );
            let r_ov = overlap_inclusive(
                cand.right_start_line,
                cand.right_end_line,
                existing.right_start_line,
                existing.right_end_line,
            );
            if l_ov > 0 && r_ov > 0 {
                let single_line_before = existing.left_start_line == existing.left_end_line
                    && existing.right_start_line == existing.right_end_line;
                existing.left_start_line = existing.left_start_line.min(cand.left_start_line);
                existing.left_end_line = existing.left_end_line.max(cand.left_end_line);
                existing.right_start_line = existing.right_start_line.min(cand.right_start_line);
                existing.right_end_line = existing.right_end_line.max(cand.right_end_line);
                // Preserve the best anchor's byte range for single-line minified passages so the
                // ±64 B context slice centers on the longest matched run rather than a 100 KB line span.
                if !single_line_before
                    && existing.left_byte_end > existing.left_byte_start
                    && cand.left_byte_end > cand.left_byte_start
                {
                    existing.left_byte_start = existing.left_byte_start.min(cand.left_byte_start);
                    existing.left_byte_end = existing.left_byte_end.max(cand.left_byte_end);
                    existing.right_byte_start = existing.right_byte_start.min(cand.right_byte_start);
                    existing.right_byte_end = existing.right_byte_end.max(cand.right_byte_end);
                }
                existing.similarity = existing.similarity.max(cand.similarity);
                merged_into_existing = true;
                break;
            }
        }
        if !merged_into_existing {
            kept.push(cand);
        }
    }

    kept
}

/// Materialize bounded side-by-side excerpts ONLY for surviving passage spans.
pub(crate) fn materialize_passages(
    left_source: &str,
    right_source: &str,
    spans: Vec<RawPassageSpan>,
) -> Vec<MatchedPassage> {
    if spans.is_empty() {
        return Vec::new();
    }

    let mut passages = Vec::with_capacity(spans.len());
    for span in spans {
        let left_excerpt = extract_span_excerpt(
            left_source,
            span.left_start_line,
            span.left_end_line,
            span.left_byte_start,
            span.left_byte_end,
        );
        let right_excerpt = extract_span_excerpt(
            right_source,
            span.right_start_line,
            span.right_end_line,
            span.right_byte_start,
            span.right_byte_end,
        );
        passages.push(MatchedPassage {
            left_start_line: span.left_start_line,
            left_end_line: span.left_end_line,
            right_start_line: span.right_start_line,
            right_end_line: span.right_end_line,
            matched_tokens: span.matched_tokens,
            similarity: span.similarity,
            match_kind: span.match_kind,
            left_excerpt,
            right_excerpt,
        });
    }
    passages
}

/// Zero-HashMap two-pointer merge join over pre-sorted `(hash, token_start)` vectors on both
/// [`WinnowProfile`]s, prioritizing rarest shared fingerprint hashes first.
fn collect_winnow_seeds(
    left_winnow: &WinnowProfile,
    right_winnow: &WinnowProfile,
) -> Vec<(usize, usize)> {
    let left_owned: Cow<'_, [(u64, u32)]> = if !left_winnow.sorted_hash_positions.is_empty()
        || left_winnow.fingerprints.is_empty()
    {
        Cow::Borrowed(&left_winnow.sorted_hash_positions)
    } else {
        let mut v: Vec<(u64, u32)> = left_winnow
            .fingerprints
            .iter()
            .map(|fp| (fp.hash, u32::try_from(fp.token_start).unwrap_or(u32::MAX)))
            .collect();
        v.sort_unstable();
        Cow::Owned(v)
    };

    let right_owned: Cow<'_, [(u64, u32)]> = if !right_winnow.sorted_hash_positions.is_empty()
        || right_winnow.fingerprints.is_empty()
    {
        Cow::Borrowed(&right_winnow.sorted_hash_positions)
    } else {
        let mut v: Vec<(u64, u32)> = right_winnow
            .fingerprints
            .iter()
            .map(|fp| (fp.hash, u32::try_from(fp.token_start).unwrap_or(u32::MAX)))
            .collect();
        v.sort_unstable();
        Cow::Owned(v)
    };

    let lp = left_owned.as_ref();
    let rp = right_owned.as_ref();
    if lp.is_empty() || rp.is_empty() {
        return Vec::new();
    }

    let mut shared_groups: Vec<(usize, Range<usize>, Range<usize>)> = Vec::new();
    let mut i = 0;
    let mut j = 0;

    while i < lp.len() && j < rp.len() {
        match lp[i].0.cmp(&rp[j].0) {
            std::cmp::Ordering::Less => i += 1,
            std::cmp::Ordering::Greater => j += 1,
            std::cmp::Ordering::Equal => {
                let h = lp[i].0;
                let i_start = i;
                while i < lp.len() && lp[i].0 == h {
                    i += 1;
                }
                let j_start = j;
                while j < rp.len() && rp[j].0 == h {
                    j += 1;
                }
                let product = (i - i_start).saturating_mul(j - j_start);
                shared_groups.push((product, i_start..i, j_start..j));
            }
        }
    }

    // Prioritize rarest (most distinctive) shared fingerprints first so true alignment anchors
    // are always extended before repetitive boilerplate (e.g., SQL `INSERT` rows).
    shared_groups.sort_unstable_by_key(|(product, _, _)| *product);

    let mut seeds = Vec::with_capacity(shared_groups.len().min(MAX_TOTAL_SEEDS));
    for (product, l_range, r_range) in shared_groups {
        if seeds.len() >= MAX_TOTAL_SEEDS {
            break;
        }
        let l_slice = &lp[l_range];
        let r_slice = &rp[r_range];
        if product <= MAX_SEED_PAIRS_PER_HASH {
            for &(_, ls) in l_slice {
                for &(_, rs) in r_slice {
                    seeds.push((ls as usize, rs as usize));
                    if seeds.len() >= MAX_TOTAL_SEEDS {
                        return seeds;
                    }
                }
            }
        } else {
            // Subsample evenly to stay fast on pathological repetitive boilerplate.
            let l_step = (l_slice.len() / 12).max(1);
            let r_step = (r_slice.len() / 10).max(1);
            for &(_, ls) in l_slice.iter().step_by(l_step).take(12) {
                for &(_, rs) in r_slice.iter().step_by(r_step).take(10) {
                    seeds.push((ls as usize, rs as usize));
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
    let l_tok_h: Vec<u64> = left_tokens
        .iter()
        .map(|t| hash_str_64(t.canonical.as_ref()))
        .collect();
    let r_tok_h: Vec<u64> = right_tokens
        .iter()
        .map(|t| hash_str_64(t.canonical.as_ref()))
        .collect();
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
                let cand_span = (new_l_end - prev.l_start)
                    .max(new_r_end - prev.r_start)
                    .max(1);
                if cand_matched * 2 >= cand_span {
                    prev.l_end = new_l_end;
                    prev.r_end = new_r_end;
                    prev.matched_tokens = cand_matched.min(cand_span);
                    prev.exact_raw_tokens =
                        (prev.exact_raw_tokens + added_exact).min(prev.matched_tokens);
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

#[inline]
fn floor_char_boundary(s: &str, mut idx: usize) -> usize {
    idx = idx.min(s.len());
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    idx
}

#[inline]
fn ceil_char_boundary(s: &str, mut idx: usize) -> usize {
    idx = idx.min(s.len());
    while idx < s.len() && !s.is_char_boundary(idx) {
        idx += 1;
    }
    idx
}

/// Slice a single minified/long line around `[match_byte_start..match_byte_end]` with ±64 B context,
/// strictly preserving UTF-8 character boundaries and capping total output length.
fn slice_long_line_around_match(
    source: &str,
    line_start: usize,
    line_end: usize,
    match_byte_start: usize,
    match_byte_end: usize,
) -> String {
    let line_len = line_end.saturating_sub(line_start);
    if line_len <= LONG_LINE_BYTE_THRESHOLD {
        return source[line_start..line_end].to_string();
    }

    let has_anchor = match_byte_end > match_byte_start
        && match_byte_start >= line_start
        && match_byte_start < line_end;

    let (slice_start, slice_end) = if has_anchor {
        let m_start = match_byte_start.clamp(line_start, line_end);
        let m_end = match_byte_end.clamp(m_start, line_end);
        let raw_start = m_start.saturating_sub(LONG_LINE_CONTEXT_BYTES).max(line_start);
        let s = ceil_char_boundary(source, raw_start).min(line_end);
        let raw_end = m_end
            .saturating_add(LONG_LINE_CONTEXT_BYTES)
            .min(s.saturating_add(MAX_LONG_LINE_EXCERPT_BYTES))
            .min(line_end);
        let e = floor_char_boundary(source, raw_end).max(s);
        (s, e)
    } else {
        let s = line_start;
        let e = floor_char_boundary(source, line_start.saturating_add(MAX_LONG_LINE_EXCERPT_BYTES).min(line_end)).max(s);
        (s, e)
    };

    let prefix = if slice_start > line_start { "..." } else { "" };
    let suffix = if slice_end < line_end { "..." } else { "" };
    let mut out = String::with_capacity(prefix.len() + (slice_end - slice_start) + suffix.len());
    out.push_str(prefix);
    out.push_str(&source[slice_start..slice_end]);
    out.push_str(suffix);
    out
}

/// Extract a bounded excerpt directly from `source` for 1-based inclusive `start_line..=end_line`
/// without splitting the entire document into `Vec<&str>`. Long/minified lines (`> 512` bytes) are
/// sliced UTF-8-safely around `[byte_start..byte_end]` with ±64 B context.
pub(crate) fn extract_span_excerpt(
    source: &str,
    start_line: usize,
    end_line: usize,
    byte_start: usize,
    byte_end: usize,
) -> String {
    if source.is_empty() || start_line == 0 || end_line < start_line {
        return String::new();
    }

    let bytes = source.as_bytes();

    // Fast O(line_len) zero-scan path when a single-line span has a valid token byte anchor.
    if start_line == end_line && byte_end > byte_start && byte_start < bytes.len() {
        let line_start = memrchr(b'\n', &bytes[..byte_start]).map_or(0, |pos| pos + 1);
        let raw_line_end = memchr(b'\n', &bytes[byte_start..])
            .map_or(bytes.len(), |off| byte_start + off);
        let line_end = if raw_line_end > line_start && bytes[raw_line_end - 1] == b'\r' {
            raw_line_end - 1
        } else {
            raw_line_end
        };
        return slice_long_line_around_match(source, line_start, line_end, byte_start, byte_end);
    }

    // Stream newline positions directly with SIMD `memchr_iter` to collect only `start_line..=end_line`.
    let mut cur_line: usize = 1;
    let mut line_start: usize = 0;
    let mut out = String::new();
    let mut emitted_lines: usize = 0;
    let mut matched_lines_seen: usize = 0;

    let mut nl_iter = memchr_iter(b'\n', bytes);
    loop {
        let (raw_end, next_start, at_eof) = match nl_iter.next() {
            Some(pos) => (pos, pos + 1, false),
            None => {
                if line_start >= bytes.len() {
                    break;
                }
                (bytes.len(), bytes.len(), true)
            }
        };

        if cur_line >= start_line && cur_line <= end_line {
            matched_lines_seen += 1;
            if emitted_lines < MAX_EXCERPT_LINES {
                let line_end = if raw_end > line_start && bytes[raw_end - 1] == b'\r' {
                    raw_end - 1
                } else {
                    raw_end
                };

                let line_len = line_end.saturating_sub(line_start);
                let line_piece: Cow<'_, str> = if line_len > LONG_LINE_BYTE_THRESHOLD {
                    Cow::Owned(slice_long_line_around_match(
                        source, line_start, line_end, byte_start, byte_end,
                    ))
                } else {
                    Cow::Borrowed(&source[line_start..line_end])
                };

                if emitted_lines > 0 {
                    out.push('\n');
                }
                if out.len() + line_piece.len() > MAX_EXCERPT_BYTES {
                    // Count remaining lines in the requested span without allocating.
                    let remaining_est = end_line.saturating_sub(cur_line).saturating_add(1);
                    out.push_str(&format!("... (+{remaining_est} more lines)"));
                    return out;
                }
                out.push_str(&line_piece);
                emitted_lines += 1;
            }
        }

        if cur_line >= end_line || at_eof {
            break;
        }
        cur_line += 1;
        line_start = next_start;
    }

    if matched_lines_seen > emitted_lines {
        let omitted = matched_lines_seen - emitted_lines;
        out.push_str(&format!("\n... (+{omitted} more lines)"));
    }

    out
}

/// Extract a clean 1-based inclusive line range excerpt, gracefully capping very long passages
/// and slicing minified/long lines (`> 512` bytes) on safe UTF-8 boundaries.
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
        let line_slice: Cow<'_, str> = if line.len() > LONG_LINE_BYTE_THRESHOLD {
            let cut = floor_char_boundary(line, MAX_LONG_LINE_EXCERPT_BYTES);
            let mut truncated = String::with_capacity(cut + 3);
            truncated.push_str(&line[..cut]);
            truncated.push_str("...");
            Cow::Owned(truncated)
        } else {
            Cow::Borrowed(line)
        };
        if out.len() + line_slice.len() > MAX_EXCERPT_BYTES {
            let remaining = total_lines.saturating_sub(offset);
            out.push_str(&format!("... (+{remaining} more lines)"));
            return out;
        }
        out.push_str(&line_slice);
    }

    if total_lines > take_lines {
        let omitted = total_lines - take_lines;
        out.push_str(&format!("\n... (+{omitted} more lines)"));
    }

    out
}
