use std::collections::{HashMap, HashSet};
use std::ops::Range;

use lc_core::DiffAlgorithmKind;
use serde::{Deserialize, Serialize};

use crate::algorithms::{DiffOp, diff_slices, intern_pair};
use crate::text_diff::DiffHunk;

/// Unique identifier linking a moved source block in the left document to its destination in the right.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct MoveId(pub usize);

/// Configuration thresholds governing block move detection.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MoveDetectionConfig {
    /// Minimum number of lines required for a block to qualify as moved.
    pub min_lines: usize,
    /// Minimum count of non-whitespace characters required (filters trivial brace/blank blocks).
    pub min_non_whitespace_chars: usize,
    /// Minimum normalized similarity (`0.0..=1.0`) for fuzzy moved-and-edited block matching.
    pub min_similarity: f32,
}

impl Default for MoveDetectionConfig {
    fn default() -> Self {
        Self {
            min_lines: 2,
            min_non_whitespace_chars: 16,
            min_similarity: 0.75,
        }
    }
}

/// A relocated multi-line code block detected between deleted and inserted hunks.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MovedBlock {
    pub id: MoveId,
    /// 0-based line range in the left document.
    pub source_range: Range<usize>,
    /// 0-based line range in the right document.
    pub dest_range: Range<usize>,
    /// Similarity score in `0.0..=1.0` (`1.0` for exact whitespace-normalized relocation).
    pub similarity: f32,
    pub line_count: usize,
}

#[derive(Debug, Clone)]
struct CandidateMove {
    source_range: Range<usize>,
    dest_range: Range<usize>,
    similarity: f32,
    line_count: usize,
}

/// Detect relocated multi-line code blocks across diff hunks.
///
/// Matches both exact moved blocks (including sub-blocks embedded inside larger hunks)
/// and moved-and-slightly-edited functions/blocks exceeding `config.min_similarity`.
pub fn detect_moves(
    left_lines: &[&str],
    right_lines: &[&str],
    hunks: &[DiffHunk],
    config: &MoveDetectionConfig,
) -> Vec<MovedBlock> {
    if hunks.len() < 2 || left_lines.is_empty() || right_lines.is_empty() {
        return Vec::new();
    }

    let min_lines = config.min_lines.max(1);
    let min_chars = config.min_non_whitespace_chars;
    let min_sim = config.min_similarity.clamp(0.1, 1.0);

    // Collect deleted and inserted ranges tagged with their originating hunk index.
    let del_blocks: Vec<(usize, Range<usize>)> = hunks
        .iter()
        .enumerate()
        .filter(|(_, h)| !h.left_range.is_empty() && h.left_range.end <= left_lines.len())
        .map(|(idx, h)| (idx, h.left_range.clone()))
        .collect();

    let ins_blocks: Vec<(usize, Range<usize>)> = hunks
        .iter()
        .enumerate()
        .filter(|(_, h)| !h.right_range.is_empty() && h.right_range.end <= right_lines.len())
        .map(|(idx, h)| (idx, h.right_range.clone()))
        .collect();

    if del_blocks.is_empty() || ins_blocks.is_empty() {
        return Vec::new();
    }

    let left_norm: Vec<String> = left_lines.iter().map(|s| normalize_for_move(s)).collect();
    let right_norm: Vec<String> = right_lines.iter().map(|s| normalize_for_move(s)).collect();

    let mut candidates: Vec<CandidateMove> = Vec::new();

    // Stage 1: Whole-hunk fuzzy & exact matching between distinct hunks.
    for &(del_hunk_idx, ref del_range) in &del_blocks {
        if del_range.len() < min_lines {
            continue;
        }
        let del_chars = count_non_ws_chars(&left_lines[del_range.clone()]);
        if del_chars < min_chars {
            continue;
        }
        let del_sig = block_line_set(&left_norm[del_range.clone()]);

        for &(ins_hunk_idx, ref ins_range) in &ins_blocks {
            if del_hunk_idx == ins_hunk_idx || ins_range.len() < min_lines {
                continue;
            }
            // Fast length ratio filter before full LCS computation.
            let min_len = del_range.len().min(ins_range.len());
            let max_len = del_range.len().max(ins_range.len());
            if (2.0 * min_len as f32) / ((del_range.len() + ins_range.len()) as f32) < min_sim {
                continue;
            }
            let ins_chars = count_non_ws_chars(&right_lines[ins_range.clone()]);
            if ins_chars < min_chars {
                continue;
            }

            // Fast set overlap pre-filter.
            let ins_sig = block_line_set(&right_norm[ins_range.clone()]);
            if quick_overlap_upper_bound(&del_sig, &ins_sig) < min_sim * 0.85 {
                continue;
            }

            let sim = block_similarity(
                &left_norm[del_range.clone()],
                &right_norm[ins_range.clone()],
            );
            if sim >= min_sim {
                candidates.push(CandidateMove {
                    source_range: del_range.clone(),
                    dest_range: ins_range.clone(),
                    similarity: sim,
                    line_count: max_len,
                });
            }
        }
    }

    // Stage 2: Sub-block exact normalized run matching for moved blocks embedded inside larger hunks.
    let mut ins_line_index: HashMap<&str, Vec<(usize, usize)>> = HashMap::new();
    for &(ins_hunk_idx, ref ins_range) in &ins_blocks {
        for r_line in ins_range.clone() {
            let key = right_norm[r_line].as_str();
            if !key.is_empty() {
                ins_line_index
                    .entry(key)
                    .or_default()
                    .push((ins_hunk_idx, r_line));
            }
        }
    }

    // Build quick lookup from right_line -> its hunk end boundary.
    let mut right_hunk_bounds: HashMap<usize, (usize, usize)> = HashMap::new();
    for &(ins_hunk_idx, ref ins_range) in &ins_blocks {
        for r_line in ins_range.clone() {
            right_hunk_bounds.insert(r_line, (ins_hunk_idx, ins_range.end));
        }
    }

    for &(del_hunk_idx, ref del_range) in &del_blocks {
        let mut l_line = del_range.start;
        while l_line < del_range.end {
            let key = left_norm[l_line].as_str();
            if key.is_empty() {
                l_line += 1;
                continue;
            }

            let mut best_run: Option<(Range<usize>, Range<usize>)> = None;
            if let Some(matches) = ins_line_index.get(key) {
                for &(ins_hunk_idx, r_start) in matches {
                    if ins_hunk_idx == del_hunk_idx {
                        continue;
                    }
                    let Some(&(_, r_hunk_end)) = right_hunk_bounds.get(&r_start) else {
                        continue;
                    };
                    let mut len = 1usize;
                    while l_line + len < del_range.end
                        && r_start + len < r_hunk_end
                        && left_norm[l_line + len] == right_norm[r_start + len]
                    {
                        len += 1;
                    }
                    if len >= min_lines {
                        let candidate_l = l_line..l_line + len;
                        let candidate_r = r_start..r_start + len;
                        if count_non_ws_chars(&left_lines[candidate_l.clone()]) >= min_chars {
                            let is_better = best_run
                                .as_ref()
                                .is_none_or(|(bl, _)| candidate_l.len() > bl.len());
                            if is_better {
                                best_run = Some((candidate_l, candidate_r));
                            }
                        }
                    }
                }
            }

            if let Some((src, dst)) = best_run {
                let advance = src.len();
                candidates.push(CandidateMove {
                    line_count: src.len(),
                    source_range: src,
                    dest_range: dst,
                    similarity: 1.0,
                });
                l_line += advance;
            } else {
                l_line += 1;
            }
        }
    }

    // Greedy non-overlapping selection prioritizing effective matched lines (average length * similarity),
    // then higher similarity so exact sub-blocks beat fuzzy supersets padded with unrelated edge lines.
    candidates.sort_by(|a, b| {
        let score_a = ((a.source_range.len() + a.dest_range.len()) as f32) * 0.5 * a.similarity;
        let score_b = ((b.source_range.len() + b.dest_range.len()) as f32) * 0.5 * b.similarity;
        score_b
            .total_cmp(&score_a)
            .then_with(|| b.similarity.total_cmp(&a.similarity))
            .then_with(|| b.line_count.cmp(&a.line_count))
            .then_with(|| a.source_range.start.cmp(&b.source_range.start))
            .then_with(|| a.dest_range.start.cmp(&b.dest_range.start))
    });

    let mut used_left: Vec<Range<usize>> = Vec::new();
    let mut used_right: Vec<Range<usize>> = Vec::new();
    let mut selected: Vec<CandidateMove> = Vec::new();

    for cand in candidates {
        if overlaps_any(&cand.source_range, &used_left)
            || overlaps_any(&cand.dest_range, &used_right)
        {
            continue;
        }
        used_left.push(cand.source_range.clone());
        used_right.push(cand.dest_range.clone());
        selected.push(cand);
    }

    selected.sort_by_key(|c| (c.source_range.start, c.dest_range.start));

    selected
        .into_iter()
        .enumerate()
        .map(|(idx, c)| MovedBlock {
            id: MoveId(idx),
            source_range: c.source_range,
            dest_range: c.dest_range,
            similarity: c.similarity,
            line_count: c.line_count,
        })
        .collect()
}

fn normalize_for_move(line: &str) -> String {
    line.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn count_non_ws_chars(lines: &[&str]) -> usize {
    lines
        .iter()
        .map(|l| l.chars().filter(|c| !c.is_whitespace()).count())
        .sum()
}

fn block_line_set(lines: &[String]) -> HashSet<&str> {
    lines
        .iter()
        .map(String::as_str)
        .filter(|s| !s.is_empty())
        .collect()
}

fn quick_overlap_upper_bound(a: &HashSet<&str>, b: &HashSet<&str>) -> f32 {
    if a.is_empty() && b.is_empty() {
        return 1.0;
    }
    let inter = a.intersection(b).count();
    (2.0 * inter as f32) / (a.len() + b.len()) as f32
}

fn block_similarity(left: &[String], right: &[String]) -> f32 {
    if left == right {
        return 1.0;
    }
    if left.is_empty() || right.is_empty() {
        return 0.0;
    }
    let (l_ids, r_ids) = intern_pair(left, right);
    let ops = diff_slices(DiffAlgorithmKind::Myers, &l_ids, &r_ids);
    let mut equal_lines = 0usize;
    for op in ops {
        if let DiffOp::Equal { left: l, .. } = op {
            equal_lines += l.len();
        }
    }
    (2.0 * equal_lines as f32) / (left.len() + right.len()) as f32
}

fn overlaps_any(range: &Range<usize>, existing: &[Range<usize>]) -> bool {
    existing
        .iter()
        .any(|r| range.start < r.end && r.start < range.end)
}
