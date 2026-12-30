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

    // Collect deleted and inserted ranges tagged with their originating hunk index,
    // normalizing ONLY lines that belong to changed hunks (avoiding O(total_file_lines) allocs).
    struct BlockData {
        hunk_idx: usize,
        range: Range<usize>,
        norm: Vec<String>,
        non_ws_prefix: Vec<usize>,
        total_non_ws: usize,
    }

    let build_block = |hunk_idx: usize, range: Range<usize>, lines: &[&str]| -> BlockData {
        let len = range.len();
        let mut norm = Vec::with_capacity(len);
        let mut non_ws_prefix = Vec::with_capacity(len + 1);
        non_ws_prefix.push(0);
        let mut running = 0usize;
        for &line in &lines[range.clone()] {
            running += line.chars().filter(|c| !c.is_whitespace()).count();
            non_ws_prefix.push(running);
            norm.push(normalize_for_move(line));
        }
        BlockData {
            hunk_idx,
            range,
            norm,
            non_ws_prefix,
            total_non_ws: running,
        }
    };

    let del_blocks: Vec<BlockData> = hunks
        .iter()
        .enumerate()
        .filter(|(_, h)| !h.left_range.is_empty() && h.left_range.end <= left_lines.len())
        .map(|(idx, h)| build_block(idx, h.left_range.clone(), left_lines))
        .collect();

    let ins_blocks: Vec<BlockData> = hunks
        .iter()
        .enumerate()
        .filter(|(_, h)| !h.right_range.is_empty() && h.right_range.end <= right_lines.len())
        .map(|(idx, h)| build_block(idx, h.right_range.clone(), right_lines))
        .collect();

    if del_blocks.is_empty() || ins_blocks.is_empty() {
        return Vec::new();
    }

    // Precompute Stage 1 eligible blocks & signature sets ONCE before the outer loop.
    let ins_stage1: Vec<(usize, HashSet<&str>)> = ins_blocks
        .iter()
        .enumerate()
        .filter(|(_, b)| b.range.len() >= min_lines && b.total_non_ws >= min_chars)
        .map(|(idx, b)| (idx, block_line_set(&b.norm)))
        .collect();

    let mut candidates: Vec<CandidateMove> = Vec::new();

    // Stage 1: Whole-hunk fuzzy & exact matching between distinct hunks.
    // Cap pair budget on huge multi-thousand-hunk diffs; Stage 2's hash index handles exact moves in O(N).
    const MAX_STAGE1_PAIR_CHECKS: usize = 65_536;
    let mut stage1_checks = 0usize;

    'stage1: for del in &del_blocks {
        if del.range.len() < min_lines || del.total_non_ws < min_chars {
            continue;
        }
        let del_sig = block_line_set(&del.norm);

        for &(ins_idx, ref ins_sig) in &ins_stage1 {
            let ins = &ins_blocks[ins_idx];
            if del.hunk_idx == ins.hunk_idx {
                continue;
            }
            // Fast length ratio filter before overlap / LCS computation.
            let min_len = del.range.len().min(ins.range.len());
            let max_len = del.range.len().max(ins.range.len());
            if (2.0 * min_len as f32) / ((del.range.len() + ins.range.len()) as f32) < min_sim {
                continue;
            }
            stage1_checks += 1;
            if stage1_checks > MAX_STAGE1_PAIR_CHECKS {
                break 'stage1;
            }

            // Fast set overlap pre-filter using precomputed `ins_sig`.
            if quick_overlap_upper_bound(&del_sig, ins_sig) < min_sim * 0.85 {
                continue;
            }

            let sim = block_similarity(&del.norm, &ins.norm);
            if sim >= min_sim {
                candidates.push(CandidateMove {
                    source_range: del.range.clone(),
                    dest_range: ins.range.clone(),
                    similarity: sim,
                    line_count: max_len,
                });
            }
        }
    }

    // Stage 2: Sub-block exact normalized run matching for moved blocks embedded inside larger hunks.
    // Cap posting frequency per normalized line (<= 32) so ubiquitous lines like `}` or `return;`
    // never cause quadratic scanning.
    const MAX_STAGE2_POSTING_FREQ: usize = 32;
    enum PostingList {
        Entries(Vec<(usize, usize)>),
        Saturated,
    }

    let mut ins_line_index: HashMap<&str, PostingList> = HashMap::new();
    for (ins_idx, ins) in ins_blocks.iter().enumerate() {
        for (r_off, key) in ins.norm.iter().enumerate() {
            if key.is_empty() {
                continue;
            }
            match ins_line_index.get_mut(key.as_str()) {
                Some(PostingList::Saturated) => {}
                Some(PostingList::Entries(vec)) => {
                    if vec.len() >= MAX_STAGE2_POSTING_FREQ {
                        ins_line_index.insert(key.as_str(), PostingList::Saturated);
                    } else {
                        vec.push((ins_idx, r_off));
                    }
                }
                None => {
                    ins_line_index.insert(
                        key.as_str(),
                        PostingList::Entries(vec![(ins_idx, r_off)]),
                    );
                }
            }
        }
    }

    for del in &del_blocks {
        let mut l_off = 0usize;
        let del_len = del.norm.len();
        while l_off < del_len {
            let key = del.norm[l_off].as_str();
            if key.is_empty() {
                l_off += 1;
                continue;
            }

            let mut best_run: Option<(Range<usize>, Range<usize>)> = None;
            if let Some(PostingList::Entries(matches)) = ins_line_index.get(key) {
                for &(ins_idx, r_off) in matches {
                    let ins = &ins_blocks[ins_idx];
                    if ins.hunk_idx == del.hunk_idx {
                        continue;
                    }
                    let max_run = (del_len - l_off).min(ins.norm.len() - r_off);
                    let mut len = 1usize;
                    while len < max_run && del.norm[l_off + len] == ins.norm[r_off + len] {
                        len += 1;
                    }
                    if len >= min_lines {
                        let non_ws = del.non_ws_prefix[l_off + len] - del.non_ws_prefix[l_off];
                        if non_ws >= min_chars {
                            let is_better = best_run
                                .as_ref()
                                .is_none_or(|(bl, _)| len > bl.len());
                            if is_better {
                                let l_abs = del.range.start + l_off;
                                let r_abs = ins.range.start + r_off;
                                best_run = Some((l_abs..l_abs + len, r_abs..r_abs + len));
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
                l_off += advance;
            } else {
                l_off += 1;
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
    let mut out = String::with_capacity(line.len().min(128));
    let mut first = true;
    for word in line.split_whitespace() {
        if !first {
            out.push(' ');
        }
        out.push_str(word);
        first = false;
    }
    out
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
