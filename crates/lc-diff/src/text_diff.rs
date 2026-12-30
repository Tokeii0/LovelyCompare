use std::borrow::Cow;
use std::ops::Range;

use lc_core::{
    ComparisonRules, DiffAlgorithmKind, DiffKind, GrammarRule, ReportDiffLine, ReportTextHunk,
};
use serde::{Deserialize, Serialize};

use crate::algorithms::{DiffOp, diff_slices, intern_pair};
use crate::encoding::{LineSlice, split_lines_with_eol};
use crate::error::{DiffError, Result};
use crate::inline::{InlineDiff, diff_inline_words};
use crate::moves::{MoveDetectionConfig, MoveId, MovedBlock, detect_moves};
use crate::rules::{DiffImportance, RuleEngine};

/// Maximum number of hunks for running full block move detection so pathological
/// 100k-line random files remain fast.
const MAX_HUNKS_FOR_MOVE_DETECTION: usize = 2_000;

/// Maximum block size for similarity-guided intra-hunk line pairing.
const MAX_SMART_PAIR_BLOCK: usize = 32;

/// User-specified manual line alignment anchor pairs `(left_line, right_line)` (0-based).
///
/// Anchors partition both documents into independent segments that are diffed separately,
/// forcing each anchored pair onto the same aligned row.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ManualAlignment {
    pub anchors: Vec<(usize, usize)>,
}

impl ManualAlignment {
    pub fn new() -> Self {
        Self {
            anchors: Vec::new(),
        }
    }

    pub fn from_pairs(anchors: Vec<(usize, usize)>) -> Self {
        Self { anchors }
    }

    /// Add an anchor pair `(left_line, right_line)` keeping anchors sorted and non-crossing.
    pub fn add_anchor(&mut self, left_line: usize, right_line: usize) -> Result<()> {
        let mut candidate = self.anchors.clone();
        candidate.push((left_line, right_line));
        let validated = Self::normalize_anchors(&candidate, usize::MAX, usize::MAX)?;
        self.anchors = validated;
        Ok(())
    }

    pub fn remove_anchor(&mut self, left_line: usize, right_line: usize) -> bool {
        let before = self.anchors.len();
        self.anchors
            .retain(|&(l, r)| !(l == left_line && r == right_line));
        self.anchors.len() != before
    }

    pub fn clear(&mut self) {
        self.anchors.clear();
    }

    pub fn is_empty(&self) -> bool {
        self.anchors.is_empty()
    }

    fn validate_for_lengths(
        &self,
        left_len: usize,
        right_len: usize,
    ) -> Result<Vec<(usize, usize)>> {
        Self::normalize_anchors(&self.anchors, left_len, right_len)
    }

    fn normalize_anchors(
        raw: &[(usize, usize)],
        left_len: usize,
        right_len: usize,
    ) -> Result<Vec<(usize, usize)>> {
        if raw.is_empty() {
            return Ok(Vec::new());
        }
        let mut sorted = raw.to_vec();
        sorted.sort_unstable();
        sorted.dedup();

        for (idx, &(l, r)) in sorted.iter().enumerate() {
            if l >= left_len || r >= right_len {
                return Err(DiffError::InvalidAnchor {
                    reason: format!(
                        "anchor ({l}, {r}) out of bounds for document lengths ({left_len}, {right_len})"
                    ),
                });
            }
            if idx > 0 {
                let (pl, pr) = sorted[idx - 1];
                if l <= pl || r <= pr {
                    return Err(DiffError::InvalidAnchor {
                        reason: format!(
                            "crossing or duplicate anchors ({pl}, {pr}) and ({l}, {r})"
                        ),
                    });
                }
            }
        }
        Ok(sorted)
    }
}

/// Complete configuration options for running [`diff_text`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiffOptions {
    pub rules: ComparisonRules,
    pub grammar_rules: Vec<GrammarRule>,
    pub manual_alignment: ManualAlignment,
    pub compute_inline: bool,
    pub move_config: MoveDetectionConfig,
    pub context_lines: usize,
}

impl Default for DiffOptions {
    fn default() -> Self {
        Self {
            rules: ComparisonRules::default(),
            grammar_rules: Vec::new(),
            manual_alignment: ManualAlignment::default(),
            compute_inline: true,
            move_config: MoveDetectionConfig::default(),
            context_lines: 3,
        }
    }
}

impl DiffOptions {
    pub fn with_algorithm(mut self, algorithm: DiffAlgorithmKind) -> Self {
        self.rules.algorithm = algorithm;
        self
    }

    pub fn with_rules(mut self, rules: ComparisonRules) -> Self {
        self.rules = rules;
        self
    }

    pub fn with_grammar_rules(mut self, grammar_rules: Vec<GrammarRule>) -> Self {
        self.grammar_rules = grammar_rules;
        self
    }

    pub fn with_manual_alignment(mut self, alignment: ManualAlignment) -> Self {
        self.manual_alignment = alignment;
        self
    }

    pub fn with_inline(mut self, compute_inline: bool) -> Self {
        self.compute_inline = compute_inline;
        self
    }
}

/// A single side-by-side aligned row in a text comparison.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AlignedRow {
    pub kind: DiffKind,
    pub importance: DiffImportance,
    pub left_line: Option<usize>,
    pub right_line: Option<usize>,
    pub left_text: Option<String>,
    pub right_text: Option<String>,
    pub inline: Option<InlineDiff>,
    pub move_id: Option<MoveId>,
    pub hunk_id: Option<usize>,
}

/// A contiguous change block connecting left/right line ranges and aligned row indices.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffHunk {
    pub id: usize,
    pub kind: DiffKind,
    pub importance: DiffImportance,
    pub left_range: Range<usize>,
    pub right_range: Range<usize>,
    pub row_range: Range<usize>,
    pub move_id: Option<MoveId>,
}

/// Summary metrics for a text comparison result.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffStats {
    pub total_rows: usize,
    pub left_lines: usize,
    pub right_lines: usize,
    pub equal_lines: usize,
    pub added_lines: usize,
    pub removed_lines: usize,
    pub modified_lines: usize,
    pub moved_lines: usize,
    pub unimportant_lines: usize,
    pub hunk_count: usize,
    pub important_hunk_count: usize,
    pub moved_blocks: usize,
}

/// Complete output of a side-by-side text diff.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiffResult {
    pub algorithm: DiffAlgorithmKind,
    pub rows: Vec<AlignedRow>,
    pub hunks: Vec<DiffHunk>,
    pub moves: Vec<MovedBlock>,
    pub stats: DiffStats,
}

impl DiffResult {
    /// True if left and right are exact byte/line matches with zero hunks.
    pub fn is_identical(&self) -> bool {
        self.hunks.is_empty()
    }

    /// True if there are no [`DiffImportance::Important`] differences.
    pub fn is_semantically_identical(&self) -> bool {
        self.stats.important_hunk_count == 0
    }

    /// Find the next hunk starting strictly after `current_row`.
    pub fn next_hunk(&self, current_row: usize, important_only: bool) -> Option<&DiffHunk> {
        self.hunks.iter().find(|h| {
            h.row_range.start > current_row
                && (!important_only || h.importance == DiffImportance::Important)
        })
    }

    /// Find the previous hunk starting strictly before `current_row`.
    pub fn prev_hunk(&self, current_row: usize, important_only: bool) -> Option<&DiffHunk> {
        self.hunks.iter().rev().find(|h| {
            h.row_range.start < current_row
                && (!important_only || h.importance == DiffImportance::Important)
        })
    }

    /// Convert diff hunks into `lc_core::ReportTextHunk` entries for HTML/MD/JSON/Patch export.
    pub fn to_report_hunks(&self, context_lines: usize) -> Vec<ReportTextHunk> {
        if self.hunks.is_empty() {
            return Vec::new();
        }

        // Merge hunks whose context windows overlap.
        let mut windows: Vec<Range<usize>> = Vec::new();
        for hunk in &self.hunks {
            let start = hunk.row_range.start.saturating_sub(context_lines);
            let end = (hunk.row_range.end + context_lines).min(self.rows.len());
            if let Some(last) = windows.last_mut()
                && start <= last.end
            {
                last.end = last.end.max(end);
            } else {
                windows.push(start..end);
            }
        }

        let mut out = Vec::with_capacity(windows.len());
        for win in windows {
            let mut lines = Vec::new();
            let mut old_start: Option<usize> = None;
            let mut new_start: Option<usize> = None;
            let mut old_count = 0usize;
            let mut new_count = 0usize;

            for row in &self.rows[win] {
                match row.kind {
                    DiffKind::Unchanged => {
                        if let Some(l) = row.left_line {
                            old_start.get_or_insert(l + 1);
                            old_count += 1;
                        }
                        if let Some(r) = row.right_line {
                            new_start.get_or_insert(r + 1);
                            new_count += 1;
                        }
                        lines.push(ReportDiffLine {
                            kind: DiffKind::Unchanged,
                            old_line: row.left_line.map(|n| n + 1),
                            new_line: row.right_line.map(|n| n + 1),
                            content: row.left_text.clone().unwrap_or_default(),
                        });
                    }
                    DiffKind::Removed => {
                        if let Some(l) = row.left_line {
                            old_start.get_or_insert(l + 1);
                            old_count += 1;
                        }
                        lines.push(ReportDiffLine {
                            kind: DiffKind::Removed,
                            old_line: row.left_line.map(|n| n + 1),
                            new_line: None,
                            content: row.left_text.clone().unwrap_or_default(),
                        });
                    }
                    DiffKind::Added => {
                        if let Some(r) = row.right_line {
                            new_start.get_or_insert(r + 1);
                            new_count += 1;
                        }
                        lines.push(ReportDiffLine {
                            kind: DiffKind::Added,
                            old_line: None,
                            new_line: row.right_line.map(|n| n + 1),
                            content: row.right_text.clone().unwrap_or_default(),
                        });
                    }
                    DiffKind::Modified | DiffKind::Moved | DiffKind::Conflict => {
                        if let Some(l) = row.left_line {
                            old_start.get_or_insert(l + 1);
                            old_count += 1;
                            lines.push(ReportDiffLine {
                                kind: DiffKind::Removed,
                                old_line: Some(l + 1),
                                new_line: None,
                                content: row.left_text.clone().unwrap_or_default(),
                            });
                        }
                        if let Some(r) = row.right_line {
                            new_start.get_or_insert(r + 1);
                            new_count += 1;
                            lines.push(ReportDiffLine {
                                kind: DiffKind::Added,
                                old_line: None,
                                new_line: Some(r + 1),
                                content: row.right_text.clone().unwrap_or_default(),
                            });
                        }
                    }
                }
            }

            out.push(ReportTextHunk {
                old_start: old_start.unwrap_or(1),
                old_count,
                new_start: new_start.unwrap_or(1),
                new_count,
                context_header: None,
                lines,
            });
        }
        out
    }

    /// Recompute [`DiffStats`] after post-processing (e.g. AST semantic noise suppression).
    pub fn recompute_stats(&mut self) {
        let mut stats = DiffStats {
            total_rows: self.rows.len(),
            left_lines: self.stats.left_lines,
            right_lines: self.stats.right_lines,
            hunk_count: self.hunks.len(),
            moved_blocks: self.moves.len(),
            ..DiffStats::default()
        };

        for row in &self.rows {
            match row.kind {
                DiffKind::Unchanged => stats.equal_lines += 1,
                DiffKind::Added => stats.added_lines += 1,
                DiffKind::Removed => stats.removed_lines += 1,
                DiffKind::Modified | DiffKind::Conflict => stats.modified_lines += 1,
                DiffKind::Moved => stats.moved_lines += 1,
            }
            if row.importance == DiffImportance::Unimportant {
                stats.unimportant_lines += 1;
            }
        }

        stats.important_hunk_count = self
            .hunks
            .iter()
            .filter(|h| h.importance == DiffImportance::Important)
            .count();

        self.stats = stats;
    }
}

/// Convenience helper running [`diff_text`] with default options.
pub fn diff_text_default(left: &str, right: &str) -> DiffResult {
    diff_text(left, right, &DiffOptions::default()).unwrap_or_else(|_| DiffResult {
        algorithm: DiffAlgorithmKind::Histogram,
        rows: Vec::new(),
        hunks: Vec::new(),
        moves: Vec::new(),
        stats: DiffStats::default(),
    })
}

/// Convenience helper running [`diff_text`] with a chosen algorithm and default rules.
pub fn diff_text_with_algorithm(
    left: &str,
    right: &str,
    algorithm: DiffAlgorithmKind,
) -> DiffResult {
    let opts = DiffOptions::default().with_algorithm(algorithm);
    diff_text(left, right, &opts).unwrap_or_else(|_| DiffResult {
        algorithm,
        rows: Vec::new(),
        hunks: Vec::new(),
        moves: Vec::new(),
        stats: DiffStats::default(),
    })
}

/// Compute a full side-by-side text diff honoring algorithm selection, comparison & grammar rules,
/// manual line alignment anchors, intra-line inline diffing, and block move detection.
pub fn diff_text(left: &str, right: &str, options: &DiffOptions) -> Result<DiffResult> {
    let (left_slices, _) = split_lines_with_eol(left);
    let (right_slices, _) = split_lines_with_eol(right);

    let anchors = options
        .manual_alignment
        .validate_for_lengths(left_slices.len(), right_slices.len())?;

    let engine = RuleEngine::new(options.rules.clone(), options.grammar_rules.clone())?;
    let (left_keys, left_blanks) = engine.normalize_document_lines(left, &left_slices);
    let (right_keys, right_blanks) = engine.normalize_document_lines(right, &right_slices);

    let ctx = DiffContext {
        left_slices: &left_slices,
        right_slices: &right_slices,
        left_keys: &left_keys,
        right_keys: &right_keys,
        left_blanks: &left_blanks,
        right_blanks: &right_blanks,
        engine: &engine,
        compute_inline: options.compute_inline,
    };

    let mut rows = Vec::with_capacity(left_slices.len().max(right_slices.len()) + 16);

    if anchors.is_empty() {
        diff_segment(&ctx, 0..left_slices.len(), 0..right_slices.len(), &mut rows);
    } else {
        let mut l_start = 0usize;
        let mut r_start = 0usize;
        for (al, ar) in anchors {
            if l_start < al || r_start < ar {
                diff_segment(&ctx, l_start..al, r_start..ar, &mut rows);
            }
            rows.push(build_paired_row(&ctx, al, ar));
            l_start = al + 1;
            r_start = ar + 1;
        }
        if l_start < left_slices.len() || r_start < right_slices.len() {
            diff_segment(
                &ctx,
                l_start..left_slices.len(),
                r_start..right_slices.len(),
                &mut rows,
            );
        }
    }

    let mut hunks = build_hunks(&mut rows);

    let moves = if options.rules.detect_moves
        && hunks.len() >= 2
        && hunks.len() <= MAX_HUNKS_FOR_MOVE_DETECTION
    {
        let left_contents: Vec<&str> = left_slices.iter().map(|s| s.content).collect();
        let right_contents: Vec<&str> = right_slices.iter().map(|s| s.content).collect();
        detect_moves(&left_contents, &right_contents, &hunks, &options.move_config)
    } else {
        Vec::new()
    };

    if !moves.is_empty() {
        apply_moves_to_rows_and_hunks(&mut rows, &mut hunks, &moves);
    }

    let mut result = DiffResult {
        algorithm: options.rules.algorithm,
        rows,
        hunks,
        moves,
        stats: DiffStats {
            left_lines: left_slices.len(),
            right_lines: right_slices.len(),
            ..DiffStats::default()
        },
    };
    result.recompute_stats();
    Ok(result)
}

struct DiffContext<'a> {
    left_slices: &'a [LineSlice<'a>],
    right_slices: &'a [LineSlice<'a>],
    left_keys: &'a [Cow<'a, str>],
    right_keys: &'a [Cow<'a, str>],
    left_blanks: &'a [bool],
    right_blanks: &'a [bool],
    engine: &'a RuleEngine,
    compute_inline: bool,
}

fn diff_segment(
    ctx: &DiffContext<'_>,
    l_range: Range<usize>,
    r_range: Range<usize>,
    rows: &mut Vec<AlignedRow>,
) {
    if l_range.is_empty() && r_range.is_empty() {
        return;
    }
    if l_range.is_empty() {
        for r in r_range {
            rows.push(build_added_row(ctx, r));
        }
        return;
    }
    if r_range.is_empty() {
        for l in l_range {
            rows.push(build_removed_row(ctx, l));
        }
        return;
    }

    if ctx.engine.rules().ignore_blank_lines {
        diff_segment_ignoring_blanks(ctx, l_range, r_range, rows);
        return;
    }

    let (l_ids, r_ids) = intern_pair(&ctx.left_keys[l_range.clone()], &ctx.right_keys[r_range.clone()]);
    let ops = diff_slices(ctx.engine.rules().algorithm, &l_ids, &r_ids);

    for op in ops {
        match op {
            DiffOp::Equal { left, right } => {
                for (dl, dr) in left.zip(right) {
                    rows.push(build_paired_row(ctx, l_range.start + dl, r_range.start + dr));
                }
            }
            DiffOp::Delete { left, .. } => {
                for dl in left {
                    rows.push(build_removed_row(ctx, l_range.start + dl));
                }
            }
            DiffOp::Insert { right, .. } => {
                for dr in right {
                    rows.push(build_added_row(ctx, r_range.start + dr));
                }
            }
            DiffOp::Replace { left, right } => {
                let gl = (l_range.start + left.start)..(l_range.start + left.end);
                let gr = (r_range.start + right.start)..(r_range.start + right.end);
                emit_replace_rows(ctx, gl, gr, rows);
            }
        }
    }
}

/// Diff only non-blank lines inside a segment, then re-interleave blank lines cleanly
/// as `DiffImportance::Unimportant` so blank lines never distort surrounding line alignment.
fn diff_segment_ignoring_blanks(
    ctx: &DiffContext<'_>,
    l_range: Range<usize>,
    r_range: Range<usize>,
    rows: &mut Vec<AlignedRow>,
) {
    let l_nonblank: Vec<usize> = l_range.clone().filter(|&i| !ctx.left_blanks[i]).collect();
    let r_nonblank: Vec<usize> = r_range.clone().filter(|&i| !ctx.right_blanks[i]).collect();

    let l_nb_keys: Vec<&str> = l_nonblank.iter().map(|&i| ctx.left_keys[i].as_ref()).collect();
    let r_nb_keys: Vec<&str> = r_nonblank.iter().map(|&i| ctx.right_keys[i].as_ref()).collect();
    let (l_ids, r_ids) = intern_pair(&l_nb_keys, &r_nb_keys);
    let ops = diff_slices(ctx.engine.rules().algorithm, &l_ids, &r_ids);

    let mut cur_l = l_range.start;
    let mut cur_r = r_range.start;

    for op in ops {
        match op {
            DiffOp::Equal { left, right } => {
                for (nl, nr) in left.zip(right) {
                    let gl = l_nonblank[nl];
                    let gr = r_nonblank[nr];
                    flush_blank_gap(ctx, cur_l..gl, cur_r..gr, rows);
                    rows.push(build_paired_row(ctx, gl, gr));
                    cur_l = gl + 1;
                    cur_r = gr + 1;
                }
            }
            DiffOp::Delete { left, .. } => {
                let first_gl = l_nonblank[left.start];
                let last_gl = l_nonblank[left.end - 1];
                flush_blank_gap(ctx, cur_l..first_gl, cur_r..cur_r, rows);
                for gl in first_gl..=last_gl {
                    rows.push(build_removed_row(ctx, gl));
                }
                cur_l = last_gl + 1;
            }
            DiffOp::Insert { right, .. } => {
                let first_gr = r_nonblank[right.start];
                let last_gr = r_nonblank[right.end - 1];
                flush_blank_gap(ctx, cur_l..cur_l, cur_r..first_gr, rows);
                for gr in first_gr..=last_gr {
                    rows.push(build_added_row(ctx, gr));
                }
                cur_r = last_gr + 1;
            }
            DiffOp::Replace { left, right } => {
                let first_gl = l_nonblank[left.start];
                let last_gl = l_nonblank[left.end - 1];
                let first_gr = r_nonblank[right.start];
                let last_gr = r_nonblank[right.end - 1];
                flush_blank_gap(ctx, cur_l..first_gl, cur_r..first_gr, rows);
                emit_replace_rows(ctx, first_gl..last_gl + 1, first_gr..last_gr + 1, rows);
                cur_l = last_gl + 1;
                cur_r = last_gr + 1;
            }
        }
    }

    flush_blank_gap(ctx, cur_l..l_range.end, cur_r..r_range.end, rows);
}

fn flush_blank_gap(
    ctx: &DiffContext<'_>,
    l_gap: Range<usize>,
    r_gap: Range<usize>,
    rows: &mut Vec<AlignedRow>,
) {
    let shared = l_gap.len().min(r_gap.len());
    for i in 0..shared {
        rows.push(build_paired_row(ctx, l_gap.start + i, r_gap.start + i));
    }
    for l in (l_gap.start + shared)..l_gap.end {
        rows.push(build_removed_row(ctx, l));
    }
    for r in (r_gap.start + shared)..r_gap.end {
        rows.push(build_added_row(ctx, r));
    }
}

fn build_paired_row(ctx: &DiffContext<'_>, l: usize, r: usize) -> AlignedRow {
    let left_slice = ctx.left_slices[l];
    let right_slice = ctx.right_slices[r];
    let importance = ctx.engine.classify_pair(
        Some(left_slice),
        Some(right_slice),
        Some(&ctx.left_keys[l]),
        Some(&ctx.right_keys[r]),
        ctx.left_blanks[l],
        ctx.right_blanks[r],
    );

    let kind = if importance == DiffImportance::Equal {
        DiffKind::Unchanged
    } else {
        DiffKind::Modified
    };

    let inline = if ctx.compute_inline && kind == DiffKind::Modified {
        Some(diff_inline_words(left_slice.content, right_slice.content))
    } else {
        None
    };

    AlignedRow {
        kind,
        importance,
        left_line: Some(l),
        right_line: Some(r),
        left_text: Some(left_slice.content.to_string()),
        right_text: Some(right_slice.content.to_string()),
        inline,
        move_id: None,
        hunk_id: None,
    }
}

fn build_removed_row(ctx: &DiffContext<'_>, l: usize) -> AlignedRow {
    let left_slice = ctx.left_slices[l];
    let importance = ctx.engine.classify_pair(
        Some(left_slice),
        None,
        Some(&ctx.left_keys[l]),
        None,
        ctx.left_blanks[l],
        false,
    );
    AlignedRow {
        kind: DiffKind::Removed,
        importance,
        left_line: Some(l),
        right_line: None,
        left_text: Some(left_slice.content.to_string()),
        right_text: None,
        inline: None,
        move_id: None,
        hunk_id: None,
    }
}

fn build_added_row(ctx: &DiffContext<'_>, r: usize) -> AlignedRow {
    let right_slice = ctx.right_slices[r];
    let importance = ctx.engine.classify_pair(
        None,
        Some(right_slice),
        None,
        Some(&ctx.right_keys[r]),
        false,
        ctx.right_blanks[r],
    );
    AlignedRow {
        kind: DiffKind::Added,
        importance,
        left_line: None,
        right_line: Some(r),
        left_text: None,
        right_text: Some(right_slice.content.to_string()),
        inline: None,
        move_id: None,
        hunk_id: None,
    }
}

/// Align lines within a `Replace` hunk. For moderate blocks of unequal height, use a small
/// similarity DP so modified lines pair cleanly with their true counterparts rather than drifting.
fn emit_replace_rows(
    ctx: &DiffContext<'_>,
    gl: Range<usize>,
    gr: Range<usize>,
    rows: &mut Vec<AlignedRow>,
) {
    let l_len = gl.len();
    let r_len = gr.len();

    if l_len == r_len || l_len > MAX_SMART_PAIR_BLOCK || r_len > MAX_SMART_PAIR_BLOCK {
        let paired = l_len.min(r_len);
        for i in 0..paired {
            rows.push(build_paired_row(ctx, gl.start + i, gr.start + i));
        }
        for i in paired..l_len {
            rows.push(build_removed_row(ctx, gl.start + i));
        }
        for i in paired..r_len {
            rows.push(build_added_row(ctx, gr.start + i));
        }
        return;
    }

    // Small unequal replace block: Needleman-Wunsch alignment maximizing line similarity.
    const PAIR_THRESHOLD: f32 = 0.35;
    let cols = r_len + 1;
    let mut dp = vec![0.0f32; (l_len + 1) * cols];
    let mut trace = vec![0u8; (l_len + 1) * cols]; // 1 = diag, 2 = up (del), 3 = left (ins)

    for i in 1..=l_len {
        trace[i * cols] = 2;
    }
    for slot in trace.iter_mut().take(r_len + 1).skip(1) {
        *slot = 3;
    }

    for i in 1..=l_len {
        let l_txt = ctx.left_slices[gl.start + i - 1].content;
        for j in 1..=r_len {
            let r_txt = ctx.right_slices[gr.start + j - 1].content;
            let sim = fast_line_similarity(l_txt, r_txt);
            let diag = if sim >= PAIR_THRESHOLD {
                dp[(i - 1) * cols + (j - 1)] + sim
            } else {
                dp[(i - 1) * cols + (j - 1)] - 0.01
            };
            let up = dp[(i - 1) * cols + j];
            let left = dp[i * cols + (j - 1)];

            if diag >= up && diag >= left && sim >= PAIR_THRESHOLD {
                dp[i * cols + j] = diag;
                trace[i * cols + j] = 1;
            } else if up >= left {
                dp[i * cols + j] = up;
                trace[i * cols + j] = 2;
            } else {
                dp[i * cols + j] = left;
                trace[i * cols + j] = 3;
            }
        }
    }

    let mut steps = Vec::with_capacity(l_len + r_len);
    let mut i = l_len;
    let mut j = r_len;
    while i > 0 || j > 0 {
        match trace[i * cols + j] {
            1 => {
                steps.push((Some(gl.start + i - 1), Some(gr.start + j - 1)));
                i -= 1;
                j -= 1;
            }
            2 => {
                steps.push((Some(gl.start + i - 1), None));
                i -= 1;
            }
            _ => {
                steps.push((None, Some(gr.start + j - 1)));
                j -= 1;
            }
        }
    }
    steps.reverse();

    for (l_opt, r_opt) in steps {
        match (l_opt, r_opt) {
            (Some(l), Some(r)) => rows.push(build_paired_row(ctx, l, r)),
            (Some(l), None) => rows.push(build_removed_row(ctx, l)),
            (None, Some(r)) => rows.push(build_added_row(ctx, r)),
            (None, None) => {}
        }
    }
}

fn fast_line_similarity(a: &str, b: &str) -> f32 {
    const MAX_SIMILARITY_BYTES: usize = 512;

    let at = a.trim();
    let bt = b.trim();
    if at == bt {
        return 1.0;
    }
    if at.is_empty() || bt.is_empty() {
        return 0.0;
    }
    // Lightweight stack-allocated bigram Dice coefficient capped at 512 bytes (zero heap allocs).
    let ab = at.as_bytes();
    let bb = bt.as_bytes();
    let ab = &ab[..ab.len().min(MAX_SIMILARITY_BYTES)];
    let bb = &bb[..bb.len().min(MAX_SIMILARITY_BYTES)];
    if ab.len() < 2 || bb.len() < 2 {
        return if ab[0] == bb[0] { 0.5 } else { 0.0 };
    }

    let a_len = ab.len() - 1;
    let b_len = bb.len() - 1;
    let mut a_bigrams = [0u16; MAX_SIMILARITY_BYTES - 1];
    let mut b_bigrams = [0u16; MAX_SIMILARITY_BYTES - 1];

    for (dst, pair) in a_bigrams[..a_len].iter_mut().zip(ab.windows(2)) {
        *dst = u16::from_ne_bytes([pair[0], pair[1]]);
    }
    for (dst, pair) in b_bigrams[..b_len].iter_mut().zip(bb.windows(2)) {
        *dst = u16::from_ne_bytes([pair[0], pair[1]]);
    }

    let a_slice = &mut a_bigrams[..a_len];
    let b_slice = &mut b_bigrams[..b_len];
    a_slice.sort_unstable();
    b_slice.sort_unstable();

    let mut inter = 0usize;
    let mut i = 0usize;
    let mut j = 0usize;
    while i < a_len && j < b_len {
        match a_slice[i].cmp(&b_slice[j]) {
            std::cmp::Ordering::Equal => {
                inter += 1;
                i += 1;
                j += 1;
            }
            std::cmp::Ordering::Less => i += 1,
            std::cmp::Ordering::Greater => j += 1,
        }
    }

    (2.0 * inter as f32) / (a_len + b_len) as f32
}

fn build_hunks(rows: &mut [AlignedRow]) -> Vec<DiffHunk> {
    let mut hunks = Vec::new();
    let mut i = 0usize;
    let mut last_left_end = 0usize;
    let mut last_right_end = 0usize;

    while i < rows.len() {
        if rows[i].kind == DiffKind::Unchanged {
            if let Some(l) = rows[i].left_line {
                last_left_end = l + 1;
            }
            if let Some(r) = rows[i].right_line {
                last_right_end = r + 1;
            }
            i += 1;
            continue;
        }

        let start = i;
        let hunk_id = hunks.len();
        let mut left_start: Option<usize> = None;
        let mut left_end = last_left_end;
        let mut right_start: Option<usize> = None;
        let mut right_end = last_right_end;
        let mut has_added = false;
        let mut has_removed = false;
        let mut has_modified = false;
        let mut has_important = false;

        while i < rows.len() && rows[i].kind != DiffKind::Unchanged {
            let row = &mut rows[i];
            row.hunk_id = Some(hunk_id);
            if let Some(l) = row.left_line {
                left_start.get_or_insert(l);
                left_end = l + 1;
            }
            if let Some(r) = row.right_line {
                right_start.get_or_insert(r);
                right_end = r + 1;
            }
            match row.kind {
                DiffKind::Added => has_added = true,
                DiffKind::Removed => has_removed = true,
                DiffKind::Modified | DiffKind::Moved | DiffKind::Conflict => has_modified = true,
                DiffKind::Unchanged => {}
            }
            if row.importance == DiffImportance::Important {
                has_important = true;
            }
            i += 1;
        }

        let left_range = match left_start {
            Some(ls) => ls..left_end,
            None => last_left_end..last_left_end,
        };
        let right_range = match right_start {
            Some(rs) => rs..right_end,
            None => last_right_end..last_right_end,
        };

        last_left_end = left_range.end;
        last_right_end = right_range.end;

        let kind = if has_modified || (has_added && has_removed) {
            DiffKind::Modified
        } else if has_added {
            DiffKind::Added
        } else {
            DiffKind::Removed
        };

        let importance = if has_important {
            DiffImportance::Important
        } else {
            DiffImportance::Unimportant
        };

        hunks.push(DiffHunk {
            id: hunk_id,
            kind,
            importance,
            left_range,
            right_range,
            row_range: start..i,
            move_id: None,
        });
    }

    hunks
}

fn apply_moves_to_rows_and_hunks(
    rows: &mut [AlignedRow],
    hunks: &mut [DiffHunk],
    moves: &[MovedBlock],
) {
    if moves.is_empty() {
        return;
    }

    // `moves` has non-overlapping source_ranges sorted ascending by `source_range.start`.
    // Build a second sorted index over non-overlapping `dest_range`s for O(log M) row lookup.
    let mut by_dest: Vec<(Range<usize>, MoveId)> = moves
        .iter()
        .map(|mv| (mv.dest_range.clone(), mv.id))
        .collect();
    by_dest.sort_by_key(|(r, _)| r.start);

    let find_left_move = |line: usize| -> Option<MoveId> {
        let idx = moves.partition_point(|mv| mv.source_range.end <= line);
        moves
            .get(idx)
            .filter(|mv| mv.source_range.contains(&line))
            .map(|mv| mv.id)
    };
    let find_right_move = |line: usize| -> Option<MoveId> {
        let idx = by_dest.partition_point(|(r, _)| r.end <= line);
        by_dest
            .get(idx)
            .filter(|(r, _)| r.contains(&line))
            .map(|(_, id)| *id)
    };

    for row in rows.iter_mut() {
        if row.kind == DiffKind::Unchanged {
            continue;
        }
        let left_mv = row.left_line.and_then(find_left_move);
        let right_mv = row.right_line.and_then(find_right_move);
        if let Some(mid) = left_mv.or(right_mv) {
            row.move_id = Some(mid);
            let left_in = left_mv.is_some();
            let right_in = right_mv.is_some();
            if matches!(row.kind, DiffKind::Added | DiffKind::Removed)
                || (left_in && row.right_line.is_none())
                || (right_in && row.left_line.is_none())
            {
                row.kind = DiffKind::Moved;
            }
        }
    }

    for hunk in hunks.iter_mut() {
        let mut counts: std::collections::HashMap<MoveId, usize> = std::collections::HashMap::new();
        let row_len = hunk.row_range.len();
        for row in &rows[hunk.row_range.clone()] {
            if let Some(mid) = row.move_id {
                *counts.entry(mid).or_insert(0) += 1;
            }
        }
        if let Some((&top_id, &top_count)) = counts.iter().max_by_key(|&(_, c)| *c)
            && top_count * 2 >= row_len
        {
            hunk.move_id = Some(top_id);
            if top_count == row_len {
                hunk.kind = DiffKind::Moved;
            }
        }
    }
}
