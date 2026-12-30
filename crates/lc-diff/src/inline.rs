use std::collections::HashMap;
use std::ops::Range;

use lc_core::DiffAlgorithmKind;
use serde::{Deserialize, Serialize};

use crate::algorithms::{DiffOp, diff_slices};

/// Maximum character-diff length per line before falling back to direct replace alignment
/// so giant minified single-line files remain instant.
const MAX_CHAR_DIFF_LEN: usize = 4096;

/// Maximum byte length of either line for full Myers word-level diffing.
/// Beyond this cap (e.g. minified JS bundles), common UTF-8 prefix/suffix are trimmed and
/// the middle is emitted as a single changed span in O(N) time.
const MAX_INLINE_WORD_BYTES: usize = 8 * 1024;

/// Maximum token count on either side for Myers word-level diffing.
const MAX_INLINE_WORD_TOKENS: usize = 2048;

/// Classification of an intra-line highlight span or character cell.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InlineTag {
    Equal,
    Insert,
    Delete,
}

/// Contiguous intra-line span with text and original byte range within its line.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InlineSpan {
    pub tag: InlineTag,
    pub text: String,
    pub byte_range: Range<usize>,
}

/// Intra-line diff output used for side-by-side inline highlights.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InlineDiff {
    pub left_spans: Vec<InlineSpan>,
    pub right_spans: Vec<InlineSpan>,
    /// Similarity ratio in `0.0..=1.0` based on matching characters.
    pub similarity: f32,
}

/// A single column cell in the stacked character-level Line Detail Alignment Strip.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlignedCharCell {
    pub ch: Option<char>,
    pub tag: InlineTag,
}

/// Stacked character-level alignment data for the bottom Line Detail Alignment Strip.
///
/// `left_cells` and `right_cells` always have identical lengths so column `i` aligns
/// vertically between Left (top row) and Right (bottom row), inserting `None` gaps
/// where characters were inserted or deleted.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LineDetailStrip {
    pub left_cells: Vec<AlignedCharCell>,
    pub right_cells: Vec<AlignedCharCell>,
    pub left_spans: Vec<InlineSpan>,
    pub right_spans: Vec<InlineSpan>,
    pub similarity: f32,
}

#[derive(Debug, Clone, Copy)]
struct Token<'a> {
    text: &'a str,
    byte_start: usize,
    byte_end: usize,
}

/// Compute a word-level intra-line diff between `left` and `right`.
pub fn diff_inline_words(left: &str, right: &str) -> InlineDiff {
    if left == right {
        let span = if left.is_empty() {
            Vec::new()
        } else {
            vec![InlineSpan {
                tag: InlineTag::Equal,
                text: left.to_string(),
                byte_range: 0..left.len(),
            }]
        };
        return InlineDiff {
            left_spans: span.clone(),
            right_spans: span,
            similarity: 1.0,
        };
    }

    if left.len() > MAX_INLINE_WORD_BYTES || right.len() > MAX_INLINE_WORD_BYTES {
        return inline_prefix_suffix_fallback(left, right);
    }

    let left_tokens = tokenize_words(left);
    let right_tokens = tokenize_words(right);

    if left_tokens.len() > MAX_INLINE_WORD_TOKENS || right_tokens.len() > MAX_INLINE_WORD_TOKENS {
        return inline_tokens_prefix_suffix_fallback(left, right, &left_tokens, &right_tokens);
    }

    let (left_ids, right_ids) = intern_tokens(&left_tokens, &right_tokens);
    let ops = diff_slices(DiffAlgorithmKind::Myers, &left_ids, &right_ids);

    let mut left_spans = Vec::new();
    let mut right_spans = Vec::new();
    let mut equal_chars = 0usize;

    for op in ops {
        match op {
            DiffOp::Equal { left: l, right: r } => {
                let l_start = left_tokens[l.start].byte_start;
                let l_end = left_tokens[l.end - 1].byte_end;
                let r_start = right_tokens[r.start].byte_start;
                let r_end = right_tokens[r.end - 1].byte_end;
                equal_chars += fast_char_count(&left[l_start..l_end]);
                push_merged_span(&mut left_spans, InlineTag::Equal, &left[l_start..l_end], l_start..l_end);
                push_merged_span(&mut right_spans, InlineTag::Equal, &right[r_start..r_end], r_start..r_end);
            }
            DiffOp::Delete { left: l, .. } => {
                let l_start = left_tokens[l.start].byte_start;
                let l_end = left_tokens[l.end - 1].byte_end;
                push_merged_span(&mut left_spans, InlineTag::Delete, &left[l_start..l_end], l_start..l_end);
            }
            DiffOp::Insert { right: r, .. } => {
                let r_start = right_tokens[r.start].byte_start;
                let r_end = right_tokens[r.end - 1].byte_end;
                push_merged_span(&mut right_spans, InlineTag::Insert, &right[r_start..r_end], r_start..r_end);
            }
            DiffOp::Replace { left: l, right: r } => {
                let l_start = left_tokens[l.start].byte_start;
                let l_end = left_tokens[l.end - 1].byte_end;
                let r_start = right_tokens[r.start].byte_start;
                let r_end = right_tokens[r.end - 1].byte_end;
                push_merged_span(&mut left_spans, InlineTag::Delete, &left[l_start..l_end], l_start..l_end);
                push_merged_span(&mut right_spans, InlineTag::Insert, &right[r_start..r_end], r_start..r_end);
            }
        }
    }

    let total_chars = fast_char_count(left) + fast_char_count(right);
    let similarity = if total_chars == 0 {
        1.0
    } else {
        (2.0 * equal_chars as f32) / total_chars as f32
    };

    InlineDiff {
        left_spans,
        right_spans,
        similarity,
    }
}

/// Compute a character-level intra-line diff between `left` and `right`.
pub fn diff_inline_chars(left: &str, right: &str) -> InlineDiff {
    if left == right {
        let spans = if left.is_empty() {
            Vec::new()
        } else {
            vec![InlineSpan {
                tag: InlineTag::Equal,
                text: left.to_string(),
                byte_range: 0..left.len(),
            }]
        };
        return InlineDiff {
            left_spans: spans.clone(),
            right_spans: spans,
            similarity: 1.0,
        };
    }

    let (prefix_bytes, suffix_bytes) = common_prefix_suffix_bytes(left, right);
    let l_mid_end = left.len() - suffix_bytes;
    let r_mid_end = right.len() - suffix_bytes;
    let l_mid_str = &left[prefix_bytes..l_mid_end];
    let r_mid_str = &right[prefix_bytes..r_mid_end];

    let l_mid_chars = fast_char_count(l_mid_str);
    let r_mid_chars = fast_char_count(r_mid_str);

    let mut left_spans = Vec::new();
    let mut right_spans = Vec::new();
    let mut equal_chars = 0usize;

    if prefix_bytes > 0 {
        equal_chars += fast_char_count(&left[..prefix_bytes]);
        push_merged_span(&mut left_spans, InlineTag::Equal, &left[..prefix_bytes], 0..prefix_bytes);
        push_merged_span(&mut right_spans, InlineTag::Equal, &right[..prefix_bytes], 0..prefix_bytes);
    }

    if l_mid_chars + r_mid_chars > MAX_CHAR_DIFF_LEN {
        if !l_mid_str.is_empty() {
            push_merged_span(&mut left_spans, InlineTag::Delete, l_mid_str, prefix_bytes..l_mid_end);
        }
        if !r_mid_str.is_empty() {
            push_merged_span(&mut right_spans, InlineTag::Insert, r_mid_str, prefix_bytes..r_mid_end);
        }
    } else if !l_mid_str.is_empty() || !r_mid_str.is_empty() {
        let l_mid: Vec<(usize, char)> = l_mid_str
            .char_indices()
            .map(|(i, c)| (prefix_bytes + i, c))
            .collect();
        let r_mid: Vec<(usize, char)> = r_mid_str
            .char_indices()
            .map(|(i, c)| (prefix_bytes + i, c))
            .collect();
        let l_ids: Vec<u32> = l_mid.iter().map(|&(_, c)| c as u32).collect();
        let r_ids: Vec<u32> = r_mid.iter().map(|&(_, c)| c as u32).collect();
        let ops = diff_slices(DiffAlgorithmKind::Myers, &l_ids, &r_ids);

        for op in ops {
            match op {
                DiffOp::Equal { left: l, right: r } => {
                    let l_slice = &l_mid[l];
                    let r_slice = &r_mid[r];
                    equal_chars += l_slice.len();
                    let lb = char_range_bytes(left, l_slice);
                    let rb = char_range_bytes(right, r_slice);
                    push_merged_span(&mut left_spans, InlineTag::Equal, &left[lb.clone()], lb);
                    push_merged_span(&mut right_spans, InlineTag::Equal, &right[rb.clone()], rb);
                }
                DiffOp::Delete { left: l, .. } => {
                    let lb = char_range_bytes(left, &l_mid[l]);
                    push_merged_span(&mut left_spans, InlineTag::Delete, &left[lb.clone()], lb);
                }
                DiffOp::Insert { right: r, .. } => {
                    let rb = char_range_bytes(right, &r_mid[r]);
                    push_merged_span(&mut right_spans, InlineTag::Insert, &right[rb.clone()], rb);
                }
                DiffOp::Replace { left: l, right: r } => {
                    let lb = char_range_bytes(left, &l_mid[l]);
                    let rb = char_range_bytes(right, &r_mid[r]);
                    push_merged_span(&mut left_spans, InlineTag::Delete, &left[lb.clone()], lb);
                    push_merged_span(&mut right_spans, InlineTag::Insert, &right[rb.clone()], rb);
                }
            }
        }
    }

    if suffix_bytes > 0 {
        equal_chars += fast_char_count(&left[l_mid_end..]);
        push_merged_span(&mut left_spans, InlineTag::Equal, &left[l_mid_end..], l_mid_end..left.len());
        push_merged_span(&mut right_spans, InlineTag::Equal, &right[r_mid_end..], r_mid_end..right.len());
    }

    let total_chars = fast_char_count(left) + fast_char_count(right);
    let similarity = if total_chars == 0 {
        1.0
    } else {
        (2.0 * equal_chars as f32) / total_chars as f32
    };

    InlineDiff {
        left_spans,
        right_spans,
        similarity,
    }
}

/// Build the stacked character-level Line Detail Alignment Strip for two lines.
pub fn build_line_detail_strip(left: &str, right: &str) -> LineDetailStrip {
    if left == right {
        let cells: Vec<AlignedCharCell> = left
            .chars()
            .map(|ch| AlignedCharCell {
                ch: Some(ch),
                tag: InlineTag::Equal,
            })
            .collect();
        let spans = if left.is_empty() {
            Vec::new()
        } else {
            vec![InlineSpan {
                tag: InlineTag::Equal,
                text: left.to_string(),
                byte_range: 0..left.len(),
            }]
        };
        return LineDetailStrip {
            left_cells: cells.clone(),
            right_cells: cells,
            left_spans: spans.clone(),
            right_spans: spans,
            similarity: 1.0,
        };
    }

    // Trim common UTF-8 byte prefix and suffix BEFORE allocating any char_indices vectors.
    let (prefix_bytes, suffix_bytes) = common_prefix_suffix_bytes(left, right);
    let l_mid_end = left.len() - suffix_bytes;
    let r_mid_end = right.len() - suffix_bytes;
    let prefix_str = &left[..prefix_bytes];
    let l_mid_str = &left[prefix_bytes..l_mid_end];
    let r_mid_str = &right[prefix_bytes..r_mid_end];
    let suffix_str = &left[l_mid_end..];

    let prefix_chars = fast_char_count(prefix_str);
    let l_mid_chars = fast_char_count(l_mid_str);
    let r_mid_chars = fast_char_count(r_mid_str);
    let suffix_chars = fast_char_count(suffix_str);

    let est_cells = prefix_chars + l_mid_chars.max(r_mid_chars) + suffix_chars;
    let mut left_cells = Vec::with_capacity(est_cells);
    let mut right_cells = Vec::with_capacity(est_cells);
    let mut left_spans = Vec::new();
    let mut right_spans = Vec::new();
    let mut equal_chars = 0usize;

    // 1. Common prefix (streamed without Vec<(usize, char)> allocation).
    if prefix_bytes > 0 {
        for ch in prefix_str.chars() {
            left_cells.push(AlignedCharCell {
                ch: Some(ch),
                tag: InlineTag::Equal,
            });
            right_cells.push(AlignedCharCell {
                ch: Some(ch),
                tag: InlineTag::Equal,
            });
        }
        equal_chars += prefix_chars;
        push_merged_span(&mut left_spans, InlineTag::Equal, prefix_str, 0..prefix_bytes);
        push_merged_span(&mut right_spans, InlineTag::Equal, &right[..prefix_bytes], 0..prefix_bytes);
    }

    // 2. Middle differing region.
    if l_mid_chars + r_mid_chars > MAX_CHAR_DIFF_LEN {
        // Fallback for giant minified lines: stream replacements directly without O(N*D) or char_indices Vecs.
        let mut l_iter = l_mid_str.chars();
        let mut r_iter = r_mid_str.chars();
        let max_len = l_mid_chars.max(r_mid_chars);
        for _ in 0..max_len {
            let lc = l_iter.next();
            let rc = r_iter.next();
            left_cells.push(AlignedCharCell {
                ch: lc,
                tag: if lc.is_some() {
                    InlineTag::Delete
                } else {
                    InlineTag::Insert
                },
            });
            right_cells.push(AlignedCharCell {
                ch: rc,
                tag: if rc.is_some() {
                    InlineTag::Insert
                } else {
                    InlineTag::Delete
                },
            });
        }
        if !l_mid_str.is_empty() {
            push_merged_span(&mut left_spans, InlineTag::Delete, l_mid_str, prefix_bytes..l_mid_end);
        }
        if !r_mid_str.is_empty() {
            push_merged_span(&mut right_spans, InlineTag::Insert, r_mid_str, prefix_bytes..r_mid_end);
        }
    } else if !l_mid_str.is_empty() || !r_mid_str.is_empty() {
        let l_mid: Vec<(usize, char)> = l_mid_str
            .char_indices()
            .map(|(i, c)| (prefix_bytes + i, c))
            .collect();
        let r_mid: Vec<(usize, char)> = r_mid_str
            .char_indices()
            .map(|(i, c)| (prefix_bytes + i, c))
            .collect();
        let l_ids: Vec<u32> = l_mid.iter().map(|&(_, c)| c as u32).collect();
        let r_ids: Vec<u32> = r_mid.iter().map(|&(_, c)| c as u32).collect();
        let ops = diff_slices(DiffAlgorithmKind::Myers, &l_ids, &r_ids);

        for op in ops {
            match op {
                DiffOp::Equal { left: l, right: r } => {
                    let l_slice = &l_mid[l.clone()];
                    let r_slice = &r_mid[r.clone()];
                    for &(_, ch) in l_slice {
                        left_cells.push(AlignedCharCell {
                            ch: Some(ch),
                            tag: InlineTag::Equal,
                        });
                        right_cells.push(AlignedCharCell {
                            ch: Some(ch),
                            tag: InlineTag::Equal,
                        });
                    }
                    equal_chars += l_slice.len();
                    let lb = char_range_bytes(left, l_slice);
                    let rb = char_range_bytes(right, r_slice);
                    push_merged_span(&mut left_spans, InlineTag::Equal, &left[lb.clone()], lb);
                    push_merged_span(&mut right_spans, InlineTag::Equal, &right[rb.clone()], rb);
                }
                DiffOp::Delete { left: l, .. } => {
                    let l_slice = &l_mid[l];
                    for &(_, ch) in l_slice {
                        left_cells.push(AlignedCharCell {
                            ch: Some(ch),
                            tag: InlineTag::Delete,
                        });
                        right_cells.push(AlignedCharCell {
                            ch: None,
                            tag: InlineTag::Delete,
                        });
                    }
                    let lb = char_range_bytes(left, l_slice);
                    push_merged_span(&mut left_spans, InlineTag::Delete, &left[lb.clone()], lb);
                }
                DiffOp::Insert { right: r, .. } => {
                    let r_slice = &r_mid[r];
                    for &(_, ch) in r_slice {
                        left_cells.push(AlignedCharCell {
                            ch: None,
                            tag: InlineTag::Insert,
                        });
                        right_cells.push(AlignedCharCell {
                            ch: Some(ch),
                            tag: InlineTag::Insert,
                        });
                    }
                    let rb = char_range_bytes(right, r_slice);
                    push_merged_span(&mut right_spans, InlineTag::Insert, &right[rb.clone()], rb);
                }
                DiffOp::Replace { left: l, right: r } => {
                    emit_aligned_replace(
                        left,
                        right,
                        &l_mid[l],
                        &r_mid[r],
                        &mut left_cells,
                        &mut right_cells,
                        &mut left_spans,
                        &mut right_spans,
                    );
                }
            }
        }
    }

    // 3. Common suffix (streamed without Vec<(usize, char)> allocation).
    if suffix_bytes > 0 {
        for ch in suffix_str.chars() {
            left_cells.push(AlignedCharCell {
                ch: Some(ch),
                tag: InlineTag::Equal,
            });
            right_cells.push(AlignedCharCell {
                ch: Some(ch),
                tag: InlineTag::Equal,
            });
        }
        equal_chars += suffix_chars;
        push_merged_span(&mut left_spans, InlineTag::Equal, suffix_str, l_mid_end..left.len());
        push_merged_span(
            &mut right_spans,
            InlineTag::Equal,
            &right[r_mid_end..],
            r_mid_end..right.len(),
        );
    }

    let total_chars = (prefix_chars + l_mid_chars + suffix_chars)
        + (prefix_chars + r_mid_chars + suffix_chars);
    let similarity = if total_chars == 0 {
        1.0
    } else {
        (2.0 * equal_chars as f32) / total_chars as f32
    };

    LineDetailStrip {
        left_cells,
        right_cells,
        left_spans,
        right_spans,
        similarity,
    }
}

#[inline]
fn fast_char_count(s: &str) -> usize {
    if s.is_ascii() {
        s.len()
    } else {
        s.chars().count()
    }
}

/// Find the longest UTF-8-boundary-aligned common byte prefix and non-overlapping common byte suffix.
fn common_prefix_suffix_bytes(left: &str, right: &str) -> (usize, usize) {
    let lb = left.as_bytes();
    let rb = right.as_bytes();

    let mut prefix = lb.iter().zip(rb.iter()).take_while(|(a, b)| a == b).count();
    while prefix > 0 && !left.is_char_boundary(prefix) {
        prefix -= 1;
    }

    let l_rem = &lb[prefix..];
    let r_rem = &rb[prefix..];
    let mut suffix = l_rem
        .iter()
        .rev()
        .zip(r_rem.iter().rev())
        .take_while(|(a, b)| a == b)
        .count();
    while suffix > 0 && !left.is_char_boundary(left.len() - suffix) {
        suffix -= 1;
    }

    (prefix, suffix)
}

fn inline_prefix_suffix_fallback(left: &str, right: &str) -> InlineDiff {
    let (prefix_bytes, suffix_bytes) = common_prefix_suffix_bytes(left, right);
    let l_mid_end = left.len() - suffix_bytes;
    let r_mid_end = right.len() - suffix_bytes;

    let mut left_spans = Vec::with_capacity(3);
    let mut right_spans = Vec::with_capacity(3);
    let mut equal_chars = 0usize;

    if prefix_bytes > 0 {
        equal_chars += fast_char_count(&left[..prefix_bytes]);
        push_merged_span(&mut left_spans, InlineTag::Equal, &left[..prefix_bytes], 0..prefix_bytes);
        push_merged_span(&mut right_spans, InlineTag::Equal, &right[..prefix_bytes], 0..prefix_bytes);
    }
    if prefix_bytes < l_mid_end {
        push_merged_span(
            &mut left_spans,
            InlineTag::Delete,
            &left[prefix_bytes..l_mid_end],
            prefix_bytes..l_mid_end,
        );
    }
    if prefix_bytes < r_mid_end {
        push_merged_span(
            &mut right_spans,
            InlineTag::Insert,
            &right[prefix_bytes..r_mid_end],
            prefix_bytes..r_mid_end,
        );
    }
    if suffix_bytes > 0 {
        equal_chars += fast_char_count(&left[l_mid_end..]);
        push_merged_span(&mut left_spans, InlineTag::Equal, &left[l_mid_end..], l_mid_end..left.len());
        push_merged_span(
            &mut right_spans,
            InlineTag::Equal,
            &right[r_mid_end..],
            r_mid_end..right.len(),
        );
    }

    let total_chars = fast_char_count(left) + fast_char_count(right);
    let similarity = if total_chars == 0 {
        1.0
    } else {
        (2.0 * equal_chars as f32) / total_chars as f32
    };

    InlineDiff {
        left_spans,
        right_spans,
        similarity,
    }
}

fn inline_tokens_prefix_suffix_fallback(
    left: &str,
    right: &str,
    left_tokens: &[Token<'_>],
    right_tokens: &[Token<'_>],
) -> InlineDiff {
    let prefix = left_tokens
        .iter()
        .zip(right_tokens.iter())
        .take_while(|(a, b)| a.text == b.text)
        .count();
    let l_rem = &left_tokens[prefix..];
    let r_rem = &right_tokens[prefix..];
    let suffix = l_rem
        .iter()
        .rev()
        .zip(r_rem.iter().rev())
        .take_while(|(a, b)| a.text == b.text)
        .count();

    let l_mid_start = if prefix == 0 { 0 } else { left_tokens[prefix - 1].byte_end };
    let r_mid_start = if prefix == 0 { 0 } else { right_tokens[prefix - 1].byte_end };
    let l_mid_end = if suffix == 0 {
        left.len()
    } else {
        left_tokens[left_tokens.len() - suffix].byte_start
    };
    let r_mid_end = if suffix == 0 {
        right.len()
    } else {
        right_tokens[right_tokens.len() - suffix].byte_start
    };

    let mut left_spans = Vec::with_capacity(3);
    let mut right_spans = Vec::with_capacity(3);
    let mut equal_chars = 0usize;

    if l_mid_start > 0 {
        equal_chars += fast_char_count(&left[..l_mid_start]);
        push_merged_span(&mut left_spans, InlineTag::Equal, &left[..l_mid_start], 0..l_mid_start);
        push_merged_span(&mut right_spans, InlineTag::Equal, &right[..r_mid_start], 0..r_mid_start);
    }
    if l_mid_start < l_mid_end {
        push_merged_span(
            &mut left_spans,
            InlineTag::Delete,
            &left[l_mid_start..l_mid_end],
            l_mid_start..l_mid_end,
        );
    }
    if r_mid_start < r_mid_end {
        push_merged_span(
            &mut right_spans,
            InlineTag::Insert,
            &right[r_mid_start..r_mid_end],
            r_mid_start..r_mid_end,
        );
    }
    if l_mid_end < left.len() {
        equal_chars += fast_char_count(&left[l_mid_end..]);
        push_merged_span(&mut left_spans, InlineTag::Equal, &left[l_mid_end..], l_mid_end..left.len());
        push_merged_span(
            &mut right_spans,
            InlineTag::Equal,
            &right[r_mid_end..],
            r_mid_end..right.len(),
        );
    }

    let total_chars = fast_char_count(left) + fast_char_count(right);
    let similarity = if total_chars == 0 {
        1.0
    } else {
        (2.0 * equal_chars as f32) / total_chars as f32
    };

    InlineDiff {
        left_spans,
        right_spans,
        similarity,
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_aligned_replace(
    left: &str,
    right: &str,
    l_slice: &[(usize, char)],
    r_slice: &[(usize, char)],
    left_cells: &mut Vec<AlignedCharCell>,
    right_cells: &mut Vec<AlignedCharCell>,
    left_spans: &mut Vec<InlineSpan>,
    right_spans: &mut Vec<InlineSpan>,
) {
    let max_len = l_slice.len().max(r_slice.len());
    for i in 0..max_len {
        let lc = l_slice.get(i).map(|&(_, c)| c);
        let rc = r_slice.get(i).map(|&(_, c)| c);
        left_cells.push(AlignedCharCell {
            ch: lc,
            tag: if lc.is_some() {
                InlineTag::Delete
            } else {
                InlineTag::Insert
            },
        });
        right_cells.push(AlignedCharCell {
            ch: rc,
            tag: if rc.is_some() {
                InlineTag::Insert
            } else {
                InlineTag::Delete
            },
        });
    }
    if !l_slice.is_empty() {
        let lb = char_range_bytes(left, l_slice);
        push_merged_span(left_spans, InlineTag::Delete, &left[lb.clone()], lb);
    }
    if !r_slice.is_empty() {
        let rb = char_range_bytes(right, r_slice);
        push_merged_span(right_spans, InlineTag::Insert, &right[rb.clone()], rb);
    }
}

fn char_range_bytes(s: &str, slice: &[(usize, char)]) -> Range<usize> {
    let Some(&(start, _)) = slice.first() else {
        return 0..0;
    };
    let &(last_idx, last_ch) = slice.last().unwrap_or(&(start, '\0'));
    let end = (last_idx + last_ch.len_utf8()).min(s.len());
    start..end
}

fn push_merged_span(spans: &mut Vec<InlineSpan>, tag: InlineTag, text: &str, byte_range: Range<usize>) {
    if text.is_empty() {
        return;
    }
    if let Some(last) = spans.last_mut()
        && last.tag == tag
        && last.byte_range.end == byte_range.start
    {
        last.text.push_str(text);
        last.byte_range.end = byte_range.end;
    } else {
        spans.push(InlineSpan {
            tag,
            text: text.to_string(),
            byte_range,
        });
    }
}

fn tokenize_words(s: &str) -> Vec<Token<'_>> {
    let mut tokens = Vec::new();
    let mut iter = s.char_indices().peekable();

    while let Some((start, ch)) = iter.next() {
        let mut end = start + ch.len_utf8();
        if is_word_char(ch) {
            while let Some(&(next_idx, next_ch)) = iter.peek() {
                if is_word_char(next_ch) {
                    end = next_idx + next_ch.len_utf8();
                    iter.next();
                } else {
                    break;
                }
            }
        } else if ch.is_whitespace() {
            while let Some(&(next_idx, next_ch)) = iter.peek() {
                if next_ch.is_whitespace() {
                    end = next_idx + next_ch.len_utf8();
                    iter.next();
                } else {
                    break;
                }
            }
        }
        tokens.push(Token {
            text: &s[start..end],
            byte_start: start,
            byte_end: end,
        });
    }
    tokens
}

fn is_word_char(ch: char) -> bool {
    if ch == '_' {
        return true;
    }
    if !ch.is_alphanumeric() {
        return false;
    }
    // Split CJK ideographs individually so Chinese/Japanese edits highlight per character.
    !is_cjk(ch)
}

fn is_cjk(ch: char) -> bool {
    matches!(
        ch as u32,
        0x3040..=0x30FF
            | 0x3400..=0x4DBF
            | 0x4E00..=0x9FFF
            | 0xF900..=0xFAFF
            | 0xAC00..=0xD7AF
    )
}

fn intern_tokens<'a>(left: &[Token<'a>], right: &[Token<'a>]) -> (Vec<u32>, Vec<u32>) {
    let mut map: HashMap<&'a str, u32> = HashMap::with_capacity(left.len() + right.len());
    let mut next_id = 0u32;
    let mut intern = |t: &'a str| -> u32 {
        if let Some(&id) = map.get(t) {
            id
        } else {
            let id = next_id;
            next_id = next_id.wrapping_add(1);
            map.insert(t, id);
            id
        }
    };
    let l = left.iter().map(|t| intern(t.text)).collect();
    let r = right.iter().map(|t| intern(t.text)).collect();
    (l, r)
}
