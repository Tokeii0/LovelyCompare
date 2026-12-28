use std::collections::HashMap;
use std::ops::Range;

use lc_core::DiffAlgorithmKind;
use serde::{Deserialize, Serialize};

use crate::algorithms::{DiffOp, diff_slices};

/// Maximum character-diff length per line before falling back to word/whole-line diff
/// so giant minified single-line files remain instant.
const MAX_CHAR_DIFF_LEN: usize = 4096;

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

    let left_tokens = tokenize_words(left);
    let right_tokens = tokenize_words(right);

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
                equal_chars += left[l_start..l_end].chars().count();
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

    let total_chars = left.chars().count() + right.chars().count();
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
    let strip = build_line_detail_strip(left, right);
    InlineDiff {
        left_spans: strip.left_spans,
        right_spans: strip.right_spans,
        similarity: strip.similarity,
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

    let left_chars: Vec<(usize, char)> = left.char_indices().collect();
    let right_chars: Vec<(usize, char)> = right.char_indices().collect();

    // Trim common prefix and suffix first for speed on long lines.
    let prefix = left_chars
        .iter()
        .zip(right_chars.iter())
        .take_while(|((_, a), (_, b))| a == b)
        .count();

    let l_after = &left_chars[prefix..];
    let r_after = &right_chars[prefix..];
    let suffix = l_after
        .iter()
        .rev()
        .zip(r_after.iter().rev())
        .take_while(|((_, a), (_, b))| a == b)
        .count();

    let l_mid = &l_after[..l_after.len() - suffix];
    let r_mid = &r_after[..r_after.len() - suffix];

    let mut left_cells = Vec::with_capacity(left_chars.len().max(right_chars.len()));
    let mut right_cells = Vec::with_capacity(left_chars.len().max(right_chars.len()));
    let mut left_spans = Vec::new();
    let mut right_spans = Vec::new();
    let mut equal_chars = 0usize;

    // 1. Common prefix.
    if prefix > 0 {
        let l_end = char_slice_end(left, &left_chars, prefix);
        let r_end = char_slice_end(right, &right_chars, prefix);
        for &(_, ch) in &left_chars[..prefix] {
            left_cells.push(AlignedCharCell {
                ch: Some(ch),
                tag: InlineTag::Equal,
            });
            right_cells.push(AlignedCharCell {
                ch: Some(ch),
                tag: InlineTag::Equal,
            });
        }
        equal_chars += prefix;
        push_merged_span(&mut left_spans, InlineTag::Equal, &left[..l_end], 0..l_end);
        push_merged_span(&mut right_spans, InlineTag::Equal, &right[..r_end], 0..r_end);
    }

    // 2. Middle differing region.
    if l_mid.len() + r_mid.len() > MAX_CHAR_DIFF_LEN {
        // Fallback for giant minified lines: align replacements directly without O(N*D).
        emit_aligned_replace(
            left,
            right,
            l_mid,
            r_mid,
            &mut left_cells,
            &mut right_cells,
            &mut left_spans,
            &mut right_spans,
        );
    } else if !l_mid.is_empty() || !r_mid.is_empty() {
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

    // 3. Common suffix.
    if suffix > 0 {
        let l_slice = &left_chars[left_chars.len() - suffix..];
        let r_slice = &right_chars[right_chars.len() - suffix..];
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
        equal_chars += suffix;
        let lb = char_range_bytes(left, l_slice);
        let rb = char_range_bytes(right, r_slice);
        push_merged_span(&mut left_spans, InlineTag::Equal, &left[lb.clone()], lb);
        push_merged_span(&mut right_spans, InlineTag::Equal, &right[rb.clone()], rb);
    }

    let total_chars = left_chars.len() + right_chars.len();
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

fn char_slice_end(s: &str, chars: &[(usize, char)], count: usize) -> usize {
    if count == 0 {
        0
    } else if count >= chars.len() {
        s.len()
    } else {
        chars[count].0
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
