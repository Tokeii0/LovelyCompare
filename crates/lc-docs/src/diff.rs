//! Unified office & PDF document extraction dispatch and forensic comparison engine.
//!
//! Computes chain-of-custody digests (SHA-256 & BLAKE3), forensic metadata diffs,
//! order-preserving structured block diffs (Paragraph / Heading / Table / Slide / Page)
//! with inline word-level spans via `lc_diff::diff_inline_words`, Word tracked changes
//! (`w:ins` / `w:del`) & reviewer comment diffs, and plain-text plagiarism bridges.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use chrono::{DateTime, Utc};
use lc_core::{DiffAlgorithmKind, DiffKind};
use lc_diff::{DiffOp, InlineDiff, diff_inline_words, diff_slices, intern_pair};
use serde::{Deserialize, Serialize};

use crate::DocsResult;
use crate::docx::extract_docx_bytes;
use crate::model::{
    DocBlock, DocBlockKind, DocComment, DocFormat, DocMetadata, ExtractedDocument, TrackedChange,
    normalize_text_for_plagiarism,
};
use crate::ooxml::with_mapped_file;
use crate::pdf::extract_pdf_bytes;
use crate::pptx::extract_pptx_bytes;

/// Maximum `left_window * right_window` DP table size for replace-window alignment before
/// switching to bounded linear alignment.
const MAX_ALIGN_DP_CELLS: usize = 16_384;

/// Single entry in the forensic metadata comparison table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DocMetadataDiff {
    pub key: String,
    pub left: Option<String>,
    pub right: Option<String>,
    pub changed: bool,
    /// True when a high-signal forensic provenance field (Author, Producer, ModDate, etc.) changed.
    pub forensic_flag: bool,
}

/// Diff status for an aligned structural document block.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DocBlockStatus {
    Equal,
    Modified,
    Added,
    Removed,
}

impl DocBlockStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Equal => "Equal",
            Self::Modified => "Modified",
            Self::Added => "Added",
            Self::Removed => "Removed",
        }
    }

    pub const fn to_diff_kind(self) -> DiffKind {
        match self {
            Self::Equal => DiffKind::Unchanged,
            Self::Modified => DiffKind::Modified,
            Self::Added => DiffKind::Added,
            Self::Removed => DiffKind::Removed,
        }
    }
}

/// Structured comparison result for an aligned Paragraph, Heading, Table, Slide, or Page.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DocBlockDiff {
    pub index: usize,
    pub kind: DocBlockKind,
    pub status: DocBlockStatus,
    pub left_block_index: Option<usize>,
    pub right_block_index: Option<usize>,
    pub label: Option<String>,
    pub left_text: Option<String>,
    pub right_text: Option<String>,
    pub left_notes: Option<String>,
    pub right_notes: Option<String>,
    /// Word-level inline spans (`lc_diff::diff_inline_words`) when `status == Modified`.
    pub inline_diff: Option<InlineDiff>,
    /// Word-level inline spans for PowerPoint speaker notes when notes changed.
    pub notes_inline_diff: Option<InlineDiff>,
    /// Similarity ratio in `0.0..=1.0`.
    pub similarity: f32,
}

/// Forensic comparison of Word Tracked Changes (`w:ins` / `w:del`) across Left and Right.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrackedChangesDiff {
    pub left_only: Vec<TrackedChange>,
    pub right_only: Vec<TrackedChange>,
    pub common: Vec<TrackedChange>,
    pub left_total: usize,
    pub right_total: usize,
}

/// Forensic comparison of Word Reviewer Comments (`word/comments.xml`) across Left and Right.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommentsDiff {
    pub left_only: Vec<DocComment>,
    pub right_only: Vec<DocComment>,
    pub common: Vec<DocComment>,
    pub left_total: usize,
    pub right_total: usize,
}

/// High-level numeric summary of a [`DocCompareReport`].
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct DocCompareSummary {
    pub total_blocks: usize,
    pub equal_blocks: usize,
    pub modified_blocks: usize,
    pub added_blocks: usize,
    pub removed_blocks: usize,
    pub metadata_changed_count: usize,
    pub forensic_tamper_flags: usize,
    pub left_tracked_changes: usize,
    pub right_tracked_changes: usize,
    pub left_comments: usize,
    pub right_comments: usize,
    /// Aggregate similarity in `0.0..=1.0` across all aligned blocks.
    pub overall_similarity: f64,
}

/// Complete forensic comparison report between two office/PDF documents.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DocCompareReport {
    pub generated_at: DateTime<Utc>,
    pub left: ExtractedDocument,
    pub right: ExtractedDocument,
    pub left_sha256: String,
    pub left_blake3: String,
    pub right_sha256: String,
    pub right_blake3: String,
    pub identical_bytes: bool,
    pub size_delta: i64,
    pub metadata_diffs: Vec<DocMetadataDiff>,
    pub block_diffs: Vec<DocBlockDiff>,
    pub tracked_changes_diff: TrackedChangesDiff,
    pub comments_diff: CommentsDiff,
    pub summary: DocCompareSummary,
}

impl DocCompareReport {
    /// Clean concatenated plain text of the Left document for `lc-plagiarism` handoff.
    pub fn left_plain_text_for_plagiarism(&self) -> String {
        self.left.plain_text_for_plagiarism()
    }

    /// Clean concatenated plain text of the Right document for `lc-plagiarism` handoff.
    pub fn right_plain_text_for_plagiarism(&self) -> String {
        self.right.plain_text_for_plagiarism()
    }
}

/// Auto-detect format (magic bytes + extension) and extract a document file from disk.
pub fn extract_document_file(path: impl AsRef<Path>) -> DocsResult<ExtractedDocument> {
    let path_ref = path.as_ref();
    let file_name = path_ref
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("document")
        .to_string();
    let mut doc = with_mapped_file(path_ref, |bytes| extract_document_bytes(&file_name, bytes))?;
    doc.file_path = Some(path_ref.to_string_lossy().into_owned());
    Ok(doc)
}

/// Auto-detect format (magic bytes `%PDF` / `PK` OOXML + extension) and extract document bytes.
pub fn extract_document_bytes(file_name: &str, bytes: &[u8]) -> DocsResult<ExtractedDocument> {
    match DocFormat::detect(file_name, bytes)? {
        DocFormat::Docx => extract_docx_bytes(file_name, bytes),
        DocFormat::Pptx => extract_pptx_bytes(file_name, bytes),
        DocFormat::Pdf => extract_pdf_bytes(file_name, bytes),
    }
}

/// Compare two already-extracted documents into a full forensic [`DocCompareReport`].
pub fn compare_documents(
    left: &ExtractedDocument,
    right: &ExtractedDocument,
) -> DocsResult<DocCompareReport> {
    compare_documents_owned(left.clone(), right.clone())
}

fn compare_documents_owned(
    left: ExtractedDocument,
    right: ExtractedDocument,
) -> DocsResult<DocCompareReport> {
    let metadata_diffs = diff_metadata(&left.metadata, &right.metadata);
    let block_diffs = diff_blocks(&left.blocks, &right.blocks);
    let tracked_changes_diff = diff_tracked_changes(&left.tracked_changes, &right.tracked_changes);
    let comments_diff = diff_comments(&left.comments, &right.comments);

    let mut equal_blocks = 0usize;
    let mut modified_blocks = 0usize;
    let mut added_blocks = 0usize;
    let mut removed_blocks = 0usize;
    let mut sim_sum = 0.0f64;

    for b in &block_diffs {
        match b.status {
            DocBlockStatus::Equal => equal_blocks += 1,
            DocBlockStatus::Modified => modified_blocks += 1,
            DocBlockStatus::Added => added_blocks += 1,
            DocBlockStatus::Removed => removed_blocks += 1,
        }
        sim_sum += f64::from(b.similarity);
    }

    let overall_similarity = if block_diffs.is_empty() {
        1.0
    } else {
        (sim_sum / block_diffs.len() as f64).clamp(0.0, 1.0)
    };

    let metadata_changed_count = metadata_diffs.iter().filter(|m| m.changed).count();
    let forensic_tamper_flags = metadata_diffs.iter().filter(|m| m.forensic_flag).count();

    let summary = DocCompareSummary {
        total_blocks: block_diffs.len(),
        equal_blocks,
        modified_blocks,
        added_blocks,
        removed_blocks,
        metadata_changed_count,
        forensic_tamper_flags,
        left_tracked_changes: left.tracked_changes.len(),
        right_tracked_changes: right.tracked_changes.len(),
        left_comments: left.comments.len(),
        right_comments: right.comments.len(),
        overall_similarity,
    };

    let identical_bytes = left.sha256 == right.sha256 && left.blake3 == right.blake3;
    let size_delta = right.file_size as i64 - left.file_size as i64;

    Ok(DocCompareReport {
        generated_at: Utc::now(),
        left_sha256: left.sha256.clone(),
        left_blake3: left.blake3.clone(),
        right_sha256: right.sha256.clone(),
        right_blake3: right.blake3.clone(),
        left,
        right,
        identical_bytes,
        size_delta,
        metadata_diffs,
        block_diffs,
        tracked_changes_diff,
        comments_diff,
        summary,
    })
}

/// Extract and compare two document byte buffers directly.
pub fn compare_document_bytes(
    left_name: &str,
    left_bytes: &[u8],
    right_name: &str,
    right_bytes: &[u8],
) -> DocsResult<DocCompareReport> {
    let (left_res, right_res) = rayon::join(
        || extract_document_bytes(left_name, left_bytes),
        || extract_document_bytes(right_name, right_bytes),
    );
    compare_documents_owned(left_res?, right_res?)
}

/// Extract and compare two document files on disk.
pub fn compare_document_files(
    left_path: impl AsRef<Path>,
    right_path: impl AsRef<Path>,
) -> DocsResult<DocCompareReport> {
    let left_ref = left_path.as_ref();
    let right_ref = right_path.as_ref();
    let (left_res, right_res) = rayon::join(
        || extract_document_file(left_ref),
        || extract_document_file(right_ref),
    );
    compare_documents_owned(left_res?, right_res?)
}

fn diff_metadata(left: &DocMetadata, right: &DocMetadata) -> Vec<DocMetadataDiff> {
    let left_entries = left.to_ordered_entries();
    let right_entries = right.to_ordered_entries();

    let mut ordered_keys: Vec<String> = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    for (k, _) in left_entries.iter().chain(right_entries.iter()) {
        if seen.insert(k.clone()) {
            ordered_keys.push(k.clone());
        }
    }

    let left_map: BTreeMap<String, String> = left_entries.into_iter().collect();
    let right_map: BTreeMap<String, String> = right_entries.into_iter().collect();

    ordered_keys
        .into_iter()
        .map(|key| {
            let l = left_map.get(&key).cloned();
            let r = right_map.get(&key).cloned();
            let changed = l != r;
            let forensic_flag = changed && DocMetadata::is_forensic_key(&key);
            DocMetadataDiff {
                key,
                left: l,
                right: r,
                changed,
                forensic_flag,
            }
        })
        .collect()
}

fn block_anchor_key(block: &DocBlock) -> String {
    let text_key = normalize_text_for_plagiarism(&block.text);
    let notes_key = block
        .notes
        .as_deref()
        .map(normalize_text_for_plagiarism)
        .unwrap_or_default();
    format!("{:?}\x1f{}\x1f{}", block.kind, text_key, notes_key)
}

fn diff_blocks(left: &[DocBlock], right: &[DocBlock]) -> Vec<DocBlockDiff> {
    let left_keys: Vec<String> = left.iter().map(block_anchor_key).collect();
    let right_keys: Vec<String> = right.iter().map(block_anchor_key).collect();
    let (left_ids, right_ids) = intern_pair(&left_keys, &right_keys);
    let ops = diff_slices(DiffAlgorithmKind::Histogram, &left_ids, &right_ids);

    let mut out = Vec::with_capacity(left.len().max(right.len()));

    for op in ops {
        match op {
            DiffOp::Equal { left: l, right: r } => {
                for (li, ri) in l.zip(r) {
                    let lb = &left[li];
                    let rb = &right[ri];
                    out.push(DocBlockDiff {
                        index: out.len(),
                        kind: lb.kind,
                        status: DocBlockStatus::Equal,
                        left_block_index: Some(lb.index),
                        right_block_index: Some(rb.index),
                        label: rb.label.clone().or_else(|| lb.label.clone()),
                        left_text: Some(lb.text.clone()),
                        right_text: Some(rb.text.clone()),
                        left_notes: lb.notes.clone(),
                        right_notes: rb.notes.clone(),
                        inline_diff: None,
                        notes_inline_diff: None,
                        similarity: 1.0,
                    });
                }
            }
            DiffOp::Delete { left: l, .. } => {
                for li in l {
                    push_removed(&mut out, &left[li]);
                }
            }
            DiffOp::Insert { right: r, .. } => {
                for ri in r {
                    push_added(&mut out, &right[ri]);
                }
            }
            DiffOp::Replace { left: l, right: r } => {
                align_replace_window(&left[l], &right[r], &mut out);
            }
        }
    }

    out
}

fn align_replace_window(left_slice: &[DocBlock], right_slice: &[DocBlock], out: &mut Vec<DocBlockDiff>) {
    let m = left_slice.len();
    let n = right_slice.len();

    if m == 0 {
        for rb in right_slice {
            push_added(out, rb);
        }
        return;
    }
    if n == 0 {
        for lb in left_slice {
            push_removed(out, lb);
        }
        return;
    }

    // Single-block replacement of the same structural kind always pairs as Modified.
    if m == 1 && n == 1 && left_slice[0].kind == right_slice[0].kind {
        push_modified(out, &left_slice[0], &right_slice[0]);
        return;
    }

    if m.saturating_mul(n) <= MAX_ALIGN_DP_CELLS {
        align_replace_window_dp(left_slice, right_slice, out);
    } else {
        align_replace_window_linear(left_slice, right_slice, out);
    }
}

/// Compact pre-tokenized word multiset (`(token_hash, total_char_weight)` sorted by hash)
/// enabling zero-allocation O(|A| + |B|) Dice similarity scoring during replace-window DP.
struct WordMultiset {
    weights: Vec<(u64, u32)>,
    total_weight: u32,
}

impl WordMultiset {
    fn from_text(text: &str) -> Self {
        let mut raw: Vec<(u64, u32)> = Vec::new();
        let mut total_weight = 0u32;

        let mut iter = text.char_indices().peekable();
        while let Some((start, ch)) = iter.next() {
            if ch.is_whitespace() {
                continue;
            }
            if is_word_char(ch) {
                let mut end = start + ch.len_utf8();
                let mut chars = 1u32;
                while let Some(&(next_idx, next_ch)) = iter.peek() {
                    if is_word_char(next_ch) {
                        end = next_idx + next_ch.len_utf8();
                        chars += 1;
                        iter.next();
                    } else {
                        break;
                    }
                }
                raw.push((fnv1a_64(&text.as_bytes()[start..end]), chars));
                total_weight = total_weight.saturating_add(chars);
            } else {
                let end = start + ch.len_utf8();
                raw.push((fnv1a_64(&text.as_bytes()[start..end]), 1));
                total_weight = total_weight.saturating_add(1);
            }
        }

        raw.sort_unstable_by_key(|&(h, _)| h);
        let mut weights: Vec<(u64, u32)> = Vec::with_capacity(raw.len());
        for (h, w) in raw {
            if let Some(last) = weights.last_mut()
                && last.0 == h
            {
                last.1 = last.1.saturating_add(w);
            } else {
                weights.push((h, w));
            }
        }
        Self {
            weights,
            total_weight,
        }
    }

    fn dice_similarity(&self, other: &Self) -> f32 {
        if self.total_weight == 0 && other.total_weight == 0 {
            return 1.0;
        }
        if self.total_weight == 0 || other.total_weight == 0 {
            return 0.0;
        }
        let a = &self.weights;
        let b = &other.weights;
        let mut i = 0usize;
        let mut j = 0usize;
        let mut overlap = 0u64;
        while i < a.len() && j < b.len() {
            match a[i].0.cmp(&b[j].0) {
                std::cmp::Ordering::Less => i += 1,
                std::cmp::Ordering::Greater => j += 1,
                std::cmp::Ordering::Equal => {
                    overlap += u64::from(a[i].1.min(b[j].1));
                    i += 1;
                    j += 1;
                }
            }
        }
        let denom = u64::from(self.total_weight) + u64::from(other.total_weight);
        ((2.0 * overlap as f64) / denom as f64).clamp(0.0, 1.0) as f32
    }
}

struct BlockSignature {
    kind: DocBlockKind,
    text: WordMultiset,
    notes: Option<WordMultiset>,
}

impl BlockSignature {
    fn from_block(block: &DocBlock) -> Self {
        Self {
            kind: block.kind,
            text: WordMultiset::from_text(&block.text),
            notes: block.notes.as_deref().map(WordMultiset::from_text),
        }
    }
}

#[inline]
fn is_word_char(ch: char) -> bool {
    // Keep CJK ideographs as single-char tokens (matches lc_diff::diff_inline_words behavior)
    if matches!(
        ch as u32,
        0x3040..=0x30FF
            | 0x3400..=0x4DBF
            | 0x4E00..=0x9FFF
            | 0xF900..=0xFAFF
            | 0xAC00..=0xD7AF
    ) {
        return false;
    }
    ch.is_alphanumeric() || ch == '_'
}

#[inline]
fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

fn align_replace_window_dp(
    left_slice: &[DocBlock],
    right_slice: &[DocBlock],
    out: &mut Vec<DocBlockDiff>,
) {
    let m = left_slice.len();
    let n = right_slice.len();

    // Pre-tokenize each block ONCE in O(M + N) instead of calling `diff_inline_words` O(M * N) times.
    let left_sigs: Vec<BlockSignature> = left_slice.iter().map(BlockSignature::from_block).collect();
    let right_sigs: Vec<BlockSignature> = right_slice.iter().map(BlockSignature::from_block).collect();

    // Precompute pairing scores (`None` means pairing is disallowed) using zero-alloc multiset Dice.
    let mut pair_scores: Vec<Option<f32>> = vec![None; m * n];
    for i in 0..m {
        for j in 0..n {
            pair_scores[i * n + j] = compute_pair_score_fast(&left_sigs[i], &right_sigs[j]);
        }
    }

    // dp[i * (n + 1) + j] = best total alignment score for left[i..] vs right[j..].
    let stride = n + 1;
    let mut dp = vec![0.0f32; (m + 1) * stride];
    // Action: 0 = pair(i, j), 1 = delete(i), 2 = insert(j)
    let mut choice = vec![0u8; (m + 1) * stride];

    for i in (0..m).rev() {
        choice[i * stride + n] = 1;
    }
    for j in (0..n).rev() {
        choice[m * stride + j] = 2;
    }

    for i in (0..m).rev() {
        for j in (0..n).rev() {
            let del_score = dp[(i + 1) * stride + j];
            let ins_score = dp[i * stride + (j + 1)];

            let mut best = del_score;
            let mut best_act = 1u8;
            if ins_score > best {
                best = ins_score;
                best_act = 2u8;
            }
            if let Some(ps) = pair_scores[i * n + j] {
                let diag_score = ps + dp[(i + 1) * stride + (j + 1)];
                if diag_score >= best {
                    best = diag_score;
                    best_act = 0u8;
                }
            }
            dp[i * stride + j] = best;
            choice[i * stride + j] = best_act;
        }
    }

    let mut i = 0usize;
    let mut j = 0usize;
    while i < m || j < n {
        if i < m && j < n {
            match choice[i * stride + j] {
                0 => {
                    push_modified(out, &left_slice[i], &right_slice[j]);
                    i += 1;
                    j += 1;
                }
                1 => {
                    push_removed(out, &left_slice[i]);
                    i += 1;
                }
                _ => {
                    push_added(out, &right_slice[j]);
                    j += 1;
                }
            }
        } else if i < m {
            push_removed(out, &left_slice[i]);
            i += 1;
        } else {
            push_added(out, &right_slice[j]);
            j += 1;
        }
    }
}

fn align_replace_window_linear(
    left_slice: &[DocBlock],
    right_slice: &[DocBlock],
    out: &mut Vec<DocBlockDiff>,
) {
    let common = left_slice.len().min(right_slice.len());
    for k in 0..common {
        let ls = BlockSignature::from_block(&left_slice[k]);
        let rs = BlockSignature::from_block(&right_slice[k]);
        if compute_pair_score_fast(&ls, &rs).is_some() {
            push_modified(out, &left_slice[k], &right_slice[k]);
        } else {
            push_removed(out, &left_slice[k]);
            push_added(out, &right_slice[k]);
        }
    }
    for lb in &left_slice[common..] {
        push_removed(out, lb);
    }
    for rb in &right_slice[common..] {
        push_added(out, rb);
    }
}

fn compute_pair_score_fast(left: &BlockSignature, right: &BlockSignature) -> Option<f32> {
    let same_kind = left.kind == right.kind;
    let text_sim = left.text.dice_similarity(&right.text);
    let combined_sim = match (&left.notes, &right.notes) {
        (Some(ln), Some(rn)) => {
            let notes_sim = ln.dice_similarity(rn);
            0.8 * text_sim + 0.2 * notes_sim
        }
        _ => text_sim,
    };

    if same_kind && combined_sim >= 0.20 {
        Some(combined_sim + 0.15)
    } else if !same_kind && combined_sim >= 0.55 {
        Some(combined_sim)
    } else {
        None
    }
}

fn push_removed(out: &mut Vec<DocBlockDiff>, lb: &DocBlock) {
    out.push(DocBlockDiff {
        index: out.len(),
        kind: lb.kind,
        status: DocBlockStatus::Removed,
        left_block_index: Some(lb.index),
        right_block_index: None,
        label: lb.label.clone(),
        left_text: Some(lb.text.clone()),
        right_text: None,
        left_notes: lb.notes.clone(),
        right_notes: None,
        inline_diff: None,
        notes_inline_diff: None,
        similarity: 0.0,
    });
}

fn push_added(out: &mut Vec<DocBlockDiff>, rb: &DocBlock) {
    out.push(DocBlockDiff {
        index: out.len(),
        kind: rb.kind,
        status: DocBlockStatus::Added,
        left_block_index: None,
        right_block_index: Some(rb.index),
        label: rb.label.clone(),
        left_text: None,
        right_text: Some(rb.text.clone()),
        left_notes: None,
        right_notes: rb.notes.clone(),
        inline_diff: None,
        notes_inline_diff: None,
        similarity: 0.0,
    });
}

fn push_modified(out: &mut Vec<DocBlockDiff>, lb: &DocBlock, rb: &DocBlock) {
    let inline = diff_inline_words(&lb.text, &rb.text);
    let notes_inline = match (&lb.notes, &rb.notes) {
        (Some(ln), Some(rn)) if ln != rn => Some(diff_inline_words(ln, rn)),
        (Some(ln), None) => Some(diff_inline_words(ln, "")),
        (None, Some(rn)) => Some(diff_inline_words("", rn)),
        _ => None,
    };

    let similarity = match &notes_inline {
        Some(ni) => (0.85 * inline.similarity + 0.15 * ni.similarity).clamp(0.0, 1.0),
        None => inline.similarity,
    };

    out.push(DocBlockDiff {
        index: out.len(),
        kind: rb.kind,
        status: DocBlockStatus::Modified,
        left_block_index: Some(lb.index),
        right_block_index: Some(rb.index),
        label: rb.label.clone().or_else(|| lb.label.clone()),
        left_text: Some(lb.text.clone()),
        right_text: Some(rb.text.clone()),
        left_notes: lb.notes.clone(),
        right_notes: rb.notes.clone(),
        inline_diff: Some(inline),
        notes_inline_diff: notes_inline,
        similarity,
    });
}

fn tracked_change_signature(tc: &TrackedChange) -> (u8, String, String, String) {
    let kind_tag = match tc.kind {
        crate::model::RevisionKind::Insertion => 1,
        crate::model::RevisionKind::Deletion => 2,
    };
    (
        kind_tag,
        tc.author.clone().unwrap_or_default(),
        tc.date.clone().unwrap_or_default(),
        tc.text.trim().to_string(),
    )
}

fn diff_tracked_changes(left: &[TrackedChange], right: &[TrackedChange]) -> TrackedChangesDiff {
    let mut right_counts: BTreeMap<(u8, String, String, String), usize> = BTreeMap::new();
    for tc in right {
        *right_counts.entry(tracked_change_signature(tc)).or_insert(0) += 1;
    }

    let mut left_only = Vec::new();
    let mut common = Vec::new();
    let mut matched_right: BTreeMap<(u8, String, String, String), usize> = BTreeMap::new();

    for tc in left {
        let sig = tracked_change_signature(tc);
        let avail = right_counts.get(&sig).copied().unwrap_or(0);
        let used = matched_right.get(&sig).copied().unwrap_or(0);
        if used < avail {
            *matched_right.entry(sig).or_insert(0) += 1;
            common.push(tc.clone());
        } else {
            left_only.push(tc.clone());
        }
    }

    let mut right_only = Vec::new();
    for tc in right {
        let sig = tracked_change_signature(tc);
        if let Some(remaining) = matched_right.get_mut(&sig)
            && *remaining > 0
        {
            *remaining -= 1;
        } else {
            right_only.push(tc.clone());
        }
    }

    TrackedChangesDiff {
        left_only,
        right_only,
        common,
        left_total: left.len(),
        right_total: right.len(),
    }
}

fn comment_signature(c: &DocComment) -> (String, String, String) {
    (
        c.author.clone().unwrap_or_default(),
        c.date.clone().unwrap_or_default(),
        c.text.trim().to_string(),
    )
}

fn diff_comments(left: &[DocComment], right: &[DocComment]) -> CommentsDiff {
    let mut right_counts: BTreeMap<(String, String, String), usize> = BTreeMap::new();
    for c in right {
        *right_counts.entry(comment_signature(c)).or_insert(0) += 1;
    }

    let mut left_only = Vec::new();
    let mut common = Vec::new();
    let mut matched_right: BTreeMap<(String, String, String), usize> = BTreeMap::new();

    for c in left {
        let sig = comment_signature(c);
        let avail = right_counts.get(&sig).copied().unwrap_or(0);
        let used = matched_right.get(&sig).copied().unwrap_or(0);
        if used < avail {
            *matched_right.entry(sig).or_insert(0) += 1;
            common.push(c.clone());
        } else {
            left_only.push(c.clone());
        }
    }

    let mut right_only = Vec::new();
    for c in right {
        let sig = comment_signature(c);
        if let Some(remaining) = matched_right.get_mut(&sig)
            && *remaining > 0
        {
            *remaining -= 1;
        } else {
            right_only.push(c.clone());
        }
    }

    CommentsDiff {
        left_only,
        right_only,
        common,
        left_total: left.len(),
        right_total: right.len(),
    }
}
