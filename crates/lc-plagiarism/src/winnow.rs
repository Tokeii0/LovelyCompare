//! MOSS-style Rabin-Karp k-gram hashing, Winnowing fingerprint selection, similarity metrics,
//! and inverted index for high-speed batch plagiarism candidate pre-filtering.

use std::collections::{HashMap, VecDeque};

use serde::{Deserialize, Serialize};

use crate::tokenizer::SourceToken;

/// Odd 64-bit Rabin-Karp polynomial base (golden-ratio derived).
const RK_BASE: u64 = 0x9E37_79B9_7F4A_7C15;
/// FNV-1a 64-bit offset basis.
pub(crate) const FNV_OFFSET: u64 = 0xCBF2_9CE4_8422_2325;
/// FNV-1a 64-bit prime.
pub(crate) const FNV_PRIME: u64 = 0x0000_0100_0000_01B3;

/// A single Winnowing fingerprint anchored to exact token & 1-based line coordinates.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Fingerprint {
    /// Deterministic 64-bit hash of the canonical k-gram.
    pub hash: u64,
    /// Starting token index (0-based, inclusive).
    pub token_start: usize,
    /// Ending token index (0-based, exclusive).
    pub token_end: usize,
    /// 1-based starting line number (inclusive).
    pub start_line: usize,
    /// 1-based ending line number (inclusive).
    pub end_line: usize,
}

/// Complete Winnowing fingerprint set for a single document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WinnowProfile {
    pub kgram_size: usize,
    pub window_size: usize,
    /// Selected Winnowing fingerprints preserving positional order.
    pub fingerprints: Vec<Fingerprint>,
    /// Distinct fingerprint hashes (sorted) for fast Jaccard & containment set operations.
    pub unique_hashes: Vec<u64>,
    /// Pre-sorted `(hash, token_start)` pairs for zero-alloc two-pointer seed joins in passage extraction.
    #[serde(skip)]
    pub sorted_hash_positions: Vec<(u64, u32)>,
    /// Total k-grams generated prior to Winnowing selection.
    pub total_kgrams: usize,
}

/// Pairwise Winnowing set similarity scores.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct WinnowSimilarity {
    /// Symmetric Jaccard similarity `|A ∩ B| / |A ∪ B|`.
    pub jaccard: f64,
    /// Asymmetric containment of left inside right `|A ∩ B| / |A|`.
    pub containment_left_in_right: f64,
    /// Asymmetric containment of right inside left `|A ∩ B| / |B|`.
    pub containment_right_in_left: f64,
    /// Count of distinct shared fingerprint hashes.
    pub shared_hashes: usize,
}

/// Advance an FNV-1a 64-bit accumulator over raw bytes.
#[inline]
pub(crate) fn fnv1a_update(mut h: u64, bytes: &[u8]) -> u64 {
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(FNV_PRIME);
    }
    h
}

/// Deterministic 64-bit string hash (FNV-1a + SplitMix64 avalanche).
#[inline]
pub fn hash_str_64(s: &str) -> u64 {
    let h = fnv1a_update(FNV_OFFSET, s.as_bytes());
    mix64(h ^ (s.len() as u64))
}

/// Zero-allocation equivalent of `hash_str_64(&format!("{prefix}{s}"))`.
#[inline]
pub(crate) fn hash_prefixed_str_64(prefix: &[u8], s: &str) -> u64 {
    let h = fnv1a_update(fnv1a_update(FNV_OFFSET, prefix), s.as_bytes());
    mix64(h ^ ((prefix.len() + s.len()) as u64))
}

/// Zero-allocation equivalent of `hash_str_64(&format!("{a}{sep_char}{b}"))`.
#[inline]
pub(crate) fn hash_two_parts_64(a: &str, sep: u8, b: &str) -> u64 {
    let mut h = fnv1a_update(FNV_OFFSET, a.as_bytes());
    h ^= u64::from(sep);
    h = h.wrapping_mul(FNV_PRIME);
    h = fnv1a_update(h, b.as_bytes());
    mix64(h ^ ((a.len() + 1 + b.len()) as u64))
}

/// Bijective SplitMix64 avalanche finalizer so adjacent rolling hashes have uniform distribution.
#[inline]
pub fn mix64(mut z: u64) -> u64 {
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// Compute Rabin-Karp rolling k-gram hashes over arbitrary string slices.
///
/// If `items.len() < k` and `items` is non-empty, emits a single hash over all available items
/// so short snippets still produce a deterministic fingerprint.
pub fn compute_kgram_hashes_from_strs<S: AsRef<str>>(items: &[S], kgram_size: usize) -> Vec<u64> {
    if items.is_empty() {
        return Vec::new();
    }
    let k = kgram_size.max(1).min(items.len());
    let token_hashes: Vec<u64> = items.iter().map(|s| hash_str_64(s.as_ref())).collect();
    rolling_kgram_hashes(&token_hashes, k)
}

/// Compute O(n) Rabin-Karp polynomial rolling k-gram hashes over pre-hashed token values.
pub fn rolling_kgram_hashes(token_hashes: &[u64], k: usize) -> Vec<u64> {
    if token_hashes.is_empty() || k == 0 || k > token_hashes.len() {
        return Vec::new();
    }
    let out_len = token_hashes.len() - k + 1;
    let mut out = Vec::with_capacity(out_len);

    // Precompute RK_BASE^(k-1) mod 2^64.
    let mut highest_pow: u64 = 1;
    for _ in 1..k {
        highest_pow = highest_pow.wrapping_mul(RK_BASE);
    }

    let mut rolling: u64 = 0;
    for &th in &token_hashes[..k] {
        rolling = rolling.wrapping_mul(RK_BASE).wrapping_add(th);
    }
    out.push(mix64(rolling));

    for idx in k..token_hashes.len() {
        let outgoing = token_hashes[idx - k].wrapping_mul(highest_pow);
        rolling = rolling
            .wrapping_sub(outgoing)
            .wrapping_mul(RK_BASE)
            .wrapping_add(token_hashes[idx]);
        out.push(mix64(rolling));
    }

    out
}

/// Compute MOSS-style Winnowing fingerprints over a tokenized source file.
///
/// Guarantees that every contiguous matching sequence of at least `kgram_size + window_size - 1`
/// canonical tokens shares at least one selected [`Fingerprint`].
pub fn winnow_tokens(
    tokens: &[SourceToken],
    kgram_size: usize,
    window_size: usize,
) -> WinnowProfile {
    let k_cfg = kgram_size.max(1);
    let w_cfg = window_size.max(1);

    if tokens.is_empty() {
        return WinnowProfile {
            kgram_size: k_cfg,
            window_size: w_cfg,
            fingerprints: Vec::new(),
            unique_hashes: Vec::new(),
            sorted_hash_positions: Vec::new(),
            total_kgrams: 0,
        };
    }

    let eff_k = k_cfg.min(tokens.len());
    let token_hashes: Vec<u64> = tokens
        .iter()
        .map(|t| hash_str_64(t.canonical.as_ref()))
        .collect();
    let kgram_hashes = rolling_kgram_hashes(&token_hashes, eff_k);
    let total_kgrams = kgram_hashes.len();

    let selected_indices = select_winnow_indices(&kgram_hashes, w_cfg);
    let mut fingerprints = Vec::with_capacity(selected_indices.len());
    let mut sorted_hash_positions = Vec::with_capacity(selected_indices.len());

    for idx in selected_indices {
        let end_tok = idx + eff_k;
        let start_line = tokens[idx].line as usize;
        let end_line = tokens[end_tok - 1].end_line as usize;
        let hash = kgram_hashes[idx];
        sorted_hash_positions.push((hash, u32::try_from(idx).unwrap_or(u32::MAX)));
        fingerprints.push(Fingerprint {
            hash,
            token_start: idx,
            token_end: end_tok,
            start_line,
            end_line,
        });
    }

    sorted_hash_positions.sort_unstable();

    // Derive sorted unique hashes in one linear pass without a HashSet allocation.
    let mut unique_hashes = Vec::with_capacity(sorted_hash_positions.len());
    let mut prev_hash: Option<u64> = None;
    for &(h, _) in &sorted_hash_positions {
        if prev_hash != Some(h) {
            unique_hashes.push(h);
            prev_hash = Some(h);
        }
    }
    unique_hashes.shrink_to_fit();

    WinnowProfile {
        kgram_size: k_cfg,
        window_size: w_cfg,
        fingerprints,
        unique_hashes,
        sorted_hash_positions,
        total_kgrams,
    }
}

/// O(N) monotonic-deque MOSS robust winnowing selection: minimum hash in each window, breaking
/// ties by selecting the rightmost occurrence, emitting an index only when the selected position changes.
fn select_winnow_indices(hashes: &[u64], window_size: usize) -> Vec<usize> {
    let n = hashes.len();
    if n == 0 {
        return Vec::new();
    }
    let w = window_size.max(1);
    if w == 1 {
        return (0..n).collect();
    }
    if n <= w {
        let mut best_idx = 0;
        let mut best_hash = hashes[0];
        for (i, &h) in hashes.iter().enumerate().skip(1) {
            if h <= best_hash {
                best_hash = h;
                best_idx = i;
            }
        }
        return vec![best_idx];
    }

    let mut selected = Vec::with_capacity(n / (w / 2).max(1) + 2);
    let mut deque: VecDeque<usize> = VecDeque::with_capacity(w + 1);
    let mut last_picked: Option<usize> = None;

    for (i, &val) in hashes.iter().enumerate() {
        // Maintain strictly increasing hash values in the deque; `>=` discards equal earlier
        // elements so ties are broken in favor of the rightmost occurrence.
        while let Some(&back_idx) = deque.back() {
            if hashes[back_idx] >= val {
                deque.pop_back();
            } else {
                break;
            }
        }
        deque.push_back(i);

        // Evict indices that have fallen behind the current sliding window `[i + 1 - w ..= i]`.
        if let Some(&front_idx) = deque.front()
            && front_idx + w <= i
        {
            deque.pop_front();
        }

        if i + 1 >= w
            && let Some(&min_idx) = deque.front()
            && last_picked != Some(min_idx)
        {
            selected.push(min_idx);
            last_picked = Some(min_idx);
        }
    }

    selected
}

/// Compute Jaccard and asymmetric containment similarity between two sorted unique-hash slices.
pub fn compare_sorted_hash_sets(left_sorted: &[u64], right_sorted: &[u64]) -> WinnowSimilarity {
    if left_sorted.is_empty() || right_sorted.is_empty() {
        return WinnowSimilarity {
            jaccard: 0.0,
            containment_left_in_right: 0.0,
            containment_right_in_left: 0.0,
            shared_hashes: 0,
        };
    }

    let mut i = 0;
    let mut j = 0;
    let mut shared: usize = 0;

    while i < left_sorted.len() && j < right_sorted.len() {
        match left_sorted[i].cmp(&right_sorted[j]) {
            std::cmp::Ordering::Equal => {
                shared += 1;
                i += 1;
                j += 1;
            }
            std::cmp::Ordering::Less => i += 1,
            std::cmp::Ordering::Greater => j += 1,
        }
    }

    let union = left_sorted.len() + right_sorted.len() - shared;
    let jaccard = if union == 0 {
        0.0
    } else {
        shared as f64 / union as f64
    };
    let containment_left_in_right = shared as f64 / left_sorted.len() as f64;
    let containment_right_in_left = shared as f64 / right_sorted.len() as f64;

    WinnowSimilarity {
        jaccard,
        containment_left_in_right,
        containment_right_in_left,
        shared_hashes: shared,
    }
}

/// Compare two [`WinnowProfile`] instances using their unique fingerprint hashes.
pub fn compare_winnow_profiles(left: &WinnowProfile, right: &WinnowProfile) -> WinnowSimilarity {
    compare_sorted_hash_sets(&left.unique_hashes, &right.unique_hashes)
}

/// Reusable thread-local scratch buffer for zero-allocation inverted-index candidate queries.
#[derive(Debug, Clone, Default)]
pub struct IndexQueryScratch {
    counts: Vec<u32>,
    touched: Vec<u32>,
    scored: Vec<(u32, f64)>,
}

/// Inverted Winnowing fingerprint index for sub-quadratic batch plagiarism candidate retrieval.
#[derive(Debug, Clone, Default)]
pub struct InvertedIndex {
    postings: HashMap<u64, Vec<u32>>,
    doc_hash_counts: Vec<u32>,
    doc_count: usize,
    pruned_postings_count: usize,
}

impl InvertedIndex {
    /// Create an empty inverted index.
    pub fn new() -> Self {
        Self::default()
    }

    /// Compute the default document-frequency cutoff used to prune ultra-high-frequency
    /// boilerplate postings (`max(64, 15% of doc_count)`).
    #[inline]
    pub fn default_max_df(doc_count: usize) -> usize {
        64usize.max(((doc_count as f64) * 0.15) as usize)
    }

    /// Build an inverted index from a slice of document [`WinnowProfile`]s, automatically pruning
    /// ultra-high-frequency boilerplate postings exceeding `max(64, 0.15 * doc_count)`.
    pub fn build(profiles: &[&WinnowProfile]) -> Self {
        let max_df = Self::default_max_df(profiles.len());
        Self::build_with_max_df(profiles, max_df)
    }

    /// Build an inverted index with an explicit maximum document-frequency cap (`max_df`) and
    /// optional per-document skip mask (`skip_doc[i] == true` omits doc `i` from non-exact postings).
    pub fn build_with_max_df(profiles: &[&WinnowProfile], max_df: usize) -> Self {
        Self::build_filtered(profiles, None, max_df)
    }

    /// Build an inverted index omitting documents flagged in `skip_mask` (e.g., trivial boilerplate
    /// stubs) and pruning postings whose document frequency exceeds `max_df`.
    pub(crate) fn build_filtered(
        profiles: &[&WinnowProfile],
        skip_mask: Option<&[bool]>,
        max_df: usize,
    ) -> Self {
        let doc_count = profiles.len();
        let mut doc_hash_counts = Vec::with_capacity(doc_count);
        let mut estimated_hashes: usize = 0;

        for (doc_id, profile) in profiles.iter().enumerate() {
            let skipped = skip_mask.is_some_and(|m| m.get(doc_id).copied().unwrap_or(false));
            let count = if skipped {
                0
            } else {
                profile.unique_hashes.len()
            };
            doc_hash_counts.push(u32::try_from(count).unwrap_or(u32::MAX));
            estimated_hashes = estimated_hashes.saturating_add(count);
        }

        let mut postings: HashMap<u64, Vec<u32>> =
            HashMap::with_capacity((estimated_hashes / 2).min(1 << 20));
        // Track hashes that already breached `max_df` so we drop their posting lists immediately
        // instead of allocating massive boilerplate posting vectors only to discard them later.
        let mut pruned_postings_count: usize = 0;
        let max_df_cap = max_df.max(1);

        for (doc_id, profile) in profiles.iter().enumerate() {
            if skip_mask.is_some_and(|m| m.get(doc_id).copied().unwrap_or(false)) {
                continue;
            }
            let doc_u32 = u32::try_from(doc_id).unwrap_or(u32::MAX);
            for &hash in &profile.unique_hashes {
                let entry = postings.entry(hash).or_default();
                if entry.first() == Some(&u32::MAX) {
                    continue;
                }
                if entry.len() >= max_df_cap {
                    // Exceeds `max_df`: mark with sentinel `u32::MAX` and free the posting buffer.
                    *entry = vec![u32::MAX];
                    pruned_postings_count += 1;
                } else {
                    entry.push(doc_u32);
                }
            }
        }

        // Remove pruned sentinel entries so lookups are fast misses.
        if pruned_postings_count > 0 {
            postings.retain(|_, list| !(list.len() == 1 && list[0] == u32::MAX));
        }

        Self {
            postings,
            doc_hash_counts,
            doc_count,
            pruned_postings_count,
        }
    }

    /// Insert a single document's sorted unique fingerprint hashes under `doc_id`.
    pub fn insert(&mut self, doc_id: usize, unique_hashes: &[u64]) {
        self.doc_count = self.doc_count.max(doc_id + 1);
        if self.doc_hash_counts.len() < self.doc_count {
            self.doc_hash_counts.resize(self.doc_count, 0);
        }
        self.doc_hash_counts[doc_id] = u32::try_from(unique_hashes.len()).unwrap_or(u32::MAX);
        let doc_u32 = u32::try_from(doc_id).unwrap_or(u32::MAX);
        for &hash in unique_hashes {
            self.postings.entry(hash).or_default().push(doc_u32);
        }
    }

    /// Total number of indexed documents.
    pub const fn doc_count(&self) -> usize {
        self.doc_count
    }

    /// Total number of distinct fingerprint hashes stored in the index.
    pub fn distinct_fingerprints(&self) -> usize {
        self.postings.len()
    }

    /// Number of boilerplate fingerprint postings pruned for exceeding `max_df`.
    pub const fn pruned_postings_count(&self) -> usize {
        self.pruned_postings_count
    }

    /// Allocate a reusable thread-local scratch buffer sized for this index.
    pub fn new_scratch(&self) -> IndexQueryScratch {
        IndexQueryScratch {
            counts: vec![0u32; self.doc_count],
            touched: Vec::with_capacity(self.doc_count.min(256)),
            scored: Vec::with_capacity(self.doc_count.min(256)),
        }
    }

    /// Query all indexed documents sharing at least `min_shared` distinct fingerprint hashes
    /// with `query_unique_hashes`, returning `(doc_id, shared_count)` sorted descending by count.
    pub fn query_candidates(
        &self,
        query_unique_hashes: &[u64],
        min_shared: usize,
    ) -> Vec<(usize, usize)> {
        let mut scratch = self.new_scratch();
        self.query_candidates_with_scratch(query_unique_hashes, min_shared, &mut scratch)
    }

    /// Zero-HashMap query reusing `scratch` to return all `(doc_id, shared_count)` with
    /// `shared_count >= min_shared.max(1)`, sorted descending by count.
    pub fn query_candidates_with_scratch(
        &self,
        query_unique_hashes: &[u64],
        min_shared: usize,
        scratch: &mut IndexQueryScratch,
    ) -> Vec<(usize, usize)> {
        if self.doc_count == 0 || query_unique_hashes.is_empty() {
            return Vec::new();
        }
        if scratch.counts.len() < self.doc_count {
            scratch.counts.resize(self.doc_count, 0);
        }
        scratch.touched.clear();

        for &hash in query_unique_hashes {
            if let Some(docs) = self.postings.get(&hash) {
                for &doc_u32 in docs {
                    let idx = doc_u32 as usize;
                    let c = &mut scratch.counts[idx];
                    if *c == 0 {
                        scratch.touched.push(doc_u32);
                    }
                    *c = c.saturating_add(1);
                }
            }
        }

        let threshold = u32::try_from(min_shared.max(1)).unwrap_or(u32::MAX);
        let mut results: Vec<(usize, usize)> = Vec::with_capacity(scratch.touched.len().min(256));
        for &doc_u32 in &scratch.touched {
            let idx = doc_u32 as usize;
            let count = scratch.counts[idx];
            scratch.counts[idx] = 0;
            if count >= threshold {
                results.push((idx, count as usize));
            }
        }
        scratch.touched.clear();

        results.sort_unstable_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        results
    }

    /// Adaptive Top-K candidate retrieval using reusable thread-local `scratch`.
    ///
    /// Filters out weak boilerplate overlaps using an adaptive `min_shared` derived from
    /// `(min(L, R), threshold)` and returns at most `top_k` candidate `doc_id`s ranked by
    /// shared-hash Jaccard / containment upper bound. When `min_doc_id` is `Some(floor)`,
    /// only documents with `doc_id >= floor` are considered (used by N×N upper-triangle scans).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn query_top_k_candidates_with_scratch(
        &self,
        query_unique_hashes: &[u64],
        threshold: f64,
        canonicalize_identifiers: bool,
        top_k: usize,
        min_doc_id: Option<usize>,
        scratch: &mut IndexQueryScratch,
        out_doc_ids: &mut Vec<u32>,
    ) {
        out_doc_ids.clear();
        if self.doc_count == 0 || query_unique_hashes.is_empty() || top_k == 0 {
            return;
        }
        if scratch.counts.len() < self.doc_count {
            scratch.counts.resize(self.doc_count, 0);
        }
        scratch.touched.clear();
        scratch.scored.clear();

        let floor_u32 = min_doc_id.map_or(0u32, |v| u32::try_from(v).unwrap_or(u32::MAX));

        for &hash in query_unique_hashes {
            if let Some(docs) = self.postings.get(&hash) {
                for &doc_u32 in docs {
                    if doc_u32 < floor_u32 {
                        continue;
                    }
                    let idx = doc_u32 as usize;
                    let c = &mut scratch.counts[idx];
                    if *c == 0 {
                        scratch.touched.push(doc_u32);
                    }
                    *c = c.saturating_add(1);
                }
            }
        }

        let l_len = query_unique_hashes.len();

        for &doc_u32 in &scratch.touched {
            let idx = doc_u32 as usize;
            let shared = scratch.counts[idx] as usize;
            scratch.counts[idx] = 0;

            let r_len = self.doc_hash_counts.get(idx).copied().unwrap_or(0) as usize;
            if r_len == 0 {
                continue;
            }
            let min_len = l_len.min(r_len);
            let req = if !canonicalize_identifiers || threshold <= 0.10 || min_len < 12 {
                1usize
            } else if threshold >= 0.90 {
                let min_ratio = (threshold - 0.50).max(0.35);
                (((min_len as f64) * min_ratio).ceil() as usize).max(2)
            } else if threshold >= 0.60 {
                (((min_len as f64) * threshold * 0.25).ceil() as usize).clamp(2, 64)
            } else {
                (((min_len as f64) * threshold * 0.20).ceil() as usize).clamp(2, 32)
            };
            if shared < req {
                continue;
            }

            let union = l_len.saturating_add(r_len).saturating_sub(shared).max(1);
            let jaccard = shared as f64 / union as f64;
            let containment = shared as f64 / min_len.max(1) as f64;
            // Weight both symmetric Jaccard and asymmetric containment so embedded modules stay top-ranked.
            let score = jaccard.max(0.75 * containment);
            scratch.scored.push((doc_u32, score));
        }
        scratch.touched.clear();

        if scratch.scored.len() > top_k {
            scratch.scored.select_nth_unstable_by(top_k, |a, b| {
                b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0))
            });
            scratch.scored.truncate(top_k);
        }

        out_doc_ids.reserve(scratch.scored.len());
        for &(doc_u32, _) in &scratch.scored {
            out_doc_ids.push(doc_u32);
        }
        scratch.scored.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn select_winnow_indices_bruteforce(hashes: &[u64], window_size: usize) -> Vec<usize> {
        let n = hashes.len();
        if n == 0 {
            return Vec::new();
        }
        let w = window_size.max(1);
        if w == 1 {
            return (0..n).collect();
        }
        if n <= w {
            let mut best_idx = 0;
            let mut best_hash = hashes[0];
            for (i, &h) in hashes.iter().enumerate().skip(1) {
                if h <= best_hash {
                    best_hash = h;
                    best_idx = i;
                }
            }
            return vec![best_idx];
        }
        let mut selected = Vec::new();
        let mut last_picked = None;
        for win_start in 0..=(n - w) {
            let win_end = win_start + w;
            let mut min_idx = win_start;
            let mut min_val = hashes[win_start];
            for (idx, &val) in hashes.iter().enumerate().take(win_end).skip(win_start + 1) {
                if val <= min_val {
                    min_val = val;
                    min_idx = idx;
                }
            }
            if last_picked != Some(min_idx) {
                selected.push(min_idx);
                last_picked = Some(min_idx);
            }
        }
        selected
    }

    #[test]
    fn monotonic_deque_winnowing_matches_bruteforce_bit_for_bit() {
        let cases: Vec<Vec<u64>> = vec![
            vec![],
            vec![42],
            vec![5, 5, 5, 5, 5, 5],
            vec![1, 2, 3, 4, 5, 6, 7, 8, 9, 10],
            vec![10, 9, 8, 7, 6, 5, 4, 3, 2, 1],
            vec![5, 2, 2, 4, 2, 5, 2, 2, 1, 1, 3, 1],
            (0u64..128).map(|i| mix64(i) % 7).collect(),
            (0u64..256).map(|i| mix64(i.wrapping_mul(31))).collect(),
        ];

        for hashes in &cases {
            for w in [1, 2, 3, 4, 5, 8, 16, 64] {
                assert_eq!(
                    select_winnow_indices(hashes, w),
                    select_winnow_indices_bruteforce(hashes, w),
                    "mismatch for len={} w={}",
                    hashes.len(),
                    w
                );
            }
        }
    }

    #[test]
    fn zero_alloc_prefixed_and_two_part_hashes_match_hash_str_64() {
        assert_eq!(hash_prefixed_str_64(b"kw:", "return"), hash_str_64("kw:return"));
        assert_eq!(hash_prefixed_str_64(b">", "function_item"), hash_str_64(">function_item"));
        assert_eq!(hash_prefixed_str_64(b"<", "function_item"), hash_str_64("<function_item"));
        assert_eq!(hash_two_parts_64("primitive_type", b':', "usize"), hash_str_64("primitive_type:usize"));
    }
}
