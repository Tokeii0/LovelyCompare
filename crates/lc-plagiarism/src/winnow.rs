//! MOSS-style Rabin-Karp k-gram hashing, Winnowing fingerprint selection, similarity metrics,
//! and inverted index for high-speed batch plagiarism candidate pre-filtering.

use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::tokenizer::SourceToken;

/// Odd 64-bit Rabin-Karp polynomial base (golden-ratio derived).
const RK_BASE: u64 = 0x9E37_79B9_7F4A_7C15;
/// FNV-1a 64-bit offset basis.
const FNV_OFFSET: u64 = 0xCBF2_9CE4_8422_2325;
/// FNV-1a 64-bit prime.
const FNV_PRIME: u64 = 0x0000_0100_0000_01B3;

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
    /// Distinct fingerprint hashes for fast Jaccard & containment set operations.
    pub unique_hashes: Vec<u64>,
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

/// Deterministic 64-bit string hash (FNV-1a + SplitMix64 avalanche).
#[inline]
pub fn hash_str_64(s: &str) -> u64 {
    let mut h = FNV_OFFSET;
    for &b in s.as_bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(FNV_PRIME);
    }
    mix64(h ^ (s.len() as u64))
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
            total_kgrams: 0,
        };
    }

    let eff_k = k_cfg.min(tokens.len());
    let token_hashes: Vec<u64> = tokens
        .iter()
        .map(|t| hash_str_64(&t.canonical))
        .collect();
    let kgram_hashes = rolling_kgram_hashes(&token_hashes, eff_k);
    let total_kgrams = kgram_hashes.len();

    let selected_indices = select_winnow_indices(&kgram_hashes, w_cfg);
    let mut fingerprints = Vec::with_capacity(selected_indices.len());
    let mut unique_set = HashSet::with_capacity(selected_indices.len());

    for idx in selected_indices {
        let end_tok = idx + eff_k;
        let start_line = tokens[idx].line;
        let end_line = tokens[end_tok - 1].end_line;
        let hash = kgram_hashes[idx];
        unique_set.insert(hash);
        fingerprints.push(Fingerprint {
            hash,
            token_start: idx,
            token_end: end_tok,
            start_line,
            end_line,
        });
    }

    let mut unique_hashes: Vec<u64> = unique_set.into_iter().collect();
    unique_hashes.sort_unstable();

    WinnowProfile {
        kgram_size: k_cfg,
        window_size: w_cfg,
        fingerprints,
        unique_hashes,
        total_kgrams,
    }
}

/// Standard MOSS robust winnowing selection: minimum hash in each window, breaking ties by
/// selecting the rightmost occurrence, emitting an index only when the selected position changes.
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
    let mut last_picked: Option<usize> = None;

    for win_start in 0..=(n - w) {
        let win_end = win_start + w;
        let mut min_idx = win_start;
        let mut min_val = hashes[win_start];
        for (idx, &val) in hashes.iter().enumerate().take(win_end).skip(win_start + 1) {
            // `<=` selects the rightmost minimum on ties (robust winnowing).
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

/// Inverted Winnowing fingerprint index for sub-quadratic batch plagiarism candidate retrieval.
#[derive(Debug, Clone, Default)]
pub struct InvertedIndex {
    postings: HashMap<u64, Vec<usize>>,
    doc_count: usize,
}

impl InvertedIndex {
    /// Create an empty inverted index.
    pub fn new() -> Self {
        Self::default()
    }

    /// Build an inverted index from a slice of document [`WinnowProfile`]s.
    pub fn build(profiles: &[&WinnowProfile]) -> Self {
        let mut postings: HashMap<u64, Vec<usize>> = HashMap::new();
        for (doc_id, profile) in profiles.iter().enumerate() {
            for &hash in &profile.unique_hashes {
                postings.entry(hash).or_default().push(doc_id);
            }
        }
        Self {
            postings,
            doc_count: profiles.len(),
        }
    }

    /// Insert a single document's sorted unique fingerprint hashes under `doc_id`.
    pub fn insert(&mut self, doc_id: usize, unique_hashes: &[u64]) {
        self.doc_count = self.doc_count.max(doc_id + 1);
        for &hash in unique_hashes {
            self.postings.entry(hash).or_default().push(doc_id);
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

    /// Query all indexed documents sharing at least `min_shared` distinct fingerprint hashes
    /// with `query_unique_hashes`, returning `(doc_id, shared_count)` sorted descending by count.
    pub fn query_candidates(
        &self,
        query_unique_hashes: &[u64],
        min_shared: usize,
    ) -> Vec<(usize, usize)> {
        let threshold = min_shared.max(1);
        let mut counts: HashMap<usize, usize> = HashMap::new();

        for &hash in query_unique_hashes {
            if let Some(docs) = self.postings.get(&hash) {
                for &doc_id in docs {
                    *counts.entry(doc_id).or_insert(0) += 1;
                }
            }
        }

        let mut results: Vec<(usize, usize)> = counts
            .into_iter()
            .filter(|&(_, count)| count >= threshold)
            .collect();
        results.sort_unstable_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        results
    }
}
