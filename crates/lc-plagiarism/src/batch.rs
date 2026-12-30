//! Parallel batch plagiarism workflows (`rayon`), recursive directory and universal archive
//! corpus ingestion (ZIP/JAR/WAR/TAR*/7z/RAR/single-compressed/Docker-OCI), Winnowing
//! inverted-index candidate pre-filtering, progress reporting, and cooperative cancellation.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Instant;

use chrono::{DateTime, Utc};
use ignore::{WalkBuilder, WalkState};
use lc_diff::encoding::decode_bytes;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use tree_sitter::Parser;

use crate::archive_ingest;
use crate::engine::{
    PairSimilarityMatch, PlagiarismRisk, PreparedDocument, ScoringMode, SimilarityConfig,
    compare_prepared_with_threshold, resolve_language,
};
use crate::hash::{
    EvidenceDigest, compute_digest_bytes, compute_digest_bytes_with_blake3, count_lines_bytes,
};
use crate::tokenizer::{SourceLanguage, TokenKind};
use crate::winnow::InvertedIndex;
use crate::{ENGINE_VERSION, PlagiarismError, PlagiarismResult};

/// Maximum non-exact candidates retained per left document (ranked by shared-hash Jaccard/containment).
const TOP_K_NON_EXACT_CANDIDATES: usize = 200;
/// Maximum exact-BLAKE3 matches emitted per left document when a corpus contains hundreds of
/// byte-identical boilerplate files.
const MAX_EXACT_MATCHES_PER_DOC: usize = 64;

/// Input source accepted by batch plagiarism workflows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CodeSource {
    /// A file, directory (walked recursively), or any supported archive on disk.
    Path(PathBuf),
    /// An in-memory code snippet.
    Memory {
        name: String,
        content: String,
        #[serde(default)]
        language_hint: Option<String>,
    },
    /// A `.zip` (or ZIP-family) archive file on disk whose source entries are extracted recursively.
    ZipFile(PathBuf),
    /// Raw bytes of a `.zip` archive in memory.
    ZipBytes {
        archive_name: String,
        bytes: Vec<u8>,
    },
    /// Any supported archive or single-compressed file on disk (`.zip`/`.jar`/`.war`, `.tar*`,
    /// `.7z`, `.rar`, `.gz`/`.bz2`/`.xz`/`.zst`, Docker/OCI `.tar` images).
    ArchiveFile(PathBuf),
}

impl CodeSource {
    /// Construct a [`CodeSource::Path`] from any path-like value.
    pub fn path(path: impl Into<PathBuf>) -> Self {
        Self::Path(path.into())
    }

    /// Construct a [`CodeSource::Memory`] snippet source.
    pub fn memory(
        name: impl Into<String>,
        content: impl Into<String>,
        language_hint: Option<&str>,
    ) -> Self {
        Self::Memory {
            name: name.into(),
            content: content.into(),
            language_hint: language_hint.map(ToString::to_string),
        }
    }

    /// Construct a [`CodeSource::ZipFile`] source.
    pub fn zip_file(path: impl Into<PathBuf>) -> Self {
        Self::ZipFile(path.into())
    }

    /// Construct a [`CodeSource::ZipBytes`] source.
    pub fn zip_bytes(archive_name: impl Into<String>, bytes: Vec<u8>) -> Self {
        Self::ZipBytes {
            archive_name: archive_name.into(),
            bytes,
        }
    }

    /// Construct a [`CodeSource::ArchiveFile`] source for any supported archive format.
    pub fn archive_file(path: impl Into<PathBuf>) -> Self {
        Self::ArchiveFile(path.into())
    }

    /// Human-readable label describing this source root for reports.
    pub fn label(&self) -> String {
        match self {
            Self::Path(p) | Self::ZipFile(p) | Self::ArchiveFile(p) => {
                p.to_string_lossy().into_owned()
            }
            Self::Memory { name, .. } => format!("memory://{name}"),
            Self::ZipBytes { archive_name, .. } => format!("zip://{archive_name}"),
        }
    }
}

impl From<PathBuf> for CodeSource {
    fn from(value: PathBuf) -> Self {
        Self::Path(value)
    }
}

impl From<&Path> for CodeSource {
    fn from(value: &Path) -> Self {
        Self::Path(value.to_path_buf())
    }
}

/// Execution mode recorded in a [`BatchSimilarityReport`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BatchMode {
    /// A single suspect code snippet scanned against a target corpus (containment-weighted).
    SnippetVsCorpus,
    /// Cross-project N×M similarity matrix comparing left roots against right roots.
    CrossDirectoryMatrix,
    /// Peer-plagiarism N×N matrix comparing all unique pairs within one corpus.
    AllPairsPeerCorpus,
}

/// Current execution stage reported to progress listeners.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanPhase {
    Discovering,
    Fingerprinting,
    Indexing,
    Comparing,
    Complete,
}

/// Incremental progress snapshot emitted during batch scans.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanProgress {
    pub phase: ScanPhase,
    pub completed: usize,
    pub total: usize,
    pub current_item: String,
}

/// Chain-of-custody evidence record for every analyzed file or snippet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnalyzedFileEvidence {
    pub id: String,
    pub side: String,
    pub origin: String,
    pub language: SourceLanguage,
    pub digest: EvidenceDigest,
    pub token_count: usize,
    pub fingerprint_count: usize,
}

/// Aggregated risk tier counts across all reported matches.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RiskSummary {
    pub total_matches: usize,
    pub critical: usize,
    pub high: usize,
    pub moderate: usize,
    pub low: usize,
}

impl RiskSummary {
    fn from_matches(matches: &[PairSimilarityMatch]) -> Self {
        let mut s = Self {
            total_matches: matches.len(),
            ..Self::default()
        };
        for m in matches {
            match m.risk {
                PlagiarismRisk::Critical => s.critical += 1,
                PlagiarismRisk::High => s.high += 1,
                PlagiarismRisk::Moderate => s.moderate += 1,
                PlagiarismRisk::Low => s.low += 1,
            }
        }
        s
    }
}

/// Complete forensic chain-of-custody batch plagiarism report.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BatchSimilarityReport {
    pub report_id: String,
    pub generated_at: DateTime<Utc>,
    pub engine_version: String,
    pub mode: BatchMode,
    pub config: SimilarityConfig,
    pub left_sources: Vec<String>,
    pub right_sources: Vec<String>,
    pub left_file_count: usize,
    pub right_file_count: usize,
    pub candidate_pairs_evaluated: usize,
    pub skipped_files: Vec<String>,
    pub evidence_manifest: Vec<AnalyzedFileEvidence>,
    pub summary: RiskSummary,
    /// Ranked suspicious pairs (highest `breakdown.overall` first).
    pub matches: Vec<PairSimilarityMatch>,
    pub elapsed_ms: u64,
}

/// Progress callback alias for thread-safe rayon workflows.
pub type ProgressCallback<'a> = &'a (dyn Fn(ScanProgress) + Send + Sync);

/// Deferred payload carried from source discovery into `prepare_documents_parallel` so SHA-256,
/// BLAKE3, and zero-copy UTF-8 decoding all run concurrently across Rayon workers.
#[derive(Debug, Clone)]
pub(crate) enum RawPayload {
    RawBytes {
        bytes: Vec<u8>,
        precomputed_blake3: Option<String>,
    },
    Decoded {
        content: String,
        digest: EvidenceDigest,
    },
}

impl RawPayload {
    #[inline]
    pub(crate) fn byte_len(&self) -> u64 {
        match self {
            Self::RawBytes { bytes, .. } => bytes.len() as u64,
            Self::Decoded { digest, .. } => digest.byte_len,
        }
    }

    /// Return (computing and caching on demand) the lowercase BLAKE3 hex digest for this payload.
    pub(crate) fn blake3_hex(&mut self) -> &str {
        match self {
            Self::RawBytes {
                bytes,
                precomputed_blake3,
            } => precomputed_blake3
                .get_or_insert_with(|| blake3::hash(bytes).to_hex().to_string())
                .as_str(),
            Self::Decoded { digest, .. } => digest.blake3.as_str(),
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct RawCollectedFile {
    pub(crate) id: String,
    pub(crate) origin: String,
    pub(crate) language: SourceLanguage,
    pub(crate) payload: RawPayload,
}

/// Scan a single suspect snippet against all target folders, files, ZIP archives, or in-memory sources.
///
/// Strongly weights `containment_left_in_right` via [`ScoringMode::SnippetContainment`] so a copied
/// 20-line snippet embedded inside a large file scores high and maps back to exact source line ranges.
pub fn scan_snippet_against_corpus(
    snippet_name: &str,
    snippet_code: &str,
    lang_hint: Option<&str>,
    target_roots: &[CodeSource],
    config: &SimilarityConfig,
    progress: Option<ProgressCallback<'_>>,
    cancel: Option<&AtomicBool>,
) -> PlagiarismResult<BatchSimilarityReport> {
    if snippet_code.trim().is_empty() {
        return Err(PlagiarismError::InvalidInput(
            "snippet code cannot be empty".into(),
        ));
    }
    check_cancelled(cancel)?;

    let started = Instant::now();
    let cfg = config.sanitized();

    emit_progress(
        progress,
        ScanPhase::Discovering,
        0,
        target_roots.len(),
        "Discovering target corpus sources",
    );

    let mut skipped = Vec::new();
    let target_raw = collect_sources(target_roots, &cfg, &mut skipped, cancel)?;
    check_cancelled(cancel)?;

    let snippet_lang = resolve_language(lang_hint, snippet_name);
    let snippet_digest = compute_digest_bytes(snippet_code.as_bytes());
    let mut base_parser = Parser::new();
    let base_snippet = PreparedDocument::from_text_with_digest(
        snippet_name,
        format!("snippet://{snippet_name}"),
        snippet_code.to_string(),
        snippet_digest,
        snippet_lang,
        &cfg,
        &mut base_parser,
    );

    emit_progress(
        progress,
        ScanPhase::Fingerprinting,
        0,
        target_raw.len(),
        "Fingerprinting target corpus",
    );

    let target_docs = prepare_documents_parallel(target_raw, &cfg, progress, cancel)?;
    check_cancelled(cancel)?;

    // When the snippet has no concrete language hint, prepare cached language-specific views
    // matching each distinct language present in the target corpus so keywords/AST align cleanly.
    let mut snippet_by_lang: HashMap<SourceLanguage, PreparedDocument> = HashMap::new();
    if snippet_lang == SourceLanguage::PlainText {
        let distinct_langs: BTreeSet<SourceLanguage> =
            target_docs.iter().map(|d| d.language).collect();
        let mut p = Parser::new();
        for lang in distinct_langs {
            if lang != SourceLanguage::PlainText {
                let doc = PreparedDocument::from_text_with_digest(
                    base_snippet.id.clone(),
                    base_snippet.origin.clone(),
                    base_snippet.content.clone(),
                    base_snippet.digest.clone(),
                    lang,
                    &cfg,
                    &mut p,
                );
                snippet_by_lang.insert(lang, doc);
            }
        }
    }

    emit_progress(
        progress,
        ScanPhase::Indexing,
        0,
        target_docs.len(),
        "Building Winnowing inverted index",
    );
    let profile_refs: Vec<&crate::winnow::WinnowProfile> =
        target_docs.iter().map(|d| &d.winnow).collect();
    // Single-query snippet search keeps full postings (no DF drop) for 100% snippet recall.
    let index = InvertedIndex::build_with_max_df(&profile_refs, usize::MAX);
    check_cancelled(cancel)?;

    // Determine candidate target indices via inverted index + exact hash match.
    let mut candidate_set: BTreeSet<usize> = BTreeSet::new();
    let short_snippet = base_snippet.tokens.len() < cfg.kgram_size.saturating_add(cfg.window_size);
    if short_snippet && target_docs.len() <= 512 {
        for idx in 0..target_docs.len() {
            candidate_set.insert(idx);
        }
    } else {
        let mut scratch = index.new_scratch();
        for (doc_id, _) in
            index.query_candidates_with_scratch(&base_snippet.winnow.unique_hashes, 1, &mut scratch)
        {
            candidate_set.insert(doc_id);
        }
        for doc_variant in snippet_by_lang.values() {
            for (doc_id, _) in index.query_candidates_with_scratch(
                &doc_variant.winnow.unique_hashes,
                1,
                &mut scratch,
            ) {
                candidate_set.insert(doc_id);
            }
        }
        // Always include exact BLAKE3 matches.
        for (idx, doc) in target_docs.iter().enumerate() {
            if doc.digest.blake3 == base_snippet.digest.blake3 {
                candidate_set.insert(idx);
            }
        }
    }

    let candidates: Vec<usize> = candidate_set.into_iter().collect();
    let total_candidates = candidates.len();
    let completed = AtomicUsize::new(0);

    emit_progress(
        progress,
        ScanPhase::Comparing,
        0,
        total_candidates,
        "Evaluating snippet containment candidates",
    );

    let mut matches: Vec<PairSimilarityMatch> = candidates
        .par_iter()
        .try_fold(
            Vec::new,
            |mut acc, &target_idx| -> PlagiarismResult<Vec<PairSimilarityMatch>> {
                check_cancelled(cancel)?;
                let target = &target_docs[target_idx];
                let query_doc = snippet_by_lang.get(&target.language).unwrap_or(&base_snippet);
                if let Some(m) = compare_prepared_with_threshold(
                    query_doc,
                    target,
                    &cfg,
                    ScoringMode::SnippetContainment,
                    Some(cfg.threshold),
                ) {
                    acc.push(m);
                }
                let done = completed.fetch_add(1, Ordering::Relaxed) + 1;
                if done == total_candidates || done.is_multiple_of(32) {
                    emit_progress(progress, ScanPhase::Comparing, done, total_candidates, &target.id);
                }
                Ok(acc)
            },
        )
        .try_reduce(Vec::new, merge_match_vecs)?;
    sort_matches(&mut matches);

    let target_file_count = target_docs.len();
    let mut evidence_manifest = Vec::with_capacity(target_file_count + 1);
    evidence_manifest.push(to_evidence(&base_snippet, "snippet"));
    for doc in &target_docs {
        evidence_manifest.push(to_evidence(doc, "corpus"));
    }

    drop(index);
    target_docs.into_par_iter().for_each(drop);

    let left_sources = vec![format!("snippet://{snippet_name}")];
    let right_sources: Vec<String> = target_roots.iter().map(CodeSource::label).collect();
    let generated_at = Utc::now();
    let report_id = build_report_id(
        generated_at,
        BatchMode::SnippetVsCorpus,
        &left_sources,
        &right_sources,
        1,
        target_file_count,
    );

    emit_progress(
        progress,
        ScanPhase::Complete,
        total_candidates,
        total_candidates,
        "Snippet corpus scan complete",
    );

    Ok(BatchSimilarityReport {
        report_id,
        generated_at,
        engine_version: ENGINE_VERSION.to_string(),
        mode: BatchMode::SnippetVsCorpus,
        config: cfg,
        left_sources,
        right_sources,
        left_file_count: 1,
        right_file_count: target_file_count,
        candidate_pairs_evaluated: total_candidates,
        skipped_files: skipped,
        evidence_manifest,
        summary: RiskSummary::from_matches(&matches),
        matches,
        elapsed_ms: started.elapsed().as_millis() as u64,
    })
}

/// Compare all source files across `left_roots` against all source files across `right_roots`
/// (N×M batch plagiarism matrix) using Winnowing inverted-index pre-filtering to detect copied,
/// renamed, and relocated files across projects.
pub fn compare_batch_directories(
    left_roots: &[CodeSource],
    right_roots: &[CodeSource],
    config: &SimilarityConfig,
    progress: Option<ProgressCallback<'_>>,
    cancel: Option<&AtomicBool>,
) -> PlagiarismResult<BatchSimilarityReport> {
    check_cancelled(cancel)?;
    let started = Instant::now();
    let cfg = config.sanitized();

    emit_progress(
        progress,
        ScanPhase::Discovering,
        0,
        left_roots.len() + right_roots.len(),
        "Discovering left & right project corpora",
    );

    // Collect left & right corpora concurrently.
    let (left_res, right_res) = rayon::join(
        || {
            let mut local_skipped = Vec::new();
            let raw = collect_sources(left_roots, &cfg, &mut local_skipped, cancel)?;
            Ok::<_, PlagiarismError>((raw, local_skipped))
        },
        || {
            let mut local_skipped = Vec::new();
            let raw = collect_sources(right_roots, &cfg, &mut local_skipped, cancel)?;
            Ok::<_, PlagiarismError>((raw, local_skipped))
        },
    );
    let (left_raw, mut skipped) = left_res?;
    let (right_raw, right_skipped) = right_res?;
    skipped.extend(right_skipped);
    check_cancelled(cancel)?;

    let total_files = left_raw.len() + right_raw.len();
    emit_progress(
        progress,
        ScanPhase::Fingerprinting,
        0,
        total_files,
        "Fingerprinting left & right files in parallel",
    );

    let left_docs = prepare_documents_parallel(left_raw, &cfg, progress, cancel)?;
    let right_docs = prepare_documents_parallel(right_raw, &cfg, progress, cancel)?;
    check_cancelled(cancel)?;

    emit_progress(
        progress,
        ScanPhase::Indexing,
        0,
        right_docs.len(),
        "Building Winnowing inverted index over right corpus",
    );

    // Identify trivial single-statement boilerplate stubs (e.g., Vite data-URI SVG exports) so they
    // never cause Cartesian N×M non-exact expansion while remaining recorded in evidence_manifest
    // and eligible for exact BLAKE3 matching.
    let left_is_stub: Vec<bool> = left_docs
        .iter()
        .map(|d| is_trivial_boilerplate_stub(d, &cfg))
        .collect();
    let right_is_stub: Vec<bool> = right_docs
        .iter()
        .map(|d| is_trivial_boilerplate_stub(d, &cfg))
        .collect();

    let right_profile_refs: Vec<&crate::winnow::WinnowProfile> =
        right_docs.iter().map(|d| &d.winnow).collect();
    let max_df = InvertedIndex::default_max_df(right_docs.len());
    let index = InvertedIndex::build_filtered(&right_profile_refs, Some(&right_is_stub), max_df);

    let mut right_by_blake3: HashMap<&str, Vec<u32>> = HashMap::with_capacity(right_docs.len());
    for (r_idx, doc) in right_docs.iter().enumerate() {
        if !doc.tokens.is_empty() {
            right_by_blake3
                .entry(doc.digest.blake3.as_str())
                .or_default()
                .push(u32::try_from(r_idx).unwrap_or(u32::MAX));
        }
    }

    // Parallel candidate generation with thread-local reusable counters, adaptive min_shared,
    // Top-200 non-exact cap per left doc, and bounded exact-hash group expansion.
    let candidate_chunks: PlagiarismResult<Vec<Vec<(u32, u32)>>> = left_docs
        .par_iter()
        .enumerate()
        .map_init(
            || (index.new_scratch(), Vec::<u32>::new(), HashSet::<u32>::new()),
            |(scratch, top_k_buf, seen_for_left), (l_idx, l_doc)| -> PlagiarismResult<Vec<(u32, u32)>> {
                check_cancelled(cancel)?;
                if l_doc.tokens.is_empty() {
                    return Ok(Vec::new());
                }
                let l_u32 = u32::try_from(l_idx).unwrap_or(u32::MAX);
                seen_for_left.clear();
                let mut local_pairs = Vec::new();

                // 1. Exact BLAKE3 matches (bounded per group to prevent boilerplate N×M blowup).
                if let Some(exact_matches) = right_by_blake3.get(l_doc.digest.blake3.as_str()) {
                    for &r_u32 in exact_matches.iter().take(MAX_EXACT_MATCHES_PER_DOC) {
                        if seen_for_left.insert(r_u32) {
                            local_pairs.push((l_u32, r_u32));
                        }
                    }
                }

                // 2. Non-exact Top-K inverted-index candidates (skipping trivial boilerplate stubs).
                if !left_is_stub[l_idx] && !l_doc.winnow.unique_hashes.is_empty() {
                    index.query_top_k_candidates_with_scratch(
                        &l_doc.winnow.unique_hashes,
                        cfg.threshold,
                        cfg.canonicalize_identifiers,
                        TOP_K_NON_EXACT_CANDIDATES,
                        None,
                        scratch,
                        top_k_buf,
                    );
                    for &r_u32 in top_k_buf.iter() {
                        if seen_for_left.insert(r_u32) {
                            local_pairs.push((l_u32, r_u32));
                        }
                    }
                }

                Ok(local_pairs)
            },
        )
        .collect();

    let candidate_chunks = candidate_chunks?;
    let total_candidates: usize = candidate_chunks.iter().map(Vec::len).sum();
    let mut candidate_pairs: Vec<(u32, u32)> = Vec::with_capacity(total_candidates);
    for mut chunk in candidate_chunks {
        candidate_pairs.append(&mut chunk);
    }

    let completed = AtomicUsize::new(0);
    emit_progress(
        progress,
        ScanPhase::Comparing,
        0,
        total_candidates,
        "Comparing candidate cross-project pairs",
    );

    // Zero-waste parallel reduction: rejected pairs allocate 0 bytes instead of `Option<PairSimilarityMatch>` slots!
    let mut matches: Vec<PairSimilarityMatch> = candidate_pairs
        .par_iter()
        .try_fold(
            Vec::new,
            |mut acc, &(l_u32, r_u32)| -> PlagiarismResult<Vec<PairSimilarityMatch>> {
                check_cancelled(cancel)?;
                let l_doc = &left_docs[l_u32 as usize];
                let r_doc = &right_docs[r_u32 as usize];
                if let Some(m) = compare_prepared_with_threshold(
                    l_doc,
                    r_doc,
                    &cfg,
                    ScoringMode::Pairwise,
                    Some(cfg.threshold),
                ) {
                    acc.push(m);
                }
                let done = completed.fetch_add(1, Ordering::Relaxed) + 1;
                if done == total_candidates || done.is_multiple_of(64) {
                    emit_progress(progress, ScanPhase::Comparing, done, total_candidates, &l_doc.id);
                }
                Ok(acc)
            },
        )
        .try_reduce(Vec::new, merge_match_vecs)?;
    sort_matches(&mut matches);

    let left_file_count = left_docs.len();
    let right_file_count = right_docs.len();
    let mut evidence_manifest = Vec::with_capacity(left_file_count + right_file_count);
    for doc in &left_docs {
        evidence_manifest.push(to_evidence(doc, "left"));
    }
    for doc in &right_docs {
        evidence_manifest.push(to_evidence(doc, "right"));
    }

    drop(right_by_blake3);
    drop(index);
    drop(candidate_pairs);
    left_docs.into_par_iter().for_each(drop);
    right_docs.into_par_iter().for_each(drop);

    let left_sources: Vec<String> = left_roots.iter().map(CodeSource::label).collect();
    let right_sources: Vec<String> = right_roots.iter().map(CodeSource::label).collect();
    let generated_at = Utc::now();
    let report_id = build_report_id(
        generated_at,
        BatchMode::CrossDirectoryMatrix,
        &left_sources,
        &right_sources,
        left_file_count,
        right_file_count,
    );

    emit_progress(
        progress,
        ScanPhase::Complete,
        total_candidates,
        total_candidates,
        "Cross-directory plagiarism comparison complete",
    );

    Ok(BatchSimilarityReport {
        report_id,
        generated_at,
        engine_version: ENGINE_VERSION.to_string(),
        mode: BatchMode::CrossDirectoryMatrix,
        config: cfg,
        left_sources,
        right_sources,
        left_file_count,
        right_file_count,
        candidate_pairs_evaluated: total_candidates,
        skipped_files: skipped,
        evidence_manifest,
        summary: RiskSummary::from_matches(&matches),
        matches,
        elapsed_ms: started.elapsed().as_millis() as u64,
    })
}

/// Compare all unordered file pairs within a single corpus (N×N peer plagiarism detection)
/// using Winnowing inverted-index pre-filtering.
pub fn compare_corpus_all_pairs(
    roots: &[CodeSource],
    config: &SimilarityConfig,
    progress: Option<ProgressCallback<'_>>,
    cancel: Option<&AtomicBool>,
) -> PlagiarismResult<BatchSimilarityReport> {
    check_cancelled(cancel)?;
    let started = Instant::now();
    let cfg = config.sanitized();

    emit_progress(
        progress,
        ScanPhase::Discovering,
        0,
        roots.len(),
        "Discovering peer corpus sources",
    );

    let mut skipped = Vec::new();
    let raw_files = collect_sources(roots, &cfg, &mut skipped, cancel)?;
    check_cancelled(cancel)?;

    emit_progress(
        progress,
        ScanPhase::Fingerprinting,
        0,
        raw_files.len(),
        "Fingerprinting peer corpus files in parallel",
    );
    let docs = prepare_documents_parallel(raw_files, &cfg, progress, cancel)?;
    check_cancelled(cancel)?;

    emit_progress(
        progress,
        ScanPhase::Indexing,
        0,
        docs.len(),
        "Building Winnowing inverted index for N×N peer search",
    );

    let is_stub: Vec<bool> = docs
        .iter()
        .map(|d| is_trivial_boilerplate_stub(d, &cfg))
        .collect();

    let profile_refs: Vec<&crate::winnow::WinnowProfile> =
        docs.iter().map(|d| &d.winnow).collect();
    let max_df = InvertedIndex::default_max_df(docs.len());
    let index = InvertedIndex::build_filtered(&profile_refs, Some(&is_stub), max_df);

    let mut by_blake3: HashMap<&str, Vec<u32>> = HashMap::with_capacity(docs.len());
    for (idx, doc) in docs.iter().enumerate() {
        if !doc.tokens.is_empty() {
            by_blake3
                .entry(doc.digest.blake3.as_str())
                .or_default()
                .push(u32::try_from(idx).unwrap_or(u32::MAX));
        }
    }

    let candidate_chunks: PlagiarismResult<Vec<Vec<(u32, u32)>>> = docs
        .par_iter()
        .enumerate()
        .map_init(
            || (index.new_scratch(), Vec::<u32>::new(), HashSet::<u32>::new()),
            |(scratch, top_k_buf, seen_partners), (i, doc_i)| -> PlagiarismResult<Vec<(u32, u32)>> {
                check_cancelled(cancel)?;
                if doc_i.tokens.is_empty() {
                    return Ok(Vec::new());
                }
                let i_u32 = u32::try_from(i).unwrap_or(u32::MAX);
                seen_partners.clear();
                let mut local_pairs = Vec::new();

                if let Some(exact_group) = by_blake3.get(doc_i.digest.blake3.as_str()) {
                    let mut exact_added = 0usize;
                    for &j_u32 in exact_group {
                        if j_u32 > i_u32 && seen_partners.insert(j_u32) {
                            local_pairs.push((i_u32, j_u32));
                            exact_added += 1;
                            if exact_added >= MAX_EXACT_MATCHES_PER_DOC {
                                break;
                            }
                        }
                    }
                }

                if !is_stub[i] && !doc_i.winnow.unique_hashes.is_empty() {
                    index.query_top_k_candidates_with_scratch(
                        &doc_i.winnow.unique_hashes,
                        cfg.threshold,
                        cfg.canonicalize_identifiers,
                        TOP_K_NON_EXACT_CANDIDATES,
                        Some(i + 1),
                        scratch,
                        top_k_buf,
                    );
                    for &j_u32 in top_k_buf.iter() {
                        if j_u32 > i_u32 && seen_partners.insert(j_u32) {
                            local_pairs.push((i_u32, j_u32));
                        }
                    }
                }

                Ok(local_pairs)
            },
        )
        .collect();

    let candidate_chunks = candidate_chunks?;
    let total_candidates: usize = candidate_chunks.iter().map(Vec::len).sum();
    let mut candidate_pairs: Vec<(u32, u32)> = Vec::with_capacity(total_candidates);
    for mut chunk in candidate_chunks {
        candidate_pairs.append(&mut chunk);
    }

    let completed = AtomicUsize::new(0);
    emit_progress(
        progress,
        ScanPhase::Comparing,
        0,
        total_candidates,
        "Evaluating peer corpus pairs",
    );

    let mut matches: Vec<PairSimilarityMatch> = candidate_pairs
        .par_iter()
        .try_fold(
            Vec::new,
            |mut acc, &(i_u32, j_u32)| -> PlagiarismResult<Vec<PairSimilarityMatch>> {
                check_cancelled(cancel)?;
                let i = i_u32 as usize;
                let j = j_u32 as usize;
                if let Some(m) = compare_prepared_with_threshold(
                    &docs[i],
                    &docs[j],
                    &cfg,
                    ScoringMode::Pairwise,
                    Some(cfg.threshold),
                ) {
                    acc.push(m);
                }
                let done = completed.fetch_add(1, Ordering::Relaxed) + 1;
                if done == total_candidates || done.is_multiple_of(64) {
                    emit_progress(progress, ScanPhase::Comparing, done, total_candidates, &docs[i].id);
                }
                Ok(acc)
            },
        )
        .try_reduce(Vec::new, merge_match_vecs)?;
    sort_matches(&mut matches);

    let file_count = docs.len();
    let evidence_manifest: Vec<AnalyzedFileEvidence> =
        docs.iter().map(|d| to_evidence(d, "corpus")).collect();
    drop(by_blake3);
    drop(index);
    drop(candidate_pairs);
    docs.into_par_iter().for_each(drop);

    let root_labels: Vec<String> = roots.iter().map(CodeSource::label).collect();
    let generated_at = Utc::now();
    let report_id = build_report_id(
        generated_at,
        BatchMode::AllPairsPeerCorpus,
        &root_labels,
        &root_labels,
        file_count,
        file_count,
    );

    emit_progress(
        progress,
        ScanPhase::Complete,
        total_candidates,
        total_candidates,
        "All-pairs peer plagiarism scan complete",
    );

    Ok(BatchSimilarityReport {
        report_id,
        generated_at,
        engine_version: ENGINE_VERSION.to_string(),
        mode: BatchMode::AllPairsPeerCorpus,
        config: cfg,
        left_sources: root_labels.clone(),
        right_sources: root_labels,
        left_file_count: file_count,
        right_file_count: file_count,
        candidate_pairs_evaluated: total_candidates,
        skipped_files: skipped,
        evidence_manifest,
        summary: RiskSummary::from_matches(&matches),
        matches,
        elapsed_ms: started.elapsed().as_millis() as u64,
    })
}

fn merge_match_vecs(
    mut a: Vec<PairSimilarityMatch>,
    mut b: Vec<PairSimilarityMatch>,
) -> PlagiarismResult<Vec<PairSimilarityMatch>> {
    if a.len() < b.len() {
        std::mem::swap(&mut a, &mut b);
    }
    a.append(&mut b);
    Ok(a)
}

/// Returns `true` when `doc` is a trivial single-statement or repetitive boilerplate stub
/// (e.g., Vite data-URI SVG export `const e="data:image/svg+xml,...";export{e as default};`
/// or generated empty/constant `R.java` files) with fewer than `cfg.min_matched_tokens` distinct
/// non-punctuation canonical tokens. Such stubs remain in `evidence_manifest` and participate in
/// exact BLAKE3 matching, but are omitted from non-exact Cartesian expansion.
fn is_trivial_boilerplate_stub(doc: &PreparedDocument, cfg: &SimilarityConfig) -> bool {
    if doc.tokens.is_empty() {
        return true;
    }
    let min_req = cfg.min_matched_tokens.max(1);
    let mut non_punct: usize = 0;

    if doc.language == SourceLanguage::PlainText {
        for tok in &doc.tokens {
            if !matches!(
                tok.kind,
                TokenKind::Punctuation | TokenKind::Whitespace | TokenKind::Comment
            ) {
                non_punct += 1;
                if non_punct >= min_req {
                    return false;
                }
            }
        }
        return true;
    }

    let mut unique_canon: HashSet<&str> = HashSet::with_capacity(min_req.min(32));
    for tok in &doc.tokens {
        if !matches!(
            tok.kind,
            TokenKind::Punctuation | TokenKind::Whitespace | TokenKind::Comment
        ) {
            non_punct += 1;
            unique_canon.insert(tok.canonical.as_ref());
            if non_punct >= min_req && unique_canon.len() >= min_req {
                return false;
            }
        }
    }

    non_punct < min_req
        || (unique_canon.len() < min_req && doc.winnow.unique_hashes.len() < min_req)
}

// =============================================================================
// Parallel Fingerprinting & Corpus Ingestion
// =============================================================================

fn prepare_documents_parallel(
    raw_files: Vec<RawCollectedFile>,
    config: &SimilarityConfig,
    progress: Option<ProgressCallback<'_>>,
    cancel: Option<&AtomicBool>,
) -> PlagiarismResult<Vec<PreparedDocument>> {
    let total = raw_files.len();
    let completed = AtomicUsize::new(0);

    raw_files
        .into_par_iter()
        .map_init(Parser::new, |parser, raw| {
            check_cancelled(cancel)?;
            let (content, digest) = match raw.payload {
                RawPayload::Decoded { content, digest } => (content, digest),
                RawPayload::RawBytes {
                    bytes,
                    precomputed_blake3,
                } => {
                    let digest = match precomputed_blake3 {
                        Some(b3) => compute_digest_bytes_with_blake3(&bytes, b3),
                        None => compute_digest_bytes(&bytes),
                    };
                    let content = decode_text_owned(bytes);
                    (content, digest)
                }
            };
            let mut doc = PreparedDocument::from_text_with_digest(
                raw.id,
                raw.origin,
                content,
                digest,
                raw.language,
                config,
                parser,
            );
            doc.compact_for_batch();
            let done = completed.fetch_add(1, Ordering::Relaxed) + 1;
            if done == total || done.is_multiple_of(32) {
                emit_progress(progress, ScanPhase::Fingerprinting, done, total, &doc.id);
            }
            Ok(doc)
        })
        .collect()
}

fn collect_sources(
    sources: &[CodeSource],
    config: &SimilarityConfig,
    skipped: &mut Vec<String>,
    cancel: Option<&AtomicBool>,
) -> PlagiarismResult<Vec<RawCollectedFile>> {
    let mut collected = Vec::new();
    let multi_root = sources.len() > 1;

    for (root_idx, source) in sources.iter().enumerate() {
        check_cancelled(cancel)?;
        let root_prefix = if multi_root {
            format!("#{}/", root_idx + 1)
        } else {
            String::new()
        };

        match source {
            CodeSource::Memory {
                name,
                content,
                language_hint,
            } => {
                let bytes = content.as_bytes();
                if bytes.len() as u64 > config.max_file_bytes {
                    skipped.push(format!("{name} (exceeds max_file_bytes)"));
                    continue;
                }
                let digest = compute_digest_bytes(bytes);
                let language = resolve_language(language_hint.as_deref(), name);
                collected.push(RawCollectedFile {
                    id: format!("{root_prefix}{name}"),
                    origin: format!("memory://{name}"),
                    language,
                    payload: RawPayload::Decoded {
                        content: content.clone(),
                        digest,
                    },
                });
            }
            CodeSource::ZipFile(path) => {
                archive_ingest::collect_zip_file(
                    path,
                    &root_prefix,
                    config,
                    &mut collected,
                    skipped,
                    cancel,
                )?;
            }
            CodeSource::ZipBytes {
                archive_name,
                bytes,
            } => {
                archive_ingest::collect_zip_bytes(
                    archive_name,
                    bytes,
                    &root_prefix,
                    config,
                    &mut collected,
                    skipped,
                    cancel,
                )?;
            }
            CodeSource::ArchiveFile(path) => {
                if !path.exists() {
                    return Err(PlagiarismError::InvalidInput(format!(
                        "archive path does not exist: {}",
                        path.display()
                    )));
                }
                archive_ingest::collect_archive_file(
                    path,
                    &root_prefix,
                    config,
                    true,
                    &mut collected,
                    skipped,
                    cancel,
                )?;
            }
            CodeSource::Path(path) => {
                if !path.exists() {
                    return Err(PlagiarismError::InvalidInput(format!(
                        "source path does not exist: {}",
                        path.display()
                    )));
                }
                if path.is_file() {
                    if is_office_doc_path(path) {
                        let id = format!(
                            "{root_prefix}{}",
                            path.file_name()
                                .map(|n| n.to_string_lossy().into_owned())
                                .unwrap_or_else(|| path.to_string_lossy().into_owned())
                        );
                        if let Some(raw) = load_single_disk_file(path, id, config, true, skipped)? {
                            collected.push(raw);
                        }
                    } else if archive_ingest::is_supported_archive_path(path) {
                        archive_ingest::collect_archive_file(
                            path,
                            &root_prefix,
                            config,
                            true,
                            &mut collected,
                            skipped,
                            cancel,
                        )?;
                    } else if let Some(detected_kind) =
                        archive_ingest::detect_archive_kind_from_file(path)
                    {
                        archive_ingest::collect_archive_file_with_kind(
                            path,
                            detected_kind,
                            &root_prefix,
                            config,
                            true,
                            &mut collected,
                            skipped,
                            cancel,
                        )?;
                    } else {
                        let id = format!(
                            "{root_prefix}{}",
                            path.file_name()
                                .map(|n| n.to_string_lossy().into_owned())
                                .unwrap_or_else(|| path.to_string_lossy().into_owned())
                        );
                        if let Some(raw) = load_single_disk_file(path, id, config, true, skipped)? {
                            collected.push(raw);
                        }
                    }
                } else if path.is_dir() {
                    collect_directory(
                        path,
                        &root_prefix,
                        config,
                        &mut collected,
                        skipped,
                        cancel,
                    )?;
                }
            }
        }
    }

    // Sort deterministically by ID so report outputs & hashes are reproducible across filesystems and thread schedules.
    collected.sort_by(|a, b| a.id.cmp(&b.id).then_with(|| a.origin.cmp(&b.origin)));
    Ok(collected)
}

#[derive(Default)]
struct ParallelWalkAccumulator {
    files: Vec<RawCollectedFile>,
    skipped: Vec<String>,
    error: Option<PlagiarismError>,
}

struct WalkWorkerGuard<'a> {
    shared: &'a Mutex<ParallelWalkAccumulator>,
    local_files: Vec<RawCollectedFile>,
    local_skipped: Vec<String>,
    local_error: Option<PlagiarismError>,
}

impl Drop for WalkWorkerGuard<'_> {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.shared.lock() {
            guard.files.append(&mut self.local_files);
            guard.skipped.append(&mut self.local_skipped);
            if guard.error.is_none()
                && let Some(err) = self.local_error.take()
            {
                guard.error = Some(err);
            }
        }
    }
}

fn collect_directory(
    root: &Path,
    root_prefix: &str,
    config: &SimilarityConfig,
    out: &mut Vec<RawCollectedFile>,
    skipped: &mut Vec<String>,
    cancel: Option<&AtomicBool>,
) -> PlagiarismResult<()> {
    let is_oci_root = root.join("oci-layout").is_file() || root.join("manifest.json").is_file();

    let mut builder = WalkBuilder::new(root);
    builder
        .hidden(true)
        .git_ignore(config.respect_gitignore)
        .git_global(config.respect_gitignore)
        .git_exclude(config.respect_gitignore)
        .ignore(config.respect_gitignore)
        .require_git(false)
        .follow_links(false)
        .threads(rayon::current_num_threads().clamp(2, 8))
        .filter_entry(|entry| entry.file_name().to_str().is_none_or(|name| name != ".git"));

    let shared = Mutex::new(ParallelWalkAccumulator::default());
    let stop_flag = AtomicBool::new(false);
    let stop_ref = &stop_flag;

    builder.build_parallel().run(|| {
        let mut guard = WalkWorkerGuard {
            shared: &shared,
            local_files: Vec::new(),
            local_skipped: Vec::new(),
            local_error: None,
        };

        Box::new(move |entry_res| {
            if stop_ref.load(Ordering::Relaxed) {
                return WalkState::Quit;
            }
            if check_cancelled(cancel).is_err() {
                guard.local_error = Some(PlagiarismError::Cancelled);
                stop_ref.store(true, Ordering::Relaxed);
                return WalkState::Quit;
            }

            let entry = match entry_res {
                Ok(e) => e,
                Err(err) => {
                    guard.local_skipped.push(format!("walk error: {err}"));
                    return WalkState::Continue;
                }
            };
            if !entry.file_type().is_some_and(|ft| ft.is_file()) {
                return WalkState::Continue;
            }

            let path = entry.path();
            let rel = path
                .strip_prefix(root)
                .unwrap_or(path)
                .to_string_lossy()
                .replace('\\', "/");

            if is_office_doc_path(path) {
                if !matches_extension_filter(path, config) {
                    return WalkState::Continue;
                }
                let id = format!("{root_prefix}{rel}");
                match load_single_disk_file(path, id, config, false, &mut guard.local_skipped) {
                    Ok(Some(raw)) => guard.local_files.push(raw),
                    Ok(None) => {}
                    Err(err) => {
                        guard.local_error = Some(err);
                        stop_ref.store(true, Ordering::Relaxed);
                        return WalkState::Quit;
                    }
                }
                return WalkState::Continue;
            }

            if archive_ingest::is_supported_archive_path(path) {
                let archive_prefix = format!("{root_prefix}{rel}!");
                match archive_ingest::collect_archive_file(
                    path,
                    &archive_prefix,
                    config,
                    false,
                    &mut guard.local_files,
                    &mut guard.local_skipped,
                    cancel,
                ) {
                    Ok(()) => {}
                    Err(PlagiarismError::Cancelled) => {
                        guard.local_error = Some(PlagiarismError::Cancelled);
                        stop_ref.store(true, Ordering::Relaxed);
                        return WalkState::Quit;
                    }
                    Err(err) => guard
                        .local_skipped
                        .push(format!("{} (archive error: {err})", path.display())),
                }
                return WalkState::Continue;
            }

            // Extracted Docker/OCI directories (`oci-layout` / `manifest.json` / `blobs/sha256/*`):
            // extensionless blobs may be TAR or GZIP/ZSTD-TAR layers!
            if path.extension().is_none()
                && (is_oci_root || archive_ingest::is_oci_blob_path(&rel))
                && let Some(detected_kind) = archive_ingest::detect_archive_kind_from_file(path)
            {
                let archive_prefix = format!("{root_prefix}{rel}!");
                match archive_ingest::collect_archive_file_with_kind(
                    path,
                    detected_kind,
                    &archive_prefix,
                    config,
                    false,
                    &mut guard.local_files,
                    &mut guard.local_skipped,
                    cancel,
                ) {
                    Ok(()) => {}
                    Err(PlagiarismError::Cancelled) => {
                        guard.local_error = Some(PlagiarismError::Cancelled);
                        stop_ref.store(true, Ordering::Relaxed);
                        return WalkState::Quit;
                    }
                    Err(err) => guard
                        .local_skipped
                        .push(format!("{} (OCI layer error: {err})", path.display())),
                }
                return WalkState::Continue;
            }

            if !matches_extension_filter(path, config) {
                return WalkState::Continue;
            }

            let id = format!("{root_prefix}{rel}");
            match load_single_disk_file(path, id, config, false, &mut guard.local_skipped) {
                Ok(Some(raw)) => guard.local_files.push(raw),
                Ok(None) => {}
                Err(err) => {
                    guard.local_error = Some(err);
                    stop_ref.store(true, Ordering::Relaxed);
                    return WalkState::Quit;
                }
            }
            WalkState::Continue
        })
    });

    let mut acc = shared
        .into_inner()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some(err) = acc.error.take() {
        return Err(err);
    }
    check_cancelled(cancel)?;
    out.append(&mut acc.files);
    acc.skipped.sort();
    skipped.append(&mut acc.skipped);
    Ok(())
}

fn load_single_disk_file(
    path: &Path,
    id: String,
    config: &SimilarityConfig,
    explicit_single_file: bool,
    skipped: &mut Vec<String>,
) -> PlagiarismResult<Option<RawCollectedFile>> {
    if !explicit_single_file && !matches_extension_filter(path, config) {
        return Ok(None);
    }

    let meta = match fs::metadata(path) {
        Ok(m) => m,
        Err(err) => {
            skipped.push(format!("{} (metadata error: {err})", path.display()));
            return Ok(None);
        }
    };
    if meta.len() > config.max_file_bytes {
        skipped.push(format!(
            "{} ({} bytes > max_file_bytes {})",
            path.display(),
            meta.len(),
            config.max_file_bytes
        ));
        return Ok(None);
    }

    if is_office_doc_path(path) {
        let extracted = match lc_docs::extract_document_file(path) {
            Ok(doc) => doc,
            Err(err) => {
                skipped.push(format!(
                    "{} (office/PDF extract error: {err})",
                    path.display()
                ));
                return Ok(None);
            }
        };
        let content = extracted.plain_text_for_plagiarism();
        if content.trim().is_empty() {
            skipped.push(format!("{} (no extractable document text)", path.display()));
            return Ok(None);
        }
        let digest = EvidenceDigest {
            sha256: extracted.sha256,
            blake3: extracted.blake3,
            byte_len: extracted.file_size,
            line_count: count_lines_bytes(content.as_bytes()),
        };
        return Ok(Some(RawCollectedFile {
            id,
            origin: path.to_string_lossy().into_owned(),
            language: SourceLanguage::PlainText,
            payload: RawPayload::Decoded { content, digest },
        }));
    }

    let bytes = match fs::read(path) {
        Ok(b) => b,
        Err(err) => {
            skipped.push(format!("{} (read error: {err})", path.display()));
            return Ok(None);
        }
    };
    if looks_binary(&bytes) {
        skipped.push(format!("{} (binary content skipped)", path.display()));
        return Ok(None);
    }

    let language = SourceLanguage::from_path(&id);

    Ok(Some(RawCollectedFile {
        id,
        origin: path.to_string_lossy().into_owned(),
        language,
        payload: RawPayload::RawBytes {
            bytes,
            precomputed_blake3: None,
        },
    }))
}

pub(crate) fn sanitize_archive_entry_path(raw: &str) -> Option<String> {
    let normalized = raw.replace('\\', "/");
    let mut parts = Vec::new();
    for seg in normalized.split('/') {
        match seg {
            "" | "." => continue,
            ".." => return None,
            s => parts.push(s),
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("/"))
    }
}

pub(crate) fn is_office_doc_extension(ext: &str) -> bool {
    matches!(
        ext.trim().trim_start_matches('.').to_ascii_lowercase().as_str(),
        "docx" | "docm" | "pptx" | "pptm" | "pdf"
    )
}

pub(crate) fn is_office_doc_path(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(is_office_doc_extension)
}

pub(crate) fn matches_extension_filter(path: &Path, config: &SimilarityConfig) -> bool {
    let ext = match path.extension().and_then(|e| e.to_str()) {
        Some(e) => e,
        None => return false,
    };
    if !config.include_extensions.is_empty() {
        let lower = ext.trim_start_matches('.').to_ascii_lowercase();
        return config
            .include_extensions
            .iter()
            .any(|allowed| allowed.trim().trim_start_matches('.').eq_ignore_ascii_case(&lower));
    }
    SourceLanguage::is_default_scannable_extension(ext) || is_office_doc_extension(ext)
}

pub(crate) fn looks_binary(bytes: &[u8]) -> bool {
    // Allow UTF-16 BOM files (decoded via `lc_diff::encoding::decode_bytes`), reject raw NUL binaries.
    if bytes.starts_with(&[0xFF, 0xFE]) || bytes.starts_with(&[0xFE, 0xFF]) {
        return false;
    }
    let inspect = &bytes[..bytes.len().min(8192)];
    memchr::memchr(0u8, inspect).is_some()
}

/// Zero-copy UTF-8 conversion when valid UTF-8, with universal encoding fallback otherwise.
pub(crate) fn decode_text_owned(bytes: Vec<u8>) -> String {
    match String::from_utf8(bytes) {
        Ok(s) => s,
        Err(err) => {
            let raw = err.into_bytes();
            decode_bytes(&raw, None).text
        }
    }
}

pub(crate) fn check_cancelled(cancel: Option<&AtomicBool>) -> PlagiarismResult<()> {
    if cancel.is_some_and(|flag| flag.load(Ordering::Relaxed)) {
        Err(PlagiarismError::Cancelled)
    } else {
        Ok(())
    }
}

fn emit_progress(
    cb: Option<ProgressCallback<'_>>,
    phase: ScanPhase,
    completed: usize,
    total: usize,
    current_item: &str,
) {
    if let Some(f) = cb {
        f(ScanProgress {
            phase,
            completed,
            total,
            current_item: current_item.to_string(),
        });
    }
}

fn sort_matches(matches: &mut [PairSimilarityMatch]) {
    matches.sort_by(|a, b| {
        b.breakdown
            .overall
            .total_cmp(&a.breakdown.overall)
            .then_with(|| b.breakdown.matched_tokens.cmp(&a.breakdown.matched_tokens))
            .then_with(|| a.left_id.cmp(&b.left_id))
            .then_with(|| a.right_id.cmp(&b.right_id))
    });
}

fn to_evidence(doc: &PreparedDocument, side: &str) -> AnalyzedFileEvidence {
    AnalyzedFileEvidence {
        id: doc.id.clone(),
        side: side.to_string(),
        origin: doc.origin.clone(),
        language: doc.language,
        digest: doc.digest.clone(),
        token_count: doc.tokens.len(),
        fingerprint_count: doc
            .winnow
            .fingerprints
            .len()
            .max(doc.winnow.sorted_hash_positions.len()),
    }
}

fn build_report_id(
    generated_at: DateTime<Utc>,
    mode: BatchMode,
    left_sources: &[String],
    right_sources: &[String],
    left_count: usize,
    right_count: usize,
) -> String {
    let mut hasher = blake3::Hasher::new();
    let ts_str = generated_at.to_rfc3339();
    hasher.update(ts_str.as_bytes());
    let mode_tag = match mode {
        BatchMode::SnippetVsCorpus => b"snippet".as_slice(),
        BatchMode::CrossDirectoryMatrix => b"cross".as_slice(),
        BatchMode::AllPairsPeerCorpus => b"peer".as_slice(),
    };
    hasher.update(mode_tag);
    for s in left_sources {
        hasher.update(s.as_bytes());
    }
    for s in right_sources {
        hasher.update(s.as_bytes());
    }
    hasher.update(&left_count.to_le_bytes());
    hasher.update(&right_count.to_le_bytes());

    let hex = hasher.finalize().to_hex();
    let short = hex
        .as_str()
        .get(..12)
        .unwrap_or(hex.as_str())
        .to_ascii_uppercase();
    let date_part = generated_at.format("%Y%m%d");
    format!("LC-PLAG-{date_part}-{short}")
}

/// Group matched pairs by left file ID (handy helper for UI matrices and audit summaries).
pub fn group_matches_by_left(
    report: &BatchSimilarityReport,
) -> BTreeMap<String, Vec<&PairSimilarityMatch>> {
    let mut grouped: BTreeMap<String, Vec<&PairSimilarityMatch>> = BTreeMap::new();
    for m in &report.matches {
        grouped.entry(m.left_id.clone()).or_default().push(m);
    }
    grouped
}
