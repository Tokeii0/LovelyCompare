//! Parallel batch plagiarism workflows (`rayon`), recursive directory/ZIP corpus ingestion,
//! Winnowing inverted-index candidate pre-filtering, progress reporting, and cooperative cancellation.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::{self, File};
use std::io::{BufReader, Cursor, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Instant;

use chrono::{DateTime, Utc};
use ignore::WalkBuilder;
use lc_diff::encoding::decode_bytes;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use tree_sitter::Parser;
use zip::ZipArchive;

use crate::engine::{
    PairSimilarityMatch, PlagiarismRisk, PreparedDocument, ScoringMode, SimilarityConfig,
    compare_prepared, resolve_language,
};
use crate::hash::{EvidenceDigest, compute_digest_bytes, count_lines_bytes};
use crate::tokenizer::SourceLanguage;
use crate::winnow::InvertedIndex;
use crate::{ENGINE_VERSION, PlagiarismError, PlagiarismResult};

/// Maximum cumulative uncompressed bytes extracted from a single ZIP archive (zip-bomb protection).
const MAX_ZIP_TOTAL_BYTES: u64 = 256 * 1024 * 1024;
/// Maximum nested ZIP recursion depth.
const MAX_ZIP_DEPTH: usize = 3;

/// Input source accepted by batch plagiarism workflows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CodeSource {
    /// A file, directory (walked recursively), or `.zip` archive on disk.
    Path(PathBuf),
    /// An in-memory code snippet.
    Memory {
        name: String,
        content: String,
        #[serde(default)]
        language_hint: Option<String>,
    },
    /// A `.zip` archive file on disk whose source entries are extracted recursively.
    ZipFile(PathBuf),
    /// Raw bytes of a `.zip` archive in memory.
    ZipBytes {
        archive_name: String,
        bytes: Vec<u8>,
    },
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

    /// Human-readable label describing this source root for reports.
    pub fn label(&self) -> String {
        match self {
            Self::Path(p) | Self::ZipFile(p) => p.to_string_lossy().into_owned(),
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

#[derive(Debug, Clone)]
struct RawCollectedFile {
    id: String,
    origin: String,
    language: SourceLanguage,
    content: String,
    digest: EvidenceDigest,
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
    let index = InvertedIndex::build(&profile_refs);
    check_cancelled(cancel)?;

    // Determine candidate target indices via inverted index + exact hash match.
    let mut candidate_set: BTreeSet<usize> = BTreeSet::new();
    let short_snippet = base_snippet.tokens.len() < cfg.kgram_size.saturating_add(cfg.window_size);
    if short_snippet && target_docs.len() <= 512 {
        for idx in 0..target_docs.len() {
            candidate_set.insert(idx);
        }
    } else {
        for (doc_id, _) in index.query_candidates(&base_snippet.winnow.unique_hashes, 1) {
            candidate_set.insert(doc_id);
        }
        for doc_variant in snippet_by_lang.values() {
            for (doc_id, _) in index.query_candidates(&doc_variant.winnow.unique_hashes, 1) {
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

    let evaluated_results: PlagiarismResult<Vec<Option<PairSimilarityMatch>>> = candidates
        .par_iter()
        .map(|&target_idx| {
            check_cancelled(cancel)?;
            let target = &target_docs[target_idx];
            let query_doc = snippet_by_lang.get(&target.language).unwrap_or(&base_snippet);
            let m = compare_prepared(query_doc, target, &cfg, ScoringMode::SnippetContainment);
            let done = completed.fetch_add(1, Ordering::Relaxed) + 1;
            if done == total_candidates || done.is_multiple_of(32) {
                emit_progress(progress, ScanPhase::Comparing, done, total_candidates, &target.id);
            }
            if m.breakdown.overall >= cfg.threshold {
                Ok(Some(m))
            } else {
                Ok(None)
            }
        })
        .collect();

    let mut matches: Vec<PairSimilarityMatch> = evaluated_results?
        .into_iter()
        .flatten()
        .collect();
    sort_matches(&mut matches);

    let mut evidence_manifest = Vec::with_capacity(target_docs.len() + 1);
    evidence_manifest.push(to_evidence(&base_snippet, "snippet"));
    for doc in &target_docs {
        evidence_manifest.push(to_evidence(doc, "corpus"));
    }

    let left_sources = vec![format!("snippet://{snippet_name}")];
    let right_sources: Vec<String> = target_roots.iter().map(CodeSource::label).collect();
    let generated_at = Utc::now();
    let report_id = build_report_id(
        generated_at,
        BatchMode::SnippetVsCorpus,
        &left_sources,
        &right_sources,
        1,
        target_docs.len(),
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
        right_file_count: target_docs.len(),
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

    let mut skipped = Vec::new();
    let left_raw = collect_sources(left_roots, &cfg, &mut skipped, cancel)?;
    let right_raw = collect_sources(right_roots, &cfg, &mut skipped, cancel)?;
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

    let right_profile_refs: Vec<&crate::winnow::WinnowProfile> =
        right_docs.iter().map(|d| &d.winnow).collect();
    let index = InvertedIndex::build(&right_profile_refs);

    let mut right_by_blake3: HashMap<&str, Vec<usize>> = HashMap::new();
    for (r_idx, doc) in right_docs.iter().enumerate() {
        if !doc.tokens.is_empty() {
            right_by_blake3
                .entry(doc.digest.blake3.as_str())
                .or_default()
                .push(r_idx);
        }
    }

    // Generate candidate (left_idx, right_idx) pairs.
    let mut candidate_pairs: Vec<(usize, usize)> = Vec::new();
    let mut seen_for_left: HashSet<usize> = HashSet::new();
    for (l_idx, l_doc) in left_docs.iter().enumerate() {
        check_cancelled(cancel)?;
        if l_doc.tokens.is_empty() {
            continue;
        }
        seen_for_left.clear();
        for (r_idx, _) in index.query_candidates(&l_doc.winnow.unique_hashes, 1) {
            if seen_for_left.insert(r_idx) {
                candidate_pairs.push((l_idx, r_idx));
            }
        }
        if let Some(exact_matches) = right_by_blake3.get(l_doc.digest.blake3.as_str()) {
            for &r_idx in exact_matches {
                if seen_for_left.insert(r_idx) {
                    candidate_pairs.push((l_idx, r_idx));
                }
            }
        }
    }

    let total_candidates = candidate_pairs.len();
    let completed = AtomicUsize::new(0);
    emit_progress(
        progress,
        ScanPhase::Comparing,
        0,
        total_candidates,
        "Comparing candidate cross-project pairs",
    );

    let evaluated: PlagiarismResult<Vec<Option<PairSimilarityMatch>>> = candidate_pairs
        .par_iter()
        .map(|&(l_idx, r_idx)| {
            check_cancelled(cancel)?;
            let l_doc = &left_docs[l_idx];
            let r_doc = &right_docs[r_idx];
            let m = compare_prepared(l_doc, r_doc, &cfg, ScoringMode::Pairwise);
            let done = completed.fetch_add(1, Ordering::Relaxed) + 1;
            if done == total_candidates || done.is_multiple_of(32) {
                emit_progress(progress, ScanPhase::Comparing, done, total_candidates, &l_doc.id);
            }
            if m.breakdown.overall >= cfg.threshold {
                Ok(Some(m))
            } else {
                Ok(None)
            }
        })
        .collect();

    let mut matches: Vec<PairSimilarityMatch> = evaluated?.into_iter().flatten().collect();
    sort_matches(&mut matches);

    let mut evidence_manifest = Vec::with_capacity(left_docs.len() + right_docs.len());
    for doc in &left_docs {
        evidence_manifest.push(to_evidence(doc, "left"));
    }
    for doc in &right_docs {
        evidence_manifest.push(to_evidence(doc, "right"));
    }

    let left_sources: Vec<String> = left_roots.iter().map(CodeSource::label).collect();
    let right_sources: Vec<String> = right_roots.iter().map(CodeSource::label).collect();
    let generated_at = Utc::now();
    let report_id = build_report_id(
        generated_at,
        BatchMode::CrossDirectoryMatrix,
        &left_sources,
        &right_sources,
        left_docs.len(),
        right_docs.len(),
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
        left_file_count: left_docs.len(),
        right_file_count: right_docs.len(),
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

    let profile_refs: Vec<&crate::winnow::WinnowProfile> =
        docs.iter().map(|d| &d.winnow).collect();
    let index = InvertedIndex::build(&profile_refs);

    let mut by_blake3: HashMap<&str, Vec<usize>> = HashMap::new();
    for (idx, doc) in docs.iter().enumerate() {
        if !doc.tokens.is_empty() {
            by_blake3
                .entry(doc.digest.blake3.as_str())
                .or_default()
                .push(idx);
        }
    }

    let mut candidate_pairs: Vec<(usize, usize)> = Vec::new();
    let mut seen_partners: HashSet<usize> = HashSet::new();
    for (i, doc_i) in docs.iter().enumerate() {
        check_cancelled(cancel)?;
        if doc_i.tokens.is_empty() {
            continue;
        }
        seen_partners.clear();
        for (j, _) in index.query_candidates(&doc_i.winnow.unique_hashes, 1) {
            if j > i && seen_partners.insert(j) {
                candidate_pairs.push((i, j));
            }
        }
        if let Some(exact_group) = by_blake3.get(doc_i.digest.blake3.as_str()) {
            for &j in exact_group {
                if j > i && seen_partners.insert(j) {
                    candidate_pairs.push((i, j));
                }
            }
        }
    }

    let total_candidates = candidate_pairs.len();
    let completed = AtomicUsize::new(0);
    emit_progress(
        progress,
        ScanPhase::Comparing,
        0,
        total_candidates,
        "Evaluating peer corpus pairs",
    );

    let evaluated: PlagiarismResult<Vec<Option<PairSimilarityMatch>>> = candidate_pairs
        .par_iter()
        .map(|&(i, j)| {
            check_cancelled(cancel)?;
            let m = compare_prepared(&docs[i], &docs[j], &cfg, ScoringMode::Pairwise);
            let done = completed.fetch_add(1, Ordering::Relaxed) + 1;
            if done == total_candidates || done.is_multiple_of(32) {
                emit_progress(progress, ScanPhase::Comparing, done, total_candidates, &docs[i].id);
            }
            if m.breakdown.overall >= cfg.threshold {
                Ok(Some(m))
            } else {
                Ok(None)
            }
        })
        .collect();

    let mut matches: Vec<PairSimilarityMatch> = evaluated?.into_iter().flatten().collect();
    sort_matches(&mut matches);

    let evidence_manifest: Vec<AnalyzedFileEvidence> =
        docs.iter().map(|d| to_evidence(d, "corpus")).collect();
    let root_labels: Vec<String> = roots.iter().map(CodeSource::label).collect();
    let generated_at = Utc::now();
    let report_id = build_report_id(
        generated_at,
        BatchMode::AllPairsPeerCorpus,
        &root_labels,
        &root_labels,
        docs.len(),
        docs.len(),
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
        left_file_count: docs.len(),
        right_file_count: docs.len(),
        candidate_pairs_evaluated: total_candidates,
        skipped_files: skipped,
        evidence_manifest,
        summary: RiskSummary::from_matches(&matches),
        matches,
        elapsed_ms: started.elapsed().as_millis() as u64,
    })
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
            let doc = PreparedDocument::from_text_with_digest(
                raw.id,
                raw.origin,
                raw.content,
                raw.digest,
                raw.language,
                config,
                parser,
            );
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
                    content: content.clone(),
                    digest,
                });
            }
            CodeSource::ZipFile(path) => {
                collect_zip_file(
                    path,
                    &root_prefix,
                    config,
                    &mut collected,
                    skipped,
                    cancel,
                    0,
                )?;
            }
            CodeSource::ZipBytes {
                archive_name,
                bytes,
            } => {
                collect_zip_bytes(
                    archive_name,
                    bytes,
                    &root_prefix,
                    config,
                    &mut collected,
                    skipped,
                    cancel,
                    0,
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
                    if is_zip_path(path) {
                        collect_zip_file(
                            path,
                            &root_prefix,
                            config,
                            &mut collected,
                            skipped,
                            cancel,
                            0,
                        )?;
                    } else {
                        let id = format!(
                            "{root_prefix}{}",
                            path.file_name()
                                .map(|n| n.to_string_lossy().into_owned())
                                .unwrap_or_else(|| path.to_string_lossy().into_owned())
                        );
                        if let Some(raw) =
                            load_single_disk_file(path, id, config, true, skipped)?
                        {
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

    // Sort deterministically by ID so report outputs & hashes are reproducible across filesystems.
    collected.sort_by(|a, b| a.id.cmp(&b.id).then_with(|| a.origin.cmp(&b.origin)));
    Ok(collected)
}

fn collect_directory(
    root: &Path,
    root_prefix: &str,
    config: &SimilarityConfig,
    out: &mut Vec<RawCollectedFile>,
    skipped: &mut Vec<String>,
    cancel: Option<&AtomicBool>,
) -> PlagiarismResult<()> {
    let mut builder = WalkBuilder::new(root);
    builder
        .hidden(true)
        .git_ignore(config.respect_gitignore)
        .git_global(config.respect_gitignore)
        .git_exclude(config.respect_gitignore)
        .ignore(config.respect_gitignore)
        .require_git(false)
        .follow_links(false)
        .filter_entry(|entry| {
            entry
                .file_name()
                .to_str()
                .is_none_or(|name| name != ".git")
        });

    for entry_res in builder.build() {
        check_cancelled(cancel)?;
        let entry = match entry_res {
            Ok(e) => e,
            Err(err) => {
                skipped.push(format!("walk error: {err}"));
                continue;
            }
        };
        if !entry.file_type().is_some_and(|ft| ft.is_file()) {
            continue;
        }
        let path = entry.path();
        let rel = path
            .strip_prefix(root)
            .unwrap_or(path)
            .to_string_lossy()
            .replace('\\', "/");

        if is_zip_path(path) {
            let zip_prefix = format!("{root_prefix}{rel}!");
            collect_zip_file(path, &zip_prefix, config, out, skipped, cancel, 0)?;
            continue;
        }

        if !matches_extension_filter(path, config) {
            continue;
        }

        let id = format!("{root_prefix}{rel}");
        if let Some(raw) = load_single_disk_file(path, id, config, false, skipped)? {
            out.push(raw);
        }
    }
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
                skipped.push(format!("{} (office/PDF extract error: {err})", path.display()));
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
            content,
            digest,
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

    let digest = compute_digest_bytes(&bytes);
    let content = decode_text_bytes(&bytes);
    let language = SourceLanguage::from_path(&id);

    Ok(Some(RawCollectedFile {
        id,
        origin: path.to_string_lossy().into_owned(),
        language,
        content,
        digest,
    }))
}

#[allow(clippy::too_many_arguments)]
fn collect_zip_file(
    path: &Path,
    prefix: &str,
    config: &SimilarityConfig,
    out: &mut Vec<RawCollectedFile>,
    skipped: &mut Vec<String>,
    cancel: Option<&AtomicBool>,
    depth: usize,
) -> PlagiarismResult<()> {
    let file = File::open(path)?;
    let reader = BufReader::new(file);
    let archive_name = path.to_string_lossy().into_owned();
    let archive = ZipArchive::new(reader)
        .map_err(|e| PlagiarismError::Archive(format!("{archive_name}: {e}")))?;
    extract_zip_archive(
        archive,
        &archive_name,
        prefix,
        config,
        out,
        skipped,
        cancel,
        depth,
    )
}

#[allow(clippy::too_many_arguments)]
fn collect_zip_bytes(
    archive_name: &str,
    bytes: &[u8],
    prefix: &str,
    config: &SimilarityConfig,
    out: &mut Vec<RawCollectedFile>,
    skipped: &mut Vec<String>,
    cancel: Option<&AtomicBool>,
    depth: usize,
) -> PlagiarismResult<()> {
    let cursor = Cursor::new(bytes);
    let archive = ZipArchive::new(cursor)
        .map_err(|e| PlagiarismError::Archive(format!("{archive_name}: {e}")))?;
    extract_zip_archive(
        archive,
        archive_name,
        prefix,
        config,
        out,
        skipped,
        cancel,
        depth,
    )
}

#[allow(clippy::too_many_arguments)]
fn extract_zip_archive<R: Read + std::io::Seek>(
    mut archive: ZipArchive<R>,
    archive_name: &str,
    prefix: &str,
    config: &SimilarityConfig,
    out: &mut Vec<RawCollectedFile>,
    skipped: &mut Vec<String>,
    cancel: Option<&AtomicBool>,
    depth: usize,
) -> PlagiarismResult<()> {
    let mut total_extracted: u64 = 0;
    let entry_count = archive.len();

    for idx in 0..entry_count {
        check_cancelled(cancel)?;
        let mut entry = match archive.by_index(idx) {
            Ok(e) => e,
            Err(err) => {
                skipped.push(format!("{archive_name}!#{idx} (zip entry error: {err})"));
                continue;
            }
        };
        if entry.is_dir() {
            continue;
        }
        let raw_name = match entry.name() {
            Ok(name) => name.into_owned(),
            Err(err) => {
                skipped.push(format!("{archive_name}!#{idx} (invalid zip entry name: {err})"));
                continue;
            }
        };
        let Some(clean_name) = sanitize_archive_entry_path(&raw_name) else {
            skipped.push(format!(
                "{archive_name}!{raw_name} (rejected unsafe archive path)"
            ));
            continue;
        };

        if entry.size() > config.max_file_bytes {
            skipped.push(format!(
                "{archive_name}!{clean_name} (exceeds max_file_bytes)"
            ));
            continue;
        }

        let entry_path = Path::new(&clean_name);
        let nested_zip = is_zip_path(entry_path);
        if !nested_zip && !matches_extension_filter(entry_path, config) {
            continue;
        }

        let mut buf = Vec::with_capacity((entry.size() as usize).min(64 * 1024));
        let limit = config.max_file_bytes.saturating_add(1);
        let read_res = (&mut entry).take(limit).read_to_end(&mut buf);
        if let Err(err) = read_res {
            skipped.push(format!("{archive_name}!{clean_name} (read error: {err})"));
            continue;
        }
        if buf.len() as u64 > config.max_file_bytes {
            skipped.push(format!(
                "{archive_name}!{clean_name} (uncompressed size exceeds max_file_bytes)"
            ));
            continue;
        }
        total_extracted = total_extracted.saturating_add(buf.len() as u64);
        if total_extracted > MAX_ZIP_TOTAL_BYTES {
            skipped.push(format!(
                "{archive_name}!{clean_name} (archive cumulative size limit reached)"
            ));
            break;
        }

        if nested_zip {
            if depth < MAX_ZIP_DEPTH {
                let nested_name = format!("{archive_name}!{clean_name}");
                let nested_prefix = if prefix.is_empty() {
                    format!("{clean_name}!")
                } else {
                    format!("{prefix}{clean_name}!")
                };
                collect_zip_bytes(
                    &nested_name,
                    &buf,
                    &nested_prefix,
                    config,
                    out,
                    skipped,
                    cancel,
                    depth + 1,
                )?;
            } else {
                skipped.push(format!(
                    "{archive_name}!{clean_name} (max nested zip depth exceeded)"
                ));
            }
            continue;
        }

        if is_office_doc_path(entry_path) {
            let extracted = match lc_docs::extract_document_bytes(&clean_name, &buf) {
                Ok(doc) => doc,
                Err(err) => {
                    skipped.push(format!(
                        "{archive_name}!{clean_name} (office/PDF extract error: {err})"
                    ));
                    continue;
                }
            };
            let content = extracted.plain_text_for_plagiarism();
            if content.trim().is_empty() {
                skipped.push(format!(
                    "{archive_name}!{clean_name} (no extractable document text)"
                ));
                continue;
            }
            let digest = EvidenceDigest {
                sha256: extracted.sha256,
                blake3: extracted.blake3,
                byte_len: extracted.file_size,
                line_count: count_lines_bytes(content.as_bytes()),
            };
            let id = if prefix.is_empty() {
                format!("{archive_name}!{clean_name}")
            } else {
                format!("{prefix}{clean_name}")
            };
            out.push(RawCollectedFile {
                id,
                origin: format!("zip://{archive_name}!{clean_name}"),
                language: SourceLanguage::PlainText,
                content,
                digest,
            });
            continue;
        }

        if looks_binary(&buf) {
            skipped.push(format!("{archive_name}!{clean_name} (binary skipped)"));
            continue;
        }

        let digest = compute_digest_bytes(&buf);
        let content = decode_text_bytes(&buf);
        let language = SourceLanguage::from_path(&clean_name);
        let id = if prefix.is_empty() {
            format!("{archive_name}!{clean_name}")
        } else {
            format!("{prefix}{clean_name}")
        };

        out.push(RawCollectedFile {
            id,
            origin: format!("zip://{archive_name}!{clean_name}"),
            language,
            content,
            digest,
        });
    }

    Ok(())
}

fn sanitize_archive_entry_path(raw: &str) -> Option<String> {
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

fn is_zip_path(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("zip"))
}

fn is_office_doc_extension(ext: &str) -> bool {
    matches!(
        ext.trim().trim_start_matches('.').to_ascii_lowercase().as_str(),
        "docx" | "docm" | "pptx" | "pptm" | "pdf"
    )
}

fn is_office_doc_path(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(is_office_doc_extension)
}

fn matches_extension_filter(path: &Path, config: &SimilarityConfig) -> bool {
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

fn looks_binary(bytes: &[u8]) -> bool {
    // Allow UTF-16 BOM files (decoded via `lc_diff::encoding::decode_bytes`), reject raw NUL binaries.
    if bytes.starts_with(&[0xFF, 0xFE]) || bytes.starts_with(&[0xFE, 0xFF]) {
        return false;
    }
    let inspect = &bytes[..bytes.len().min(8192)];
    inspect.contains(&0u8)
}

fn decode_text_bytes(bytes: &[u8]) -> String {
    match std::str::from_utf8(bytes) {
        Ok(s) => s.to_string(),
        Err(_) => decode_bytes(bytes, None).text,
    }
}

fn check_cancelled(cancel: Option<&AtomicBool>) -> PlagiarismResult<()> {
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
        fingerprint_count: doc.winnow.fingerprints.len(),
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
    let short = hex.as_str().get(..12).unwrap_or(hex.as_str()).to_ascii_uppercase();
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
