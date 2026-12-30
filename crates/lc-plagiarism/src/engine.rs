//! Core forensic plagiarism configuration, multi-signal scoring model, and pairwise analyzer.

use serde::{Deserialize, Serialize};
use tree_sitter::Parser;

use crate::ast_sim::{AstProfile, build_ast_profile_with_parser, compare_ast_profiles};
use crate::hash::{EvidenceDigest, compute_digest_str};
use crate::passages::{
    LineSignatureProfile, MatchKind, MatchedPassage, build_line_signature_profile,
    compare_line_profiles, extract_matched_passage_spans, extract_span_excerpt,
    materialize_passages,
};
use crate::tokenizer::{SourceLanguage, SourceToken, TokenizerOptions, tokenize};
use crate::winnow::{WinnowProfile, compare_winnow_profiles, winnow_tokens};

/// Configuration controlling tokenization, Winnowing fingerprinting, AST analysis, and batch filtering.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct SimilarityConfig {
    /// Minimum composite similarity score (`0.0..=1.0`) required to include a pair in batch reports.
    pub threshold: f64,
    /// Canonicalize user identifiers -> `$ID`, strings -> `$STR`, numbers -> `$NUM`.
    pub canonicalize_identifiers: bool,
    /// Strip comments before tokenization and AST comparison.
    pub ignore_comments: bool,
    /// Ignore whitespace/formatting differences.
    pub ignore_whitespace: bool,
    /// Enable Tree-sitter AST structural similarity (with canonical structural token fallback).
    pub enable_ast: bool,
    /// Number of canonical tokens per k-gram for Rabin-Karp hashing (default `5`).
    pub kgram_size: usize,
    /// Winnowing sliding window size (default `4`).
    pub window_size: usize,
    /// Minimum matched tokens required to report a [`MatchedPassage`] or full similarity match.
    pub min_matched_tokens: usize,
    /// Respect `.gitignore` rules when walking directory corpora.
    pub respect_gitignore: bool,
    /// Optional whitelist of file extensions (e.g. `["rs", "py"]`); empty scans all recognized source files.
    pub include_extensions: Vec<String>,
    /// Maximum size in bytes for a single source file or archive entry (default 2 MiB).
    pub max_file_bytes: u64,
}

impl Default for SimilarityConfig {
    fn default() -> Self {
        Self {
            threshold: 0.40,
            canonicalize_identifiers: true,
            ignore_comments: true,
            ignore_whitespace: true,
            enable_ast: true,
            kgram_size: 5,
            window_size: 4,
            min_matched_tokens: 10,
            respect_gitignore: true,
            include_extensions: Vec::new(),
            max_file_bytes: 2 * 1024 * 1024,
        }
    }
}

impl SimilarityConfig {
    /// Convert relevant fields into [`TokenizerOptions`].
    pub const fn tokenizer_options(&self) -> TokenizerOptions {
        TokenizerOptions {
            canonicalize_identifiers: self.canonicalize_identifiers,
            ignore_comments: self.ignore_comments,
            ignore_whitespace: self.ignore_whitespace,
        }
    }

    /// Return a normalized copy with safe lower bounds on `kgram_size`, `window_size`, and `threshold`.
    pub fn sanitized(&self) -> Self {
        let mut cfg = self.clone();
        cfg.threshold = cfg.threshold.clamp(0.0, 1.0);
        cfg.kgram_size = cfg.kgram_size.max(1);
        cfg.window_size = cfg.window_size.max(1);
        cfg.min_matched_tokens = cfg.min_matched_tokens.max(1);
        cfg
    }
}

/// Forensic plagiarism risk classification derived from the composite similarity score.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlagiarismRisk {
    /// Composite score `< 0.40`.
    Low,
    /// Composite score in `0.40..0.60`.
    Moderate,
    /// Composite score in `0.60..0.80`.
    High,
    /// Composite score `>= 0.80`.
    Critical,
}

impl PlagiarismRisk {
    /// Classify a normalized similarity score (`0.0..=1.0`) into a [`PlagiarismRisk`] tier.
    pub fn from_score(score: f64) -> Self {
        if score >= 0.80 {
            Self::Critical
        } else if score >= 0.60 {
            Self::High
        } else if score >= 0.40 {
            Self::Moderate
        } else {
            Self::Low
        }
    }

    pub const fn label_en(self) -> &'static str {
        match self {
            Self::Critical => "Critical",
            Self::High => "High",
            Self::Moderate => "Moderate",
            Self::Low => "Low",
        }
    }

    pub const fn label_zh(self) -> &'static str {
        match self {
            Self::Critical => "极高风险",
            Self::High => "高风险",
            Self::Moderate => "中等风险",
            Self::Low => "低风险",
        }
    }
}

/// Multi-signal similarity metrics computed for every evaluated source pair.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SimilarityBreakdown {
    /// Weighted forensic composite similarity score in `0.0..=1.0`.
    pub overall: f64,
    /// Symmetric MOSS Winnowing Jaccard similarity in `0.0..=1.0`.
    pub token_winnow: f64,
    /// Tree-sitter AST (or canonical structural skeleton) similarity in `0.0..=1.0`.
    pub ast_structural: f64,
    /// Normalized non-trivial code line similarity in `0.0..=1.0`.
    pub line_similarity: f64,
    /// Asymmetric containment of left inside right (`0.0..=1.0`).
    pub containment_left_in_right: f64,
    /// Asymmetric containment of right inside left (`0.0..=1.0`).
    pub containment_right_in_left: f64,
    /// Count of matched tokens across extracted passages.
    pub matched_tokens: usize,
    /// Count of unique left-side lines covered by matched passages.
    pub matched_lines: usize,
}

/// Weighting strategy for composite forensic scoring.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScoringMode {
    /// Symmetric file-to-file comparison (with bounded containment boost when a substantial file is embedded whole).
    Pairwise,
    /// Asymmetric snippet-in-corpus search weighting `containment_left_in_right` strongly.
    SnippetContainment,
}

/// Complete pairwise plagiarism comparison finding included in reports and direct comparisons.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PairSimilarityMatch {
    pub left_id: String,
    pub right_id: String,
    pub left_origin: String,
    pub right_origin: String,
    pub left_language: SourceLanguage,
    pub right_language: SourceLanguage,
    pub left_digest: EvidenceDigest,
    pub right_digest: EvidenceDigest,
    pub breakdown: SimilarityBreakdown,
    pub risk: PlagiarismRisk,
    pub used_tree_sitter_ast: bool,
    pub passages: Vec<MatchedPassage>,
}

/// Pre-tokenized, pre-fingerprinted document representation used across batch workflows so each
/// file is hashed, tokenized, winnowed, and Tree-sitter parsed only once.
#[derive(Debug, Clone)]
pub struct PreparedDocument {
    pub id: String,
    pub origin: String,
    pub language: SourceLanguage,
    pub content: String,
    pub digest: EvidenceDigest,
    pub tokens: Vec<SourceToken>,
    pub winnow: WinnowProfile,
    pub ast: Option<AstProfile>,
    pub line_profile: LineSignatureProfile,
}

impl PreparedDocument {
    /// Prepare a document from source text, computing digests, tokens, Winnowing fingerprints,
    /// optional Tree-sitter AST profile, and line signature profile.
    pub fn from_text(
        id: impl Into<String>,
        origin: impl Into<String>,
        content: String,
        language: SourceLanguage,
        config: &SimilarityConfig,
    ) -> Self {
        let mut parser = Parser::new();
        Self::from_text_with_parser(id, origin, content, language, config, &mut parser)
    }

    /// Prepare a document reusing a thread-local [`tree_sitter::Parser`] for parallel batch execution.
    pub fn from_text_with_parser(
        id: impl Into<String>,
        origin: impl Into<String>,
        content: String,
        language: SourceLanguage,
        config: &SimilarityConfig,
        parser: &mut Parser,
    ) -> Self {
        let cfg = config.sanitized();
        let digest = compute_digest_str(&content);
        Self::from_text_with_digest(id, origin, content, digest, language, &cfg, parser)
    }

    /// Prepare a document with a precomputed [`EvidenceDigest`] (preserving exact on-disk raw byte hashes).
    pub fn from_text_with_digest(
        id: impl Into<String>,
        origin: impl Into<String>,
        content: String,
        digest: EvidenceDigest,
        language: SourceLanguage,
        config: &SimilarityConfig,
        parser: &mut Parser,
    ) -> Self {
        let cfg = config.sanitized();
        let tokens = tokenize(&content, language, cfg.tokenizer_options());
        let winnow = winnow_tokens(&tokens, cfg.kgram_size, cfg.window_size);
        let ast = if cfg.enable_ast {
            Some(build_ast_profile_with_parser(
                parser,
                &content,
                &tokens,
                language,
                cfg.ignore_comments,
                cfg.kgram_size,
            ))
        } else {
            None
        };
        let line_profile = build_line_signature_profile(&tokens);

        Self {
            id: id.into(),
            origin: origin.into(),
            language,
            content,
            digest,
            tokens,
            winnow,
            ast,
            line_profile,
        }
    }

    /// Release redundant batch-unused buffers (`winnow.fingerprints` is superseded by
    /// `winnow.sorted_hash_positions` during batch scans) to trim `PreparedDocument` RAM.
    pub(crate) fn compact_for_batch(&mut self) {
        if !self.winnow.sorted_hash_positions.is_empty() {
            self.winnow.fingerprints = Vec::new();
        }
    }
}

/// Compare two [`PreparedDocument`]s under `mode` and `config`, producing full breakdown, risk, and passages.
pub fn compare_prepared(
    left: &PreparedDocument,
    right: &PreparedDocument,
    config: &SimilarityConfig,
    mode: ScoringMode,
) -> PairSimilarityMatch {
    compare_prepared_with_threshold(left, right, config, mode, None)
        .expect("unfiltered compare_prepared always returns a result")
}

/// Internal batch comparison path with an optional `min_threshold` early-exit that skips expensive
/// seed-and-extend passage extraction on pairs that provably fall below `min_threshold`, and defers
/// excerpt string building strictly until after `overall >= min_threshold`.
pub(crate) fn compare_prepared_with_threshold(
    left: &PreparedDocument,
    right: &PreparedDocument,
    config: &SimilarityConfig,
    mode: ScoringMode,
    min_threshold: Option<f64>,
) -> Option<PairSimilarityMatch> {
    let cfg = config.sanitized();

    // Exact byte-for-byte identity on non-empty code guarantees 1.00 score without O(N) seed-and-extend.
    let exact_identical = !left.tokens.is_empty()
        && left.digest.blake3 == right.digest.blake3
        && left.digest.byte_len == right.digest.byte_len;

    if exact_identical {
        if let Some(th) = min_threshold
            && 1.0 < th
        {
            return None;
        }
        let used_tree_sitter_ast = match (&left.ast, &right.ast) {
            (Some(l), Some(r)) => {
                l.used_tree_sitter && r.used_tree_sitter && l.ast_language == r.ast_language
            }
            _ => false,
        };
        let l_first = left.tokens.first();
        let l_last = left.tokens.last();
        let r_first = right.tokens.first();
        let r_last = right.tokens.last();

        let l_start = l_first.map_or(1, |t| t.line as usize);
        let l_end = l_last
            .map_or(left.digest.line_count.max(1), |t| t.end_line as usize)
            .max(l_start);
        let r_start = r_first.map_or(1, |t| t.line as usize);
        let r_end = r_last
            .map_or(right.digest.line_count.max(1), |t| t.end_line as usize)
            .max(r_start);
        let l_bstart = l_first.map_or(0, |t| t.byte_start as usize);
        let l_bend = l_last.map_or(left.content.len(), |t| t.byte_end as usize);
        let r_bstart = r_first.map_or(0, |t| t.byte_start as usize);
        let r_bend = r_last.map_or(right.content.len(), |t| t.byte_end as usize);

        let passage = MatchedPassage {
            left_start_line: l_start,
            left_end_line: l_end,
            right_start_line: r_start,
            right_end_line: r_end,
            matched_tokens: left.tokens.len(),
            similarity: 1.0,
            match_kind: MatchKind::Exact,
            left_excerpt: extract_span_excerpt(&left.content, l_start, l_end, l_bstart, l_bend),
            right_excerpt: extract_span_excerpt(&right.content, r_start, r_end, r_bstart, r_bend),
        };
        let breakdown = SimilarityBreakdown {
            overall: 1.0,
            token_winnow: 1.0,
            ast_structural: if cfg.enable_ast { 1.0 } else { 0.0 },
            line_similarity: 1.0,
            containment_left_in_right: 1.0,
            containment_right_in_left: 1.0,
            matched_tokens: left.tokens.len(),
            matched_lines: left.digest.line_count,
        };
        return Some(PairSimilarityMatch {
            left_id: left.id.clone(),
            right_id: right.id.clone(),
            left_origin: left.origin.clone(),
            right_origin: right.origin.clone(),
            left_language: left.language,
            right_language: right.language,
            left_digest: left.digest.clone(),
            right_digest: right.digest.clone(),
            breakdown,
            risk: PlagiarismRisk::Critical,
            used_tree_sitter_ast,
            passages: vec![passage],
        });
    }

    let winnow_sim = compare_winnow_profiles(&left.winnow, &right.winnow);
    let line_sim = compare_line_profiles(&left.line_profile, &right.line_profile);
    let ast_sim = match (&left.ast, &right.ast) {
        (Some(l_ast), Some(r_ast)) => Some(compare_ast_profiles(l_ast, r_ast)),
        _ => None,
    };

    let ast_jaccard = ast_sim.map_or(0.0, |a| a.jaccard);
    let ast_l_in_r = ast_sim.map_or(0.0, |a| a.containment_left_in_right);
    let ast_r_in_l = ast_sim.map_or(0.0, |a| a.containment_right_in_left);
    let used_tree_sitter_ast = ast_sim.is_some_and(|a| a.used_tree_sitter);

    // Sound fast pre-filter in batch mode before running seed-and-extend passage extraction.
    if let Some(threshold) = min_threshold {
        if (left.tokens.is_empty() || right.tokens.is_empty()) && threshold > 0.0 {
            return None;
        }
        match mode {
            ScoringMode::Pairwise => {
                let symmetric = if cfg.enable_ast && ast_sim.is_some() {
                    0.50 * winnow_sim.jaccard + 0.35 * ast_jaccard + 0.15 * line_sim.jaccard
                } else {
                    0.75 * winnow_sim.jaccard + 0.25 * line_sim.jaccard
                };
                if symmetric < threshold {
                    let max_ast_cont = ast_l_in_r.max(ast_r_in_l);
                    let max_line_cont = line_sim
                        .containment_left_in_right
                        .max(line_sim.containment_right_in_left);
                    let max_winnow_cont = winnow_sim
                        .containment_left_in_right
                        .max(winnow_sim.containment_right_in_left);
                    let min_toks = left.tokens.len().min(right.tokens.len());
                    let min_substantial = cfg.min_matched_tokens.max(15);

                    // Containment boost requires `matched_tokens >= min_substantial` and `max_tok_cont >= 0.70`.
                    let boost_possible = min_toks >= min_substantial
                        && (!cfg.enable_ast || max_ast_cont >= 0.55)
                        && {
                            // Bound token containment tightly from Winnowing containment (+ boundary slack).
                            let tok_cont_upper = if min_toks < 32 {
                                if winnow_sim.shared_hashes > 0 || line_sim.shared_lines > 0 {
                                    1.0
                                } else {
                                    0.0
                                }
                            } else {
                                (max_winnow_cont + 0.30).min(1.0)
                            };
                            if tok_cont_upper < 0.70 {
                                false
                            } else {
                                let upper = if cfg.enable_ast && ast_sim.is_some() {
                                    0.55 * tok_cont_upper
                                        + 0.30 * max_ast_cont
                                        + 0.15 * max_line_cont
                                } else {
                                    0.80 * tok_cont_upper + 0.20 * max_line_cont
                                };
                                upper >= threshold
                            }
                        };
                    if !boost_possible {
                        return None;
                    }
                }
            }
            ScoringMode::SnippetContainment => {
                let tok_cont_upper = if left.tokens.len() < 48 {
                    1.0
                } else {
                    (winnow_sim.containment_left_in_right + 0.35).min(1.0)
                };
                let upper = if cfg.enable_ast && ast_sim.is_some() {
                    0.55 * tok_cont_upper
                        + 0.30 * ast_l_in_r
                        + 0.15 * line_sim.containment_left_in_right
                } else {
                    0.80 * tok_cont_upper + 0.20 * line_sim.containment_left_in_right
                };
                if upper < threshold {
                    return None;
                }
            }
        }
    }

    // Extract deduplicated, Top-20-capped spans WITHOUT allocating string excerpts yet.
    let extraction = extract_matched_passage_spans(
        &left.content,
        &right.content,
        &left.tokens,
        &right.tokens,
        &left.winnow,
        &right.winnow,
        left.ast.as_ref(),
        right.ast.as_ref(),
        cfg.kgram_size,
        cfg.min_matched_tokens,
    );

    // Combine Winnowing fingerprint containment with seed-and-extend exact token coverage
    // (only when at least one matched passage exists, eliminating boundary-window dilution on snippets).
    let has_valid_passages = !extraction.spans.is_empty();
    let containment_left_in_right = if has_valid_passages {
        winnow_sim
            .containment_left_in_right
            .max(extraction.token_coverage_left)
            .clamp(0.0, 1.0)
    } else {
        winnow_sim.containment_left_in_right.clamp(0.0, 1.0)
    };
    let containment_right_in_left = if has_valid_passages {
        winnow_sim
            .containment_right_in_left
            .max(extraction.token_coverage_right)
            .clamp(0.0, 1.0)
    } else {
        winnow_sim.containment_right_in_left.clamp(0.0, 1.0)
    };

    let mut overall = if left.tokens.is_empty() || right.tokens.is_empty() {
        0.0
    } else {
        match mode {
            ScoringMode::SnippetContainment => {
                let raw_score = if cfg.enable_ast && ast_sim.is_some() {
                    0.55 * containment_left_in_right
                        + 0.30 * ast_l_in_r
                        + 0.15 * line_sim.containment_left_in_right
                } else {
                    0.80 * containment_left_in_right + 0.20 * line_sim.containment_left_in_right
                };
                // Dampen accidental tiny hits when a substantial snippet shares fewer than `min_matched_tokens`.
                if left.tokens.len() >= cfg.min_matched_tokens
                    && extraction.matched_tokens < cfg.min_matched_tokens
                {
                    let factor =
                        extraction.matched_tokens as f64 / cfg.min_matched_tokens as f64;
                    raw_score * factor
                } else {
                    raw_score
                }
            }
            ScoringMode::Pairwise => {
                let symmetric = if cfg.enable_ast && ast_sim.is_some() {
                    0.50 * winnow_sim.jaccard + 0.35 * ast_jaccard + 0.15 * line_sim.jaccard
                } else {
                    0.75 * winnow_sim.jaccard + 0.25 * line_sim.jaccard
                };

                // Detect whole-file or large-module embedding inside a much bigger file during batch scans.
                let max_tok_cont = containment_left_in_right.max(containment_right_in_left);
                let max_ast_cont = ast_l_in_r.max(ast_r_in_l);
                let max_line_cont = line_sim
                    .containment_left_in_right
                    .max(line_sim.containment_right_in_left);
                let min_substantial = cfg.min_matched_tokens.max(15);

                let containment_boost = if extraction.matched_tokens >= min_substantial
                    && max_tok_cont >= 0.70
                    && (!cfg.enable_ast || max_ast_cont >= 0.55)
                {
                    if cfg.enable_ast && ast_sim.is_some() {
                        0.55 * max_tok_cont + 0.30 * max_ast_cont + 0.15 * max_line_cont
                    } else {
                        0.80 * max_tok_cont + 0.20 * max_line_cont
                    }
                } else {
                    0.0
                };

                symmetric.max(containment_boost)
            }
        }
    };

    overall = overall.clamp(0.0, 1.0);
    // Reject BEFORE building any passage excerpt strings!
    if let Some(th) = min_threshold
        && overall < th
    {
        return None;
    }

    // Materialize bounded excerpts strictly for pairs surviving the threshold check.
    let passages = materialize_passages(&left.content, &right.content, extraction.spans);

    // Report ast_structural using the mode-appropriate view so snippet containment reports reflect AST containment cleanly.
    let reported_ast = match mode {
        ScoringMode::SnippetContainment => ast_l_in_r.clamp(0.0, 1.0),
        ScoringMode::Pairwise => ast_jaccard.clamp(0.0, 1.0),
    };
    let reported_line = match mode {
        ScoringMode::SnippetContainment => line_sim.containment_left_in_right.clamp(0.0, 1.0),
        ScoringMode::Pairwise => line_sim.jaccard.clamp(0.0, 1.0),
    };

    let breakdown = SimilarityBreakdown {
        overall,
        token_winnow: winnow_sim.jaccard.clamp(0.0, 1.0),
        ast_structural: reported_ast,
        line_similarity: reported_line,
        containment_left_in_right,
        containment_right_in_left,
        matched_tokens: extraction.matched_tokens,
        matched_lines: extraction.matched_lines,
    };

    let risk = PlagiarismRisk::from_score(breakdown.overall);

    Some(PairSimilarityMatch {
        left_id: left.id.clone(),
        right_id: right.id.clone(),
        left_origin: left.origin.clone(),
        right_origin: right.origin.clone(),
        left_language: left.language,
        right_language: right.language,
        left_digest: left.digest.clone(),
        right_digest: right.digest.clone(),
        breakdown,
        risk,
        used_tree_sitter_ast,
        passages,
    })
}

/// Convenience helper: directly compare two in-memory source code strings symmetrically.
pub fn compare_code_pair(
    left_name: &str,
    left_code: &str,
    left_lang_hint: Option<&str>,
    right_name: &str,
    right_code: &str,
    right_lang_hint: Option<&str>,
    config: &SimilarityConfig,
) -> PairSimilarityMatch {
    let l_lang = resolve_language(left_lang_hint, left_name);
    let r_lang = resolve_language(right_lang_hint, right_name);
    let left_doc =
        PreparedDocument::from_text(left_name, left_name, left_code.to_string(), l_lang, config);
    let right_doc =
        PreparedDocument::from_text(right_name, right_name, right_code.to_string(), r_lang, config);
    compare_prepared(&left_doc, &right_doc, config, ScoringMode::Pairwise)
}

/// Convenience helper: directly score an in-memory query snippet against a target code document
/// using asymmetric [`ScoringMode::SnippetContainment`].
pub fn compare_snippet_to_code(
    snippet_name: &str,
    snippet_code: &str,
    snippet_lang_hint: Option<&str>,
    target_name: &str,
    target_code: &str,
    target_lang_hint: Option<&str>,
    config: &SimilarityConfig,
) -> PairSimilarityMatch {
    let r_lang = resolve_language(target_lang_hint, target_name);
    let mut l_lang = resolve_language(snippet_lang_hint, snippet_name);
    if l_lang == SourceLanguage::PlainText && r_lang != SourceLanguage::PlainText {
        l_lang = r_lang;
    }
    let left_doc = PreparedDocument::from_text(
        snippet_name,
        snippet_name,
        snippet_code.to_string(),
        l_lang,
        config,
    );
    let right_doc = PreparedDocument::from_text(
        target_name,
        target_name,
        target_code.to_string(),
        r_lang,
        config,
    );
    compare_prepared(
        &left_doc,
        &right_doc,
        config,
        ScoringMode::SnippetContainment,
    )
}

pub(crate) fn resolve_language(hint: Option<&str>, name_or_path: &str) -> SourceLanguage {
    if let Some(h) = hint {
        let parsed = SourceLanguage::from_hint(h);
        if parsed != SourceLanguage::PlainText {
            return parsed;
        }
    }
    SourceLanguage::from_path(name_or_path)
}
