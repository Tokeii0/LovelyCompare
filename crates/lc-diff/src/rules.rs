use std::borrow::Cow;
use std::ops::Range;

use lc_core::{ComparisonRules, EolPolicy, FileFormatRule, GrammarElementKind, GrammarRule};
use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};

use crate::encoding::LineSlice;
use crate::error::{DiffError, Result};

/// Classification of a difference according to active comparison and grammar rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum DiffImportance {
    #[default]
    Equal,
    Important,
    Unimportant,
}

/// A matched lexical/grammar span inside a document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrammarSpan {
    pub rule_name: String,
    pub kind: GrammarElementKind,
    pub byte_range: Range<usize>,
    pub important: bool,
}

#[derive(Debug, Clone)]
enum CompiledPattern {
    Single(Regex),
    Delimited {
        start: Regex,
        end: Regex,
        end_is_newline: bool,
        multiline: bool,
    },
}

#[derive(Debug, Clone)]
struct CompiledGrammarRule {
    name: String,
    kind: GrammarElementKind,
    important: bool,
    pattern: CompiledPattern,
}

impl CompiledGrammarRule {
    fn compile(rule: &GrammarRule) -> Result<Self> {
        let compiled = match &rule.end_pattern {
            None => {
                let re = RegexBuilder::new(&rule.pattern)
                    .case_insensitive(!rule.case_sensitive)
                    .dot_matches_new_line(rule.multiline)
                    .multi_line(true)
                    .build()
                    .map_err(|source| DiffError::InvalidRegex {
                        pattern: rule.pattern.clone(),
                        source,
                    })?;
                CompiledPattern::Single(re)
            }
            Some(end_pat) => {
                let start = compile_delimiter(&rule.pattern, rule.case_sensitive)?;
                let end = compile_delimiter(end_pat, rule.case_sensitive)?;
                let end_is_newline = end_pat == "\n" || end_pat == "\\n" || end_pat == "$";
                CompiledPattern::Delimited {
                    start,
                    end,
                    end_is_newline,
                    multiline: rule.multiline,
                }
            }
        };

        Ok(Self {
            name: rule.name.clone(),
            kind: rule.kind.clone(),
            important: rule.important,
            pattern: compiled,
        })
    }
}

fn compile_delimiter(pat: &str, case_sensitive: bool) -> Result<Regex> {
    // Delimited grammar rules (e.g. "//", "/*", "*/", "#", "<!--", "-->") match literal delimiters.
    let literal = if pat == "\\n" { "\n" } else { pat };
    RegexBuilder::new(&regex::escape(literal))
        .case_insensitive(!case_sensitive)
        .build()
        .map_err(|source| DiffError::InvalidRegex {
            pattern: pat.to_string(),
            source,
        })
}

/// Engine applying [`ComparisonRules`] and [`GrammarRule`]s to normalize lines
/// and classify differences into [`DiffImportance::Important`] vs [`DiffImportance::Unimportant`].
#[derive(Debug, Clone)]
pub struct RuleEngine {
    rules: ComparisonRules,
    grammars: Vec<CompiledGrammarRule>,
}

impl RuleEngine {
    pub fn new(rules: ComparisonRules, grammar_rules: Vec<GrammarRule>) -> Result<Self> {
        let effective_rules = if grammar_rules.is_empty() && rules.ignore_comments {
            default_comment_grammars()
        } else {
            grammar_rules
        };

        let mut grammars = Vec::with_capacity(effective_rules.len());
        for rule in &effective_rules {
            grammars.push(CompiledGrammarRule::compile(rule)?);
        }

        Ok(Self { rules, grammars })
    }

    pub fn with_format_rule(
        rules: ComparisonRules,
        format_rule: Option<&FileFormatRule>,
    ) -> Result<Self> {
        let grammar_rules = format_rule
            .map(|r| r.grammars.clone())
            .unwrap_or_default();
        Self::new(rules, grammar_rules)
    }

    pub fn rules(&self) -> &ComparisonRules {
        &self.rules
    }

    pub fn ignores_eol(&self) -> bool {
        self.rules.ignore_eol
            || matches!(
                self.rules.eol_policy,
                EolPolicy::Ignore | EolPolicy::NormalizeLf | EolPolicy::NormalizeCrlf
            )
    }

    /// Scan `text` for all non-overlapping grammar spans (comments, regex rules, etc.).
    ///
    /// Delimited comment rules respect standard quoted string literals so URLs like
    /// `"https://example.com"` are not falsely truncated as line comments.
    pub fn find_grammar_spans(&self, text: &str) -> Vec<GrammarSpan> {
        if self.grammars.is_empty() || text.is_empty() {
            return Vec::new();
        }

        let string_ranges = find_quoted_string_ranges(text);
        let mut raw_spans = Vec::new();

        for rule in &self.grammars {
            let effective_important = if self.rules.ignore_comments
                && rule.kind == GrammarElementKind::Comment
            {
                false
            } else {
                rule.important
            };

            match &rule.pattern {
                CompiledPattern::Single(re) => {
                    for m in re.find_iter(text) {
                        if rule.kind == GrammarElementKind::Comment
                            && is_inside_any(m.start(), &string_ranges)
                        {
                            continue;
                        }
                        raw_spans.push(GrammarSpan {
                            rule_name: rule.name.clone(),
                            kind: rule.kind.clone(),
                            byte_range: m.start()..m.end(),
                            important: effective_important,
                        });
                    }
                }
                CompiledPattern::Delimited {
                    start,
                    end,
                    end_is_newline,
                    multiline,
                } => {
                    let mut cursor = 0usize;
                    while cursor < text.len() {
                        let Some(sm) = start.find_at(text, cursor) else {
                            break;
                        };
                        if rule.kind == GrammarElementKind::Comment
                            && is_inside_any(sm.start(), &string_ranges)
                        {
                            cursor = sm.end().max(cursor + 1);
                            continue;
                        }

                        let search_from = sm.end();
                        let span_end = if *end_is_newline && !*multiline {
                            match text[search_from..].find('\n') {
                                Some(rel) => {
                                    let nl = search_from + rel;
                                    if nl > search_from && text.as_bytes()[nl - 1] == b'\r' {
                                        nl - 1
                                    } else {
                                        nl
                                    }
                                }
                                None => text.len(),
                            }
                        } else if let Some(em) = end.find_at(text, search_from) {
                            if !*multiline
                                && text[search_from..em.start()].contains('\n')
                            {
                                cursor = sm.end().max(cursor + 1);
                                continue;
                            }
                            em.end()
                        } else {
                            text.len()
                        };

                        raw_spans.push(GrammarSpan {
                            rule_name: rule.name.clone(),
                            kind: rule.kind.clone(),
                            byte_range: sm.start()..span_end,
                            important: effective_important,
                        });
                        cursor = span_end.max(sm.end()).max(cursor + 1);
                    }
                }
            }
        }

        // Resolve overlaps deterministically: earliest start wins, then longest match.
        raw_spans.sort_by(|a, b| {
            a.byte_range
                .start
                .cmp(&b.byte_range.start)
                .then_with(|| b.byte_range.end.cmp(&a.byte_range.end))
        });

        let mut merged: Vec<GrammarSpan> = Vec::with_capacity(raw_spans.len());
        let mut last_end = 0usize;
        for span in raw_spans {
            if span.byte_range.start >= last_end {
                last_end = span.byte_range.end;
                merged.push(span);
            }
        }
        merged
    }

    /// Compute normalized comparison keys for every line in `text`.
    ///
    /// Uses zero-copy borrowed slices on the default fast path to minimize allocations on large files.
    /// Returns `(normalized_keys, line_is_blank)` aligned 1-to-1 with `lines`.
    pub fn normalize_document_lines<'a>(
        &self,
        text: &'a str,
        lines: &[LineSlice<'a>],
    ) -> (Vec<Cow<'a, str>>, Vec<bool>) {
        let needs_blank_tracking = self.rules.ignore_blank_lines;
        let fast_borrowed = self.grammars.is_empty()
            && !self.rules.ignore_whitespace
            && !self.rules.ignore_leading_trailing_whitespace
            && !self.rules.ignore_case
            && self.ignores_eol();

        if fast_borrowed {
            let keys = lines.iter().map(|l| Cow::Borrowed(l.content)).collect();
            let blanks = if needs_blank_tracking {
                lines.iter().map(|l| l.content.trim().is_empty()).collect()
            } else {
                vec![false; lines.len()]
            };
            return (keys, blanks);
        }

        let unimportant_spans: Vec<Range<usize>> = self
            .find_grammar_spans(text)
            .into_iter()
            .filter(|s| !s.important)
            .map(|s| s.byte_range)
            .collect();

        let base_ptr = text.as_ptr() as usize;
        let mut keys = Vec::with_capacity(lines.len());
        let mut blanks = Vec::with_capacity(lines.len());
        let mut span_cursor = 0usize;

        for line in lines {
            let line_start = (line.content.as_ptr() as usize).saturating_sub(base_ptr);
            let line_end = line_start + line.content.len();

            while span_cursor < unimportant_spans.len()
                && unimportant_spans[span_cursor].end <= line_start
            {
                span_cursor += 1;
            }

            let masked: Cow<'a, str> = if span_cursor < unimportant_spans.len()
                && unimportant_spans[span_cursor].start < line_end
            {
                Cow::Owned(strip_ranges_on_line(
                    line.content,
                    line_start,
                    &unimportant_spans[span_cursor..],
                ))
            } else {
                Cow::Borrowed(line.content)
            };

            let is_blank = masked.trim().is_empty();
            let eol_suffix = if self.ignores_eol() { "" } else { line.eol };
            let key = self.normalize_line_cow(masked, eol_suffix);

            keys.push(key);
            blanks.push(is_blank);
        }

        (keys, blanks)
    }

    fn normalize_line_cow<'a>(&self, input: Cow<'a, str>, eol_suffix: &str) -> Cow<'a, str> {
        let needs_ws = self.rules.ignore_whitespace;
        let needs_trim = !needs_ws && self.rules.ignore_leading_trailing_whitespace;
        let needs_case = self.rules.ignore_case;

        if !needs_ws && !needs_trim && !needs_case && eol_suffix.is_empty() {
            return input;
        }
        if !needs_ws && needs_trim && !needs_case && eol_suffix.is_empty() {
            return match input {
                Cow::Borrowed(s) => Cow::Borrowed(s.trim()),
                Cow::Owned(s) => {
                    let trimmed = s.trim();
                    if trimmed.len() == s.len() {
                        Cow::Owned(s)
                    } else {
                        Cow::Owned(trimmed.to_string())
                    }
                }
            };
        }

        let src = if needs_trim { input.trim() } else { input.as_ref() };
        let mut out = String::with_capacity(src.len() + eol_suffix.len());
        if needs_ws {
            if needs_case {
                for ch in src.chars() {
                    if !ch.is_whitespace() {
                        if ch.is_ascii() {
                            out.push(ch.to_ascii_lowercase());
                        } else {
                            out.extend(ch.to_lowercase());
                        }
                    }
                }
            } else {
                for ch in src.chars() {
                    if !ch.is_whitespace() {
                        out.push(ch);
                    }
                }
            }
        } else if needs_case {
            if src.is_ascii() {
                for b in src.bytes() {
                    out.push(b.to_ascii_lowercase() as char);
                }
            } else {
                for ch in src.chars() {
                    out.extend(ch.to_lowercase());
                }
            }
        } else {
            out.push_str(src);
        }
        if !eol_suffix.is_empty() {
            out.push_str(eol_suffix);
        }
        Cow::Owned(out)
    }

    /// Normalize a single line string according to whitespace and case rules.
    pub fn normalize_line_str(&self, input: &str) -> String {
        self.normalize_line_cow(Cow::Borrowed(input), "").into_owned()
    }

    /// Classify a single aligned row pair into `Equal`, `Unimportant`, or `Important`.
    pub fn classify_pair(
        &self,
        left_raw: Option<LineSlice<'_>>,
        right_raw: Option<LineSlice<'_>>,
        left_key: Option<&str>,
        right_key: Option<&str>,
        left_blank: bool,
        right_blank: bool,
    ) -> DiffImportance {
        match (left_raw, right_raw) {
            (Some(l), Some(r)) => {
                let exact_same = if self.ignores_eol() {
                    l.content == r.content
                } else {
                    l.content == r.content && l.eol == r.eol
                };
                if exact_same {
                    return DiffImportance::Equal;
                }
                if left_key == right_key {
                    return DiffImportance::Unimportant;
                }
                if self.rules.ignore_blank_lines && left_blank && right_blank {
                    return DiffImportance::Unimportant;
                }
                DiffImportance::Important
            }
            (Some(_), None) => {
                if (self.rules.ignore_blank_lines && left_blank)
                    || (left_key.is_some_and(|k| k.trim().is_empty()) && !self.grammars.is_empty())
                {
                    DiffImportance::Unimportant
                } else {
                    DiffImportance::Important
                }
            }
            (None, Some(_)) => {
                if (self.rules.ignore_blank_lines && right_blank)
                    || (right_key.is_some_and(|k| k.trim().is_empty()) && !self.grammars.is_empty())
                {
                    DiffImportance::Unimportant
                } else {
                    DiffImportance::Important
                }
            }
            (None, None) => DiffImportance::Equal,
        }
    }
}

fn strip_ranges_on_line(
    line: &str,
    line_offset: usize,
    spans: &[Range<usize>],
) -> String {
    let line_end = line_offset + line.len();
    let mut out = String::with_capacity(line.len());
    let mut pos = line_offset;

    for span in spans {
        if span.start >= line_end {
            break;
        }
        if span.end <= pos {
            continue;
        }
        let cut_start = span.start.max(pos).min(line_end);
        let cut_end = span.end.min(line_end);
        if cut_start > pos {
            let rel_a = pos - line_offset;
            let rel_b = cut_start - line_offset;
            if line.is_char_boundary(rel_a) && line.is_char_boundary(rel_b) {
                out.push_str(&line[rel_a..rel_b]);
            }
        }
        pos = cut_end;
        if pos >= line_end {
            break;
        }
    }

    if pos < line_end {
        let rel = pos - line_offset;
        if line.is_char_boundary(rel) {
            out.push_str(&line[rel..]);
        }
    }
    out
}

fn default_comment_grammars() -> Vec<GrammarRule> {
    vec![
        GrammarRule {
            name: "Line Comment".into(),
            kind: GrammarElementKind::Comment,
            pattern: "//".into(),
            end_pattern: Some("\n".into()),
            important: false,
            case_sensitive: true,
            multiline: false,
        },
        GrammarRule {
            name: "Block Comment".into(),
            kind: GrammarElementKind::Comment,
            pattern: "/*".into(),
            end_pattern: Some("*/".into()),
            important: false,
            case_sensitive: true,
            multiline: true,
        },
        GrammarRule {
            name: "Hash Comment".into(),
            kind: GrammarElementKind::Comment,
            pattern: "#".into(),
            end_pattern: Some("\n".into()),
            important: false,
            case_sensitive: true,
            multiline: false,
        },
    ]
}

/// Find single-line double-quoted string ranges so comment tokens inside strings are skipped.
fn find_quoted_string_ranges(text: &str) -> Vec<Range<usize>> {
    let bytes = text.as_bytes();
    let mut ranges = Vec::new();
    let mut i = 0usize;

    while i < bytes.len() {
        if bytes[i] == b'"' {
            let start = i;
            i += 1;
            let mut closed = false;
            while i < bytes.len() {
                match bytes[i] {
                    b'\\' => i += 2,
                    b'"' => {
                        i += 1;
                        closed = true;
                        break;
                    }
                    b'\n' => break,
                    _ => i += 1,
                }
            }
            if closed {
                ranges.push(start..i);
            }
        } else {
            i += 1;
        }
    }
    ranges
}

fn is_inside_any(offset: usize, ranges: &[Range<usize>]) -> bool {
    ranges
        .binary_search_by(|r| {
            if offset < r.start {
                std::cmp::Ordering::Greater
            } else if offset >= r.end {
                std::cmp::Ordering::Less
            } else {
                std::cmp::Ordering::Equal
            }
        })
        .is_ok()
}
