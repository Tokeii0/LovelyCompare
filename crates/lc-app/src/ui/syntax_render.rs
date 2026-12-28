//! Shared GPUI Universal Syntax Highlighting renderer (`syntax_render`).
//!
//! Converts `lc_diff::SyntaxSpan` foreground tokens and inline word/character diff
//! background highlights into a single sorted, non-overlapping `StyledText` element
//! with guaranteed UTF-8 char-boundary safety. Shared by `TextDiffView`, `MergeView`,
//! `TableView`, `PlagiarismView`, and `ApkView`.

use std::ops::Range;
use std::sync::OnceLock;

use gpui_kit::*;
use lc_diff::{LanguageInfo, SyntaxRole, SyntaxSpan, supported_languages};

use crate::theme::SyntaxThemeColors;

/// Map a semantic [`SyntaxRole`] onto its GPUI `Hsla` foreground color in `syntax`.
///
/// [`SyntaxRole::Plain`] returns `None` so GPUI inherits the container's default text color.
#[inline]
pub fn role_to_hsla(role: SyntaxRole, syntax: &SyntaxThemeColors) -> Option<Hsla> {
    match role {
        SyntaxRole::Plain => None,
        SyntaxRole::Keyword => Some(syntax.keyword),
        SyntaxRole::ControlFlow => Some(syntax.control_flow),
        SyntaxRole::String => Some(syntax.string),
        SyntaxRole::Number => Some(syntax.number),
        SyntaxRole::Comment => Some(syntax.comment),
        SyntaxRole::Function => Some(syntax.function),
        SyntaxRole::TypeName => Some(syntax.type_name),
        SyntaxRole::Constant => Some(syntax.constant),
        SyntaxRole::Operator => Some(syntax.operator),
        SyntaxRole::Attribute => Some(syntax.attribute),
        SyntaxRole::Variable => Some(syntax.variable),
        SyntaxRole::Punctuation => Some(syntax.punctuation),
    }
}

/// Cached catalog of all supported languages (Auto + Plain + 90+ grammars) for UI pickers.
pub fn cached_supported_languages() -> &'static [LanguageInfo] {
    static CATALOG: OnceLock<Vec<LanguageInfo>> = OnceLock::new();
    CATALOG.get_or_init(supported_languages).as_slice()
}

/// Return the friendly display name for a language ID (e.g. `"rust"` -> `"Rust"`,
/// `"smali"` -> `"Smali (Dalvik)"`, `"auto"` -> `"Auto"`).
pub fn language_display_name(lang_id: &str) -> String {
    let needle = lang_id.trim().to_ascii_lowercase();
    if let Some(info) = cached_supported_languages()
        .iter()
        .find(|info| info.id.eq_ignore_ascii_case(&needle))
    {
        return info.display_name.clone();
    }
    if needle.is_empty() {
        "Plain Text".into()
    } else {
        needle
    }
}

/// Merge syntax foreground spans and inline word/character diff background spans into
/// sorted, strictly non-overlapping `(Range<usize>, HighlightStyle)` runs clamped to valid
/// UTF-8 character boundaries of `text`.
pub fn merge_highlight_runs(
    text: &str,
    syntax_spans: &[SyntaxSpan],
    word_highlights: &[(Range<usize>, Hsla)],
    default_fg: Hsla,
    syntax: &SyntaxThemeColors,
) -> Vec<(Range<usize>, HighlightStyle)> {
    let len = text.len();
    if len == 0 || (syntax_spans.is_empty() && word_highlights.is_empty()) {
        return Vec::new();
    }

    // Normalize and clamp both input layers onto valid UTF-8 boundaries.
    let mut norm_syntax: Vec<(Range<usize>, SyntaxRole, Hsla)> =
        Vec::with_capacity(syntax_spans.len());
    let mut points: Vec<usize> =
        Vec::with_capacity((syntax_spans.len() + word_highlights.len()) * 2);

    for span in syntax_spans {
        let Some(fg) = role_to_hsla(span.role, syntax) else {
            continue;
        };
        let s = floor_char_boundary(text, span.range.start.min(len));
        let e = floor_char_boundary(text, span.range.end.min(len));
        if s < e {
            points.push(s);
            points.push(e);
            norm_syntax.push((s..e, span.role, fg));
        }
    }

    let mut norm_words: Vec<(Range<usize>, Hsla)> = Vec::with_capacity(word_highlights.len());
    for (range, bg) in word_highlights {
        let s = floor_char_boundary(text, range.start.min(len));
        let e = floor_char_boundary(text, range.end.min(len));
        if s < e {
            points.push(s);
            points.push(e);
            norm_words.push((s..e, *bg));
        }
    }

    if points.len() < 2 {
        return Vec::new();
    }

    points.sort_unstable();
    points.dedup();
    norm_syntax.sort_unstable_by_key(|(r, _, _)| r.start);
    norm_words.sort_unstable_by_key(|(r, _)| r.start);

    let mut out: Vec<(Range<usize>, HighlightStyle)> = Vec::with_capacity(points.len());
    let mut syn_idx = 0usize;
    let mut word_idx = 0usize;

    for pair in points.windows(2) {
        let a = pair[0];
        let b = pair[1];
        if a >= b {
            continue;
        }

        while syn_idx < norm_syntax.len() && norm_syntax[syn_idx].0.end <= a {
            syn_idx += 1;
        }
        let active_syntax = norm_syntax
            .get(syn_idx)
            .filter(|(r, _, _)| r.start <= a && r.end >= b);

        while word_idx < norm_words.len() && norm_words[word_idx].0.end <= a {
            word_idx += 1;
        }
        let active_word_bg = norm_words
            .get(word_idx)
            .filter(|(r, _)| r.start <= a && r.end >= b)
            .map(|(_, bg)| *bg);

        let (fg_opt, italic) = match active_syntax {
            Some((_, role, fg)) => (Some(*fg), *role == SyntaxRole::Comment),
            None => (None, false),
        };

        if fg_opt.is_none() && active_word_bg.is_none() {
            continue;
        }

        let style = HighlightStyle {
            color: fg_opt.or(Some(default_fg)),
            font_style: if italic {
                Some(FontStyle::Italic)
            } else {
                None
            },
            background_color: active_word_bg,
            ..HighlightStyle::default()
        };

        if let Some(last) = out.last_mut() {
            if last.0.end == a && last.1 == style {
                last.0.end = b;
                continue;
            }
        }
        out.push((a..b, style));
    }

    out
}

/// Build a GPUI [`StyledText`] for a single line of source code combining syntax token
/// foreground colors with optional inline word/character diff highlight backgrounds.
pub fn build_styled_code_line(
    text: &str,
    syntax_spans: &[SyntaxSpan],
    word_highlights: &[(Range<usize>, Hsla)],
    default_fg: Hsla,
    syntax: &SyntaxThemeColors,
) -> StyledText {
    let owned: SharedString = text.to_string().into();
    let runs = merge_highlight_runs(text, syntax_spans, word_highlights, default_fg, syntax);
    if runs.is_empty() {
        StyledText::new(owned)
    } else {
        StyledText::new(owned).with_highlights(runs)
    }
}

#[inline]
fn floor_char_boundary(s: &str, max_bytes: usize) -> usize {
    let mut idx = max_bytes.min(s.len());
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    idx
}

#[cfg(test)]
mod tests {
    use lc_core::ThemeId;
    use lc_diff::{SyntaxRole, SyntaxSpan};

    use super::{language_display_name, merge_highlight_runs, role_to_hsla};
    use crate::theme::DiffThemeColors;

    #[test]
    fn role_to_hsla_maps_all_roles_and_plain_is_none() {
        for theme in ThemeId::ALL {
            let colors = DiffThemeColors::from_theme_id(theme);
            assert!(role_to_hsla(SyntaxRole::Plain, &colors.syntax).is_none());
            for role in [
                SyntaxRole::Keyword,
                SyntaxRole::ControlFlow,
                SyntaxRole::String,
                SyntaxRole::Number,
                SyntaxRole::Comment,
                SyntaxRole::Function,
                SyntaxRole::TypeName,
                SyntaxRole::Constant,
                SyntaxRole::Operator,
                SyntaxRole::Attribute,
                SyntaxRole::Variable,
                SyntaxRole::Punctuation,
            ] {
                assert!(role_to_hsla(role, &colors.syntax).is_some());
            }
        }
        assert_eq!(language_display_name("rust"), "Rust");
        assert_eq!(language_display_name("smali"), "Smali (Dalvik)");
    }

    #[test]
    fn merge_highlight_runs_splits_overlapping_syntax_and_word_diffs() {
        let c = DiffThemeColors::from_theme_id(ThemeId::PrecisionDark);
        let text = "pub fn verify_token(x: u32)";
        // Syntax: `pub` (0..3 Keyword), `verify_token` (7..19 Function)
        let syntax_spans = vec![
            SyntaxSpan {
                range: 0..3,
                role: SyntaxRole::Keyword,
            },
            SyntaxSpan {
                range: 7..19,
                role: SyntaxRole::Function,
            },
        ];
        // Word diff overlaps part of `verify_token` and extends into `(x:` (14..22)
        let word_highlights = vec![(14..22, c.add_word)];

        let runs = merge_highlight_runs(text, &syntax_spans, &word_highlights, c.text_primary, &c.syntax);
        assert_eq!(runs.len(), 4);

        // 0..3: Keyword fg, no bg
        assert_eq!(runs[0].0, 0..3);
        assert_eq!(runs[0].1.color, Some(c.syntax.keyword));
        assert_eq!(runs[0].1.background_color, None);

        // 7..14: Function fg, no bg
        assert_eq!(runs[1].0, 7..14);
        assert_eq!(runs[1].1.color, Some(c.syntax.function));
        assert_eq!(runs[1].1.background_color, None);

        // 14..19: Function fg + word diff bg merged cleanly!
        assert_eq!(runs[2].0, 14..19);
        assert_eq!(runs[2].1.color, Some(c.syntax.function));
        assert_eq!(runs[2].1.background_color, Some(c.add_word));

        // 19..22: default fg + word diff bg
        assert_eq!(runs[3].0, 19..22);
        assert_eq!(runs[3].1.color, Some(c.text_primary));
        assert_eq!(runs[3].1.background_color, Some(c.add_word));
    }

    #[test]
    fn merge_highlight_runs_handles_cjk_emoji_and_unaligned_offsets_safely() {
        let c = DiffThemeColors::from_theme_id(ThemeId::WarmPaper);
        let text = "// 中文注释 🚀 let x = \"你好\";";
        // Intentionally supply misaligned mid-UTF-8 byte offsets and an out-of-bounds end.
        let syntax_spans = vec![SyntaxSpan {
            range: 0..100,
            role: SyntaxRole::Comment,
        }];
        let word_highlights = vec![(4..13, c.del_word)];

        let runs = merge_highlight_runs(text, &syntax_spans, &word_highlights, c.text_primary, &c.syntax);
        assert!(!runs.is_empty());

        let mut prev_end = 0usize;
        for (range, style) in &runs {
            assert!(range.start < range.end);
            assert!(range.end <= text.len());
            assert!(range.start >= prev_end);
            assert!(text.is_char_boundary(range.start));
            assert!(text.is_char_boundary(range.end));
            assert_eq!(style.color, Some(c.syntax.comment));
            assert_eq!(style.font_style, Some(gpui_kit::FontStyle::Italic));
            prev_end = range.end;
        }
    }
}
