//! Bilingual (ZH/EN) prompt builders and resilient structured-JSON response parsers.

use lc_core::Locale;
use serde::Deserialize;

use crate::error::{AiError, AiResult};
use crate::types::{
    DiffSummaryRequest, DiffSummaryResponse, MergeAdviceRequest, MergeAdviceResponse,
    MergeStrategy, RiskCallout, RiskSeverity, TokenUsage,
};

/// Build the `(system_prompt, user_prompt)` pair for [`DiffSummaryRequest`] localized to `req.locale`.
pub(crate) fn build_diff_summary_prompts(req: &DiffSummaryRequest) -> (String, String) {
    let system = match req.locale {
        Locale::ZhCn => concat!(
            "你是 LovelyCompare 的资深代码评审与差异分析专家。",
            "请严格使用简体中文分析用户提供的差异片段，并仅输出合法的 JSON 对象（不要输出额外说明文字），结构如下：\n",
            "{\n",
            "  \"overview\": \"一段简洁清晰的总体变更摘要\",\n",
            "  \"semantic_highlights\": [\"核心语义变更要点 1\", \"核心语义变更要点 2\"],\n",
            "  \"risk_callouts\": [\n",
            "    {\"severity\": \"low|medium|high\", \"title\": \"风险或破坏性变更标题\", \"detail\": \"具体影响与排查建议\"}\n",
            "  ]\n",
            "}\n",
            "如果没有明显风险，请将 risk_callouts 设为 []。"
        )
        .to_string(),
        Locale::EnUs => concat!(
            "You are a senior code review and diff analysis specialist for LovelyCompare. ",
            "Respond strictly in English and output ONLY a valid JSON object (no surrounding prose) matching this schema:\n",
            "{\n",
            "  \"overview\": \"Concise high-level summary of the diff\",\n",
            "  \"semantic_highlights\": [\"Key semantic change 1\", \"Key semantic change 2\"],\n",
            "  \"risk_callouts\": [\n",
            "    {\"severity\": \"low|medium|high\", \"title\": \"Risk or breaking-change title\", \"detail\": \"Impact and verification guidance\"}\n",
            "  ]\n",
            "}\n",
            "If there are no notable risks or breaking changes, set risk_callouts to []."
        )
        .to_string(),
    };

    let mut user = String::new();
    match req.locale {
        Locale::ZhCn => {
            user.push_str("请分析以下选中差异片段：\n");
            if let Some(path) = req.file_path.as_deref().filter(|s| !s.trim().is_empty()) {
                user.push_str("文件: ");
                user.push_str(path.trim());
                user.push('\n');
            }
            if let Some(lang) = req.language.as_deref().filter(|s| !s.trim().is_empty()) {
                user.push_str("语言: ");
                user.push_str(lang.trim());
                user.push('\n');
            }
            if let Some(ctx) = req.extra_context.as_deref().filter(|s| !s.trim().is_empty()) {
                user.push_str("附加上下文:\n");
                user.push_str(ctx.trim());
                user.push('\n');
            }
            user.push_str("\n差异片段:\n```diff\n");
            user.push_str(&req.diff_snippet);
            if !req.diff_snippet.ends_with('\n') {
                user.push('\n');
            }
            user.push_str("```\n");
        }
        Locale::EnUs => {
            user.push_str("Please analyze the following selected diff snippet:\n");
            if let Some(path) = req.file_path.as_deref().filter(|s| !s.trim().is_empty()) {
                user.push_str("File: ");
                user.push_str(path.trim());
                user.push('\n');
            }
            if let Some(lang) = req.language.as_deref().filter(|s| !s.trim().is_empty()) {
                user.push_str("Language: ");
                user.push_str(lang.trim());
                user.push('\n');
            }
            if let Some(ctx) = req.extra_context.as_deref().filter(|s| !s.trim().is_empty()) {
                user.push_str("Additional Context:\n");
                user.push_str(ctx.trim());
                user.push('\n');
            }
            user.push_str("\nDiff Snippet:\n```diff\n");
            user.push_str(&req.diff_snippet);
            if !req.diff_snippet.ends_with('\n') {
                user.push('\n');
            }
            user.push_str("```\n");
        }
    }

    (system, user)
}

/// Build the `(system_prompt, user_prompt)` pair for [`MergeAdviceRequest`] localized to `req.locale`.
pub(crate) fn build_merge_advice_prompts(req: &MergeAdviceRequest) -> (String, String) {
    let system = match req.locale {
        Locale::ZhCn => concat!(
            "你是 LovelyCompare 的资深三路代码合并专家。",
            "请结合 Left (Ours)、Base (Ancestor) 与 Right (Theirs) 冲突片段和上下文，给出最安全、语义完整的合并代码。",
            "解释与注意事项请严格使用简体中文，并仅输出合法的 JSON 对象（不要输出额外说明文字），结构如下：\n",
            "{\n",
            "  \"merged_code\": \"推荐合并后的最终代码（不含冲突标记）\",\n",
            "  \"explanation\": \"合并思路与理由\",\n",
            "  \"suggested_strategy\": \"take_left|take_right|take_base|take_both_left_first|take_both_right_first|custom_merge\",\n",
            "  \"warnings\": [\"需要人工复核的注意事项\"]\n",
            "}\n"
        )
        .to_string(),
        Locale::EnUs => concat!(
            "You are a senior 3-way code merge specialist for LovelyCompare. ",
            "Analyze the Left (Ours), Base (Ancestor), and Right (Theirs) conflict snippets with surrounding context and produce the safest, semantically complete merged code. ",
            "Write explanation and warnings strictly in English and output ONLY a valid JSON object (no surrounding prose) matching this schema:\n",
            "{\n",
            "  \"merged_code\": \"Recommended final merged code without conflict markers\",\n",
            "  \"explanation\": \"Rationale explaining how both sides were reconciled\",\n",
            "  \"suggested_strategy\": \"take_left|take_right|take_base|take_both_left_first|take_both_right_first|custom_merge\",\n",
            "  \"warnings\": [\"Optional follow-up checks to verify\"]\n",
            "}\n"
        )
        .to_string(),
    };

    let lang_tag = req.language.as_deref().unwrap_or("").trim();
    let mut user = String::new();
    match req.locale {
        Locale::ZhCn => {
            user.push_str("请为以下三路合并冲突提供合并建议：\n");
            if let Some(path) = req.file_path.as_deref().filter(|s| !s.trim().is_empty()) {
                user.push_str("文件: ");
                user.push_str(path.trim());
                user.push('\n');
            }
            if !lang_tag.is_empty() {
                user.push_str("语言: ");
                user.push_str(lang_tag);
                user.push('\n');
            }
            if let Some(note) = req.user_note.as_deref().filter(|s| !s.trim().is_empty()) {
                user.push_str("用户补充说明: ");
                user.push_str(note.trim());
                user.push('\n');
            }
            if let Some(before) = req.context_before.as_deref().filter(|s| !s.is_empty()) {
                append_fenced_section(&mut user, "前文上下文", lang_tag, before);
            }
            append_fenced_section(&mut user, "左侧 (Ours)", lang_tag, &req.left_snippet);
            if let Some(base) = req.base_snippet.as_deref() {
                append_fenced_section(&mut user, "共同基准 (Base)", lang_tag, base);
            }
            append_fenced_section(&mut user, "右侧 (Theirs)", lang_tag, &req.right_snippet);
            if let Some(after) = req.context_after.as_deref().filter(|s| !s.is_empty()) {
                append_fenced_section(&mut user, "后文上下文", lang_tag, after);
            }
        }
        Locale::EnUs => {
            user.push_str("Please suggest a resolution for the following 3-way merge conflict:\n");
            if let Some(path) = req.file_path.as_deref().filter(|s| !s.trim().is_empty()) {
                user.push_str("File: ");
                user.push_str(path.trim());
                user.push('\n');
            }
            if !lang_tag.is_empty() {
                user.push_str("Language: ");
                user.push_str(lang_tag);
                user.push('\n');
            }
            if let Some(note) = req.user_note.as_deref().filter(|s| !s.trim().is_empty()) {
                user.push_str("User Note: ");
                user.push_str(note.trim());
                user.push('\n');
            }
            if let Some(before) = req.context_before.as_deref().filter(|s| !s.is_empty()) {
                append_fenced_section(&mut user, "Context Before", lang_tag, before);
            }
            append_fenced_section(&mut user, "Left (Ours)", lang_tag, &req.left_snippet);
            if let Some(base) = req.base_snippet.as_deref() {
                append_fenced_section(&mut user, "Base (Ancestor)", lang_tag, base);
            }
            append_fenced_section(&mut user, "Right (Theirs)", lang_tag, &req.right_snippet);
            if let Some(after) = req.context_after.as_deref().filter(|s| !s.is_empty()) {
                append_fenced_section(&mut user, "Context After", lang_tag, after);
            }
        }
    }

    (system, user)
}

fn append_fenced_section(out: &mut String, heading: &str, lang: &str, body: &str) {
    out.push('\n');
    out.push_str(heading);
    out.push_str(":\n```");
    out.push_str(lang);
    out.push('\n');
    out.push_str(body);
    if !body.ends_with('\n') {
        out.push('\n');
    }
    out.push_str("```\n");
}

#[derive(Debug, Deserialize)]
struct RawDiffSummary {
    overview: String,
    #[serde(default)]
    semantic_highlights: Vec<String>,
    #[serde(default)]
    risk_callouts: Vec<RawRiskCallout>,
}

#[derive(Debug, Deserialize)]
struct RawRiskCallout {
    #[serde(default)]
    severity: Option<String>,
    title: String,
    detail: String,
}

#[derive(Debug, Deserialize)]
struct RawMergeAdvice {
    merged_code: String,
    explanation: String,
    #[serde(default)]
    suggested_strategy: Option<String>,
    #[serde(default)]
    warnings: Vec<String>,
}

/// Parse assistant output into [`DiffSummaryResponse`].
///
/// Accepts raw JSON, markdown-fenced JSON, or JSON embedded in surrounding text.
/// If a smaller local model returns plain prose without JSON, falls back gracefully to
/// placing the prose in `overview`.
pub(crate) fn parse_diff_summary_content(
    raw_content: &str,
    model: String,
    usage: Option<TokenUsage>,
    redaction_count: usize,
) -> AiResult<DiffSummaryResponse> {
    let trimmed = raw_content.trim();
    if trimmed.is_empty() {
        return Err(AiError::InvalidResponse(
            "assistant returned empty content for diff summary".into(),
        ));
    }

    if let Some(json_slice) = extract_json_object(trimmed)
        && let Ok(parsed) = serde_json::from_str::<RawDiffSummary>(json_slice)
    {
        let risk_callouts = parsed
            .risk_callouts
            .into_iter()
            .map(|r| RiskCallout {
                severity: parse_risk_severity(r.severity.as_deref()),
                title: r.title,
                detail: r.detail,
            })
            .collect();

        return Ok(DiffSummaryResponse {
            overview: parsed.overview,
            semantic_highlights: parsed.semantic_highlights,
            risk_callouts,
            model,
            usage,
            redaction_count,
            raw_content: raw_content.to_string(),
        });
    }

    // Graceful fallback when a non-JSON-capable model replies with plain summary prose.
    Ok(DiffSummaryResponse {
        overview: trimmed.to_string(),
        semantic_highlights: Vec::new(),
        risk_callouts: Vec::new(),
        model,
        usage,
        redaction_count,
        raw_content: raw_content.to_string(),
    })
}

/// Parse assistant output into [`MergeAdviceResponse`].
///
/// Requires structured JSON matching the merge advice schema (optionally wrapped in markdown
/// fences) so arbitrary conversational prose is never silently injected into merged source code.
pub(crate) fn parse_merge_advice_content(
    raw_content: &str,
    model: String,
    usage: Option<TokenUsage>,
    redaction_count: usize,
) -> AiResult<MergeAdviceResponse> {
    let trimmed = raw_content.trim();
    if trimmed.is_empty() {
        return Err(AiError::InvalidResponse(
            "assistant returned empty content for merge suggestion".into(),
        ));
    }

    let json_slice = extract_json_object(trimmed).ok_or_else(|| {
        AiError::InvalidResponse(
            "merge suggestion response did not contain a valid JSON object".into(),
        )
    })?;

    let parsed: RawMergeAdvice = serde_json::from_str(json_slice).map_err(|err| {
        AiError::InvalidResponse(format!("failed to decode merge suggestion JSON: {err}"))
    })?;

    Ok(MergeAdviceResponse {
        merged_code: parsed.merged_code,
        explanation: parsed.explanation,
        suggested_strategy: parse_merge_strategy(parsed.suggested_strategy.as_deref()),
        warnings: parsed.warnings,
        model,
        usage,
        redaction_count,
        raw_content: raw_content.to_string(),
    })
}

fn parse_risk_severity(raw: Option<&str>) -> RiskSeverity {
    match raw
        .map(|s| s.trim().to_ascii_lowercase())
        .as_deref()
    {
        Some("low" | "info" | "minor") => RiskSeverity::Low,
        Some("high" | "critical" | "severe" | "breaking") => RiskSeverity::High,
        _ => RiskSeverity::Medium,
    }
}

fn parse_merge_strategy(raw: Option<&str>) -> MergeStrategy {
    match raw
        .map(|s| s.trim().to_ascii_lowercase().replace('-', "_"))
        .as_deref()
    {
        Some("take_left" | "ours" | "left") => MergeStrategy::TakeLeft,
        Some("take_right" | "theirs" | "right") => MergeStrategy::TakeRight,
        Some("take_base" | "base" | "ancestor") => MergeStrategy::TakeBase,
        Some("take_both_left_first" | "take_both" | "both") => MergeStrategy::TakeBothLeftFirst,
        Some("take_both_right_first") => MergeStrategy::TakeBothRightFirst,
        _ => MergeStrategy::CustomMerge,
    }
}

/// Extract the first balanced JSON object `{ ... }` from `input`, ignoring markdown fences and
/// respecting string literals and backslash escapes.
pub(crate) fn extract_json_object(input: &str) -> Option<&str> {
    let trimmed = strip_markdown_fence(input);
    let start = trimmed.find('{')?;
    let bytes = trimmed.as_bytes();
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;

    for (offset, &b) in bytes[start..].iter().enumerate() {
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            continue;
        }
        match b {
            b'"' => in_string = true,
            b'{' => depth += 1,
            b'}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(&trimmed[start..=start + offset]);
                }
            }
            _ => {}
        }
    }
    None
}

fn strip_markdown_fence(input: &str) -> &str {
    let trimmed = input.trim();
    if let Some(rest) = trimmed.strip_prefix("```") {
        let after_lang = rest
            .find('\n')
            .map(|idx| &rest[idx + 1..])
            .unwrap_or(rest);
        if let Some(inner) = after_lang.trim_end().strip_suffix("```") {
            return inner.trim();
        }
    }
    trimmed
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prompts_localize_properly_for_zh_and_en() {
        let zh_req = DiffSummaryRequest::new("-old\n+new", Locale::ZhCn)
            .with_file_path("src/main.rs")
            .with_language("rust");
        let (zh_sys, zh_user) = build_diff_summary_prompts(&zh_req);
        assert!(zh_sys.contains("简体中文"));
        assert!(zh_user.contains("文件: src/main.rs"));
        assert!(zh_user.contains("差异片段:"));

        let en_req = DiffSummaryRequest::new("-old\n+new", Locale::EnUs)
            .with_file_path("src/main.rs")
            .with_language("rust");
        let (en_sys, en_user) = build_diff_summary_prompts(&en_req);
        assert!(en_sys.contains("strictly in English"));
        assert!(en_user.contains("File: src/main.rs"));
        assert!(en_user.contains("Diff Snippet:"));
    }

    #[test]
    fn parses_fenced_json_and_nested_braces() {
        let content = "Here is the analysis:\n```json\n{\n  \"merged_code\": \"fn f() { println!(\\\"{}\\\", 1); }\",\n  \"explanation\": \"Combined both branches\",\n  \"suggested_strategy\": \"custom_merge\",\n  \"warnings\": [\"Verify formatting\"]\n}\n```";
        let resp = parse_merge_advice_content(content, "gpt-4o-mini".into(), None, 0).unwrap();
        assert_eq!(resp.merged_code, "fn f() { println!(\"{}\", 1); }");
        assert_eq!(resp.suggested_strategy, MergeStrategy::CustomMerge);
        assert_eq!(resp.warnings, vec!["Verify formatting"]);
    }
}
