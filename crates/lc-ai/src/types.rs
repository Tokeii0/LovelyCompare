//! Domain request, response, preview, and status types for `lc-ai`.

use lc_core::Locale;
use serde::{Deserialize, Serialize};

use crate::privacy::RedactionRecord;

/// Where the active API key was resolved from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CredentialSource {
    /// Resolved from `AiConfig::api_key` in local configuration.
    Config,
    /// Resolved from the `LOVELYCOMPARE_AI_KEY` environment variable.
    EnvLovelyCompare,
    /// Resolved from the `OPENAI_API_KEY` environment variable.
    EnvOpenAi,
}

/// Token accounting reported by an OpenAI-compatible provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TokenUsage {
    pub prompt_tokens: u32,
    pub completion_tokens: u32,
    pub total_tokens: u32,
}

/// Risk level for breaking-change or regression callouts in a diff summary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum RiskSeverity {
    Low,
    #[default]
    Medium,
    High,
}

/// A highlighted risk, potential bug, or breaking change detected in a diff.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RiskCallout {
    #[serde(default)]
    pub severity: RiskSeverity,
    pub title: String,
    pub detail: String,
}

/// Input payload for `AiClient::summarize_diff`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffSummaryRequest {
    /// Optional path or display label for the compared file(s).
    pub file_path: Option<String>,
    /// Optional language identifier (e.g. `"rust"`, `"typescript"`, `"toml"`).
    pub language: Option<String>,
    /// Selected diff snippet (unified diff or hunk excerpt).
    pub diff_snippet: String,
    /// Optional supplementary context (e.g. AST symbol names or commit note).
    pub extra_context: Option<String>,
    /// Output language matching LovelyCompare's active UI locale.
    pub locale: Locale,
}

impl DiffSummaryRequest {
    /// Create a minimal diff summary request for the given diff snippet and locale.
    #[must_use]
    pub fn new(diff_snippet: impl Into<String>, locale: Locale) -> Self {
        Self {
            file_path: None,
            language: None,
            diff_snippet: diff_snippet.into(),
            extra_context: None,
            locale,
        }
    }

    #[must_use]
    pub fn with_file_path(mut self, file_path: impl Into<String>) -> Self {
        self.file_path = Some(file_path.into());
        self
    }

    #[must_use]
    pub fn with_language(mut self, language: impl Into<String>) -> Self {
        self.language = Some(language.into());
        self
    }

    #[must_use]
    pub fn with_extra_context(mut self, extra_context: impl Into<String>) -> Self {
        self.extra_context = Some(extra_context.into());
        self
    }
}

/// Structured diff analysis returned by `AiClient::summarize_diff`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffSummaryResponse {
    /// Concise executive overview of the change.
    pub overview: String,
    /// Bullet list of key semantic changes (logic, data flow, public API).
    pub semantic_highlights: Vec<String>,
    /// Potential risks, regressions, security issues, or breaking changes.
    pub risk_callouts: Vec<RiskCallout>,
    /// Model identifier returned by the provider (or configured model name).
    pub model: String,
    /// Provider-reported token usage, when available.
    pub usage: Option<TokenUsage>,
    /// Number of secret occurrences masked locally before dispatch.
    pub redaction_count: usize,
    /// Raw assistant text content as returned by the API.
    pub raw_content: String,
}

/// Recommended high-level strategy for resolving a 3-way merge conflict.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum MergeStrategy {
    TakeLeft,
    TakeRight,
    TakeBase,
    TakeBothLeftFirst,
    TakeBothRightFirst,
    #[default]
    CustomMerge,
}

/// Input payload for `AiClient::suggest_merge`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MergeAdviceRequest {
    /// Optional path or display label for the merged file.
    pub file_path: Option<String>,
    /// Optional language identifier (e.g. `"rust"`, `"python"`).
    pub language: Option<String>,
    /// Optional unchanged lines immediately preceding the conflict block.
    pub context_before: Option<String>,
    /// Left ("Ours") conflicting code.
    pub left_snippet: String,
    /// Optional common ancestor ("Base") code.
    pub base_snippet: Option<String>,
    /// Right ("Theirs") conflicting code.
    pub right_snippet: String,
    /// Optional unchanged lines immediately following the conflict block.
    pub context_after: Option<String>,
    /// Optional user guidance (e.g. `"keep new validation error type"`).
    pub user_note: Option<String>,
    /// Output language for the explanation and warnings.
    pub locale: Locale,
}

impl MergeAdviceRequest {
    /// Create a merge conflict suggestion request from left, optional base, and right snippets.
    #[must_use]
    pub fn new(
        left_snippet: impl Into<String>,
        base_snippet: Option<String>,
        right_snippet: impl Into<String>,
        locale: Locale,
    ) -> Self {
        Self {
            file_path: None,
            language: None,
            context_before: None,
            left_snippet: left_snippet.into(),
            base_snippet,
            right_snippet: right_snippet.into(),
            context_after: None,
            user_note: None,
            locale,
        }
    }

    #[must_use]
    pub fn with_file_path(mut self, file_path: impl Into<String>) -> Self {
        self.file_path = Some(file_path.into());
        self
    }

    #[must_use]
    pub fn with_language(mut self, language: impl Into<String>) -> Self {
        self.language = Some(language.into());
        self
    }

    #[must_use]
    pub fn with_context(
        mut self,
        before: Option<String>,
        after: Option<String>,
    ) -> Self {
        self.context_before = before;
        self.context_after = after;
        self
    }

    #[must_use]
    pub fn with_user_note(mut self, note: impl Into<String>) -> Self {
        self.user_note = Some(note.into());
        self
    }
}

/// Structured merge conflict resolution returned by `AiClient::suggest_merge`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MergeAdviceResponse {
    /// Recommended merged code ready to apply to the Output pane.
    pub merged_code: String,
    /// Explanation of how left/base/right intents were reconciled.
    pub explanation: String,
    /// Strategy classification matching the recommended merge.
    pub suggested_strategy: MergeStrategy,
    /// Follow-up checks or caveats the user should verify after applying.
    pub warnings: Vec<String>,
    /// Model identifier returned by the provider (or configured model name).
    pub model: String,
    /// Provider-reported token usage, when available.
    pub usage: Option<TokenUsage>,
    /// Number of secret occurrences masked locally before dispatch.
    pub redaction_count: usize,
    /// Raw assistant text content as returned by the API.
    pub raw_content: String,
}

/// Result of `AiClient::test_connection`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectionStatus {
    pub ok: bool,
    pub endpoint: String,
    pub model: String,
    pub latency_ms: u64,
    pub message: String,
    pub credential_source: CredentialSource,
}

/// Local-only inspection snapshot of the exact redacted payload that would be transmitted.
///
/// Built without performing any network I/O so the UI can let users review redacted content,
/// redaction counts, and byte budgets before clicking send.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AiPayloadPreview {
    pub endpoint: String,
    pub model: String,
    pub locale: Locale,
    pub system_prompt: String,
    pub user_prompt: String,
    pub payload_bytes: usize,
    pub max_context_bytes: usize,
    pub redaction_count: usize,
    pub redactions: Vec<RedactionRecord>,
    pub truncated: bool,
}
