//! OpenAI-compatible BYOK AI assistant for LovelyCompare.
//!
//! Enforces a strict **manual-trigger-only** privacy contract:
//! - Every network operation requires a move-only [`ManualInvocation`] proof token.
//! - Outgoing snippets are automatically scrubbed by [`redact_secrets`] and bounded by
//!   [`PrivacyOptions::max_context_bytes`].
//! - Local-only payload previews (`AiClient::preview_diff_summary`, `AiClient::preview_merge_advice`)
//!   allow users to inspect the exact redacted content before sending.

pub mod client;
pub mod error;
pub mod privacy;
pub mod prompt;
pub mod types;

pub use client::{
    AiClient, chat_completions_endpoint, ensure_offline_localhost_guard, is_loopback_base_url,
    is_offline_preset, resolve_credential, resolve_credential_with,
};
pub use error::{AiError, AiResult};
pub use lc_core::{AiConfig, AiPrivacyPolicy, AiProviderPreset, Locale};
pub use privacy::{
    DEFAULT_MAX_CONTEXT_BYTES, InvocationSource, ManualInvocation, PrivacyOptions, RedactedText,
    RedactionKind, RedactionRecord, redact_secrets,
};
pub use types::{
    AiPayloadPreview, ConnectionStatus, CredentialSource, DiffSummaryRequest, DiffSummaryResponse,
    MergeAdviceRequest, MergeAdviceResponse, MergeStrategy, RiskCallout, RiskSeverity, TokenUsage,
};

/// Crate version marker for workspace smoke checks.
pub const CRATE_NAME: &str = "lc-ai";
