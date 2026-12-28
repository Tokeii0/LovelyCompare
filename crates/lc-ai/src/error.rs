//! Typed error definitions for [`crate::AiClient`] and privacy guards.

use thiserror::Error;

/// Convenient result alias for all `lc-ai` operations.
pub type AiResult<T> = Result<T, AiError>;

/// Errors produced during configuration validation, privacy enforcement, HTTP dispatch,
/// or response parsing in `lc-ai`.
#[derive(Debug, Error)]
pub enum AiError {
    /// AI assistance has been explicitly disabled in [`lc_core::AiConfig`].
    #[error("AI assistance is disabled in configuration")]
    Disabled,

    /// Neither `config.api_key` nor fallback environment variables contain an API key.
    #[error(
        "AI API key is not configured (set api_key in config or {primary} / {fallback} environment variable)"
    )]
    MissingApiKey {
        primary: &'static str,
        fallback: &'static str,
    },

    /// Configured `base_url` is empty, malformed, or uses an unsupported scheme.
    #[error("invalid AI base URL '{url}': {reason}")]
    InvalidBaseUrl { url: String, reason: String },

    /// Configured `model` name is empty.
    #[error("invalid AI model name: model must not be empty")]
    InvalidModel,

    /// Required input snippet (diff or merge conflict) is empty or whitespace-only.
    #[error("empty input for '{field}': select a diff or conflict snippet before invoking AI")]
    EmptyInput { field: &'static str },

    /// Outgoing user context exceeded the configured `max_context_bytes` privacy limit.
    #[error(
        "AI request payload exceeds configured limit ({actual_bytes} bytes > max {max_bytes} bytes)"
    )]
    PayloadTooLarge {
        actual_bytes: usize,
        max_bytes: usize,
    },

    /// Network request exceeded the configured timeout budget.
    #[error("AI request timed out after {timeout_secs}s: {detail}")]
    Timeout { timeout_secs: u64, detail: String },

    /// Transport-level network or DNS failure.
    #[error("network error contacting AI endpoint: {0}")]
    Network(String),

    /// TLS handshake or certificate verification failure.
    #[error("TLS error contacting AI endpoint: {0}")]
    Tls(String),

    /// Remote API rejected credentials (HTTP 401 or 403).
    #[error("AI API authentication failed (HTTP {status}): {message}")]
    Unauthorized { status: u16, message: String },

    /// Remote API throttled the request (HTTP 429).
    #[error("AI API rate limit exceeded (HTTP {status}): {message}")]
    RateLimited {
        status: u16,
        message: String,
        retry_after_secs: Option<u64>,
    },

    /// Remote API returned a non-2xx HTTP status code other than auth/rate-limit.
    #[error("AI API returned HTTP {status}: {message}")]
    ApiError {
        status: u16,
        code: Option<String>,
        error_type: Option<String>,
        message: String,
    },

    /// Remote API returned 2xx, but the body did not match the expected OpenAI schema or format.
    #[error("invalid AI API response: {0}")]
    InvalidResponse(String),

    /// JSON serialization or deserialization failed.
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}
