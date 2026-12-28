//! BYOK OpenAI-compatible HTTP client powered by pure-Rust TLS (`ureq` + `rustls`).

use std::fmt;
use std::sync::Arc;
use std::time::{Duration, Instant};

use lc_core::{AiConfig, AiPrivacyPolicy, AiProviderPreset};
use serde::{Deserialize, Serialize};
use ureq::Agent;

use crate::error::{AiError, AiResult};
use crate::privacy::{ManualInvocation, PrivacyOptions, apply_privacy_guard};
use crate::prompt::{
    build_diff_summary_prompts, build_merge_advice_prompts, parse_diff_summary_content,
    parse_merge_advice_content,
};
use crate::types::{
    AiPayloadPreview, ConnectionStatus, CredentialSource, DiffSummaryRequest, DiffSummaryResponse,
    MergeAdviceRequest, MergeAdviceResponse, TokenUsage,
};

type EnvLookupFn = Arc<dyn Fn(&str) -> Option<String> + Send + Sync>;

/// Returns `true` when `config` explicitly selects an offline local LLM preset
/// (`OllamaLocal` or `LmStudioLocal`).
#[must_use]
pub const fn is_offline_preset(config: &AiConfig) -> bool {
    matches!(
        config.provider_preset,
        AiProviderPreset::OllamaLocal | AiProviderPreset::LmStudioLocal
    )
}

/// Returns `true` when `base_url` targets a strictly local loopback address
/// (`127.0.0.1`, `localhost`, or `[::1]`) with no URL userinfo (`@`) or spoofed suffix.
#[must_use]
pub fn is_loopback_base_url(base_url: &str) -> bool {
    let lower = base_url.trim().to_ascii_lowercase();
    let after_scheme = lower
        .strip_prefix("http://")
        .or_else(|| lower.strip_prefix("https://"))
        .unwrap_or("");
    if after_scheme.is_empty() {
        return false;
    }
    let authority = after_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return false;
    }

    if let Some(rest) = authority.strip_prefix('[') {
        let Some((inside, after)) = rest.split_once(']') else {
            return false;
        };
        if inside != "::1" {
            return false;
        }
        return after.is_empty()
            || after
                .strip_prefix(':')
                .is_some_and(|p| p.parse::<u16>().is_ok());
    }

    let (host, port_ok) = match authority.split_once(':') {
        Some((h, p)) => (h, p.parse::<u16>().is_ok()),
        None => (authority, true),
    };
    port_ok && matches!(host, "127.0.0.1" | "localhost")
}

/// Guard ensuring that offline local LLM presets (`OllamaLocal` / `LmStudioLocal`)
/// can never transmit diffs to a non-loopback / cloud host.
pub fn ensure_offline_localhost_guard(config: &AiConfig) -> AiResult<()> {
    if is_offline_preset(config) && !is_loopback_base_url(&config.base_url) {
        return Err(AiError::InvalidBaseUrl {
            url: config.base_url.clone(),
            reason: "offline local AI preset requires a localhost loopback URL (127.0.0.1, localhost, or [::1]) to prevent cloud data leakage".into(),
        });
    }
    Ok(())
}

/// Resolve an API key from [`lc_core::AiConfig`] with fallback to `LOVELYCOMPARE_AI_KEY`
/// and then `OPENAI_API_KEY` from the process environment.
///
/// When an offline local preset (`OllamaLocal` or `LmStudioLocal`) is active, API keys are
/// optional: explicit `config.api_key` is honored if set, otherwise an empty key is returned
/// cleanly (without failing with `MissingApiKey` or leaking cloud env keys).
pub fn resolve_credential(config: &AiConfig) -> AiResult<(String, CredentialSource)> {
    resolve_credential_with(config, |var| std::env::var(var).ok())
}

/// Testable credential resolver accepting a custom environment lookup closure.
pub fn resolve_credential_with(
    config: &AiConfig,
    env_lookup: impl Fn(&str) -> Option<String>,
) -> AiResult<(String, CredentialSource)> {
    if let Some(key) = config
        .api_key
        .as_deref()
        .map(str::trim)
        .filter(|k| !k.is_empty())
    {
        return Ok((key.to_string(), CredentialSource::Config));
    }

    if is_offline_preset(config) {
        return Ok((String::new(), CredentialSource::Config));
    }

    if let Some(key) = env_lookup(AiConfig::ENV_PRIMARY_KEY)
        .as_deref()
        .map(str::trim)
        .filter(|k| !k.is_empty())
    {
        return Ok((key.to_string(), CredentialSource::EnvLovelyCompare));
    }

    if let Some(key) = env_lookup(AiConfig::ENV_FALLBACK_KEY)
        .as_deref()
        .map(str::trim)
        .filter(|k| !k.is_empty())
    {
        return Ok((key.to_string(), CredentialSource::EnvOpenAi));
    }

    Err(AiError::MissingApiKey {
        primary: AiConfig::ENV_PRIMARY_KEY,
        fallback: AiConfig::ENV_FALLBACK_KEY,
    })
}

/// Normalize an OpenAI-compatible base URL into a `/chat/completions` endpoint URL.
pub fn chat_completions_endpoint(base_url: &str) -> AiResult<String> {
    let trimmed = base_url.trim();
    if trimmed.is_empty() {
        return Err(AiError::InvalidBaseUrl {
            url: base_url.to_string(),
            reason: "base_url must not be empty".into(),
        });
    }
    let rest = if let Some(r) = trimmed.strip_prefix("https://") {
        r
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        r
    } else {
        return Err(AiError::InvalidBaseUrl {
            url: trimmed.to_string(),
            reason: "scheme must be http:// or https://".into(),
        });
    };
    let host = rest.split('/').next().unwrap_or("");
    if host.is_empty() {
        return Err(AiError::InvalidBaseUrl {
            url: trimmed.to_string(),
            reason: "missing host".into(),
        });
    }

    let without_trailing = trimmed.trim_end_matches('/');
    if without_trailing.ends_with("/chat/completions") {
        Ok(without_trailing.to_string())
    } else {
        Ok(format!("{without_trailing}/chat/completions"))
    }
}

/// BYOK OpenAI-compatible AI client with strict manual-trigger privacy enforcement.
#[derive(Clone)]
pub struct AiClient {
    config: AiConfig,
    privacy: PrivacyOptions,
    agent: Agent,
    env_lookup: EnvLookupFn,
}

impl fmt::Debug for AiClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AiClient")
            .field("base_url", &self.config.base_url)
            .field("model", &self.config.model)
            .field("enabled", &self.config.enabled)
            .field("has_inline_key", &self.config.api_key.is_some())
            .field("privacy", &self.privacy)
            .finish()
    }
}

impl AiClient {
    /// Construct a new [`AiClient`] from [`lc_core::AiConfig`] using pure-Rust TLS (`rustls`).
    #[must_use]
    pub fn new(config: AiConfig) -> Self {
        let privacy = PrivacyOptions::from_ai_config(&config);
        Self::with_privacy_options(config, privacy)
    }

    /// Construct a new [`AiClient`] with explicit [`PrivacyOptions`].
    #[must_use]
    pub fn with_privacy_options(config: AiConfig, privacy: PrivacyOptions) -> Self {
        let timeout_secs = config.timeout_secs.max(1);
        let agent: Agent = Agent::config_builder()
            .http_status_as_error(false)
            .timeout_global(Some(Duration::from_secs(timeout_secs)))
            .build()
            .into();

        Self {
            config,
            privacy,
            agent,
            env_lookup: Arc::new(|var| std::env::var(var).ok()),
        }
    }

    /// Override the environment variable lookup closure (useful for deterministic unit tests).
    #[must_use]
    pub fn with_env_lookup<F>(mut self, lookup: F) -> Self
    where
        F: Fn(&str) -> Option<String> + Send + Sync + 'static,
    {
        self.env_lookup = Arc::new(lookup);
        self
    }

    /// Configure the maximum permitted outgoing user context size in UTF-8 bytes.
    #[must_use]
    pub fn with_max_context_bytes(mut self, max_context_bytes: usize) -> Self {
        self.privacy.max_context_bytes = max_context_bytes;
        self
    }

    /// Access the underlying [`lc_core::AiConfig`].
    #[must_use]
    pub fn config(&self) -> &AiConfig {
        &self.config
    }

    /// Access the active [`PrivacyOptions`].
    #[must_use]
    pub fn privacy_options(&self) -> &PrivacyOptions {
        &self.privacy
    }

    /// Configured maximum outgoing payload byte limit.
    #[must_use]
    pub fn max_context_bytes(&self) -> usize {
        self.privacy.max_context_bytes
    }

    /// Resolve the active API key and report which source supplied it.
    pub fn resolve_credential(&self) -> AiResult<(String, CredentialSource)> {
        let lookup = self.env_lookup.as_ref();
        resolve_credential_with(&self.config, |var| lookup(var))
    }

    /// Build a local-only, redacted preview of the exact payload that [`Self::summarize_diff`]
    /// would transmit. Makes **zero** network requests.
    pub fn preview_diff_summary(&self, req: &DiffSummaryRequest) -> AiResult<AiPayloadPreview> {
        if req.diff_snippet.trim().is_empty() {
            return Err(AiError::EmptyInput {
                field: "diff_snippet",
            });
        }
        let endpoint = chat_completions_endpoint(&self.config.base_url)?;
        let model = self.validated_model()?;
        let (system_prompt, raw_user_prompt) = build_diff_summary_prompts(req);
        let guarded = apply_privacy_guard(&raw_user_prompt, &self.privacy)?;

        Ok(AiPayloadPreview {
            endpoint,
            model,
            locale: req.locale,
            system_prompt,
            user_prompt: guarded.text,
            payload_bytes: guarded.payload_bytes,
            max_context_bytes: self.privacy.max_context_bytes,
            redaction_count: guarded.redactions.len(),
            redactions: guarded.redactions,
            truncated: guarded.truncated,
        })
    }

    /// Build a local-only, redacted preview of the exact payload that [`Self::suggest_merge`]
    /// would transmit. Makes **zero** network requests.
    pub fn preview_merge_advice(&self, req: &MergeAdviceRequest) -> AiResult<AiPayloadPreview> {
        let has_base = req
            .base_snippet
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty());
        if req.left_snippet.trim().is_empty() && req.right_snippet.trim().is_empty() && !has_base {
            return Err(AiError::EmptyInput {
                field: "conflict_snippet",
            });
        }
        let endpoint = chat_completions_endpoint(&self.config.base_url)?;
        let model = self.validated_model()?;
        let (system_prompt, raw_user_prompt) = build_merge_advice_prompts(req);
        let guarded = apply_privacy_guard(&raw_user_prompt, &self.privacy)?;

        Ok(AiPayloadPreview {
            endpoint,
            model,
            locale: req.locale,
            system_prompt,
            user_prompt: guarded.text,
            payload_bytes: guarded.payload_bytes,
            max_context_bytes: self.privacy.max_context_bytes,
            redaction_count: guarded.redactions.len(),
            redactions: guarded.redactions,
            truncated: guarded.truncated,
        })
    }

    /// Manually invoke AI diff summarization for a user-selected diff snippet.
    ///
    /// Consumes a one-shot [`ManualInvocation`] proof token to prevent background/automatic calls.
    pub fn summarize_diff(
        &self,
        invocation: ManualInvocation,
        req: &DiffSummaryRequest,
    ) -> AiResult<DiffSummaryResponse> {
        self.ensure_ready_for_remote_call(&invocation)?;
        let preview = self.preview_diff_summary(req)?;
        let (api_key, _source) = self.resolve_credential()?;

        let chat_req = ChatCompletionsRequest {
            model: preview.model.clone(),
            messages: vec![
                ChatMessage {
                    role: "system",
                    content: preview.system_prompt,
                },
                ChatMessage {
                    role: "user",
                    content: preview.user_prompt,
                },
            ],
            temperature: Some(0.2),
            max_tokens: None,
        };

        let raw = self.dispatch_chat_completion(&preview.endpoint, &api_key, &chat_req)?;
        let response_model = raw.model.unwrap_or(preview.model);
        parse_diff_summary_content(
            &raw.content,
            response_model,
            raw.usage,
            preview.redaction_count,
        )
    }

    /// Manually invoke AI 3-way merge conflict resolution advice.
    ///
    /// Consumes a one-shot [`ManualInvocation`] proof token to prevent background/automatic calls.
    pub fn suggest_merge(
        &self,
        invocation: ManualInvocation,
        req: &MergeAdviceRequest,
    ) -> AiResult<MergeAdviceResponse> {
        self.ensure_ready_for_remote_call(&invocation)?;
        let preview = self.preview_merge_advice(req)?;
        let (api_key, _source) = self.resolve_credential()?;

        let chat_req = ChatCompletionsRequest {
            model: preview.model.clone(),
            messages: vec![
                ChatMessage {
                    role: "system",
                    content: preview.system_prompt,
                },
                ChatMessage {
                    role: "user",
                    content: preview.user_prompt,
                },
            ],
            temperature: Some(0.1),
            max_tokens: None,
        };

        let raw = self.dispatch_chat_completion(&preview.endpoint, &api_key, &chat_req)?;
        let response_model = raw.model.unwrap_or(preview.model);
        parse_merge_advice_content(
            &raw.content,
            response_model,
            raw.usage,
            preview.redaction_count,
        )
    }

    /// Manually verify connectivity, credentials, and model availability against the configured
    /// OpenAI-compatible `/chat/completions` endpoint.
    pub fn test_connection(&self, invocation: ManualInvocation) -> AiResult<ConnectionStatus> {
        self.ensure_ready_for_remote_call(&invocation)?;
        let endpoint = chat_completions_endpoint(&self.config.base_url)?;
        let model = self.validated_model()?;
        let (api_key, credential_source) = self.resolve_credential()?;

        let chat_req = ChatCompletionsRequest {
            model: model.clone(),
            messages: vec![
                ChatMessage {
                    role: "system",
                    content: "You are a connectivity check endpoint. Reply briefly with OK.".into(),
                },
                ChatMessage {
                    role: "user",
                    content: "Ping".into(),
                },
            ],
            temperature: Some(0.0),
            max_tokens: Some(16),
        };

        let started = Instant::now();
        let raw = self.dispatch_chat_completion(&endpoint, &api_key, &chat_req)?;
        let latency_ms = started.elapsed().as_millis() as u64;

        Ok(ConnectionStatus {
            ok: true,
            endpoint,
            model: raw.model.unwrap_or(model),
            latency_ms,
            message: raw.content.trim().to_string(),
            credential_source,
        })
    }

    /// Manually discover available local/compatible models by querying Ollama (`/api/tags`)
    /// or OpenAI-compatible (`/v1/models`) endpoints.
    ///
    /// Enforces the localhost-only guard whenever an offline preset (`OllamaLocal` / `LmStudioLocal`)
    /// is selected, and never requires an API key in offline mode.
    pub fn list_local_models(&self, invocation: ManualInvocation) -> AiResult<Vec<String>> {
        self.ensure_ready_for_remote_call(&invocation)?;
        // Validate base_url syntax up front.
        let _ = chat_completions_endpoint(&self.config.base_url)?;
        let api_key = self
            .resolve_credential()
            .ok()
            .map(|(k, _)| k)
            .filter(|k| !k.trim().is_empty());

        let (ollama_url, openai_models_url) = model_discovery_endpoints(&self.config.base_url);
        let attempts: [(&str, bool); 2] = match self.config.provider_preset {
            AiProviderPreset::OllamaLocal => [(&ollama_url, true), (&openai_models_url, false)],
            AiProviderPreset::LmStudioLocal | AiProviderPreset::OpenAiCompatible => {
                [(&openai_models_url, false), (&ollama_url, true)]
            }
        };

        let mut last_err: Option<AiError> = None;
        for (url, is_ollama_tags) in attempts {
            match self.fetch_model_list(url, api_key.as_deref(), is_ollama_tags) {
                Ok(models) => return Ok(models),
                Err(err) => {
                    last_err = Some(err);
                }
            }
        }

        Err(last_err.unwrap_or_else(|| {
            AiError::InvalidResponse("unable to discover models from endpoint".into())
        }))
    }

    fn fetch_model_list(
        &self,
        url: &str,
        api_key: Option<&str>,
        is_ollama_tags: bool,
    ) -> AiResult<Vec<String>> {
        let mut req = self
            .agent
            .get(url)
            .header("Accept", "application/json")
            .header("User-Agent", concat!("LovelyCompare/", env!("CARGO_PKG_VERSION")));
        if let Some(key) = api_key {
            req = req.header("Authorization", &format!("Bearer {key}"));
        }

        let mut response = req
            .call()
            .map_err(|err| self.map_transport_error(url, err))?;
        let status = response.status().as_u16();
        let retry_after_secs = response
            .headers()
            .get("retry-after")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<u64>().ok());
        let raw_body = response
            .body_mut()
            .read_to_string()
            .map_err(|err| self.map_transport_error(url, err))?;

        if !(200..300).contains(&status) {
            return Err(parse_http_error(status, &raw_body, retry_after_secs));
        }

        let mut names = Vec::new();
        if is_ollama_tags {
            let parsed: OllamaTagsResponse = serde_json::from_str(&raw_body).map_err(|err| {
                AiError::InvalidResponse(format!("failed to decode Ollama /api/tags JSON: {err}"))
            })?;
            for entry in parsed.models {
                let candidate = entry.name.or(entry.model).unwrap_or_default();
                let trimmed = candidate.trim();
                if !trimmed.is_empty() && !names.iter().any(|n| n == trimmed) {
                    names.push(trimmed.to_string());
                }
            }
        } else {
            let parsed: OpenAiModelsResponse = serde_json::from_str(&raw_body).map_err(|err| {
                AiError::InvalidResponse(format!("failed to decode /v1/models JSON: {err}"))
            })?;
            for entry in parsed.data {
                let trimmed = entry.id.trim();
                if !trimmed.is_empty() && !names.iter().any(|n| n == trimmed) {
                    names.push(trimmed.to_string());
                }
            }
        }
        Ok(names)
    }

    fn ensure_ready_for_remote_call(&self, invocation: &ManualInvocation) -> AiResult<()> {
        // Explicit acknowledgement of manual invocation source and privacy policy invariant.
        let _ = (invocation.source(), invocation.action_label());
        match self.config.privacy_policy {
            AiPrivacyPolicy::ManualTriggerOnly => {}
        }
        if !self.config.enabled {
            return Err(AiError::Disabled);
        }
        ensure_offline_localhost_guard(&self.config)?;
        Ok(())
    }

    fn validated_model(&self) -> AiResult<String> {
        let model = self.config.model.trim();
        if model.is_empty() {
            return Err(AiError::InvalidModel);
        }
        Ok(model.to_string())
    }

    fn dispatch_chat_completion(
        &self,
        endpoint: &str,
        api_key: &str,
        payload: &ChatCompletionsRequest,
    ) -> AiResult<ChatCompletionOutput> {
        let body_json = serde_json::to_string(payload)?;

        let mut req = self
            .agent
            .post(endpoint)
            .header("Content-Type", "application/json")
            .header("Accept", "application/json")
            .header("User-Agent", concat!("LovelyCompare/", env!("CARGO_PKG_VERSION")));
        if !api_key.trim().is_empty() {
            req = req.header("Authorization", &format!("Bearer {api_key}"));
        }

        let mut response = req
            .send(body_json)
            .map_err(|err| self.map_transport_error(endpoint, err))?;

        let status = response.status().as_u16();
        let retry_after_secs = response
            .headers()
            .get("retry-after")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<u64>().ok());

        let raw_body = response
            .body_mut()
            .read_to_string()
            .map_err(|err| self.map_transport_error(endpoint, err))?;

        if !(200..300).contains(&status) {
            return Err(parse_http_error(status, &raw_body, retry_after_secs));
        }

        let parsed: ChatCompletionsResponse = serde_json::from_str(&raw_body).map_err(|err| {
            AiError::InvalidResponse(format!("failed to decode chat completions JSON: {err}"))
        })?;

        let content = parsed
            .choices
            .into_iter()
            .find_map(|c| c.message.content)
            .ok_or_else(|| {
                AiError::InvalidResponse(
                    "chat completions response contained no choices[0].message.content".into(),
                )
            })?;

        let usage = parsed.usage.map(|u| TokenUsage {
            prompt_tokens: u.prompt_tokens,
            completion_tokens: u.completion_tokens,
            total_tokens: u.total_tokens,
        });

        Ok(ChatCompletionOutput {
            model: parsed.model,
            content,
            usage,
        })
    }

    fn map_transport_error(&self, endpoint: &str, err: ureq::Error) -> AiError {
        match err {
            ureq::Error::Timeout(t) => AiError::Timeout {
                timeout_secs: self.config.timeout_secs.max(1),
                detail: t.to_string(),
            },
            ureq::Error::BadUri(msg) => AiError::InvalidBaseUrl {
                url: endpoint.to_string(),
                reason: msg,
            },
            ureq::Error::Rustls(e) => AiError::Tls(e.to_string()),
            ureq::Error::Tls(msg) => AiError::Tls(msg.to_string()),
            ureq::Error::Pem(e) => AiError::Tls(e.to_string()),
            other => AiError::Network(other.to_string()),
        }
    }
}

#[derive(Debug, Serialize)]
struct ChatCompletionsRequest {
    model: String,
    messages: Vec<ChatMessage>,
    #[serde(skip_serializing_if = "Option::is_none")]
    temperature: Option<f32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    max_tokens: Option<u32>,
}

#[derive(Debug, Serialize)]
struct ChatMessage {
    role: &'static str,
    content: String,
}

#[derive(Debug, Deserialize)]
struct ChatCompletionsResponse {
    #[serde(default)]
    model: Option<String>,
    #[serde(default)]
    choices: Vec<ChatChoice>,
    #[serde(default)]
    usage: Option<RawTokenUsage>,
}

#[derive(Debug, Deserialize)]
struct ChatChoice {
    message: ChatChoiceMessage,
}

#[derive(Debug, Deserialize)]
struct ChatChoiceMessage {
    #[serde(default)]
    content: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RawTokenUsage {
    #[serde(default)]
    prompt_tokens: u32,
    #[serde(default)]
    completion_tokens: u32,
    #[serde(default)]
    total_tokens: u32,
}

#[derive(Debug, Deserialize)]
struct OpenAiErrorEnvelope {
    error: OpenAiErrorBody,
}

#[derive(Debug, Deserialize)]
struct OpenAiErrorBody {
    message: String,
    #[serde(default, rename = "type")]
    error_type: Option<String>,
    #[serde(default)]
    code: Option<String>,
}

#[derive(Debug, Deserialize)]
struct OllamaTagsResponse {
    #[serde(default)]
    models: Vec<OllamaTagEntry>,
}

#[derive(Debug, Deserialize)]
struct OllamaTagEntry {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    model: Option<String>,
}

#[derive(Debug, Deserialize)]
struct OpenAiModelsResponse {
    #[serde(default)]
    data: Vec<OpenAiModelEntry>,
}

#[derive(Debug, Deserialize)]
struct OpenAiModelEntry {
    id: String,
}

fn model_discovery_endpoints(base_url: &str) -> (String, String) {
    let trimmed = base_url.trim().trim_end_matches('/');
    let without_completions = trimmed
        .strip_suffix("/chat/completions")
        .unwrap_or(trimmed)
        .trim_end_matches('/');
    let origin = without_completions
        .strip_suffix("/v1")
        .unwrap_or(without_completions)
        .trim_end_matches('/');
    let ollama_tags = format!("{origin}/api/tags");
    let openai_models = if without_completions.ends_with("/v1") {
        format!("{without_completions}/models")
    } else {
        format!("{origin}/v1/models")
    };
    (ollama_tags, openai_models)
}

struct ChatCompletionOutput {
    model: Option<String>,
    content: String,
    usage: Option<TokenUsage>,
}

fn parse_http_error(status: u16, raw_body: &str, retry_after_secs: Option<u64>) -> AiError {
    let (message, code, error_type) =
        if let Ok(env) = serde_json::from_str::<OpenAiErrorEnvelope>(raw_body) {
            (env.error.message, env.error.code, env.error.error_type)
        } else {
            let trimmed = raw_body.trim();
            let snippet = if trimmed.is_empty() {
                format!("HTTP {status}")
            } else if trimmed.len() > 240 {
                let mut end = 240;
                while end > 0 && !trimmed.is_char_boundary(end) {
                    end -= 1;
                }
                format!("{}...", &trimmed[..end])
            } else {
                trimmed.to_string()
            };
            (snippet, None, None)
        };

    match status {
        401 | 403 => AiError::Unauthorized { status, message },
        429 => AiError::RateLimited {
            status,
            message,
            retry_after_secs,
        },
        _ => AiError::ApiError {
            status,
            code,
            error_type,
            message,
        },
    }
}
