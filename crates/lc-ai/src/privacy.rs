//! Strict manual-trigger privacy guard, payload size enforcement, and secret redaction.
//!
//! LovelyCompare enforces a **zero-background-upload** privacy contract:
//! 1. Every remote AI method requires a move-only [`ManualInvocation`] proof token created
//!    from an explicit user action (button click, command palette invocation, or CLI command).
//!    Because [`ManualInvocation`] is neither [`Copy`], [`Clone`], nor [`Default`], tokens
//!    cannot be cached or replayed automatically.
//! 2. Outgoing user snippets are scrubbed with [`redact_secrets`] before dispatch to strip
//!    API keys, Bearer/Basic auth headers, PEM private keys, URL credentials, and password fields.
//! 3. Outgoing context size is checked against [`PrivacyOptions::max_context_bytes`] before
//!    any socket is opened.

use std::sync::OnceLock;

use lc_core::AiConfig;
use regex::{Captures, Regex};
use serde::{Deserialize, Serialize};

use crate::error::{AiError, AiResult};

/// Default maximum byte budget for outgoing user context when not otherwise specified.
pub const DEFAULT_MAX_CONTEXT_BYTES: usize = 16 * 1024;

/// Origin of an explicit user-initiated AI request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InvocationSource {
    /// Explicit click on an AI toolbar/panel button in the desktop UI.
    UiButtonClick,
    /// Explicit selection from the Ctrl+K command palette.
    CommandPalette,
    /// Explicit CLI command or flag invoked by the user.
    CliExplicitCommand,
}

/// Move-only proof token demonstrating that a remote AI call was explicitly triggered by the user.
///
/// Intentionally does **not** implement `Copy`, `Clone`, `Default`, `Serialize`, or `Deserialize`
/// so a single manual trigger cannot be silently reused by background tasks or automatic hooks.
#[derive(Debug)]
pub struct ManualInvocation {
    source: InvocationSource,
    action_label: &'static str,
    _private: (),
}

impl ManualInvocation {
    /// Mint a one-shot manual invocation token for an explicit user action.
    #[must_use]
    pub fn from_user_action(source: InvocationSource, action_label: &'static str) -> Self {
        Self {
            source,
            action_label,
            _private: (),
        }
    }

    /// Convenience constructor for desktop UI button clicks.
    #[must_use]
    pub fn ui_click(action_label: &'static str) -> Self {
        Self::from_user_action(InvocationSource::UiButtonClick, action_label)
    }

    /// Convenience constructor for Ctrl+K command palette triggers.
    #[must_use]
    pub fn command_palette(action_label: &'static str) -> Self {
        Self::from_user_action(InvocationSource::CommandPalette, action_label)
    }

    /// Convenience constructor for explicit CLI invocations.
    #[must_use]
    pub fn cli_command(action_label: &'static str) -> Self {
        Self::from_user_action(InvocationSource::CliExplicitCommand, action_label)
    }

    /// Origin of this manual trigger.
    #[must_use]
    pub fn source(&self) -> InvocationSource {
        self.source
    }

    /// Short static label identifying the user action (e.g. `"ai.summarize_diff"`).
    #[must_use]
    pub fn action_label(&self) -> &'static str {
        self.action_label
    }
}

/// Privacy controls applied locally before any AI payload leaves the machine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivacyOptions {
    /// Maximum UTF-8 byte length permitted for outgoing user context.
    pub max_context_bytes: usize,
    /// Redact common secrets (API keys, tokens, private keys, passwords) before dispatch.
    pub redact_secrets: bool,
    /// If `false` (default), oversized payloads fail with [`AiError::PayloadTooLarge`].
    /// If `true`, oversized payloads are truncated safely on UTF-8 char boundaries.
    pub truncate_oversized: bool,
}

impl Default for PrivacyOptions {
    fn default() -> Self {
        Self {
            max_context_bytes: DEFAULT_MAX_CONTEXT_BYTES,
            redact_secrets: true,
            truncate_oversized: false,
        }
    }
}

impl PrivacyOptions {
    /// Derive default [`PrivacyOptions`] from [`lc_core::AiConfig`].
    #[must_use]
    pub fn from_ai_config(config: &AiConfig) -> Self {
        let max_context_bytes = if config.max_context_chars > 0 {
            config.max_context_chars
        } else {
            DEFAULT_MAX_CONTEXT_BYTES
        };
        Self {
            max_context_bytes,
            redact_secrets: true,
            truncate_oversized: false,
        }
    }
}

/// Category of sensitive material masked by [`redact_secrets`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RedactionKind {
    PrivateKey,
    BearerToken,
    AuthHeader,
    ApiKey,
    AwsKey,
    JwtToken,
    Password,
    SecretField,
}

/// Metadata describing a single secret redaction (never retains the raw secret text).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactionRecord {
    pub kind: RedactionKind,
    pub replacement: String,
    pub original_len: usize,
}

/// Output of [`redact_secrets`], containing sanitized text and an audit list of redactions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactedText {
    pub text: String,
    pub redactions: Vec<RedactionRecord>,
}

impl RedactedText {
    /// Total number of secret spans masked in this text.
    #[must_use]
    pub fn redaction_count(&self) -> usize {
        self.redactions.len()
    }

    /// Returns `true` if at least one secret was redacted.
    #[must_use]
    pub fn was_redacted(&self) -> bool {
        !self.redactions.is_empty()
    }
}

struct SecretPatterns {
    pem_block: Regex,
    pem_header: Regex,
    bearer_token: Regex,
    auth_header: Regex,
    url_credentials: Regex,
    jwt_token: Regex,
    api_key_prefixes: Regex,
    aws_access_key: Regex,
    kv_secret: Regex,
}

fn secret_patterns() -> &'static SecretPatterns {
    static PATTERNS: OnceLock<SecretPatterns> = OnceLock::new();
    PATTERNS.get_or_init(|| SecretPatterns {
        pem_block: Regex::new(
            r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
        )
        .expect("valid pem_block regex"),
        pem_header: Regex::new(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----(?:\r?\n[+\- ]?[A-Za-z0-9+/=]{20,})*",
        )
        .expect("valid pem_header regex"),
        bearer_token: Regex::new(r"(?i)\b(Bearer)(\s+)([A-Za-z0-9\-._~+/=]{6,})")
            .expect("valid bearer_token regex"),
        auth_header: Regex::new(
            r#"(?i)((?:authorization|x-api-key|proxy-authorization)\s*[:=]\s*["']?(?:(?:Basic|Token|ApiKey)\s+)?)([A-Za-z0-9\-._~+/=]{6,})"#,
        )
        .expect("valid auth_header regex"),
        url_credentials: Regex::new(
            r"\b((?:postgres|postgresql|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps|https?|sftp|ftp)://[^/\s:@]+:)([^/\s@]+)(@)",
        )
        .expect("valid url_credentials regex"),
        jwt_token: Regex::new(
            r"\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b",
        )
        .expect("valid jwt_token regex"),
        api_key_prefixes: Regex::new(
            r"\b(?:sk-ant-[A-Za-z0-9_\-]{16,}|sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_\-]{16,}|(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AIza[0-9A-Za-z\-_]{30,}|xox[baprs]-[0-9A-Za-z\-]{10,}|glpat-[A-Za-z0-9\-_]{16,}|hf_[A-Za-z0-9]{20,})\b",
        )
        .expect("valid api_key_prefixes regex"),
        aws_access_key: Regex::new(r"\b(?:AKIA|ASIA|AIDA|AROA)[0-9A-Z]{16}\b")
            .expect("valid aws_access_key regex"),
        kv_secret: Regex::new(
            r#"(?i)(["']?\b[a-z0-9_-]*?(?:password|passwd|pwd|api[_-]?key|secret[_-]?key|client[_-]?secret|access[_-]?token|refresh[_-]?token|auth[_-]?token|private[_-]?key|aws_secret_access_key)\b["']?\s*[:=]\s*)(?:"([^"\r\n]{1,512})"|'([^'\r\n]{1,512})'|([^\s,;#"'\}\]\)]{1,256}))"#,
        )
        .expect("valid kv_secret regex"),
    })
}

/// Mask common secrets (PEM private keys, Bearer/Auth headers, API keys, AWS keys, JWTs,
/// URL credentials, and password/secret key-value fields) before transmitting text to an AI model.
#[must_use]
pub fn redact_secrets(input: &str) -> RedactedText {
    let patterns = secret_patterns();
    let mut current = input.to_string();
    let mut redactions = Vec::new();

    // 1. Full PEM private key blocks
    current = replace_simple(
        &patterns.pem_block,
        &current,
        RedactionKind::PrivateKey,
        "[REDACTED:PRIVATE_KEY]",
        &mut redactions,
    );

    // 2. Truncated or standalone PEM private key headers (+ trailing base64 lines)
    current = replace_simple(
        &patterns.pem_header,
        &current,
        RedactionKind::PrivateKey,
        "[REDACTED:PRIVATE_KEY]",
        &mut redactions,
    );

    // 3. Embedded credentials in URLs (e.g. postgres://user:pass@host/db)
    current = patterns
        .url_credentials
        .replace_all(&current, |caps: &Captures<'_>| {
            let secret = &caps[2];
            if is_already_redacted(secret) {
                return caps[0].to_string();
            }
            let replacement = "[REDACTED:PASSWORD]";
            redactions.push(RedactionRecord {
                kind: RedactionKind::Password,
                replacement: replacement.to_string(),
                original_len: secret.len(),
            });
            format!("{}{}{}", &caps[1], replacement, &caps[3])
        })
        .into_owned();

    // 4. Bearer tokens
    current = patterns
        .bearer_token
        .replace_all(&current, |caps: &Captures<'_>| {
            let token = &caps[3];
            if is_already_redacted(token) {
                return caps[0].to_string();
            }
            let replacement = "[REDACTED:BEARER_TOKEN]";
            redactions.push(RedactionRecord {
                kind: RedactionKind::BearerToken,
                replacement: replacement.to_string(),
                original_len: token.len(),
            });
            format!("{}{}{}", &caps[1], &caps[2], replacement)
        })
        .into_owned();

    // 5. Authorization / X-API-Key headers (Basic, Token, ApiKey, raw key)
    current = patterns
        .auth_header
        .replace_all(&current, |caps: &Captures<'_>| {
            let token = &caps[2];
            if is_already_redacted(token) || token.eq_ignore_ascii_case("Bearer") {
                return caps[0].to_string();
            }
            let replacement = "[REDACTED:AUTH_TOKEN]";
            redactions.push(RedactionRecord {
                kind: RedactionKind::AuthHeader,
                replacement: replacement.to_string(),
                original_len: token.len(),
            });
            format!("{}{}", &caps[1], replacement)
        })
        .into_owned();

    // 6. JSON Web Tokens
    current = replace_simple(
        &patterns.jwt_token,
        &current,
        RedactionKind::JwtToken,
        "[REDACTED:JWT]",
        &mut redactions,
    );

    // 7. Well-known provider API key prefixes (OpenAI, Anthropic, GitHub, Google, Slack, GitLab, HF)
    current = replace_simple(
        &patterns.api_key_prefixes,
        &current,
        RedactionKind::ApiKey,
        "[REDACTED:API_KEY]",
        &mut redactions,
    );

    // 8. AWS Access Key IDs
    current = replace_simple(
        &patterns.aws_access_key,
        &current,
        RedactionKind::AwsKey,
        "[REDACTED:AWS_KEY]",
        &mut redactions,
    );

    // 9. Key-value password / secret / API key / token fields
    current = patterns
        .kv_secret
        .replace_all(&current, |caps: &Captures<'_>| {
            let prefix = &caps[1];
            let (raw_val, quote) = if let Some(m) = caps.get(2) {
                (m.as_str(), Some('"'))
            } else if let Some(m) = caps.get(3) {
                (m.as_str(), Some('\''))
            } else if let Some(m) = caps.get(4) {
                (m.as_str(), None)
            } else {
                return caps[0].to_string();
            };

            if is_already_redacted(raw_val) || is_benign_placeholder(raw_val, quote.is_some()) {
                return caps[0].to_string();
            }

            let lower_prefix = prefix.to_ascii_lowercase();
            let (kind, replacement) = if lower_prefix.contains("password")
                || lower_prefix.contains("passwd")
                || lower_prefix.contains("pwd")
            {
                (RedactionKind::Password, "[REDACTED:PASSWORD]")
            } else {
                (RedactionKind::SecretField, "[REDACTED:SECRET]")
            };

            redactions.push(RedactionRecord {
                kind,
                replacement: replacement.to_string(),
                original_len: raw_val.len(),
            });

            match quote {
                Some(q) => format!("{prefix}{q}{replacement}{q}"),
                None => format!("{prefix}{replacement}"),
            }
        })
        .into_owned();

    RedactedText {
        text: current,
        redactions,
    }
}

fn replace_simple(
    regex: &Regex,
    input: &str,
    kind: RedactionKind,
    replacement: &str,
    redactions: &mut Vec<RedactionRecord>,
) -> String {
    regex
        .replace_all(input, |caps: &Captures<'_>| {
            let matched = &caps[0];
            redactions.push(RedactionRecord {
                kind,
                replacement: replacement.to_string(),
                original_len: matched.len(),
            });
            replacement.to_string()
        })
        .into_owned()
}

fn is_already_redacted(val: &str) -> bool {
    val.contains("[REDACTED:")
}

fn is_benign_placeholder(val: &str, is_quoted: bool) -> bool {
    let trimmed = val.trim();
    if trimmed.is_empty() {
        return true;
    }
    if !is_quoted {
        // Avoid redacting type annotations, booleans, nulls, or environment variable references.
        if matches!(
            trimmed,
            "None"
                | "null"
                | "NULL"
                | "nil"
                | "undefined"
                | "true"
                | "false"
                | "String"
                | "str"
                | "&str"
                | "string"
                | "bool"
                | "boolean"
                | "number"
                | "usize"
                | "u64"
                | "i64"
                | "Option<String>"
                | "Vec<u8>"
        ) {
            return true;
        }
        // Env var interpolations like `$API_KEY` or `${DB_PASSWORD}` are references, not literals.
        if trimmed.starts_with('$') || trimmed.starts_with("env::") || trimmed.starts_with("process.env.")
        {
            return true;
        }
    }
    false
}

/// Apply [`PrivacyOptions`] to an outgoing prompt payload: redact secrets (if enabled)
/// and enforce `max_context_bytes` (either returning [`AiError::PayloadTooLarge`] or truncating
/// safely on a UTF-8 char boundary when `truncate_oversized` is enabled).
pub(crate) fn apply_privacy_guard(
    content: &str,
    options: &PrivacyOptions,
) -> AiResult<GuardedContent> {
    let redacted = if options.redact_secrets {
        redact_secrets(content)
    } else {
        RedactedText {
            text: content.to_string(),
            redactions: Vec::new(),
        }
    };

    let actual_bytes = redacted.text.len();
    if actual_bytes <= options.max_context_bytes {
        return Ok(GuardedContent {
            text: redacted.text,
            redactions: redacted.redactions,
            payload_bytes: actual_bytes,
            truncated: false,
        });
    }

    if !options.truncate_oversized {
        return Err(AiError::PayloadTooLarge {
            actual_bytes,
            max_bytes: options.max_context_bytes,
        });
    }

    let truncated_text = truncate_utf8_to_bytes(&redacted.text, options.max_context_bytes);
    let final_bytes = truncated_text.len();
    Ok(GuardedContent {
        text: truncated_text,
        redactions: redacted.redactions,
        payload_bytes: final_bytes,
        truncated: true,
    })
}

pub(crate) struct GuardedContent {
    pub text: String,
    pub redactions: Vec<RedactionRecord>,
    pub payload_bytes: usize,
    pub truncated: bool,
}

/// Truncate `text` so its UTF-8 byte length is `<= max_bytes`, appending a marker when space allows.
fn truncate_utf8_to_bytes(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text.to_string();
    }
    const MARKER: &str = "\n[... truncated to max_context_bytes ...]";
    if max_bytes <= MARKER.len() {
        let mut end = max_bytes;
        while end > 0 && !text.is_char_boundary(end) {
            end -= 1;
        }
        return text[..end].to_string();
    }
    let mut end = max_bytes - MARKER.len();
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    let mut out = String::with_capacity(end + MARKER.len());
    out.push_str(&text[..end]);
    out.push_str(MARKER);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_api_keys_bearer_private_keys_and_passwords() {
        let input = r#"
+Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc123456789xyz
+const OPENAI_KEY = "sk-proj-1234567890abcdefghijklmnop";
+const GH_TOKEN = "ghp_1234567890abcdef1234567890abcdef";
+const AWS_ID = "AKIAIOSFODNN7EXAMPLE";
+DATABASE_URL=postgres://admin:SuperSecret99@db.internal:5432/prod
+password = "hunter2_secret"
+api_key: "custom-secret-token-value"
+-----BEGIN RSA PRIVATE KEY-----
+MIIEowIBAAKCAQEAnFakeKeyMaterial1234567890+/=
+-----END RSA PRIVATE KEY-----
"#;

        let redacted = redact_secrets(input);
        assert!(redacted.was_redacted());
        assert!(redacted.redaction_count() >= 7);

        // None of the raw secret values may survive.
        for leaked in [
            "eyJhbGciOiJIUzI1NiJ9",
            "sk-proj-1234567890abcdefghijklmnop",
            "ghp_1234567890abcdef1234567890abcdef",
            "AKIAIOSFODNN7EXAMPLE",
            "SuperSecret99",
            "hunter2_secret",
            "custom-secret-token-value",
            "MIIEowIBAAKCAQEAnFakeKeyMaterial",
        ] {
            assert!(
                !redacted.text.contains(leaked),
                "secret leaked in redacted output: {leaked}\n{}",
                redacted.text
            );
        }

        // Redaction markers should be present.
        assert!(redacted.text.contains("Bearer [REDACTED:BEARER_TOKEN]"));
        assert!(redacted.text.contains("[REDACTED:API_KEY]"));
        assert!(redacted.text.contains("[REDACTED:AWS_KEY]"));
        assert!(redacted.text.contains("postgres://admin:[REDACTED:PASSWORD]@db.internal:5432/prod"));
        assert!(redacted.text.contains(r#"password = "[REDACTED:PASSWORD]""#));
        assert!(redacted.text.contains(r#"api_key: "[REDACTED:SECRET]""#));
        assert!(redacted.text.contains("[REDACTED:PRIVATE_KEY]"));

        // Redaction is idempotent.
        let second_pass = redact_secrets(&redacted.text);
        assert_eq!(second_pass.redaction_count(), 0);
        assert_eq!(second_pass.text, redacted.text);
    }

    #[test]
    fn redacts_truncated_private_key_header_without_end_marker() {
        let snippet = "+-----BEGIN OPENSSH PRIVATE KEY-----\n+b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAlwAAAAdzc2gtcn\n fn normal_code() {}";
        let redacted = redact_secrets(snippet);
        assert_eq!(redacted.redaction_count(), 1);
        assert!(!redacted.text.contains("BEGIN OPENSSH PRIVATE KEY"));
        assert!(!redacted.text.contains("b3BlbnNzaC1rZXktdjE"));
        assert!(redacted.text.contains("fn normal_code() {}"));
    }

    #[test]
    fn preserves_benign_type_annotations_and_env_refs() {
        let code = "struct Auth { password: Option<String>, api_key: String }\nlet pwd = $DB_PASSWORD;\n";
        let redacted = redact_secrets(code);
        assert_eq!(redacted.redaction_count(), 0);
        assert_eq!(redacted.text, code);
    }

    #[test]
    fn privacy_guard_enforces_max_bytes_and_safe_utf8_truncation() {
        let text = "中文差异内容_".repeat(40);
        let strict = PrivacyOptions {
            max_context_bytes: 64,
            redact_secrets: true,
            truncate_oversized: false,
        };
        let err = apply_privacy_guard(&text, &strict).err().unwrap();
        assert!(matches!(
            err,
            AiError::PayloadTooLarge {
                max_bytes: 64,
                ..
            }
        ));

        let trunc = PrivacyOptions {
            max_context_bytes: 64,
            redact_secrets: true,
            truncate_oversized: true,
        };
        let guarded = apply_privacy_guard(&text, &trunc).unwrap();
        assert!(guarded.truncated);
        assert!(guarded.payload_bytes <= 64);
        assert_eq!(guarded.text.len(), guarded.payload_bytes);
    }
}
