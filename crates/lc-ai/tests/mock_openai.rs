use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use lc_ai::{
    AiClient, AiConfig, AiError, CredentialSource, DiffSummaryRequest, InvocationSource, Locale,
    ManualInvocation, MergeAdviceRequest, MergeStrategy, PrivacyOptions, RiskSeverity,
    chat_completions_endpoint,
};

#[derive(Debug, Clone)]
struct CapturedRequest {
    method: String,
    path: String,
    headers: HashMap<String, String>,
    body: String,
}

#[derive(Debug, Clone)]
struct MockResponse {
    status_line: String,
    extra_headers: Vec<(String, String)>,
    body: String,
    delay: Option<Duration>,
}

impl MockResponse {
    fn ok_json(body: serde_json::Value) -> Self {
        Self {
            status_line: "200 OK".into(),
            extra_headers: vec![("Content-Type".into(), "application/json".into())],
            body: body.to_string(),
            delay: None,
        }
    }

    fn status_json(status_line: &str, body: serde_json::Value) -> Self {
        Self {
            status_line: status_line.into(),
            extra_headers: vec![("Content-Type".into(), "application/json".into())],
            body: body.to_string(),
            delay: None,
        }
    }

    fn with_header(mut self, name: &str, value: &str) -> Self {
        self.extra_headers.push((name.into(), value.into()));
        self
    }

    fn with_delay(mut self, delay: Duration) -> Self {
        self.delay = Some(delay);
        self
    }
}

struct MockOpenAiServer {
    base_url: String,
    captured: Arc<Mutex<Vec<CapturedRequest>>>,
    handle: Option<thread::JoinHandle<()>>,
}

impl MockOpenAiServer {
    fn spawn_once(response: MockResponse) -> Self {
        Self::spawn_sequence(vec![response])
    }

    fn spawn_sequence(responses: Vec<MockResponse>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback mock server");
        let addr = listener.local_addr().expect("mock server addr");
        let captured = Arc::new(Mutex::new(Vec::new()));
        let captured_clone = Arc::clone(&captured);

        let handle = thread::spawn(move || {
            for response in responses {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                let req = read_http_request(&mut stream);
                captured_clone.lock().unwrap().push(req);

                if let Some(delay) = response.delay {
                    thread::sleep(delay);
                }

                let mut raw_resp = format!(
                    "HTTP/1.1 {}\r\nContent-Length: {}\r\nConnection: close\r\n",
                    response.status_line,
                    response.body.len()
                );
                for (k, v) in &response.extra_headers {
                    raw_resp.push_str(&format!("{k}: {v}\r\n"));
                }
                raw_resp.push_str("\r\n");
                raw_resp.push_str(&response.body);

                let _ = stream.write_all(raw_resp.as_bytes());
                let _ = stream.flush();
            }
        });

        Self {
            base_url: format!("http://{addr}/v1"),
            captured,
            handle: Some(handle),
        }
    }

    fn captured_requests(&self) -> Vec<CapturedRequest> {
        self.captured.lock().unwrap().clone()
    }
}

impl Drop for MockOpenAiServer {
    fn drop(&mut self) {
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn read_http_request(stream: &mut std::net::TcpStream) -> CapturedRequest {
    let mut reader = BufReader::new(stream);
    let mut request_line = String::new();
    reader.read_line(&mut request_line).expect("read request line");
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let path = parts.next().unwrap_or("").to_string();

    let mut headers = HashMap::new();
    let mut content_length = 0usize;
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).expect("read header line");
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_string();
            if key == "content-length" {
                content_length = val.parse().unwrap_or(0);
            }
            headers.insert(key, val);
        }
    }

    let mut body_buf = vec![0u8; content_length];
    if content_length > 0 {
        reader.read_exact(&mut body_buf).expect("read request body");
    }
    let body = String::from_utf8_lossy(&body_buf).into_owned();

    CapturedRequest {
        method,
        path,
        headers,
        body,
    }
}

fn mock_chat_completion(model: &str, assistant_content: &str) -> MockResponse {
    MockResponse::ok_json(serde_json::json!({
        "id": "chatcmpl-test-001",
        "object": "chat.completion",
        "model": model,
        "choices": [
            {
                "index": 0,
                "message": {
                    "role": "assistant",
                    "content": assistant_content
                },
                "finish_reason": "stop"
            }
        ],
        "usage": {
            "prompt_tokens": 120,
            "completion_tokens": 64,
            "total_tokens": 184
        }
    }))
}

fn base_config(base_url: &str, api_key: Option<&str>) -> AiConfig {
    AiConfig {
        enabled: true,
        base_url: base_url.to_string(),
        model: "gpt-4o-mini".to_string(),
        api_key: api_key.map(str::to_string),
        ..AiConfig::default()
    }
}

#[test]
fn summarize_diff_zh_and_en_localization_and_request_wire_format() {
    let zh_json = serde_json::json!({
        "overview": "将超时配置从硬编码改为可配置参数，并增加重试上限校验。",
        "semantic_highlights": [
            "新增 timeout_secs 字段并在构造客户端时应用",
            "限制重试次数避免无限循环"
        ],
        "risk_callouts": [
            {
                "severity": "high",
                "title": "默认超时缩短",
                "detail": "原先默认 60s 调整为 15s，慢接口可能触发超时。"
            }
        ]
    })
    .to_string();

    let en_json = serde_json::json!({
        "overview": "Replaces hard-coded timeout with configurable timeout_secs and retry cap.",
        "semantic_highlights": [
            "Adds configurable timeout_secs parameter",
            "Caps retries to prevent runaway loops"
        ],
        "risk_callouts": [
            {
                "severity": "low",
                "title": "Shorter default timeout",
                "detail": "Default timeout drops from 60s to 15s."
            }
        ]
    })
    .to_string();

    let server = MockOpenAiServer::spawn_sequence(vec![
        mock_chat_completion("gpt-4o-mini-2026", &zh_json),
        mock_chat_completion("gpt-4o-mini-2026", &en_json),
    ]);

    let client = AiClient::new(base_config(&server.base_url, Some("sk-local-config-key")));

    // 1. Simplified Chinese (zh-CN)
    let zh_req = DiffSummaryRequest::new(
        "-const TIMEOUT: u64 = 60;\n+const TIMEOUT: u64 = 15;\n",
        Locale::ZhCn,
    )
    .with_file_path("crates/net/src/client.rs")
    .with_language("rust")
    .with_extra_context("AST symbol: HttpClient::new");

    let zh_resp = client
        .summarize_diff(ManualInvocation::ui_click("ai.summarize_diff"), &zh_req)
        .expect("zh summarize_diff succeeds");

    assert_eq!(
        zh_resp.overview,
        "将超时配置从硬编码改为可配置参数，并增加重试上限校验。"
    );
    assert_eq!(zh_resp.semantic_highlights.len(), 2);
    assert_eq!(zh_resp.risk_callouts.len(), 1);
    assert_eq!(zh_resp.risk_callouts[0].severity, RiskSeverity::High);
    assert_eq!(zh_resp.model, "gpt-4o-mini-2026");
    assert_eq!(zh_resp.usage.unwrap().total_tokens, 184);
    assert_eq!(zh_resp.redaction_count, 0);

    // 2. English (en-US)
    let en_req = DiffSummaryRequest::new(
        "-const TIMEOUT: u64 = 60;\n+const TIMEOUT: u64 = 15;\n",
        Locale::EnUs,
    )
    .with_file_path("crates/net/src/client.rs")
    .with_language("rust");

    let en_resp = client
        .summarize_diff(ManualInvocation::command_palette("ai.summarize_diff"), &en_req)
        .expect("en summarize_diff succeeds");

    assert_eq!(
        en_resp.overview,
        "Replaces hard-coded timeout with configurable timeout_secs and retry cap."
    );
    assert_eq!(en_resp.risk_callouts[0].severity, RiskSeverity::Low);

    // Verify captured wire requests
    let requests = server.captured_requests();
    assert_eq!(requests.len(), 2);

    for req in &requests {
        assert_eq!(req.method, "POST");
        assert_eq!(req.path, "/v1/chat/completions");
        assert_eq!(
            req.headers.get("authorization").map(String::as_str),
            Some("Bearer sk-local-config-key")
        );
        assert_eq!(
            req.headers.get("content-type").map(String::as_str),
            Some("application/json")
        );
    }

    let zh_body: serde_json::Value = serde_json::from_str(&requests[0].body).unwrap();
    assert_eq!(zh_body["model"], "gpt-4o-mini");
    assert_eq!(zh_body["messages"][0]["role"], "system");
    assert!(zh_body["messages"][0]["content"]
        .as_str()
        .unwrap()
        .contains("简体中文"));
    assert!(zh_body["messages"][1]["content"]
        .as_str()
        .unwrap()
        .contains("文件: crates/net/src/client.rs"));
    assert!(zh_body["messages"][1]["content"]
        .as_str()
        .unwrap()
        .contains("附加上下文:"));

    let en_body: serde_json::Value = serde_json::from_str(&requests[1].body).unwrap();
    assert_eq!(en_body["model"], "gpt-4o-mini");
    assert!(en_body["messages"][0]["content"]
        .as_str()
        .unwrap()
        .contains("strictly in English"));
    assert!(en_body["messages"][1]["content"]
        .as_str()
        .unwrap()
        .contains("File: crates/net/src/client.rs"));
}

#[test]
fn suggest_merge_returns_code_explanation_and_strategy() {
    let fenced_reply = concat!(
        "```json\n",
        "{\n",
        "  \"merged_code\": \"let retries = cfg.max_retries.min(5);\\nlet timeout = cfg.timeout_secs.max(1);\",\n",
        "  \"explanation\": \"Preserved Left retry clamping while adopting Right timeout guard.\",\n",
        "  \"suggested_strategy\": \"custom_merge\",\n",
        "  \"warnings\": [\"Verify unit tests cover timeout_secs == 0.\"]\n",
        "}\n",
        "```"
    );
    let server = MockOpenAiServer::spawn_once(mock_chat_completion("gpt-4o", fenced_reply));
    let client = AiClient::new(base_config(&server.base_url, Some("sk-merge-key")));

    let req = MergeAdviceRequest::new(
        "let retries = cfg.max_retries.min(5);",
        Some("let retries = cfg.max_retries;".into()),
        "let timeout = cfg.timeout_secs.max(1);",
        Locale::EnUs,
    )
    .with_file_path("src/sync.rs")
    .with_language("rust")
    .with_context(Some("fn configure(cfg: &Config) {".into()), Some("}".into()))
    .with_user_note("Keep both defensive bounds");

    let resp = client
        .suggest_merge(ManualInvocation::ui_click("ai.suggest_merge"), &req)
        .expect("suggest_merge succeeds");

    assert_eq!(
        resp.merged_code,
        "let retries = cfg.max_retries.min(5);\nlet timeout = cfg.timeout_secs.max(1);"
    );
    assert_eq!(resp.suggested_strategy, MergeStrategy::CustomMerge);
    assert!(resp.explanation.contains("Preserved Left"));
    assert_eq!(resp.warnings, vec!["Verify unit tests cover timeout_secs == 0."]);

    let captured = server.captured_requests();
    assert_eq!(captured.len(), 1);
    let payload: serde_json::Value = serde_json::from_str(&captured[0].body).unwrap();
    let user_msg = payload["messages"][1]["content"].as_str().unwrap();
    assert!(user_msg.contains("Context Before:"));
    assert!(user_msg.contains("Left (Ours):"));
    assert!(user_msg.contains("Base (Ancestor):"));
    assert!(user_msg.contains("Right (Theirs):"));
    assert!(user_msg.contains("Context After:"));
    assert!(user_msg.contains("User Note: Keep both defensive bounds"));
}

#[test]
fn suggest_merge_rejects_non_json_prose_to_protect_code() {
    let server = MockOpenAiServer::spawn_once(mock_chat_completion(
        "gpt-4o-mini",
        "Sorry, I cannot merge this conflict without more context.",
    ));
    let client = AiClient::new(base_config(&server.base_url, Some("sk-test")));
    let req = MergeAdviceRequest::new("left()", Some("base()".into()), "right()", Locale::EnUs);

    let err = client
        .suggest_merge(ManualInvocation::cli_command("ai.suggest_merge"), &req)
        .unwrap_err();
    assert!(matches!(err, AiError::InvalidResponse(_)));
}

#[test]
fn summarize_diff_falls_back_gracefully_for_plain_text_model_reply() {
    let server = MockOpenAiServer::spawn_once(mock_chat_completion(
        "local-llama",
        "This diff renames foo() to bar() and updates two call sites.",
    ));
    let client = AiClient::new(base_config(&server.base_url, Some("sk-local")));
    let req = DiffSummaryRequest::new("-fn foo()\n+fn bar()", Locale::EnUs);

    let resp = client
        .summarize_diff(ManualInvocation::ui_click("ai.summarize_diff"), &req)
        .expect("plain-text fallback succeeds");
    assert_eq!(
        resp.overview,
        "This diff renames foo() to bar() and updates two call sites."
    );
    assert!(resp.semantic_highlights.is_empty());
    assert!(resp.risk_callouts.is_empty());
}

#[test]
fn credential_resolution_priority_and_env_fallback_over_http() {
    let server = MockOpenAiServer::spawn_sequence(vec![
        mock_chat_completion("gpt-4o-mini", "OK"),
        mock_chat_completion("gpt-4o-mini", "OK"),
        mock_chat_completion("gpt-4o-mini", "OK"),
    ]);

    // 1. Config api_key beats both env vars
    let c1 = AiClient::new(base_config(&server.base_url, Some("  sk-from-config  ")))
        .with_env_lookup(|k| match k {
            "LOVELYCOMPARE_AI_KEY" => Some("sk-from-lc-env".into()),
            "OPENAI_API_KEY" => Some("sk-from-openai-env".into()),
            _ => None,
        });
    let st1 = c1
        .test_connection(ManualInvocation::ui_click("ai.test_connection"))
        .expect("config key works");
    assert!(st1.ok);
    assert_eq!(st1.credential_source, CredentialSource::Config);
    assert_eq!(st1.message, "OK");

    // 2. LOVELYCOMPARE_AI_KEY beats OPENAI_API_KEY
    let c2 = AiClient::new(base_config(&server.base_url, None)).with_env_lookup(|k| match k {
        "LOVELYCOMPARE_AI_KEY" => Some("sk-from-lc-env".into()),
        "OPENAI_API_KEY" => Some("sk-from-openai-env".into()),
        _ => None,
    });
    let st2 = c2
        .test_connection(ManualInvocation::ui_click("ai.test_connection"))
        .expect("LOVELYCOMPARE_AI_KEY fallback works");
    assert_eq!(st2.credential_source, CredentialSource::EnvLovelyCompare);

    // 3. OPENAI_API_KEY fallback when LOVELYCOMPARE_AI_KEY is unset/blank
    let c3 = AiClient::new(base_config(&server.base_url, Some("   "))).with_env_lookup(|k| {
        match k {
            "LOVELYCOMPARE_AI_KEY" => Some("  ".into()),
            "OPENAI_API_KEY" => Some("sk-from-openai-env".into()),
            _ => None,
        }
    });
    let st3 = c3
        .test_connection(ManualInvocation::ui_click("ai.test_connection"))
        .expect("OPENAI_API_KEY fallback works");
    assert_eq!(st3.credential_source, CredentialSource::EnvOpenAi);

    // 4. Unconfigured fails locally with MissingApiKey (no network request made)
    let c4 = AiClient::new(base_config(&server.base_url, None)).with_env_lookup(|_| None);
    let err = c4
        .test_connection(ManualInvocation::ui_click("ai.test_connection"))
        .unwrap_err();
    assert!(matches!(
        err,
        AiError::MissingApiKey {
            primary: "LOVELYCOMPARE_AI_KEY",
            fallback: "OPENAI_API_KEY"
        }
    ));

    let captured = server.captured_requests();
    assert_eq!(captured.len(), 3);
    assert_eq!(
        captured[0].headers.get("authorization").map(String::as_str),
        Some("Bearer sk-from-config")
    );
    assert_eq!(
        captured[1].headers.get("authorization").map(String::as_str),
        Some("Bearer sk-from-lc-env")
    );
    assert_eq!(
        captured[2].headers.get("authorization").map(String::as_str),
        Some("Bearer sk-from-openai-env")
    );
}

#[test]
fn redaction_strips_secrets_before_wire_dispatch_and_preview_matches() {
    let secret_diff = concat!(
        "+Authorization: Bearer topsecret_bearer_token_987654\n",
        "+const API = \"sk-proj-abcdefghijklmnopqrstuvwxyz123456\";\n",
        "+password = \"MySuperSecretPass!\"\n",
        "+-----BEGIN PRIVATE KEY-----\n",
        "+MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCfake\n",
        "+-----END PRIVATE KEY-----\n"
    );

    let reply = serde_json::json!({
        "overview": "Removed hardcoded credentials",
        "semantic_highlights": ["Credential lines flagged"],
        "risk_callouts": []
    })
    .to_string();

    let server = MockOpenAiServer::spawn_once(mock_chat_completion("gpt-4o-mini", &reply));
    let client = AiClient::new(base_config(&server.base_url, Some("sk-auth-header")));

    let req = DiffSummaryRequest::new(secret_diff, Locale::EnUs).with_file_path(".env.example");

    // Inspect local-only redacted preview first (zero network calls)
    let preview = client.preview_diff_summary(&req).expect("preview succeeds");
    assert!(preview.redaction_count >= 4);
    assert!(!preview.truncated);
    assert!(!preview.user_prompt.contains("topsecret_bearer_token_987654"));
    assert!(!preview.user_prompt.contains("sk-proj-abcdefghijklmnopqrstuvwxyz123456"));
    assert!(!preview.user_prompt.contains("MySuperSecretPass!"));
    assert!(!preview.user_prompt.contains("MIIEvQIBADANBgkqhkiG9w0"));
    assert_eq!(server.captured_requests().len(), 0);

    // Now manually dispatch and confirm wire payload never contains raw secrets
    let resp = client
        .summarize_diff(
            ManualInvocation::from_user_action(
                InvocationSource::UiButtonClick,
                "ai.summarize_diff",
            ),
            &req,
        )
        .expect("summarize succeeds");
    assert_eq!(resp.redaction_count, preview.redaction_count);

    let captured = server.captured_requests();
    assert_eq!(captured.len(), 1);
    let wire_body = &captured[0].body;
    for leaked in [
        "topsecret_bearer_token_987654",
        "sk-proj-abcdefghijklmnopqrstuvwxyz123456",
        "MySuperSecretPass!",
        "MIIEvQIBADANBgkqhkiG9w0",
    ] {
        assert!(!wire_body.contains(leaked), "raw secret hit wire: {leaked}");
    }
    assert!(wire_body.contains("[REDACTED:BEARER_TOKEN]"));
    assert!(wire_body.contains("[REDACTED:API_KEY]"));
    assert!(wire_body.contains("[REDACTED:PASSWORD]"));
    assert!(wire_body.contains("[REDACTED:PRIVATE_KEY]"));
}

#[test]
fn http_error_codes_and_malformed_responses_return_typed_errors() {
    let server = MockOpenAiServer::spawn_sequence(vec![
        MockResponse::status_json(
            "401 Unauthorized",
            serde_json::json!({
                "error": {
                    "message": "Incorrect API key provided",
                    "type": "invalid_request_error",
                    "code": "invalid_api_key"
                }
            }),
        ),
        MockResponse::status_json(
            "429 Too Many Requests",
            serde_json::json!({
                "error": {
                    "message": "Rate limit reached for requests",
                    "type": "tokens"
                }
            }),
        )
        .with_header("Retry-After", "42"),
        MockResponse::status_json(
            "500 Internal Server Error",
            serde_json::json!({
                "error": {
                    "message": "Upstream worker crashed",
                    "type": "server_error",
                    "code": "internal_failure"
                }
            }),
        ),
        MockResponse {
            status_line: "502 Bad Gateway".into(),
            extra_headers: vec![("Content-Type".into(), "text/plain".into())],
            body: "Bad Gateway from reverse proxy".into(),
            delay: None,
        },
        MockResponse::ok_json(serde_json::json!({
            "id": "chatcmpl-empty",
            "choices": []
        })),
    ]);

    let client = AiClient::new(base_config(&server.base_url, Some("sk-key")));

    // 401 Unauthorized
    let e401 = client
        .test_connection(ManualInvocation::ui_click("test"))
        .unwrap_err();
    assert!(
        matches!(e401, AiError::Unauthorized { status: 401, ref message } if message.contains("Incorrect API key")),
        "unexpected 401 error: {e401:?}"
    );

    // 429 RateLimited + Retry-After
    let e429 = client
        .test_connection(ManualInvocation::ui_click("test"))
        .unwrap_err();
    assert!(
        matches!(
            e429,
            AiError::RateLimited {
                status: 429,
                retry_after_secs: Some(42),
                ..
            }
        ),
        "unexpected 429 error: {e429:?}"
    );

    // 500 structured OpenAI error
    let e500 = client
        .test_connection(ManualInvocation::ui_click("test"))
        .unwrap_err();
    assert!(
        matches!(
            e500,
            AiError::ApiError {
                status: 500,
                code: Some(ref code),
                error_type: Some(ref ty),
                ref message
            } if code == "internal_failure" && ty == "server_error" && message.contains("Upstream")
        ),
        "unexpected 500 error: {e500:?}"
    );

    // 502 plain text body
    let e502 = client
        .test_connection(ManualInvocation::ui_click("test"))
        .unwrap_err();
    assert!(
        matches!(
            e502,
            AiError::ApiError {
                status: 502,
                code: None,
                ref message,
                ..
            } if message.contains("Bad Gateway")
        ),
        "unexpected 502 error: {e502:?}"
    );

    // 200 OK with empty choices
    let empty_choices = client
        .test_connection(ManualInvocation::ui_click("test"))
        .unwrap_err();
    assert!(matches!(empty_choices, AiError::InvalidResponse(_)));
}

#[test]
fn privacy_guards_block_oversized_disabled_empty_and_bad_config_before_network() {
    let mut cfg = base_config("http://127.0.0.1:9/v1", Some("sk-key"));
    cfg.enabled = false;
    let disabled_client = AiClient::new(cfg);
    assert!(matches!(
        disabled_client.test_connection(ManualInvocation::ui_click("test")),
        Err(AiError::Disabled)
    ));

    let client = AiClient::new(base_config("http://127.0.0.1:9/v1", Some("sk-key")))
        .with_max_context_bytes(128);
    let oversized_req = DiffSummaryRequest::new("+".repeat(512), Locale::EnUs);
    assert!(matches!(
        client.summarize_diff(ManualInvocation::ui_click("sum"), &oversized_req),
        Err(AiError::PayloadTooLarge { max_bytes: 128, .. })
    ));

    let empty_diff = DiffSummaryRequest::new("   \n\t ", Locale::ZhCn);
    assert!(matches!(
        client.summarize_diff(ManualInvocation::ui_click("sum"), &empty_diff),
        Err(AiError::EmptyInput {
            field: "diff_snippet"
        })
    ));

    let empty_merge = MergeAdviceRequest::new("  ", None, "\n", Locale::ZhCn);
    assert!(matches!(
        client.suggest_merge(ManualInvocation::ui_click("merge"), &empty_merge),
        Err(AiError::EmptyInput {
            field: "conflict_snippet"
        })
    ));

    // Endpoint normalization checks
    assert_eq!(
        chat_completions_endpoint("https://api.openai.com/v1").unwrap(),
        "https://api.openai.com/v1/chat/completions"
    );
    assert_eq!(
        chat_completions_endpoint("https://api.openai.com/v1/").unwrap(),
        "https://api.openai.com/v1/chat/completions"
    );
    assert_eq!(
        chat_completions_endpoint("https://api.openai.com/v1/chat/completions").unwrap(),
        "https://api.openai.com/v1/chat/completions"
    );
    assert!(matches!(
        chat_completions_endpoint("ftp://bad.example.com"),
        Err(AiError::InvalidBaseUrl { .. })
    ));
}

#[test]
fn truncate_oversized_mode_dispatches_within_budget() {
    let reply = serde_json::json!({
        "overview": "Truncated payload summarized",
        "semantic_highlights": [],
        "risk_callouts": []
    })
    .to_string();
    let server = MockOpenAiServer::spawn_once(mock_chat_completion("gpt-4o-mini", &reply));

    let privacy = PrivacyOptions {
        max_context_bytes: 180,
        redact_secrets: true,
        truncate_oversized: true,
    };
    let client =
        AiClient::with_privacy_options(base_config(&server.base_url, Some("sk-key")), privacy);
    let big_req = DiffSummaryRequest::new("let x = \"中文测试数据\";\n".repeat(30), Locale::ZhCn);

    let preview = client.preview_diff_summary(&big_req).unwrap();
    assert!(preview.truncated);
    assert!(preview.payload_bytes <= 180);

    let resp = client
        .summarize_diff(ManualInvocation::ui_click("sum"), &big_req)
        .expect("truncated dispatch succeeds");
    assert_eq!(resp.overview, "Truncated payload summarized");
}

#[test]
fn timeout_error_is_typed_when_server_stalls() {
    let server = MockOpenAiServer::spawn_once(
        mock_chat_completion("gpt-4o-mini", "OK").with_delay(Duration::from_secs(3)),
    );
    let mut cfg = base_config(&server.base_url, Some("sk-key"));
    cfg.timeout_secs = 1;
    let client = AiClient::new(cfg);

    let err = client
        .test_connection(ManualInvocation::ui_click("test"))
        .unwrap_err();
    assert!(
        matches!(err, AiError::Timeout { timeout_secs: 1, .. }),
        "expected Timeout error, got: {err:?}"
    );
}

#[test]
fn suggest_merge_zh_localization_redaction_and_preview() {
    let zh_reply = serde_json::json!({
        "merged_code": "let token = env::var(\"API_TOKEN\")?;",
        "explanation": "采用环境变量读取，同时移除硬编码密钥并保留两侧校验逻辑。",
        "suggested_strategy": "take_right",
        "warnings": ["部署前请确认环境变量 API_TOKEN 已配置。"]
    })
    .to_string();

    let server = MockOpenAiServer::spawn_once(mock_chat_completion("deepseek-chat", &zh_reply));
    let client = AiClient::new(base_config(&server.base_url, Some("sk-zh-merge")));

    let req = MergeAdviceRequest::new(
        "let token = \"sk-ant-1234567890abcdefghijklmnop\";",
        Some("let token = \"\";".into()),
        "let token = env::var(\"API_TOKEN\")?;",
        Locale::ZhCn,
    )
    .with_file_path("src/auth.rs")
    .with_language("rust");

    let preview = client.preview_merge_advice(&req).expect("merge preview ok");
    assert_eq!(preview.redaction_count, 1);
    assert!(preview.system_prompt.contains("简体中文"));
    assert!(preview.user_prompt.contains("左侧 (Ours):"));
    assert!(preview.user_prompt.contains("共同基准 (Base):"));
    assert!(preview.user_prompt.contains("右侧 (Theirs):"));
    assert!(!preview.user_prompt.contains("sk-ant-1234567890abcdefghijklmnop"));

    let resp = client
        .suggest_merge(ManualInvocation::command_palette("ai.suggest_merge"), &req)
        .expect("zh suggest_merge succeeds");
    assert_eq!(resp.suggested_strategy, MergeStrategy::TakeRight);
    assert_eq!(resp.redaction_count, 1);
    assert!(resp.explanation.contains("环境变量"));

    let captured = server.captured_requests();
    assert_eq!(captured.len(), 1);
    assert!(!captured[0].body.contains("sk-ant-1234567890abcdefghijklmnop"));
    assert!(captured[0].body.contains("[REDACTED:API_KEY]"));
}

#[test]
fn network_refused_and_invalid_model_and_403_return_typed_errors() {
    // 1. Empty model fails locally
    let mut bad_model_cfg = base_config("http://127.0.0.1:9/v1", Some("sk-key"));
    bad_model_cfg.model = "   ".into();
    let bad_model_client = AiClient::new(bad_model_cfg);
    assert!(matches!(
        bad_model_client.test_connection(ManualInvocation::ui_click("test")),
        Err(AiError::InvalidModel)
    ));

    // 2. 403 Forbidden maps to Unauthorized
    let server = MockOpenAiServer::spawn_once(MockResponse::status_json(
        "403 Forbidden",
        serde_json::json!({
            "error": {
                "message": "Organization lacks access to requested model"
            }
        }),
    ));
    let client = AiClient::new(base_config(&server.base_url, Some("sk-key")));
    let err403 = client
        .test_connection(ManualInvocation::ui_click("test"))
        .unwrap_err();
    assert!(matches!(
        err403,
        AiError::Unauthorized { status: 403, ref message } if message.contains("lacks access")
    ));

    // 3. Connection refused to an immediately-closed loopback port maps to AiError::Network
    let ephemeral = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    let closed_addr = ephemeral.local_addr().unwrap();
    drop(ephemeral);

    let refused_client = AiClient::new(base_config(&format!("http://{closed_addr}/v1"), Some("sk-key")));
    let net_err = refused_client
        .test_connection(ManualInvocation::ui_click("test"))
        .unwrap_err();
    assert!(
        matches!(net_err, AiError::Network(_)),
        "expected Network error on refused port, got: {net_err:?}"
    );
}

#[test]
fn ollama_offline_preset_discovers_api_tags_and_runs_with_zero_api_key() {
    let summary_reply = serde_json::json!({
        "overview": "Offline Ollama summary completed locally.",
        "semantic_highlights": ["Switched timeout default"],
        "risk_callouts": []
    })
    .to_string();
    let merge_reply = serde_json::json!({
        "merged_code": "const TIMEOUT: u64 = 30;",
        "explanation": "Preserved safer offline timeout.",
        "suggested_strategy": "take_right",
        "warnings": []
    })
    .to_string();

    let server = MockOpenAiServer::spawn_sequence(vec![
        MockResponse::ok_json(serde_json::json!({
            "models": [
                { "name": "qwen2.5-coder:7b", "size": 4_600_000_000u64 },
                { "name": "deepseek-coder-v2:16b", "size": 8_900_000_000u64 },
                { "name": "qwen2.5-coder:7b", "size": 4_600_000_000u64 }
            ]
        })),
        mock_chat_completion("qwen2.5-coder:7b", &summary_reply),
        mock_chat_completion("qwen2.5-coder:7b", &merge_reply),
    ]);

    let mut cfg = AiConfig::ollama_default();
    cfg.base_url = server.base_url.clone();
    assert!(cfg.is_local_offline());
    assert!(cfg.api_key.is_none());

    // Even if cloud env keys exist, offline preset must NOT fail or leak cloud keys to localhost.
    let client = AiClient::new(cfg).with_env_lookup(|_| Some("sk-cloud-should-not-leak".into()));

    let models = client
        .list_local_models(ManualInvocation::ui_click("settings.ai.list_models"))
        .expect("ollama /api/tags discovery succeeds");
    assert_eq!(models, vec!["qwen2.5-coder:7b", "deepseek-coder-v2:16b"]);

    let diff_req = DiffSummaryRequest::new("-const T = 5;\n+const T = 30;", Locale::EnUs);
    let summary = client
        .summarize_diff(ManualInvocation::ui_click("ai.summarize_diff"), &diff_req)
        .expect("zero-key offline summarize succeeds");
    assert_eq!(summary.overview, "Offline Ollama summary completed locally.");

    let merge_req = MergeAdviceRequest::new(
        "const TIMEOUT: u64 = 15;",
        Some("const TIMEOUT: u64 = 5;".into()),
        "const TIMEOUT: u64 = 30;",
        Locale::EnUs,
    );
    let advice = client
        .suggest_merge(ManualInvocation::ui_click("merge.ai_suggest"), &merge_req)
        .expect("zero-key offline merge advice succeeds");
    assert_eq!(advice.merged_code, "const TIMEOUT: u64 = 30;");

    let captured = server.captured_requests();
    assert_eq!(captured.len(), 3);
    assert_eq!(captured[0].method, "GET");
    assert_eq!(captured[0].path, "/api/tags");
    assert!(!captured[0].headers.contains_key("authorization"));
    assert_eq!(captured[1].method, "POST");
    assert_eq!(captured[1].path, "/v1/chat/completions");
    assert!(!captured[1].headers.contains_key("authorization"));
    assert_eq!(captured[2].method, "POST");
    assert!(!captured[2].headers.contains_key("authorization"));
}

#[test]
fn lm_studio_offline_preset_discovers_v1_models_and_supports_optional_key() {
    let server = MockOpenAiServer::spawn_sequence(vec![
        MockResponse::ok_json(serde_json::json!({
            "object": "list",
            "data": [
                { "id": "qwen2.5-coder-14b-instruct", "object": "model" },
                { "id": "llama-3.1-8b-instruct", "object": "model" }
            ]
        })),
        mock_chat_completion("qwen2.5-coder-14b-instruct", "OK"),
        mock_chat_completion("qwen2.5-coder-14b-instruct", "OK"),
    ]);

    let mut cfg = AiConfig::lm_studio_default();
    cfg.base_url = server.base_url.clone();
    cfg.model = "qwen2.5-coder-14b-instruct".into();
    assert!(cfg.is_local_offline());

    let client_no_key = AiClient::new(cfg.clone()).with_env_lookup(|_| None);
    let models = client_no_key
        .list_local_models(ManualInvocation::ui_click("settings.ai.list_models"))
        .expect("lm studio /v1/models discovery succeeds");
    assert_eq!(
        models,
        vec!["qwen2.5-coder-14b-instruct", "llama-3.1-8b-instruct"]
    );

    let st_no_key = client_no_key
        .test_connection(ManualInvocation::ui_click("settings.ai.test"))
        .expect("zero-key lm studio test_connection succeeds");
    assert!(st_no_key.ok);

    // Optional explicit api_key in local mode IS forwarded if user configured a local proxy token.
    cfg.api_key = Some("lm-local-token".into());
    let client_with_key = AiClient::new(cfg);
    let st_key = client_with_key
        .test_connection(ManualInvocation::ui_click("settings.ai.test"))
        .expect("optional key lm studio test_connection succeeds");
    assert!(st_key.ok);

    let captured = server.captured_requests();
    assert_eq!(captured.len(), 3);
    assert_eq!(captured[0].method, "GET");
    assert_eq!(captured[0].path, "/v1/models");
    assert!(!captured[0].headers.contains_key("authorization"));
    assert!(!captured[1].headers.contains_key("authorization"));
    assert_eq!(
        captured[2].headers.get("authorization").map(String::as_str),
        Some("Bearer lm-local-token")
    );
}

#[test]
fn offline_presets_reject_non_localhost_endpoints_before_any_network_call() {
    for (mut cfg, label) in [
        (AiConfig::ollama_default(), "ollama-cloud"),
        (AiConfig::lm_studio_default(), "lmstudio-lan"),
    ] {
        cfg.base_url = if label == "ollama-cloud" {
            "https://api.openai.com/v1".into()
        } else {
            "http://192.168.1.50:1234/v1".into()
        };
        let client = AiClient::new(cfg);

        let err_models = client
            .list_local_models(ManualInvocation::ui_click("list"))
            .unwrap_err();
        assert!(
            matches!(err_models, AiError::InvalidBaseUrl { ref reason, .. } if reason.contains("localhost")),
            "{label} list_local_models must reject non-localhost, got {err_models:?}"
        );

        let err_conn = client
            .test_connection(ManualInvocation::ui_click("conn"))
            .unwrap_err();
        assert!(matches!(err_conn, AiError::InvalidBaseUrl { .. }));

        let diff_req = DiffSummaryRequest::new("-a\n+b", Locale::EnUs);
        let err_diff = client
            .summarize_diff(ManualInvocation::ui_click("diff"), &diff_req)
            .unwrap_err();
        assert!(matches!(err_diff, AiError::InvalidBaseUrl { .. }));

        let merge_req = MergeAdviceRequest::new("a", None, "b", Locale::EnUs);
        let err_merge = client
            .suggest_merge(ManualInvocation::ui_click("merge"), &merge_req)
            .unwrap_err();
        assert!(matches!(err_merge, AiError::InvalidBaseUrl { .. }));
    }

    // Regression: URL userinfo (`@`), bracket suffix, and subdomain spoofing must never bypass
    // the offline loopback guard.
    for spoofed in [
        "http://localhost:11434@attacker.example/v1",
        "http://127.0.0.1@attacker.example/v1",
        "http://[::1]@attacker.example/v1",
        "http://[::1].attacker.example/v1",
        "http://[::1]:11434.attacker.example/v1",
        "http://localhost.attacker.example/v1",
        "http://localhost:notaport/v1",
        "http://127.0.0.1:99999/v1",
    ] {
        assert!(
            !lc_ai::is_loopback_base_url(spoofed),
            "spoofed URL must be rejected: {spoofed}"
        );
        let mut cfg = AiConfig::ollama_default();
        cfg.base_url = spoofed.into();
        let client = AiClient::new(cfg);
        assert!(
            matches!(
                client.list_local_models(ManualInvocation::ui_click("list")),
                Err(AiError::InvalidBaseUrl { .. })
            ),
            "offline guard must block spoofed URL: {spoofed}"
        );
    }

    // Valid loopback endpoints remain accepted
    for valid in [
        "http://127.0.0.1:11434/v1",
        "http://localhost:1234/v1",
        "http://localhost/v1",
        "http://[::1]:11434/v1",
        "http://[::1]/v1",
    ] {
        assert!(
            lc_ai::is_loopback_base_url(valid),
            "valid loopback URL must be accepted: {valid}"
        );
    }
}
