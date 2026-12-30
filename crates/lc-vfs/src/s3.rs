//! Pure-Rust S3 / Aliyun OSS / MinIO / Cloudflare R2 object storage VFS provider (`s3://`)
//! implementing **AWS Signature Version 4** (`hmac` + `sha2`) over `ureq` + `rustls` and
//! `roxmltree` XML parsing.
//!
//! Supports `ListObjectsV2`, `HeadObject`, `GetObject`, `PutObject`, `DeleteObject`,
//! and copy+delete `rename`.

use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use chrono::{DateTime, Utc};
use hmac::{Hmac, KeyInit, Mac};
use lc_core::{VfsScheme, VfsUri};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use sha2::{Digest, Sha256};
use ureq::Agent;
use ureq::tls::{TlsConfig, TlsProvider};

use crate::error::{VfsError, VfsResult};
use crate::provider::{
    DeletePolicy, VfsCapabilities, VfsDirEntry, VfsMetadata, VfsProvider,
};

type HmacSha256 = Hmac<Sha256>;
type S3RawResponse = (u16, Vec<(String, String)>, Vec<u8>);

/// RFC 3986 unreserved characters (`A-Z`, `a-z`, `0-9`, `-`, `_`, `.`, `~`) for AWS SigV4 encoding.
const AWS_SIGV4_ENCODE_SET: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~');

/// Configuration for [`S3Fs`] covering AWS S3, MinIO, Aliyun OSS, and Cloudflare R2.
#[derive(Debug, Clone)]
pub struct S3Config {
    pub access_key_id: Option<String>,
    pub secret_access_key: Option<String>,
    pub session_token: Option<String>,
    pub region: String,
    pub endpoint: Option<String>,
    /// Use path-style URLs (`{endpoint}/{bucket}/{key}`) rather than virtual-hosted style.
    /// Automatically used whenever a custom `endpoint` is specified.
    pub force_path_style: bool,
    pub timeout_secs: u64,
}

impl Default for S3Config {
    fn default() -> Self {
        let region = std::env::var("AWS_REGION")
            .or_else(|_| std::env::var("AWS_DEFAULT_REGION"))
            .unwrap_or_else(|_| "us-east-1".to_string());
        let endpoint = std::env::var("AWS_ENDPOINT_URL")
            .or_else(|_| std::env::var("S3_ENDPOINT_URL"))
            .ok()
            .filter(|s| !s.trim().is_empty());
        Self {
            access_key_id: None,
            secret_access_key: None,
            session_token: None,
            region,
            endpoint,
            force_path_style: true,
            timeout_secs: 30,
        }
    }
}

/// Signed AWS Signature Version 4 headers emitted for an S3 HTTP request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigV4Headers {
    pub host: String,
    pub amz_date: String,
    pub content_sha256: String,
    pub authorization: String,
    pub session_token: Option<String>,
}

/// Compute AWS Signature Version 4 headers for an S3 request.
#[allow(clippy::too_many_arguments)]
pub fn sign_aws_v4(
    method: &str,
    host: &str,
    canonical_uri: &str,
    query_params: &[(&str, &str)],
    extra_headers: &[(&str, &str)],
    payload: &[u8],
    access_key: &str,
    secret_key: &str,
    session_token: Option<&str>,
    region: &str,
    now: DateTime<Utc>,
) -> VfsResult<SigV4Headers> {
    let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
    let date_stamp = now.format("%Y%m%d").to_string();
    let payload_hash = sha256_hex(payload);

    // Canonical query string sorted by encoded parameter name, then encoded value.
    let mut encoded_query: Vec<(String, String)> = query_params
        .iter()
        .map(|&(k, v)| (aws_uri_encode(k), aws_uri_encode(v)))
        .collect();
    encoded_query.sort();
    let canonical_query = encoded_query
        .into_iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&");

    // Canonical headers sorted lexicographically by lowercase header name.
    let mut header_map: BTreeMap<String, String> = BTreeMap::new();
    header_map.insert("host".to_string(), host.trim().to_string());
    header_map.insert("x-amz-content-sha256".to_string(), payload_hash.clone());
    header_map.insert("x-amz-date".to_string(), amz_date.clone());
    if let Some(tok) = session_token.filter(|s| !s.is_empty()) {
        header_map.insert("x-amz-security-token".to_string(), tok.trim().to_string());
    }
    for &(k, v) in extra_headers {
        header_map.insert(k.trim().to_ascii_lowercase(), collapse_spaces(v));
    }

    let mut canonical_headers = String::new();
    let mut signed_headers_list = Vec::with_capacity(header_map.len());
    for (k, v) in &header_map {
        canonical_headers.push_str(k);
        canonical_headers.push(':');
        canonical_headers.push_str(v);
        canonical_headers.push('\n');
        signed_headers_list.push(k.as_str());
    }
    let signed_headers = signed_headers_list.join(";");

    let canonical_request = format!(
        "{method}\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\n{payload_hash}"
    );
    let canonical_request_hash = sha256_hex(canonical_request.as_bytes());
    let credential_scope = format!("{date_stamp}/{region}/s3/aws4_request");
    let string_to_sign =
        format!("AWS4-HMAC-SHA256\n{amz_date}\n{credential_scope}\n{canonical_request_hash}");

    let k_date = hmac_sha256(format!("AWS4{secret_key}").as_bytes(), date_stamp.as_bytes())?;
    let k_region = hmac_sha256(&k_date, region.as_bytes())?;
    let k_service = hmac_sha256(&k_region, b"s3")?;
    let k_signing = hmac_sha256(&k_service, b"aws4_request")?;
    let signature = hex::encode(hmac_sha256(&k_signing, string_to_sign.as_bytes())?);

    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={access_key}/{credential_scope}, SignedHeaders={signed_headers}, Signature={signature}"
    );

    Ok(SigV4Headers {
        host: host.trim().to_string(),
        amz_date,
        content_sha256: payload_hash,
        authorization,
        session_token: session_token.map(ToString::to_string),
    })
}

/// Pure-Rust S3-compatible (`s3://`) virtual filesystem provider.
#[derive(Clone)]
pub struct S3Fs {
    config: S3Config,
    agent: Arc<OnceLock<Agent>>,
}

impl Default for S3Fs {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for S3Fs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("S3Fs")
            .field("region", &self.config.region)
            .field("endpoint", &self.config.endpoint)
            .field("force_path_style", &self.config.force_path_style)
            .finish()
    }
}

impl S3Fs {
    pub fn new() -> Self {
        Self::with_config(S3Config::default())
    }

    pub fn with_config(config: S3Config) -> Self {
        Self {
            config,
            agent: Arc::new(OnceLock::new()),
        }
    }

    fn agent(&self) -> &Agent {
        self.agent.get_or_init(|| {
            let timeout_secs = self.config.timeout_secs.max(1);
            let tls_config = TlsConfig::builder()
                .provider(TlsProvider::Rustls)
                .unversioned_rustls_crypto_provider(crate::ftp::shared_ring_crypto_provider())
                .build();
            Agent::config_builder()
                .tls_config(tls_config)
                .http_status_as_error(false)
                .timeout_global(Some(Duration::from_secs(timeout_secs)))
                .build()
                .into()
        })
    }

    pub fn with_credentials(
        mut self,
        access_key_id: impl Into<String>,
        secret_access_key: impl Into<String>,
    ) -> Self {
        self.config.access_key_id = Some(access_key_id.into());
        self.config.secret_access_key = Some(secret_access_key.into());
        self
    }

    pub fn with_endpoint(mut self, endpoint: impl Into<String>) -> Self {
        self.config.endpoint = Some(endpoint.into());
        self.config.force_path_style = true;
        self
    }

    pub fn with_region(mut self, region: impl Into<String>) -> Self {
        self.config.region = region.into();
        self
    }

    fn extract(uri: &VfsUri) -> VfsResult<(&str, &str, Option<&str>)> {
        match uri {
            VfsUri::S3 {
                bucket,
                key,
                endpoint,
            } => Ok((bucket.as_str(), key.as_str(), endpoint.as_deref())),
            other => Err(VfsError::InvalidUri(format!(
                "S3Fs only handles s3:// URIs, got {other}"
            ))),
        }
    }

    fn resolve_credentials(&self) -> Option<(String, String, Option<String>)> {
        let access = self
            .config
            .access_key_id
            .clone()
            .or_else(|| std::env::var("AWS_ACCESS_KEY_ID").ok())
            .filter(|s| !s.trim().is_empty())?;
        let secret = self
            .config
            .secret_access_key
            .clone()
            .or_else(|| std::env::var("AWS_SECRET_ACCESS_KEY").ok())
            .filter(|s| !s.trim().is_empty())?;
        let token = self
            .config
            .session_token
            .clone()
            .or_else(|| std::env::var("AWS_SESSION_TOKEN").ok())
            .filter(|s| !s.trim().is_empty());
        Some((access, secret, token))
    }

    fn build_request_target(
        &self,
        bucket: &str,
        key: &str,
        uri_endpoint: Option<&str>,
    ) -> VfsResult<(String, String, String)> {
        let custom_ep = uri_endpoint.or(self.config.endpoint.as_deref());
        let (scheme, host, base_path) = if let Some(ep) = custom_ep {
            parse_endpoint_parts(ep)?
        } else if self.config.force_path_style {
            (
                "https".to_string(),
                format!("s3.{}.amazonaws.com", self.config.region),
                String::new(),
            )
        } else {
            (
                "https".to_string(),
                format!("{bucket}.s3.{}.amazonaws.com", self.config.region),
                String::new(),
            )
        };

        let use_path_style = custom_ep.is_some() || self.config.force_path_style;
        let mut segments = Vec::new();
        for seg in base_path.trim_matches('/').split('/').filter(|s| !s.is_empty()) {
            segments.push(aws_uri_encode(seg));
        }
        if use_path_style {
            segments.push(aws_uri_encode(bucket));
        }
        let clean_key = key.trim_start_matches('/');
        if !clean_key.is_empty() {
            for seg in clean_key.split('/') {
                segments.push(aws_uri_encode(seg));
            }
        }
        let canonical_uri = if segments.is_empty() {
            "/".to_string()
        } else {
            format!("/{}", segments.join("/"))
        };
        let url_base = format!("{scheme}://{host}{canonical_uri}");
        Ok((url_base, host, canonical_uri))
    }

    #[allow(clippy::too_many_arguments)]
    fn send_s3_request(
        &self,
        method: &str,
        bucket: &str,
        key: &str,
        uri_endpoint: Option<&str>,
        query_params: &[(&str, &str)],
        extra_headers: &[(&str, &str)],
        payload: &[u8],
    ) -> VfsResult<S3RawResponse> {
        let (url_base, host, canonical_uri) =
            self.build_request_target(bucket, key, uri_endpoint)?;

        let mut encoded_query: Vec<(String, String)> = query_params
            .iter()
            .map(|&(k, v)| (aws_uri_encode(k), aws_uri_encode(v)))
            .collect();
        encoded_query.sort();
        let query_str = encoded_query
            .into_iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join("&");

        let full_url = if query_str.is_empty() {
            url_base
        } else {
            format!("{url_base}?{query_str}")
        };

        let mut builder = ureq::http::Request::builder()
            .method(method)
            .uri(&full_url)
            .header("Host", &host)
            .header("User-Agent", concat!("LovelyCompare/", env!("CARGO_PKG_VERSION")));

        for &(k, v) in extra_headers {
            builder = builder.header(k, v);
        }

        if let Some((access, secret, token)) = self.resolve_credentials() {
            let sig = sign_aws_v4(
                method,
                &host,
                &canonical_uri,
                query_params,
                extra_headers,
                payload,
                &access,
                &secret,
                token.as_deref(),
                &self.config.region,
                Utc::now(),
            )?;
            builder = builder
                .header("x-amz-date", &sig.amz_date)
                .header("x-amz-content-sha256", &sig.content_sha256)
                .header("Authorization", &sig.authorization);
            if let Some(tok) = sig.session_token {
                builder = builder.header("x-amz-security-token", tok);
            }
        }

        let req = builder
            .body(payload)
            .map_err(|e| VfsError::S3(format!("failed to build S3 {method} '{full_url}': {e}")))?;

        let mut resp = self
            .agent()
            .run(req)
            .map_err(|e| VfsError::S3(format!("S3 {method} '{full_url}' transport error: {e}")))?;

        let status = resp.status().as_u16();
        let headers: Vec<(String, String)> = resp
            .headers()
            .iter()
            .filter_map(|(k, v)| {
                v.to_str()
                    .ok()
                    .map(|val| (k.as_str().to_ascii_lowercase(), val.to_string()))
            })
            .collect();
        let bytes = resp
            .body_mut()
            .read_to_vec()
            .map_err(|e| VfsError::S3(format!("S3 {method} '{full_url}' body read error: {e}")))?;

        Ok((status, headers, bytes))
    }

    fn list_objects_page(
        &self,
        bucket: &str,
        prefix: &str,
        uri_endpoint: Option<&str>,
        continuation_token: Option<&str>,
        max_keys: Option<&str>,
    ) -> VfsResult<ListObjectsPage> {
        let mut params: Vec<(&str, &str)> = vec![("delimiter", "/"), ("list-type", "2")];
        if !prefix.is_empty() {
            params.push(("prefix", prefix));
        }
        if let Some(tok) = continuation_token {
            params.push(("continuation-token", tok));
        }
        if let Some(mk) = max_keys {
            params.push(("max-keys", mk));
        }

        let (status, _headers, body) =
            self.send_s3_request("GET", bucket, "", uri_endpoint, &params, &[], &[])?;

        match status {
            200 => {
                let xml = String::from_utf8_lossy(&body);
                parse_list_objects_v2_xml(&xml)
            }
            404 => Err(VfsError::NotFound(format!("s3://{bucket}/{prefix}"))),
            401 | 403 => Err(VfsError::S3(format!(
                "S3 ListObjectsV2 access denied (HTTP {status}) for bucket '{bucket}'"
            ))),
            other => Err(VfsError::S3(format!(
                "S3 ListObjectsV2 failed with HTTP {other} for bucket '{bucket}'"
            ))),
        }
    }
}

impl VfsProvider for S3Fs {
    fn scheme(&self) -> VfsScheme {
        VfsScheme::S3
    }

    fn capabilities(&self) -> VfsCapabilities {
        VfsCapabilities {
            read: true,
            write: true,
            create_dir: true,
            delete: true,
            recycle_bin: false,
            rename: true,
            preserve_mtime: false,
            supports_streaming_read: false,
        }
    }

    fn list_dir(&self, uri: &VfsUri) -> VfsResult<Vec<VfsDirEntry>> {
        let (bucket, key, endpoint) = Self::extract(uri)?;
        let clean = key.trim_matches('/');
        let prefix = if clean.is_empty() {
            String::new()
        } else {
            format!("{clean}/")
        };

        let mut entries_map: BTreeMap<String, VfsDirEntry> = BTreeMap::new();
        let mut token: Option<String> = None;

        loop {
            let page =
                self.list_objects_page(bucket, &prefix, endpoint, token.as_deref(), None)?;

            for cp in page.common_prefixes {
                let trimmed = cp.trim_end_matches('/');
                let rel = trimmed.strip_prefix(&prefix).unwrap_or(trimmed);
                let name = rel.trim_matches('/').to_string();
                if name.is_empty() {
                    continue;
                }
                let mut meta = VfsMetadata::dir(None);
                meta.is_hidden = name.starts_with('.');
                entries_map.insert(
                    name.clone(),
                    VfsDirEntry {
                        name,
                        uri: VfsUri::s3_with_endpoint(
                            bucket,
                            trimmed,
                            endpoint.map(ToString::to_string),
                        ),
                        metadata: meta,
                    },
                );
            }

            for obj in page.objects {
                if obj.key == prefix || obj.key.ends_with('/') {
                    continue;
                }
                let rel = obj.key.strip_prefix(&prefix).unwrap_or(&obj.key);
                if rel.is_empty() || rel.contains('/') {
                    continue;
                }
                let name = rel.to_string();
                let mut meta = VfsMetadata::file(obj.size, obj.last_modified);
                meta.is_hidden = name.starts_with('.');
                entries_map.insert(
                    name.clone(),
                    VfsDirEntry {
                        name,
                        uri: VfsUri::s3_with_endpoint(
                            bucket,
                            &obj.key,
                            endpoint.map(ToString::to_string),
                        ),
                        metadata: meta,
                    },
                );
            }

            if page.is_truncated
                && let Some(next_tok) = page.next_continuation_token
            {
                token = Some(next_tok);
            } else {
                break;
            }
        }

        let mut result: Vec<VfsDirEntry> = entries_map.into_values().collect();
        result.sort_by(|a, b| {
            b.metadata
                .is_dir()
                .cmp(&a.metadata.is_dir())
                .then_with(|| crate::archive::cmp_name_case_insensitive(&a.name, &b.name))
        });
        Ok(result)
    }

    fn stat(&self, uri: &VfsUri) -> VfsResult<VfsMetadata> {
        let (bucket, key, endpoint) = Self::extract(uri)?;
        let clean = key.trim_matches('/');
        if clean.is_empty() {
            return Ok(VfsMetadata::dir(None));
        }

        let (status, headers, _body) =
            self.send_s3_request("HEAD", bucket, clean, endpoint, &[], &[], &[])?;
        match status {
            200 => {
                let size = headers
                    .iter()
                    .find(|(k, _)| k == "content-length")
                    .and_then(|(_, v)| v.trim().parse::<u64>().ok())
                    .unwrap_or(0);
                let modified = headers
                    .iter()
                    .find(|(k, _)| k == "last-modified")
                    .and_then(|(_, v)| parse_s3_timestamp(v.trim()));
                let mut meta = VfsMetadata::file(size, modified);
                meta.is_hidden = clean
                    .rsplit('/')
                    .next()
                    .is_some_and(|n| n.starts_with('.'));
                Ok(meta)
            }
            404 => {
                let prefix = format!("{clean}/");
                let page = self.list_objects_page(bucket, &prefix, endpoint, None, Some("1"))?;
                if !page.objects.is_empty() || !page.common_prefixes.is_empty() {
                    let mut meta = VfsMetadata::dir(None);
                    meta.is_hidden = clean
                        .rsplit('/')
                        .next()
                        .is_some_and(|n| n.starts_with('.'));
                    Ok(meta)
                } else {
                    Err(VfsError::NotFound(uri.to_string()))
                }
            }
            401 | 403 => Err(VfsError::S3(format!(
                "S3 HeadObject access denied (HTTP {status}) for '{uri}'"
            ))),
            other => Err(VfsError::S3(format!(
                "S3 HeadObject failed with HTTP {other} for '{uri}'"
            ))),
        }
    }

    fn read_bytes(&self, uri: &VfsUri) -> VfsResult<Vec<u8>> {
        let (bucket, key, endpoint) = Self::extract(uri)?;
        let clean = key.trim_matches('/');
        if clean.is_empty() {
            return Err(VfsError::NotAFile(uri.to_string()));
        }
        let (status, _headers, body) =
            self.send_s3_request("GET", bucket, clean, endpoint, &[], &[], &[])?;
        match status {
            200..=299 => Ok(body),
            404 => Err(VfsError::NotFound(uri.to_string())),
            401 | 403 => Err(VfsError::S3(format!(
                "S3 GetObject access denied (HTTP {status}) for '{uri}'"
            ))),
            other => Err(VfsError::S3(format!(
                "S3 GetObject failed with HTTP {other} for '{uri}'"
            ))),
        }
    }

    fn write_bytes(&self, uri: &VfsUri, data: &[u8]) -> VfsResult<()> {
        let (bucket, key, endpoint) = Self::extract(uri)?;
        let clean = key.trim_matches('/');
        if clean.is_empty() {
            return Err(VfsError::NotAFile(uri.to_string()));
        }
        let (status, _headers, _body) = self.send_s3_request(
            "PUT",
            bucket,
            clean,
            endpoint,
            &[],
            &[("content-type", "application/octet-stream")],
            data,
        )?;
        match status {
            200..=299 => Ok(()),
            401 | 403 => Err(VfsError::S3(format!(
                "S3 PutObject access denied (HTTP {status}) for '{uri}'"
            ))),
            other => Err(VfsError::S3(format!(
                "S3 PutObject failed with HTTP {other} for '{uri}'"
            ))),
        }
    }

    fn create_dir_all(&self, uri: &VfsUri) -> VfsResult<()> {
        let (bucket, key, endpoint) = Self::extract(uri)?;
        let clean = key.trim_matches('/');
        if clean.is_empty() {
            return Ok(());
        }
        let marker = format!("{clean}/");
        let (status, _headers, _body) =
            self.send_s3_request("PUT", bucket, &marker, endpoint, &[], &[], &[])?;
        match status {
            200..=299 => Ok(()),
            other => Err(VfsError::S3(format!(
                "S3 directory marker creation failed with HTTP {other} for '{uri}'"
            ))),
        }
    }

    fn delete(&self, uri: &VfsUri, _policy: DeletePolicy) -> VfsResult<()> {
        let (bucket, key, endpoint) = Self::extract(uri)?;
        let clean = key.trim_matches('/');
        if clean.is_empty() {
            return Err(VfsError::S3("refusing to delete entire S3 bucket root".into()));
        }
        let (status, _headers, _body) =
            self.send_s3_request("DELETE", bucket, clean, endpoint, &[], &[], &[])?;
        match status {
            200 | 202 | 204 => Ok(()),
            404 => Err(VfsError::NotFound(uri.to_string())),
            other => Err(VfsError::S3(format!(
                "S3 DeleteObject failed with HTTP {other} for '{uri}'"
            ))),
        }
    }

    fn rename(&self, from: &VfsUri, to: &VfsUri) -> VfsResult<()> {
        let (src_bucket, src_key, src_ep) = Self::extract(from)?;
        let (dst_bucket, dst_key, dst_ep) = Self::extract(to)?;
        let src_clean = src_key.trim_matches('/');
        let dst_clean = dst_key.trim_matches('/');
        if src_clean.is_empty() || dst_clean.is_empty() {
            return Err(VfsError::S3("S3 rename requires non-empty object keys".into()));
        }
        if src_bucket == dst_bucket && src_clean == dst_clean && src_ep == dst_ep {
            return Ok(());
        }
        let copy_source = format!("/{}/{}", aws_uri_encode(src_bucket), encode_key_path(src_clean));
        let (status, _headers, _body) = self.send_s3_request(
            "PUT",
            dst_bucket,
            dst_clean,
            dst_ep.or(src_ep),
            &[],
            &[("x-amz-copy-source", &copy_source)],
            &[],
        )?;
        if !(200..=299).contains(&status) {
            return Err(VfsError::S3(format!(
                "S3 CopyObject failed with HTTP {status} for '{from}' -> '{to}'"
            )));
        }
        self.delete(from, DeletePolicy::Permanent)
    }
}

#[derive(Debug, Clone)]
struct S3ListedObject {
    key: String,
    size: u64,
    last_modified: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone)]
struct ListObjectsPage {
    objects: Vec<S3ListedObject>,
    common_prefixes: Vec<String>,
    is_truncated: bool,
    next_continuation_token: Option<String>,
}

fn parse_list_objects_v2_xml(xml: &str) -> VfsResult<ListObjectsPage> {
    let doc = roxmltree::Document::parse(xml)
        .map_err(|e| VfsError::S3(format!("invalid S3 ListObjectsV2 XML: {e}")))?;

    let mut objects = Vec::new();
    let mut common_prefixes = Vec::new();
    let mut is_truncated = false;
    let mut next_continuation_token = None;

    for node in doc.descendants().filter(|n| n.is_element()) {
        let tag = node.tag_name().name();
        if tag == "Contents" {
            let mut key = String::new();
            let mut size = 0u64;
            let mut last_modified = None;
            for child in node.children().filter(|c| c.is_element()) {
                match child.tag_name().name() {
                    "Key" => {
                        if let Some(t) = child.text() {
                            key = t.to_string();
                        }
                    }
                    "Size" => {
                        if let Some(s) = child.text().and_then(|t| t.trim().parse::<u64>().ok()) {
                            size = s;
                        }
                    }
                    "LastModified" => {
                        if let Some(t) = child.text() {
                            last_modified = parse_s3_timestamp(t.trim());
                        }
                    }
                    _ => {}
                }
            }
            if !key.is_empty() {
                objects.push(S3ListedObject {
                    key,
                    size,
                    last_modified,
                });
            }
        } else if tag == "CommonPrefixes" {
            for child in node.children().filter(|c| c.is_element()) {
                if child.tag_name().name() == "Prefix"
                    && let Some(t) = child.text()
                    && !t.is_empty()
                {
                    common_prefixes.push(t.to_string());
                }
            }
        } else if tag == "IsTruncated" {
            is_truncated = node
                .text()
                .is_some_and(|t| t.trim().eq_ignore_ascii_case("true"));
        } else if tag == "NextContinuationToken"
            && let Some(t) = node.text()
            && !t.trim().is_empty()
        {
            next_continuation_token = Some(t.trim().to_string());
        }
    }

    Ok(ListObjectsPage {
        objects,
        common_prefixes,
        is_truncated,
        next_continuation_token,
    })
}

fn parse_endpoint_parts(endpoint: &str) -> VfsResult<(String, String, String)> {
    let trimmed = endpoint.trim().trim_end_matches('/');
    let (scheme, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        ("https".to_string(), r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        ("http".to_string(), r)
    } else {
        return Err(VfsError::S3(format!(
            "invalid S3 endpoint '{endpoint}': expected http:// or https://"
        )));
    };
    let (host, base_path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    if host.is_empty() {
        return Err(VfsError::S3(format!(
            "invalid S3 endpoint '{endpoint}': missing host"
        )));
    }
    Ok((scheme, host.to_string(), base_path.to_string()))
}

fn aws_uri_encode(input: &str) -> String {
    utf8_percent_encode(input, AWS_SIGV4_ENCODE_SET).to_string()
}

fn encode_key_path(key: &str) -> String {
    key.split('/')
        .map(aws_uri_encode)
        .collect::<Vec<_>>()
        .join("/")
}

fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> VfsResult<Vec<u8>> {
    let mut mac = HmacSha256::new_from_slice(key)
        .map_err(|e| VfsError::S3(format!("HMAC-SHA256 initialization error: {e}")))?;
    mac.update(data);
    Ok(mac.finalize().into_bytes().to_vec())
}

fn collapse_spaces(value: &str) -> String {
    value.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn parse_s3_timestamp(raw: &str) -> Option<DateTime<Utc>> {
    if let Ok(dt) = DateTime::parse_from_rfc3339(raw) {
        return Some(dt.with_timezone(&Utc));
    }
    if let Ok(dt) = DateTime::parse_from_rfc2822(raw) {
        return Some(dt.with_timezone(&Utc));
    }
    None
}
