//! Pure-Rust WebDAV virtual filesystem (`webdav://`, `dav://`, `davs://`) built on `ureq` + `rustls`
//! and `roxmltree`.
//!
//! Supports `PROPFIND` (XML `multistatus` directory listing), `GET`, `PUT`, `MKCOL`, `DELETE`, and `MOVE`.

use std::collections::HashMap;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use base64::Engine as _;
use chrono::{DateTime, Utc};
use lc_core::{VfsScheme, VfsUri};
use percent_encoding::{AsciiSet, CONTROLS, percent_decode_str, utf8_percent_encode};
use ureq::Agent;
use ureq::tls::{TlsConfig, TlsProvider};

use crate::error::{VfsError, VfsResult};
use crate::provider::{
    DeletePolicy, VfsCapabilities, VfsDirEntry, VfsMetadata, VfsProvider,
};

const PATH_ENCODE_SET: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b'#')
    .add(b'<')
    .add(b'>')
    .add(b'?')
    .add(b'`')
    .add(b'{')
    .add(b'}')
    .add(b'%');

const PROPFIND_BODY: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<d:propfind xmlns:d="DAV:">
  <d:prop>
    <d:resourcetype/>
    <d:getcontentlength/>
    <d:getlastmodified/>
  </d:prop>
</d:propfind>"#;

type DavUriParts<'a> = (bool, Option<&'a str>, &'a str, Option<u16>, &'a str);
type HttpRawResponse = (u16, Vec<(String, String)>, Vec<u8>);

/// HTTP Basic authentication credentials for a WebDAV endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebDavAuth {
    pub username: String,
    pub password: String,
}

impl WebDavAuth {
    pub fn new(username: impl Into<String>, password: impl Into<String>) -> Self {
        Self {
            username: username.into(),
            password: password.into(),
        }
    }
}

/// Configuration for [`WebDavFs`].
#[derive(Debug, Clone)]
pub struct WebDavConfig {
    pub timeout_secs: u64,
    pub default_auth: Option<WebDavAuth>,
    pub auth_by_host: HashMap<String, WebDavAuth>,
}

impl Default for WebDavConfig {
    fn default() -> Self {
        Self {
            timeout_secs: 30,
            default_auth: None,
            auth_by_host: HashMap::new(),
        }
    }
}

/// Pure-Rust WebDAV (`webdav://` / `dav://` / `davs://`) VFS provider.
#[derive(Clone)]
pub struct WebDavFs {
    config: WebDavConfig,
    agent: Arc<OnceLock<Agent>>,
}

impl Default for WebDavFs {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for WebDavFs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebDavFs")
            .field("timeout_secs", &self.config.timeout_secs)
            .field("configured_hosts", &self.config.auth_by_host.len())
            .finish()
    }
}

impl WebDavFs {
    pub fn new() -> Self {
        Self::with_config(WebDavConfig::default())
    }

    pub fn with_config(config: WebDavConfig) -> Self {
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
                .allow_non_standard_methods(true)
                .timeout_global(Some(Duration::from_secs(timeout_secs)))
                .build()
                .into()
        })
    }

    pub fn with_auth(mut self, auth: WebDavAuth) -> Self {
        self.config.default_auth = Some(auth);
        self
    }

    pub fn with_host_auth(mut self, host: impl Into<String>, auth: WebDavAuth) -> Self {
        self.config
            .auth_by_host
            .insert(host.into().to_ascii_lowercase(), auth);
        self
    }

    fn extract(uri: &VfsUri) -> VfsResult<DavUriParts<'_>> {
        match uri {
            VfsUri::WebDav {
                tls,
                username,
                host,
                port,
                path,
            } => Ok((*tls, username.as_deref(), host.as_str(), *port, path.as_str())),
            other => Err(VfsError::InvalidUri(format!(
                "WebDavFs only handles webdav:// / dav:// / davs:// URIs, got {other}"
            ))),
        }
    }

    fn resolve_auth_header(&self, host: &str, uri_user: Option<&str>) -> Option<String> {
        let host_lower = host.to_ascii_lowercase();
        let pair = self
            .config
            .auth_by_host
            .get(&host_lower)
            .cloned()
            .or_else(|| self.config.default_auth.clone())
            .or_else(|| {
                let user = uri_user?.to_string();
                let password = std::env::var("LOVELYCOMPARE_WEBDAV_PASSWORD")
                    .or_else(|_| std::env::var("WEBDAV_PASSWORD"))
                    .unwrap_or_default();
                Some(WebDavAuth { username: user, password })
            })?;

        let raw = format!("{}:{}", pair.username, pair.password);
        let encoded = base64::engine::general_purpose::STANDARD.encode(raw.as_bytes());
        Some(format!("Basic {encoded}"))
    }

    fn build_http_url(tls: bool, host: &str, port: Option<u16>, path: &str) -> String {
        let scheme = if tls { "https" } else { "http" };
        let host_part = if host.contains(':') && !host.starts_with('[') {
            format!("[{host}]")
        } else {
            host.to_string()
        };
        let port_part = port.map(|p| format!(":{p}")).unwrap_or_default();
        let encoded_path = encode_webdav_path(path);
        format!("{scheme}://{host_part}{port_part}{encoded_path}")
    }

    fn run_request(
        &self,
        method: &str,
        url: &str,
        auth_header: Option<&str>,
        extra_headers: &[(&str, &str)],
        body: &[u8],
    ) -> VfsResult<HttpRawResponse> {
        let mut builder = ureq::http::Request::builder()
            .method(method)
            .uri(url)
            .header("User-Agent", concat!("LovelyCompare/", env!("CARGO_PKG_VERSION")));
        if let Some(auth) = auth_header {
            builder = builder.header("Authorization", auth);
        }
        for &(k, v) in extra_headers {
            builder = builder.header(k, v);
        }
        let req = builder
            .body(body)
            .map_err(|e| VfsError::WebDav(format!("failed to build {method} '{url}': {e}")))?;

        let mut resp = self
            .agent()
            .run(req)
            .map_err(|e| VfsError::WebDav(format!("{method} '{url}' transport error: {e}")))?;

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
            .map_err(|e| VfsError::WebDav(format!("{method} '{url}' failed reading body: {e}")))?;

        Ok((status, headers, bytes))
    }

    fn propfind(&self, uri: &VfsUri, depth: &str) -> VfsResult<Vec<PropfindEntry>> {
        let (tls, user, host, port, path) = Self::extract(uri)?;
        let url = Self::build_http_url(tls, host, port, path);
        let auth = self.resolve_auth_header(host, user);
        let (status, _headers, body) = self.run_request(
            "PROPFIND",
            &url,
            auth.as_deref(),
            &[
                ("Depth", depth),
                ("Content-Type", "application/xml; charset=utf-8"),
            ],
            PROPFIND_BODY.as_bytes(),
        )?;

        match status {
            200 | 207 => {
                let xml = String::from_utf8_lossy(&body);
                parse_multistatus_xml(&xml)
            }
            404 => Err(VfsError::NotFound(uri.to_string())),
            401 | 403 => Err(VfsError::WebDav(format!(
                "WebDAV authentication/permission denied (HTTP {status}) for '{uri}'"
            ))),
            other => Err(VfsError::WebDav(format!(
                "WebDAV PROPFIND failed with HTTP {other} for '{uri}'"
            ))),
        }
    }
}

impl VfsProvider for WebDavFs {
    fn scheme(&self) -> VfsScheme {
        VfsScheme::WebDav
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
        let (tls, user, host, port, req_path) = Self::extract(uri)?;
        let base_norm = normalize_dav_path(req_path);
        let entries = self.propfind(uri, "1")?;

        let mut dir_entries = Vec::new();
        let mut saw_self = false;

        for entry in entries {
            let entry_path = normalize_dav_path(&extract_href_path(&entry.href));
            if entry_path == base_norm {
                saw_self = true;
                if !entry.is_collection {
                    return Err(VfsError::NotADirectory(uri.to_string()));
                }
                continue;
            }

            let name = entry_path
                .trim_end_matches('/')
                .rsplit('/')
                .next()
                .unwrap_or("")
                .to_string();
            if name.is_empty() {
                continue;
            }

            let mut metadata = if entry.is_collection {
                VfsMetadata::dir(entry.modified)
            } else {
                VfsMetadata::file(entry.content_length.unwrap_or(0), entry.modified)
            };
            metadata.is_hidden = name.starts_with('.');

            dir_entries.push(VfsDirEntry {
                name,
                uri: VfsUri::webdav(
                    tls,
                    user.map(ToString::to_string),
                    host,
                    port,
                    entry_path,
                ),
                metadata,
            });
        }

        if !saw_self && dir_entries.is_empty() && base_norm != "/" {
            return Err(VfsError::NotFound(uri.to_string()));
        }

        dir_entries.sort_by(|a, b| {
            b.metadata
                .is_dir()
                .cmp(&a.metadata.is_dir())
                .then_with(|| crate::archive::cmp_name_case_insensitive(&a.name, &b.name))
        });

        Ok(dir_entries)
    }

    fn stat(&self, uri: &VfsUri) -> VfsResult<VfsMetadata> {
        let (_, _, _, _, req_path) = Self::extract(uri)?;
        let entries = self.propfind(uri, "0")?;
        let first = entries
            .into_iter()
            .next()
            .ok_or_else(|| VfsError::NotFound(uri.to_string()))?;

        let name = req_path
            .trim_end_matches('/')
            .rsplit('/')
            .next()
            .unwrap_or("");
        let mut metadata = if first.is_collection {
            VfsMetadata::dir(first.modified)
        } else {
            VfsMetadata::file(first.content_length.unwrap_or(0), first.modified)
        };
        metadata.is_hidden = name.starts_with('.');
        Ok(metadata)
    }

    fn read_bytes(&self, uri: &VfsUri) -> VfsResult<Vec<u8>> {
        let (tls, user, host, port, path) = Self::extract(uri)?;
        let url = Self::build_http_url(tls, host, port, path);
        let auth = self.resolve_auth_header(host, user);
        let (status, _headers, body) =
            self.run_request("GET", &url, auth.as_deref(), &[], &[])?;

        match status {
            200..=299 => Ok(body),
            404 => Err(VfsError::NotFound(uri.to_string())),
            401 | 403 => Err(VfsError::WebDav(format!(
                "WebDAV GET unauthorized (HTTP {status}) for '{uri}'"
            ))),
            other => Err(VfsError::WebDav(format!(
                "WebDAV GET failed with HTTP {other} for '{uri}'"
            ))),
        }
    }

    fn write_bytes(&self, uri: &VfsUri, data: &[u8]) -> VfsResult<()> {
        let (tls, user, host, port, path) = Self::extract(uri)?;
        let url = Self::build_http_url(tls, host, port, path);
        let auth = self.resolve_auth_header(host, user);
        let (status, _headers, _body) = self.run_request(
            "PUT",
            &url,
            auth.as_deref(),
            &[("Content-Type", "application/octet-stream")],
            data,
        )?;

        match status {
            200..=299 => Ok(()),
            401 | 403 => Err(VfsError::WebDav(format!(
                "WebDAV PUT unauthorized (HTTP {status}) for '{uri}'"
            ))),
            other => Err(VfsError::WebDav(format!(
                "WebDAV PUT failed with HTTP {other} for '{uri}'"
            ))),
        }
    }

    fn create_dir_all(&self, uri: &VfsUri) -> VfsResult<()> {
        let (tls, user, host, port, path) = Self::extract(uri)?;
        let norm = normalize_dav_path(path);
        if norm == "/" {
            return Ok(());
        }
        let auth = self.resolve_auth_header(host, user);
        let mut current = String::new();
        for seg in norm.trim_matches('/').split('/').filter(|s| !s.is_empty()) {
            current.push('/');
            current.push_str(seg);
            let url = Self::build_http_url(tls, host, port, &current);
            let (status, _headers, _body) =
                self.run_request("MKCOL", &url, auth.as_deref(), &[], &[])?;
            match status {
                200 | 201 | 204 | 301 | 405 => continue,
                401 | 403 => {
                    return Err(VfsError::WebDav(format!(
                        "WebDAV MKCOL unauthorized (HTTP {status}) for '{current}'"
                    )));
                }
                other => {
                    return Err(VfsError::WebDav(format!(
                        "WebDAV MKCOL failed with HTTP {other} for '{current}'"
                    )));
                }
            }
        }
        Ok(())
    }

    fn delete(&self, uri: &VfsUri, _policy: DeletePolicy) -> VfsResult<()> {
        let (tls, user, host, port, path) = Self::extract(uri)?;
        let url = Self::build_http_url(tls, host, port, path);
        let auth = self.resolve_auth_header(host, user);
        let (status, _headers, _body) =
            self.run_request("DELETE", &url, auth.as_deref(), &[], &[])?;

        match status {
            200 | 202 | 204 => Ok(()),
            404 => Err(VfsError::NotFound(uri.to_string())),
            401 | 403 => Err(VfsError::WebDav(format!(
                "WebDAV DELETE unauthorized (HTTP {status}) for '{uri}'"
            ))),
            other => Err(VfsError::WebDav(format!(
                "WebDAV DELETE failed with HTTP {other} for '{uri}'"
            ))),
        }
    }

    fn rename(&self, from: &VfsUri, to: &VfsUri) -> VfsResult<()> {
        let (tls, user, host, port, from_path) = Self::extract(from)?;
        let (to_tls, _, to_host, to_port, to_path) = Self::extract(to)?;
        if tls != to_tls || host != to_host || port != to_port {
            return Err(VfsError::WebDav(
                "WebDAV MOVE requires matching scheme, host, and port".into(),
            ));
        }

        let src_url = Self::build_http_url(tls, host, port, from_path);
        let dst_url = Self::build_http_url(to_tls, to_host, to_port, to_path);
        let auth = self.resolve_auth_header(host, user);
        let (status, _headers, _body) = self.run_request(
            "MOVE",
            &src_url,
            auth.as_deref(),
            &[("Destination", &dst_url), ("Overwrite", "T")],
            &[],
        )?;

        match status {
            200 | 201 | 204 => Ok(()),
            404 => Err(VfsError::NotFound(from.to_string())),
            401 | 403 => Err(VfsError::WebDav(format!(
                "WebDAV MOVE unauthorized (HTTP {status}) for '{from}'"
            ))),
            other => Err(VfsError::WebDav(format!(
                "WebDAV MOVE failed with HTTP {other} for '{from}' -> '{to}'"
            ))),
        }
    }
}

#[derive(Debug, Clone)]
struct PropfindEntry {
    href: String,
    is_collection: bool,
    content_length: Option<u64>,
    modified: Option<DateTime<Utc>>,
}

/// Parse a WebDAV `207 Multi-Status` XML body into structured property entries.
fn parse_multistatus_xml(xml: &str) -> VfsResult<Vec<PropfindEntry>> {
    let doc = roxmltree::Document::parse(xml)
        .map_err(|e| VfsError::WebDav(format!("invalid WebDAV multistatus XML: {e}")))?;

    let mut out = Vec::new();
    for node in doc.descendants() {
        if !node.is_element() || !node.tag_name().name().eq_ignore_ascii_case("response") {
            continue;
        }
        let mut href = String::new();
        let mut is_collection = false;
        let mut content_length = None;
        let mut modified = None;

        for child in node.children().filter(|n| n.is_element()) {
            let tag = child.tag_name().name();
            if tag.eq_ignore_ascii_case("href") {
                if let Some(text) = child.text() {
                    href = text.trim().to_string();
                }
            } else if tag.eq_ignore_ascii_case("propstat") {
                // Only accept 2xx propstat sections (ignore 404 Not Found property blocks).
                let status_ok = child
                    .children()
                    .find(|n| n.is_element() && n.tag_name().name().eq_ignore_ascii_case("status"))
                    .and_then(|n| n.text())
                    .map(|s| s.contains(" 200 ") || s.contains(" 20"))
                    .unwrap_or(true);
                if !status_ok {
                    continue;
                }
                for prop_node in child
                    .children()
                    .filter(|n| n.is_element() && n.tag_name().name().eq_ignore_ascii_case("prop"))
                {
                    for field in prop_node.children().filter(|n| n.is_element()) {
                        let fname = field.tag_name().name();
                        if fname.eq_ignore_ascii_case("resourcetype") {
                            if field.children().any(|c| {
                                c.is_element()
                                    && c.tag_name().name().eq_ignore_ascii_case("collection")
                            }) {
                                is_collection = true;
                            }
                        } else if fname.eq_ignore_ascii_case("getcontentlength") {
                            if let Some(len) =
                                field.text().and_then(|t| t.trim().parse::<u64>().ok())
                            {
                                content_length = Some(len);
                            }
                        } else if fname.eq_ignore_ascii_case("getlastmodified")
                            && let Some(raw_ts) = field.text()
                        {
                            modified = parse_http_timestamp(raw_ts.trim());
                        }
                    }
                }
            }
        }

        if !href.is_empty() {
            out.push(PropfindEntry {
                href,
                is_collection,
                content_length,
                modified,
            });
        }
    }
    Ok(out)
}

fn extract_href_path(href: &str) -> String {
    let raw = if let Some((_, rest)) = href.split_once("://") {
        match rest.find('/') {
            Some(idx) => &rest[idx..],
            None => "/",
        }
    } else {
        href
    };
    percent_decode_str(raw).decode_utf8_lossy().into_owned()
}

fn normalize_dav_path(path: &str) -> String {
    let trimmed = path.trim().replace('\\', "/");
    let stripped = trimmed.trim_matches('/');
    if stripped.is_empty() {
        "/".to_string()
    } else {
        format!("/{stripped}")
    }
}

fn encode_webdav_path(path: &str) -> String {
    let norm = normalize_dav_path(path);
    if norm == "/" {
        return "/".to_string();
    }
    let mut encoded = String::with_capacity(norm.len());
    for seg in norm.trim_matches('/').split('/') {
        encoded.push('/');
        encoded.push_str(&utf8_percent_encode(seg, PATH_ENCODE_SET).to_string());
    }
    encoded
}

fn parse_http_timestamp(raw: &str) -> Option<DateTime<Utc>> {
    if let Ok(dt) = DateTime::parse_from_rfc2822(raw) {
        return Some(dt.with_timezone(&Utc));
    }
    if let Ok(dt) = DateTime::parse_from_rfc3339(raw) {
        return Some(dt.with_timezone(&Utc));
    }
    None
}
