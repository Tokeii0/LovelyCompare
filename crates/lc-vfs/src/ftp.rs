//! Pure-Rust FTP and FTPS virtual filesystem (`ftp://`, `ftps://`) built on `suppaftp` with
//! `rustls` + `ring` (zero OpenSSL / native-tls dependency).
//!
//! Supports `list_dir`, `stat`, `read_bytes`, `write_bytes`, `create_dir_all`, `delete`, and `rename`.

use std::collections::HashMap;
use std::io::Cursor;
use std::net::ToSocketAddrs;
use std::str::FromStr;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use chrono::{DateTime, NaiveDate, NaiveDateTime, NaiveTime, Utc};
use lc_core::{VfsScheme, VfsUri};
use suppaftp::list::File as FtpListFile;
use suppaftp::rustls::{ClientConfig, RootCertStore};
use suppaftp::types::FileType;
use suppaftp::{FtpError, FtpStream, Mode, RustlsConnector, RustlsFtpStream};

use crate::error::{VfsError, VfsResult};
use crate::provider::{
    DeletePolicy, VfsCapabilities, VfsDirEntry, VfsEntryKind, VfsMetadata, VfsProvider,
};

type FtpUriParts<'a> = (bool, Option<&'a str>, &'a str, u16, &'a str);

/// Username and password pair for FTP/FTPS login.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FtpCredentials {
    pub username: String,
    pub password: String,
}

impl FtpCredentials {
    pub fn new(username: impl Into<String>, password: impl Into<String>) -> Self {
        Self {
            username: username.into(),
            password: password.into(),
        }
    }
}

/// Configuration for [`FtpFs`].
#[derive(Debug, Clone)]
pub struct FtpConfig {
    pub timeout_secs: u64,
    pub passive_mode: bool,
    pub default_credentials: Option<FtpCredentials>,
    pub credentials_by_host: HashMap<String, FtpCredentials>,
}

impl Default for FtpConfig {
    fn default() -> Self {
        Self {
            timeout_secs: 30,
            passive_mode: true,
            default_credentials: None,
            credentials_by_host: HashMap::new(),
        }
    }
}

/// Pure-Rust FTP / FTPS VFS provider.
#[derive(Debug, Clone)]
pub struct FtpFs {
    config: FtpConfig,
}

impl Default for FtpFs {
    fn default() -> Self {
        Self::new()
    }
}

enum FtpSession {
    Plain(Box<FtpStream>),
    Tls(Box<RustlsFtpStream>),
}

impl FtpSession {
    fn list(&mut self, path: Option<&str>) -> Result<Vec<String>, FtpError> {
        match self {
            Self::Plain(s) => s.list(path),
            Self::Tls(s) => s.list(path),
        }
    }

    fn size(&mut self, path: &str) -> Result<usize, FtpError> {
        match self {
            Self::Plain(s) => s.size(path),
            Self::Tls(s) => s.size(path),
        }
    }

    fn mdtm(&mut self, path: &str) -> Result<Option<DateTime<Utc>>, FtpError> {
        let dt = match self {
            Self::Plain(s) => s.mdtm(path)?,
            Self::Tls(s) => s.mdtm(path)?,
        };
        Ok(jiff_civil_to_utc(dt))
    }

    fn cwd(&mut self, path: &str) -> Result<(), FtpError> {
        match self {
            Self::Plain(s) => s.cwd(path),
            Self::Tls(s) => s.cwd(path),
        }
    }

    fn retr_as_buffer(&mut self, path: &str) -> Result<Vec<u8>, FtpError> {
        let cursor = match self {
            Self::Plain(s) => s.retr_as_buffer(path)?,
            Self::Tls(s) => s.retr_as_buffer(path)?,
        };
        Ok(cursor.into_inner())
    }

    fn put_file(&mut self, path: &str, data: &[u8]) -> Result<(), FtpError> {
        let mut cursor = Cursor::new(data);
        match self {
            Self::Plain(s) => {
                s.put_file(path, &mut cursor)?;
            }
            Self::Tls(s) => {
                s.put_file(path, &mut cursor)?;
            }
        }
        Ok(())
    }

    fn mkdir(&mut self, path: &str) -> Result<(), FtpError> {
        match self {
            Self::Plain(s) => s.mkdir(path),
            Self::Tls(s) => s.mkdir(path),
        }
    }

    fn rm(&mut self, path: &str) -> Result<(), FtpError> {
        match self {
            Self::Plain(s) => s.rm(path),
            Self::Tls(s) => s.rm(path),
        }
    }

    fn rmdir(&mut self, path: &str) -> Result<(), FtpError> {
        match self {
            Self::Plain(s) => s.rmdir(path),
            Self::Tls(s) => s.rmdir(path),
        }
    }

    fn rename(&mut self, from: &str, to: &str) -> Result<(), FtpError> {
        match self {
            Self::Plain(s) => s.rename(from, to),
            Self::Tls(s) => s.rename(from, to),
        }
    }

    fn quit(&mut self) {
        let _ = match self {
            Self::Plain(s) => s.quit(),
            Self::Tls(s) => s.quit(),
        };
    }
}

impl FtpFs {
    pub fn new() -> Self {
        Self::with_config(FtpConfig::default())
    }

    pub fn with_config(config: FtpConfig) -> Self {
        Self { config }
    }

    pub fn with_credentials(mut self, creds: FtpCredentials) -> Self {
        self.config.default_credentials = Some(creds);
        self
    }

    pub fn with_host_credentials(mut self, host: impl Into<String>, creds: FtpCredentials) -> Self {
        self.config
            .credentials_by_host
            .insert(host.into().to_ascii_lowercase(), creds);
        self
    }

    fn extract(uri: &VfsUri) -> VfsResult<FtpUriParts<'_>> {
        match uri {
            VfsUri::Ftp {
                tls,
                username,
                host,
                port,
                path,
            } => Ok((*tls, username.as_deref(), host.as_str(), *port, path.as_str())),
            other => Err(VfsError::InvalidUri(format!(
                "FtpFs only handles ftp:// / ftps:// URIs, got {other}"
            ))),
        }
    }

    fn resolve_credentials(&self, host: &str, uri_user: Option<&str>) -> FtpCredentials {
        let host_lower = host.to_ascii_lowercase();
        if let Some(c) = self.config.credentials_by_host.get(&host_lower) {
            return c.clone();
        }
        if let Some(c) = &self.config.default_credentials {
            return c.clone();
        }
        if let Some(user) = uri_user.filter(|u| !u.is_empty()) {
            let password = std::env::var("LOVELYCOMPARE_FTP_PASSWORD")
                .or_else(|_| std::env::var("FTP_PASSWORD"))
                .unwrap_or_default();
            return FtpCredentials {
                username: user.to_string(),
                password,
            };
        }
        FtpCredentials {
            username: "anonymous".to_string(),
            password: "lovelycompare@local".to_string(),
        }
    }

    fn connect(
        &self,
        tls: bool,
        uri_user: Option<&str>,
        host: &str,
        port: u16,
    ) -> VfsResult<FtpSession> {
        let addr_str = format!("{host}:{port}");
        let timeout = Duration::from_secs(self.config.timeout_secs.max(1));
        let creds = self.resolve_credentials(host, uri_user);
        let mode = if self.config.passive_mode {
            Mode::Passive
        } else {
            Mode::Active
        };

        if !tls {
            let sock_addr = addr_str
                .to_socket_addrs()
                .map_err(|e| VfsError::Ftp(format!("failed to resolve FTP host '{addr_str}': {e}")))?
                .next()
                .ok_or_else(|| {
                    VfsError::Ftp(format!("no socket addresses found for '{addr_str}'"))
                })?;

            let mut stream = FtpStream::connect_timeout(sock_addr, timeout)
                .map_err(|e| VfsError::Ftp(format!("FTP connect to '{addr_str}' failed: {e}")))?;
            stream.set_mode(mode);
            stream
                .login(&creds.username, &creds.password)
                .map_err(|e| VfsError::Ftp(format!("FTP login failed for '{host}': {e}")))?;
            stream
                .transfer_type(FileType::Binary)
                .map_err(|e| VfsError::Ftp(format!("FTP TYPE I failed: {e}")))?;
            return Ok(FtpSession::Plain(Box::new(stream)));
        }

        let connector = build_rustls_connector()?;
        let sock_addr = addr_str
            .to_socket_addrs()
            .map_err(|e| VfsError::Ftp(format!("failed to resolve FTPS host '{addr_str}': {e}")))?
            .next()
            .ok_or_else(|| {
                VfsError::Ftp(format!("no socket addresses found for '{addr_str}'"))
            })?;
        let plain = RustlsFtpStream::connect_timeout(sock_addr, timeout)
            .map_err(|e| VfsError::Ftp(format!("FTPS connect to '{addr_str}' failed: {e}")))?;
        let mut stream = plain
            .into_secure(connector, host)
            .map_err(|e| VfsError::Ftp(format!("FTPS AUTH TLS upgrade failed: {e}")))?;
        stream.set_mode(mode);
        stream
            .login(&creds.username, &creds.password)
            .map_err(|e| VfsError::Ftp(format!("FTPS login failed for '{host}': {e}")))?;
        stream
            .transfer_type(FileType::Binary)
            .map_err(|e| VfsError::Ftp(format!("FTPS TYPE I failed: {e}")))?;
        Ok(FtpSession::Tls(Box::new(stream)))
    }
}

impl VfsProvider for FtpFs {
    fn scheme(&self) -> VfsScheme {
        VfsScheme::Ftp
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
        let (tls, user, host, port, path) = Self::extract(uri)?;
        let norm = normalize_ftp_path(path);
        let mut session = self.connect(tls, user, host, port)?;
        let lines = session
            .list(Some(&norm))
            .map_err(|e| map_ftp_err(&norm, e));
        session.quit();
        let lines = lines?;

        let mut entries = Vec::new();
        for line in lines {
            if let Some(parsed) = parse_ftp_list_line(&line) {
                if parsed.name == "." || parsed.name == ".." {
                    continue;
                }
                let child_path = join_ftp_path(&norm, &parsed.name);
                entries.push(VfsDirEntry {
                    name: parsed.name,
                    uri: VfsUri::ftp(
                        tls,
                        user.map(ToString::to_string),
                        host,
                        port,
                        child_path,
                    ),
                    metadata: parsed.metadata,
                });
            }
        }

        entries.sort_by(|a, b| {
            b.metadata
                .is_dir()
                .cmp(&a.metadata.is_dir())
                .then_with(|| crate::archive::cmp_name_case_insensitive(&a.name, &b.name))
        });
        Ok(entries)
    }

    fn stat(&self, uri: &VfsUri) -> VfsResult<VfsMetadata> {
        let (tls, user, host, port, path) = Self::extract(uri)?;
        let norm = normalize_ftp_path(path);
        if norm == "/" {
            return Ok(VfsMetadata::dir(None));
        }

        let mut session = self.connect(tls, user, host, port)?;
        let name = norm.rsplit('/').next().unwrap_or("");
        let result = if let Ok(size) = session.size(&norm) {
            let modified = session.mdtm(&norm).ok().flatten();
            let mut meta = VfsMetadata::file(size as u64, modified);
            meta.is_hidden = name.starts_with('.');
            Ok(meta)
        } else if session.cwd(&norm).is_ok() {
            let mut meta = VfsMetadata::dir(None);
            meta.is_hidden = name.starts_with('.');
            Ok(meta)
        } else {
            // Fallback: inspect parent directory listing for exact entry.
            let parent = parent_ftp_path(&norm);
            match session.list(Some(&parent)) {
                Ok(lines) => lines
                    .into_iter()
                    .filter_map(|l| parse_ftp_list_line(&l))
                    .find(|p| p.name == name)
                    .map(|p| p.metadata)
                    .ok_or_else(|| VfsError::NotFound(uri.to_string())),
                Err(err) => Err(map_ftp_err(&norm, err)),
            }
        };
        session.quit();
        result
    }

    fn read_bytes(&self, uri: &VfsUri) -> VfsResult<Vec<u8>> {
        let (tls, user, host, port, path) = Self::extract(uri)?;
        let norm = normalize_ftp_path(path);
        if norm == "/" {
            return Err(VfsError::NotAFile(uri.to_string()));
        }
        let mut session = self.connect(tls, user, host, port)?;
        let res = session
            .retr_as_buffer(&norm)
            .map_err(|e| map_ftp_err(&norm, e));
        session.quit();
        res
    }

    fn write_bytes(&self, uri: &VfsUri, data: &[u8]) -> VfsResult<()> {
        let (tls, user, host, port, path) = Self::extract(uri)?;
        let norm = normalize_ftp_path(path);
        if norm == "/" {
            return Err(VfsError::NotAFile(uri.to_string()));
        }
        let mut session = self.connect(tls, user, host, port)?;
        let res = session
            .put_file(&norm, data)
            .map_err(|e| map_ftp_err(&norm, e));
        session.quit();
        res
    }

    fn create_dir_all(&self, uri: &VfsUri) -> VfsResult<()> {
        let (tls, user, host, port, path) = Self::extract(uri)?;
        let norm = normalize_ftp_path(path);
        if norm == "/" {
            return Ok(());
        }
        let mut session = self.connect(tls, user, host, port)?;
        let mut current = String::new();
        for seg in norm.trim_matches('/').split('/').filter(|s| !s.is_empty()) {
            current.push('/');
            current.push_str(seg);
            if let Err(err) = session.mkdir(&current) {
                // Ignore already-exists error if CWD confirms directory exists.
                if session.cwd(&current).is_err() {
                    session.quit();
                    return Err(map_ftp_err(&current, err));
                }
            }
        }
        session.quit();
        Ok(())
    }

    fn delete(&self, uri: &VfsUri, _policy: DeletePolicy) -> VfsResult<()> {
        let (tls, user, host, port, path) = Self::extract(uri)?;
        let norm = normalize_ftp_path(path);
        if norm == "/" {
            return Err(VfsError::Ftp("refusing to delete FTP root '/'".into()));
        }
        let mut session = self.connect(tls, user, host, port)?;
        let res = match session.rm(&norm) {
            Ok(()) => Ok(()),
            Err(rm_err) => session
                .rmdir(&norm)
                .map_err(|_| map_ftp_err(&norm, rm_err)),
        };
        session.quit();
        res
    }

    fn rename(&self, from: &VfsUri, to: &VfsUri) -> VfsResult<()> {
        let (tls, user, host, port, from_path) = Self::extract(from)?;
        let (to_tls, _, to_host, to_port, to_path) = Self::extract(to)?;
        if tls != to_tls || host != to_host || port != to_port {
            return Err(VfsError::Ftp(
                "FTP rename requires matching scheme, host, and port".into(),
            ));
        }
        let from_norm = normalize_ftp_path(from_path);
        let to_norm = normalize_ftp_path(to_path);
        let mut session = self.connect(tls, user, host, port)?;
        let res = session
            .rename(&from_norm, &to_norm)
            .map_err(|e| map_ftp_err(&from_norm, e));
        session.quit();
        res
    }
}

struct ParsedFtpEntry {
    name: String,
    metadata: VfsMetadata,
}

fn parse_ftp_list_line(line: &str) -> Option<ParsedFtpEntry> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with("total ") {
        return None;
    }
    let parsed = FtpListFile::from_str(trimmed).ok()?;
    let name = parsed.name().to_string();
    if name.is_empty() {
        return None;
    }
    let modified = Some(DateTime::<Utc>::from(parsed.modified()));
    let metadata = if parsed.is_directory() {
        let mut m = VfsMetadata::dir(modified);
        m.is_hidden = name.starts_with('.');
        m
    } else if parsed.is_symlink() {
        VfsMetadata {
            kind: VfsEntryKind::Symlink,
            size: parsed.size() as u64,
            modified,
            created: None,
            readonly: false,
            permissions: None,
            is_hidden: name.starts_with('.'),
            symlink_target: parsed
                .symlink()
                .map(|p| p.to_string_lossy().into_owned()),
        }
    } else {
        let mut m = VfsMetadata::file(parsed.size() as u64, modified);
        m.is_hidden = name.starts_with('.');
        m
    };
    Some(ParsedFtpEntry { name, metadata })
}

/// Shared process-wide `rustls` `ring` crypto provider reused across FTP/FTPS, WebDAV, and S3
/// so the crate compiles with a single TLS crypto backend (no duplicate `aws-lc-sys`).
pub(crate) fn shared_ring_crypto_provider() -> Arc<suppaftp::rustls::crypto::CryptoProvider> {
    static PROVIDER: OnceLock<Arc<suppaftp::rustls::crypto::CryptoProvider>> = OnceLock::new();
    #[allow(deprecated)]
    let provider = PROVIDER.get_or_init(|| {
        Arc::new(suppaftp::rustls::crypto::ring::default_provider())
    });
    Arc::clone(provider)
}

fn build_rustls_connector() -> VfsResult<RustlsConnector> {
    let mut root_store = RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let provider = shared_ring_crypto_provider();
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| VfsError::Ftp(format!("rustls protocol config error: {e}")))?
        .with_root_certificates(root_store)
        .with_no_client_auth();
    Ok(RustlsConnector::from(Arc::new(config)))
}

fn jiff_civil_to_utc(dt: impl std::fmt::Display) -> Option<DateTime<Utc>> {
    // Parse ISO-8601 civil datetime emitted by `jiff::civil::DateTime::Display` (`YYYY-MM-DDTHH:MM:SS`).
    let s = dt.to_string();
    if let Ok(naive) = NaiveDateTime::parse_from_str(&s, "%Y-%m-%dT%H:%M:%S") {
        return Some(naive.and_utc());
    }
    if let Ok(naive) = NaiveDateTime::parse_from_str(&s, "%Y-%m-%dT%H:%M:%S%.f") {
        return Some(naive.and_utc());
    }
    if let Ok(date) = NaiveDate::parse_from_str(&s, "%Y-%m-%d") {
        return Some(date.and_time(NaiveTime::MIN).and_utc());
    }
    None
}

fn normalize_ftp_path(path: &str) -> String {
    let clean = path.trim().replace('\\', "/");
    let stripped = clean.trim_matches('/');
    if stripped.is_empty() {
        "/".to_string()
    } else {
        format!("/{stripped}")
    }
}

fn join_ftp_path(base: &str, name: &str) -> String {
    if base == "/" {
        format!("/{name}")
    } else {
        format!("{}/{name}", base.trim_end_matches('/'))
    }
}

fn parent_ftp_path(path: &str) -> String {
    let trimmed = path.trim_end_matches('/');
    match trimmed.rfind('/') {
        Some(0) | None => "/".to_string(),
        Some(idx) => trimmed[..idx].to_string(),
    }
}

fn map_ftp_err(path: &str, err: FtpError) -> VfsError {
    match err {
        FtpError::UnexpectedResponse(resp) if resp.status.code() == 550 => {
            VfsError::NotFound(path.to_string())
        }
        other => VfsError::Ftp(format!("FTP operation on '{path}' failed: {other}")),
    }
}
