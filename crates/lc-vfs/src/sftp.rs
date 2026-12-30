use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::Duration;

use chrono::{DateTime, Utc};
use lc_core::{SftpAuthKind, SftpProfile, VfsScheme, VfsUri};
use russh::client;
use russh::keys::{self, PrivateKeyWithHashAlg, PublicKeyOrCertificate};
use russh_sftp::client::SftpSession;
use russh_sftp::protocol::{FileAttributes, FileType, StatusCode};
use serde::{Deserialize, Serialize};
use tokio::runtime::{Builder as RuntimeBuilder, Runtime};

use crate::error::{VfsError, VfsResult};
use crate::provider::{
    DeletePolicy, VfsCapabilities, VfsDirEntry, VfsEntryKind, VfsMetadata, VfsProvider,
};

/// Parsed entry from `~/.ssh/config`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SshConfigEntry {
    pub host_patterns: Vec<String>,
    pub hostname: Option<String>,
    pub user: Option<String>,
    pub port: Option<u16>,
    pub identity_files: Vec<PathBuf>,
    pub identities_only: bool,
    pub connect_timeout_secs: Option<u64>,
}

/// Resolved SSH host parameters after merging all matching `~/.ssh/config` `Host` stanzas.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ResolvedSshHost {
    pub alias: String,
    pub hostname: String,
    pub user: Option<String>,
    pub port: Option<u16>,
    pub identity_files: Vec<PathBuf>,
    pub identities_only: bool,
    pub connect_timeout_secs: Option<u64>,
}

/// Pure-Rust OpenSSH `~/.ssh/config` parser supporting wildcards (`*`, `?`), negated patterns
/// (`!pattern`), `~` path expansion, and OpenSSH first-match-wins option precedence.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SshConfig {
    pub entries: Vec<SshConfigEntry>,
}

impl SshConfig {
    /// Parse OpenSSH config text, expanding `~` using `home_dir` when provided.
    pub fn parse(content: &str, home_dir: Option<&Path>) -> Self {
        let mut entries = Vec::new();
        let mut current: Option<SshConfigEntry> = None;

        for raw_line in content.lines() {
            let trimmed = strip_ssh_comment(raw_line).trim();
            if trimmed.is_empty() {
                continue;
            }
            let Some((key, value)) = split_ssh_kv(trimmed) else {
                continue;
            };
            let key_lower = key.to_ascii_lowercase();

            if key_lower == "host" {
                if let Some(entry) = current.take() {
                    entries.push(entry);
                }
                let patterns = value
                    .split_whitespace()
                    .map(|s| s.trim_matches('"').to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
                current = Some(SshConfigEntry {
                    host_patterns: patterns,
                    ..Default::default()
                });
                continue;
            }

            if key_lower == "match" {
                // Stop accumulating under previous Host stanza on unsupported Match blocks.
                if let Some(entry) = current.take() {
                    entries.push(entry);
                }
                continue;
            }

            let Some(entry) = current.as_mut() else {
                continue;
            };

            let val_clean = value.trim().trim_matches('"');
            match key_lower.as_str() {
                "hostname" if entry.hostname.is_none() => {
                    entry.hostname = Some(val_clean.to_string());
                }
                "user" if entry.user.is_none() => {
                    entry.user = Some(val_clean.to_string());
                }
                "port" if entry.port.is_none() => {
                    if let Ok(port) = val_clean.parse::<u16>() {
                        entry.port = Some(port);
                    }
                }
                "identityfile" => {
                    entry.identity_files.push(expand_tilde(val_clean, home_dir));
                }
                "identitiesonly" => {
                    entry.identities_only = val_clean.eq_ignore_ascii_case("yes")
                        || val_clean.eq_ignore_ascii_case("true");
                }
                "connecttimeout" if entry.connect_timeout_secs.is_none() => {
                    if let Ok(secs) = val_clean.parse::<u64>() {
                        entry.connect_timeout_secs = Some(secs);
                    }
                }
                _ => {}
            }
        }

        if let Some(entry) = current {
            entries.push(entry);
        }

        Self { entries }
    }

    /// Load `~/.ssh/config` from the current user's home directory, returning an empty config if absent.
    pub fn load_default() -> Self {
        let Some(home) = user_home_dir() else {
            return Self::default();
        };
        let config_path = home.join(".ssh").join("config");
        match fs::read_to_string(&config_path) {
            Ok(content) => Self::parse(&content, Some(&home)),
            Err(_) => Self::default(),
        }
    }

    /// Resolve concrete SSH connection settings for `host_alias`.
    pub fn resolve(&self, host_alias: &str) -> ResolvedSshHost {
        let mut resolved = ResolvedSshHost {
            alias: host_alias.to_string(),
            hostname: host_alias.to_string(),
            ..Default::default()
        };
        let mut hostname_set = false;

        for entry in &self.entries {
            if !matches_host_patterns(host_alias, &entry.host_patterns) {
                continue;
            }
            if !hostname_set {
                if let Some(hn) = &entry.hostname {
                    resolved.hostname = hn.clone();
                    hostname_set = true;
                }
            }
            if resolved.user.is_none() {
                resolved.user = entry.user.clone();
            }
            if resolved.port.is_none() {
                resolved.port = entry.port;
            }
            if resolved.connect_timeout_secs.is_none() {
                resolved.connect_timeout_secs = entry.connect_timeout_secs;
            }
            if entry.identities_only {
                resolved.identities_only = true;
            }
            for id_file in &entry.identity_files {
                if !resolved.identity_files.contains(id_file) {
                    resolved.identity_files.push(id_file.clone());
                }
            }
        }

        resolved
    }
}

/// Authentication method for an SFTP connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SftpAuth {
    /// Authenticate with a plaintext password.
    Password(String),
    /// Authenticate with an OpenSSH / PEM private key file on disk.
    PrivateKeyFile {
        key_path: PathBuf,
        passphrase: Option<String>,
    },
    /// Authenticate with an in-memory OpenSSH / PEM private key string.
    PrivateKeyPem {
        pem: String,
        passphrase: Option<String>,
    },
    /// Attempt `none` auth (rare, e.g. test/public SFTP servers).
    None,
}

/// Host key verification policy for SSH connections.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostKeyPolicy {
    /// Verify against `~/.ssh/known_hosts` (or custom path); optionally permit unknown hosts.
    KnownHosts {
        path: Option<PathBuf>,
        accept_unknown: bool,
    },
    /// Accept any server host key (opt-in for development or isolated test environments).
    AcceptAny,
}

impl Default for HostKeyPolicy {
    fn default() -> Self {
        Self::KnownHosts {
            path: None,
            accept_unknown: true,
        }
    }
}

/// Fully resolved parameters used to establish a single SFTP connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SftpConnectionConfig {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub auth_methods: Vec<SftpAuth>,
    pub connect_timeout: Duration,
    pub host_key_policy: HostKeyPolicy,
}

/// Diagnostic summary returned by [`SftpFs::test_connection`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SftpConnectionInfo {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub remote_cwd: String,
    pub auth_method_used: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct SessionKey {
    host: String,
    port: u16,
    username: String,
}

struct PooledSftp {
    ssh_handle: client::Handle<SshClientHandler>,
    sftp: SftpSession,
    auth_method_used: String,
}

struct SshClientHandler {
    host: String,
    port: u16,
    policy: HostKeyPolicy,
}

impl client::Handler for SshClientHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        match &self.policy {
            HostKeyPolicy::AcceptAny => Ok(true),
            HostKeyPolicy::KnownHosts {
                path,
                accept_unknown,
            } => {
                let pub_key = server_public_key.public_key();
                let check = match path {
                    Some(custom_path) => {
                        keys::check_known_hosts_path(&self.host, self.port, &pub_key, custom_path)
                    }
                    None => keys::check_known_hosts(&self.host, self.port, &pub_key),
                };
                match check {
                    Ok(true) => Ok(true),
                    Ok(false) => Ok(*accept_unknown),
                    Err(keys::Error::KeyChanged { .. }) => Ok(false),
                    Err(_) => Ok(*accept_unknown),
                }
            }
        }
    }
}

/// Pure-Rust SSH/SFTP virtual filesystem backed by `russh` (ring crypto) and `russh-sftp`.
pub struct SftpFs {
    profiles: RwLock<Vec<SftpProfile>>,
    explicit_auth: RwLock<HashMap<String, Vec<SftpAuth>>>,
    ssh_config: RwLock<Option<SshConfig>>,
    host_key_policy: RwLock<HostKeyPolicy>,
    connect_timeout: RwLock<Duration>,
    runtime: OnceLock<VfsResult<Arc<Runtime>>>,
    sessions: Mutex<HashMap<SessionKey, Arc<PooledSftp>>>,
}

impl Default for SftpFs {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for SftpFs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SftpFs").finish()
    }
}

impl SftpFs {
    /// Construct an `SftpFs` that lazily loads `~/.ssh/config` on first SFTP use.
    pub fn new() -> Self {
        Self {
            profiles: RwLock::new(Vec::new()),
            explicit_auth: RwLock::new(HashMap::new()),
            ssh_config: RwLock::new(None),
            host_key_policy: RwLock::new(HostKeyPolicy::default()),
            connect_timeout: RwLock::new(Duration::from_secs(15)),
            runtime: OnceLock::new(),
            sessions: Mutex::new(HashMap::new()),
        }
    }

    /// Construct an `SftpFs` with an explicit [`SshConfig`] (useful for deterministic testing).
    pub fn with_ssh_config(ssh_config: SshConfig) -> Self {
        Self {
            profiles: RwLock::new(Vec::new()),
            explicit_auth: RwLock::new(HashMap::new()),
            ssh_config: RwLock::new(Some(ssh_config)),
            host_key_policy: RwLock::new(HostKeyPolicy::default()),
            connect_timeout: RwLock::new(Duration::from_secs(15)),
            runtime: OnceLock::new(),
            sessions: Mutex::new(HashMap::new()),
        }
    }

    /// Register a saved [`SftpProfile`] from `lc-core` configuration.
    pub fn register_profile(&self, profile: SftpProfile) {
        let mut profiles = self
            .profiles
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        profiles.retain(|p| p.id != profile.id);
        profiles.push(profile);
    }

    /// Register explicit authentication credentials for a host (or alias).
    pub fn register_auth(&self, host: impl Into<String>, auth: SftpAuth) {
        let mut map = self
            .explicit_auth
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        map.entry(host.into()).or_default().push(auth);
    }

    /// Replace the active [`SshConfig`].
    pub fn set_ssh_config(&self, ssh_config: SshConfig) {
        let mut guard = self
            .ssh_config
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *guard = Some(ssh_config);
    }

    /// Configure the SSH server host key verification policy.
    pub fn set_host_key_policy(&self, policy: HostKeyPolicy) {
        let mut guard = self
            .host_key_policy
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *guard = policy;
    }

    /// Configure the default TCP/SSH connection timeout.
    pub fn set_connect_timeout(&self, timeout: Duration) {
        let mut guard = self
            .connect_timeout
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *guard = timeout;
    }

    /// Close and clear all pooled SSH/SFTP sessions.
    pub fn disconnect_all(&self) {
        let mut guard = self
            .sessions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.clear();
    }

    /// Resolve a `VfsUri::Sftp` into a concrete [`SftpConnectionConfig`] by combining
    /// URI fields, registered [`SftpProfile`]s, `~/.ssh/config`, and explicit auth hooks.
    pub fn resolve_connection_config(&self, uri: &VfsUri) -> VfsResult<SftpConnectionConfig> {
        let (uri_user, uri_host, uri_port, _path) = Self::extract(uri)?;

        let matched_profile = {
            let profiles = self
                .profiles
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            profiles
                .iter()
                .find(|p| {
                    (p.host.eq_ignore_ascii_case(uri_host) || p.name.eq_ignore_ascii_case(uri_host))
                        && (uri_port == 22 || p.port == uri_port)
                        && (uri_user.is_none()
                            || p.username.is_empty()
                            || uri_user == Some(p.username.as_str()))
                })
                .cloned()
        };

        let use_ssh_config = matched_profile
            .as_ref()
            .map(|p| p.use_ssh_config)
            .unwrap_or(true);
        let lookup_alias = matched_profile
            .as_ref()
            .filter(|p| !p.host.is_empty())
            .map(|p| p.host.as_str())
            .unwrap_or(uri_host);

        let ssh_resolved = if use_ssh_config {
            let existing = {
                let guard = self
                    .ssh_config
                    .read()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                guard.as_ref().map(|cfg| cfg.resolve(lookup_alias))
            };
            if let Some(resolved) = existing {
                Some(resolved)
            } else {
                let loaded = SshConfig::load_default();
                let mut guard = self
                    .ssh_config
                    .write()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                let cfg = guard.get_or_insert(loaded);
                Some(cfg.resolve(lookup_alias))
            }
        } else {
            None
        };

        let host = ssh_resolved
            .as_ref()
            .map(|r| r.hostname.clone())
            .unwrap_or_else(|| lookup_alias.to_string());

        let port = if uri_port != 22 {
            uri_port
        } else if let Some(p) = matched_profile.as_ref().filter(|p| p.port != 22) {
            p.port
        } else if let Some(p) = ssh_resolved.as_ref().and_then(|r| r.port) {
            p
        } else {
            22
        };

        let username = uri_user
            .map(ToString::to_string)
            .or_else(|| {
                matched_profile
                    .as_ref()
                    .map(|p| p.username.clone())
                    .filter(|u| !u.is_empty())
            })
            .or_else(|| ssh_resolved.as_ref().and_then(|r| r.user.clone()))
            .or_else(current_os_username)
            .unwrap_or_else(|| "root".to_string());

        let mut auth_methods = Vec::new();

        // 1. Explicit per-host auth registered programmatically
        {
            let map = self
                .explicit_auth
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            for key in [uri_host, lookup_alias, host.as_str()] {
                if let Some(list) = map.get(key) {
                    for a in list {
                        if !auth_methods.contains(a) {
                            auth_methods.push(a.clone());
                        }
                    }
                }
            }
        }

        // 2. Auth derived from matched SftpProfile
        if let Some(profile) = &matched_profile {
            match &profile.auth {
                SftpAuthKind::Password { password_env } => {
                    if let Some(var) = password_env {
                        if let Ok(secret) = std::env::var(var) {
                            auth_methods.push(SftpAuth::Password(secret));
                        }
                    }
                }
                SftpAuthKind::PrivateKey {
                    key_path,
                    passphrase_env,
                } => {
                    let passphrase = passphrase_env
                        .as_deref()
                        .and_then(|var| std::env::var(var).ok());
                    auth_methods.push(SftpAuth::PrivateKeyFile {
                        key_path: key_path.clone(),
                        passphrase,
                    });
                }
                SftpAuthKind::Agent => {}
            }
        }

        // 3. IdentityFile entries from ~/.ssh/config
        if let Some(resolved) = &ssh_resolved {
            for key_path in &resolved.identity_files {
                let candidate = SftpAuth::PrivateKeyFile {
                    key_path: key_path.clone(),
                    passphrase: None,
                };
                if !auth_methods.contains(&candidate) {
                    auth_methods.push(candidate);
                }
            }
        }

        // 4. Default ~/.ssh/id_ed25519 and ~/.ssh/id_rsa fallback unless IdentitiesOnly
        let identities_only = ssh_resolved.as_ref().is_some_and(|r| r.identities_only);
        if auth_methods.is_empty() && !identities_only {
            if let Some(home) = user_home_dir() {
                for default_key in ["id_ed25519", "id_ecdsa", "id_rsa"] {
                    let candidate_path = home.join(".ssh").join(default_key);
                    if candidate_path.exists() {
                        auth_methods.push(SftpAuth::PrivateKeyFile {
                            key_path: candidate_path,
                            passphrase: None,
                        });
                    }
                }
            }
        }

        let default_timeout = *self
            .connect_timeout
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let connect_timeout = ssh_resolved
            .as_ref()
            .and_then(|r| r.connect_timeout_secs)
            .map(Duration::from_secs)
            .unwrap_or(default_timeout);

        let host_key_policy = self
            .host_key_policy
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();

        Ok(SftpConnectionConfig {
            host,
            port,
            username,
            auth_methods,
            connect_timeout,
            host_key_policy,
        })
    }

    /// Actively connect, authenticate, open the SFTP subsystem, and verify the remote working directory.
    pub fn test_connection(&self, uri: &VfsUri) -> VfsResult<SftpConnectionInfo> {
        let cfg = self.resolve_connection_config(uri)?;
        let rt = self.runtime()?;
        rt.block_on(async {
            let pooled = self.connect_fresh(&cfg).await?;
            let cwd = pooled
                .sftp
                .canonicalize(".")
                .await
                .map_err(|e| VfsError::Sftp(format!("canonicalize failed: {e}")))?;
            Ok(SftpConnectionInfo {
                host: cfg.host.clone(),
                port: cfg.port,
                username: cfg.username.clone(),
                remote_cwd: cwd,
                auth_method_used: pooled.auth_method_used.clone(),
            })
        })
    }

    fn runtime(&self) -> VfsResult<&Arc<Runtime>> {
        let init = self.runtime.get_or_init(|| {
            RuntimeBuilder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .thread_name("lc-vfs-sftp")
                .build()
                .map(Arc::new)
                .map_err(|e| VfsError::Sftp(format!("failed to initialize tokio runtime: {e}")))
        });
        match init {
            Ok(rt) => Ok(rt),
            Err(e) => Err(VfsError::Sftp(e.to_string())),
        }
    }

    fn extract<'a>(uri: &'a VfsUri) -> VfsResult<(Option<&'a str>, &'a str, u16, &'a str)> {
        match uri {
            VfsUri::Sftp {
                username,
                host,
                port,
                path,
            } => Ok((username.as_deref(), host.as_str(), *port, path.as_str())),
            other => Err(VfsError::InvalidUri(format!(
                "SftpFs only handles sftp:// URIs, got {other}"
            ))),
        }
    }

    async fn get_or_connect(&self, cfg: &SftpConnectionConfig) -> VfsResult<Arc<PooledSftp>> {
        let key = SessionKey {
            host: cfg.host.clone(),
            port: cfg.port,
            username: cfg.username.clone(),
        };
        {
            let mut guard = self
                .sessions
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(existing) = guard.get(&key) {
                if !existing.ssh_handle.is_closed() {
                    return Ok(existing.clone());
                }
                guard.remove(&key);
            }
        }

        let pooled = Arc::new(self.connect_fresh(cfg).await?);
        let mut guard = self
            .sessions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.insert(key, pooled.clone());
        Ok(pooled)
    }

    async fn connect_fresh(&self, cfg: &SftpConnectionConfig) -> VfsResult<PooledSftp> {
        if cfg.auth_methods.is_empty() {
            return Err(VfsError::SshAuth(format!(
                "no authentication methods configured for {}@{}:{}",
                cfg.username, cfg.host, cfg.port
            )));
        }

        let mut ssh_client_cfg = client::Config::default();
        ssh_client_cfg.inactivity_timeout = Some(Duration::from_secs(120));
        let ssh_client_cfg = Arc::new(ssh_client_cfg);

        let handler = SshClientHandler {
            host: cfg.host.clone(),
            port: cfg.port,
            policy: cfg.host_key_policy.clone(),
        };

        let addr = (cfg.host.as_str(), cfg.port);
        let connect_fut = client::connect(ssh_client_cfg, addr, handler);
        let mut handle = tokio::time::timeout(cfg.connect_timeout, connect_fut)
            .await
            .map_err(|_| {
                VfsError::Sftp(format!(
                    "connection to {}:{} timed out after {}s",
                    cfg.host,
                    cfg.port,
                    cfg.connect_timeout.as_secs()
                ))
            })?
            .map_err(|e| {
                VfsError::Sftp(format!(
                    "SSH connect failed for {}:{}: {e}",
                    cfg.host, cfg.port
                ))
            })?;

        let mut authenticated_with = None;
        let mut last_err = String::new();

        for method in &cfg.auth_methods {
            match method {
                SftpAuth::Password(password) => {
                    match handle
                        .authenticate_password(&cfg.username, password)
                        .await
                    {
                        Ok(res) if res.success() => {
                            authenticated_with = Some("password".to_string());
                            break;
                        }
                        Ok(_) => last_err = "password rejected by server".to_string(),
                        Err(e) => last_err = format!("password auth error: {e}"),
                    }
                }
                SftpAuth::PrivateKeyFile {
                    key_path,
                    passphrase,
                } => match keys::load_secret_key(key_path, passphrase.as_deref()) {
                    Ok(secret_key) => {
                        let rsa_hash = handle
                            .best_supported_rsa_hash()
                            .await
                            .ok()
                            .flatten()
                            .flatten();
                        let pk = PrivateKeyWithHashAlg::new(Arc::new(secret_key), rsa_hash);
                        match handle.authenticate_publickey(&cfg.username, pk).await {
                            Ok(res) if res.success() => {
                                authenticated_with =
                                    Some(format!("private_key({})", key_path.display()));
                                break;
                            }
                            Ok(_) => {
                                last_err =
                                    format!("public key '{}' rejected", key_path.display())
                            }
                            Err(e) => last_err = format!("public key auth error: {e}"),
                        }
                    }
                    Err(e) => {
                        last_err =
                            format!("failed to load private key '{}': {e}", key_path.display())
                    }
                },
                SftpAuth::PrivateKeyPem { pem, passphrase } => {
                    match keys::decode_secret_key(pem, passphrase.as_deref()) {
                        Ok(secret_key) => {
                            let rsa_hash = handle
                                .best_supported_rsa_hash()
                                .await
                                .ok()
                                .flatten()
                                .flatten();
                            let pk = PrivateKeyWithHashAlg::new(Arc::new(secret_key), rsa_hash);
                            match handle.authenticate_publickey(&cfg.username, pk).await {
                                Ok(res) if res.success() => {
                                    authenticated_with = Some("private_key(pem)".to_string());
                                    break;
                                }
                                Ok(_) => last_err = "PEM public key rejected".to_string(),
                                Err(e) => last_err = format!("PEM public key auth error: {e}"),
                            }
                        }
                        Err(e) => last_err = format!("failed to decode PEM private key: {e}"),
                    }
                }
                SftpAuth::None => match handle.authenticate_none(&cfg.username).await {
                    Ok(res) if res.success() => {
                        authenticated_with = Some("none".to_string());
                        break;
                    }
                    Ok(_) => last_err = "none auth rejected".to_string(),
                    Err(e) => last_err = format!("none auth error: {e}"),
                },
            }
        }

        let Some(auth_method_used) = authenticated_with else {
            return Err(VfsError::SshAuth(format!(
                "all authentication methods failed for {}@{}:{}: {last_err}",
                cfg.username, cfg.host, cfg.port
            )));
        };

        let channel = handle
            .channel_open_session()
            .await
            .map_err(|e| VfsError::Sftp(format!("failed to open SSH session channel: {e}")))?;
        channel
            .request_subsystem(true, "sftp")
            .await
            .map_err(|e| VfsError::Sftp(format!("failed to request SFTP subsystem: {e}")))?;

        let sftp = SftpSession::new(channel.into_stream())
            .await
            .map_err(|e| VfsError::Sftp(format!("failed to initialize SFTP session: {e}")))?;

        Ok(PooledSftp {
            ssh_handle: handle,
            sftp,
            auth_method_used,
        })
    }

    async fn create_dir_all_remote(sftp: &SftpSession, remote_path: &str) -> VfsResult<()> {
        let normalized = normalize_remote_path(remote_path);
        if normalized == "/" {
            return Ok(());
        }

        let mut current = String::new();
        for segment in normalized.split('/').filter(|s| !s.is_empty()) {
            current.push('/');
            current.push_str(segment);
            match sftp.try_exists(&current).await {
                Ok(true) => continue,
                Ok(false) => {
                    sftp.create_dir(&current)
                        .await
                        .map_err(|e| map_sftp_err(&current, e))?;
                }
                Err(e) => return Err(map_sftp_err(&current, e)),
            }
        }
        Ok(())
    }

    fn remove_recursive_remote<'a>(
        sftp: &'a SftpSession,
        remote_path: &'a str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = VfsResult<()>> + Send + 'a>> {
        Box::pin(async move {
            let meta = sftp
                .symlink_metadata(remote_path)
                .await
                .map_err(|e| map_sftp_err(remote_path, e))?;
            if meta.is_dir() {
                let entries = sftp
                    .read_dir(remote_path)
                    .await
                    .map_err(|e| map_sftp_err(remote_path, e))?;
                for entry in entries {
                    let name = entry.file_name();
                    if name == "." || name == ".." {
                        continue;
                    }
                    let child = join_remote_path(remote_path, &name);
                    Self::remove_recursive_remote(sftp, &child).await?;
                }
                sftp.remove_dir(remote_path)
                    .await
                    .map_err(|e| map_sftp_err(remote_path, e))?;
            } else {
                sftp.remove_file(remote_path)
                    .await
                    .map_err(|e| map_sftp_err(remote_path, e))?;
            }
            Ok(())
        })
    }
}

impl VfsProvider for SftpFs {
    fn scheme(&self) -> VfsScheme {
        VfsScheme::Sftp
    }

    fn capabilities(&self) -> VfsCapabilities {
        VfsCapabilities {
            read: true,
            write: true,
            create_dir: true,
            delete: true,
            recycle_bin: false,
            rename: true,
            preserve_mtime: true,
            supports_streaming_read: false,
        }
    }

    fn list_dir(&self, uri: &VfsUri) -> VfsResult<Vec<VfsDirEntry>> {
        let (_, _, _, remote_path) = Self::extract(uri)?;
        let cfg = self.resolve_connection_config(uri)?;
        let rt = self.runtime()?;
        let normalized = normalize_remote_path(remote_path);

        rt.block_on(async {
            let pooled = self.get_or_connect(&cfg).await?;
            let read_dir = pooled
                .sftp
                .read_dir(&normalized)
                .await
                .map_err(|e| map_sftp_err(&normalized, e))?;

            let mut entries = Vec::new();
            for entry in read_dir {
                let name = entry.file_name();
                if name == "." || name == ".." {
                    continue;
                }
                let metadata = metadata_from_sftp(&name, &entry.metadata());
                entries.push(VfsDirEntry {
                    uri: uri.join(&name),
                    name,
                    metadata,
                });
            }

            entries.sort_by(|a, b| {
                b.metadata
                    .is_dir()
                    .cmp(&a.metadata.is_dir())
                    .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
                    .then_with(|| a.name.cmp(&b.name))
            });
            Ok(entries)
        })
    }

    fn stat(&self, uri: &VfsUri) -> VfsResult<VfsMetadata> {
        let (_, _, _, remote_path) = Self::extract(uri)?;
        let cfg = self.resolve_connection_config(uri)?;
        let rt = self.runtime()?;
        let normalized = normalize_remote_path(remote_path);
        let name = uri.file_name().unwrap_or_default();

        rt.block_on(async {
            let pooled = self.get_or_connect(&cfg).await?;
            let attrs = pooled
                .sftp
                .metadata(&normalized)
                .await
                .map_err(|e| map_sftp_err(&normalized, e))?;
            Ok(metadata_from_sftp(&name, &attrs))
        })
    }

    fn read_bytes(&self, uri: &VfsUri) -> VfsResult<Vec<u8>> {
        let (_, _, _, remote_path) = Self::extract(uri)?;
        let cfg = self.resolve_connection_config(uri)?;
        let rt = self.runtime()?;
        let normalized = normalize_remote_path(remote_path);

        rt.block_on(async {
            let pooled = self.get_or_connect(&cfg).await?;
            pooled
                .sftp
                .read(&normalized)
                .await
                .map_err(|e| map_sftp_err(&normalized, e))
        })
    }

    fn write_bytes(&self, uri: &VfsUri, data: &[u8]) -> VfsResult<()> {
        let (_, _, _, remote_path) = Self::extract(uri)?;
        let cfg = self.resolve_connection_config(uri)?;
        let rt = self.runtime()?;
        let normalized = normalize_remote_path(remote_path);

        rt.block_on(async {
            let pooled = self.get_or_connect(&cfg).await?;
            if let Some((parent, _)) = normalized.rsplit_once('/') {
                if !parent.is_empty() {
                    Self::create_dir_all_remote(&pooled.sftp, parent).await?;
                }
            }
            pooled
                .sftp
                .write(&normalized, data)
                .await
                .map_err(|e| map_sftp_err(&normalized, e))
        })
    }

    fn create_dir_all(&self, uri: &VfsUri) -> VfsResult<()> {
        let (_, _, _, remote_path) = Self::extract(uri)?;
        let cfg = self.resolve_connection_config(uri)?;
        let rt = self.runtime()?;

        rt.block_on(async {
            let pooled = self.get_or_connect(&cfg).await?;
            Self::create_dir_all_remote(&pooled.sftp, remote_path).await
        })
    }

    fn delete(&self, uri: &VfsUri, policy: DeletePolicy) -> VfsResult<()> {
        if policy == DeletePolicy::RecycleBin {
            return Err(VfsError::Unsupported {
                scheme: VfsScheme::Sftp,
                operation: "delete with RecycleBin policy (use DeletePolicy::Permanent for remote SFTP)",
            });
        }
        let (_, _, _, remote_path) = Self::extract(uri)?;
        let cfg = self.resolve_connection_config(uri)?;
        let rt = self.runtime()?;
        let normalized = normalize_remote_path(remote_path);

        rt.block_on(async {
            let pooled = self.get_or_connect(&cfg).await?;
            Self::remove_recursive_remote(&pooled.sftp, &normalized).await
        })
    }

    fn rename(&self, from: &VfsUri, to: &VfsUri) -> VfsResult<()> {
        let (_, from_host, from_port, from_path) = Self::extract(from)?;
        let (_, to_host, to_port, to_path) = Self::extract(to)?;
        if from_host != to_host || from_port != to_port {
            return Err(VfsError::Sftp(
                "cannot rename across different SFTP hosts".into(),
            ));
        }

        let cfg = self.resolve_connection_config(from)?;
        let rt = self.runtime()?;
        let src = normalize_remote_path(from_path);
        let dst = normalize_remote_path(to_path);

        rt.block_on(async {
            let pooled = self.get_or_connect(&cfg).await?;
            match pooled.sftp.posix_rename(&src, &dst).await {
                Ok(true) => Ok(()),
                Ok(false) => pooled
                    .sftp
                    .rename(&src, &dst)
                    .await
                    .map_err(|e| map_sftp_err(&src, e)),
                Err(e) => Err(map_sftp_err(&src, e)),
            }
        })
    }

    fn set_mtime(&self, uri: &VfsUri, mtime: DateTime<Utc>) -> VfsResult<()> {
        let (_, _, _, remote_path) = Self::extract(uri)?;
        let cfg = self.resolve_connection_config(uri)?;
        let rt = self.runtime()?;
        let normalized = normalize_remote_path(remote_path);

        rt.block_on(async {
            let pooled = self.get_or_connect(&cfg).await?;
            let secs = mtime.timestamp().max(0) as u32;
            let attrs = FileAttributes {
                mtime: Some(secs),
                atime: Some(secs),
                ..FileAttributes::empty()
            };
            pooled
                .sftp
                .set_metadata(&normalized, attrs)
                .await
                .map_err(|e| map_sftp_err(&normalized, e))
        })
    }
}

fn metadata_from_sftp(name: &str, attrs: &FileAttributes) -> VfsMetadata {
    let kind = match attrs.file_type() {
        FileType::Dir => VfsEntryKind::Directory,
        FileType::File => VfsEntryKind::File,
        FileType::Symlink => VfsEntryKind::Symlink,
        FileType::Other => VfsEntryKind::Other,
    };
    let modified = attrs
        .mtime
        .and_then(|secs| DateTime::<Utc>::from_timestamp(secs as i64, 0));
    let readonly = attrs.permissions.is_some_and(|p| (p & 0o222) == 0);

    VfsMetadata {
        kind,
        size: if kind == VfsEntryKind::File {
            attrs.size.unwrap_or(0)
        } else {
            0
        },
        modified,
        created: None,
        readonly,
        permissions: attrs.permissions,
        is_hidden: name.starts_with('.'),
        symlink_target: None,
    }
}

fn map_sftp_err(path: &str, err: russh_sftp::client::error::Error) -> VfsError {
    match &err {
        russh_sftp::client::error::Error::Status(status)
            if status.status_code == StatusCode::NoSuchFile =>
        {
            VfsError::NotFound(path.to_string())
        }
        _ => VfsError::Sftp(format!("{path}: {err}")),
    }
}

/// Normalize a remote POSIX SFTP path (collapse `//`, ensure leading `/`).
pub fn normalize_remote_path(raw: &str) -> String {
    let replaced = raw.replace('\\', "/");
    let mut parts = Vec::new();
    for seg in replaced.split('/') {
        match seg {
            "" | "." => continue,
            ".." => {
                parts.pop();
            }
            s => parts.push(s),
        }
    }
    if parts.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", parts.join("/"))
    }
}

fn join_remote_path(base: &str, child: &str) -> String {
    let base = normalize_remote_path(base);
    if base == "/" {
        format!("/{child}")
    } else {
        format!("{base}/{child}")
    }
}

fn strip_ssh_comment(line: &str) -> &str {
    let mut in_quotes = false;
    for (idx, ch) in line.char_indices() {
        match ch {
            '"' => in_quotes = !in_quotes,
            '#' if !in_quotes => return &line[..idx],
            _ => {}
        }
    }
    line
}

fn split_ssh_kv(line: &str) -> Option<(&str, &str)> {
    // OpenSSH accepts both `Key Value` and `Key=Value`.
    if let Some((k, v)) = line.split_once('=') {
        if !k.trim().contains(char::is_whitespace) {
            return Some((k.trim(), v.trim()));
        }
    }
    let idx = line.find(char::is_whitespace)?;
    Some((line[..idx].trim(), line[idx..].trim()))
}

fn expand_tilde(raw: &str, home_dir: Option<&Path>) -> PathBuf {
    if raw == "~" {
        return home_dir
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from(raw));
    }
    if let Some(rest) = raw.strip_prefix("~/").or_else(|| raw.strip_prefix("~\\")) {
        if let Some(home) = home_dir {
            return home.join(rest);
        }
    }
    PathBuf::from(raw)
}

fn matches_host_patterns(host: &str, patterns: &[String]) -> bool {
    let mut matched_positive = false;
    for pat in patterns {
        if let Some(neg) = pat.strip_prefix('!') {
            if wildcard_match(neg, host) {
                return false;
            }
        } else if wildcard_match(pat, host) {
            matched_positive = true;
        }
    }
    matched_positive
}

fn wildcard_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.to_ascii_lowercase().chars().collect();
    let t: Vec<char> = text.to_ascii_lowercase().chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_idx: Option<usize> = None;
    let mut match_idx = 0usize;

    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_idx = Some(pi);
            match_idx = ti;
            pi += 1;
        } else if let Some(si) = star_idx {
            pi = si + 1;
            match_idx += 1;
            ti = match_idx;
        } else {
            return false;
        }
    }

    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }

    pi == p.len()
}

fn user_home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
}

fn current_os_username() -> Option<String> {
    std::env::var("USER")
        .or_else(|_| std::env::var("USERNAME"))
        .ok()
        .filter(|s| !s.is_empty())
}
