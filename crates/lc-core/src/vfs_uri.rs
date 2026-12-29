use std::fmt;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::error::{CoreError, CoreResult};

/// Supported virtual file system schemes in LovelyCompare.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum VfsScheme {
    File,
    Zip,
    Tar,
    SevenZ,
    Rar,
    Sftp,
    Git,
    S3,
    WebDav,
    Ftp,
}

impl VfsScheme {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::File => "file",
            Self::Zip => "zip",
            Self::Tar => "tar",
            Self::SevenZ => "7z",
            Self::Rar => "rar",
            Self::Sftp => "sftp",
            Self::Git => "git",
            Self::S3 => "s3",
            Self::WebDav => "webdav",
            Self::Ftp => "ftp",
        }
    }
}

impl fmt::Display for VfsScheme {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Canonical virtual filesystem URI used across all LovelyCompare sessions.
///
/// Supported canonical string forms:
/// - `file:///E:/src/main.rs`, `file:///etc/hosts`, or Windows UNC `file://server/share/file.txt` (`\\server\share\file.txt`)
/// - `zip:///E:/bundle.zip!/dir/file.txt` (inner path empty means archive root)
/// - `tar:///E:/backup.tar.gz!/dir/file.txt`
/// - `7z:///E:/archive.7z!/dir/file.txt`
/// - `rar:///E:/pack.rar!/dir/file.txt`
/// - `sftp://alice@example.com:22/srv/app/config.toml` (user and port optional)
/// - `git:///E:/repo@HEAD!/src/lib.rs` (also parses `git:///E:/repo?rev=HEAD&path=src/lib.rs`)
/// - `s3://my-bucket/prefix/object.parquet` (optional `?endpoint=https://...`)
/// - `webdav://user@dav.example.com/path` (`dav://` alias, `davs://`/`webdavs://` for TLS)
/// - `ftp://user@ftp.example.com/pub/file.bin` (`ftps://` for TLS)
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum VfsUri {
    File {
        path: PathBuf,
    },
    Zip {
        archive: PathBuf,
        inner: String,
    },
    Tar {
        archive: PathBuf,
        inner: String,
    },
    SevenZ {
        archive: PathBuf,
        inner: String,
    },
    Rar {
        archive: PathBuf,
        inner: String,
    },
    Sftp {
        username: Option<String>,
        host: String,
        port: u16,
        path: String,
    },
    Git {
        repo: PathBuf,
        rev: String,
        path: String,
    },
    S3 {
        bucket: String,
        key: String,
        endpoint: Option<String>,
    },
    WebDav {
        tls: bool,
        username: Option<String>,
        host: String,
        port: Option<u16>,
        path: String,
    },
    Ftp {
        tls: bool,
        username: Option<String>,
        host: String,
        port: u16,
        path: String,
    },
}

impl VfsUri {
    /// Construct a `file://` URI from a local filesystem path.
    pub fn from_local_path(path: impl Into<PathBuf>) -> Self {
        Self::File {
            path: normalize_local_path(path.into()),
        }
    }

    /// Construct a `zip://` URI pointing to an archive and optional inner relative path.
    pub fn zip(archive: impl Into<PathBuf>, inner: impl Into<String>) -> Self {
        Self::Zip {
            archive: normalize_local_path(archive.into()),
            inner: normalize_inner_path(&inner.into()),
        }
    }

    /// Construct a `tar://` URI pointing to a `.tar` / `.tar.gz` / `.tgz` archive and inner path.
    pub fn tar(archive: impl Into<PathBuf>, inner: impl Into<String>) -> Self {
        Self::Tar {
            archive: normalize_local_path(archive.into()),
            inner: normalize_inner_path(&inner.into()),
        }
    }

    /// Construct a `7z://` URI pointing to a `.7z` archive and optional inner relative path.
    pub fn seven_z(archive: impl Into<PathBuf>, inner: impl Into<String>) -> Self {
        Self::SevenZ {
            archive: normalize_local_path(archive.into()),
            inner: normalize_inner_path(&inner.into()),
        }
    }

    /// Construct a `rar://` URI pointing to a `.rar` archive and optional inner relative path.
    pub fn rar(archive: impl Into<PathBuf>, inner: impl Into<String>) -> Self {
        Self::Rar {
            archive: normalize_local_path(archive.into()),
            inner: normalize_inner_path(&inner.into()),
        }
    }

    /// Returns `true` if `path` matches a tar-family archive extension (case-insensitive):
    /// `.tar`, `.tar.gz`, `.tgz`, `.tar.bz2`, `.tbz2`, `.tbz`, `.tar.xz`, `.txz`,
    /// `.tar.zst`, `.tzst`, `.tar.lzma`, `.tlz`.
    pub fn is_tar_family_path(path: &Path) -> bool {
        is_tar_family_path(path)
    }

    /// Returns `true` if `path` is a single-stream compressed file (`.gz`, `.bz2`, `.xz`, `.zst`)
    /// that is NOT already a `.tar.*` compound archive (case-insensitive).
    pub fn is_single_compressed_path(path: &Path) -> bool {
        is_single_compressed_path(path)
    }

    /// Returns `true` if `path` matches a ZIP-family container extension (case-insensitive):
    /// `.zip`, `.jar`, `.war`, `.ear`, `.aar`, `.apk`, `.aab`, `.xapk`, `.ipa`,
    /// `.whl`, `.nupkg`, `.xpi`, `.crx`, `.cbz`.
    pub fn is_zip_family_path(path: &Path) -> bool {
        is_zip_family_path(path)
    }

    /// Returns `true` if `path` matches any supported archive or single-compressed file format
    /// (tar family, single compressed, zip family, `.7z`, `.rar`).
    pub fn is_archive_file_path(path: &Path) -> bool {
        is_archive_file_path(path)
    }

    /// Promote a local archive file URI (`file://...`) into its corresponding virtual archive root
    /// URI (`rar://`, `7z://`, `tar://`, or `zip://`). Directories, non-archive files, and
    /// already-virtual URIs are returned unchanged.
    pub fn promote_local_archive(&self) -> Self {
        let Self::File { path } = self else {
            return self.clone();
        };
        if path.is_dir() {
            return self.clone();
        }
        if has_ascii_extension(path, "rar") {
            Self::rar(path, "")
        } else if has_ascii_extension(path, "7z") {
            Self::seven_z(path, "")
        } else if is_tar_family_path(path) || is_single_compressed_path(path) {
            Self::tar(path, "")
        } else if is_zip_family_path(path) {
            Self::zip(path, "")
        } else {
            self.clone()
        }
    }

    /// Construct an `s3://` object storage URI.
    pub fn s3(bucket: impl Into<String>, key: impl Into<String>) -> Self {
        Self::s3_with_endpoint(bucket, key, None)
    }

    /// Construct an `s3://` object storage URI with an optional custom endpoint URL (e.g. MinIO / R2).
    pub fn s3_with_endpoint(
        bucket: impl Into<String>,
        key: impl Into<String>,
        endpoint: Option<String>,
    ) -> Self {
        Self::S3 {
            bucket: bucket.into().trim().to_string(),
            key: normalize_inner_path(&key.into()),
            endpoint: endpoint.map(|e| e.trim().to_string()).filter(|e| !e.is_empty()),
        }
    }

    /// Construct a `webdav://` or `davs://` URI.
    pub fn webdav(
        tls: bool,
        username: Option<String>,
        host: impl Into<String>,
        port: Option<u16>,
        path: impl Into<String>,
    ) -> Self {
        Self::WebDav {
            tls,
            username: username.filter(|u| !u.is_empty()),
            host: host.into(),
            port,
            path: normalize_remote_slash_path(&path.into()),
        }
    }

    /// Construct an `ftp://` or `ftps://` URI.
    pub fn ftp(
        tls: bool,
        username: Option<String>,
        host: impl Into<String>,
        port: u16,
        path: impl Into<String>,
    ) -> Self {
        Self::Ftp {
            tls,
            username: username.filter(|u| !u.is_empty()),
            host: host.into(),
            port,
            path: normalize_remote_slash_path(&path.into()),
        }
    }

    /// Construct an `sftp://` URI.
    pub fn sftp(
        username: Option<String>,
        host: impl Into<String>,
        port: u16,
        path: impl Into<String>,
    ) -> Self {
        let raw_path = path.into();
        let normalized_path = if raw_path.is_empty() {
            "/".to_string()
        } else if raw_path.starts_with('/') {
            raw_path
        } else {
            format!("/{raw_path}")
        };
        Self::Sftp {
            username: username.filter(|u| !u.is_empty()),
            host: host.into(),
            port,
            path: normalized_path,
        }
    }

    /// Construct a `git://` URI pointing to a repository, revision (branch/tag/commit/WORKTREE/INDEX), and inner path.
    pub fn git(
        repo: impl Into<PathBuf>,
        rev: impl Into<String>,
        path: impl Into<String>,
    ) -> Self {
        let rev = rev.into();
        Self::Git {
            repo: normalize_local_path(repo.into()),
            rev: if rev.is_empty() {
                "HEAD".to_string()
            } else {
                rev
            },
            path: normalize_inner_path(&path.into()),
        }
    }

    /// Parse a URI string or bare local filesystem path (Windows or POSIX) into a [`VfsUri`].
    pub fn parse(input: &str) -> CoreResult<Self> {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            return Err(CoreError::InvalidVfsUri {
                input: input.to_string(),
                reason: "URI cannot be empty".into(),
            });
        }

        // Handle Windows drive letter paths like `C:\foo`, `E:/bar`, or UNC `\\server\share`.
        if looks_like_windows_drive_path(trimmed) || is_unc_path_str(trimmed) {
            return Ok(Self::from_local_path(normalize_unc_if_needed(trimmed)));
        }

        if let Some((scheme_raw, rest)) = trimmed.split_once("://") {
            let scheme = scheme_raw.to_ascii_lowercase();
            match scheme.as_str() {
                "file" => parse_file_uri(input, rest),
                "zip" => parse_archive_uri(input, rest, ArchiveKind::Zip),
                "tar" => parse_archive_uri(input, rest, ArchiveKind::Tar),
                "7z" => parse_archive_uri(input, rest, ArchiveKind::SevenZ),
                "rar" => parse_archive_uri(input, rest, ArchiveKind::Rar),
                "sftp" => parse_sftp_uri(input, rest),
                "git" => parse_git_uri(input, rest),
                "s3" => parse_s3_uri(input, rest),
                "webdav" | "dav" => parse_webdav_uri(input, rest, false),
                "davs" | "webdavs" => parse_webdav_uri(input, rest, true),
                "ftp" => parse_ftp_uri(input, rest, false),
                "ftps" => parse_ftp_uri(input, rest, true),
                other => Err(CoreError::UnsupportedScheme(other.to_string())),
            }
        } else {
            // Treat bare relative or POSIX absolute path as a local file URI.
            Ok(Self::from_local_path(trimmed))
        }
    }

    pub const fn scheme(&self) -> VfsScheme {
        match self {
            Self::File { .. } => VfsScheme::File,
            Self::Zip { .. } => VfsScheme::Zip,
            Self::Tar { .. } => VfsScheme::Tar,
            Self::SevenZ { .. } => VfsScheme::SevenZ,
            Self::Rar { .. } => VfsScheme::Rar,
            Self::Sftp { .. } => VfsScheme::Sftp,
            Self::Git { .. } => VfsScheme::Git,
            Self::S3 { .. } => VfsScheme::S3,
            Self::WebDav { .. } => VfsScheme::WebDav,
            Self::Ftp { .. } => VfsScheme::Ftp,
        }
    }

    /// Returns the local path when this URI points directly to a local file or folder.
    pub fn local_path(&self) -> Option<&Path> {
        match self {
            Self::File { path } => Some(path.as_path()),
            _ => None,
        }
    }

    /// Returns the terminal file or directory name if present.
    pub fn file_name(&self) -> Option<String> {
        match self {
            Self::File { path } => path
                .file_name()
                .map(|s| s.to_string_lossy().into_owned()),
            Self::Zip { archive, inner }
            | Self::Tar { archive, inner }
            | Self::SevenZ { archive, inner }
            | Self::Rar { archive, inner } => {
                if inner.is_empty() {
                    archive
                        .file_name()
                        .map(|s| s.to_string_lossy().into_owned())
                } else {
                    inner.rsplit('/').next().map(ToString::to_string)
                }
            }
            Self::Sftp { path, host, .. }
            | Self::WebDav { path, host, .. }
            | Self::Ftp { path, host, .. } => {
                let clean = path.trim_end_matches('/');
                if clean.is_empty() {
                    Some(host.clone())
                } else {
                    clean.rsplit('/').next().map(ToString::to_string)
                }
            }
            Self::Git { repo, path, rev } => {
                if path.is_empty() {
                    let repo_name = repo
                        .file_name()
                        .map(|s| s.to_string_lossy().into_owned())
                        .unwrap_or_else(|| "repo".into());
                    Some(format!("{repo_name}@{rev}"))
                } else {
                    path.rsplit('/').next().map(ToString::to_string)
                }
            }
            Self::S3 { bucket, key, .. } => {
                if key.is_empty() {
                    Some(bucket.clone())
                } else {
                    key.rsplit('/').next().map(ToString::to_string)
                }
            }
        }
    }

    /// Returns the lowercase file extension without the leading dot, if any.
    pub fn extension(&self) -> Option<String> {
        let name = self.file_name()?;
        let (_, ext) = name.rsplit_once('.')?;
        if ext.is_empty() || ext.contains('/') || ext.contains('\\') {
            None
        } else {
            Some(ext.to_ascii_lowercase())
        }
    }

    /// Compact human-friendly label for tabs, breadcrumbs, and history entries.
    pub fn display_short(&self) -> String {
        match self {
            Self::File { path } => path.to_string_lossy().into_owned(),
            Self::Zip { archive, inner } => {
                let name = archive
                    .file_name()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_else(|| archive.to_string_lossy().into_owned());
                if inner.is_empty() {
                    format!("zip:{name}")
                } else {
                    format!("{name}!/{inner}")
                }
            }
            Self::Tar { archive, inner } => {
                let name = archive
                    .file_name()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_else(|| archive.to_string_lossy().into_owned());
                if inner.is_empty() {
                    format!("tar:{name}")
                } else {
                    format!("{name}!/{inner}")
                }
            }
            Self::SevenZ { archive, inner } => {
                let name = archive
                    .file_name()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_else(|| archive.to_string_lossy().into_owned());
                if inner.is_empty() {
                    format!("7z:{name}")
                } else {
                    format!("{name}!/{inner}")
                }
            }
            Self::Rar { archive, inner } => {
                let name = archive
                    .file_name()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_else(|| archive.to_string_lossy().into_owned());
                if inner.is_empty() {
                    format!("rar:{name}")
                } else {
                    format!("{name}!/{inner}")
                }
            }
            Self::Sftp {
                username,
                host,
                port,
                path,
            } => {
                let auth = username
                    .as_deref()
                    .map(|u| format!("{u}@"))
                    .unwrap_or_default();
                let port_part = if *port == 22 {
                    String::new()
                } else {
                    format!(":{port}")
                };
                format!("sftp://{auth}{host}{port_part}{path}")
            }
            Self::Git { repo, rev, path } => {
                let repo_name = repo
                    .file_name()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_else(|| repo.to_string_lossy().into_owned());
                if path.is_empty() {
                    format!("git:{repo_name}@{rev}")
                } else {
                    format!("git:{repo_name}@{rev}:{path}")
                }
            }
            Self::S3 { bucket, key, .. } => {
                if key.is_empty() {
                    format!("s3://{bucket}")
                } else {
                    format!("s3://{bucket}/{key}")
                }
            }
            Self::WebDav {
                tls,
                username,
                host,
                port,
                path,
            } => {
                let scheme = if *tls { "davs" } else { "webdav" };
                let auth = username
                    .as_deref()
                    .map(|u| format!("{u}@"))
                    .unwrap_or_default();
                let port_part = port.map(|p| format!(":{p}")).unwrap_or_default();
                format!("{scheme}://{auth}{host}{port_part}{path}")
            }
            Self::Ftp {
                tls,
                username,
                host,
                port,
                path,
            } => {
                let (scheme, default_port) = if *tls { ("ftps", 990) } else { ("ftp", 21) };
                let auth = username
                    .as_deref()
                    .map(|u| format!("{u}@"))
                    .unwrap_or_default();
                let port_part = if *port == default_port {
                    String::new()
                } else {
                    format!(":{port}")
                };
                format!("{scheme}://{auth}{host}{port_part}{path}")
            }
        }
    }

    /// Join a relative child segment onto this URI.
    pub fn join(&self, segment: &str) -> Self {
        let clean_seg = segment.trim_matches(|c| c == '/' || c == '\\');
        if clean_seg.is_empty() {
            return self.clone();
        }
        match self {
            Self::File { path } => Self::File {
                path: path.join(clean_seg),
            },
            Self::Zip { archive, inner } => Self::Zip {
                archive: archive.clone(),
                inner: join_inner(inner, clean_seg),
            },
            Self::Tar { archive, inner } => Self::Tar {
                archive: archive.clone(),
                inner: join_inner(inner, clean_seg),
            },
            Self::SevenZ { archive, inner } => Self::SevenZ {
                archive: archive.clone(),
                inner: join_inner(inner, clean_seg),
            },
            Self::Rar { archive, inner } => Self::Rar {
                archive: archive.clone(),
                inner: join_inner(inner, clean_seg),
            },
            Self::Sftp {
                username,
                host,
                port,
                path,
            } => Self::Sftp {
                username: username.clone(),
                host: host.clone(),
                port: *port,
                path: join_remote_path(path, clean_seg),
            },
            Self::Git { repo, rev, path } => Self::Git {
                repo: repo.clone(),
                rev: rev.clone(),
                path: join_inner(path, clean_seg),
            },
            Self::S3 {
                bucket,
                key,
                endpoint,
            } => Self::S3 {
                bucket: bucket.clone(),
                key: join_inner(key, clean_seg),
                endpoint: endpoint.clone(),
            },
            Self::WebDav {
                tls,
                username,
                host,
                port,
                path,
            } => Self::WebDav {
                tls: *tls,
                username: username.clone(),
                host: host.clone(),
                port: *port,
                path: join_remote_path(path, clean_seg),
            },
            Self::Ftp {
                tls,
                username,
                host,
                port,
                path,
            } => Self::Ftp {
                tls: *tls,
                username: username.clone(),
                host: host.clone(),
                port: *port,
                path: join_remote_path(path, clean_seg),
            },
        }
    }

    /// Return the parent URI if one exists.
    pub fn parent(&self) -> Option<Self> {
        match self {
            Self::File { path } => path.parent().map(|p| Self::File {
                path: p.to_path_buf(),
            }),
            Self::Zip { archive, inner } => {
                if inner.is_empty() {
                    None
                } else {
                    Some(Self::Zip {
                        archive: archive.clone(),
                        inner: parent_inner(inner),
                    })
                }
            }
            Self::Tar { archive, inner } => {
                if inner.is_empty() {
                    None
                } else {
                    Some(Self::Tar {
                        archive: archive.clone(),
                        inner: parent_inner(inner),
                    })
                }
            }
            Self::SevenZ { archive, inner } => {
                if inner.is_empty() {
                    None
                } else {
                    Some(Self::SevenZ {
                        archive: archive.clone(),
                        inner: parent_inner(inner),
                    })
                }
            }
            Self::Rar { archive, inner } => {
                if inner.is_empty() {
                    None
                } else {
                    Some(Self::Rar {
                        archive: archive.clone(),
                        inner: parent_inner(inner),
                    })
                }
            }
            Self::Sftp {
                username,
                host,
                port,
                path,
            } => parent_remote_path(path).map(|next| Self::Sftp {
                username: username.clone(),
                host: host.clone(),
                port: *port,
                path: next,
            }),
            Self::Git { repo, rev, path } => {
                if path.is_empty() {
                    None
                } else {
                    Some(Self::Git {
                        repo: repo.clone(),
                        rev: rev.clone(),
                        path: parent_inner(path),
                    })
                }
            }
            Self::S3 {
                bucket,
                key,
                endpoint,
            } => {
                if key.is_empty() {
                    None
                } else {
                    Some(Self::S3 {
                        bucket: bucket.clone(),
                        key: parent_inner(key),
                        endpoint: endpoint.clone(),
                    })
                }
            }
            Self::WebDav {
                tls,
                username,
                host,
                port,
                path,
            } => parent_remote_path(path).map(|next| Self::WebDav {
                tls: *tls,
                username: username.clone(),
                host: host.clone(),
                port: *port,
                path: next,
            }),
            Self::Ftp {
                tls,
                username,
                host,
                port,
                path,
            } => parent_remote_path(path).map(|next| Self::Ftp {
                tls: *tls,
                username: username.clone(),
                host: host.clone(),
                port: *port,
                path: next,
            }),
        }
    }
}

impl fmt::Display for VfsUri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::File { path } => {
                let raw = path.to_string_lossy();
                if is_unc_path_str(&raw) {
                    let unc_body = raw
                        .trim_start_matches(['\\', '/'])
                        .replace('\\', "/");
                    write!(f, "file://{unc_body}")
                } else {
                    write!(f, "file://{}", format_uri_path(path))
                }
            }
            Self::Zip { archive, inner } => {
                let base = format_uri_path(archive);
                if inner.is_empty() {
                    write!(f, "zip://{base}")
                } else {
                    write!(f, "zip://{base}!/{inner}")
                }
            }
            Self::Tar { archive, inner } => {
                let base = format_uri_path(archive);
                if inner.is_empty() {
                    write!(f, "tar://{base}")
                } else {
                    write!(f, "tar://{base}!/{inner}")
                }
            }
            Self::SevenZ { archive, inner } => {
                let base = format_uri_path(archive);
                if inner.is_empty() {
                    write!(f, "7z://{base}")
                } else {
                    write!(f, "7z://{base}!/{inner}")
                }
            }
            Self::Rar { archive, inner } => {
                let base = format_uri_path(archive);
                if inner.is_empty() {
                    write!(f, "rar://{base}")
                } else {
                    write!(f, "rar://{base}!/{inner}")
                }
            }
            Self::Sftp {
                username,
                host,
                port,
                path,
            } => {
                f.write_str("sftp://")?;
                if let Some(user) = username {
                    write!(f, "{user}@")?;
                }
                f.write_str(host)?;
                if *port != 22 {
                    write!(f, ":{port}")?;
                }
                if path.starts_with('/') {
                    f.write_str(path)
                } else {
                    write!(f, "/{path}")
                }
            }
            Self::Git { repo, rev, path } => {
                let base = format_uri_path(repo);
                if path.is_empty() {
                    write!(f, "git://{base}@{rev}")
                } else {
                    write!(f, "git://{base}@{rev}!/{path}")
                }
            }
            Self::S3 {
                bucket,
                key,
                endpoint,
            } => {
                if key.is_empty() {
                    write!(f, "s3://{bucket}")?;
                } else {
                    write!(f, "s3://{bucket}/{key}")?;
                }
                if let Some(ep) = endpoint {
                    write!(f, "?endpoint={ep}")?;
                }
                Ok(())
            }
            Self::WebDav {
                tls,
                username,
                host,
                port,
                path,
            } => {
                f.write_str(if *tls { "davs://" } else { "webdav://" })?;
                if let Some(user) = username {
                    write!(f, "{user}@")?;
                }
                f.write_str(host)?;
                if let Some(p) = port {
                    let is_default = (*tls && *p == 443) || (!*tls && *p == 80);
                    if !is_default {
                        write!(f, ":{p}")?;
                    }
                }
                if path.starts_with('/') {
                    f.write_str(path)
                } else {
                    write!(f, "/{path}")
                }
            }
            Self::Ftp {
                tls,
                username,
                host,
                port,
                path,
            } => {
                let (scheme, default_port) = if *tls { ("ftps://", 990) } else { ("ftp://", 21) };
                f.write_str(scheme)?;
                if let Some(user) = username {
                    write!(f, "{user}@")?;
                }
                f.write_str(host)?;
                if *port != default_port {
                    write!(f, ":{port}")?;
                }
                if path.starts_with('/') {
                    f.write_str(path)
                } else {
                    write!(f, "/{path}")
                }
            }
        }
    }
}

impl FromStr for VfsUri {
    type Err = CoreError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl Serialize for VfsUri {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for VfsUri {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        VfsUri::parse(&s).map_err(serde::de::Error::custom)
    }
}

fn looks_like_windows_drive_path(s: &str) -> bool {
    let bytes = s.as_bytes();
    bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

fn is_unc_path_str(s: &str) -> bool {
    s.starts_with(r"\\") || (s.starts_with("//") && !s.starts_with("///"))
}

fn normalize_unc_if_needed(s: &str) -> PathBuf {
    if is_unc_path_str(s) {
        let body = s.trim_start_matches(['\\', '/']).replace('/', r"\");
        PathBuf::from(format!(r"\\{body}"))
    } else {
        PathBuf::from(s)
    }
}

fn normalize_remote_slash_path(raw_path: &str) -> String {
    if raw_path.is_empty() {
        "/".to_string()
    } else if raw_path.starts_with('/') {
        raw_path.to_string()
    } else {
        format!("/{raw_path}")
    }
}

fn join_remote_path(path: &str, clean_seg: &str) -> String {
    let base = path.trim_end_matches('/');
    format!("{base}/{}", clean_seg.replace('\\', "/"))
}

fn parent_remote_path(path: &str) -> Option<String> {
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() {
        return None;
    }
    let next = match trimmed.rfind('/') {
        Some(0) | None => "/".to_string(),
        Some(idx) => trimmed[..idx].to_string(),
    };
    Some(next)
}

/// Returns `true` if `path` matches a tar-family archive extension (case-insensitive):
/// `.tar`, `.tar.gz`, `.tgz`, `.tar.bz2`, `.tbz2`, `.tbz`, `.tar.xz`, `.txz`,
/// `.tar.zst`, `.tzst`, `.tar.lzma`, `.tlz`.
pub fn is_tar_family_path(path: &Path) -> bool {
    let Some(name) = path.file_name().map(|s| s.to_string_lossy().to_ascii_lowercase()) else {
        return false;
    };
    const TAR_SUFFIXES: [&str; 12] = [
        ".tar",
        ".tar.gz",
        ".tgz",
        ".tar.bz2",
        ".tbz2",
        ".tbz",
        ".tar.xz",
        ".txz",
        ".tar.zst",
        ".tzst",
        ".tar.lzma",
        ".tlz",
    ];
    TAR_SUFFIXES
        .iter()
        .any(|suffix| name.len() > suffix.len() && name.ends_with(suffix))
}

/// Returns `true` if `path` is a single-stream compressed file (`.gz`, `.bz2`, `.xz`, `.zst`)
/// that is NOT already a `.tar.*` compound archive (case-insensitive).
pub fn is_single_compressed_path(path: &Path) -> bool {
    if is_tar_family_path(path) {
        return false;
    }
    let Some(name) = path.file_name().map(|s| s.to_string_lossy().to_ascii_lowercase()) else {
        return false;
    };
    const SINGLE_SUFFIXES: [&str; 4] = [".gz", ".bz2", ".xz", ".zst"];
    SINGLE_SUFFIXES
        .iter()
        .any(|suffix| name.len() > suffix.len() && name.ends_with(suffix))
}

/// Returns `true` if `path` matches a ZIP-family container extension (case-insensitive):
/// `.zip`, `.jar`, `.war`, `.ear`, `.aar`, `.apk`, `.aab`, `.xapk`, `.ipa`,
/// `.whl`, `.nupkg`, `.xpi`, `.crx`, `.cbz`.
pub fn is_zip_family_path(path: &Path) -> bool {
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return false;
    };
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "zip"
            | "jar"
            | "war"
            | "ear"
            | "aar"
            | "apk"
            | "aab"
            | "xapk"
            | "ipa"
            | "whl"
            | "nupkg"
            | "xpi"
            | "crx"
            | "cbz"
    )
}

/// Returns `true` if `path` matches any supported archive or single-compressed file format
/// (tar family, single compressed, zip family, `.7z`, `.rar`).
pub fn is_archive_file_path(path: &Path) -> bool {
    is_tar_family_path(path)
        || is_single_compressed_path(path)
        || is_zip_family_path(path)
        || has_ascii_extension(path, "7z")
        || has_ascii_extension(path, "rar")
}

fn has_ascii_extension(path: &Path, expected: &str) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case(expected))
}

#[derive(Debug, Clone, Copy)]
enum ArchiveKind {
    Zip,
    Tar,
    SevenZ,
    Rar,
}

fn normalize_local_path(path: PathBuf) -> PathBuf {
    let raw = path.to_string_lossy();
    let trimmed = raw.trim();
    if cfg!(windows) {
        PathBuf::from(trimmed)
    } else {
        PathBuf::from(trimmed)
    }
}

fn normalize_inner_path(inner: &str) -> String {
    inner
        .replace('\\', "/")
        .trim_matches('/')
        .to_string()
}

fn join_inner(base: &str, seg: &str) -> String {
    let clean_seg = normalize_inner_path(seg);
    if base.is_empty() {
        clean_seg
    } else if clean_seg.is_empty() {
        base.to_string()
    } else {
        format!("{base}/{clean_seg}")
    }
}

fn parent_inner(inner: &str) -> String {
    match inner.rfind('/') {
        Some(idx) => inner[..idx].to_string(),
        None => String::new(),
    }
}

fn format_uri_path(path: &Path) -> String {
    let raw = path.to_string_lossy().replace('\\', "/");
    if looks_like_windows_drive_path(&raw) {
        format!("/{raw}")
    } else if raw.starts_with('/') {
        raw
    } else {
        format!("/{raw}")
    }
}

fn decode_uri_path(raw: &str) -> PathBuf {
    let decoded = percent_decode(raw);
    // Strip leading slash before Windows drive letter: `/E:/foo` -> `E:/foo`.
    let candidate = if decoded.starts_with('/') && looks_like_windows_drive_path(&decoded[1..]) {
        &decoded[1..]
    } else {
        decoded.as_str()
    };
    PathBuf::from(candidate)
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn parse_file_uri(original: &str, rest: &str) -> CoreResult<VfsUri> {
    if rest.is_empty() {
        return Err(CoreError::InvalidVfsUri {
            input: original.to_string(),
            reason: "file:// URI is missing a path".into(),
        });
    }
    // `file://localhost/E:/foo` or `file://localhost/etc/hosts`
    if let Some(after_local) = rest.strip_prefix("localhost")
        && after_local.starts_with('/')
    {
        return Ok(VfsUri::File {
            path: decode_uri_path(after_local),
        });
    }
    // 4-slash Windows UNC form: `file:////server/share/dir/file.txt`
    if rest.starts_with("//") && !rest.starts_with("///") {
        let decoded = percent_decode(rest);
        let body = decoded.trim_start_matches('/').replace('/', r"\");
        if body.is_empty() {
            return Err(CoreError::InvalidVfsUri {
                input: original.to_string(),
                reason: "file:// UNC URI is missing server/share".into(),
            });
        }
        return Ok(VfsUri::File {
            path: PathBuf::from(format!(r"\\{body}")),
        });
    }
    // Standard RFC 8089 UNC authority form: `file://server/share/dir/file.txt`
    if !rest.starts_with('/') && !looks_like_windows_drive_path(rest) {
        let decoded = percent_decode(rest);
        let body = decoded.trim_start_matches(['/', '\\']).replace('/', r"\");
        return Ok(VfsUri::File {
            path: PathBuf::from(format!(r"\\{body}")),
        });
    }
    Ok(VfsUri::File {
        path: decode_uri_path(rest),
    })
}

fn parse_archive_uri(original: &str, rest: &str, kind: ArchiveKind) -> CoreResult<VfsUri> {
    if rest.is_empty() {
        return Err(CoreError::InvalidVfsUri {
            input: original.to_string(),
            reason: "archive URI is missing archive path".into(),
        });
    }
    let (archive_raw, inner_raw) = match rest.split_once("!/") {
        Some((a, inner)) => (a, inner),
        None => match rest.strip_suffix('!') {
            Some(a) => (a, ""),
            None => (rest, ""),
        },
    };
    let archive = decode_uri_path(archive_raw);
    if archive.as_os_str().is_empty() {
        return Err(CoreError::InvalidVfsUri {
            input: original.to_string(),
            reason: "archive path cannot be empty".into(),
        });
    }
    let inner = normalize_inner_path(&percent_decode(inner_raw));
    match kind {
        ArchiveKind::Zip => Ok(VfsUri::Zip { archive, inner }),
        ArchiveKind::Tar => Ok(VfsUri::Tar { archive, inner }),
        ArchiveKind::SevenZ => Ok(VfsUri::SevenZ { archive, inner }),
        ArchiveKind::Rar => Ok(VfsUri::Rar { archive, inner }),
    }
}

fn parse_authority_and_path<'a>(
    original: &str,
    rest: &'a str,
    scheme_label: &str,
) -> CoreResult<(Option<String>, String, Option<u16>, &'a str)> {
    if rest.is_empty() {
        return Err(CoreError::InvalidVfsUri {
            input: original.to_string(),
            reason: format!("{scheme_label}:// URI is missing host"),
        });
    }
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    let (username, host_port) = match authority.rsplit_once('@') {
        Some((u, hp)) => (Some(percent_decode(u)).filter(|s| !s.is_empty()), hp),
        None => (None, authority),
    };

    let (host, port) = if host_port.starts_with('[') {
        let end = host_port.find(']').ok_or_else(|| CoreError::InvalidVfsUri {
            input: original.to_string(),
            reason: format!("unclosed IPv6 bracket in {scheme_label} host"),
        })?;
        let host = host_port[1..end].to_string();
        let after = &host_port[end + 1..];
        let port = if let Some(port_str) = after.strip_prefix(':') {
            Some(port_str.parse::<u16>().map_err(|_| CoreError::InvalidVfsUri {
                input: original.to_string(),
                reason: format!("invalid {scheme_label} port '{port_str}'"),
            })?)
        } else {
            None
        };
        (host, port)
    } else if let Some((h, port_str)) = host_port.rsplit_once(':') {
        let port = port_str.parse::<u16>().map_err(|_| CoreError::InvalidVfsUri {
            input: original.to_string(),
            reason: format!("invalid {scheme_label} port '{port_str}'"),
        })?;
        (h.to_string(), Some(port))
    } else {
        (host_port.to_string(), None)
    };

    if host.is_empty() {
        return Err(CoreError::InvalidVfsUri {
            input: original.to_string(),
            reason: format!("{scheme_label}:// URI host cannot be empty"),
        });
    }

    Ok((username, host, port, path))
}

fn parse_sftp_uri(original: &str, rest: &str) -> CoreResult<VfsUri> {
    let (username, host, port, path) = parse_authority_and_path(original, rest, "sftp")?;
    Ok(VfsUri::sftp(
        username,
        host,
        port.unwrap_or(22),
        percent_decode(path),
    ))
}

fn parse_s3_uri(original: &str, rest: &str) -> CoreResult<VfsUri> {
    let (main, query) = match rest.split_once('?') {
        Some((m, q)) => (m, Some(q)),
        None => (rest, None),
    };
    let trimmed = main.trim_start_matches('/');
    if trimmed.is_empty() {
        return Err(CoreError::InvalidVfsUri {
            input: original.to_string(),
            reason: "s3:// URI is missing bucket name".into(),
        });
    }
    let (bucket, key) = match trimmed.split_once('/') {
        Some((b, k)) => (b, k),
        None => (trimmed, ""),
    };
    if bucket.is_empty() {
        return Err(CoreError::InvalidVfsUri {
            input: original.to_string(),
            reason: "s3:// URI bucket cannot be empty".into(),
        });
    }
    let mut endpoint = None;
    if let Some(q) = query {
        for pair in q.split('&') {
            if let Some((k, v)) = pair.split_once('=')
                && k == "endpoint"
            {
                let dec = percent_decode(v);
                if !dec.is_empty() {
                    endpoint = Some(dec);
                }
            }
        }
    }
    Ok(VfsUri::s3_with_endpoint(
        percent_decode(bucket),
        percent_decode(key),
        endpoint,
    ))
}

fn parse_webdav_uri(original: &str, rest: &str, tls: bool) -> CoreResult<VfsUri> {
    let label = if tls { "davs" } else { "webdav" };
    let (username, host, port, path) = parse_authority_and_path(original, rest, label)?;
    Ok(VfsUri::webdav(tls, username, host, port, percent_decode(path)))
}

fn parse_ftp_uri(original: &str, rest: &str, tls: bool) -> CoreResult<VfsUri> {
    let (label, default_port) = if tls { ("ftps", 990) } else { ("ftp", 21) };
    let (username, host, port, path) = parse_authority_and_path(original, rest, label)?;
    Ok(VfsUri::ftp(
        tls,
        username,
        host,
        port.unwrap_or(default_port),
        percent_decode(path),
    ))
}

fn parse_git_uri(original: &str, rest: &str) -> CoreResult<VfsUri> {
    if rest.is_empty() {
        return Err(CoreError::InvalidVfsUri {
            input: original.to_string(),
            reason: "git:// URI is missing repository path".into(),
        });
    }

    // Form 1: git:///E:/repo?rev=HEAD&path=src/lib.rs
    if let Some((repo_raw, query)) = rest.split_once('?') {
        let mut rev = "HEAD".to_string();
        let mut path = String::new();
        for pair in query.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                match k {
                    "rev" | "ref" => rev = percent_decode(v),
                    "path" => path = normalize_inner_path(&percent_decode(v)),
                    _ => {}
                }
            }
        }
        return Ok(VfsUri::git(decode_uri_path(repo_raw), rev, path));
    }

    // Form 2 (canonical): git:///E:/repo@rev!/subpath or git:///E:/repo@rev
    let (repo_and_rev, inner_raw) = match rest.split_once("!/") {
        Some((head, inner)) => (head, inner),
        None => (rest, ""),
    };
    let (repo_raw, rev) = match repo_and_rev.rsplit_once('@') {
        Some((r, rev)) if !r.is_empty() && !rev.is_empty() => (r, percent_decode(rev)),
        _ => (repo_and_rev, "HEAD".to_string()),
    };

    let repo = decode_uri_path(repo_raw);
    if repo.as_os_str().is_empty() {
        return Err(CoreError::InvalidVfsUri {
            input: original.to_string(),
            reason: "git:// URI repository path cannot be empty".into(),
        });
    }

    Ok(VfsUri::git(repo, rev, percent_decode(inner_raw)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_and_format_file_uri_windows_and_unix() {
        let win = VfsUri::parse("file:///E:/LovelyCompare/src/main.rs").unwrap();
        assert_eq!(win.scheme(), VfsScheme::File);
        assert_eq!(win.local_path(), Some(Path::new("E:/LovelyCompare/src/main.rs")));
        assert_eq!(win.file_name().as_deref(), Some("main.rs"));
        assert_eq!(win.extension().as_deref(), Some("rs"));
        assert_eq!(win.to_string(), "file:///E:/LovelyCompare/src/main.rs");

        let bare_win = VfsUri::parse(r"E:\LovelyCompare\Cargo.toml").unwrap();
        assert_eq!(bare_win.scheme(), VfsScheme::File);
        assert_eq!(bare_win.file_name().as_deref(), Some("Cargo.toml"));

        let unix = VfsUri::parse("file:///usr/local/bin/app").unwrap();
        assert_eq!(unix.to_string(), "file:///usr/local/bin/app");
    }

    #[test]
    fn parse_and_roundtrip_zip_and_tar() {
        let zip_uri = VfsUri::parse("zip:///E:/archives/demo.zip!/nested/hello.txt").unwrap();
        assert_eq!(zip_uri.scheme(), VfsScheme::Zip);
        assert_eq!(zip_uri.file_name().as_deref(), Some("hello.txt"));
        assert_eq!(zip_uri.extension().as_deref(), Some("txt"));
        assert_eq!(zip_uri.to_string(), "zip:///E:/archives/demo.zip!/nested/hello.txt");
        assert_eq!(
            zip_uri.parent().unwrap().to_string(),
            "zip:///E:/archives/demo.zip!/nested"
        );
        assert_eq!(
            zip_uri.parent().unwrap().join("other.rs").to_string(),
            "zip:///E:/archives/demo.zip!/nested/other.rs"
        );

        let tar_uri = VfsUri::parse("tar:///E:/backup.tar.gz!/config/app.toml").unwrap();
        assert_eq!(tar_uri.scheme(), VfsScheme::Tar);
        assert_eq!(tar_uri.to_string(), "tar:///E:/backup.tar.gz!/config/app.toml");
    }

    #[test]
    fn parse_and_roundtrip_sftp() {
        let uri = VfsUri::parse("sftp://deploy@prod.example.com:2222/var/www/app.json").unwrap();
        assert_eq!(uri.scheme(), VfsScheme::Sftp);
        assert_eq!(uri.file_name().as_deref(), Some("app.json"));
        assert_eq!(uri.extension().as_deref(), Some("json"));
        assert_eq!(
            uri.to_string(),
            "sftp://deploy@prod.example.com:2222/var/www/app.json"
        );

        let default_port = VfsUri::parse("sftp://example.com/etc/nginx.conf").unwrap();
        assert_eq!(default_port.to_string(), "sftp://example.com/etc/nginx.conf");
        assert_eq!(
            default_port.parent().unwrap().to_string(),
            "sftp://example.com/etc"
        );
    }

    #[test]
    fn parse_and_roundtrip_git() {
        let canonical = VfsUri::parse("git:///E:/repo@main!/crates/lc-core/src/lib.rs").unwrap();
        assert_eq!(canonical.scheme(), VfsScheme::Git);
        assert_eq!(canonical.file_name().as_deref(), Some("lib.rs"));
        assert_eq!(
            canonical.to_string(),
            "git:///E:/repo@main!/crates/lc-core/src/lib.rs"
        );

        let query_form =
            VfsUri::parse("git:///E:/repo?rev=v1.0.0&path=src/main.rs").unwrap();
        assert_eq!(
            query_form.to_string(),
            "git:///E:/repo@v1.0.0!/src/main.rs"
        );
    }

    #[test]
    fn parse_and_roundtrip_seven_z_s3_webdav_ftp_and_unc() {
        // 7z://
        let sz = VfsUri::parse("7z:///E:/archives/release.7z!/bin/tool.exe").unwrap();
        assert_eq!(sz.scheme(), VfsScheme::SevenZ);
        assert_eq!(sz.file_name().as_deref(), Some("tool.exe"));
        assert_eq!(sz.to_string(), "7z:///E:/archives/release.7z!/bin/tool.exe");
        assert_eq!(sz.parent().unwrap().to_string(), "7z:///E:/archives/release.7z!/bin");
        assert_eq!(
            sz.parent().unwrap().join("readme.md").to_string(),
            "7z:///E:/archives/release.7z!/bin/readme.md"
        );

        // s3://
        let s3 = VfsUri::parse("s3://analytics-lake/2026/sales.parquet").unwrap();
        assert_eq!(s3.scheme(), VfsScheme::S3);
        assert_eq!(s3.file_name().as_deref(), Some("sales.parquet"));
        assert_eq!(s3.extension().as_deref(), Some("parquet"));
        assert_eq!(s3.to_string(), "s3://analytics-lake/2026/sales.parquet");
        assert_eq!(s3.parent().unwrap().to_string(), "s3://analytics-lake/2026");

        // webdav://, dav://, davs://
        let dav = VfsUri::parse("dav://alice@files.example.com:8080/team/spec.docx").unwrap();
        assert_eq!(dav.scheme(), VfsScheme::WebDav);
        assert_eq!(dav.file_name().as_deref(), Some("spec.docx"));
        assert_eq!(dav.to_string(), "webdav://alice@files.example.com:8080/team/spec.docx");

        let davs = VfsUri::parse("davs://secure.example.com/docs/a.pdf").unwrap();
        assert_eq!(davs.scheme(), VfsScheme::WebDav);
        assert_eq!(davs.to_string(), "davs://secure.example.com/docs/a.pdf");
        assert_eq!(VfsUri::parse(&davs.to_string()).unwrap(), davs);

        // ftp:// and ftps://
        let ftp = VfsUri::parse("ftp://mirror@ftp.example.com/pub/build.bin").unwrap();
        assert_eq!(ftp.scheme(), VfsScheme::Ftp);
        assert_eq!(ftp.file_name().as_deref(), Some("build.bin"));
        assert_eq!(ftp.to_string(), "ftp://mirror@ftp.example.com/pub/build.bin");

        let ftps = VfsUri::parse("ftps://ftp.example.com:2121/secure/data.csv").unwrap();
        assert_eq!(ftps.scheme(), VfsScheme::Ftp);
        assert_eq!(ftps.to_string(), "ftps://ftp.example.com:2121/secure/data.csv");

        // Windows UNC paths and file:// UNC roundtrip
        let unc = VfsUri::parse(r"\\nas01\share\reports\q4.xlsx").unwrap();
        assert_eq!(unc.scheme(), VfsScheme::File);
        assert_eq!(unc.local_path(), Some(Path::new(r"\\nas01\share\reports\q4.xlsx")));
        assert_eq!(unc.to_string(), "file://nas01/share/reports/q4.xlsx");
        let reparsed_unc = VfsUri::parse("file://nas01/share/reports/q4.xlsx").unwrap();
        assert_eq!(reparsed_unc, unc);
        let four_slash_unc = VfsUri::parse("file:////nas01/share/reports/q4.xlsx").unwrap();
        assert_eq!(four_slash_unc, unc);
    }

    #[test]
    fn reject_invalid_uris() {
        assert!(VfsUri::parse("").is_err());
        assert!(VfsUri::parse("gopher://example.com/a").is_err());
        assert!(VfsUri::parse("sftp://host:badport/a").is_err());
        assert!(VfsUri::parse("s3://").is_err());
        assert!(VfsUri::parse("file://").is_err());
    }

    #[test]
    fn serde_roundtrip_as_string() {
        let uri = VfsUri::git("E:/LovelyCompare", "HEAD", "Cargo.toml");
        let json = serde_json::to_string(&uri).unwrap();
        assert_eq!(json, "\"git:///E:/LovelyCompare@HEAD!/Cargo.toml\"");
        let parsed: VfsUri = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, uri);
    }

    #[test]
    fn parse_and_roundtrip_rar() {
        let root = VfsUri::parse("rar:///E:/archives/pack.rar").unwrap();
        assert_eq!(root.scheme(), VfsScheme::Rar);
        assert_eq!(root.scheme().as_str(), "rar");
        assert_eq!(root.file_name().as_deref(), Some("pack.rar"));
        assert_eq!(root.extension().as_deref(), Some("rar"));
        assert_eq!(root.display_short(), "rar:pack.rar");
        assert_eq!(root.to_string(), "rar:///E:/archives/pack.rar");
        assert_eq!(root.parent(), None);

        let nested = root.join("src/main.rs");
        assert_eq!(nested, VfsUri::rar("E:/archives/pack.rar", "src/main.rs"));
        assert_eq!(nested.scheme(), VfsScheme::Rar);
        assert_eq!(nested.file_name().as_deref(), Some("main.rs"));
        assert_eq!(nested.extension().as_deref(), Some("rs"));
        assert_eq!(nested.display_short(), "pack.rar!/src/main.rs");
        assert_eq!(nested.to_string(), "rar:///E:/archives/pack.rar!/src/main.rs");
        assert_eq!(VfsUri::parse(&nested.to_string()).unwrap(), nested);

        let parent = nested.parent().unwrap();
        assert_eq!(parent.to_string(), "rar:///E:/archives/pack.rar!/src");
        assert_eq!(parent.join("lib.rs").to_string(), "rar:///E:/archives/pack.rar!/src/lib.rs");
        assert_eq!(parent.parent().unwrap(), root);
    }

    #[test]
    fn archive_path_helpers_and_promote_local_archive() {
        // Tar family (including mixed case)
        for path in [
            "E:/a/data.tar",
            "E:/a/data.tar.gz",
            "E:/a/DATA.TAR.GZ",
            "E:/a/data.tgz",
            "E:/a/data.tar.bz2",
            "E:/a/data.tbz2",
            "E:/a/data.tbz",
            "E:/a/data.tar.xz",
            "E:/a/data.txz",
            "E:/a/data.tar.zst",
            "E:/a/data.tzst",
            "E:/a/data.tar.lzma",
            "E:/a/data.tlz",
        ] {
            let p = Path::new(path);
            assert!(VfsUri::is_tar_family_path(p), "expected tar family for {path}");
            assert!(!VfsUri::is_single_compressed_path(p), "tar family must not match single compressed: {path}");
            assert!(VfsUri::is_archive_file_path(p), "expected archive for {path}");
        }

        // Single compressed streams (non-tar)
        for path in ["E:/a/log.txt.gz", "E:/a/blob.BZ2", "E:/a/dump.sql.xz", "E:/a/frame.zst"] {
            let p = Path::new(path);
            assert!(!VfsUri::is_tar_family_path(p), "unexpected tar family for {path}");
            assert!(VfsUri::is_single_compressed_path(p), "expected single compressed for {path}");
            assert!(VfsUri::is_archive_file_path(p), "expected archive for {path}");
        }

        // Zip family
        for path in [
            "E:/a/bundle.zip",
            "E:/a/app.JAR",
            "E:/a/web.war",
            "E:/a/ent.ear",
            "E:/a/lib.aar",
            "E:/a/app.apk",
            "E:/a/app.aab",
            "E:/a/game.xapk",
            "E:/a/ios.ipa",
            "E:/a/pkg.whl",
            "E:/a/pkg.nupkg",
            "E:/a/ext.xpi",
            "E:/a/ext.crx",
            "E:/a/comic.cbz",
        ] {
            let p = Path::new(path);
            assert!(VfsUri::is_zip_family_path(p), "expected zip family for {path}");
            assert!(VfsUri::is_archive_file_path(p), "expected archive for {path}");
        }

        // 7z and rar
        assert!(VfsUri::is_archive_file_path(Path::new("E:/a/release.7z")));
        assert!(VfsUri::is_archive_file_path(Path::new("E:/a/pack.RAR")));
        assert!(!VfsUri::is_archive_file_path(Path::new("E:/a/readme.txt")));
        assert!(!VfsUri::is_archive_file_path(Path::new("E:/a/.gz")));

        // promote_local_archive routing
        let cases: &[(&str, VfsScheme)] = &[
            ("E:/a/data.tar", VfsScheme::Tar),
            ("E:/a/data.tar.gz", VfsScheme::Tar),
            ("E:/a/data.tgz", VfsScheme::Tar),
            ("E:/a/data.tar.bz2", VfsScheme::Tar),
            ("E:/a/data.tar.xz", VfsScheme::Tar),
            ("E:/a/data.tar.zst", VfsScheme::Tar),
            ("E:/a/single.log.gz", VfsScheme::Tar),
            ("E:/a/bundle.zip", VfsScheme::Zip),
            ("E:/a/service.jar", VfsScheme::Zip),
            ("E:/a/release.7z", VfsScheme::SevenZ),
            ("E:/a/pack.rar", VfsScheme::Rar),
            ("E:/a/readme.md", VfsScheme::File),
        ];
        for (path, expected_scheme) in cases {
            let promoted = VfsUri::from_local_path(*path).promote_local_archive();
            assert_eq!(promoted.scheme(), *expected_scheme, "promote_local_archive failed for {path}");
        }

        // Already-virtual URI stays unchanged
        let already = VfsUri::rar("E:/a/pack.rar", "inner/file.txt");
        assert_eq!(already.promote_local_archive(), already);
    }
}
