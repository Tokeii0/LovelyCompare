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
    Sftp,
    Git,
}

impl VfsScheme {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::File => "file",
            Self::Zip => "zip",
            Self::Tar => "tar",
            Self::Sftp => "sftp",
            Self::Git => "git",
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
/// - `file:///E:/src/main.rs` or `file:///etc/hosts`
/// - `zip:///E:/bundle.zip!/dir/file.txt` (inner path empty means archive root)
/// - `tar:///E:/backup.tar.gz!/dir/file.txt`
/// - `sftp://alice@example.com:22/srv/app/config.toml` (user and port optional)
/// - `git:///E:/repo@HEAD!/src/lib.rs` (also parses `git:///E:/repo?rev=HEAD&path=src/lib.rs`)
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

        // Handle Windows drive letter paths like `C:\foo` or `E:/bar` before scheme splitting.
        if looks_like_windows_drive_path(trimmed) || trimmed.starts_with("\\\\") {
            return Ok(Self::from_local_path(trimmed));
        }

        if let Some((scheme_raw, rest)) = trimmed.split_once("://") {
            let scheme = scheme_raw.to_ascii_lowercase();
            match scheme.as_str() {
                "file" => parse_file_uri(input, rest),
                "zip" => parse_archive_uri(input, rest, true),
                "tar" => parse_archive_uri(input, rest, false),
                "sftp" => parse_sftp_uri(input, rest),
                "git" => parse_git_uri(input, rest),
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
            Self::Sftp { .. } => VfsScheme::Sftp,
            Self::Git { .. } => VfsScheme::Git,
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
            Self::Zip { archive, inner } | Self::Tar { archive, inner } => {
                if inner.is_empty() {
                    archive
                        .file_name()
                        .map(|s| s.to_string_lossy().into_owned())
                } else {
                    inner.rsplit('/').next().map(ToString::to_string)
                }
            }
            Self::Sftp { path, host, .. } => {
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
            Self::Sftp {
                username,
                host,
                port,
                path,
            } => {
                let base = path.trim_end_matches('/');
                let next = format!("{base}/{}", clean_seg.replace('\\', "/"));
                Self::Sftp {
                    username: username.clone(),
                    host: host.clone(),
                    port: *port,
                    path: next,
                }
            }
            Self::Git { repo, rev, path } => Self::Git {
                repo: repo.clone(),
                rev: rev.clone(),
                path: join_inner(path, clean_seg),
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
            Self::Sftp {
                username,
                host,
                port,
                path,
            } => {
                let trimmed = path.trim_end_matches('/');
                if trimmed.is_empty() {
                    return None;
                }
                let next = match trimmed.rfind('/') {
                    Some(0) | None => "/".to_string(),
                    Some(idx) => trimmed[..idx].to_string(),
                };
                Some(Self::Sftp {
                    username: username.clone(),
                    host: host.clone(),
                    port: *port,
                    path: next,
                })
            }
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
        }
    }
}

impl fmt::Display for VfsUri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::File { path } => write!(f, "file://{}", format_uri_path(path)),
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
    let rest = rest.strip_prefix("localhost").unwrap_or(rest);
    if rest.is_empty() {
        return Err(CoreError::InvalidVfsUri {
            input: original.to_string(),
            reason: "file:// URI is missing a path".into(),
        });
    }
    Ok(VfsUri::File {
        path: decode_uri_path(rest),
    })
}

fn parse_archive_uri(original: &str, rest: &str, is_zip: bool) -> CoreResult<VfsUri> {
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
    if is_zip {
        Ok(VfsUri::Zip { archive, inner })
    } else {
        Ok(VfsUri::Tar { archive, inner })
    }
}

fn parse_sftp_uri(original: &str, rest: &str) -> CoreResult<VfsUri> {
    if rest.is_empty() {
        return Err(CoreError::InvalidVfsUri {
            input: original.to_string(),
            reason: "sftp:// URI is missing host".into(),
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
        // IPv6 bracketed host `[::1]:2222`
        let end = host_port.find(']').ok_or_else(|| CoreError::InvalidVfsUri {
            input: original.to_string(),
            reason: "unclosed IPv6 bracket in sftp host".into(),
        })?;
        let host = host_port[1..end].to_string();
        let after = &host_port[end + 1..];
        let port = if let Some(port_str) = after.strip_prefix(':') {
            port_str.parse::<u16>().map_err(|_| CoreError::InvalidVfsUri {
                input: original.to_string(),
                reason: format!("invalid SFTP port '{port_str}'"),
            })?
        } else {
            22
        };
        (host, port)
    } else if let Some((h, port_str)) = host_port.rsplit_once(':') {
        let port = port_str.parse::<u16>().map_err(|_| CoreError::InvalidVfsUri {
            input: original.to_string(),
            reason: format!("invalid SFTP port '{port_str}'"),
        })?;
        (h.to_string(), port)
    } else {
        (host_port.to_string(), 22)
    };

    if host.is_empty() {
        return Err(CoreError::InvalidVfsUri {
            input: original.to_string(),
            reason: "sftp:// URI host cannot be empty".into(),
        });
    }

    Ok(VfsUri::sftp(username, host, port, percent_decode(path)))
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
    fn reject_invalid_uris() {
        assert!(VfsUri::parse("").is_err());
        assert!(VfsUri::parse("ftp://example.com/a").is_err());
        assert!(VfsUri::parse("sftp://host:badport/a").is_err());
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
}
