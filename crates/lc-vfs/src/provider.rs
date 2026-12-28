use std::io::{Cursor, Read};
use std::sync::Arc;

use chrono::{DateTime, Utc};
use lc_core::{VfsScheme, VfsUri};
use serde::{Deserialize, Serialize};

use crate::archive::{TarFs, ZipFs};
use crate::error::{VfsError, VfsResult};
use crate::git::GitFs;
use crate::local::LocalFs;
use crate::sftp::SftpFs;

/// Type of entry stored in a virtual filesystem.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VfsEntryKind {
    File,
    Directory,
    Symlink,
    Other,
}

/// Platform- and provider-independent metadata for a VFS entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VfsMetadata {
    pub kind: VfsEntryKind,
    pub size: u64,
    pub modified: Option<DateTime<Utc>>,
    pub created: Option<DateTime<Utc>>,
    pub readonly: bool,
    pub permissions: Option<u32>,
    pub is_hidden: bool,
    pub symlink_target: Option<String>,
}

impl VfsMetadata {
    pub fn file(size: u64, modified: Option<DateTime<Utc>>) -> Self {
        Self {
            kind: VfsEntryKind::File,
            size,
            modified,
            created: None,
            readonly: false,
            permissions: None,
            is_hidden: false,
            symlink_target: None,
        }
    }

    pub fn dir(modified: Option<DateTime<Utc>>) -> Self {
        Self {
            kind: VfsEntryKind::Directory,
            size: 0,
            modified,
            created: None,
            readonly: false,
            permissions: None,
            is_hidden: false,
            symlink_target: None,
        }
    }

    pub const fn is_dir(&self) -> bool {
        matches!(self.kind, VfsEntryKind::Directory)
    }

    pub const fn is_file(&self) -> bool {
        matches!(self.kind, VfsEntryKind::File)
    }

    pub const fn is_symlink(&self) -> bool {
        matches!(self.kind, VfsEntryKind::Symlink)
    }
}

/// A single entry returned by [`VfsProvider::list_dir`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VfsDirEntry {
    pub name: String,
    pub uri: VfsUri,
    pub metadata: VfsMetadata,
}

/// Deletion safety policy passed to [`VfsProvider::delete`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeletePolicy {
    /// Move the target to the OS Recycle Bin / Trash (safe default).
    #[default]
    RecycleBin,
    /// Permanently remove the target from storage.
    Permanent,
}

/// Feature flags advertised by a [`VfsProvider`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct VfsCapabilities {
    pub read: bool,
    pub write: bool,
    pub create_dir: bool,
    pub delete: bool,
    pub recycle_bin: bool,
    pub rename: bool,
    pub preserve_mtime: bool,
    pub supports_streaming_read: bool,
}

/// Unified virtual filesystem abstraction covering local disk, archives, SFTP, and Git.
pub trait VfsProvider: Send + Sync {
    /// Primary scheme handled by this provider.
    fn scheme(&self) -> VfsScheme;

    /// General capabilities of this provider.
    fn capabilities(&self) -> VfsCapabilities;

    /// Capabilities for a specific URI (routers override this to delegate per-scheme).
    fn capabilities_for(&self, _uri: &VfsUri) -> VfsCapabilities {
        self.capabilities()
    }

    /// List direct children of a directory URI.
    fn list_dir(&self, uri: &VfsUri) -> VfsResult<Vec<VfsDirEntry>>;

    /// Query metadata for a single URI.
    fn stat(&self, uri: &VfsUri) -> VfsResult<VfsMetadata>;

    /// Read the complete bytes of a file URI.
    fn read_bytes(&self, uri: &VfsUri) -> VfsResult<Vec<u8>>;

    /// Open a streaming reader for a file URI (used for low-memory BLAKE3 hashing).
    fn open_read(&self, uri: &VfsUri) -> VfsResult<Box<dyn Read + Send>> {
        let bytes = self.read_bytes(uri)?;
        Ok(Box::new(Cursor::new(bytes)))
    }

    /// Write bytes to a file URI, creating or overwriting it.
    fn write_bytes(&self, uri: &VfsUri, data: &[u8]) -> VfsResult<()>;

    /// Recursively create a directory and any missing ancestors.
    fn create_dir_all(&self, uri: &VfsUri) -> VfsResult<()>;

    /// Delete a file or directory using the requested [`DeletePolicy`].
    fn delete(&self, uri: &VfsUri, policy: DeletePolicy) -> VfsResult<()>;

    /// Rename or move an entry within the same provider.
    fn rename(&self, from: &VfsUri, to: &VfsUri) -> VfsResult<()>;

    /// Optionally update the modification timestamp of a file or directory.
    fn set_mtime(&self, _uri: &VfsUri, _mtime: DateTime<Utc>) -> VfsResult<()> {
        Err(VfsError::Unsupported {
            scheme: self.scheme(),
            operation: "set_mtime",
        })
    }

    /// Return `true` if the URI exists, `false` if not found.
    fn exists(&self, uri: &VfsUri) -> VfsResult<bool> {
        match self.stat(uri) {
            Ok(_) => Ok(true),
            Err(VfsError::NotFound(_)) => Ok(false),
            Err(err) => Err(err),
        }
    }
}

/// Placeholder read-only provider for newly registered VFS schemes (`7z://`, `s3://`,
/// `webdav://`, `ftp://`) until their dedicated transport/archive engines plug into `VfsRouter`.
#[derive(Debug, Clone, Copy)]
struct UnsupportedSchemeProvider {
    scheme: VfsScheme,
}

impl UnsupportedSchemeProvider {
    const fn new(scheme: VfsScheme) -> Self {
        Self { scheme }
    }

    fn err(&self, operation: &'static str) -> VfsError {
        VfsError::Unsupported {
            scheme: self.scheme,
            operation,
        }
    }
}

impl VfsProvider for UnsupportedSchemeProvider {
    fn scheme(&self) -> VfsScheme {
        self.scheme
    }

    fn capabilities(&self) -> VfsCapabilities {
        VfsCapabilities::default()
    }

    fn list_dir(&self, _uri: &VfsUri) -> VfsResult<Vec<VfsDirEntry>> {
        Err(self.err("list_dir"))
    }

    fn stat(&self, _uri: &VfsUri) -> VfsResult<VfsMetadata> {
        Err(self.err("stat"))
    }

    fn read_bytes(&self, _uri: &VfsUri) -> VfsResult<Vec<u8>> {
        Err(self.err("read_bytes"))
    }

    fn write_bytes(&self, _uri: &VfsUri, _data: &[u8]) -> VfsResult<()> {
        Err(self.err("write_bytes"))
    }

    fn create_dir_all(&self, _uri: &VfsUri) -> VfsResult<()> {
        Err(self.err("create_dir_all"))
    }

    fn delete(&self, _uri: &VfsUri, _policy: DeletePolicy) -> VfsResult<()> {
        Err(self.err("delete"))
    }

    fn rename(&self, _from: &VfsUri, _to: &VfsUri) -> VfsResult<()> {
        Err(self.err("rename"))
    }
}

static SEVEN_Z_STUB: UnsupportedSchemeProvider = UnsupportedSchemeProvider::new(VfsScheme::SevenZ);
static S3_STUB: UnsupportedSchemeProvider = UnsupportedSchemeProvider::new(VfsScheme::S3);
static WEBDAV_STUB: UnsupportedSchemeProvider = UnsupportedSchemeProvider::new(VfsScheme::WebDav);
static FTP_STUB: UnsupportedSchemeProvider = UnsupportedSchemeProvider::new(VfsScheme::Ftp);

/// Multi-scheme router dispatching `file://`, `zip://`, `tar://`, `7z://`, `sftp://`, `git://`,
/// `s3://`, `webdav://`, and `ftp://` URIs to their corresponding [`VfsProvider`] implementations.
#[derive(Clone)]
pub struct VfsRouter {
    local: Arc<LocalFs>,
    zip: Arc<ZipFs>,
    tar: Arc<TarFs>,
    sftp: Arc<SftpFs>,
    git: Arc<GitFs>,
}

impl Default for VfsRouter {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for VfsRouter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VfsRouter")
            .field("schemes", &["file", "zip", "tar", "sftp", "git"])
            .finish()
    }
}

impl VfsRouter {
    /// Create a router wired with default providers for all 5 VFS schemes.
    pub fn new() -> Self {
        Self {
            local: Arc::new(LocalFs::new()),
            zip: Arc::new(ZipFs::new()),
            tar: Arc::new(TarFs::new()),
            sftp: Arc::new(SftpFs::new()),
            git: Arc::new(GitFs::new()),
        }
    }

    pub fn with_local(mut self, local: Arc<LocalFs>) -> Self {
        self.local = local;
        self
    }

    pub fn with_zip(mut self, zip: Arc<ZipFs>) -> Self {
        self.zip = zip;
        self
    }

    pub fn with_tar(mut self, tar: Arc<TarFs>) -> Self {
        self.tar = tar;
        self
    }

    pub fn with_sftp(mut self, sftp: Arc<SftpFs>) -> Self {
        self.sftp = sftp;
        self
    }

    pub fn with_git(mut self, git: Arc<GitFs>) -> Self {
        self.git = git;
        self
    }

    pub fn local(&self) -> &Arc<LocalFs> {
        &self.local
    }

    pub fn zip(&self) -> &Arc<ZipFs> {
        &self.zip
    }

    pub fn tar(&self) -> &Arc<TarFs> {
        &self.tar
    }

    pub fn sftp(&self) -> &Arc<SftpFs> {
        &self.sftp
    }

    pub fn git(&self) -> &Arc<GitFs> {
        &self.git
    }

    /// Resolve the concrete provider for a given [`VfsUri`].
    pub fn provider_for(&self, uri: &VfsUri) -> &dyn VfsProvider {
        match uri.scheme() {
            VfsScheme::File => self.local.as_ref(),
            VfsScheme::Zip => self.zip.as_ref(),
            VfsScheme::Tar => self.tar.as_ref(),
            VfsScheme::SevenZ => &SEVEN_Z_STUB,
            VfsScheme::Sftp => self.sftp.as_ref(),
            VfsScheme::Git => self.git.as_ref(),
            VfsScheme::S3 => &S3_STUB,
            VfsScheme::WebDav => &WEBDAV_STUB,
            VfsScheme::Ftp => &FTP_STUB,
        }
    }
}

impl VfsProvider for VfsRouter {
    fn scheme(&self) -> VfsScheme {
        VfsScheme::File
    }

    fn capabilities(&self) -> VfsCapabilities {
        self.local.capabilities()
    }

    fn capabilities_for(&self, uri: &VfsUri) -> VfsCapabilities {
        self.provider_for(uri).capabilities_for(uri)
    }

    fn list_dir(&self, uri: &VfsUri) -> VfsResult<Vec<VfsDirEntry>> {
        self.provider_for(uri).list_dir(uri)
    }

    fn stat(&self, uri: &VfsUri) -> VfsResult<VfsMetadata> {
        self.provider_for(uri).stat(uri)
    }

    fn read_bytes(&self, uri: &VfsUri) -> VfsResult<Vec<u8>> {
        self.provider_for(uri).read_bytes(uri)
    }

    fn open_read(&self, uri: &VfsUri) -> VfsResult<Box<dyn Read + Send>> {
        self.provider_for(uri).open_read(uri)
    }

    fn write_bytes(&self, uri: &VfsUri, data: &[u8]) -> VfsResult<()> {
        self.provider_for(uri).write_bytes(uri, data)
    }

    fn create_dir_all(&self, uri: &VfsUri) -> VfsResult<()> {
        self.provider_for(uri).create_dir_all(uri)
    }

    fn delete(&self, uri: &VfsUri, policy: DeletePolicy) -> VfsResult<()> {
        self.provider_for(uri).delete(uri, policy)
    }

    fn rename(&self, from: &VfsUri, to: &VfsUri) -> VfsResult<()> {
        if from.scheme() != to.scheme() {
            return Err(VfsError::Unsupported {
                scheme: from.scheme(),
                operation: "cross-scheme rename",
            });
        }
        self.provider_for(from).rename(from, to)
    }

    fn set_mtime(&self, uri: &VfsUri, mtime: DateTime<Utc>) -> VfsResult<()> {
        self.provider_for(uri).set_mtime(uri, mtime)
    }

    fn exists(&self, uri: &VfsUri) -> VfsResult<bool> {
        self.provider_for(uri).exists(uri)
    }
}
