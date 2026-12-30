use std::collections::HashMap;
use std::io::{Cursor, Read};
use std::path::Path;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, OnceLock};

use chrono::{DateTime, Utc};
use lc_core::{VfsScheme, VfsUri};
use serde::{Deserialize, Serialize};

use crate::archive::{TarFs, ZipFs, ZipMutation};
use crate::error::{VfsError, VfsResult};
use crate::ftp::FtpFs;
use crate::git::GitFs;
use crate::local::LocalFs;
use crate::rar::RarFs;
use crate::s3::S3Fs;
use crate::sevenz::SevenZFs;
use crate::sftp::SftpFs;
use crate::webdav::WebDavFs;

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

    /// Write bytes from a streaming reader to a file URI, creating or overwriting it.
    ///
    /// Providers capable of streaming writes (such as [`LocalFs`]) override this to avoid
    /// buffering multi-GB files in memory.
    fn write_stream(&self, uri: &VfsUri, reader: &mut dyn Read) -> VfsResult<u64> {
        let mut buf = Vec::new();
        let n = reader
            .read_to_end(&mut buf)
            .map_err(|e| VfsError::from_io(uri.to_string(), e))?;
        self.write_bytes(uri, &buf)?;
        Ok(n as u64)
    }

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

    /// Optional fast-path flat recursive walk returning all descendants under `root` in DFS
    /// pre-order as `(relative_path, VfsDirEntry)` pairs.
    ///
    /// Implemented by archive providers over their precomputed `VirtualTreeIndex` so folder
    /// scans perform a single index lookup instead of O(dirs) recursive `list_dir` calls.
    fn walk_flat(&self, _root: &VfsUri) -> Option<VfsResult<Vec<(String, VfsDirEntry)>>> {
        None
    }

    /// Optional single-pass batch BLAKE3 hashing hook for sequential/solid archive providers
    /// (compressed TAR, 7z, RAR). Streams and hashes all requested `rel_paths` under `root` in
    /// one sequential decompression pass instead of O(N²) per-file archive re-opens.
    ///
    /// Returns `None` when the provider prefers standard per-file parallel streaming reads.
    fn batch_hash_blake3(
        &self,
        _root: &VfsUri,
        _rel_paths: &[String],
        _cancel: &Arc<AtomicBool>,
    ) -> Option<VfsResult<HashMap<String, [u8; 32]>>> {
        None
    }

    /// Optional single-repack batch mutation hook for ZIP archives (used by `execute_sync`).
    fn apply_zip_batch(
        &self,
        _archive: &Path,
        _mutations: Vec<ZipMutation>,
    ) -> Option<VfsResult<()>> {
        None
    }
}

/// Multi-scheme router dispatching `file://`, `zip://`, `tar://`, `7z://`, `rar://`, `sftp://`,
/// `git://`, `s3://`, `webdav://`, and `ftp://` URIs to their corresponding [`VfsProvider`] implementations.
///
/// Remote network providers (`SftpFs`, `WebDavFs`, `S3Fs`) are initialized lazily on first access
/// so `VfsRouter::new()` and `clone()` perform zero `~/.ssh/config` disk reads and zero `ureq` TLS
/// initialization for local/archive operations.
#[derive(Clone)]
pub struct VfsRouter {
    local: Arc<LocalFs>,
    zip: Arc<ZipFs>,
    tar: Arc<TarFs>,
    seven_z: Arc<SevenZFs>,
    rar: Arc<RarFs>,
    sftp: Arc<OnceLock<Arc<SftpFs>>>,
    git: Arc<GitFs>,
    s3: Arc<OnceLock<Arc<S3Fs>>>,
    webdav: Arc<OnceLock<Arc<WebDavFs>>>,
    ftp: Arc<FtpFs>,
}

impl Default for VfsRouter {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for VfsRouter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VfsRouter")
            .field(
                "schemes",
                &[
                    "file", "zip", "tar", "7z", "rar", "sftp", "git", "s3", "webdav", "ftp",
                ],
            )
            .finish()
    }
}

impl VfsRouter {
    /// Create a router wired with default providers for all 10 VFS schemes.
    ///
    /// `SftpFs`, `WebDavFs`, and `S3Fs` remain uninitialized until first requested.
    pub fn new() -> Self {
        Self {
            local: Arc::new(LocalFs::new()),
            zip: Arc::new(ZipFs::new()),
            tar: Arc::new(TarFs::new()),
            seven_z: Arc::new(SevenZFs::new()),
            rar: Arc::new(RarFs::new()),
            sftp: Arc::new(OnceLock::new()),
            git: Arc::new(GitFs::new()),
            s3: Arc::new(OnceLock::new()),
            webdav: Arc::new(OnceLock::new()),
            ftp: Arc::new(FtpFs::new()),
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

    pub fn with_seven_z(mut self, seven_z: Arc<SevenZFs>) -> Self {
        self.seven_z = seven_z;
        self
    }

    pub fn with_rar(mut self, rar: Arc<RarFs>) -> Self {
        self.rar = rar;
        self
    }

    pub fn with_sftp(mut self, sftp: Arc<SftpFs>) -> Self {
        let cell = OnceLock::new();
        let _ = cell.set(sftp);
        self.sftp = Arc::new(cell);
        self
    }

    pub fn with_git(mut self, git: Arc<GitFs>) -> Self {
        self.git = git;
        self
    }

    pub fn with_s3(mut self, s3: Arc<S3Fs>) -> Self {
        let cell = OnceLock::new();
        let _ = cell.set(s3);
        self.s3 = Arc::new(cell);
        self
    }

    pub fn with_webdav(mut self, webdav: Arc<WebDavFs>) -> Self {
        let cell = OnceLock::new();
        let _ = cell.set(webdav);
        self.webdav = Arc::new(cell);
        self
    }

    pub fn with_ftp(mut self, ftp: Arc<FtpFs>) -> Self {
        self.ftp = ftp;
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

    pub fn seven_z(&self) -> &Arc<SevenZFs> {
        &self.seven_z
    }

    pub fn rar(&self) -> &Arc<RarFs> {
        &self.rar
    }

    pub fn sftp(&self) -> &Arc<SftpFs> {
        self.sftp.get_or_init(|| Arc::new(SftpFs::new()))
    }

    pub fn git(&self) -> &Arc<GitFs> {
        &self.git
    }

    pub fn s3(&self) -> &Arc<S3Fs> {
        self.s3.get_or_init(|| Arc::new(S3Fs::new()))
    }

    pub fn webdav(&self) -> &Arc<WebDavFs> {
        self.webdav.get_or_init(|| Arc::new(WebDavFs::new()))
    }

    pub fn ftp(&self) -> &Arc<FtpFs> {
        &self.ftp
    }

    /// Returns `true` if the lazily initialized [`SftpFs`] provider has been constructed.
    pub fn is_sftp_initialized(&self) -> bool {
        self.sftp.get().is_some()
    }

    /// Returns `true` if the lazily initialized [`S3Fs`] provider has been constructed.
    pub fn is_s3_initialized(&self) -> bool {
        self.s3.get().is_some()
    }

    /// Returns `true` if the lazily initialized [`WebDavFs`] provider has been constructed.
    pub fn is_webdav_initialized(&self) -> bool {
        self.webdav.get().is_some()
    }

    /// Resolve the concrete provider for a given [`VfsUri`].
    pub fn provider_for(&self, uri: &VfsUri) -> &dyn VfsProvider {
        match uri.scheme() {
            VfsScheme::File => self.local.as_ref(),
            VfsScheme::Zip => self.zip.as_ref(),
            VfsScheme::Tar => self.tar.as_ref(),
            VfsScheme::SevenZ => self.seven_z.as_ref(),
            VfsScheme::Rar => self.rar.as_ref(),
            VfsScheme::Sftp => self.sftp().as_ref(),
            VfsScheme::Git => self.git.as_ref(),
            VfsScheme::S3 => self.s3().as_ref(),
            VfsScheme::WebDav => self.webdav().as_ref(),
            VfsScheme::Ftp => self.ftp.as_ref(),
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

    fn write_stream(&self, uri: &VfsUri, reader: &mut dyn Read) -> VfsResult<u64> {
        self.provider_for(uri).write_stream(uri, reader)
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

    fn walk_flat(&self, root: &VfsUri) -> Option<VfsResult<Vec<(String, VfsDirEntry)>>> {
        self.provider_for(root).walk_flat(root)
    }

    fn batch_hash_blake3(
        &self,
        root: &VfsUri,
        rel_paths: &[String],
        cancel: &Arc<AtomicBool>,
    ) -> Option<VfsResult<HashMap<String, [u8; 32]>>> {
        self.provider_for(root)
            .batch_hash_blake3(root, rel_paths, cancel)
    }

    fn apply_zip_batch(
        &self,
        archive: &Path,
        mutations: Vec<ZipMutation>,
    ) -> Option<VfsResult<()>> {
        self.zip.apply_zip_batch(archive, mutations)
    }
}
