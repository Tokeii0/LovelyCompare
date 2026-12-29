//! Pure-Rust `.rar` transparent read-only ArchiveFS provider (`rar://`) backed by `unrar-rs`.

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use chrono::{DateTime, Utc};
use lc_core::{VfsScheme, VfsUri};
use unrar_rs::RarArchive;

use crate::archive::{
    ArchiveEntryInfo, VirtualTreeIndex, decode_zip_entry_name, normalize_archive_path,
};
use crate::error::{VfsError, VfsResult};
use crate::provider::{DeletePolicy, VfsCapabilities, VfsDirEntry, VfsMetadata, VfsProvider};

/// Defensive per-member memory ceiling when reading RAR entries into memory (256 MiB).
const MAX_RAR_READ_BYTES: u64 = 256 * 1024 * 1024;
/// Maximum number of cached RAR TOCs kept in memory simultaneously.
const MAX_RAR_CACHE_ENTRIES: usize = 32;

#[derive(Debug, Clone)]
struct CachedRarIndex {
    archive_mtime: Option<SystemTime>,
    archive_len: u64,
    tree: VirtualTreeIndex,
}

/// Writer wrapper that caps total bytes buffered in memory to guard against archive bombs.
struct CappedVecWriter {
    buf: Vec<u8>,
    limit: usize,
}

impl CappedVecWriter {
    fn with_capacity_and_limit(cap: usize, limit: usize) -> Self {
        Self {
            buf: Vec::with_capacity(cap.min(limit).min(8 * 1024 * 1024)),
            limit,
        }
    }
}

impl Write for CappedVecWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let next_len = self.buf.len().saturating_add(data.len());
        if next_len > self.limit {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("RAR member exceeds maximum read cap of {} bytes", self.limit),
            ));
        }
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Pure-Rust read-only `.rar` (RAR4 / RAR5 / SFX) archive filesystem (`rar://`).
///
/// Caches the archive table-of-contents keyed by `(path, mtime, size)` and extracts
/// requested members on demand via `unrar-rs`.
#[derive(Debug, Clone)]
pub struct RarFs {
    password: Option<String>,
    cache: Arc<Mutex<HashMap<PathBuf, Arc<CachedRarIndex>>>>,
}

impl Default for RarFs {
    fn default() -> Self {
        Self::new()
    }
}

impl RarFs {
    pub fn new() -> Self {
        Self {
            password: None,
            cache: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Configure an optional password used when opening encrypted `.rar` archives.
    pub fn with_password(mut self, password: impl Into<String>) -> Self {
        let pw = password.into();
        self.password = if pw.is_empty() { None } else { Some(pw) };
        self
    }

    fn extract(uri: &VfsUri) -> VfsResult<(&Path, &str)> {
        match uri {
            VfsUri::Rar { archive, inner } => Ok((archive.as_path(), inner.as_str())),
            other => Err(VfsError::InvalidUri(format!(
                "RarFs only handles rar:// URIs, got {other}"
            ))),
        }
    }

    fn open_archive(&self, archive_path: &Path) -> VfsResult<RarArchive> {
        let file = File::open(archive_path)
            .map_err(|e| VfsError::from_io(archive_path.display().to_string(), e))?;
        let mut archive = match &self.password {
            Some(pw) => RarArchive::open_with_password(file, pw),
            None => RarArchive::open(file),
        }
        .map_err(|e| {
            VfsError::Archive(format!(
                "failed to open RAR archive '{}': {e}",
                archive_path.display()
            ))
        })?;
        if let Some(pw) = &self.password {
            archive.set_password(pw.as_str());
        }
        Ok(archive)
    }

    fn load_index(&self, archive_path: &Path) -> VfsResult<Arc<CachedRarIndex>> {
        let meta = fs::metadata(archive_path)
            .map_err(|e| VfsError::from_io(archive_path.display().to_string(), e))?;
        let mtime = meta.modified().ok();
        let len = meta.len();

        if let Ok(guard) = self.cache.lock()
            && let Some(cached) = guard.get(archive_path)
            && cached.archive_mtime == mtime
            && cached.archive_len == len
        {
            return Ok(Arc::clone(cached));
        }

        let archive = self.open_archive(archive_path)?;
        let listed = archive.listed_member_infos();
        let mut entries = Vec::with_capacity(listed.len());

        for indexed in listed {
            let info = indexed.info;
            let decoded_name = match &info.raw_name_bytes {
                Some(raw) if !raw.is_empty() => decode_zip_entry_name(raw),
                _ => {
                    if !info.name.is_empty() {
                        info.name.clone()
                    } else {
                        info.raw_name.clone()
                    }
                }
            };
            let norm = match normalize_archive_path(&decoded_name) {
                Ok(p) if !p.is_empty() => p,
                _ => continue,
            };
            let is_dir = info.is_directory
                || decoded_name.ends_with('/')
                || decoded_name.ends_with('\\');
            let size = if is_dir {
                0
            } else {
                info.unpacked_size.unwrap_or(0)
            };
            let modified = info.mtime.map(DateTime::<Utc>::from);
            let unix_mode = info.attributes.unix_mode();
            let permissions = if unix_mode != 0 {
                Some(unix_mode)
            } else {
                None
            };
            entries.push((
                ArchiveEntryInfo {
                    path: norm,
                    is_dir,
                    size,
                    modified,
                    permissions,
                },
                indexed.index,
            ));
        }

        let cached = Arc::new(CachedRarIndex {
            archive_mtime: mtime,
            archive_len: len,
            tree: VirtualTreeIndex::from_entries(entries),
        });

        if let Ok(mut guard) = self.cache.lock() {
            if guard.len() >= MAX_RAR_CACHE_ENTRIES && !guard.contains_key(archive_path) {
                guard.clear();
            }
            guard.insert(archive_path.to_path_buf(), Arc::clone(&cached));
        }

        Ok(cached)
    }
}

impl VfsProvider for RarFs {
    fn scheme(&self) -> VfsScheme {
        VfsScheme::Rar
    }

    fn capabilities(&self) -> VfsCapabilities {
        VfsCapabilities {
            read: true,
            write: false,
            create_dir: false,
            delete: false,
            recycle_bin: false,
            rename: false,
            preserve_mtime: false,
            supports_streaming_read: false,
        }
    }

    fn list_dir(&self, uri: &VfsUri) -> VfsResult<Vec<VfsDirEntry>> {
        let (archive_path, inner) = Self::extract(uri)?;
        let index = self.load_index(archive_path)?;
        index
            .tree
            .list_dir(inner, |child| VfsUri::rar(archive_path, child), true)
    }

    fn stat(&self, uri: &VfsUri) -> VfsResult<VfsMetadata> {
        let (archive_path, inner) = Self::extract(uri)?;
        let index = self.load_index(archive_path)?;
        let archive_mtime = index.archive_mtime.map(DateTime::<Utc>::from);
        index.tree.stat(inner, archive_mtime, true)
    }

    fn read_bytes(&self, uri: &VfsUri) -> VfsResult<Vec<u8>> {
        let (archive_path, inner) = Self::extract(uri)?;
        let target = normalize_archive_path(inner)?;
        if target.is_empty() {
            return Err(VfsError::NotAFile(uri.to_string()));
        }

        let index = self.load_index(archive_path)?;
        let Some(is_dir) = index.tree.is_dir(&target) else {
            return Err(VfsError::NotFound(uri.to_string()));
        };
        if is_dir {
            return Err(VfsError::NotAFile(uri.to_string()));
        }
        let size = index.tree.entry_size(&target).unwrap_or(0);
        if size > MAX_RAR_READ_BYTES {
            return Err(VfsError::Archive(format!(
                "RAR member '{}' ({} bytes) exceeds read limit ({} bytes)",
                target, size, MAX_RAR_READ_BYTES
            )));
        }
        let Some(member_index) = index.tree.entry_id(&target) else {
            return Err(VfsError::NotFound(uri.to_string()));
        };

        let mut archive = self.open_archive(archive_path)?;
        let entry = archive.by_index(member_index).map_err(|e| {
            VfsError::Archive(format!(
                "failed locating member '{target}' in RAR '{}': {e}",
                archive_path.display()
            ))
        })?;
        let mut writer = CappedVecWriter::with_capacity_and_limit(
            size as usize,
            MAX_RAR_READ_BYTES as usize,
        );
        entry.copy_to(&mut writer).map_err(|e| {
            VfsError::Archive(format!(
                "failed extracting '{target}' from RAR '{}': {e}",
                archive_path.display()
            ))
        })?;
        Ok(writer.buf)
    }

    fn write_bytes(&self, uri: &VfsUri, _data: &[u8]) -> VfsResult<()> {
        Err(VfsError::ReadOnly(uri.to_string()))
    }

    fn create_dir_all(&self, uri: &VfsUri) -> VfsResult<()> {
        Err(VfsError::ReadOnly(uri.to_string()))
    }

    fn delete(&self, uri: &VfsUri, _policy: DeletePolicy) -> VfsResult<()> {
        Err(VfsError::ReadOnly(uri.to_string()))
    }

    fn rename(&self, from: &VfsUri, _to: &VfsUri) -> VfsResult<()> {
        Err(VfsError::ReadOnly(from.to_string()))
    }
}
