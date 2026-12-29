//! Pure-Rust `.7z` transparent read-only ArchiveFS provider (`7z://`) backed by `sevenz-rust2`.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use chrono::{DateTime, Utc};
use lc_core::{VfsScheme, VfsUri};
use sevenz_rust2::{ArchiveReader, Password};

use crate::archive::{ArchiveEntryInfo, VirtualTreeIndex, normalize_archive_path};
use crate::error::{VfsError, VfsResult};
use crate::provider::{DeletePolicy, VfsCapabilities, VfsDirEntry, VfsMetadata, VfsProvider};

const MAX_SEVENZ_CACHE_ENTRIES: usize = 32;

#[derive(Debug, Clone)]
struct CachedSevenZIndex {
    archive_mtime: Option<SystemTime>,
    archive_len: u64,
    tree: VirtualTreeIndex,
}

/// Pure-Rust read-only `.7z` archive filesystem (`7z://`).
///
/// Caches the archive table-of-contents keyed by `(path, mtime, size)` and decompresses
/// requested entries on demand via `sevenz-rust2` (supporting COPY, LZMA, LZMA2, Deflate,
/// PPMd, and solid blocks).
#[derive(Debug, Clone)]
pub struct SevenZFs {
    password: Option<String>,
    cache: Arc<Mutex<HashMap<PathBuf, Arc<CachedSevenZIndex>>>>,
}

impl Default for SevenZFs {
    fn default() -> Self {
        Self::new()
    }
}

impl SevenZFs {
    pub fn new() -> Self {
        Self {
            password: None,
            cache: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Configure an optional password used when opening encrypted `.7z` archives.
    pub fn with_password(mut self, password: impl Into<String>) -> Self {
        let pw = password.into();
        self.password = if pw.is_empty() { None } else { Some(pw) };
        self
    }

    fn effective_password(&self) -> Password {
        match &self.password {
            Some(pw) => Password::from(pw.as_str()),
            None => Password::empty(),
        }
    }

    fn extract(uri: &VfsUri) -> VfsResult<(&Path, &str)> {
        match uri {
            VfsUri::SevenZ { archive, inner } => Ok((archive.as_path(), inner.as_str())),
            other => Err(VfsError::InvalidUri(format!(
                "SevenZFs only handles 7z:// URIs, got {other}"
            ))),
        }
    }

    fn load_index(&self, archive_path: &Path) -> VfsResult<Arc<CachedSevenZIndex>> {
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

        let reader = ArchiveReader::open(archive_path, self.effective_password()).map_err(|e| {
            VfsError::Archive(format!(
                "failed to open 7z archive '{}': {e}",
                archive_path.display()
            ))
        })?;

        let mut entries = Vec::with_capacity(reader.archive().files.len());
        for (idx, entry) in reader.archive().files.iter().enumerate() {
            let norm = normalize_archive_path(entry.name())?;
            if norm.is_empty() {
                continue;
            }
            let modified = nt_time_to_utc(entry.last_modified_date());
            entries.push((
                ArchiveEntryInfo {
                    path: norm,
                    is_dir: entry.is_directory(),
                    size: entry.size(),
                    modified,
                    permissions: None,
                },
                idx,
            ));
        }

        let cached = Arc::new(CachedSevenZIndex {
            archive_mtime: mtime,
            archive_len: len,
            tree: VirtualTreeIndex::from_entries(entries),
        });

        if let Ok(mut guard) = self.cache.lock() {
            if guard.len() >= MAX_SEVENZ_CACHE_ENTRIES && !guard.contains_key(archive_path) {
                guard.clear();
            }
            guard.insert(archive_path.to_path_buf(), Arc::clone(&cached));
        }

        Ok(cached)
    }
}

impl VfsProvider for SevenZFs {
    fn scheme(&self) -> VfsScheme {
        VfsScheme::SevenZ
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
            .list_dir(inner, |rel| VfsUri::seven_z(archive_path, rel), true)
    }

    fn stat(&self, uri: &VfsUri) -> VfsResult<VfsMetadata> {
        let (archive_path, inner) = Self::extract(uri)?;
        let index = self.load_index(archive_path)?;
        index.tree.stat(inner, None, true)
    }

    fn read_bytes(&self, uri: &VfsUri) -> VfsResult<Vec<u8>> {
        let (archive_path, inner) = Self::extract(uri)?;
        let target = normalize_archive_path(inner)?;
        if target.is_empty() {
            return Err(VfsError::NotAFile(uri.to_string()));
        }

        let mut reader =
            ArchiveReader::open(archive_path, self.effective_password()).map_err(|e| {
                VfsError::Archive(format!(
                    "failed to open 7z archive '{}': {e}",
                    archive_path.display()
                ))
            })?;

        let mut found_bytes: Option<Vec<u8>> = None;
        let mut matched_dir = false;
        let mut path_error: Option<VfsError> = None;

        reader
            .for_each_entries(|entry, data_reader| {
                let norm = match normalize_archive_path(entry.name()) {
                    Ok(p) => p,
                    Err(err) => {
                        path_error = Some(err);
                        return Ok(false);
                    }
                };
                if norm == target {
                    if entry.is_directory() {
                        matched_dir = true;
                        return Ok(false);
                    }
                    let mut buf = Vec::with_capacity(entry.size().min(64 * 1024 * 1024) as usize);
                    data_reader.read_to_end(&mut buf)?;
                    found_bytes = Some(buf);
                    return Ok(false);
                }
                Ok(true)
            })
            .map_err(|e| {
                VfsError::Archive(format!(
                    "failed reading '{target}' from 7z archive '{}': {e}",
                    archive_path.display()
                ))
            })?;

        if let Some(err) = path_error {
            return Err(err);
        }
        if matched_dir {
            return Err(VfsError::NotAFile(uri.to_string()));
        }
        found_bytes.ok_or_else(|| VfsError::NotFound(uri.to_string()))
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

fn nt_time_to_utc(nt: sevenz_rust2::NtTime) -> Option<DateTime<Utc>> {
    let raw: u64 = nt.into();
    if raw == 0 {
        return None;
    }
    let st: SystemTime = nt.into();
    Some(DateTime::<Utc>::from(st))
}
