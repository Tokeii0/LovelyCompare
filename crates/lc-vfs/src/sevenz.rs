//! Pure-Rust `.7z` transparent read-only ArchiveFS provider (`7z://`) backed by `sevenz-rust2`.

use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::SystemTime;

use chrono::{DateTime, Utc};
use lc_core::{VfsScheme, VfsUri};
use sevenz_rust2::{ArchiveReader, EntryDecision, Password};

use crate::archive::{ArchiveEntryInfo, ArchiveIndexCache, VirtualTreeIndex, normalize_archive_path};
use crate::error::{VfsError, VfsResult};
use crate::provider::{DeletePolicy, VfsCapabilities, VfsDirEntry, VfsMetadata, VfsProvider};

#[derive(Debug)]
struct CachedSevenZIndex {
    tree: VirtualTreeIndex,
}

/// Pure-Rust read-only `.7z` archive filesystem (`7z://`).
///
/// Caches the archive table-of-contents in a byte-weighted LRU cache with single-flight dedup
/// keyed by `(path, mtime, size)`, and supports single-pass streaming BLAKE3 batch hashing over
/// solid blocks via `sevenz-rust2`.
#[derive(Debug, Clone)]
pub struct SevenZFs {
    password: Option<String>,
    cache: ArchiveIndexCache<CachedSevenZIndex>,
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
            cache: ArchiveIndexCache::new(),
        }
    }

    /// Construct a `SevenZFs` with explicit LRU cache limits.
    pub fn with_cache_limits(max_entries: usize, max_bytes: usize) -> Self {
        Self {
            password: None,
            cache: ArchiveIndexCache::with_limits(max_entries, max_bytes),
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

        self.cache.get_or_load(archive_path, mtime, len, || {
            let reader =
                ArchiveReader::open(archive_path, self.effective_password()).map_err(|e| {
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

            let tree = VirtualTreeIndex::from_entries(entries);
            let weight = tree.estimated_bytes() + 128;
            Ok((CachedSevenZIndex { tree }, weight))
        })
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

    fn walk_flat(&self, root: &VfsUri) -> Option<VfsResult<Vec<(String, VfsDirEntry)>>> {
        let (archive_path, inner) = match Self::extract(root) {
            Ok(v) => v,
            Err(e) => return Some(Err(e)),
        };
        let index = match self.load_index(archive_path) {
            Ok(idx) => idx,
            Err(e) => return Some(Err(e)),
        };
        Some(
            index
                .tree
                .walk_flat(inner, |rel| VfsUri::seven_z(archive_path, rel), true),
        )
    }

    fn batch_hash_blake3(
        &self,
        root: &VfsUri,
        rel_paths: &[String],
        cancel: &Arc<AtomicBool>,
    ) -> Option<VfsResult<HashMap<String, [u8; 32]>>> {
        let (archive_path, root_inner) = match Self::extract(root) {
            Ok(v) => v,
            Err(e) => return Some(Err(e)),
        };
        if rel_paths.is_empty() {
            return Some(Ok(HashMap::new()));
        }

        let res = (|| -> VfsResult<HashMap<String, [u8; 32]>> {
            let root_prefix = normalize_archive_path(root_inner)?;
            let mut wanted: HashMap<String, String> = HashMap::with_capacity(rel_paths.len());
            for rel in rel_paths {
                let rel_norm = normalize_archive_path(rel)?;
                if rel_norm.is_empty() {
                    continue;
                }
                let full_path = if root_prefix.is_empty() {
                    rel_norm
                } else {
                    format!("{root_prefix}/{rel_norm}")
                };
                wanted.insert(full_path, rel.clone());
            }
            if wanted.is_empty() {
                return Ok(HashMap::new());
            }

            let mut reader =
                ArchiveReader::open(archive_path, self.effective_password()).map_err(|e| {
                    VfsError::Archive(format!(
                        "failed to open 7z archive '{}': {e}",
                        archive_path.display()
                    ))
                })?;

            let mut results: HashMap<String, [u8; 32]> = HashMap::with_capacity(wanted.len());
            let mut scratch = vec![0u8; 64 * 1024];
            let mut cancelled = false;
            let mut path_error: Option<VfsError> = None;

            reader
                .for_each_entries_with_decision(|entry, data_reader| {
                    if cancel.load(Ordering::Relaxed) {
                        cancelled = true;
                        return Ok(EntryDecision::Stop);
                    }
                    if entry.is_directory() {
                        return Ok(EntryDecision::Continue);
                    }
                    let norm = match normalize_archive_path(entry.name()) {
                        Ok(p) => p,
                        Err(err) => {
                            path_error = Some(err);
                            return Ok(EntryDecision::Stop);
                        }
                    };
                    if let Some(rel_path) = wanted.remove(&norm) {
                        let mut hasher = blake3::Hasher::new();
                        loop {
                            if cancel.load(Ordering::Relaxed) {
                                cancelled = true;
                                return Ok(EntryDecision::Stop);
                            }
                            let n = data_reader.read(&mut scratch)?;
                            if n == 0 {
                                break;
                            }
                            hasher.update(&scratch[..n]);
                        }
                        results.insert(rel_path, *hasher.finalize().as_bytes());
                        if wanted.is_empty() {
                            return Ok(EntryDecision::Stop);
                        }
                    }
                    Ok(EntryDecision::Continue)
                })
                .map_err(|e| {
                    VfsError::Archive(format!(
                        "failed batch-hashing 7z archive '{}': {e}",
                        archive_path.display()
                    ))
                })?;

            if cancelled {
                return Err(VfsError::Cancelled);
            }
            if let Some(err) = path_error {
                return Err(err);
            }
            Ok(results)
        })();

        Some(res)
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
            .for_each_entries_with_decision(|entry, data_reader| {
                let norm = match normalize_archive_path(entry.name()) {
                    Ok(p) => p,
                    Err(err) => {
                        path_error = Some(err);
                        return Ok(EntryDecision::Stop);
                    }
                };
                if norm == target {
                    if entry.is_directory() {
                        matched_dir = true;
                        return Ok(EntryDecision::Stop);
                    }
                    let mut buf = Vec::with_capacity(entry.size().min(64 * 1024 * 1024) as usize);
                    data_reader.read_to_end(&mut buf)?;
                    found_bytes = Some(buf);
                    return Ok(EntryDecision::Stop);
                }
                Ok(EntryDecision::Continue)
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
