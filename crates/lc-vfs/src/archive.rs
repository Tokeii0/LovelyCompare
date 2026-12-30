use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File};
use std::hash::{BuildHasherDefault, Hasher};
use std::io::{self, BufReader, Cursor, Read, Seek, SeekFrom, Write};
#[cfg(unix)]
use std::os::unix::fs::FileExt;
#[cfg(windows)]
use std::os::windows::fs::FileExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock, Weak};
use std::time::SystemTime;

use bzip2_rs::DecoderReader as Bz2DecoderReader;
use chrono::{DateTime, Datelike, NaiveDate, Timelike, Utc};
use flate2::bufread::DeflateDecoder;
use flate2::read::GzDecoder;
use flate2::{Decompress, FlushDecompress, Status};
use lc_core::{VfsScheme, VfsUri};
use lzma_rust2::XzReader;
use rayon::prelude::*;
use ruzstd::decoding::StreamingDecoder as ZstdStreamingDecoder;
use serde::Deserialize;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

use crate::error::{VfsError, VfsResult};
use crate::provider::{
    DeletePolicy, VfsCapabilities, VfsDirEntry, VfsEntryKind, VfsMetadata, VfsProvider,
};

static REPACK_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Maximum decompressed size accepted by [`decompress_single_stream`] (64 MiB).
const MAX_SINGLE_DECOMPRESS_BYTES: usize = 64 * 1024 * 1024;
/// Maximum in-memory single-file compressed payload read via `TarFs::read_bytes` (256 MiB).
const MAX_TAR_SINGLE_READ_BYTES: u64 = 256 * 1024 * 1024;
/// Maximum OCI `manifest.json` size read during Docker/OCI archive indexing (16 MiB).
const MAX_OCI_MANIFEST_BYTES: u64 = 16 * 1024 * 1024;
/// Safety cap on total merged virtual rootfs entries indexed under `_oci_rootfs/`.
const MAX_OCI_ROOTFS_ENTRIES: usize = 200_000;
/// Default maximum number of archive TOCs retained in each provider's byte-weighted LRU cache.
const DEFAULT_ARCHIVE_CACHE_MAX_ENTRIES: usize = 16;
/// Default maximum estimated memory footprint (256 MiB) per archive provider LRU cache.
const DEFAULT_ARCHIVE_CACHE_MAX_BYTES: usize = 256 * 1024 * 1024;
/// Sentinel marking a lazily resolved ZIP entry `data_start` offset.
const UNRESOLVED_DATA_START: u64 = u64::MAX;
/// Virtual directory root used to expose merged Docker/OCI image layers inside `.tar` archives.
pub const OCI_ROOTFS_DIR: &str = "_oci_rootfs";

/// Internal flattened entry metadata parsed from a ZIP, TAR, 7z, or RAR archive.
#[derive(Debug, Clone)]
pub(crate) struct ArchiveEntryInfo {
    pub(crate) path: String,
    pub(crate) is_dir: bool,
    pub(crate) size: u64,
    pub(crate) modified: Option<DateTime<Utc>>,
    pub(crate) permissions: Option<u32>,
}

/// Fast non-cryptographic hasher (FxHash) for internal local-archive path maps.
#[derive(Default)]
struct FastPathHasher {
    hash: u64,
}

impl Hasher for FastPathHasher {
    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        const K: u64 = 0x517c_c1b7_2722_0a95;
        let mut h = self.hash;
        let (chunks, rem) = bytes.as_chunks::<8>();
        for &chunk in chunks {
            let word = u64::from_ne_bytes(chunk);
            h = (h.rotate_left(5) ^ word).wrapping_mul(K);
        }
        if !rem.is_empty() {
            let mut tail = 0u64;
            for &b in rem {
                tail = (tail << 8) | (b as u64);
            }
            h = (h.rotate_left(5) ^ tail).wrapping_mul(K);
        }
        self.hash = h;
    }

    #[inline]
    fn finish(&self) -> u64 {
        self.hash
    }
}

type FastPathMap<V> = HashMap<String, V, BuildHasherDefault<FastPathHasher>>;
type FastPathSet<'a> = HashSet<&'a str, BuildHasherDefault<FastPathHasher>>;

/// Positioned raw read from a shared `File` without mutating any shared stream state.
#[cfg(windows)]
#[inline]
fn read_raw_at(file: &File, abs_offset: u64, dst: &mut [u8]) -> io::Result<usize> {
    file.seek_read(dst, abs_offset)
}

#[cfg(unix)]
#[inline]
fn read_raw_at(file: &File, abs_offset: u64, dst: &mut [u8]) -> io::Result<usize> {
    file.read_at(dst, abs_offset)
}

#[cfg(not(any(windows, unix)))]
fn read_raw_at(_file: &File, _abs_offset: u64, _dst: &mut [u8]) -> io::Result<usize> {
    Err(io::Error::other("positioned file reads are unsupported on this platform"))
}

/// Read an exact byte slice from `file` starting at `abs_offset`.
fn read_exact_at(file: &File, mut abs_offset: u64, mut dst: &mut [u8]) -> io::Result<()> {
    while !dst.is_empty() {
        match read_raw_at(file, abs_offset, dst) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "unexpected EOF during positioned archive read",
                ));
            }
            Ok(n) => {
                abs_offset = abs_offset.saturating_add(n as u64);
                dst = &mut dst[n..];
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Lock-free (on Unix) / single-syscall positioned streaming reader over `[start .. start + len)`
/// of a shared `Arc<File>`. Eliminates per-file `CreateFileW`/`open` syscalls when streaming or
/// hashing thousands of archive members concurrently across Rayon threads.
pub(crate) struct SectionReader {
    file: Arc<File>,
    start: u64,
    len: u64,
    pos: u64,
}

impl SectionReader {
    pub(crate) fn new(file: Arc<File>, start: u64, len: u64) -> Self {
        Self {
            file,
            start,
            len,
            pos: 0,
        }
    }
}

impl Read for SectionReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let rem = self.len.saturating_sub(self.pos);
        if rem == 0 || buf.is_empty() {
            return Ok(0);
        }
        let to_read = (rem as usize).min(buf.len());
        let abs_off = self.start.saturating_add(self.pos);
        let n = read_raw_at(&self.file, abs_off, &mut buf[..to_read])?;
        self.pos = self.pos.saturating_add(n as u64);
        Ok(n)
    }
}

impl Seek for SectionReader {
    fn seek(&mut self, style: SeekFrom) -> io::Result<u64> {
        let next: i128 = match style {
            SeekFrom::Start(off) => off as i128,
            SeekFrom::End(delta) => (self.len as i128) + (delta as i128),
            SeekFrom::Current(delta) => (self.pos as i128) + (delta as i128),
        };
        if next < 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid seek to a negative position in archive section",
            ));
        }
        self.pos = (next as u64).min(self.len);
        Ok(self.pos)
    }
}

/// Hash `[offset .. offset + size)` of a shared `File` using BLAKE3 with zero per-file heap
/// allocation for small/medium payloads and `blake3::Hasher::update_rayon` for large (`>= 2 MiB`)
/// payloads (such as 500 MB OCI layer blobs).
fn hash_file_section_blake3(
    file: &File,
    offset: u64,
    size: u64,
    scratch: &mut [u8],
    cancel: &Arc<AtomicBool>,
) -> VfsResult<Option<[u8; 32]>> {
    const RAYON_THRESHOLD: u64 = 2 * 1024 * 1024;
    const RAYON_CHUNK: usize = 2 * 1024 * 1024;

    if cancel.load(Ordering::Relaxed) {
        return Err(VfsError::Cancelled);
    }
    if size == 0 {
        return Ok(Some(*blake3::hash(&[]).as_bytes()));
    }
    if size <= scratch.len() as u64 {
        let len = size as usize;
        if read_exact_at(file, offset, &mut scratch[..len]).is_err() {
            return Ok(None);
        }
        return Ok(Some(*blake3::hash(&scratch[..len]).as_bytes()));
    }

    let mut hasher = blake3::Hasher::new();
    let mut pos = 0u64;

    if size >= RAYON_THRESHOLD {
        let mut big_buf = vec![0u8; RAYON_CHUNK];
        while pos < size {
            if cancel.load(Ordering::Relaxed) {
                return Err(VfsError::Cancelled);
            }
            let want = (size - pos).min(big_buf.len() as u64) as usize;
            if read_exact_at(file, offset + pos, &mut big_buf[..want]).is_err() {
                return Ok(None);
            }
            if want >= 256 * 1024 {
                hasher.update_rayon(&big_buf[..want]);
            } else {
                hasher.update(&big_buf[..want]);
            }
            pos += want as u64;
        }
        return Ok(Some(*hasher.finalize().as_bytes()));
    }

    while pos < size {
        if cancel.load(Ordering::Relaxed) {
            return Err(VfsError::Cancelled);
        }
        let want = (size - pos).min(scratch.len() as u64) as usize;
        if read_exact_at(file, offset + pos, &mut scratch[..want]).is_err() {
            return Ok(None);
        }
        hasher.update(&scratch[..want]);
        pos += want as u64;
    }
    Ok(Some(*hasher.finalize().as_bytes()))
}

/// Stream-decompress and BLAKE3-hash a `CompressionMethod::Deflated` ZIP section reusing the
/// caller's `flate2::Decompress` state and scratch buffers (zero per-entry heap allocations!).
#[allow(clippy::too_many_arguments)]
fn hash_deflated_zip_section_blake3(
    file: &File,
    data_start: u64,
    compressed_size: u64,
    uncompressed_size: u64,
    decomp: &mut Decompress,
    in_buf: &mut [u8],
    out_buf: &mut [u8],
    cancel: &Arc<AtomicBool>,
) -> VfsResult<Option<[u8; 32]>> {
    if cancel.load(Ordering::Relaxed) {
        return Err(VfsError::Cancelled);
    }
    if uncompressed_size == 0 && compressed_size == 0 {
        return Ok(Some(*blake3::hash(&[]).as_bytes()));
    }

    decomp.reset(false);
    let mut hasher = blake3::Hasher::new();
    let mut in_off = 0u64;
    let mut total_out = 0u64;
    let mut in_len = 0usize;
    let mut in_pos = 0usize;

    loop {
        if cancel.load(Ordering::Relaxed) {
            return Err(VfsError::Cancelled);
        }
        if in_pos == in_len && in_off < compressed_size {
            let want = (compressed_size - in_off).min(in_buf.len() as u64) as usize;
            if read_exact_at(file, data_start + in_off, &mut in_buf[..want]).is_err() {
                return Ok(None);
            }
            in_off += want as u64;
            in_len = want;
            in_pos = 0;
        }

        let input_eof = in_pos == in_len && in_off >= compressed_size;
        let flush = if input_eof {
            FlushDecompress::Finish
        } else {
            FlushDecompress::None
        };

        let before_in = decomp.total_in();
        let before_out = decomp.total_out();
        let status = match decomp.decompress(&in_buf[in_pos..in_len], out_buf, flush) {
            Ok(s) => s,
            Err(_) => return Ok(None),
        };
        let consumed = (decomp.total_in() - before_in) as usize;
        let produced = (decomp.total_out() - before_out) as usize;
        in_pos += consumed;

        if produced > 0 {
            let remaining_allowed = uncompressed_size.saturating_sub(total_out) as usize;
            let take = produced.min(remaining_allowed);
            if take > 0 {
                hasher.update(&out_buf[..take]);
                total_out += take as u64;
            }
            if total_out >= uncompressed_size {
                break;
            }
        }

        match status {
            Status::StreamEnd => break,
            Status::Ok => {
                if consumed == 0 && produced == 0 && input_eof {
                    break;
                }
            }
            Status::BufError => {
                if input_eof && produced == 0 {
                    return Ok(None);
                }
            }
        }
    }

    if total_out != uncompressed_size {
        return Ok(None);
    }
    Ok(Some(*hasher.finalize().as_bytes()))
}

struct CachedIndexEntry<T> {
    value: Arc<T>,
    archive_mtime: Option<SystemTime>,
    archive_len: u64,
    weight_bytes: usize,
    last_used_tick: AtomicU64,
}

struct LruCacheState<T> {
    entries: HashMap<PathBuf, CachedIndexEntry<T>>,
    total_bytes: usize,
}

impl<T> Default for LruCacheState<T> {
    fn default() -> Self {
        Self {
            entries: HashMap::new(),
            total_bytes: 0,
        }
    }
}

/// Byte-weighted LRU cache with per-path single-flight deduplication and lock-free read-side hits
/// (`RwLock` + `AtomicU64` LRU ticks) shared across `TarFs`, `ZipFs`, `SevenZFs`, and `RarFs`.
///
/// Guarantees:
/// - Concurrent misses on the same archive path serialize on a per-path single-flight mutex so
///   large 800 MB TARs / compressed streams are indexed only once.
/// - Evicts only the least-recently-used entries when either `max_entries` or `max_bytes` would
///   be exceeded (eliminating the `guard.clear()` eviction cliff).
/// - Stale `Weak<Mutex<()>>` single-flight entries are automatically pruned.
pub(crate) struct ArchiveIndexCache<T> {
    state: Arc<RwLock<LruCacheState<T>>>,
    tick: Arc<AtomicU64>,
    in_flight: Arc<Mutex<HashMap<PathBuf, Weak<Mutex<()>>>>>,
    max_entries: usize,
    max_bytes: usize,
}

impl<T> Clone for ArchiveIndexCache<T> {
    fn clone(&self) -> Self {
        Self {
            state: Arc::clone(&self.state),
            tick: Arc::clone(&self.tick),
            in_flight: Arc::clone(&self.in_flight),
            max_entries: self.max_entries,
            max_bytes: self.max_bytes,
        }
    }
}

impl<T> Default for ArchiveIndexCache<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> std::fmt::Debug for ArchiveIndexCache<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ArchiveIndexCache")
            .field("max_entries", &self.max_entries)
            .field("max_bytes", &self.max_bytes)
            .finish()
    }
}

impl<T> ArchiveIndexCache<T> {
    pub(crate) fn new() -> Self {
        Self::with_limits(
            DEFAULT_ARCHIVE_CACHE_MAX_ENTRIES,
            DEFAULT_ARCHIVE_CACHE_MAX_BYTES,
        )
    }

    pub(crate) fn with_limits(max_entries: usize, max_bytes: usize) -> Self {
        Self {
            state: Arc::new(RwLock::new(LruCacheState::default())),
            tick: Arc::new(AtomicU64::new(0)),
            in_flight: Arc::new(Mutex::new(HashMap::new())),
            max_entries: max_entries.max(1),
            max_bytes: max_bytes.max(1),
        }
    }

    #[inline]
    fn next_tick(&self) -> u64 {
        self.tick.fetch_add(1, Ordering::Relaxed).wrapping_add(1)
    }

    fn flight_lock_for(&self, path: &Path) -> Arc<Mutex<()>> {
        let mut map = self
            .in_flight
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if map.len() > 32 {
            map.retain(|_, w| w.strong_count() > 0);
        }
        if let Some(weak) = map.get(path)
            && let Some(lock) = weak.upgrade()
        {
            return lock;
        }
        let lock = Arc::new(Mutex::new(()));
        map.insert(path.to_path_buf(), Arc::downgrade(&lock));
        lock
    }

    pub(crate) fn get_or_load<F>(
        &self,
        path: &Path,
        archive_mtime: Option<SystemTime>,
        archive_len: u64,
        build: F,
    ) -> VfsResult<Arc<T>>
    where
        F: FnOnce() -> VfsResult<(T, usize)>,
    {
        // Fast path: shared read-lock cache hit without blocking concurrent readers.
        {
            let state = self
                .state
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(entry) = state.entries.get(path)
                && entry.archive_mtime == archive_mtime
                && entry.archive_len == archive_len
            {
                entry
                    .last_used_tick
                    .store(self.next_tick(), Ordering::Relaxed);
                return Ok(Arc::clone(&entry.value));
            }
        }

        // Single-flight dedup: only one thread indexes `path` at a time.
        let flight = self.flight_lock_for(path);
        let _flight_guard = flight
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        // Double-check cache after acquiring single-flight lock.
        {
            let state = self
                .state
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(entry) = state.entries.get(path)
                && entry.archive_mtime == archive_mtime
                && entry.archive_len == archive_len
            {
                entry
                    .last_used_tick
                    .store(self.next_tick(), Ordering::Relaxed);
                return Ok(Arc::clone(&entry.value));
            }
        }

        let (built, raw_weight) = build()?;
        let weight_bytes = raw_weight.max(1);
        let arc = Arc::new(built);

        let mut state = self
            .state
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        if let Some(old) = state.entries.remove(path) {
            state.total_bytes = state.total_bytes.saturating_sub(old.weight_bytes);
        }

        // Evict least-recently-used entries until both entry count and byte budget fit.
        while !state.entries.is_empty()
            && (state.entries.len() >= self.max_entries
                || state.total_bytes.saturating_add(weight_bytes) > self.max_bytes)
        {
            let victim_key = state
                .entries
                .iter()
                .min_by_key(|(_, e)| e.last_used_tick.load(Ordering::Relaxed))
                .map(|(k, _)| k.clone());
            if let Some(key) = victim_key {
                if let Some(removed) = state.entries.remove(&key) {
                    state.total_bytes = state.total_bytes.saturating_sub(removed.weight_bytes);
                }
            } else {
                break;
            }
        }

        let tick = self.next_tick();
        state.total_bytes = state.total_bytes.saturating_add(weight_bytes);
        state.entries.insert(
            path.to_path_buf(),
            CachedIndexEntry {
                value: Arc::clone(&arc),
                archive_mtime,
                archive_len,
                weight_bytes,
                last_used_tick: AtomicU64::new(tick),
            },
        );
        Ok(arc)
    }

    pub(crate) fn invalidate(&self, path: &Path) {
        let mut state = self
            .state
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(old) = state.entries.remove(path) {
            state.total_bytes = state.total_bytes.saturating_sub(old.weight_bytes);
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.state
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .entries
            .len()
    }

    pub(crate) fn total_bytes(&self) -> usize {
        self.state
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .total_bytes
    }

    pub(crate) fn contains(&self, path: &Path) -> bool {
        self.state
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .entries
            .contains_key(path)
    }
}

#[derive(Debug, Clone)]
struct TreeNode {
    name: String,
    is_dir: bool,
    size: u64,
    modified: Option<DateTime<Utc>>,
    permissions: Option<u32>,
    id: Option<usize>,
    children: Vec<usize>,
}

/// Precomputed O(1) virtual directory tree index shared across archive providers.
///
/// Uses integer-indexed tree nodes (`node 0` = root `""`) and moves full paths directly into
/// `path_to_node` while each node keeps only its short basename (`name`), avoiding path clones
/// and quadratic directory scans on 20k+ entry Docker/OCI images and 75 MB JARs.
#[derive(Debug, Clone, Default)]
pub(crate) struct VirtualTreeIndex {
    nodes: Vec<TreeNode>,
    path_to_node: FastPathMap<usize>,
}

impl VirtualTreeIndex {
    pub(crate) fn from_entries(items: Vec<(ArchiveEntryInfo, usize)>) -> Self {
        let cap = items.len();
        let mut nodes: Vec<TreeNode> = Vec::with_capacity(cap + cap / 8 + 1);
        let mut path_to_node: FastPathMap<usize> =
            FastPathMap::with_capacity_and_hasher(cap + cap / 8 + 1, Default::default());

        // Node 0 is always the virtual archive root "".
        nodes.push(TreeNode {
            name: String::new(),
            is_dir: true,
            size: 0,
            modified: None,
            permissions: None,
            id: None,
            children: Vec::new(),
        });
        path_to_node.insert(String::new(), 0);

        for (info, id) in items {
            if info.path.is_empty() {
                continue;
            }
            if let Some(&existing_idx) = path_to_node.get(info.path.as_str()) {
                let node = &mut nodes[existing_idx];
                if info.is_dir || node.children.is_empty() {
                    node.is_dir = info.is_dir;
                    node.size = info.size;
                    node.modified = info.modified;
                    node.permissions = info.permissions;
                    node.id = Some(id);
                }
                continue;
            }

            let modified = info.modified;
            let full_path = info.path;
            let (first_parent_len, name) = match full_path.rsplit_once('/') {
                Some((p, n)) => (p.len(), n.to_string()),
                None => (0, full_path.clone()),
            };

            let node_idx = nodes.len();
            nodes.push(TreeNode {
                name,
                is_dir: info.is_dir,
                size: info.size,
                modified,
                permissions: info.permissions,
                id: Some(id),
                children: Vec::new(),
            });

            if first_parent_len == 0 {
                nodes[0].children.push(node_idx);
                path_to_node.insert(full_path, node_idx);
                continue;
            }

            // Fast common case: direct parent directory already exists!
            if let Some(&parent_idx) = path_to_node.get(&full_path[..first_parent_len]) {
                nodes[parent_idx].children.push(node_idx);
                path_to_node.insert(full_path, node_idx);
                continue;
            }

            // Rare cold path: create missing intermediate ancestor directories up to an existing
            // ancestor (or root node 0).
            let mut child_idx = node_idx;
            let mut parent_end = first_parent_len;
            loop {
                let parent_slice = &full_path[..parent_end];
                if let Some(&parent_idx) = path_to_node.get(parent_slice) {
                    nodes[parent_idx].children.push(child_idx);
                    break;
                }
                let (next_parent_len, dir_name) = match parent_slice.rsplit_once('/') {
                    Some((p, n)) => (p.len(), n.to_string()),
                    None => (0, parent_slice.to_string()),
                };
                let parent_idx = nodes.len();
                nodes.push(TreeNode {
                    name: dir_name,
                    is_dir: true,
                    size: 0,
                    modified,
                    permissions: None,
                    id: None,
                    children: vec![child_idx],
                });
                path_to_node.insert(parent_slice.to_string(), parent_idx);
                if next_parent_len == 0 {
                    nodes[0].children.push(parent_idx);
                    break;
                }
                child_idx = parent_idx;
                parent_end = next_parent_len;
            }

            path_to_node.insert(full_path, node_idx);
        }

        // Sort each directory's child indices once (directories first, then case-insensitive name).
        let node_count = nodes.len();
        for idx in 0..node_count {
            if nodes[idx].children.len() <= 1 {
                continue;
            }
            let mut children = std::mem::take(&mut nodes[idx].children);
            children.sort_by(|&a_idx, &b_idx| {
                let a = &nodes[a_idx];
                let b = &nodes[b_idx];
                b.is_dir
                    .cmp(&a.is_dir)
                    .then_with(|| cmp_name_case_insensitive(&a.name, &b.name))
            });
            nodes[idx].children = children;
        }

        Self {
            nodes,
            path_to_node,
        }
    }

    pub(crate) fn is_dir(&self, normalized_path: &str) -> Option<bool> {
        self.path_to_node
            .get(normalized_path)
            .map(|&idx| self.nodes[idx].is_dir)
    }

    pub(crate) fn entry_size(&self, normalized_path: &str) -> Option<u64> {
        self.path_to_node
            .get(normalized_path)
            .map(|&idx| self.nodes[idx].size)
    }

    pub(crate) fn entry_id(&self, normalized_path: &str) -> Option<usize> {
        self.path_to_node
            .get(normalized_path)
            .and_then(|&idx| self.nodes[idx].id)
    }

    pub(crate) fn list_dir(
        &self,
        target_dir: &str,
        make_uri: impl Fn(&str) -> VfsUri,
        readonly: bool,
    ) -> VfsResult<Vec<VfsDirEntry>> {
        let target = normalize_archive_path(target_dir)?;

        let dir_idx = if target.is_empty() {
            if self.nodes.is_empty() {
                return Ok(Vec::new());
            }
            0
        } else {
            match self.path_to_node.get(target.as_str()) {
                None => return Err(VfsError::NotFound(target)),
                Some(&idx) if !self.nodes[idx].is_dir => return Err(VfsError::NotADirectory(target)),
                Some(&idx) => idx,
            }
        };

        let child_indices = &self.nodes[dir_idx].children;
        let mut result = Vec::with_capacity(child_indices.len());
        for &child_idx in child_indices {
            let entry = &self.nodes[child_idx];
            let child_path = if target.is_empty() {
                entry.name.clone()
            } else {
                let mut s = String::with_capacity(target.len() + 1 + entry.name.len());
                s.push_str(&target);
                s.push('/');
                s.push_str(&entry.name);
                s
            };
            let metadata = VfsMetadata {
                kind: if entry.is_dir {
                    VfsEntryKind::Directory
                } else {
                    VfsEntryKind::File
                },
                size: if entry.is_dir { 0 } else { entry.size },
                modified: entry.modified,
                created: None,
                readonly,
                permissions: entry.permissions,
                is_hidden: entry.name.starts_with('.'),
                symlink_target: None,
            };
            result.push(VfsDirEntry {
                name: entry.name.clone(),
                uri: make_uri(&child_path),
                metadata,
            });
        }
        Ok(result)
    }

    pub(crate) fn stat(
        &self,
        target_path: &str,
        archive_mtime: Option<DateTime<Utc>>,
        readonly: bool,
    ) -> VfsResult<VfsMetadata> {
        let target = normalize_archive_path(target_path)?;
        if target.is_empty() {
            let mut meta = VfsMetadata::dir(archive_mtime);
            meta.readonly = readonly;
            return Ok(meta);
        }

        let Some(&idx) = self.path_to_node.get(target.as_str()) else {
            return Err(VfsError::NotFound(target));
        };
        let entry = &self.nodes[idx];
        Ok(VfsMetadata {
            kind: if entry.is_dir {
                VfsEntryKind::Directory
            } else {
                VfsEntryKind::File
            },
            size: if entry.is_dir { 0 } else { entry.size },
            modified: entry.modified.or(archive_mtime),
            created: None,
            readonly,
            permissions: entry.permissions,
            is_hidden: entry.name.starts_with('.'),
            symlink_target: None,
        })
    }

    /// Flat recursive walk over all descendants of `target_dir` in DFS pre-order.
    ///
    /// Relative paths returned in the tuple are relative to `target_dir`, while URIs passed to
    /// `make_uri` receive the full normalized archive inner path.
    pub(crate) fn walk_flat(
        &self,
        target_dir: &str,
        make_uri: impl Fn(&str) -> VfsUri,
        readonly: bool,
    ) -> VfsResult<Vec<(String, VfsDirEntry)>> {
        let target = normalize_archive_path(target_dir)?;

        let start_idx = if target.is_empty() {
            if self.nodes.is_empty() {
                return Ok(Vec::new());
            }
            0
        } else {
            match self.path_to_node.get(target.as_str()) {
                None => return Err(VfsError::NotFound(target)),
                Some(&idx) if !self.nodes[idx].is_dir => return Err(VfsError::NotADirectory(target)),
                Some(&idx) => idx,
            }
        };

        let cap = if start_idx == 0 {
            self.nodes.len().saturating_sub(1)
        } else {
            self.nodes[start_idx].children.len()
        };
        let mut out = Vec::with_capacity(cap);
        self.push_subtree_preorder(start_idx, "", &target, &make_uri, readonly, &mut out);
        Ok(out)
    }

    fn push_subtree_preorder(
        &self,
        dir_idx: usize,
        rel_prefix: &str,
        root_prefix: &str,
        make_uri: &impl Fn(&str) -> VfsUri,
        readonly: bool,
        out: &mut Vec<(String, VfsDirEntry)>,
    ) {
        for &child_idx in &self.nodes[dir_idx].children {
            let entry = &self.nodes[child_idx];
            let child_rel = if rel_prefix.is_empty() {
                entry.name.clone()
            } else {
                let mut s = String::with_capacity(rel_prefix.len() + 1 + entry.name.len());
                s.push_str(rel_prefix);
                s.push('/');
                s.push_str(&entry.name);
                s
            };
            let uri = if root_prefix.is_empty() {
                make_uri(&child_rel)
            } else {
                let mut full = String::with_capacity(root_prefix.len() + 1 + child_rel.len());
                full.push_str(root_prefix);
                full.push('/');
                full.push_str(&child_rel);
                make_uri(&full)
            };
            let metadata = VfsMetadata {
                kind: if entry.is_dir {
                    VfsEntryKind::Directory
                } else {
                    VfsEntryKind::File
                },
                size: if entry.is_dir { 0 } else { entry.size },
                modified: entry.modified,
                created: None,
                readonly,
                permissions: entry.permissions,
                is_hidden: entry.name.starts_with('.'),
                symlink_target: None,
            };
            let is_dir = entry.is_dir;
            let next_prefix = if is_dir { Some(child_rel.clone()) } else { None };
            out.push((
                child_rel,
                VfsDirEntry {
                    name: entry.name.clone(),
                    uri,
                    metadata,
                },
            ));
            if let Some(sub_rel) = next_prefix {
                self.push_subtree_preorder(
                    child_idx,
                    &sub_rel,
                    root_prefix,
                    make_uri,
                    readonly,
                    out,
                );
            }
        }
    }

    /// Estimate the heap memory footprint (in bytes) of this indexed virtual tree.
    pub(crate) fn estimated_bytes(&self) -> usize {
        let nodes_vec = self.nodes.capacity() * std::mem::size_of::<TreeNode>();
        let nodes_inner: usize = self
            .nodes
            .iter()
            .map(|n| n.name.capacity() + n.children.capacity() * std::mem::size_of::<usize>())
            .sum();
        let map_table = self.path_to_node.capacity()
            * (std::mem::size_of::<String>() + std::mem::size_of::<usize>() + 8);
        let map_keys: usize = self.path_to_node.keys().map(|k| k.capacity()).sum();
        nodes_vec + nodes_inner + map_table + map_keys + 64
    }
}

/// Zero-allocation case-insensitive comparison for ASCII filenames, with full Unicode fallback.
pub(crate) fn cmp_name_case_insensitive(a: &str, b: &str) -> std::cmp::Ordering {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if a.is_ascii() && b.is_ascii() {
        let len = ab.len().min(bb.len());
        let mut i = 0;
        while i < len {
            let ca = ab[i].to_ascii_lowercase();
            let cb = bb[i].to_ascii_lowercase();
            if ca != cb {
                return ca.cmp(&cb);
            }
            i += 1;
        }
        return ab.len().cmp(&bb.len()).then_with(|| ab.cmp(bb));
    }
    a.to_lowercase()
        .cmp(&b.to_lowercase())
        .then_with(|| a.cmp(b))
}

/// Normalize an archive member path (`\` -> `/`, strip `./`, leading/trailing `/`).
/// Rejects parent-traversal (`..`) segments for archive safety.
pub(crate) fn normalize_archive_path(raw: &str) -> VfsResult<String> {
    // Fast single-pass path for already-normalized POSIX archive paths.
    let mut trimmed = raw;
    loop {
        if let Some(rest) = trimmed.strip_prefix("./") {
            trimmed = rest;
        } else if let Some(rest) = trimmed.strip_prefix('/') {
            trimmed = rest;
        } else {
            break;
        }
    }
    trimmed = trimmed.trim_end_matches('/');
    if trimmed.is_empty() || trimmed == "." {
        return Ok(String::new());
    }
    if trimmed == ".." {
        return Err(VfsError::Archive(format!(
            "unsafe parent traversal in archive path '{raw}'"
        )));
    }
    let bytes = trimmed.as_bytes();
    let mut needs_slow = false;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' {
            needs_slow = true;
            break;
        }
        if b == b'/' && i + 1 < bytes.len() && (bytes[i + 1] == b'/' || bytes[i + 1] == b'.') {
            needs_slow = true;
            break;
        }
        i += 1;
    }
    if !needs_slow {
        return Ok(trimmed.to_string());
    }

    let replaced = raw.replace('\\', "/");
    let mut parts = Vec::new();
    for segment in replaced.split('/') {
        match segment {
            "" | "." => continue,
            ".." => {
                return Err(VfsError::Archive(format!(
                    "unsafe parent traversal in archive path '{raw}'"
                )));
            }
            seg => parts.push(seg),
        }
    }
    Ok(parts.join("/"))
}

/// Decode raw archive filename bytes using UTF-8 first, falling back to GB18030 (superset of
/// GBK/GB2312) so Windows Chinese ZIP/RAR/TAR archives display crisp UTF-8 instead of CP437
/// mojibake.
pub fn decode_zip_entry_name(raw: &[u8]) -> String {
    match std::str::from_utf8(raw) {
        Ok(s) => s.to_string(),
        Err(_) => encoding_rs::GB18030.decode(raw).0.into_owned(),
    }
}

/// Validate whether a 512-byte buffer is a genuine POSIX/GNU/V7 TAR header block.
fn is_valid_tar_header(block: &[u8]) -> bool {
    if block.len() < 512 {
        return false;
    }
    let header = &block[..512];
    if header.iter().all(|&b| b == 0) {
        return false;
    }

    // Parse octal checksum stored at bytes 148..156.
    let cksum_field = &header[148..156];
    let mut start = 0usize;
    while start < cksum_field.len() && matches!(cksum_field[start], b' ' | 0 | b'\t') {
        start += 1;
    }
    let mut expected: u32 = 0;
    let mut digits = 0usize;
    let mut idx = start;
    while idx < cksum_field.len() {
        let b = cksum_field[idx];
        if (b'0'..=b'7').contains(&b) {
            expected = match expected.checked_mul(8).and_then(|v| v.checked_add((b - b'0') as u32)) {
                Some(v) => v,
                None => return false,
            };
            digits += 1;
            idx += 1;
        } else if matches!(b, 0 | b' ') {
            break;
        } else {
            return false;
        }
    }
    if digits == 0 {
        return false;
    }

    let mut unsigned_sum: u32 = 0;
    let mut signed_sum: i32 = 0;
    for (i, &b) in header.iter().enumerate() {
        let effective = if (148..156).contains(&i) { b' ' } else { b };
        unsigned_sum += effective as u32;
        signed_sum += (effective as i8) as i32;
    }

    let checksum_ok = expected == unsigned_sum
        || (signed_sum >= 0 && expected == signed_sum as u32);
    if !checksum_ok {
        return false;
    }

    // POSIX ustar / GNU tar magic at offset 257..262.
    if &header[257..262] == b"ustar" {
        return true;
    }

    // Legacy V7 TAR fallback: require non-empty name and a recognized typeflag.
    header[0] != 0
        && matches!(
            header[156],
            0 | b'0'..=b'7' | b'g' | b'x' | b'L' | b'K' | b'S' | b'D' | b'M' | b'N' | b'V'
        )
}

fn read_up_to<R: Read>(reader: &mut R, limit: usize) -> io::Result<Vec<u8>> {
    let mut out = Vec::with_capacity(limit.min(8192));
    let mut chunk = [0u8; 512];
    while out.len() < limit {
        let want = (limit - out.len()).min(chunk.len());
        match reader.read(&mut chunk[..want]) {
            Ok(0) => break,
            Ok(n) => out.extend_from_slice(&chunk[..n]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(out)
}

/// Detect a local archive file's virtual URI by inspecting its first 512 magic bytes.
///
/// Recognizes ZIP (`PK\x03\x04` / `PK\x05\x06`), 7-Zip (`7z\xBC\xAF\x27\x1C`), RAR (`Rar!\x1A\x07`),
/// Gzip (`\x1F\x8B`), BZip2 (`BZh`), XZ (`\xFD7zXZ\x00`), Zstandard (`\x28\xB5\x2F\xFD`), and
/// uncompressed TAR (`ustar` at offset 257 or valid POSIX/GNU/V7 tar checksum) — enabling even
/// extensionless Docker/OCI `blobs/sha256/<hex>` files to be browsed transparently.
pub fn detect_archive_uri_by_magic(path: &Path) -> Option<VfsUri> {
    if !path.is_file() {
        return None;
    }
    let mut file = File::open(path).ok()?;
    let buf = read_up_to(&mut file, 512).ok()?;
    if buf.len() >= 4
        && (buf[..4] == [0x50, 0x4B, 0x03, 0x04]
            || buf[..4] == [0x50, 0x4B, 0x05, 0x06]
            || buf[..4] == [0x50, 0x4B, 0x07, 0x08])
    {
        return Some(VfsUri::zip(path, ""));
    }
    if buf.len() >= 6 && buf[..6] == [0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C] {
        return Some(VfsUri::seven_z(path, ""));
    }
    if buf.len() >= 7
        && buf[..6] == [0x52, 0x61, 0x72, 0x21, 0x1A, 0x07]
        && (buf[6] == 0x00 || buf[6] == 0x01)
    {
        return Some(VfsUri::rar(path, ""));
    }
    if buf.len() >= 2 && buf[..2] == [0x1F, 0x8B] {
        return Some(VfsUri::tar(path, ""));
    }
    if buf.len() >= 3 && buf[..3] == [0x42, 0x5A, 0x68] {
        return Some(VfsUri::tar(path, ""));
    }
    if buf.len() >= 6 && buf[..6] == [0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00] {
        return Some(VfsUri::tar(path, ""));
    }
    if buf.len() >= 4 && buf[..4] == [0x28, 0xB5, 0x2F, 0xFD] {
        return Some(VfsUri::tar(path, ""));
    }
    if buf.len() >= 512 && is_valid_tar_header(&buf) {
        return Some(VfsUri::tar(path, ""));
    }
    None
}

/// Promote a local archive file URI into its virtual archive root URI.
///
/// Tries extension-based promotion via [`VfsUri::promote_local_archive`] first; if the URI is
/// still a local regular file (`VfsUri::File { path }` where `path.is_file()`), falls back to
/// magic-byte detection via [`detect_archive_uri_by_magic`].
pub fn promote_archive_uri(uri: &VfsUri) -> VfsUri {
    let promoted = uri.promote_local_archive();
    if let VfsUri::File { path } = &promoted
        && path.is_file()
        && let Some(detected) = detect_archive_uri_by_magic(path)
    {
        return detected;
    }
    promoted
}

/// Detect Gzip, BZip2, XZ, or Zstandard magic bytes in an in-memory buffer and decompress it
/// with a defensive 64 MiB ceiling.
///
/// Returns `None` if `bytes` does not begin with a recognized single-stream compression header,
/// fails to decompress, or exceeds the 64 MiB safety limit.
pub fn decompress_single_stream(bytes: &[u8]) -> Option<Vec<u8>> {
    let compression = detect_compression_from_magic(bytes)?;
    let reader: Box<dyn Read> = match compression {
        TarCompression::Gzip => Box::new(GzDecoder::new(Cursor::new(bytes))),
        TarCompression::Bzip2 => Box::new(Bz2DecoderReader::new(Cursor::new(bytes))),
        TarCompression::Xz => Box::new(XzReader::new(Cursor::new(bytes), true)),
        TarCompression::Zstd => {
            Box::new(ZstdStreamingDecoder::new(Cursor::new(bytes)).ok()?)
        }
        TarCompression::None => return None,
    };

    let mut out = Vec::new();
    let cap = (MAX_SINGLE_DECOMPRESS_BYTES as u64) + 1;
    reader.take(cap).read_to_end(&mut out).ok()?;
    if out.len() > MAX_SINGLE_DECOMPRESS_BYTES {
        return None;
    }
    Some(out)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TarCompression {
    None,
    Gzip,
    Bzip2,
    Xz,
    Zstd,
}

fn detect_compression_from_magic(buf: &[u8]) -> Option<TarCompression> {
    if buf.len() >= 2 && buf[..2] == [0x1F, 0x8B] {
        return Some(TarCompression::Gzip);
    }
    if buf.len() >= 3 && buf[..3] == [0x42, 0x5A, 0x68] {
        return Some(TarCompression::Bzip2);
    }
    if buf.len() >= 6 && buf[..6] == [0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00] {
        return Some(TarCompression::Xz);
    }
    if buf.len() >= 4 && buf[..4] == [0x28, 0xB5, 0x2F, 0xFD] {
        return Some(TarCompression::Zstd);
    }
    None
}

fn detect_tar_compression(archive_path: &Path) -> VfsResult<TarCompression> {
    let mut file = File::open(archive_path)
        .map_err(|e| VfsError::from_io(archive_path.display().to_string(), e))?;
    let probe = read_up_to(&mut file, 512)
        .map_err(|e| VfsError::from_io(archive_path.display().to_string(), e))?;

    if let Some(magic_kind) = detect_compression_from_magic(&probe) {
        return Ok(magic_kind);
    }
    if probe.len() >= 512 && is_valid_tar_header(&probe) {
        return Ok(TarCompression::None);
    }

    // Extension fallback (e.g., empty files or unrecognized header prefix).
    let lower = archive_path
        .file_name()
        .map(|s| s.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    if lower.ends_with(".tar.gz") || lower.ends_with(".tgz") || lower.ends_with(".gz") {
        Ok(TarCompression::Gzip)
    } else if lower.ends_with(".tar.bz2")
        || lower.ends_with(".tbz2")
        || lower.ends_with(".tbz")
        || lower.ends_with(".bz2")
    {
        Ok(TarCompression::Bzip2)
    } else if lower.ends_with(".tar.xz") || lower.ends_with(".txz") || lower.ends_with(".xz") {
        Ok(TarCompression::Xz)
    } else if lower.ends_with(".tar.zst") || lower.ends_with(".tzst") || lower.ends_with(".zst") {
        Ok(TarCompression::Zstd)
    } else {
        Ok(TarCompression::None)
    }
}

#[derive(Debug)]
struct ZipEntryLocator {
    header_start: u64,
    /// Lazily resolved offset of compressed payload (`UNRESOLVED_DATA_START` until first read).
    data_start: AtomicU64,
    compressed_size: u64,
    uncompressed_size: u64,
    compression: CompressionMethod,
    encrypted: bool,
    zip_index: usize,
}

impl ZipEntryLocator {
    fn resolve_data_start(&self, file: &File, archive_len: u64) -> VfsResult<u64> {
        let cached = self.data_start.load(Ordering::Acquire);
        if cached != UNRESOLVED_DATA_START {
            return Ok(cached);
        }
        // ZIP Local File Header (30 bytes):
        //   [0..4]   signature = 0x04034b50 ("PK\x03\x04")
        //   [26..28] file name length (u16 LE)
        //   [28..30] extra field length (u16 LE)
        let mut hdr = [0u8; 30];
        read_exact_at(file, self.header_start, &mut hdr)
            .map_err(|e| VfsError::Archive(format!("failed reading ZIP local header: {e}")))?;
        if u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) != 0x0403_4b50 {
            return Err(VfsError::Archive(
                "invalid ZIP local file header signature".into(),
            ));
        }
        let name_len = u16::from_le_bytes([hdr[26], hdr[27]]) as u64;
        let extra_len = u16::from_le_bytes([hdr[28], hdr[29]]) as u64;
        let data_start = self
            .header_start
            .checked_add(30)
            .and_then(|v| v.checked_add(name_len))
            .and_then(|v| v.checked_add(extra_len))
            .ok_or_else(|| VfsError::Archive("ZIP local header offset overflow".into()))?;
        let data_end = data_start
            .checked_add(self.compressed_size)
            .ok_or_else(|| VfsError::Archive("ZIP entry compressed data range overflow".into()))?;
        if data_end > archive_len {
            return Err(VfsError::Archive(
                "ZIP entry compressed data extends beyond end of archive".into(),
            ));
        }
        self.data_start.store(data_start, Ordering::Release);
        Ok(data_start)
    }
}

#[derive(Debug)]
struct CachedZipIndex {
    archive_mtime: Option<SystemTime>,
    archive_len: u64,
    file: Arc<File>,
    tree: VirtualTreeIndex,
    locators: Vec<ZipEntryLocator>,
}

/// Transparent ZIP virtual filesystem supporting nested browsing, UTF-8/GB18030 filename decoding,
/// cached central-directory indexing with O(1) direct-seek streaming reads (`Stored` & `Deflated`),
/// byte-weighted LRU caching, and safe atomic single-repack batch write-back.
pub struct ZipFs {
    archive_locks: Mutex<HashMap<PathBuf, Weak<Mutex<()>>>>,
    cache: ArchiveIndexCache<CachedZipIndex>,
}

impl Default for ZipFs {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for ZipFs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ZipFs").finish()
    }
}

/// Single mutation operation executed atomically by [`ZipFs::apply_batch`].
#[derive(Debug, Clone)]
pub enum ZipMutation {
    UpsertFile {
        path: String,
        data: Vec<u8>,
        mtime: DateTime<Utc>,
    },
    EnsureDir {
        path: String,
        mtime: DateTime<Utc>,
    },
    Delete {
        path: String,
    },
    Rename {
        from: String,
        to: String,
    },
    SetMtime {
        path: String,
        mtime: DateTime<Utc>,
    },
}

enum BatchEntryState {
    Existing {
        zip_idx: usize,
        is_dir: bool,
        original_norm: String,
        override_mtime: Option<DateTime<Utc>>,
    },
    NewFile {
        data: Vec<u8>,
        mtime: DateTime<Utc>,
    },
    NewDir {
        mtime: DateTime<Utc>,
    },
}

impl BatchEntryState {
    fn is_dir(&self) -> bool {
        match self {
            Self::Existing { is_dir, .. } => *is_dir,
            Self::NewFile { .. } => false,
            Self::NewDir { .. } => true,
        }
    }
}

impl ZipFs {
    pub fn new() -> Self {
        Self {
            archive_locks: Mutex::new(HashMap::new()),
            cache: ArchiveIndexCache::new(),
        }
    }

    /// Construct a `ZipFs` with explicit LRU cache limits (entry count and estimated memory bytes).
    pub fn with_cache_limits(max_entries: usize, max_bytes: usize) -> Self {
        Self {
            archive_locks: Mutex::new(HashMap::new()),
            cache: ArchiveIndexCache::with_limits(max_entries, max_bytes),
        }
    }

    /// Number of ZIP archive TOCs currently retained in this provider's LRU cache.
    pub fn cached_archive_count(&self) -> usize {
        self.cache.len()
    }

    /// Estimated memory footprint (in bytes) of cached ZIP TOCs.
    pub fn cached_bytes(&self) -> usize {
        self.cache.total_bytes()
    }

    /// Return `true` if `archive_path` currently has a cached TOC.
    pub fn is_cached(&self, archive_path: &Path) -> bool {
        self.cache.contains(archive_path)
    }

    fn extract(uri: &VfsUri) -> VfsResult<(&Path, &str)> {
        match uri {
            VfsUri::Zip { archive, inner } => Ok((archive.as_path(), inner.as_str())),
            other => Err(VfsError::InvalidUri(format!(
                "ZipFs only handles zip:// URIs, got {other}"
            ))),
        }
    }

    fn lock_for(&self, archive: &Path) -> Arc<Mutex<()>> {
        let mut map = self
            .archive_locks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if map.len() > 32 {
            map.retain(|_, w| w.strong_count() > 0);
        }
        if let Some(weak) = map.get(archive)
            && let Some(lock) = weak.upgrade()
        {
            return lock;
        }
        let lock = Arc::new(Mutex::new(()));
        map.insert(archive.to_path_buf(), Arc::downgrade(&lock));
        lock
    }

    fn invalidate_cache(&self, archive_path: &Path) {
        self.cache.invalidate(archive_path);
    }

    fn load_index(&self, archive_path: &Path) -> VfsResult<Arc<CachedZipIndex>> {
        let meta = fs::metadata(archive_path)
            .map_err(|e| VfsError::from_io(archive_path.display().to_string(), e))?;
        let mtime = meta.modified().ok();
        let len = meta.len();

        self.cache.get_or_load(archive_path, mtime, len, || {
            let file = File::open(archive_path)
                .map_err(|e| VfsError::from_io(archive_path.display().to_string(), e))?;
            let file_arc = Arc::new(file);
            let zip = ZipArchive::new(BufReader::new(SectionReader::new(
                Arc::clone(&file_arc),
                0,
                len,
            )))
            .map_err(|e| VfsError::Archive(format!("{}: {e}", archive_path.display())))?;

            let mut entries = Vec::with_capacity(zip.len());
            let mut locators = Vec::with_capacity(zip.len());
            for idx in 0..zip.len() {
                let entry = zip
                    .by_index_data(idx)
                    .map_err(|e| VfsError::Archive(format!("{}: {e}", archive_path.display())))?;
                let decoded_name = decode_zip_entry_name(entry.name_raw());
                let is_dir =
                    entry.is_dir() || decoded_name.ends_with('/') || decoded_name.ends_with('\\');
                let normalized = normalize_archive_path(&decoded_name)?;
                if normalized.is_empty() {
                    continue;
                }
                let loc_id = locators.len();
                locators.push(ZipEntryLocator {
                    header_start: entry.header_start(),
                    data_start: AtomicU64::new(UNRESOLVED_DATA_START),
                    compressed_size: entry.compressed_size(),
                    uncompressed_size: entry.size(),
                    compression: entry.compression(),
                    encrypted: entry.encrypted(),
                    zip_index: idx,
                });
                entries.push((
                    ArchiveEntryInfo {
                        path: normalized,
                        is_dir,
                        size: entry.size(),
                        modified: entry.last_modified().and_then(zip_datetime_to_utc),
                        permissions: entry.unix_mode(),
                    },
                    loc_id,
                ));
            }

            let tree = VirtualTreeIndex::from_entries(entries);
            let weight = tree.estimated_bytes()
                + locators.capacity() * std::mem::size_of::<ZipEntryLocator>()
                + 256;
            Ok((
                CachedZipIndex {
                    archive_mtime: mtime,
                    archive_len: len,
                    file: file_arc,
                    tree,
                    locators,
                },
                weight,
            ))
        })
    }

    fn read_via_zip_archive_fallback(
        index: &CachedZipIndex,
        archive: &Path,
        zip_idx: usize,
        uri_str: &str,
    ) -> VfsResult<Vec<u8>> {
        let mut zip = ZipArchive::new(BufReader::new(SectionReader::new(
            Arc::clone(&index.file),
            0,
            index.archive_len,
        )))
        .map_err(|e| VfsError::Archive(format!("{}: {e}", archive.display())))?;
        let mut entry = zip
            .by_index(zip_idx)
            .map_err(|e| VfsError::Archive(format!("{}: {e}", archive.display())))?;
        let mut buf = Vec::with_capacity(entry.size().min(16 * 1024 * 1024) as usize);
        entry
            .read_to_end(&mut buf)
            .map_err(|e| VfsError::from_io(uri_str.to_string(), e))?;
        Ok(buf)
    }

    /// Apply a sequence of [`ZipMutation`] operations to `archive_path` in a **single** atomic
    /// repack pass, preserving untouched entries via zero-recompression `raw_copy_file` and
    /// validating the repacked archive before replacing the target file.
    pub fn apply_batch(&self, archive_path: &Path, mutations: Vec<ZipMutation>) -> VfsResult<()> {
        if mutations.is_empty() {
            return Ok(());
        }

        let lock = self.lock_for(archive_path);
        let _guard = lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        if let Some(parent) = archive_path.parent()
            && !parent.as_os_str().is_empty()
            && !parent.exists()
        {
            fs::create_dir_all(parent)
                .map_err(|e| VfsError::from_io(parent.display().to_string(), e))?;
        }

        let seq = REPACK_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let temp_path = sibling_temp_path(archive_path, &format!("lc_tmp_{pid}_{seq}.zip"));

        let res = (|| -> VfsResult<()> {
            let mut entries: BTreeMap<String, BatchEntryState> = BTreeMap::new();
            let archive_exists = archive_path.exists();

            let mut reader_opt = if archive_exists {
                let src_file = File::open(archive_path)
                    .map_err(|e| VfsError::from_io(archive_path.display().to_string(), e))?;
                let reader = ZipArchive::new(BufReader::new(src_file))
                    .map_err(|e| VfsError::Archive(format!("{}: {e}", archive_path.display())))?;
                for idx in 0..reader.len() {
                    let entry = reader
                        .by_index_data(idx)
                        .map_err(|e| VfsError::Archive(format!("{}: {e}", archive_path.display())))?;
                    let decoded_name = decode_zip_entry_name(entry.name_raw());
                    let is_dir = entry.is_dir()
                        || decoded_name.ends_with('/')
                        || decoded_name.ends_with('\\');
                    let norm = normalize_archive_path(&decoded_name)?;
                    if norm.is_empty() {
                        continue;
                    }
                    entries.insert(
                        norm.clone(),
                        BatchEntryState::Existing {
                            zip_idx: idx,
                            is_dir,
                            original_norm: norm,
                            override_mtime: None,
                        },
                    );
                }
                Some(reader)
            } else {
                None
            };

            // Replay all mutations in exact order against the lightweight metadata table.
            for mutation in mutations {
                match mutation {
                    ZipMutation::UpsertFile { path, data, mtime } => {
                        let norm = normalize_archive_path(&path)?;
                        if norm.is_empty() {
                            return Err(VfsError::NotAFile(format!(
                                "{}!/{path}",
                                archive_path.display()
                            )));
                        }
                        entries.insert(norm, BatchEntryState::NewFile { data, mtime });
                    }
                    ZipMutation::EnsureDir { path, mtime } => {
                        let norm = normalize_archive_path(&path)?;
                        if norm.is_empty() {
                            continue;
                        }
                        if let Some(existing) = entries.get(&norm) {
                            if !existing.is_dir() {
                                return Err(VfsError::AlreadyExists(norm));
                            }
                        } else {
                            entries.insert(norm, BatchEntryState::NewDir { mtime });
                        }
                    }
                    ZipMutation::Delete { path } => {
                        let norm = normalize_archive_path(&path)?;
                        if norm.is_empty() {
                            return Err(VfsError::Archive(
                                "cannot delete ZIP archive root".into(),
                            ));
                        }
                        let prefix = format!("{norm}/");
                        let before = entries.len();
                        entries.retain(|k, _| k != &norm && !k.starts_with(&prefix));
                        if entries.len() == before {
                            return Err(VfsError::NotFound(if archive_exists {
                                norm
                            } else {
                                format!("{}!/{norm}", archive_path.display())
                            }));
                        }
                    }
                    ZipMutation::Rename { from, to } => {
                        let src = normalize_archive_path(&from)?;
                        let dst = normalize_archive_path(&to)?;
                        if src.is_empty() || dst.is_empty() {
                            return Err(VfsError::Archive(
                                "cannot rename to or from ZIP archive root".into(),
                            ));
                        }
                        if dst.starts_with(&format!("{src}/")) {
                            return Err(VfsError::Archive(format!(
                                "cannot rename directory '{src}' into its own descendant '{dst}'"
                            )));
                        }
                        let from_prefix = format!("{src}/");
                        let mut moved: Vec<(String, BatchEntryState)> = Vec::new();
                        let keys_to_move: Vec<String> = entries
                            .keys()
                            .filter(|k| k.as_str() == src || k.starts_with(&from_prefix))
                            .cloned()
                            .collect();
                        if keys_to_move.is_empty() {
                            return Err(VfsError::NotFound(if archive_exists {
                                src
                            } else {
                                format!("{}!/{src}", archive_path.display())
                            }));
                        }
                        if src == dst {
                            continue;
                        }
                        for key in keys_to_move {
                            if let Some(val) = entries.remove(&key) {
                                let new_key = if key == src {
                                    dst.clone()
                                } else {
                                    let rest = &key[from_prefix.len()..];
                                    format!("{dst}/{rest}")
                                };
                                moved.push((new_key, val));
                            }
                        }
                        // Overwrite any existing entries at destination cleanly.
                        let to_prefix = format!("{dst}/");
                        entries.retain(|k, _| k != &dst && !k.starts_with(&to_prefix));
                        for (new_key, val) in moved {
                            entries.insert(new_key, val);
                        }
                    }
                    ZipMutation::SetMtime { path, mtime } => {
                        let norm = normalize_archive_path(&path)?;
                        if norm.is_empty() {
                            continue;
                        }
                        let Some(entry) = entries.get_mut(&norm) else {
                            return Err(VfsError::NotFound(if archive_exists {
                                norm
                            } else {
                                format!("{}!/{norm}", archive_path.display())
                            }));
                        };
                        match entry {
                            BatchEntryState::Existing { override_mtime, .. } => {
                                *override_mtime = Some(mtime);
                            }
                            BatchEntryState::NewFile {
                                mtime: entry_mtime, ..
                            }
                            | BatchEntryState::NewDir {
                                mtime: entry_mtime,
                            } => {
                                *entry_mtime = mtime;
                            }
                        }
                    }
                }
            }

            // Write the resulting archive in ONE pass.
            let temp_file = File::create(&temp_path)
                .map_err(|e| VfsError::from_io(temp_path.display().to_string(), e))?;
            let mut writer = ZipWriter::new(temp_file);

            for (path, state) in entries {
                match state {
                    BatchEntryState::Existing {
                        zip_idx,
                        is_dir,
                        original_norm,
                        override_mtime,
                    } => {
                        let reader = reader_opt.as_mut().ok_or_else(|| {
                            VfsError::Archive("internal error: missing source ZIP reader".into())
                        })?;
                        if is_dir {
                            let meta = reader.by_index_data(zip_idx).map_err(|e| {
                                VfsError::Archive(format!("{}: {e}", archive_path.display()))
                            })?;
                            let mut opts = SimpleFileOptions::default()
                                .compression_method(CompressionMethod::Stored);
                            if let Some(mode) = meta.unix_mode() {
                                opts = opts.unix_permissions(mode);
                            }
                            if let Some(mtime) = override_mtime {
                                if let Some(zdt) = utc_to_zip_datetime(mtime) {
                                    opts = opts.last_modified_time(zdt);
                                }
                            } else if let Some(zdt) = meta.last_modified() {
                                opts = opts.last_modified_time(zdt);
                            }
                            let dir_name = format!("{path}/");
                            writer
                                .add_directory(dir_name, opts)
                                .map_err(|e| VfsError::Archive(format!("zip copy directory: {e}")))?;
                        } else if let Some(mtime) = override_mtime {
                            let can_raw_touch = original_norm == path
                                && reader
                                    .by_index_data(zip_idx)
                                    .ok()
                                    .and_then(|m| m.name().ok().map(|n| n == path))
                                    .unwrap_or(false);
                            if can_raw_touch && let Some(zdt) = utc_to_zip_datetime(mtime) {
                                let raw = reader.by_index_raw(zip_idx).map_err(|e| {
                                    VfsError::Archive(format!("{}: {e}", archive_path.display()))
                                })?;
                                let mode = raw.unix_mode();
                                writer
                                    .raw_copy_file_touch(raw, zdt, mode)
                                    .map_err(|e| {
                                        VfsError::Archive(format!("zip raw touch copy: {e}"))
                                    })?;
                            } else {
                                let mut entry = reader.by_index(zip_idx).map_err(|e| {
                                    VfsError::Archive(format!("{}: {e}", archive_path.display()))
                                })?;
                                copy_zip_entry(&mut entry, &path, false, &mut writer, Some(mtime))?;
                            }
                        } else {
                            let raw = reader.by_index_raw(zip_idx).map_err(|e| {
                                VfsError::Archive(format!("{}: {e}", archive_path.display()))
                            })?;
                            writer
                                .raw_copy_file_rename(raw, &path)
                                .map_err(|e| VfsError::Archive(format!("zip raw copy: {e}")))?;
                        }
                    }
                    BatchEntryState::NewFile { data, mtime } => {
                        let mut opts = SimpleFileOptions::default()
                            .compression_method(CompressionMethod::Deflated);
                        if let Some(zdt) = utc_to_zip_datetime(mtime) {
                            opts = opts.last_modified_time(zdt);
                        }
                        writer
                            .start_file(path, opts)
                            .map_err(|e| VfsError::Archive(format!("zip write start_file: {e}")))?;
                        writer
                            .write_all(&data)
                            .map_err(|e| VfsError::from_io(temp_path.display().to_string(), e))?;
                    }
                    BatchEntryState::NewDir { mtime } => {
                        let mut opts = SimpleFileOptions::default()
                            .compression_method(CompressionMethod::Stored);
                        if let Some(zdt) = utc_to_zip_datetime(mtime) {
                            opts = opts.last_modified_time(zdt);
                        }
                        let dir_name = format!("{path}/");
                        writer
                            .add_directory(dir_name, opts)
                            .map_err(|e| VfsError::Archive(format!("zip add_directory: {e}")))?;
                    }
                }
            }

            let mut out_file = writer
                .finish()
                .map_err(|e| VfsError::Archive(format!("zip finish: {e}")))?;
            out_file
                .flush()
                .map_err(|e| VfsError::from_io(temp_path.display().to_string(), e))?;
            drop(out_file);

            // Release all open handles on the original archive BEFORE atomic replacement (Windows).
            drop(reader_opt);
            self.invalidate_cache(archive_path);

            // Verify integrity of the repacked archive before replacing the original.
            {
                let verify_file = File::open(&temp_path)
                    .map_err(|e| VfsError::from_io(temp_path.display().to_string(), e))?;
                let _ = ZipArchive::new(BufReader::new(verify_file)).map_err(|e| {
                    VfsError::Archive(format!("repacked ZIP failed validation: {e}"))
                })?;
            }

            atomic_replace_file(&temp_path, archive_path)?;
            Ok(())
        })();

        self.invalidate_cache(archive_path);
        if res.is_err() {
            let _ = fs::remove_file(&temp_path);
        }
        res
    }

    fn mutate_zip(&self, archive_path: &Path, mutation: ZipMutation) -> VfsResult<()> {
        self.apply_batch(archive_path, vec![mutation])
    }
}

impl VfsProvider for ZipFs {
    fn scheme(&self) -> VfsScheme {
        VfsScheme::Zip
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
            supports_streaming_read: true,
        }
    }

    fn list_dir(&self, uri: &VfsUri) -> VfsResult<Vec<VfsDirEntry>> {
        let (archive, inner) = Self::extract(uri)?;
        let index = self.load_index(archive)?;
        index
            .tree
            .list_dir(inner, |child| VfsUri::zip(archive, child), false)
    }

    fn walk_flat(&self, root: &VfsUri) -> Option<VfsResult<Vec<(String, VfsDirEntry)>>> {
        let (archive, inner) = match Self::extract(root) {
            Ok(v) => v,
            Err(e) => return Some(Err(e)),
        };
        let index = match self.load_index(archive) {
            Ok(idx) => idx,
            Err(e) => return Some(Err(e)),
        };
        Some(
            index
                .tree
                .walk_flat(inner, |child| VfsUri::zip(archive, child), false),
        )
    }

    fn batch_hash_blake3(
        &self,
        root: &VfsUri,
        rel_paths: &[String],
        cancel: &Arc<AtomicBool>,
    ) -> Option<VfsResult<HashMap<String, [u8; 32]>>> {
        let (archive, root_inner) = match Self::extract(root) {
            Ok(v) => v,
            Err(e) => return Some(Err(e)),
        };
        if rel_paths.is_empty() {
            return Some(Ok(HashMap::new()));
        }

        let res = (|| -> VfsResult<HashMap<String, [u8; 32]>> {
            let index = self.load_index(archive)?;
            let root_prefix = normalize_archive_path(root_inner)?;
            let mut targets: Vec<(&String, usize, u64)> = Vec::with_capacity(rel_paths.len());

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
                if index.tree.is_dir(&full_path) == Some(false)
                    && let Some(loc_id) = index.tree.entry_id(&full_path)
                {
                    targets.push((rel, loc_id, index.locators[loc_id].uncompressed_size));
                }
            }
            if targets.is_empty() {
                return Ok(HashMap::new());
            }

            // LPT scheduling: start largest files first to eliminate tail stragglers.
            targets.sort_unstable_by_key(|a| std::cmp::Reverse(a.2));

            let hashed: Vec<Option<(String, [u8; 32])>> = targets
                .par_iter()
                .map_init(
                    || {
                        let worker_file = File::open(archive).ok();
                        (
                            worker_file,
                            Decompress::new(false),
                            vec![0u8; 64 * 1024],
                            vec![0u8; 64 * 1024],
                        )
                    },
                    |(worker_file, decomp, in_buf, out_buf), &(rel_path, loc_id, _)| {
                        if cancel.load(Ordering::Relaxed) {
                            return Err(VfsError::Cancelled);
                        }
                        let loc = &index.locators[loc_id];
                        if loc.encrypted {
                            return Ok(None);
                        }
                        if loc.uncompressed_size == 0 && loc.compressed_size == 0 {
                            return Ok(Some((
                                rel_path.clone(),
                                *blake3::hash(&[]).as_bytes(),
                            )));
                        }
                        let file_ref = worker_file.as_ref().unwrap_or(&index.file);
                        match loc.compression {
                            CompressionMethod::Stored => {
                                let Ok(data_start) =
                                    loc.resolve_data_start(file_ref, index.archive_len)
                                else {
                                    return Ok(None);
                                };
                                let digest = hash_file_section_blake3(
                                    file_ref,
                                    data_start,
                                    loc.compressed_size,
                                    in_buf,
                                    cancel,
                                )?;
                                Ok(digest.map(|h| (rel_path.clone(), h)))
                            }
                            CompressionMethod::Deflated => {
                                let Ok(data_start) =
                                    loc.resolve_data_start(file_ref, index.archive_len)
                                else {
                                    return Ok(None);
                                };
                                let digest = hash_deflated_zip_section_blake3(
                                    file_ref,
                                    data_start,
                                    loc.compressed_size,
                                    loc.uncompressed_size,
                                    decomp,
                                    in_buf,
                                    out_buf,
                                    cancel,
                                )?;
                                Ok(digest.map(|h| (rel_path.clone(), h)))
                            }
                            _ => Ok(None),
                        }
                    },
                )
                .collect::<VfsResult<Vec<_>>>()?;

            let mut map = HashMap::with_capacity(targets.len());
            for item in hashed.into_iter().flatten() {
                map.insert(item.0, item.1);
            }
            Ok(map)
        })();

        Some(res)
    }

    fn stat(&self, uri: &VfsUri) -> VfsResult<VfsMetadata> {
        let (archive, inner) = Self::extract(uri)?;
        let index = self.load_index(archive)?;
        let archive_mtime = index.archive_mtime.map(DateTime::<Utc>::from);
        index.tree.stat(inner, archive_mtime, false)
    }

    fn open_read(&self, uri: &VfsUri) -> VfsResult<Box<dyn Read + Send>> {
        let (archive, inner) = Self::extract(uri)?;
        let target = normalize_archive_path(inner)?;
        if target.is_empty() {
            return Err(VfsError::NotAFile(uri.to_string()));
        }

        let index = self.load_index(archive)?;
        let Some(is_dir) = index.tree.is_dir(&target) else {
            return Err(VfsError::NotFound(uri.to_string()));
        };
        if is_dir {
            return Err(VfsError::NotAFile(uri.to_string()));
        }
        let Some(loc_id) = index.tree.entry_id(&target) else {
            return Err(VfsError::NotFound(uri.to_string()));
        };
        let loc = &index.locators[loc_id];

        if !loc.encrypted {
            if loc.uncompressed_size == 0 && loc.compressed_size == 0 {
                return Ok(Box::new(io::empty()));
            }
            match loc.compression {
                CompressionMethod::Stored => {
                    let data_start = loc.resolve_data_start(&index.file, index.archive_len)?;
                    return Ok(Box::new(SectionReader::new(
                        Arc::clone(&index.file),
                        data_start,
                        loc.compressed_size,
                    )));
                }
                CompressionMethod::Deflated => {
                    let data_start = loc.resolve_data_start(&index.file, index.archive_len)?;
                    let section = SectionReader::new(
                        Arc::clone(&index.file),
                        data_start,
                        loc.compressed_size,
                    );
                    let buf_cap = (loc.compressed_size as usize).clamp(1024, 64 * 1024);
                    let decoder = DeflateDecoder::new(BufReader::with_capacity(buf_cap, section));
                    return Ok(Box::new(decoder.take(loc.uncompressed_size)));
                }
                _ => {}
            }
        }

        let bytes = Self::read_via_zip_archive_fallback(
            &index,
            archive,
            loc.zip_index,
            &uri.to_string(),
        )?;
        Ok(Box::new(Cursor::new(bytes)))
    }

    fn read_bytes(&self, uri: &VfsUri) -> VfsResult<Vec<u8>> {
        let (archive, inner) = Self::extract(uri)?;
        let target = normalize_archive_path(inner)?;
        if target.is_empty() {
            return Err(VfsError::NotAFile(uri.to_string()));
        }

        let index = self.load_index(archive)?;
        let Some(is_dir) = index.tree.is_dir(&target) else {
            return Err(VfsError::NotFound(uri.to_string()));
        };
        if is_dir {
            return Err(VfsError::NotAFile(uri.to_string()));
        }
        let Some(loc_id) = index.tree.entry_id(&target) else {
            return Err(VfsError::NotFound(uri.to_string()));
        };
        let loc = &index.locators[loc_id];

        if !loc.encrypted {
            if loc.uncompressed_size == 0 && loc.compressed_size == 0 {
                return Ok(Vec::new());
            }
            match loc.compression {
                CompressionMethod::Stored => {
                    let data_start = loc.resolve_data_start(&index.file, index.archive_len)?;
                    let mut buf = vec![0u8; loc.compressed_size as usize];
                    read_exact_at(&index.file, data_start, &mut buf)
                        .map_err(|e| VfsError::from_io(uri.to_string(), e))?;
                    return Ok(buf);
                }
                CompressionMethod::Deflated => {
                    let data_start = loc.resolve_data_start(&index.file, index.archive_len)?;
                    let section = SectionReader::new(
                        Arc::clone(&index.file),
                        data_start,
                        loc.compressed_size,
                    );
                    let buf_cap = (loc.compressed_size as usize).clamp(1024, 64 * 1024);
                    let mut decoder =
                        DeflateDecoder::new(BufReader::with_capacity(buf_cap, section))
                            .take(loc.uncompressed_size);
                    let mut buf =
                        Vec::with_capacity(loc.uncompressed_size.min(16 * 1024 * 1024) as usize);
                    decoder
                        .read_to_end(&mut buf)
                        .map_err(|e| VfsError::from_io(uri.to_string(), e))?;
                    return Ok(buf);
                }
                _ => {}
            }
        }

        Self::read_via_zip_archive_fallback(&index, archive, loc.zip_index, &uri.to_string())
    }

    fn apply_zip_batch(
        &self,
        archive: &Path,
        mutations: Vec<ZipMutation>,
    ) -> Option<VfsResult<()>> {
        Some(self.apply_batch(archive, mutations))
    }

    fn write_bytes(&self, uri: &VfsUri, data: &[u8]) -> VfsResult<()> {
        let (archive, inner) = Self::extract(uri)?;
        let target = normalize_archive_path(inner)?;
        if target.is_empty() {
            return Err(VfsError::NotAFile(uri.to_string()));
        }
        self.mutate_zip(
            archive,
            ZipMutation::UpsertFile {
                path: target,
                data: data.to_vec(),
                mtime: Utc::now(),
            },
        )
    }

    fn create_dir_all(&self, uri: &VfsUri) -> VfsResult<()> {
        let (archive, inner) = Self::extract(uri)?;
        let target = normalize_archive_path(inner)?;
        self.mutate_zip(
            archive,
            ZipMutation::EnsureDir {
                path: target,
                mtime: Utc::now(),
            },
        )
    }

    fn delete(&self, uri: &VfsUri, _policy: DeletePolicy) -> VfsResult<()> {
        let (archive, inner) = Self::extract(uri)?;
        let target = normalize_archive_path(inner)?;
        if target.is_empty() {
            return Err(VfsError::Archive(
                "cannot delete ZIP archive root; delete the local archive file via file:// instead"
                    .into(),
            ));
        }
        self.mutate_zip(archive, ZipMutation::Delete { path: target })
    }

    fn rename(&self, from: &VfsUri, to: &VfsUri) -> VfsResult<()> {
        let (from_archive, from_inner) = Self::extract(from)?;
        let (to_archive, to_inner) = Self::extract(to)?;
        if from_archive != to_archive {
            return Err(VfsError::Archive(
                "cannot rename across different ZIP archives".into(),
            ));
        }
        let src = normalize_archive_path(from_inner)?;
        let dst = normalize_archive_path(to_inner)?;
        if src.is_empty() || dst.is_empty() {
            return Err(VfsError::Archive(
                "cannot rename to or from ZIP archive root".into(),
            ));
        }
        if src == dst {
            return Ok(());
        }
        if dst.starts_with(&format!("{src}/")) {
            return Err(VfsError::Archive(format!(
                "cannot rename directory '{src}' into its own descendant '{dst}'"
            )));
        }
        self.mutate_zip(
            from_archive,
            ZipMutation::Rename {
                from: src,
                to: dst,
            },
        )
    }

    fn set_mtime(&self, uri: &VfsUri, mtime: DateTime<Utc>) -> VfsResult<()> {
        let (archive, inner) = Self::extract(uri)?;
        let target = normalize_archive_path(inner)?;
        if target.is_empty() {
            return Ok(());
        }
        self.mutate_zip(archive, ZipMutation::SetMtime { path: target, mtime })
    }
}

fn copy_zip_entry<R: Read>(
    entry: &mut zip::read::ZipFile<'_, R>,
    target_name: &str,
    is_dir: bool,
    writer: &mut ZipWriter<File>,
    override_mtime: Option<DateTime<Utc>>,
) -> VfsResult<()> {
    let mut opts = SimpleFileOptions::default().compression_method(if is_dir {
        CompressionMethod::Stored
    } else {
        entry.compression()
    });
    if let Some(mode) = entry.unix_mode() {
        opts = opts.unix_permissions(mode);
    }
    if let Some(mtime) = override_mtime {
        if let Some(zdt) = utc_to_zip_datetime(mtime) {
            opts = opts.last_modified_time(zdt);
        }
    } else if let Some(zdt) = entry.last_modified() {
        opts = opts.last_modified_time(zdt);
    }

    if is_dir {
        let dir_name = if target_name.ends_with('/') {
            target_name.to_string()
        } else {
            format!("{target_name}/")
        };
        writer
            .add_directory(dir_name, opts)
            .map_err(|e| VfsError::Archive(format!("zip copy directory: {e}")))?;
    } else {
        writer
            .start_file(target_name, opts)
            .map_err(|e| VfsError::Archive(format!("zip copy start_file: {e}")))?;
        io::copy(entry, writer)
            .map_err(|e| VfsError::Archive(format!("zip copy entry bytes: {e}")))?;
    }
    Ok(())
}

fn sibling_temp_path(base: &Path, suffix: &str) -> PathBuf {
    let file_name = base
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "archive".into());
    base.with_file_name(format!(".{file_name}.{suffix}"))
}

fn atomic_replace_file(temp_path: &Path, dest_path: &Path) -> VfsResult<()> {
    if !dest_path.exists() {
        fs::rename(temp_path, dest_path)
            .map_err(|e| VfsError::from_io(dest_path.display().to_string(), e))?;
        return Ok(());
    }

    let seq = REPACK_COUNTER.fetch_add(1, Ordering::Relaxed);
    let backup_path = sibling_temp_path(dest_path, &format!("lc_bak_{}_{seq}", std::process::id()));

    fs::rename(dest_path, &backup_path)
        .map_err(|e| VfsError::from_io(dest_path.display().to_string(), e))?;

    if let Err(err) = fs::rename(temp_path, dest_path) {
        let _ = fs::rename(&backup_path, dest_path);
        return Err(VfsError::from_io(dest_path.display().to_string(), err));
    }

    let _ = fs::remove_file(&backup_path);
    Ok(())
}

fn zip_datetime_to_utc(dt: zip::DateTime) -> Option<DateTime<Utc>> {
    let date = NaiveDate::from_ymd_opt(dt.year() as i32, dt.month() as u32, dt.day() as u32)?;
    let naive = date.and_hms_opt(dt.hour() as u32, dt.minute() as u32, dt.second() as u32)?;
    Some(naive.and_utc())
}

fn utc_to_zip_datetime(dt: DateTime<Utc>) -> Option<zip::DateTime> {
    let year = dt.year().clamp(1980, 2107) as u16;
    zip::DateTime::from_date_and_time(
        year,
        dt.month() as u8,
        dt.day() as u8,
        dt.hour() as u8,
        dt.minute() as u8,
        dt.second() as u8,
    )
    .ok()
}

/// Sliding-window random-access slice reader over `[start .. start + len)` of a `File`.
/// Each parallel OCI layer holds its own `File` handle so Windows synchronous `FILE_OBJECT` locks
/// never serialize concurrent layer indexing across CPU cores.
struct LayerWindowReader {
    file: File,
    start: u64,
    len: u64,
    buf: [u8; 8192],
    /// Start offset of `buf[..valid]` relative to `self.start`.
    buf_start: u64,
    buf_valid: usize,
    last_end: u64,
    contiguous_streak: u8,
}

impl LayerWindowReader {
    fn open(path: &Path, start: u64, len: u64) -> io::Result<Self> {
        let file = File::open(path)?;
        Ok(Self {
            file,
            start,
            len,
            buf: [0u8; 8192],
            buf_start: 0,
            buf_valid: 0,
            last_end: 0,
            contiguous_streak: 0,
        })
    }

    fn read_at_exact(&mut self, rel_offset: u64, dst: &mut [u8]) -> io::Result<bool> {
        if rel_offset.saturating_add(dst.len() as u64) > self.len {
            return Ok(false);
        }
        // Fast path: fully satisfied from the in-memory sliding window.
        if rel_offset >= self.buf_start {
            let local = (rel_offset - self.buf_start) as usize;
            if local.saturating_add(dst.len()) <= self.buf_valid {
                dst.copy_from_slice(&self.buf[local..local + dst.len()]);
                self.last_end = rel_offset + dst.len() as u64;
                self.contiguous_streak = self.contiguous_streak.saturating_add(1);
                return Ok(true);
            }
        }
        if dst.len() <= self.buf.len() {
            if rel_offset <= self.last_end.saturating_add(1024) {
                self.contiguous_streak = self.contiguous_streak.saturating_add(1);
            } else {
                self.contiguous_streak = 0;
            }
            let fill_target = if self.contiguous_streak >= 1 {
                self.buf.len()
            } else {
                dst.len()
            };
            let max_fill = (self.len - rel_offset).min(fill_target as u64) as usize;
            let abs_off = self.start + rel_offset;
            let got = read_raw_at(&self.file, abs_off, &mut self.buf[..max_fill])?;
            self.buf_start = rel_offset;
            self.buf_valid = got;
            if got < dst.len() {
                return Ok(false);
            }
            dst.copy_from_slice(&self.buf[..dst.len()]);
            self.last_end = rel_offset + dst.len() as u64;
            return Ok(true);
        }
        // Large read (e.g., long PAX/GNU extension): read directly into dst.
        let mut done = 0usize;
        while done < dst.len() {
            let abs_off = self.start + rel_offset + done as u64;
            let n = read_raw_at(&self.file, abs_off, &mut dst[done..])?;
            if n == 0 {
                return Ok(false);
            }
            done += n;
        }
        self.last_end = rel_offset + dst.len() as u64;
        Ok(true)
    }
}

fn parse_tar_octal_or_base256(field: &[u8]) -> Option<u64> {
    if field.is_empty() {
        return None;
    }
    if field[0] & 0x80 != 0 {
        // GNU base-256 big-endian integer (high bit set).
        let mut val = (field[0] & 0x7F) as u64;
        for &b in &field[1..] {
            val = val.checked_shl(8)?.checked_add(b as u64)?;
        }
        return Some(val);
    }
    let mut i = 0usize;
    while i < field.len() && (field[i] == b' ' || field[i] == 0) {
        i += 1;
    }
    let mut val = 0u64;
    while i < field.len() {
        let b = field[i];
        if (b'0'..=b'7').contains(&b) {
            val = (val << 3) | ((b - b'0') as u64);
            i += 1;
        } else if b == 0 || b == b' ' {
            break;
        } else {
            return None;
        }
    }
    Some(val)
}

fn trim_nul_slice(bytes: &[u8]) -> &[u8] {
    match bytes.iter().position(|&b| b == 0) {
        Some(pos) => &bytes[..pos],
        None => bytes,
    }
}

#[derive(Default)]
struct PaxOverrides {
    path: Option<String>,
    linkpath: Option<String>,
    size: Option<u64>,
    mtime: Option<DateTime<Utc>>,
}

fn parse_pax_records(data: &[u8], out: &mut PaxOverrides) {
    let mut pos = 0usize;
    while pos < data.len() {
        let Some(sp_rel) = data[pos..].iter().position(|&b| b == b' ') else {
            break;
        };
        let Ok(len_str) = std::str::from_utf8(&data[pos..pos + sp_rel]) else {
            break;
        };
        let Ok(rec_len) = len_str.parse::<usize>() else {
            break;
        };
        if rec_len == 0 || pos + rec_len > data.len() {
            break;
        }
        let body = &data[pos + sp_rel + 1..pos + rec_len];
        let body = body.strip_suffix(b"\n").unwrap_or(body);
        if let Some(eq_pos) = body.iter().position(|&b| b == b'=') {
            let key = &body[..eq_pos];
            let val = &body[eq_pos + 1..];
            match key {
                b"path" => out.path = Some(decode_zip_entry_name(val)),
                b"linkpath" => out.linkpath = Some(decode_zip_entry_name(val)),
                b"size" => {
                    if let Ok(s) = std::str::from_utf8(val)
                        && let Ok(parsed) = s.parse::<u64>()
                    {
                        out.size = Some(parsed);
                    }
                }
                b"mtime" => {
                    if let Ok(s) = std::str::from_utf8(val)
                        && let Some(secs_str) = s.split('.').next()
                        && let Ok(secs) = secs_str.parse::<i64>()
                    {
                        out.mtime = DateTime::<Utc>::from_timestamp(secs, 0);
                    }
                }
                _ => {}
            }
        }
        pos += rec_len;
    }
}

#[derive(Debug, Clone, Copy)]
struct TarPayloadLocator {
    size: u64,
    /// Exact byte offset of file data inside the outer `.tar` file for O(1) seekable reads.
    /// Populated for uncompressed `.tar` regular files and merged `_oci_rootfs/` files.
    data_offset: Option<u64>,
    /// True when the file is a single-stream compressed file (not a TAR archive), exposed as
    /// a 1-entry virtual directory.
    single_file_fallback: bool,
}

#[derive(Debug)]
struct CachedTarIndex {
    archive_mtime: Option<SystemTime>,
    compression: TarCompression,
    /// Shared open handle for uncompressed `.tar` direct-seek reads via [`SectionReader`].
    file: Option<Arc<File>>,
    tree: VirtualTreeIndex,
    locators: Vec<TarPayloadLocator>,
}

#[derive(Debug, Deserialize)]
struct OciManifestRecord {
    #[serde(rename = "Layers", alias = "layers", default)]
    layers: Vec<String>,
}

#[derive(Debug, Clone)]
struct OciMergedEntry {
    is_dir: bool,
    size: u64,
    modified: Option<DateTime<Utc>>,
    permissions: Option<u32>,
    data_offset: Option<u64>,
}

enum OciLayerOp {
    OpaqueDir {
        parent: String,
    },
    Whiteout {
        target: String,
    },
    Upsert {
        path: String,
        is_dir: bool,
        size: u64,
        modified: Option<DateTime<Utc>>,
        permissions: Option<u32>,
        data_offset: Option<u64>,
        hardlink_target: Option<String>,
    },
}

fn remove_oci_prefixes_batch(
    merged: &mut FastPathMap<OciMergedEntry>,
    prefixes: &[String],
) {
    if prefixes.is_empty() {
        return;
    }
    if prefixes.len() == 1 {
        let prefix = prefixes[0].as_str();
        merged.retain(|k, _| !k.starts_with(prefix));
        return;
    }
    let mut dir_set: FastPathSet<'_> =
        FastPathSet::with_capacity_and_hasher(prefixes.len(), Default::default());
    for p in prefixes {
        let trimmed = p.trim_end_matches('/');
        if !trimmed.is_empty() {
            dir_set.insert(trimmed);
        }
    }
    if dir_set.is_empty() {
        return;
    }
    // Check each `/` ancestor slice of `k` against `dir_set` in O(M * depth) instead of O(M * W).
    merged.retain(|k, _| {
        let bytes = k.as_bytes();
        for (idx, &b) in bytes.iter().enumerate() {
            if b == b'/' && dir_set.contains(&k[..idx]) {
                return false;
            }
        }
        true
    });
}

fn strip_compression_suffix(archive_path: &Path, compression: TarCompression) -> String {
    let file_name = archive_path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "content".into());
    let suffixes: &[&str] = match compression {
        TarCompression::Gzip => &[".gz", ".gzip"],
        TarCompression::Bzip2 => &[".bz2", ".bzip2"],
        TarCompression::Xz => &[".xz"],
        TarCompression::Zstd => &[".zst", ".zstd"],
        TarCompression::None => &[],
    };
    let lower = file_name.to_ascii_lowercase();
    for suffix in suffixes {
        if lower.ends_with(suffix) && file_name.len() > suffix.len() {
            let trimmed = &file_name[..file_name.len() - suffix.len()];
            if !trimmed.is_empty() && trimmed != "." {
                return trimmed.to_string();
            }
        }
    }
    if file_name.is_empty() {
        "content".to_string()
    } else {
        file_name
    }
}

/// Transparent read-only TAR, multi-format compressed TAR (`.tar`, `.tar.gz`, `.tgz`, `.tar.bz2`,
/// `.tbz2`, `.tbz`, `.tar.xz`, `.txz`, `.tar.zst`, `.tzst`), single-file compressed stream
/// (`.gz`, `.bz2`, `.xz`, `.zst`), and Docker/OCI `.tar` (with virtual `_oci_rootfs/` merged
/// layer overlay) virtual filesystem.
#[derive(Debug, Default, Clone)]
pub struct TarFs {
    cache: ArchiveIndexCache<CachedTarIndex>,
}

impl TarFs {
    pub fn new() -> Self {
        Self {
            cache: ArchiveIndexCache::new(),
        }
    }

    /// Construct a `TarFs` with explicit LRU cache limits (entry count and estimated memory bytes).
    pub fn with_cache_limits(max_entries: usize, max_bytes: usize) -> Self {
        Self {
            cache: ArchiveIndexCache::with_limits(max_entries, max_bytes),
        }
    }

    /// Number of TAR archive TOCs currently retained in this provider's LRU cache.
    pub fn cached_archive_count(&self) -> usize {
        self.cache.len()
    }

    /// Estimated memory footprint (in bytes) of cached TAR TOCs.
    pub fn cached_bytes(&self) -> usize {
        self.cache.total_bytes()
    }

    /// Return `true` if `archive_path` currently has a cached TOC.
    pub fn is_cached(&self, archive_path: &Path) -> bool {
        self.cache.contains(archive_path)
    }

    fn extract(uri: &VfsUri) -> VfsResult<(&Path, &str)> {
        match uri {
            VfsUri::Tar { archive, inner } => Ok((archive.as_path(), inner.as_str())),
            other => Err(VfsError::InvalidUri(format!(
                "TarFs only handles tar:// URIs, got {other}"
            ))),
        }
    }

    fn open_decompressor(
        archive_path: &Path,
        compression: TarCompression,
    ) -> VfsResult<Box<dyn Read + Send>> {
        let file = File::open(archive_path)
            .map_err(|e| VfsError::from_io(archive_path.display().to_string(), e))?;
        let buffered = BufReader::new(file);
        match compression {
            TarCompression::None => Ok(Box::new(buffered)),
            TarCompression::Gzip => Ok(Box::new(GzDecoder::new(buffered))),
            TarCompression::Bzip2 => Ok(Box::new(Bz2DecoderReader::new(buffered))),
            TarCompression::Xz => Ok(Box::new(XzReader::new(buffered, true))),
            TarCompression::Zstd => {
                let decoder = ZstdStreamingDecoder::new(buffered).map_err(|e| {
                    VfsError::Archive(format!(
                        "failed to initialize zstd decoder for '{}': {e}",
                        archive_path.display()
                    ))
                })?;
                Ok(Box::new(decoder))
            }
        }
    }

    fn index_uncompressed_tar(
        archive_path: &Path,
        archive_mtime: Option<SystemTime>,
        archive_len: u64,
    ) -> VfsResult<(CachedTarIndex, usize)> {
        let file = File::open(archive_path)
            .map_err(|e| VfsError::from_io(archive_path.display().to_string(), e))?;
        let file_arc = Arc::new(file);
        let mut archive = tar::Archive::new(BufReader::with_capacity(
            4 * 1024,
            SectionReader::new(Arc::clone(&file_arc), 0, archive_len),
        ));
        let iter = archive
            .entries_with_seek()
            .map_err(|e| VfsError::Archive(format!("{}: {e}", archive_path.display())))?;

        let mut tree_entries: Vec<(ArchiveEntryInfo, usize)> = Vec::new();
        let mut locators: Vec<TarPayloadLocator> = Vec::new();
        let mut outer_file_spans: HashMap<String, (u64, u64)> = HashMap::new();
        let mut manifest_span: Option<(u64, u64)> = None;

        for entry_res in iter {
            let entry = entry_res
                .map_err(|e| VfsError::Archive(format!("{}: {e}", archive_path.display())))?;
            let header = entry.header();
            let entry_type = header.entry_type();
            if entry_type.is_pax_global_extensions()
                || entry_type.is_pax_local_extensions()
                || entry_type.is_gnu_longname()
                || entry_type.is_gnu_longlink()
            {
                continue;
            }
            let raw_path = decode_zip_entry_name(entry.path_bytes().as_ref());
            let norm = normalize_archive_path(&raw_path)?;
            if norm.is_empty() {
                continue;
            }
            let is_dir = entry_type.is_dir() || raw_path.ends_with('/');
            let size = if is_dir { 0 } else { entry.size() };
            let modified = header
                .mtime()
                .ok()
                .and_then(|secs| DateTime::<Utc>::from_timestamp(secs as i64, 0));
            let permissions = header.mode().ok();
            let data_offset = if is_dir {
                None
            } else {
                let pos = entry.raw_file_position();
                outer_file_spans.insert(norm.clone(), (pos, size));
                if norm == "manifest.json" && size > 0 && size <= MAX_OCI_MANIFEST_BYTES {
                    manifest_span = Some((pos, size));
                }
                Some(pos)
            };

            let id = locators.len();
            locators.push(TarPayloadLocator {
                size,
                data_offset,
                single_file_fallback: false,
            });
            tree_entries.push((
                ArchiveEntryInfo {
                    path: norm,
                    is_dir,
                    size,
                    modified,
                    permissions,
                },
                id,
            ));
        }

        // If this uncompressed `.tar` is a Docker/OCI image archive (`manifest.json` with layer
        // paths), expose the merged virtual rootfs under `_oci_rootfs/` using O(1) direct seeks.
        if let Some((m_offset, m_size)) = manifest_span {
            Self::append_oci_rootfs_entries(
                archive_path,
                &file_arc,
                m_offset,
                m_size,
                &outer_file_spans,
                &mut tree_entries,
                &mut locators,
            );
        }

        let tree = VirtualTreeIndex::from_entries(tree_entries);
        let weight = tree.estimated_bytes()
            + locators.capacity() * std::mem::size_of::<TarPayloadLocator>()
            + 256;
        Ok((
            CachedTarIndex {
                archive_mtime,
                compression: TarCompression::None,
                file: Some(file_arc),
                tree,
                locators,
            },
            weight,
        ))
    }

    fn parse_single_oci_layer(
        archive_path: &Path,
        layer_offset: u64,
        layer_size: u64,
    ) -> Option<(Vec<OciLayerOp>, Vec<OciLayerOp>)> {
        if layer_size < 512 {
            return None;
        }
        let mut reader = LayerWindowReader::open(archive_path, layer_offset, layer_size).ok()?;
        let mut hdr = [0u8; 512];
        if !reader.read_at_exact(0, &mut hdr).ok()? {
            return None;
        }
        // Gracefully skip gzipped / non-tar layers; they remain accessible under blobs/sha256/...
        if !is_valid_tar_header(&hdr) {
            return None;
        }

        let mut whiteouts: Vec<OciLayerOp> = Vec::new();
        let mut upserts: Vec<OciLayerOp> = Vec::new();
        let mut cursor: u64 = 0;
        let mut long_name: Option<String> = None;
        let mut long_link: Option<String> = None;
        let mut pax_local = PaxOverrides::default();
        let mut has_pax_local = false;
        let mut first_header_loaded = true;

        while cursor + 512 <= layer_size {
            if first_header_loaded {
                first_header_loaded = false;
            } else if !reader.read_at_exact(cursor, &mut hdr).ok()? {
                break;
            }

            if hdr[0] == 0 && hdr == [0u8; 512] {
                break;
            }

            let data_rel_pos = cursor + 512;
            let raw_size = parse_tar_octal_or_base256(&hdr[124..136]).unwrap_or(0);
            let typeflag = hdr[156];

            // Handle GNU LongName (`L`), GNU LongLink (`K`), PAX local (`x`) and global (`g`).
            if matches!(typeflag, b'L' | b'K' | b'x' | b'g') {
                let padded = (raw_size + 511) & !511;
                if raw_size > 0 && raw_size <= 256 * 1024 {
                    let mut ext_buf = vec![0u8; raw_size as usize];
                    if !reader.read_at_exact(data_rel_pos, &mut ext_buf).ok()? {
                        break;
                    }
                    match typeflag {
                        b'L' => {
                            let trimmed = trim_nul_slice(&ext_buf);
                            long_name = Some(decode_zip_entry_name(trimmed));
                        }
                        b'K' => {
                            let trimmed = trim_nul_slice(&ext_buf);
                            long_link = Some(decode_zip_entry_name(trimmed));
                        }
                        b'x' => {
                            parse_pax_records(&ext_buf, &mut pax_local);
                            has_pax_local = true;
                        }
                        b'g' => {}
                        _ => {}
                    }
                }
                cursor = data_rel_pos.saturating_add(padded);
                continue;
            }

            let pax_path = if has_pax_local {
                pax_local.path.take()
            } else {
                None
            };
            let pax_link = if has_pax_local {
                pax_local.linkpath.take()
            } else {
                None
            };
            let pax_size = if has_pax_local {
                pax_local.size.take()
            } else {
                None
            };
            let pax_mtime = if has_pax_local {
                pax_local.mtime.take()
            } else {
                None
            };
            has_pax_local = false;

            let size = pax_size.unwrap_or(raw_size);
            let padded_size = (size.saturating_add(511)) & !511;
            cursor = data_rel_pos.saturating_add(padded_size);

            let pending_long_name = long_name.take();
            let pending_long_link = long_link.take();

            // Skip device nodes and FIFOs.
            if matches!(typeflag, b'3' | b'4' | b'6') {
                continue;
            }

            let (norm, raw_ends_with_slash) = if let Some(p) = pax_path {
                let ends_slash = p.ends_with('/');
                let Ok(n) = normalize_archive_path(&p) else {
                    continue;
                };
                (n, ends_slash)
            } else if let Some(p) = pending_long_name {
                let ends_slash = p.ends_with('/');
                let Ok(n) = normalize_archive_path(&p) else {
                    continue;
                };
                (n, ends_slash)
            } else {
                let name_slice = trim_nul_slice(&hdr[0..100]);
                let prefix_slice = if &hdr[257..262] == b"ustar" {
                    trim_nul_slice(&hdr[345..500])
                } else {
                    &[]
                };
                if prefix_slice.is_empty() {
                    let ends_slash = name_slice.ends_with(b"/");
                    let norm_res = match std::str::from_utf8(name_slice) {
                        Ok(s) => normalize_archive_path(s),
                        Err(_) => normalize_archive_path(&encoding_rs::GB18030.decode(name_slice).0),
                    };
                    let Ok(n) = norm_res else {
                        continue;
                    };
                    (n, ends_slash)
                } else {
                    let ends_slash = name_slice.ends_with(b"/");
                    let mut combined =
                        Vec::with_capacity(prefix_slice.len() + 1 + name_slice.len());
                    combined.extend_from_slice(prefix_slice);
                    combined.push(b'/');
                    combined.extend_from_slice(name_slice);
                    let norm_res = match std::str::from_utf8(&combined) {
                        Ok(s) => normalize_archive_path(s),
                        Err(_) => normalize_archive_path(&encoding_rs::GB18030.decode(&combined).0),
                    };
                    let Ok(n) = norm_res else {
                        continue;
                    };
                    (n, ends_slash)
                }
            };
            if norm.is_empty() {
                continue;
            }

            let (parent, file_name) = match norm.rsplit_once('/') {
                Some((p, n)) => (p, n),
                None => ("", norm.as_str()),
            };

            if file_name == ".wh..wh..opq" {
                whiteouts.push(OciLayerOp::OpaqueDir {
                    parent: parent.to_string(),
                });
                continue;
            }
            if let Some(victim) = file_name.strip_prefix(".wh.") {
                if !victim.is_empty() {
                    let target = if parent.is_empty() {
                        victim.to_string()
                    } else {
                        format!("{parent}/{victim}")
                    };
                    whiteouts.push(OciLayerOp::Whiteout { target });
                }
                continue;
            }

            let is_dir = typeflag == b'5' || raw_ends_with_slash;
            let is_hardlink = typeflag == b'1';
            let is_symlink = typeflag == b'2';
            let effective_size = if is_dir || is_symlink || is_hardlink {
                0
            } else {
                size
            };
            let modified = pax_mtime.or_else(|| {
                parse_tar_octal_or_base256(&hdr[136..148])
                    .and_then(|secs| DateTime::<Utc>::from_timestamp(secs as i64, 0))
            });
            let permissions = parse_tar_octal_or_base256(&hdr[100..108]).map(|m| m as u32);
            let data_offset = if is_dir {
                None
            } else if is_symlink || is_hardlink {
                Some(layer_offset)
            } else {
                Some(layer_offset.saturating_add(data_rel_pos))
            };
            let hardlink_target = if is_hardlink {
                let raw_link = pax_link
                    .or(pending_long_link)
                    .unwrap_or_else(|| decode_zip_entry_name(trim_nul_slice(&hdr[157..257])));
                normalize_archive_path(&raw_link).ok().filter(|p| !p.is_empty())
            } else {
                None
            };

            upserts.push(OciLayerOp::Upsert {
                path: norm,
                is_dir,
                size: effective_size,
                modified,
                permissions,
                data_offset,
                hardlink_target,
            });
        }

        Some((whiteouts, upserts))
    }

    fn append_oci_rootfs_entries(
        archive_path: &Path,
        archive_file: &Arc<File>,
        manifest_offset: u64,
        manifest_size: u64,
        outer_file_spans: &HashMap<String, (u64, u64)>,
        tree_entries: &mut Vec<(ArchiveEntryInfo, usize)>,
        locators: &mut Vec<TarPayloadLocator>,
    ) {
        let mut manifest_bytes = vec![0u8; manifest_size as usize];
        if read_exact_at(archive_file, manifest_offset, &mut manifest_bytes).is_err() {
            return;
        }
        let Ok(manifests) = serde_json::from_slice::<Vec<OciManifestRecord>>(&manifest_bytes)
        else {
            return;
        };
        let Some(manifest) = manifests.into_iter().find(|m| !m.layers.is_empty()) else {
            return;
        };

        let layer_spans: Vec<(u64, u64)> = manifest
            .layers
            .iter()
            .filter_map(|layer_raw| {
                let layer_norm = normalize_archive_path(layer_raw).ok()?;
                outer_file_spans.get(&layer_norm).copied()
            })
            .collect();

        // Parse all independent uncompressed OCI layers in parallel across CPU cores (1 handle
        // per layer to avoid Windows synchronous FILE_OBJECT lock contention), then merge
        // sequentially in exact bottom-to-top layer order.
        let parsed_layers: Vec<Option<(Vec<OciLayerOp>, Vec<OciLayerOp>)>> = layer_spans
            .par_iter()
            .map(|&(offset, size)| Self::parse_single_oci_layer(archive_path, offset, size))
            .collect();

        let total_hint: usize = parsed_layers
            .iter()
            .flatten()
            .map(|(_, upserts)| upserts.len())
            .sum();
        let mut merged: FastPathMap<OciMergedEntry> = FastPathMap::with_capacity_and_hasher(
            total_hint.min(MAX_OCI_ROOTFS_ENTRIES),
            Default::default(),
        );

        for parsed in parsed_layers.into_iter().flatten() {
            let (whiteouts, upserts) = parsed;

            // Apply all whiteouts against lower layers FIRST (OCI image layer spec).
            if !whiteouts.is_empty() {
                let mut dir_prefixes: Vec<String> = Vec::new();
                for op in whiteouts {
                    match op {
                        OciLayerOp::OpaqueDir { parent } => {
                            if parent.is_empty() {
                                merged.clear();
                            } else {
                                dir_prefixes.push(format!("{parent}/"));
                            }
                        }
                        OciLayerOp::Whiteout { target } => {
                            let removed = merged.remove(&target);
                            if removed.as_ref().is_none_or(|e| e.is_dir) {
                                dir_prefixes.push(format!("{target}/"));
                            }
                        }
                        OciLayerOp::Upsert { .. } => {}
                    }
                }
                remove_oci_prefixes_batch(&mut merged, &dir_prefixes);
            }

            // Apply this layer's entries on top of the merged tree.
            let mut replaced_dir_prefixes: Vec<String> = Vec::new();
            for op in upserts {
                if let OciLayerOp::Upsert {
                    path,
                    is_dir,
                    mut size,
                    modified,
                    permissions,
                    mut data_offset,
                    hardlink_target,
                } = op
                {
                    if merged.len() >= MAX_OCI_ROOTFS_ENTRIES && !merged.contains_key(&path) {
                        continue;
                    }
                    if let Some(link_path) = hardlink_target
                        && let Some(target_entry) = merged.get(&link_path)
                        && !target_entry.is_dir
                    {
                        size = target_entry.size;
                        data_offset = target_entry.data_offset;
                    }
                    let entry_val = OciMergedEntry {
                        is_dir,
                        size,
                        modified,
                        permissions,
                        data_offset,
                    };
                    match merged.entry(path) {
                        std::collections::hash_map::Entry::Occupied(mut occ) => {
                            if !is_dir && occ.get().is_dir {
                                replaced_dir_prefixes.push(format!("{}/", occ.key()));
                            }
                            occ.insert(entry_val);
                        }
                        std::collections::hash_map::Entry::Vacant(vac) => {
                            vac.insert(entry_val);
                        }
                    }
                }
            }
            remove_oci_prefixes_batch(&mut merged, &replaced_dir_prefixes);
        }

        if merged.is_empty() {
            return;
        }

        tree_entries.reserve(merged.len() + 1);
        locators.reserve(merged.len() + 1);

        let rootfs_id = locators.len();
        locators.push(TarPayloadLocator {
            size: 0,
            data_offset: None,
            single_file_fallback: false,
        });
        tree_entries.push((
            ArchiveEntryInfo {
                path: OCI_ROOTFS_DIR.to_string(),
                is_dir: true,
                size: 0,
                modified: None,
                permissions: Some(0o755),
            },
            rootfs_id,
        ));

        for (rel_path, entry) in merged {
            let mut full_path = String::with_capacity(OCI_ROOTFS_DIR.len() + 1 + rel_path.len());
            full_path.push_str(OCI_ROOTFS_DIR);
            full_path.push('/');
            full_path.push_str(&rel_path);
            let id = locators.len();
            locators.push(TarPayloadLocator {
                size: entry.size,
                data_offset: entry.data_offset,
                single_file_fallback: false,
            });
            tree_entries.push((
                ArchiveEntryInfo {
                    path: full_path,
                    is_dir: entry.is_dir,
                    size: entry.size,
                    modified: entry.modified,
                    permissions: entry.permissions,
                },
                id,
            ));
        }
    }

    fn index_compressed_stream(
        archive_path: &Path,
        compression: TarCompression,
        archive_mtime: Option<SystemTime>,
    ) -> VfsResult<(CachedTarIndex, usize)> {
        let mut decompressor = Self::open_decompressor(archive_path, compression)?;
        let first_block = read_up_to(&mut decompressor, 512)
            .map_err(|e| VfsError::Archive(format!("{}: {e}", archive_path.display())))?;

        if first_block.len() >= 512 && is_valid_tar_header(&first_block) {
            let chained = Cursor::new(first_block).chain(decompressor);
            let mut archive = tar::Archive::new(chained);
            let iter = archive
                .entries()
                .map_err(|e| VfsError::Archive(format!("{}: {e}", archive_path.display())))?;

            let mut tree_entries = Vec::new();
            let mut locators = Vec::new();
            for entry_res in iter {
                let entry = entry_res
                    .map_err(|e| VfsError::Archive(format!("{}: {e}", archive_path.display())))?;
                let header = entry.header();
                let entry_type = header.entry_type();
                if entry_type.is_pax_global_extensions()
                    || entry_type.is_pax_local_extensions()
                    || entry_type.is_gnu_longname()
                    || entry_type.is_gnu_longlink()
                {
                    continue;
                }
                let raw_path = decode_zip_entry_name(entry.path_bytes().as_ref());
                let norm = normalize_archive_path(&raw_path)?;
                if norm.is_empty() {
                    continue;
                }
                let is_dir = entry_type.is_dir() || raw_path.ends_with('/');
                let size = if is_dir { 0 } else { entry.size() };
                let modified = header
                    .mtime()
                    .ok()
                    .and_then(|secs| DateTime::<Utc>::from_timestamp(secs as i64, 0));
                let permissions = header.mode().ok();
                let id = locators.len();
                locators.push(TarPayloadLocator {
                    size,
                    data_offset: None,
                    single_file_fallback: false,
                });
                tree_entries.push((
                    ArchiveEntryInfo {
                        path: norm,
                        is_dir,
                        size,
                        modified,
                        permissions,
                    },
                    id,
                ));
            }

            let tree = VirtualTreeIndex::from_entries(tree_entries);
            let weight = tree.estimated_bytes()
                + locators.capacity() * std::mem::size_of::<TarPayloadLocator>()
                + 256;
            return Ok((
                CachedTarIndex {
                    archive_mtime,
                    compression,
                    file: None,
                    tree,
                    locators,
                },
                weight,
            ));
        }

        // Single-file compressed stream fallback (e.g. `index.html.gz`, `app.js.gz`, `dump.sql.gz`).
        let mut total_size = first_block.len() as u64;
        let mut scratch = [0u8; 64 * 1024];
        loop {
            let n = decompressor
                .read(&mut scratch)
                .map_err(|e| VfsError::Archive(format!("{}: {e}", archive_path.display())))?;
            if n == 0 {
                break;
            }
            total_size = total_size.saturating_add(n as u64);
            if total_size > MAX_TAR_SINGLE_READ_BYTES {
                return Err(VfsError::Archive(format!(
                    "compressed stream '{}' exceeds maximum single-file size cap ({} bytes)",
                    archive_path.display(),
                    MAX_TAR_SINGLE_READ_BYTES
                )));
            }
        }

        let inner_name = strip_compression_suffix(archive_path, compression);
        let modified = archive_mtime.map(DateTime::<Utc>::from);
        let info = ArchiveEntryInfo {
            path: inner_name,
            is_dir: false,
            size: total_size,
            modified,
            permissions: None,
        };
        let tree = VirtualTreeIndex::from_entries(vec![(info, 0)]);
        let weight = tree.estimated_bytes() + 256;
        Ok((
            CachedTarIndex {
                archive_mtime,
                compression,
                file: None,
                tree,
                locators: vec![TarPayloadLocator {
                    size: total_size,
                    data_offset: None,
                    single_file_fallback: true,
                }],
            },
            weight,
        ))
    }

    fn load_index(&self, archive_path: &Path) -> VfsResult<Arc<CachedTarIndex>> {
        let meta = fs::metadata(archive_path)
            .map_err(|e| VfsError::from_io(archive_path.display().to_string(), e))?;
        let mtime = meta.modified().ok();
        let len = meta.len();

        self.cache.get_or_load(archive_path, mtime, len, || {
            let compression = detect_tar_compression(archive_path)?;
            match compression {
                TarCompression::None => Self::index_uncompressed_tar(archive_path, mtime, len),
                compressed => Self::index_compressed_stream(archive_path, compressed, mtime),
            }
        })
    }
}

impl VfsProvider for TarFs {
    fn scheme(&self) -> VfsScheme {
        VfsScheme::Tar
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
            supports_streaming_read: true,
        }
    }

    fn list_dir(&self, uri: &VfsUri) -> VfsResult<Vec<VfsDirEntry>> {
        let (archive, inner) = Self::extract(uri)?;
        let index = self.load_index(archive)?;
        index
            .tree
            .list_dir(inner, |child| VfsUri::tar(archive, child), false)
    }

    fn walk_flat(&self, root: &VfsUri) -> Option<VfsResult<Vec<(String, VfsDirEntry)>>> {
        let (archive, inner) = match Self::extract(root) {
            Ok(v) => v,
            Err(e) => return Some(Err(e)),
        };
        let index = match self.load_index(archive) {
            Ok(idx) => idx,
            Err(e) => return Some(Err(e)),
        };
        Some(
            index
                .tree
                .walk_flat(inner, |child| VfsUri::tar(archive, child), false),
        )
    }

    fn batch_hash_blake3(
        &self,
        root: &VfsUri,
        rel_paths: &[String],
        cancel: &Arc<AtomicBool>,
    ) -> Option<VfsResult<HashMap<String, [u8; 32]>>> {
        let (archive, root_inner) = match Self::extract(root) {
            Ok(v) => v,
            Err(e) => return Some(Err(e)),
        };
        let index = match self.load_index(archive) {
            Ok(idx) => idx,
            Err(e) => return Some(Err(e)),
        };
        // Uncompressed TAR: 1 index lookup, 0 per-file `fs::metadata` / `CreateFileW`,
        // hardlink `(offset, size)` dedup, LPT size-descending scheduling, and Rayon parallelism!
        if index.compression == TarCompression::None {
            if rel_paths.is_empty() {
                return Some(Ok(HashMap::new()));
            }
            let file = index.file.as_ref()?;
            let res = (|| -> VfsResult<HashMap<String, [u8; 32]>> {
                let root_prefix = normalize_archive_path(root_inner)?;
                let mut rel_spans: Vec<(String, u64, u64)> = Vec::with_capacity(rel_paths.len());
                let mut unique_set: HashSet<(u64, u64)> = HashSet::with_capacity(rel_paths.len());
                let mut unique_spans: Vec<(u64, u64)> = Vec::with_capacity(rel_paths.len());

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
                    if index.tree.is_dir(&full_path) == Some(false)
                        && let Some(entry_id) = index.tree.entry_id(&full_path)
                    {
                        let loc = index.locators[entry_id];
                        if let Some(offset) = loc.data_offset {
                            rel_spans.push((rel.clone(), offset, loc.size));
                            if unique_set.insert((offset, loc.size)) {
                                unique_spans.push((offset, loc.size));
                            }
                        }
                    }
                }
                if unique_spans.is_empty() {
                    return Ok(HashMap::new());
                }

                // LPT scheduling: start largest OCI blobs first so Rayon workers never stall on a tail straggler.
                unique_spans.sort_unstable_by_key(|a| std::cmp::Reverse(a.1));

                let hashed_spans: Vec<((u64, u64), Option<[u8; 32]>)> = unique_spans
                    .par_iter()
                    .map_init(
                        || (File::open(archive).ok(), vec![0u8; 256 * 1024]),
                        |(worker_file, scratch), &(offset, size)| {
                            let file_ref = worker_file.as_ref().unwrap_or(file);
                            let digest =
                                hash_file_section_blake3(file_ref, offset, size, scratch, cancel)?;
                            Ok(((offset, size), digest))
                        },
                    )
                    .collect::<VfsResult<Vec<_>>>()?;

                let mut span_hashes: HashMap<(u64, u64), [u8; 32]> =
                    HashMap::with_capacity(unique_spans.len());
                for (span, digest_opt) in hashed_spans {
                    if let Some(digest) = digest_opt {
                        span_hashes.insert(span, digest);
                    }
                }

                let mut results: HashMap<String, [u8; 32]> = HashMap::with_capacity(rel_spans.len());
                for (rel, offset, size) in rel_spans {
                    if let Some(&digest) = span_hashes.get(&(offset, size)) {
                        results.insert(rel, digest);
                    }
                }
                Ok(results)
            })();
            return Some(res);
        }
        if rel_paths.is_empty() {
            return Some(Ok(HashMap::new()));
        }

        let res = (|| -> VfsResult<HashMap<String, [u8; 32]>> {
            let root_prefix = normalize_archive_path(root_inner)?;
            let mut wanted: FastPathMap<String> =
                FastPathMap::with_capacity_and_hasher(rel_paths.len(), Default::default());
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

            let mut results: HashMap<String, [u8; 32]> = HashMap::with_capacity(wanted.len());
            let mut scratch = vec![0u8; 64 * 1024];

            // Single-file compressed stream fallback (e.g., `dump.sql.gz`).
            if index.locators.len() == 1 && index.locators[0].single_file_fallback {
                let inner_name = strip_compression_suffix(archive, index.compression);
                if let Some(rel_path) = wanted.remove(&inner_name) {
                    let mut reader = Self::open_decompressor(archive, index.compression)?;
                    let mut hasher = blake3::Hasher::new();
                    loop {
                        if cancel.load(Ordering::Relaxed) {
                            return Err(VfsError::Cancelled);
                        }
                        let n = reader
                            .read(&mut scratch)
                            .map_err(|e| VfsError::from_io(archive.display().to_string(), e))?;
                        if n == 0 {
                            break;
                        }
                        hasher.update(&scratch[..n]);
                    }
                    results.insert(rel_path, *hasher.finalize().as_bytes());
                }
                return Ok(results);
            }

            // Single sequential decompression pass across the compressed TAR stream.
            let decompressor = Self::open_decompressor(archive, index.compression)?;
            let mut tar_archive = tar::Archive::new(decompressor);
            let iter = tar_archive
                .entries()
                .map_err(|e| VfsError::Archive(format!("{}: {e}", archive.display())))?;

            for entry_res in iter {
                if cancel.load(Ordering::Relaxed) {
                    return Err(VfsError::Cancelled);
                }
                let mut entry = entry_res
                    .map_err(|e| VfsError::Archive(format!("{}: {e}", archive.display())))?;
                let entry_type = entry.header().entry_type();
                if entry_type.is_pax_global_extensions()
                    || entry_type.is_pax_local_extensions()
                    || entry_type.is_gnu_longname()
                    || entry_type.is_gnu_longlink()
                    || entry_type.is_dir()
                {
                    continue;
                }
                let raw_path = decode_zip_entry_name(entry.path_bytes().as_ref());
                let norm = normalize_archive_path(&raw_path)?;
                if let Some(rel_path) = wanted.remove(&norm) {
                    let mut hasher = blake3::Hasher::new();
                    loop {
                        if cancel.load(Ordering::Relaxed) {
                            return Err(VfsError::Cancelled);
                        }
                        let n = entry
                            .read(&mut scratch)
                            .map_err(|e| VfsError::from_io(archive.display().to_string(), e))?;
                        if n == 0 {
                            break;
                        }
                        hasher.update(&scratch[..n]);
                    }
                    results.insert(rel_path, *hasher.finalize().as_bytes());
                    if wanted.is_empty() {
                        break;
                    }
                }
            }

            Ok(results)
        })();

        Some(res)
    }

    fn stat(&self, uri: &VfsUri) -> VfsResult<VfsMetadata> {
        let (archive, inner) = Self::extract(uri)?;
        let index = self.load_index(archive)?;
        let archive_mtime = index.archive_mtime.map(DateTime::<Utc>::from);
        index.tree.stat(inner, archive_mtime, false)
    }

    fn open_read(&self, uri: &VfsUri) -> VfsResult<Box<dyn Read + Send>> {
        let (archive, inner) = Self::extract(uri)?;
        let target = normalize_archive_path(inner)?;
        if target.is_empty() {
            return Err(VfsError::NotAFile(uri.to_string()));
        }

        let index = self.load_index(archive)?;
        let Some(is_dir) = index.tree.is_dir(&target) else {
            return Err(VfsError::NotFound(uri.to_string()));
        };
        if is_dir {
            return Err(VfsError::NotAFile(uri.to_string()));
        }

        if let Some(entry_id) = index.tree.entry_id(&target) {
            let loc = index.locators[entry_id];
            if loc.size == 0 && loc.data_offset.is_some() {
                return Ok(Box::new(io::empty()));
            }
            if let (Some(offset), Some(file)) = (loc.data_offset, &index.file) {
                return Ok(Box::new(SectionReader::new(
                    Arc::clone(file),
                    offset,
                    loc.size,
                )));
            }
            if loc.single_file_fallback {
                return Self::open_decompressor(archive, index.compression);
            }
        }

        // Compressed TAR archive fallback.
        let bytes = self.read_bytes(uri)?;
        Ok(Box::new(Cursor::new(bytes)))
    }

    fn read_bytes(&self, uri: &VfsUri) -> VfsResult<Vec<u8>> {
        let (archive, inner) = Self::extract(uri)?;
        let target = normalize_archive_path(inner)?;
        if target.is_empty() {
            return Err(VfsError::NotAFile(uri.to_string()));
        }

        let index = self.load_index(archive)?;
        let Some(is_dir) = index.tree.is_dir(&target) else {
            return Err(VfsError::NotFound(uri.to_string()));
        };
        if is_dir {
            return Err(VfsError::NotAFile(uri.to_string()));
        }

        if let Some(entry_id) = index.tree.entry_id(&target) {
            let loc = index.locators[entry_id];
            if loc.size == 0 && loc.data_offset.is_some() {
                return Ok(Vec::new());
            }
            if let (Some(offset), Some(file)) = (loc.data_offset, &index.file) {
                if loc.size <= 16 * 1024 * 1024 {
                    let mut buf = vec![0u8; loc.size as usize];
                    read_exact_at(file, offset, &mut buf)
                        .map_err(|e| VfsError::from_io(uri.to_string(), e))?;
                    return Ok(buf);
                }
                let mut reader = SectionReader::new(Arc::clone(file), offset, loc.size);
                let mut buf = Vec::with_capacity(16 * 1024 * 1024);
                reader
                    .read_to_end(&mut buf)
                    .map_err(|e| VfsError::from_io(uri.to_string(), e))?;
                return Ok(buf);
            }
            if loc.single_file_fallback {
                let reader = Self::open_decompressor(archive, index.compression)?;
                let mut buf = Vec::with_capacity(loc.size.min(16 * 1024 * 1024) as usize);
                reader
                    .take(MAX_TAR_SINGLE_READ_BYTES + 1)
                    .read_to_end(&mut buf)
                    .map_err(|e| VfsError::from_io(uri.to_string(), e))?;
                if buf.len() as u64 > MAX_TAR_SINGLE_READ_BYTES {
                    return Err(VfsError::Archive(format!(
                        "compressed stream '{}' exceeds read limit ({} bytes)",
                        archive.display(),
                        MAX_TAR_SINGLE_READ_BYTES
                    )));
                }
                return Ok(buf);
            }
        }

        // Compressed multi-entry TAR fallback: stream once and stop immediately upon finding target.
        let decompressor = Self::open_decompressor(archive, index.compression)?;
        let mut tar_archive = tar::Archive::new(decompressor);
        let iter = tar_archive
            .entries()
            .map_err(|e| VfsError::Archive(format!("{}: {e}", archive.display())))?;
        let mut matched: Option<Vec<u8>> = None;
        for entry_res in iter {
            let mut entry = entry_res
                .map_err(|e| VfsError::Archive(format!("{}: {e}", archive.display())))?;
            let entry_type = entry.header().entry_type();
            if entry_type.is_pax_global_extensions()
                || entry_type.is_pax_local_extensions()
                || entry_type.is_gnu_longname()
                || entry_type.is_gnu_longlink()
            {
                continue;
            }
            let raw_path = decode_zip_entry_name(entry.path_bytes().as_ref());
            let norm = normalize_archive_path(&raw_path)?;
            if norm == target {
                if entry_type.is_dir() {
                    return Err(VfsError::NotAFile(uri.to_string()));
                }
                let mut buf = Vec::with_capacity(entry.size().min(16 * 1024 * 1024) as usize);
                entry
                    .read_to_end(&mut buf)
                    .map_err(|e| VfsError::from_io(uri.to_string(), e))?;
                matched = Some(buf);
                break;
            }
        }
        matched.ok_or_else(|| VfsError::NotFound(uri.to_string()))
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
