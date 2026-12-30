use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::{self, Read};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use chrono::{DateTime, Utc};
use ignore::{WalkBuilder, WalkState};
use lc_core::{
    ComparisonMode, ComparisonRules, EolPolicy, ItemStatus, ReportFolderEntry, VfsScheme, VfsUri,
};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};

use crate::error::{VfsError, VfsResult};
use crate::filter::{CompiledFilter, FilterPreset, ScanFilterConfig};
use crate::local::LocalFs;
use crate::provider::{VfsProvider, VfsRouter};

/// Metadata snapshot of one side (left or right) for a scanned file or directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileEntryInfo {
    pub relative_path: String,
    pub name: String,
    pub uri: VfsUri,
    pub is_dir: bool,
    pub size: u64,
    pub modified: Option<DateTime<Utc>>,
    pub blake3_hash: Option<[u8; 32]>,
}

/// Aggregated diff counters for a directory node or the entire comparison tree.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FolderDiffCounts {
    pub total_files: usize,
    pub total_dirs: usize,
    pub same: usize,
    pub left_only: usize,
    pub right_only: usize,
    pub left_newer: usize,
    pub right_newer: usize,
    pub different: usize,
    pub errors: usize,
    pub filtered: usize,
    pub total_left_bytes: u64,
    pub total_right_bytes: u64,
}

impl FolderDiffCounts {
    pub fn total_differences(&self) -> usize {
        self.left_only
            + self.right_only
            + self.left_newer
            + self.right_newer
            + self.different
            + self.errors
    }

    fn accumulate(&mut self, other: &Self) {
        self.total_files += other.total_files;
        self.total_dirs += other.total_dirs;
        self.same += other.same;
        self.left_only += other.left_only;
        self.right_only += other.right_only;
        self.left_newer += other.left_newer;
        self.right_newer += other.right_newer;
        self.different += other.different;
        self.errors += other.errors;
        self.filtered += other.filtered;
        self.total_left_bytes += other.total_left_bytes;
        self.total_right_bytes += other.total_right_bytes;
    }
}

/// Hierarchical folder comparison tree node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FolderDiffNode {
    pub name: String,
    pub relative_path: String,
    pub is_dir: bool,
    pub status: ItemStatus,
    pub left: Option<FileEntryInfo>,
    pub right: Option<FileEntryInfo>,
    pub detail: String,
    pub children: Vec<FolderDiffNode>,
    pub counts: FolderDiffCounts,
}

impl FolderDiffNode {
    /// Flatten this tree into virtualized table rows ordered depth-first.
    pub fn flatten(&self) -> Vec<FlattenedDiffRow> {
        let mut rows = Vec::new();
        for child in &self.children {
            flatten_recursive(child, 0, &mut rows);
        }
        rows
    }

    /// Find a descendant node by canonical `/`-separated relative path.
    pub fn find_by_path(&self, rel_path: &str) -> Option<&Self> {
        let clean = rel_path.replace('\\', "/").trim_matches('/').to_string();
        if clean.is_empty() {
            return Some(self);
        }
        let mut current = self;
        for segment in clean.split('/') {
            current = current.children.iter().find(|c| c.name == segment)?;
        }
        Some(current)
    }
}

fn flatten_recursive(node: &FolderDiffNode, depth: usize, out: &mut Vec<FlattenedDiffRow>) {
    out.push(FlattenedDiffRow {
        depth,
        name: node.name.clone(),
        relative_path: node.relative_path.clone(),
        is_dir: node.is_dir,
        status: node.status,
        left_size: node.left.as_ref().map(|l| l.size),
        right_size: node.right.as_ref().map(|r| r.size),
        left_modified: node.left.as_ref().and_then(|l| l.modified),
        right_modified: node.right.as_ref().and_then(|r| r.modified),
        left_uri: node.left.as_ref().map(|l| l.uri.clone()),
        right_uri: node.right.as_ref().map(|r| r.uri.clone()),
        detail: node.detail.clone(),
        has_children: !node.children.is_empty(),
    });
    for child in &node.children {
        flatten_recursive(child, depth + 1, out);
    }
}

/// Flattened row representation suitable for virtualized UI lists and report export.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlattenedDiffRow {
    pub depth: usize,
    pub name: String,
    pub relative_path: String,
    pub is_dir: bool,
    pub status: ItemStatus,
    pub left_size: Option<u64>,
    pub right_size: Option<u64>,
    pub left_modified: Option<DateTime<Utc>>,
    pub right_modified: Option<DateTime<Utc>>,
    pub left_uri: Option<VfsUri>,
    pub right_uri: Option<VfsUri>,
    pub detail: String,
    pub has_children: bool,
}

/// Current stage of a folder scan & comparison operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanPhase {
    Collecting,
    Comparing,
    BuildingTree,
    Completed,
}

/// Live progress update reported during folder scanning and comparison.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanProgress {
    pub phase: ScanPhase,
    pub scanned_entries: usize,
    pub compared_items: usize,
    pub total_items: usize,
    pub current_path: Option<String>,
}

/// Complete options governing parallel folder scanning, filtering, and comparison.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScanOptions {
    pub rules: ComparisonRules,
    pub filter: ScanFilterConfig,
}

impl Default for ScanOptions {
    fn default() -> Self {
        let rules = ComparisonRules::default();
        let filter = ScanFilterConfig::from_comparison_rules(&rules);
        Self { rules, filter }
    }
}

impl ScanOptions {
    /// Build `ScanOptions` from `lc_core::ComparisonRules`.
    pub fn from_rules(rules: ComparisonRules) -> Self {
        let filter = ScanFilterConfig::from_comparison_rules(&rules);
        Self { rules, filter }
    }

    pub fn with_mode(mut self, mode: ComparisonMode) -> Self {
        self.rules.mode = mode;
        self
    }

    pub fn with_preset(mut self, preset: FilterPreset) -> Self {
        self.filter.preset = preset;
        self
    }

    pub fn with_gitignore(mut self, respect: bool) -> Self {
        self.rules.respect_gitignore = respect;
        self.filter.respect_gitignore = respect;
        self
    }

    pub fn with_timestamp_tolerance_secs(mut self, secs: u64) -> Self {
        self.rules.timestamp_tolerance_secs = secs;
        self
    }
}

/// Output of comparing two folders across any combination of VFS providers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FolderCompareResult {
    pub left_root: VfsUri,
    pub right_root: VfsUri,
    pub root: FolderDiffNode,
    pub rows: Vec<FlattenedDiffRow>,
    pub counts: FolderDiffCounts,
    pub elapsed_ms: u128,
}

impl FolderCompareResult {
    /// Convert flattened rows into `lc_core::ReportFolderEntry` items for HTML/Markdown/JSON reports.
    pub fn to_report_entries(&self) -> Vec<ReportFolderEntry> {
        self.rows
            .iter()
            .filter(|r| !r.is_dir)
            .map(|r| ReportFolderEntry {
                relative_path: r.relative_path.clone(),
                status: r.status,
                left_size: r.left_size,
                right_size: r.right_size,
                detail: r.detail.clone(),
            })
            .collect()
    }
}

/// Convenience helper comparing two URIs using a single [`VfsRouter`] (supports cross-scheme
/// comparisons such as `file://` vs `zip://` or `git://` vs `file://`, and automatically
/// promotes local archive files — including extensionless OCI/TAR blobs detected by magic bytes —
/// into their virtual archive roots).
pub fn compare_folders_with_router<F>(
    left_root: &VfsUri,
    right_root: &VfsUri,
    router: &VfsRouter,
    options: &ScanOptions,
    progress: F,
    cancel: &Arc<AtomicBool>,
) -> VfsResult<FolderCompareResult>
where
    F: Fn(&ScanProgress) + Sync,
{
    let left_promoted = crate::archive::promote_archive_uri(left_root);
    let right_promoted = crate::archive::promote_archive_uri(right_root);
    compare_folders(
        &left_promoted,
        &right_promoted,
        router,
        router,
        options,
        progress,
        cancel,
    )
}

/// Parallel folder scanner and comparator supporting all 3 [`ComparisonMode`] strategies,
/// `.gitignore`, glob/regex filters, presets, progress reporting, and cancellation.
pub fn compare_folders<F>(
    left_root: &VfsUri,
    right_root: &VfsUri,
    left_vfs: &dyn VfsProvider,
    right_vfs: &dyn VfsProvider,
    options: &ScanOptions,
    progress: F,
    cancel: &Arc<AtomicBool>,
) -> VfsResult<FolderCompareResult>
where
    F: Fn(&ScanProgress) + Sync,
{
    let start = Instant::now();
    let compiled_filter = options.filter.compile()?;

    if cancel.load(Ordering::Relaxed) {
        return Err(VfsError::Cancelled);
    }

    let scanned_counter = AtomicUsize::new(0);
    progress(&ScanProgress {
        phase: ScanPhase::Collecting,
        scanned_entries: 0,
        compared_items: 0,
        total_items: 0,
        current_path: None,
    });

    // Scan left and right roots concurrently.
    let (left_scan_res, right_scan_res) = rayon::join(
        || scan_tree(left_root, left_vfs, &compiled_filter, &scanned_counter, cancel),
        || scan_tree(right_root, right_vfs, &compiled_filter, &scanned_counter, cancel),
    );

    if cancel.load(Ordering::Relaxed) {
        return Err(VfsError::Cancelled);
    }

    let left_scan = left_scan_res?;
    let right_scan = right_scan_res?;

    let mut all_file_paths: BTreeSet<String> = BTreeSet::new();
    for path in left_scan.files.keys() {
        all_file_paths.insert(path.clone());
    }
    for path in right_scan.files.keys() {
        all_file_paths.insert(path.clone());
    }

    let file_paths: Vec<String> = all_file_paths.into_iter().collect();
    let total_items = file_paths.len();
    let scanned_entries = scanned_counter.load(Ordering::Relaxed);

    progress(&ScanProgress {
        phase: ScanPhase::Comparing,
        scanned_entries,
        compared_items: 0,
        total_items,
        current_path: None,
    });

    let compared_counter = AtomicUsize::new(0);
    let progress_stride = (total_items / 64).max(1);

    // Single-pass batch BLAKE3 hashing hook for sequential/solid archives (compressed TAR, 7z,
    // RAR) before the per-file comparison loop. Runs Left and Right concurrently via `rayon::join`.
    let (left_prehashed, right_prehashed) =
        if options.rules.mode == ComparisonMode::BinaryBlake3 {
            let same_size_paths: Vec<String> = file_paths
                .iter()
                .filter(|p| {
                    matches!(
                        (left_scan.files.get(p.as_str()), right_scan.files.get(p.as_str())),
                        (Some(l), Some(r)) if l.size == r.size
                    )
                })
                .cloned()
                .collect();

            if same_size_paths.is_empty() {
                (HashMap::new(), HashMap::new())
            } else {
                let (left_batch_opt, right_batch_opt) = rayon::join(
                    || left_vfs.batch_hash_blake3(left_root, &same_size_paths, cancel),
                    || right_vfs.batch_hash_blake3(right_root, &same_size_paths, cancel),
                );
                let left_map = match left_batch_opt {
                    Some(Ok(m)) => m,
                    Some(Err(VfsError::Cancelled)) => return Err(VfsError::Cancelled),
                    Some(Err(_)) | None => HashMap::new(),
                };
                let right_map = match right_batch_opt {
                    Some(Ok(m)) => m,
                    Some(Err(VfsError::Cancelled)) => return Err(VfsError::Cancelled),
                    Some(Err(_)) | None => HashMap::new(),
                };
                (left_map, right_map)
            }
        } else {
            (HashMap::new(), HashMap::new())
        };

    if cancel.load(Ordering::Relaxed) {
        return Err(VfsError::Cancelled);
    }

    let compared_files: VfsResult<Vec<ComparedFile>> = file_paths
        .par_iter()
        .map(|rel_path| {
            if cancel.load(Ordering::Relaxed) {
                return Err(VfsError::Cancelled);
            }

            let left_entry = left_scan.files.get(rel_path).cloned();
            let right_entry = right_scan.files.get(rel_path).cloned();
            let right_is_dir = right_scan.dirs.contains_key(rel_path);
            let left_is_dir = left_scan.dirs.contains_key(rel_path);
            let left_hash_hint = left_prehashed.get(rel_path).copied();
            let right_hash_hint = right_prehashed.get(rel_path).copied();

            let result = compare_single_entry(
                rel_path,
                left_entry,
                right_entry,
                left_is_dir,
                right_is_dir,
                left_hash_hint,
                right_hash_hint,
                left_vfs,
                right_vfs,
                &options.rules,
                cancel,
            )?;

            let done = compared_counter.fetch_add(1, Ordering::Relaxed) + 1;
            if done.is_multiple_of(progress_stride) || done == total_items {
                progress(&ScanProgress {
                    phase: ScanPhase::Comparing,
                    scanned_entries,
                    compared_items: done,
                    total_items,
                    current_path: Some(rel_path.clone()),
                });
            }

            Ok(result)
        })
        .collect();

    let compared_files = compared_files?;

    if cancel.load(Ordering::Relaxed) {
        return Err(VfsError::Cancelled);
    }

    progress(&ScanProgress {
        phase: ScanPhase::BuildingTree,
        scanned_entries,
        compared_items: total_items,
        total_items,
        current_path: None,
    });

    let filtered_count = left_scan.filtered_count + right_scan.filtered_count;
    let mut root = build_diff_tree(
        left_root,
        right_root,
        &left_scan.dirs,
        &right_scan.dirs,
        compared_files,
        filtered_count,
    );
    rollup_tree_stats(&mut root);
    let rows = root.flatten();
    let counts = root.counts.clone();

    progress(&ScanProgress {
        phase: ScanPhase::Completed,
        scanned_entries,
        compared_items: total_items,
        total_items,
        current_path: None,
    });

    Ok(FolderCompareResult {
        left_root: left_root.clone(),
        right_root: right_root.clone(),
        root,
        rows,
        counts,
        elapsed_ms: start.elapsed().as_millis(),
    })
}

/// Compute a streaming BLAKE3 digest for a VFS file without buffering the entire file in memory.
pub fn hash_vfs_file_blake3(
    provider: &dyn VfsProvider,
    uri: &VfsUri,
    cancel: &Arc<AtomicBool>,
) -> VfsResult<[u8; 32]> {
    hash_vfs_file_blake3_sized(provider, uri, None, cancel)
}

/// Threshold above which `compare_binary_blake3` hashes left and right files in parallel.
const PARALLEL_LR_HASH_THRESHOLD: u64 = 256 * 1024;
/// Stack buffer size used for small files to avoid heap allocations per file.
const SMALL_HASH_STACK_BUF: usize = 64 * 1024;
/// Streaming read buffer size for medium files.
const STREAM_HASH_BUF_SIZE: usize = 256 * 1024;
/// File size threshold above which `blake3::Hasher::update_rayon` accelerates contiguous chunks.
const RAYON_HASH_THRESHOLD: u64 = 2 * 1024 * 1024;
/// Contiguous chunk size fed to `blake3::Hasher::update_rayon` on large files.
const RAYON_HASH_CHUNK_SIZE: usize = 2 * 1024 * 1024;

fn hash_vfs_file_blake3_sized(
    provider: &dyn VfsProvider,
    uri: &VfsUri,
    size_hint: Option<u64>,
    cancel: &Arc<AtomicBool>,
) -> VfsResult<[u8; 32]> {
    let mut reader = provider.open_read(uri)?;
    let mut hasher = blake3::Hasher::new();

    if size_hint.is_some_and(|s| s <= SMALL_HASH_STACK_BUF as u64) {
        let mut buf = [0u8; SMALL_HASH_STACK_BUF];
        loop {
            if cancel.load(Ordering::Relaxed) {
                return Err(VfsError::Cancelled);
            }
            let n = match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(VfsError::from_io(uri.to_string(), e)),
            };
            hasher.update(&buf[..n]);
        }
        return Ok(*hasher.finalize().as_bytes());
    }

    if size_hint.is_some_and(|s| s >= RAYON_HASH_THRESHOLD) {
        let mut buf = vec![0u8; RAYON_HASH_CHUNK_SIZE];
        loop {
            let filled = fill_chunk_or_eof(&mut *reader, &mut buf, uri, cancel)?;
            if filled == 0 {
                break;
            }
            if filled >= STREAM_HASH_BUF_SIZE {
                hasher.update_rayon(&buf[..filled]);
            } else {
                hasher.update(&buf[..filled]);
            }
        }
        return Ok(*hasher.finalize().as_bytes());
    }

    let mut buf = vec![0u8; STREAM_HASH_BUF_SIZE];
    let mut total_read = 0u64;
    loop {
        if cancel.load(Ordering::Relaxed) {
            return Err(VfsError::Cancelled);
        }
        if total_read >= RAYON_HASH_THRESHOLD {
            buf.resize(RAYON_HASH_CHUNK_SIZE, 0);
            loop {
                let filled = fill_chunk_or_eof(&mut *reader, &mut buf, uri, cancel)?;
                if filled == 0 {
                    return Ok(*hasher.finalize().as_bytes());
                }
                if filled >= STREAM_HASH_BUF_SIZE {
                    hasher.update_rayon(&buf[..filled]);
                } else {
                    hasher.update(&buf[..filled]);
                }
            }
        }
        let n = match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(VfsError::from_io(uri.to_string(), e)),
        };
        total_read = total_read.saturating_add(n as u64);
        hasher.update(&buf[..n]);
    }

    Ok(*hasher.finalize().as_bytes())
}

fn fill_chunk_or_eof(
    reader: &mut dyn Read,
    buf: &mut [u8],
    uri: &VfsUri,
    cancel: &Arc<AtomicBool>,
) -> VfsResult<usize> {
    let mut filled = 0usize;
    while filled < buf.len() {
        if cancel.load(Ordering::Relaxed) {
            return Err(VfsError::Cancelled);
        }
        match reader.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(VfsError::from_io(uri.to_string(), e)),
        }
    }
    Ok(filled)
}

struct TreeScanOutput {
    files: HashMap<String, FileEntryInfo>,
    dirs: HashMap<String, FileEntryInfo>,
    filtered_count: usize,
}

fn scan_tree(
    root_uri: &VfsUri,
    provider: &dyn VfsProvider,
    filter: &CompiledFilter,
    scanned_counter: &AtomicUsize,
    cancel: &Arc<AtomicBool>,
) -> VfsResult<TreeScanOutput> {
    if let VfsUri::File { path } = root_uri
        && path.is_dir()
    {
        return scan_local_parallel(path, filter, scanned_counter, cancel);
    }

    // Fast path for indexed archive providers (`TarFs`, `ZipFs`, `SevenZFs`, `RarFs`):
    // 1 index load, 1 `fs::metadata`, zero recursive `list_dir` mutex/clone storms.
    if let Some(flat_res) = provider.walk_flat(root_uri) {
        let flat_entries = flat_res?;
        let mut files = HashMap::with_capacity(flat_entries.len());
        let mut dirs = HashMap::with_capacity(flat_entries.len() / 8 + 1);
        let mut filtered_count = 0usize;
        let mut scanned_local = 0usize;
        let mut skipped_prefix: Option<String> = None;

        for (rel_path, entry) in flat_entries {
            if cancel.load(Ordering::Relaxed) {
                return Err(VfsError::Cancelled);
            }
            if let Some(prefix) = &skipped_prefix {
                if rel_path.starts_with(prefix.as_str()) {
                    continue;
                }
                skipped_prefix = None;
            }

            if entry.metadata.is_dir() {
                if !filter.should_descend_dir(&rel_path, &entry.name, entry.metadata.is_hidden) {
                    filtered_count += 1;
                    skipped_prefix = Some(format!("{rel_path}/"));
                    continue;
                }
                scanned_local += 1;
                dirs.insert(
                    rel_path.clone(),
                    FileEntryInfo {
                        relative_path: rel_path,
                        name: entry.name,
                        uri: entry.uri,
                        is_dir: true,
                        size: 0,
                        modified: entry.metadata.modified,
                        blake3_hash: None,
                    },
                );
            } else {
                if !filter.matches_file(&rel_path, &entry.name, entry.metadata.is_hidden) {
                    filtered_count += 1;
                    continue;
                }
                scanned_local += 1;
                files.insert(
                    rel_path.clone(),
                    FileEntryInfo {
                        relative_path: rel_path,
                        name: entry.name,
                        uri: entry.uri,
                        is_dir: false,
                        size: entry.metadata.size,
                        modified: entry.metadata.modified,
                        blake3_hash: None,
                    },
                );
            }
        }

        scanned_counter.fetch_add(scanned_local, Ordering::Relaxed);
        return Ok(TreeScanOutput {
            files,
            dirs,
            filtered_count,
        });
    }

    let root_meta = provider.stat(root_uri)?;
    if !root_meta.is_dir() {
        return Err(VfsError::NotADirectory(root_uri.to_string()));
    }

    let files = Mutex::new(HashMap::new());
    let dirs = Mutex::new(HashMap::new());
    let filtered = AtomicUsize::new(0);
    let allow_parallel = !matches!(
        root_uri.scheme(),
        VfsScheme::Sftp | VfsScheme::Ftp | VfsScheme::WebDav | VfsScheme::S3
    );

    scan_vfs_dir_recursive(
        root_uri,
        "",
        provider,
        filter,
        allow_parallel,
        scanned_counter,
        &filtered,
        &files,
        &dirs,
        cancel,
    )?;

    Ok(TreeScanOutput {
        files: files.into_inner().unwrap_or_default(),
        dirs: dirs.into_inner().unwrap_or_default(),
        filtered_count: filtered.load(Ordering::Relaxed),
    })
}

fn scan_local_parallel(
    root: &Path,
    filter: &CompiledFilter,
    scanned_counter: &AtomicUsize,
    cancel: &Arc<AtomicBool>,
) -> VfsResult<TreeScanOutput> {
    let threads = rayon::current_num_threads().clamp(2, 8);
    let mut builder = WalkBuilder::new(root);
    builder
        .standard_filters(false)
        .git_ignore(filter.respect_gitignore)
        .git_exclude(filter.respect_gitignore)
        .require_git(false)
        .hidden(!filter.include_hidden)
        .follow_links(false)
        .threads(threads);

    let root_buf = root.to_path_buf();
    let filter_arc = Arc::new(filter.clone());
    let files_shared: Mutex<Vec<FileEntryInfo>> = Mutex::new(Vec::new());
    let dirs_shared: Mutex<Vec<FileEntryInfo>> = Mutex::new(Vec::new());
    let filtered_counter = AtomicUsize::new(0);
    let first_err: Mutex<Option<VfsError>> = Mutex::new(None);

    struct LocalBatchGuard<'a> {
        files: Vec<FileEntryInfo>,
        dirs: Vec<FileEntryInfo>,
        files_shared: &'a Mutex<Vec<FileEntryInfo>>,
        dirs_shared: &'a Mutex<Vec<FileEntryInfo>>,
    }

    impl Drop for LocalBatchGuard<'_> {
        fn drop(&mut self) {
            if !self.files.is_empty() {
                self.files_shared
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .append(&mut self.files);
            }
            if !self.dirs.is_empty() {
                self.dirs_shared
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .append(&mut self.dirs);
            }
        }
    }

    builder.build_parallel().run(|| {
        let root_ref = &root_buf;
        let filter_ref = &filter_arc;
        let filtered_ref = &filtered_counter;
        let err_ref = &first_err;
        let mut batch = LocalBatchGuard {
            files: Vec::with_capacity(256),
            dirs: Vec::with_capacity(64),
            files_shared: &files_shared,
            dirs_shared: &dirs_shared,
        };

        Box::new(move |entry_res| {
            if cancel.load(Ordering::Relaxed) {
                return WalkState::Quit;
            }

            let entry = match entry_res {
                Ok(e) => e,
                Err(err) => {
                    let mut guard = err_ref
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    if guard.is_none() {
                        *guard = Some(VfsError::Io {
                            path: root_ref.display().to_string(),
                            source: std::io::Error::other(err.to_string()),
                        });
                    }
                    return WalkState::Continue;
                }
            };

            if entry.depth() == 0 {
                return WalkState::Continue;
            }

            let path = entry.path();
            let Ok(rel) = path.strip_prefix(root_ref) else {
                return WalkState::Continue;
            };
            let rel_str = rel.to_string_lossy().replace('\\', "/");
            if rel_str.is_empty() {
                return WalkState::Continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            let Ok(meta_std) = entry.metadata() else {
                return WalkState::Continue;
            };
            let vfs_meta = LocalFs::metadata_from_std(path, &meta_std);

            if vfs_meta.is_dir() {
                if !filter_ref.should_descend_dir(&rel_str, &name, vfs_meta.is_hidden) {
                    filtered_ref.fetch_add(1, Ordering::Relaxed);
                    return WalkState::Skip;
                }
                scanned_counter.fetch_add(1, Ordering::Relaxed);
                batch.dirs.push(FileEntryInfo {
                    relative_path: rel_str,
                    name,
                    uri: VfsUri::from_local_path(path),
                    is_dir: true,
                    size: 0,
                    modified: vfs_meta.modified,
                    blake3_hash: None,
                });
                return WalkState::Continue;
            }

            if !filter_ref.matches_file(&rel_str, &name, vfs_meta.is_hidden) {
                filtered_ref.fetch_add(1, Ordering::Relaxed);
                return WalkState::Continue;
            }

            scanned_counter.fetch_add(1, Ordering::Relaxed);
            batch.files.push(FileEntryInfo {
                relative_path: rel_str,
                name,
                uri: VfsUri::from_local_path(path),
                is_dir: false,
                size: vfs_meta.size,
                modified: vfs_meta.modified,
                blake3_hash: None,
            });
            WalkState::Continue
        })
    });

    if cancel.load(Ordering::Relaxed) {
        return Err(VfsError::Cancelled);
    }

    if let Some(err) = first_err.into_inner().ok().flatten() {
        return Err(err);
    }

    let files_vec = files_shared.into_inner().unwrap_or_default();
    let dirs_vec = dirs_shared.into_inner().unwrap_or_default();

    let mut files = HashMap::with_capacity(files_vec.len());
    for f in files_vec {
        files.insert(f.relative_path.clone(), f);
    }
    let mut dirs = HashMap::with_capacity(dirs_vec.len());
    for d in dirs_vec {
        dirs.insert(d.relative_path.clone(), d);
    }

    Ok(TreeScanOutput {
        files,
        dirs,
        filtered_count: filtered_counter.load(Ordering::Relaxed),
    })
}

#[allow(clippy::too_many_arguments)]
fn scan_vfs_dir_recursive(
    dir_uri: &VfsUri,
    rel_prefix: &str,
    provider: &dyn VfsProvider,
    filter: &CompiledFilter,
    allow_parallel: bool,
    scanned_counter: &AtomicUsize,
    filtered_counter: &AtomicUsize,
    files: &Mutex<HashMap<String, FileEntryInfo>>,
    dirs: &Mutex<HashMap<String, FileEntryInfo>>,
    cancel: &Arc<AtomicBool>,
) -> VfsResult<()> {
    if cancel.load(Ordering::Relaxed) {
        return Err(VfsError::Cancelled);
    }

    let entries = provider.list_dir(dir_uri)?;
    let mut subdirs: Vec<(VfsUri, String)> = Vec::new();
    let mut local_files: Vec<FileEntryInfo> = Vec::new();
    let mut local_dirs: Vec<FileEntryInfo> = Vec::new();

    for entry in entries {
        if cancel.load(Ordering::Relaxed) {
            return Err(VfsError::Cancelled);
        }
        let rel_path = if rel_prefix.is_empty() {
            entry.name.clone()
        } else {
            format!("{rel_prefix}/{}", entry.name)
        };

        if entry.metadata.is_dir() {
            if !filter.should_descend_dir(&rel_path, &entry.name, entry.metadata.is_hidden) {
                filtered_counter.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            scanned_counter.fetch_add(1, Ordering::Relaxed);
            local_dirs.push(FileEntryInfo {
                relative_path: rel_path.clone(),
                name: entry.name.clone(),
                uri: entry.uri.clone(),
                is_dir: true,
                size: 0,
                modified: entry.metadata.modified,
                blake3_hash: None,
            });
            subdirs.push((entry.uri, rel_path));
        } else {
            if !filter.matches_file(&rel_path, &entry.name, entry.metadata.is_hidden) {
                filtered_counter.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            scanned_counter.fetch_add(1, Ordering::Relaxed);
            local_files.push(FileEntryInfo {
                relative_path: rel_path,
                name: entry.name,
                uri: entry.uri,
                is_dir: false,
                size: entry.metadata.size,
                modified: entry.metadata.modified,
                blake3_hash: None,
            });
        }
    }

    if !local_files.is_empty() {
        let mut guard = files.lock().unwrap_or_else(|p| p.into_inner());
        for f in local_files {
            guard.insert(f.relative_path.clone(), f);
        }
    }
    if !local_dirs.is_empty() {
        let mut guard = dirs.lock().unwrap_or_else(|p| p.into_inner());
        for d in local_dirs {
            guard.insert(d.relative_path.clone(), d);
        }
    }

    if allow_parallel && subdirs.len() > 1 {
        subdirs.par_iter().try_for_each(|(sub_uri, sub_rel)| {
            scan_vfs_dir_recursive(
                sub_uri,
                sub_rel,
                provider,
                filter,
                allow_parallel,
                scanned_counter,
                filtered_counter,
                files,
                dirs,
                cancel,
            )
        })?;
    } else {
        for (sub_uri, sub_rel) in &subdirs {
            scan_vfs_dir_recursive(
                sub_uri,
                sub_rel,
                provider,
                filter,
                allow_parallel,
                scanned_counter,
                filtered_counter,
                files,
                dirs,
                cancel,
            )?;
        }
    }

    Ok(())
}

struct ComparedFile {
    relative_path: String,
    status: ItemStatus,
    left: Option<FileEntryInfo>,
    right: Option<FileEntryInfo>,
    detail: String,
}

#[allow(clippy::too_many_arguments)]
fn compare_single_entry(
    rel_path: &str,
    mut left: Option<FileEntryInfo>,
    mut right: Option<FileEntryInfo>,
    left_is_dir: bool,
    right_is_dir: bool,
    left_prehashed: Option<[u8; 32]>,
    right_prehashed: Option<[u8; 32]>,
    left_vfs: &dyn VfsProvider,
    right_vfs: &dyn VfsProvider,
    rules: &ComparisonRules,
    cancel: &Arc<AtomicBool>,
) -> VfsResult<ComparedFile> {
    match (left.take(), right.take()) {
        (Some(l), None) => {
            if right_is_dir {
                Ok(ComparedFile {
                    relative_path: rel_path.to_string(),
                    status: ItemStatus::Different,
                    left: Some(l),
                    right: None,
                    detail: "Type mismatch: file on left, directory on right".into(),
                })
            } else {
                Ok(ComparedFile {
                    relative_path: rel_path.to_string(),
                    status: ItemStatus::LeftOnly,
                    left: Some(l),
                    right: None,
                    detail: "Left only".into(),
                })
            }
        }
        (None, Some(r)) => {
            if left_is_dir {
                Ok(ComparedFile {
                    relative_path: rel_path.to_string(),
                    status: ItemStatus::Different,
                    left: None,
                    right: Some(r),
                    detail: "Type mismatch: directory on left, file on right".into(),
                })
            } else {
                Ok(ComparedFile {
                    relative_path: rel_path.to_string(),
                    status: ItemStatus::RightOnly,
                    left: None,
                    right: Some(r),
                    detail: "Right only".into(),
                })
            }
        }
        (Some(mut l), Some(mut r)) => {
            let (status, detail) = match rules.mode {
                ComparisonMode::TimestampSize => compare_timestamp_size(&l, &r, rules),
                ComparisonMode::BinaryBlake3 => compare_binary_blake3(
                    &mut l,
                    &mut r,
                    left_prehashed,
                    right_prehashed,
                    left_vfs,
                    right_vfs,
                    rules,
                    cancel,
                )?,
                ComparisonMode::RulesBasedText => {
                    compare_rules_based_text(&l, &r, left_vfs, right_vfs, rules, cancel)?
                }
            };
            Ok(ComparedFile {
                relative_path: rel_path.to_string(),
                status,
                left: Some(l),
                right: Some(r),
                detail,
            })
        }
        (None, None) => Ok(ComparedFile {
            relative_path: rel_path.to_string(),
            status: ItemStatus::Equal,
            left: None,
            right: None,
            detail: String::new(),
        }),
    }
}

fn compare_timestamps(
    left: Option<DateTime<Utc>>,
    right: Option<DateTime<Utc>>,
    tolerance_secs: u64,
) -> std::cmp::Ordering {
    let (Some(lt), Some(rt)) = (left, right) else {
        return std::cmp::Ordering::Equal;
    };
    let delta = lt.signed_duration_since(rt).num_seconds();
    let tol = tolerance_secs as i64;
    if delta > tol {
        std::cmp::Ordering::Greater
    } else if delta < -tol {
        std::cmp::Ordering::Less
    } else {
        std::cmp::Ordering::Equal
    }
}

fn compare_timestamp_size(
    left: &FileEntryInfo,
    right: &FileEntryInfo,
    rules: &ComparisonRules,
) -> (ItemStatus, String) {
    let time_ord = compare_timestamps(left.modified, right.modified, rules.timestamp_tolerance_secs);
    match (left.size == right.size, time_ord) {
        (true, std::cmp::Ordering::Equal) => (ItemStatus::Equal, "Same size and timestamp".into()),
        (_, std::cmp::Ordering::Greater) => (ItemStatus::LeftNewer, "Left is newer".into()),
        (_, std::cmp::Ordering::Less) => (ItemStatus::RightNewer, "Right is newer".into()),
        (false, std::cmp::Ordering::Equal) => (
            ItemStatus::Different,
            format!("Size differs ({} vs {} bytes)", left.size, right.size),
        ),
    }
}

#[allow(clippy::too_many_arguments)]
fn compare_binary_blake3(
    left: &mut FileEntryInfo,
    right: &mut FileEntryInfo,
    left_prehashed: Option<[u8; 32]>,
    right_prehashed: Option<[u8; 32]>,
    left_vfs: &dyn VfsProvider,
    right_vfs: &dyn VfsProvider,
    rules: &ComparisonRules,
    cancel: &Arc<AtomicBool>,
) -> VfsResult<(ItemStatus, String)> {
    let time_ord = compare_timestamps(left.modified, right.modified, rules.timestamp_tolerance_secs);

    if left.size != right.size {
        return Ok(match time_ord {
            std::cmp::Ordering::Greater => (
                ItemStatus::LeftNewer,
                format!(
                    "Binary differs: size {} vs {} (left newer)",
                    left.size, right.size
                ),
            ),
            std::cmp::Ordering::Less => (
                ItemStatus::RightNewer,
                format!(
                    "Binary differs: size {} vs {} (right newer)",
                    left.size, right.size
                ),
            ),
            std::cmp::Ordering::Equal => (
                ItemStatus::BinaryDifferent,
                format!("Binary differs: size {} vs {}", left.size, right.size),
            ),
        });
    }

    let (left_res, right_res) =
        if left_prehashed.is_none() && right_prehashed.is_none() && left.size >= PARALLEL_LR_HASH_THRESHOLD {
            rayon::join(
                || hash_vfs_file_blake3_sized(left_vfs, &left.uri, Some(left.size), cancel),
                || hash_vfs_file_blake3_sized(right_vfs, &right.uri, Some(right.size), cancel),
            )
        } else {
            let l = match left_prehashed {
                Some(h) => Ok(h),
                None => hash_vfs_file_blake3_sized(left_vfs, &left.uri, Some(left.size), cancel),
            };
            let r = match right_prehashed {
                Some(h) => Ok(h),
                None => hash_vfs_file_blake3_sized(right_vfs, &right.uri, Some(right.size), cancel),
            };
            (l, r)
        };

    let left_hash = match left_res {
        Ok(h) => h,
        Err(VfsError::Cancelled) => return Err(VfsError::Cancelled),
        Err(e) => return Ok((ItemStatus::Error, format!("Left read error: {e}"))),
    };
    let right_hash = match right_res {
        Ok(h) => h,
        Err(VfsError::Cancelled) => return Err(VfsError::Cancelled),
        Err(e) => return Ok((ItemStatus::Error, format!("Right read error: {e}"))),
    };

    left.blake3_hash = Some(left_hash);
    right.blake3_hash = Some(right_hash);

    if left_hash == right_hash {
        if time_ord == std::cmp::Ordering::Equal {
            Ok((ItemStatus::Equal, "BLAKE3 identical".into()))
        } else {
            Ok((
                ItemStatus::ContentEqual,
                "BLAKE3 identical (timestamps differ)".into(),
            ))
        }
    } else {
        Ok(match time_ord {
            std::cmp::Ordering::Greater => (
                ItemStatus::LeftNewer,
                "BLAKE3 content differs (left newer)".into(),
            ),
            std::cmp::Ordering::Less => (
                ItemStatus::RightNewer,
                "BLAKE3 content differs (right newer)".into(),
            ),
            std::cmp::Ordering::Equal => (
                ItemStatus::BinaryDifferent,
                "BLAKE3 checksum differs".into(),
            ),
        })
    }
}

fn read_probe_up_to(
    reader: &mut dyn Read,
    limit: usize,
    uri: &VfsUri,
    cancel: &Arc<AtomicBool>,
) -> VfsResult<Vec<u8>> {
    let mut buf = Vec::with_capacity(limit.min(8192));
    let mut chunk = [0u8; 4096];
    while buf.len() < limit {
        if cancel.load(Ordering::Relaxed) {
            return Err(VfsError::Cancelled);
        }
        let want = (limit - buf.len()).min(chunk.len());
        match reader.read(&mut chunk[..want]) {
            Ok(0) => break,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(VfsError::from_io(uri.to_string(), e)),
        }
    }
    Ok(buf)
}

fn stream_compare_remaining(
    left_reader: &mut dyn Read,
    right_reader: &mut dyn Read,
    left_uri: &VfsUri,
    right_uri: &VfsUri,
    cancel: &Arc<AtomicBool>,
) -> VfsResult<bool> {
    let mut lbuf = [0u8; 64 * 1024];
    let mut rbuf = [0u8; 64 * 1024];
    loop {
        let ln = fill_chunk_or_eof(left_reader, &mut lbuf, left_uri, cancel)?;
        let rn = fill_chunk_or_eof(right_reader, &mut rbuf, right_uri, cancel)?;
        if ln != rn || lbuf[..ln] != rbuf[..rn] {
            return Ok(false);
        }
        if ln == 0 {
            return Ok(true);
        }
    }
}

fn compare_rules_based_text(
    left: &FileEntryInfo,
    right: &FileEntryInfo,
    left_vfs: &dyn VfsProvider,
    right_vfs: &dyn VfsProvider,
    rules: &ComparisonRules,
    cancel: &Arc<AtomicBool>,
) -> VfsResult<(ItemStatus, String)> {
    const BINARY_PROBE_LEN: usize = 8192;

    let mut left_reader = match left_vfs.open_read(&left.uri) {
        Ok(r) => r,
        Err(e) => return Ok((ItemStatus::Error, format!("Left read error: {e}"))),
    };
    let mut right_reader = match right_vfs.open_read(&right.uri) {
        Ok(r) => r,
        Err(e) => return Ok((ItemStatus::Error, format!("Right read error: {e}"))),
    };

    let mut left_bytes = match read_probe_up_to(&mut *left_reader, BINARY_PROBE_LEN, &left.uri, cancel) {
        Ok(b) => b,
        Err(VfsError::Cancelled) => return Err(VfsError::Cancelled),
        Err(e) => return Ok((ItemStatus::Error, format!("Left read error: {e}"))),
    };
    let mut right_bytes = match read_probe_up_to(&mut *right_reader, BINARY_PROBE_LEN, &right.uri, cancel) {
        Ok(b) => b,
        Err(VfsError::Cancelled) => return Err(VfsError::Cancelled),
        Err(e) => return Ok((ItemStatus::Error, format!("Right read error: {e}"))),
    };

    let time_ord = compare_timestamps(left.modified, right.modified, rules.timestamp_tolerance_secs);

    // Probe the first 8 KiB via `open_read` BEFORE buffering large binary files into RAM!
    if looks_binary(&left_bytes) || looks_binary(&right_bytes) {
        if left.size == right.size && left_bytes == right_bytes {
            let equal = match stream_compare_remaining(
                &mut *left_reader,
                &mut *right_reader,
                &left.uri,
                &right.uri,
                cancel,
            ) {
                Ok(eq) => eq,
                Err(VfsError::Cancelled) => return Err(VfsError::Cancelled),
                Err(e) => return Ok((ItemStatus::Error, format!("Read error: {e}"))),
            };
            if equal {
                return Ok((ItemStatus::Equal, "Exact match".into()));
            }
        }
        return Ok(match time_ord {
            std::cmp::Ordering::Greater => (
                ItemStatus::LeftNewer,
                "Binary content differs (left newer)".into(),
            ),
            std::cmp::Ordering::Less => (
                ItemStatus::RightNewer,
                "Binary content differs (right newer)".into(),
            ),
            std::cmp::Ordering::Equal => (
                ItemStatus::BinaryDifferent,
                "Binary content differs".into(),
            ),
        });
    }

    // Both sides look like text: finish reading the remaining bytes directly into the probe buffers.
    if left_bytes.len() == BINARY_PROBE_LEN
        && let Err(e) = left_reader.read_to_end(&mut left_bytes)
    {
        return Ok((ItemStatus::Error, format!("Left read error: {e}")));
    }
    if right_bytes.len() == BINARY_PROBE_LEN
        && let Err(e) = right_reader.read_to_end(&mut right_bytes)
    {
        return Ok((ItemStatus::Error, format!("Right read error: {e}")));
    }

    if left_bytes == right_bytes {
        return Ok((ItemStatus::Equal, "Exact match".into()));
    }

    let left_text = String::from_utf8_lossy(&left_bytes);
    let right_text = String::from_utf8_lossy(&right_bytes);
    let norm_left = normalize_text_for_rules(&left_text, rules);
    let norm_right = normalize_text_for_rules(&right_text, rules);

    if norm_left == norm_right {
        Ok((
            ItemStatus::ContentEqual,
            "Text matches under comparison rules".into(),
        ))
    } else {
        Ok(match time_ord {
            std::cmp::Ordering::Greater => (
                ItemStatus::LeftNewer,
                "Text differs under rules (left newer)".into(),
            ),
            std::cmp::Ordering::Less => (
                ItemStatus::RightNewer,
                "Text differs under rules (right newer)".into(),
            ),
            std::cmp::Ordering::Equal => (ItemStatus::Different, "Text differs under rules".into()),
        })
    }
}

fn looks_binary(bytes: &[u8]) -> bool {
    let probe_len = bytes.len().min(8192);
    bytes[..probe_len].contains(&0)
}

/// Normalize text according to `ComparisonRules` (EOL, comments, whitespace, blank lines, case).
pub fn normalize_text_for_rules(input: &str, rules: &ComparisonRules) -> String {
    let stripped_bom = input.strip_prefix('\u{feff}').unwrap_or(input);

    let eol_normalized: Cow<'_, str> = if (rules.ignore_eol
        || matches!(
            rules.eol_policy,
            EolPolicy::Ignore | EolPolicy::NormalizeLf | EolPolicy::NormalizeCrlf
        ))
        && stripped_bom.as_bytes().contains(&b'\r')
    {
        Cow::Owned(stripped_bom.replace("\r\n", "\n").replace('\r', "\n"))
    } else {
        Cow::Borrowed(stripped_bom)
    };

    let uncommented: Cow<'_, str> = if rules.ignore_comments {
        Cow::Owned(strip_common_comments(&eol_normalized))
    } else {
        eol_normalized
    };

    let mut out = String::with_capacity(uncommented.len());
    let mut first = true;
    for raw_line in uncommented.split('\n') {
        let trimmed_line = if rules.ignore_whitespace || rules.ignore_leading_trailing_whitespace {
            raw_line.trim()
        } else {
            raw_line
        };

        if rules.ignore_blank_lines && trimmed_line.trim().is_empty() {
            continue;
        }

        if !first {
            out.push('\n');
        }
        first = false;

        if rules.ignore_whitespace {
            push_collapsed_ws(&mut out, trimmed_line, rules.ignore_case);
        } else if rules.ignore_case {
            if trimmed_line.is_ascii() {
                for &b in trimmed_line.as_bytes() {
                    out.push(b.to_ascii_lowercase() as char);
                }
            } else {
                for ch in trimmed_line.chars() {
                    for lc in ch.to_lowercase() {
                        out.push(lc);
                    }
                }
            }
        } else {
            out.push_str(trimmed_line);
        }
    }

    out
}

fn push_collapsed_ws(out: &mut String, line: &str, ignore_case: bool) {
    let mut prev_ws = false;
    for ch in line.chars() {
        if ch == ' ' || ch == '\t' {
            if !prev_ws {
                out.push(' ');
                prev_ws = true;
            }
        } else {
            if ignore_case {
                if ch.is_ascii() {
                    out.push(ch.to_ascii_lowercase());
                } else {
                    for lc in ch.to_lowercase() {
                        out.push(lc);
                    }
                }
            } else {
                out.push(ch);
            }
            prev_ws = false;
        }
    }
}

fn strip_common_comments(text: &str) -> String {
    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0;
    let mut in_double = false;
    let mut in_single = false;

    while i < len {
        let b = bytes[i];

        if in_double {
            if let Some(ch) = text[i..].chars().next() {
                out.push(ch);
                i += ch.len_utf8();
                if ch == '\\' {
                    if let Some(escaped) = text[i..].chars().next() {
                        out.push(escaped);
                        i += escaped.len_utf8();
                    }
                } else if ch == '"' {
                    in_double = false;
                }
            } else {
                break;
            }
            continue;
        }
        if in_single {
            if let Some(ch) = text[i..].chars().next() {
                out.push(ch);
                i += ch.len_utf8();
                if ch == '\\' {
                    if let Some(escaped) = text[i..].chars().next() {
                        out.push(escaped);
                        i += escaped.len_utf8();
                    }
                } else if ch == '\'' {
                    in_single = false;
                }
            } else {
                break;
            }
            continue;
        }

        if b == b'"' {
            in_double = true;
            out.push('"');
            i += 1;
            continue;
        }
        if b == b'\'' {
            in_single = true;
            out.push('\'');
            i += 1;
            continue;
        }

        // Line comment: // or #
        if (b == b'/' && i + 1 < len && bytes[i + 1] == b'/') || b == b'#' {
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }

        // Block comment: /* ... */
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < len && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                if bytes[i] == b'\n' {
                    out.push('\n');
                }
                i += 1;
            }
            if i + 1 < len {
                i += 2;
            } else {
                i = len;
            }
            continue;
        }

        // Preserve full UTF-8 character safely
        if let Some(ch) = text[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }

    out
}

#[derive(Default)]
struct TreeBuilderNode {
    name: String,
    relative_path: String,
    is_dir: bool,
    status: ItemStatus,
    left: Option<FileEntryInfo>,
    right: Option<FileEntryInfo>,
    detail: String,
    children: BTreeMap<String, TreeBuilderNode>,
}

fn build_diff_tree(
    left_root: &VfsUri,
    right_root: &VfsUri,
    left_dirs: &HashMap<String, FileEntryInfo>,
    right_dirs: &HashMap<String, FileEntryInfo>,
    compared_files: Vec<ComparedFile>,
    filtered_count: usize,
) -> FolderDiffNode {
    let mut root = TreeBuilderNode {
        name: String::new(),
        relative_path: String::new(),
        is_dir: true,
        status: ItemStatus::Equal,
        left: Some(FileEntryInfo {
            relative_path: String::new(),
            name: left_root.file_name().unwrap_or_default(),
            uri: left_root.clone(),
            is_dir: true,
            size: 0,
            modified: None,
            blake3_hash: None,
        }),
        right: Some(FileEntryInfo {
            relative_path: String::new(),
            name: right_root.file_name().unwrap_or_default(),
            uri: right_root.clone(),
            is_dir: true,
            size: 0,
            modified: None,
            blake3_hash: None,
        }),
        detail: String::new(),
        children: BTreeMap::new(),
    };

    // Insert all directories (including empty ones)
    let mut all_dir_paths: BTreeSet<&String> = BTreeSet::new();
    for k in left_dirs.keys() {
        all_dir_paths.insert(k);
    }
    for k in right_dirs.keys() {
        all_dir_paths.insert(k);
    }

    for dir_rel in all_dir_paths {
        let node = ensure_builder_dir(&mut root, dir_rel);
        node.is_dir = true;
        node.left = left_dirs.get(dir_rel).cloned();
        node.right = right_dirs.get(dir_rel).cloned();
        node.status = match (&node.left, &node.right) {
            (Some(_), Some(_)) => ItemStatus::Equal,
            (Some(_), None) => ItemStatus::LeftOnly,
            (None, Some(_)) => ItemStatus::RightOnly,
            (None, None) => ItemStatus::Equal,
        };
    }

    // Insert all compared files
    for item in compared_files {
        let mut current = &mut root;
        let parts: Vec<&str> = item.relative_path.split('/').collect();
        let mut prefix = String::new();
        for (idx, seg) in parts.iter().enumerate() {
            if !prefix.is_empty() {
                prefix.push('/');
            }
            prefix.push_str(seg);

            if idx + 1 == parts.len() {
                current.children.insert(
                    (*seg).to_string(),
                    TreeBuilderNode {
                        name: (*seg).to_string(),
                        relative_path: item.relative_path.clone(),
                        is_dir: false,
                        status: item.status,
                        left: item.left,
                        right: item.right,
                        detail: item.detail,
                        children: BTreeMap::new(),
                    },
                );
                break;
            } else {
                let rel_so_far = prefix.clone();
                current = current
                    .children
                    .entry((*seg).to_string())
                    .or_insert_with(|| TreeBuilderNode {
                        name: (*seg).to_string(),
                        relative_path: rel_so_far,
                        is_dir: true,
                        status: ItemStatus::Equal,
                        left: None,
                        right: None,
                        detail: String::new(),
                        children: BTreeMap::new(),
                    });
            }
        }
    }

    let mut converted = convert_builder_node(root);
    converted.counts.filtered = filtered_count;
    converted
}

fn ensure_builder_dir<'a>(
    root: &'a mut TreeBuilderNode,
    rel_path: &str,
) -> &'a mut TreeBuilderNode {
    let mut current = root;
    let mut prefix = String::new();
    for seg in rel_path.split('/').filter(|s| !s.is_empty()) {
        if !prefix.is_empty() {
            prefix.push('/');
        }
        prefix.push_str(seg);
        let rel_so_far = prefix.clone();
        current = current
            .children
            .entry(seg.to_string())
            .or_insert_with(|| TreeBuilderNode {
                name: seg.to_string(),
                relative_path: rel_so_far,
                is_dir: true,
                status: ItemStatus::Equal,
                left: None,
                right: None,
                detail: String::new(),
                children: BTreeMap::new(),
            });
    }
    current
}

fn convert_builder_node(node: TreeBuilderNode) -> FolderDiffNode {
    let mut children: Vec<FolderDiffNode> = node
        .children
        .into_values()
        .map(convert_builder_node)
        .collect();
    children.sort_by(|a, b| {
        b.is_dir
            .cmp(&a.is_dir)
            .then_with(|| crate::archive::cmp_name_case_insensitive(&a.name, &b.name))
    });

    FolderDiffNode {
        name: node.name,
        relative_path: node.relative_path,
        is_dir: node.is_dir,
        status: node.status,
        left: node.left,
        right: node.right,
        detail: node.detail,
        children,
        counts: FolderDiffCounts::default(),
    }
}

fn rollup_tree_stats(node: &mut FolderDiffNode) {
    if !node.is_dir {
        let mut counts = FolderDiffCounts {
            total_files: 1,
            total_left_bytes: node.left.as_ref().map_or(0, |l| l.size),
            total_right_bytes: node.right.as_ref().map_or(0, |r| r.size),
            ..Default::default()
        };
        match node.status {
            ItemStatus::Equal | ItemStatus::ContentEqual => counts.same = 1,
            ItemStatus::LeftOnly => counts.left_only = 1,
            ItemStatus::RightOnly => counts.right_only = 1,
            ItemStatus::LeftNewer => counts.left_newer = 1,
            ItemStatus::RightNewer => counts.right_newer = 1,
            ItemStatus::Different | ItemStatus::BinaryDifferent => counts.different = 1,
            ItemStatus::Error => counts.errors = 1,
            ItemStatus::Filtered => counts.filtered = 1,
            ItemStatus::Pending => {}
        }
        node.counts = counts;
        return;
    }

    let preserved_filtered = node.counts.filtered;
    let mut counts = FolderDiffCounts {
        filtered: preserved_filtered,
        ..Default::default()
    };
    let mut any_diff = false;

    for child in &mut node.children {
        rollup_tree_stats(child);
        if child.is_dir {
            counts.total_dirs += 1;
        }
        counts.accumulate(&child.counts);
        if child.status.is_difference() {
            any_diff = true;
        }
    }

    if !node.relative_path.is_empty() {
        node.status = match (&node.left, &node.right) {
            (Some(_), None) => ItemStatus::LeftOnly,
            (None, Some(_)) => ItemStatus::RightOnly,
            _ => {
                if any_diff {
                    ItemStatus::Different
                } else {
                    ItemStatus::Equal
                }
            }
        };
        if node.detail.is_empty() {
            node.detail = match node.status {
                ItemStatus::LeftOnly => "Left-only directory".into(),
                ItemStatus::RightOnly => "Right-only directory".into(),
                ItemStatus::Different => {
                    format!("{} difference(s) inside", counts.total_differences())
                }
                _ => "Identical directory".into(),
            };
        }
    }

    node.counts = counts;
}
