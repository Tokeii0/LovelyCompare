use std::collections::HashMap;
use std::fs::{self, File};
use std::hash::{BuildHasherDefault, Hasher};
use std::io::{self, BufReader, Cursor, Read, Seek, SeekFrom, Write};
#[cfg(windows)]
use std::os::windows::fs::FileExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use bzip2_rs::DecoderReader as Bz2DecoderReader;
use chrono::{DateTime, Datelike, NaiveDate, Timelike, Utc};
use flate2::read::GzDecoder;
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
/// Maximum number of archive TOCs retained in each provider's in-memory cache.
const MAX_ARCHIVE_CACHE_ENTRIES: usize = 32;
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
        let mut chunks = bytes.chunks_exact(8);
        for chunk in &mut chunks {
            let word = u64::from_ne_bytes([
                chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7],
            ]);
            h = (h.rotate_left(5) ^ word).wrapping_mul(K);
        }
        let rem = chunks.remainder();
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
}

/// Zero-allocation case-insensitive comparison for ASCII filenames, with full Unicode fallback.
fn cmp_name_case_insensitive(a: &str, b: &str) -> std::cmp::Ordering {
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

#[derive(Debug, Clone)]
struct CachedZipIndex {
    archive_mtime: Option<SystemTime>,
    archive_len: u64,
    tree: VirtualTreeIndex,
}

/// Transparent ZIP virtual filesystem supporting nested browsing, UTF-8/GB18030 filename decoding,
/// cached central-directory indexing for O(1) member reads, and safe atomic repack write-back
/// (`write_bytes`, `create_dir_all`, `delete`, `rename`).
pub struct ZipFs {
    archive_locks: Mutex<HashMap<PathBuf, Arc<Mutex<()>>>>,
    cache: Arc<Mutex<HashMap<PathBuf, Arc<CachedZipIndex>>>>,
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

enum ZipMutation {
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

impl ZipFs {
    pub fn new() -> Self {
        Self {
            archive_locks: Mutex::new(HashMap::new()),
            cache: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    fn extract<'a>(uri: &'a VfsUri) -> VfsResult<(&'a Path, &'a str)> {
        match uri {
            VfsUri::Zip { archive, inner } => Ok((archive.as_path(), inner.as_str())),
            other => Err(VfsError::InvalidUri(format!(
                "ZipFs only handles zip:// URIs, got {other}"
            ))),
        }
    }

    fn lock_for(&self, archive: &Path) -> Arc<Mutex<()>> {
        let key = archive.to_path_buf();
        let mut map = self
            .archive_locks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        map.entry(key)
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone()
    }

    fn invalidate_cache(&self, archive_path: &Path) {
        if let Ok(mut guard) = self.cache.lock() {
            guard.remove(archive_path);
        }
    }

    fn load_index(&self, archive_path: &Path) -> VfsResult<Arc<CachedZipIndex>> {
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

        let file = File::open(archive_path)
            .map_err(|e| VfsError::from_io(archive_path.display().to_string(), e))?;
        let zip = ZipArchive::new(BufReader::new(file))
            .map_err(|e| VfsError::Archive(format!("{}: {e}", archive_path.display())))?;

        let mut entries = Vec::with_capacity(zip.len());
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
            entries.push((
                ArchiveEntryInfo {
                    path: normalized,
                    is_dir,
                    size: entry.size(),
                    modified: entry.last_modified().and_then(zip_datetime_to_utc),
                    permissions: entry.unix_mode(),
                },
                idx,
            ));
        }

        let cached = Arc::new(CachedZipIndex {
            archive_mtime: mtime,
            archive_len: len,
            tree: VirtualTreeIndex::from_entries(entries),
        });

        if let Ok(mut guard) = self.cache.lock() {
            if guard.len() >= MAX_ARCHIVE_CACHE_ENTRIES && !guard.contains_key(archive_path) {
                guard.clear();
            }
            guard.insert(archive_path.to_path_buf(), Arc::clone(&cached));
        }

        Ok(cached)
    }

    fn mutate_zip(&self, archive_path: &Path, mutation: ZipMutation) -> VfsResult<()> {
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
            let temp_file = File::create(&temp_path)
                .map_err(|e| VfsError::from_io(temp_path.display().to_string(), e))?;
            let mut writer = ZipWriter::new(temp_file);

            let archive_exists = archive_path.exists();
            let mut matched_existing = false;

            if archive_exists {
                let src_file = File::open(archive_path)
                    .map_err(|e| VfsError::from_io(archive_path.display().to_string(), e))?;
                let mut reader = ZipArchive::new(BufReader::new(src_file))
                    .map_err(|e| VfsError::Archive(format!("{}: {e}", archive_path.display())))?;

                for idx in 0..reader.len() {
                    let mut entry = reader
                        .by_index(idx)
                        .map_err(|e| VfsError::Archive(format!("{}: {e}", archive_path.display())))?;
                    let decoded_name = decode_zip_entry_name(entry.name_raw());
                    let is_dir = entry.is_dir()
                        || decoded_name.ends_with('/')
                        || decoded_name.ends_with('\\');
                    let norm = normalize_archive_path(&decoded_name)?;
                    if norm.is_empty() {
                        continue;
                    }

                    match &mutation {
                        ZipMutation::UpsertFile { path, .. } => {
                            if norm == *path {
                                matched_existing = true;
                                continue;
                            }
                            copy_zip_entry(&mut entry, &norm, is_dir, &mut writer, None)?;
                        }
                        ZipMutation::EnsureDir { path, .. } => {
                            if norm == *path {
                                if !is_dir {
                                    return Err(VfsError::AlreadyExists(norm));
                                }
                                matched_existing = true;
                            }
                            copy_zip_entry(&mut entry, &norm, is_dir, &mut writer, None)?;
                        }
                        ZipMutation::Delete { path } => {
                            let prefix = format!("{path}/");
                            if norm == *path || norm.starts_with(&prefix) {
                                matched_existing = true;
                                continue;
                            }
                            copy_zip_entry(&mut entry, &norm, is_dir, &mut writer, None)?;
                        }
                        ZipMutation::Rename { from, to } => {
                            let from_prefix = format!("{from}/");
                            let to_prefix = format!("{to}/");
                            if norm == *from {
                                matched_existing = true;
                                copy_zip_entry(&mut entry, to, is_dir, &mut writer, None)?;
                            } else if let Some(rest) = norm.strip_prefix(&from_prefix) {
                                matched_existing = true;
                                let renamed = format!("{to_prefix}{rest}");
                                copy_zip_entry(&mut entry, &renamed, is_dir, &mut writer, None)?;
                            } else if norm == *to || norm.starts_with(&to_prefix) {
                                // Overwrite existing destination cleanly during rename.
                                continue;
                            } else {
                                copy_zip_entry(&mut entry, &norm, is_dir, &mut writer, None)?;
                            }
                        }
                        ZipMutation::SetMtime { path, mtime } => {
                            if norm == *path {
                                matched_existing = true;
                                copy_zip_entry(&mut entry, &norm, is_dir, &mut writer, Some(*mtime))?;
                            } else {
                                copy_zip_entry(&mut entry, &norm, is_dir, &mut writer, None)?;
                            }
                        }
                    }
                }
            } else {
                match &mutation {
                    ZipMutation::Delete { path }
                    | ZipMutation::Rename { from: path, .. }
                    | ZipMutation::SetMtime { path, .. } => {
                        return Err(VfsError::NotFound(format!(
                            "{}!/{path}",
                            archive_path.display()
                        )));
                    }
                    ZipMutation::UpsertFile { .. } | ZipMutation::EnsureDir { .. } => {}
                }
            }

            match &mutation {
                ZipMutation::UpsertFile { path, data, mtime } => {
                    let mut opts = SimpleFileOptions::default()
                        .compression_method(CompressionMethod::Deflated);
                    if let Some(zdt) = utc_to_zip_datetime(*mtime) {
                        opts = opts.last_modified_time(zdt);
                    }
                    writer
                        .start_file(path, opts)
                        .map_err(|e| VfsError::Archive(format!("zip write start_file: {e}")))?;
                    writer
                        .write_all(data)
                        .map_err(|e| VfsError::from_io(temp_path.display().to_string(), e))?;
                }
                ZipMutation::EnsureDir { path, mtime } => {
                    if !matched_existing && !path.is_empty() {
                        let mut opts = SimpleFileOptions::default()
                            .compression_method(CompressionMethod::Stored);
                        if let Some(zdt) = utc_to_zip_datetime(*mtime) {
                            opts = opts.last_modified_time(zdt);
                        }
                        let dir_name = format!("{path}/");
                        writer
                            .add_directory(dir_name, opts)
                            .map_err(|e| VfsError::Archive(format!("zip add_directory: {e}")))?;
                    }
                }
                ZipMutation::Delete { path } => {
                    if !matched_existing {
                        return Err(VfsError::NotFound(path.clone()));
                    }
                }
                ZipMutation::Rename { from, .. } => {
                    if !matched_existing {
                        return Err(VfsError::NotFound(from.clone()));
                    }
                }
                ZipMutation::SetMtime { path, .. } => {
                    if !matched_existing {
                        return Err(VfsError::NotFound(path.clone()));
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
            supports_streaming_read: false,
        }
    }

    fn list_dir(&self, uri: &VfsUri) -> VfsResult<Vec<VfsDirEntry>> {
        let (archive, inner) = Self::extract(uri)?;
        let index = self.load_index(archive)?;
        index
            .tree
            .list_dir(inner, |child| VfsUri::zip(archive, child), false)
    }

    fn stat(&self, uri: &VfsUri) -> VfsResult<VfsMetadata> {
        let (archive, inner) = Self::extract(uri)?;
        let index = self.load_index(archive)?;
        let archive_mtime = index.archive_mtime.map(DateTime::<Utc>::from);
        index.tree.stat(inner, archive_mtime, false)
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
        let Some(zip_idx) = index.tree.entry_id(&target) else {
            return Err(VfsError::NotFound(uri.to_string()));
        };

        let file =
            File::open(archive).map_err(|e| VfsError::from_io(archive.display().to_string(), e))?;
        let mut zip = ZipArchive::new(BufReader::new(file))
            .map_err(|e| VfsError::Archive(format!("{}: {e}", archive.display())))?;
        let mut entry = zip
            .by_index(zip_idx)
            .map_err(|e| VfsError::Archive(format!("{}: {e}", archive.display())))?;
        let mut buf = Vec::with_capacity(entry.size().min(16 * 1024 * 1024) as usize);
        entry
            .read_to_end(&mut buf)
            .map_err(|e| VfsError::from_io(uri.to_string(), e))?;
        Ok(buf)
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
/// Uses single-syscall positioned reads (`seek_read` on Windows) with an adaptive read-ahead
/// window: jumps across payloads read just 512 B (1 TAR block) so we never fault/copy unused
/// pages from 800 MB archives, expanding to 4 KiB only during runs of adjacent small headers.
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
            let got = Self::read_raw_at(&mut self.file, abs_off, &mut self.buf[..max_fill])?;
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
            let n = Self::read_raw_at(&mut self.file, abs_off, &mut dst[done..])?;
            if n == 0 {
                return Ok(false);
            }
            done += n;
        }
        self.last_end = rel_offset + dst.len() as u64;
        Ok(true)
    }

    #[cfg(windows)]
    fn read_raw_at(file: &mut File, abs_offset: u64, dst: &mut [u8]) -> io::Result<usize> {
        file.seek_read(dst, abs_offset)
    }

    #[cfg(not(windows))]
    fn read_raw_at(file: &mut File, abs_offset: u64, dst: &mut [u8]) -> io::Result<usize> {
        file.seek(SeekFrom::Start(abs_offset))?;
        file.read(dst)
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

#[derive(Debug, Clone)]
struct CachedTarIndex {
    archive_mtime: Option<SystemTime>,
    archive_len: u64,
    compression: TarCompression,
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
    merged.retain(|k, _| !prefixes.iter().any(|p| k.starts_with(p.as_str())));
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
    cache: Arc<Mutex<HashMap<PathBuf, Arc<CachedTarIndex>>>>,
}

impl TarFs {
    pub fn new() -> Self {
        Self {
            cache: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    fn extract<'a>(uri: &'a VfsUri) -> VfsResult<(&'a Path, &'a str)> {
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
    ) -> VfsResult<CachedTarIndex> {
        let file = File::open(archive_path)
            .map_err(|e| VfsError::from_io(archive_path.display().to_string(), e))?;
        let mut archive = tar::Archive::new(BufReader::with_capacity(4 * 1024, file));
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
                m_offset,
                m_size,
                &outer_file_spans,
                &mut tree_entries,
                &mut locators,
            );
        }

        Ok(CachedTarIndex {
            archive_mtime,
            archive_len,
            compression: TarCompression::None,
            tree: VirtualTreeIndex::from_entries(tree_entries),
            locators,
        })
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
        manifest_offset: u64,
        manifest_size: u64,
        outer_file_spans: &HashMap<String, (u64, u64)>,
        tree_entries: &mut Vec<(ArchiveEntryInfo, usize)>,
        locators: &mut Vec<TarPayloadLocator>,
    ) {
        let Ok(mut manifest_file) = File::open(archive_path) else {
            return;
        };
        if manifest_file.seek(SeekFrom::Start(manifest_offset)).is_err() {
            return;
        }
        let mut manifest_bytes = Vec::with_capacity(manifest_size as usize);
        if manifest_file
            .take(manifest_size)
            .read_to_end(&mut manifest_bytes)
            .is_err()
        {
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

        // Parse all independent uncompressed OCI layers in parallel across CPU cores, then merge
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
        archive_len: u64,
    ) -> VfsResult<CachedTarIndex> {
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

            return Ok(CachedTarIndex {
                archive_mtime,
                archive_len,
                compression,
                tree: VirtualTreeIndex::from_entries(tree_entries),
                locators,
            });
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
        Ok(CachedTarIndex {
            archive_mtime,
            archive_len,
            compression,
            tree,
            locators: vec![TarPayloadLocator {
                size: total_size,
                data_offset: None,
                single_file_fallback: true,
            }],
        })
    }

    fn load_index(&self, archive_path: &Path) -> VfsResult<Arc<CachedTarIndex>> {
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

        let compression = detect_tar_compression(archive_path)?;
        let built = match compression {
            TarCompression::None => Self::index_uncompressed_tar(archive_path, mtime, len)?,
            compressed => {
                Self::index_compressed_stream(archive_path, compressed, mtime, len)?
            }
        };

        let cached = Arc::new(built);
        if let Ok(mut guard) = self.cache.lock() {
            if guard.len() >= MAX_ARCHIVE_CACHE_ENTRIES && !guard.contains_key(archive_path) {
                guard.clear();
            }
            guard.insert(archive_path.to_path_buf(), Arc::clone(&cached));
        }

        Ok(cached)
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
            if let Some(offset) = loc.data_offset {
                let mut file = File::open(archive)
                    .map_err(|e| VfsError::from_io(archive.display().to_string(), e))?;
                file.seek(SeekFrom::Start(offset))
                    .map_err(|e| VfsError::from_io(archive.display().to_string(), e))?;
                return Ok(Box::new(BufReader::new(file.take(loc.size))));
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
            if let Some(offset) = loc.data_offset {
                let mut file = File::open(archive)
                    .map_err(|e| VfsError::from_io(archive.display().to_string(), e))?;
                file.seek(SeekFrom::Start(offset))
                    .map_err(|e| VfsError::from_io(archive.display().to_string(), e))?;
                let mut buf = Vec::with_capacity(loc.size.min(16 * 1024 * 1024) as usize);
                file.take(loc.size)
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

        // Compressed multi-entry TAR fallback: stream once to extract matching entry.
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
