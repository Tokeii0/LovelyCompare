//! Hex / Binary Compare Engine with `memmap2` O(1)-memory large file viewing,
//! windowed insert/delete resync diff, Multi-Endian Data Inspector, sparse patch overlay
//! editing with Undo/Redo, and atomic file save.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use memmap2::Mmap;
use serde::{Deserialize, Serialize};

use crate::error::{DataError, DataResult};

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Which side of a binary comparison is referenced.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HexSide {
    Left,
    Right,
}

impl HexSide {
    pub const fn opposite(self) -> Self {
        match self {
            Self::Left => Self::Right,
            Self::Right => Self::Left,
        }
    }
}

/// Supported byte-column widths per virtualized hex row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
pub enum BytesPerRow {
    B8 = 8,
    #[default]
    B16 = 16,
    B32 = 32,
}

impl BytesPerRow {
    pub const fn as_usize(self) -> usize {
        self as usize
    }

    pub const fn as_u64(self) -> u64 {
        self as u64
    }

    pub fn from_usize(n: usize) -> DataResult<Self> {
        match n {
            8 => Ok(Self::B8),
            16 => Ok(Self::B16),
            32 => Ok(Self::B32),
            other => Err(DataError::InvalidOperation(format!(
                "bytes per row must be 8, 16, or 32 (got {other})"
            ))),
        }
    }
}

/// Backing storage for a [`HexDocument`].
enum HexSource {
    /// Empty file or empty document (avoids OS error from `mmap` on 0-byte files).
    Empty { file_path: Option<PathBuf> },
    /// Read-only memory-mapped file for O(1)-RAM viewing of gigabyte-scale files.
    Mmap {
        file_path: PathBuf,
        mmap: Mmap,
        len: u64,
    },
    /// In-memory byte buffer (e.g., from VFS streams, archives, or unit tests).
    Memory {
        file_path: Option<PathBuf>,
        data: Arc<Vec<u8>>,
    },
}

impl std::fmt::Debug for HexSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Empty { file_path } => f
                .debug_struct("Empty")
                .field("file_path", file_path)
                .finish(),
            Self::Mmap { file_path, len, .. } => f
                .debug_struct("Mmap")
                .field("file_path", file_path)
                .field("len", len)
                .finish(),
            Self::Memory { file_path, data } => f
                .debug_struct("Memory")
                .field("file_path", file_path)
                .field("len", &data.len())
                .finish(),
        }
    }
}

impl HexSource {
    fn open_file(path: &Path) -> DataResult<Self> {
        let file = File::open(path).map_err(|e| DataError::io_path(path, e))?;
        let len = file
            .metadata()
            .map_err(|e| DataError::io_path(path, e))?
            .len();

        if len == 0 {
            return Ok(Self::Empty {
                file_path: Some(path.to_path_buf()),
            });
        }

        // SAFETY: We open a read-only mapping of a verified non-empty file handle.
        // External concurrent modification is outside Rust's memory model, as documented
        // by `memmap2::Mmap::map`, and all writes by LovelyCompare go through atomic temp replacement.
        let mmap = unsafe { Mmap::map(&file) }.map_err(|e| DataError::io_path(path, e))?;
        Ok(Self::Mmap {
            file_path: path.to_path_buf(),
            mmap,
            len,
        })
    }

    fn len(&self) -> u64 {
        match self {
            Self::Empty { .. } => 0,
            Self::Mmap { len, .. } => *len,
            Self::Memory { data, .. } => data.len() as u64,
        }
    }

    fn file_path(&self) -> Option<&Path> {
        match self {
            Self::Empty { file_path } | Self::Memory { file_path, .. } => file_path.as_deref(),
            Self::Mmap { file_path, .. } => Some(file_path.as_path()),
        }
    }

    fn byte_at(&self, offset: u64) -> Option<u8> {
        let idx = usize::try_from(offset).ok()?;
        match self {
            Self::Empty { .. } => None,
            Self::Mmap { mmap, .. } => mmap.get(idx).copied(),
            Self::Memory { data, .. } => data.get(idx).copied(),
        }
    }

    fn copy_base_slice(&self, offset: u64, out: &mut [u8]) {
        let base_len = self.len();
        if offset >= base_len || out.is_empty() {
            return;
        }
        let avail = (base_len - offset).min(out.len() as u64) as usize;
        if let Ok(start) = usize::try_from(offset) {
            let end = start + avail;
            match self {
                Self::Empty { .. } => {}
                Self::Mmap { mmap, .. } => {
                    if end <= mmap.len() {
                        out[..avail].copy_from_slice(&mmap[start..end]);
                    }
                }
                Self::Memory { data, .. } => {
                    if end <= data.len() {
                        out[..avail].copy_from_slice(&data[start..end]);
                    }
                }
            }
        }
    }
}

#[derive(Debug, Clone)]
struct HexEditBatch {
    /// `(offset, previous_effective_byte, new_byte)`
    changes: Vec<(u64, Option<u8>, u8)>,
    prev_len: u64,
    new_len: u64,
}

/// A binary document backed by `memmap2` or an in-memory buffer, supporting O(1)-RAM
/// windowed reads, sparse `BTreeMap<u64, u8>` patch overlays, Undo/Redo, and atomic file saving.
#[derive(Debug)]
pub struct HexDocument {
    source: HexSource,
    patches: BTreeMap<u64, u8>,
    override_len: Option<u64>,
    undo_stack: Vec<HexEditBatch>,
    redo_stack: Vec<HexEditBatch>,
}

impl HexDocument {
    /// Open a file from disk using `memmap2` (handling 0-byte files safely).
    pub fn open_file(path: impl AsRef<Path>) -> DataResult<Self> {
        let source = HexSource::open_file(path.as_ref())?;
        Ok(Self {
            source,
            patches: BTreeMap::new(),
            override_len: None,
            undo_stack: Vec::new(),
            redo_stack: Vec::new(),
        })
    }

    /// Create an in-memory binary document from owned bytes.
    pub fn from_bytes(data: Vec<u8>) -> Self {
        Self {
            source: HexSource::Memory {
                file_path: None,
                data: Arc::new(data),
            },
            patches: BTreeMap::new(),
            override_len: None,
            undo_stack: Vec::new(),
            redo_stack: Vec::new(),
        }
    }

    fn snapshot_source(&self) -> HexSnapshotSource {
        match &self.source {
            HexSource::Empty { .. } => HexSnapshotSource::Empty,
            HexSource::Mmap { file_path, .. } => HexSnapshotSource::File(file_path.clone()),
            HexSource::Memory { data, .. } => HexSnapshotSource::Memory(Arc::clone(data)),
        }
    }

    fn from_snapshot_parts(
        src: &HexSnapshotSource,
        patches: &BTreeMap<u64, u8>,
        override_len: Option<u64>,
    ) -> Self {
        let source = match src {
            HexSnapshotSource::Empty => HexSource::Empty { file_path: None },
            HexSnapshotSource::File(path) => HexSource::open_file(path).unwrap_or(HexSource::Empty {
                file_path: Some(path.clone()),
            }),
            HexSnapshotSource::Memory(data) => HexSource::Memory {
                file_path: None,
                data: Arc::clone(data),
            },
        };
        Self {
            source,
            patches: patches.clone(),
            override_len,
            undo_stack: Vec::new(),
            redo_stack: Vec::new(),
        }
    }

    /// Current logical byte length (reflecting any extensions via sparse edits).
    pub fn len(&self) -> u64 {
        self.override_len.unwrap_or_else(|| self.source.len())
    }

    /// True if the document contains zero bytes.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Underlying file path, if opened from or saved to disk.
    pub fn file_path(&self) -> Option<&Path> {
        self.source.file_path()
    }

    /// Borrow the full contiguous backing bytes zero-copy when no sparse patches or length
    /// overrides are present.
    fn unpatched_slice(&self) -> Option<&[u8]> {
        if !self.patches.is_empty() || self.override_len.is_some() {
            return None;
        }
        match &self.source {
            HexSource::Empty { .. } => Some(&[]),
            HexSource::Mmap { mmap, .. } => Some(&mmap[..]),
            HexSource::Memory { data, .. } => Some(&data[..]),
        }
    }

    /// Sparse in-memory byte patch overlay (`offset -> byte`).
    pub fn patches(&self) -> &BTreeMap<u64, u8> {
        &self.patches
    }

    /// Number of currently patched byte offsets.
    pub fn patch_count(&self) -> usize {
        self.patches.len()
    }

    /// Whether there are unsaved byte modifications or length changes.
    pub fn is_dirty(&self) -> bool {
        !self.patches.is_empty()
            || self
                .override_len
                .is_some_and(|l| l != self.source.len())
    }

    /// Read a single effective byte at `offset` (checking sparse patch overlay first).
    pub fn byte_at(&self, offset: u64) -> Option<u8> {
        if offset >= self.len() {
            return None;
        }
        if let Some(&patched) = self.patches.get(&offset) {
            return Some(patched);
        }
        Some(self.source.byte_at(offset).unwrap_or(0))
    }

    /// Read up to `len` bytes starting at `offset` in O(`len` + log(patches)) time.
    pub fn read_slice(&self, offset: u64, len: usize) -> Vec<u8> {
        let total = self.len();
        if offset >= total || len == 0 {
            return Vec::new();
        }
        let actual_len = (total - offset).min(len as u64) as usize;
        let mut buf = vec![0u8; actual_len];
        let _ = self.read_slice_into(offset, &mut buf);
        buf
    }

    /// Read up to `out.len()` bytes starting at `offset` into a reusable caller buffer,
    /// returning the number of valid bytes written.
    pub fn read_slice_into(&self, offset: u64, out: &mut [u8]) -> usize {
        let total = self.len();
        if offset >= total || out.is_empty() {
            return 0;
        }
        let actual_len = (total - offset).min(out.len() as u64) as usize;
        let target = &mut out[..actual_len];
        let base_len = self.source.len();
        if offset < base_len {
            let base_avail = (base_len - offset).min(actual_len as u64) as usize;
            self.source.copy_base_slice(offset, &mut target[..base_avail]);
            if base_avail < actual_len {
                target[base_avail..].fill(0);
            }
        } else {
            target.fill(0);
        }

        if !self.patches.is_empty() {
            let end = offset.saturating_add(actual_len as u64);
            for (&patch_off, &val) in self.patches.range(offset..end) {
                let rel = (patch_off - offset) as usize;
                target[rel] = val;
            }
        }
        actual_len
    }

    /// Edit a single byte at `offset` in the sparse overlay (extending length if `offset >= len`).
    pub fn set_byte(&mut self, offset: u64, value: u8) -> DataResult<()> {
        self.set_bytes(offset, &[value])
    }

    /// Edit a contiguous byte range in one atomic undoable batch.
    pub fn set_bytes(&mut self, offset: u64, values: &[u8]) -> DataResult<()> {
        if values.is_empty() {
            return Ok(());
        }
        let end = offset
            .checked_add(values.len() as u64)
            .ok_or_else(|| DataError::HexError("byte offset overflow".into()))?;

        let prev_len = self.len();
        let new_len = prev_len.max(end);
        let mut changes = Vec::with_capacity(values.len());

        for (i, &new_val) in values.iter().enumerate() {
            let off = offset + i as u64;
            let prev = self.byte_at(off);
            if prev == Some(new_val) {
                continue;
            }
            changes.push((off, prev, new_val));
        }

        if changes.is_empty() && new_len == prev_len {
            return Ok(());
        }

        for &(off, _, new_val) in &changes {
            self.apply_overlay_byte(off, new_val);
        }
        self.set_logical_len(new_len);

        self.undo_stack.push(HexEditBatch {
            changes,
            prev_len,
            new_len,
        });
        self.redo_stack.clear();
        Ok(())
    }

    /// Undo the last byte/range edit.
    pub fn undo(&mut self) -> bool {
        let Some(batch) = self.undo_stack.pop() else {
            return false;
        };
        for &(off, prev_opt, _) in batch.changes.iter().rev() {
            match prev_opt {
                Some(prev_val) => self.apply_overlay_byte(off, prev_val),
                None => {
                    self.patches.remove(&off);
                }
            }
        }
        // Remove any patches beyond restored length
        self.patches.retain(|&off, _| off < batch.prev_len);
        self.set_logical_len(batch.prev_len);
        self.redo_stack.push(batch);
        true
    }

    /// Redo the last undone byte/range edit.
    pub fn redo(&mut self) -> bool {
        let Some(batch) = self.redo_stack.pop() else {
            return false;
        };
        for &(off, _, new_val) in &batch.changes {
            self.apply_overlay_byte(off, new_val);
        }
        self.set_logical_len(batch.new_len);
        self.undo_stack.push(batch);
        true
    }

    pub fn can_undo(&self) -> bool {
        !self.undo_stack.is_empty()
    }

    pub fn can_redo(&self) -> bool {
        !self.redo_stack.is_empty()
    }

    /// Atomically save the document (streaming in 64 KiB chunks with sparse patches applied)
    /// to `dest_path`, safely releasing any Windows `mmap` handle before replacement and re-mapping.
    pub fn save_to(&mut self, dest_path: impl AsRef<Path>) -> DataResult<()> {
        let dest = dest_path.as_ref();
        let parent = dest.parent().unwrap_or_else(|| Path::new("."));
        let file_name = dest
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("binary");
        let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let tmp_path = parent.join(format!(".{file_name}.lc_tmp_{pid}_{seq}"));
        let bak_path = parent.join(format!(".{file_name}.lc_bak_{pid}_{seq}"));

        // 1. Stream full effective content to sibling temp file
        {
            let tmp_file =
                File::create(&tmp_path).map_err(|e| DataError::io_path(&tmp_path, e))?;
            let mut writer = BufWriter::with_capacity(64 * 1024, tmp_file);
            let total = self.len();
            let mut pos = 0u64;
            const CHUNK: usize = 64 * 1024;
            let mut chunk = vec![0u8; CHUNK];
            while pos < total {
                let to_read = (total - pos).min(CHUNK as u64) as usize;
                let n = self.read_slice_into(pos, &mut chunk[..to_read]);
                if n == 0 {
                    break;
                }
                writer
                    .write_all(&chunk[..n])
                    .map_err(|e| DataError::io_path(&tmp_path, e))?;
                pos += n as u64;
            }
            writer.flush().map_err(|e| DataError::io_path(&tmp_path, e))?;
            let inner = writer
                .into_inner()
                .map_err(|e| DataError::io_path(&tmp_path, e.into_error()))?;
            inner
                .sync_all()
                .map_err(|e| DataError::io_path(&tmp_path, e))?;
        }

        // 2. Release current Mmap BEFORE replacing target (mandatory on Windows!).
        let prev_source = std::mem::replace(
            &mut self.source,
            HexSource::Empty {
                file_path: Some(dest.to_path_buf()),
            },
        );
        drop(prev_source);

        // 3. Atomic swap with backup rollback on Windows/POSIX.
        let swap_result = if dest.exists() {
            if let Err(e) = std::fs::rename(dest, &bak_path) {
                let _ = std::fs::remove_file(&tmp_path);
                Err(DataError::io_path(dest, e))
            } else if let Err(e) = std::fs::rename(&tmp_path, dest) {
                // Roll back original file if moving temp into place failed
                let _ = std::fs::rename(&bak_path, dest);
                let _ = std::fs::remove_file(&tmp_path);
                Err(DataError::io_path(dest, e))
            } else {
                let _ = std::fs::remove_file(&bak_path);
                Ok(())
            }
        } else {
            std::fs::rename(&tmp_path, dest).map_err(|e| {
                let _ = std::fs::remove_file(&tmp_path);
                DataError::io_path(dest, e)
            })
        };

        swap_result?;

        // 4. Re-open clean read-only memory map of saved file and clear sparse patch overlay.
        self.source = HexSource::open_file(dest)?;
        self.patches.clear();
        self.override_len = None;
        Ok(())
    }

    /// Save back to the document's original file path.
    pub fn save(&mut self) -> DataResult<()> {
        let path = self
            .file_path()
            .ok_or_else(|| {
                DataError::HexError("document has no associated file path; use save_to".into())
            })?
            .to_path_buf();
        self.save_to(path)
    }

    fn apply_overlay_byte(&mut self, offset: u64, value: u8) {
        if self.source.byte_at(offset) == Some(value) {
            self.patches.remove(&offset);
        } else {
            self.patches.insert(offset, value);
        }
    }

    fn set_logical_len(&mut self, new_len: u64) {
        if new_len == self.source.len() {
            self.override_len = None;
        } else {
            self.override_len = Some(new_len);
        }
    }
}

/// Comparison status of a single byte position in a hex diff row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HexByteStatus {
    Equal,
    Modified,
    LeftOnly,
    RightOnly,
    Inserted,
    Deleted,
}

/// A virtualized row ready for side-by-side hex + ASCII rendering.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HexRow {
    pub row_index: u64,
    pub left_offset: Option<u64>,
    pub right_offset: Option<u64>,
    pub left_bytes: Vec<Option<u8>>,
    pub right_bytes: Vec<Option<u8>>,
    pub statuses: Vec<HexByteStatus>,
    pub left_hex: String,
    pub right_hex: String,
    pub left_ascii: String,
    pub right_ascii: String,
    pub has_diff: bool,
}

/// Summarized binary diff presence within one proportional slice of a hex comparison,
/// powering the wide diff-overview scrollbar without loading full files into RAM.
#[derive(Debug, Clone, Copy, PartialEq, Default, Serialize, Deserialize)]
pub struct HexOverviewBucket {
    pub has_removed: bool,
    pub has_added: bool,
    pub has_modified: bool,
    /// Fraction of scanned bytes/positions in this bucket that differ (`0.0..=1.0`).
    pub diff_ratio: f32,
}

impl HexOverviewBucket {
    /// True if any removed, added, or modified bytes exist in this bucket.
    #[inline]
    pub const fn has_diff(self) -> bool {
        self.has_removed || self.has_added || self.has_modified
    }
}

#[derive(Debug, Clone)]
enum HexSnapshotSource {
    Empty,
    File(PathBuf),
    Memory(Arc<Vec<u8>>),
}

/// Lightweight, `Send + Sync` snapshot of a [`HexCompareSession`] suitable for computing
/// overview buckets on a background thread without blocking the UI thread or holding
/// long-lived Windows file mappings.
#[derive(Debug, Clone)]
pub struct HexOverviewSnapshot {
    left_source: HexSnapshotSource,
    right_source: HexSnapshotSource,
    left_patches: BTreeMap<u64, u8>,
    right_patches: BTreeMap<u64, u8>,
    left_override_len: Option<u64>,
    right_override_len: Option<u64>,
    bytes_per_row: BytesPerRow,
    mode: HexDiffMode,
}

impl HexOverviewSnapshot {
    /// Compute overview buckets for this snapshot on any thread.
    pub fn compute_overview_buckets(&self, num_buckets: usize) -> Vec<HexOverviewBucket> {
        let left = HexDocument::from_snapshot_parts(
            &self.left_source,
            &self.left_patches,
            self.left_override_len,
        );
        let right = HexDocument::from_snapshot_parts(
            &self.right_source,
            &self.right_patches,
            self.right_override_len,
        );
        let mut session = HexCompareSession::new(left, right);
        session.set_bytes_per_row(self.bytes_per_row);
        session.set_mode(self.mode);
        session.compute_overview_buckets(num_buckets)
    }
}

/// Comparison mode for hex diffing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum HexDiffMode {
    /// Direct offset-by-offset byte comparison (instant for arbitrarily large files).
    #[default]
    ByteByByte,
    /// Windowed insert/delete resync diff aligning shifted streams within `lookahead` bytes.
    Resync {
        lookahead: usize,
        min_sync_bytes: usize,
    },
}

/// A contiguous chunk emitted by windowed insert/delete resync diffing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HexResyncChunk {
    pub status: HexByteStatus,
    pub left_offset: u64,
    pub right_offset: u64,
    pub left_len: usize,
    pub right_len: usize,
}

/// Search query types supported in hex panes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum HexSearchQuery {
    /// Space-optional hex string with optional `??` wildcards (e.g. `"89 50 4E 47 ?? 0A"`).
    HexPattern(String),
    /// ASCII text search.
    Ascii { text: String, case_sensitive: bool },
    /// UTF-8 text search.
    Utf8 { text: String, case_sensitive: bool },
    /// Raw byte sequence search.
    Bytes(Vec<u8>),
}

/// Parse a hex pattern string such as `"DE AD ?? EF"` or `"0xdeadbeef"` into bytes with wildcards.
pub fn parse_hex_pattern(pattern: &str) -> DataResult<Vec<Option<u8>>> {
    let cleaned = pattern.trim().strip_prefix("0x").unwrap_or(pattern.trim());
    let compact: String = cleaned
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '_' && *c != '-')
        .collect();

    if compact.is_empty() {
        return Err(DataError::InvalidHexPattern("pattern is empty".into()));
    }
    if !compact.len().is_multiple_of(2) {
        return Err(DataError::InvalidHexPattern(format!(
            "hex pattern must contain an even number of nibbles (got {})",
            compact.len()
        )));
    }

    let mut out = Vec::with_capacity(compact.len() / 2);
    let bytes = compact.as_bytes();
    for pair in bytes.as_chunks::<2>().0 {
        if pair == b"??" || pair == b"**" {
            out.push(None);
        } else {
            let s = std::str::from_utf8(pair)
                .map_err(|_| DataError::InvalidHexPattern("non-ASCII hex character".into()))?;
            let val = u8::from_str_radix(s, 16)
                .map_err(|_| DataError::InvalidHexPattern(format!("invalid hex byte '{s}'")))?;
            out.push(Some(val));
        }
    }
    Ok(out)
}

/// Multi-Endian Data Inspector decoded values at the cursor byte slice.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DataInspectorValues {
    pub byte_count: usize,
    pub u8_val: Option<u8>,
    pub i8_val: Option<i8>,
    /// 8-bit binary representation of the first byte (e.g. `"01001000"`).
    pub binary_bits: Option<String>,
    pub u16_le: Option<u16>,
    pub u16_be: Option<u16>,
    pub i16_le: Option<i16>,
    pub i16_be: Option<i16>,
    pub u32_le: Option<u32>,
    pub u32_be: Option<u32>,
    pub i32_le: Option<i32>,
    pub i32_be: Option<i32>,
    pub u64_le: Option<u64>,
    pub u64_be: Option<u64>,
    pub i64_le: Option<i64>,
    pub i64_be: Option<i64>,
    pub f32_le: Option<f32>,
    pub f32_be: Option<f32>,
    pub f64_le: Option<f64>,
    pub f64_be: Option<f64>,
    /// First valid UTF-8 character starting at byte 0 (if valid UTF-8).
    pub utf8_char: Option<String>,
    /// Printable UTF-8 preview of the available bytes (up to 16 bytes).
    pub utf8_preview: String,
    /// Decoded UTF-16 Little-Endian preview (requires >= 2 bytes).
    pub utf16_le: Option<String>,
    /// Decoded UTF-16 Big-Endian preview (requires >= 2 bytes).
    pub utf16_be: Option<String>,
}

/// Decode up to 16 bytes into all Multi-Endian Data Inspector primitive & text interpretations.
pub fn inspect_bytes(bytes: &[u8]) -> DataInspectorValues {
    let u8_val = bytes.first().copied();
    let i8_val = u8_val.map(|b| b as i8);
    let binary_bits = u8_val.map(|b| format!("{b:08b}"));

    let b2 = bytes.get(0..2).and_then(|s| <[u8; 2]>::try_from(s).ok());
    let b4 = bytes.get(0..4).and_then(|s| <[u8; 4]>::try_from(s).ok());
    let b8 = bytes.get(0..8).and_then(|s| <[u8; 8]>::try_from(s).ok());

    let u16_le = b2.map(u16::from_le_bytes);
    let u16_be = b2.map(u16::from_be_bytes);
    let i16_le = b2.map(i16::from_le_bytes);
    let i16_be = b2.map(i16::from_be_bytes);

    let u32_le = b4.map(u32::from_le_bytes);
    let u32_be = b4.map(u32::from_be_bytes);
    let i32_le = b4.map(i32::from_le_bytes);
    let i32_be = b4.map(i32::from_be_bytes);

    let u64_le = b8.map(u64::from_le_bytes);
    let u64_be = b8.map(u64::from_be_bytes);
    let i64_le = b8.map(i64::from_le_bytes);
    let i64_be = b8.map(i64::from_be_bytes);

    let f32_le = b4.map(f32::from_le_bytes);
    let f32_be = b4.map(f32::from_be_bytes);
    let f64_le = b8.map(f64::from_le_bytes);
    let f64_be = b8.map(f64::from_be_bytes);

    let preview_slice = &bytes[..bytes.len().min(16)];
    let utf8_char = decode_first_utf8_char(preview_slice);
    let utf8_preview = String::from_utf8_lossy(preview_slice)
        .chars()
        .map(|c| if c.is_control() { '.' } else { c })
        .collect();

    let utf16_le = decode_utf16_preview(preview_slice, true);
    let utf16_be = decode_utf16_preview(preview_slice, false);

    DataInspectorValues {
        byte_count: bytes.len(),
        u8_val,
        i8_val,
        binary_bits,
        u16_le,
        u16_be,
        i16_le,
        i16_be,
        u32_le,
        u32_be,
        i32_le,
        i32_be,
        u64_le,
        u64_be,
        i64_le,
        i64_be,
        f32_le,
        f32_be,
        f64_le,
        f64_be,
        utf8_char,
        utf8_preview,
        utf16_le,
        utf16_be,
    }
}

fn decode_first_utf8_char(bytes: &[u8]) -> Option<String> {
    if bytes.is_empty() {
        return None;
    }
    let max_len = bytes.len().min(4);
    for len in 1..=max_len {
        if let Ok(s) = std::str::from_utf8(&bytes[..len])
            && let Some(ch) = s.chars().next()
        {
            return Some(ch.to_string());
        }
    }
    None
}

fn decode_utf16_preview(bytes: &[u8], little_endian: bool) -> Option<String> {
    if bytes.len() < 2 {
        return None;
    }
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&arr| {
            if little_endian {
                u16::from_le_bytes(arr)
            } else {
                u16::from_be_bytes(arr)
            }
        })
        .collect();

    let decoded: String = std::char::decode_utf16(units)
        .map(|r| match r {
            Ok(c) if !c.is_control() => c,
            _ => '.',
        })
        .collect();
    Some(decoded)
}

/// Interactive two-pane binary comparison session.
#[derive(Debug)]
pub struct HexCompareSession {
    pub left: HexDocument,
    pub right: HexDocument,
    pub bytes_per_row: BytesPerRow,
    pub mode: HexDiffMode,
}

impl HexCompareSession {
    pub fn new(left: HexDocument, right: HexDocument) -> Self {
        Self {
            left,
            right,
            bytes_per_row: BytesPerRow::B16,
            mode: HexDiffMode::ByteByByte,
        }
    }

    pub fn from_files(left: impl AsRef<Path>, right: impl AsRef<Path>) -> DataResult<Self> {
        let l = HexDocument::open_file(left)?;
        let r = HexDocument::open_file(right)?;
        Ok(Self::new(l, r))
    }

    pub fn set_bytes_per_row(&mut self, bpr: BytesPerRow) {
        self.bytes_per_row = bpr;
    }

    pub fn set_mode(&mut self, mode: HexDiffMode) {
        self.mode = mode;
    }

    /// Total virtual rows in byte-by-byte mode.
    pub fn total_rows(&self) -> u64 {
        let max_len = self.left.len().max(self.right.len());
        max_len.div_ceil(self.bytes_per_row.as_u64())
    }

    /// Generate a virtualized window of [`HexRow`]s starting at `start_row`.
    pub fn row_window(&self, start_row: u64, row_count: usize) -> Vec<HexRow> {
        if row_count == 0 {
            return Vec::new();
        }
        let bpr = self.bytes_per_row.as_usize();
        let byte_start = start_row.saturating_mul(bpr as u64);
        let max_bytes = row_count.saturating_mul(bpr);

        match self.mode {
            HexDiffMode::ByteByByte => self.row_window_byte_by_byte(start_row, row_count),
            HexDiffMode::Resync {
                lookahead,
                min_sync_bytes,
            } => self.row_window_resync(
                start_row,
                byte_start,
                byte_start,
                max_bytes,
                lookahead,
                min_sync_bytes,
            ),
        }
    }

    fn row_window_byte_by_byte(&self, start_row: u64, row_count: usize) -> Vec<HexRow> {
        let bpr = self.bytes_per_row.as_usize();
        let total_rows = self.total_rows();
        if start_row >= total_rows {
            return Vec::new();
        }
        let actual_rows = (total_rows - start_row).min(row_count as u64) as usize;
        let byte_start = start_row.saturating_mul(bpr as u64);
        let window_bytes = actual_rows.saturating_mul(bpr);

        let left_buf = self.left.read_slice(byte_start, window_bytes);
        let right_buf = self.right.read_slice(byte_start, window_bytes);

        let mut rows = Vec::with_capacity(actual_rows);
        for r in 0..actual_rows {
            let row_idx = start_row + r as u64;
            let row_byte_off = byte_start + (r * bpr) as u64;
            let slice_off = r * bpr;

            let mut left_bytes = Vec::with_capacity(bpr);
            let mut right_bytes = Vec::with_capacity(bpr);
            let mut statuses = Vec::with_capacity(bpr);
            let mut has_diff = false;

            for c in 0..bpr {
                let lb = left_buf.get(slice_off + c).copied();
                let rb = right_buf.get(slice_off + c).copied();
                let st = match (lb, rb) {
                    (Some(a), Some(b)) if a == b => HexByteStatus::Equal,
                    (Some(_), Some(_)) => {
                        has_diff = true;
                        HexByteStatus::Modified
                    }
                    (Some(_), None) => {
                        has_diff = true;
                        HexByteStatus::LeftOnly
                    }
                    (None, Some(_)) => {
                        has_diff = true;
                        HexByteStatus::RightOnly
                    }
                    (None, None) => HexByteStatus::Equal,
                };
                left_bytes.push(lb);
                right_bytes.push(rb);
                statuses.push(st);
            }

            let left_offset = if left_bytes.iter().any(Option::is_some) {
                Some(row_byte_off)
            } else {
                None
            };
            let right_offset = if right_bytes.iter().any(Option::is_some) {
                Some(row_byte_off)
            } else {
                None
            };

            let (left_hex, left_ascii) = format_hex_and_ascii(&left_bytes);
            let (right_hex, right_ascii) = format_hex_and_ascii(&right_bytes);

            rows.push(HexRow {
                row_index: row_idx,
                left_offset,
                right_offset,
                left_bytes,
                right_bytes,
                statuses,
                left_hex,
                right_hex,
                left_ascii,
                right_ascii,
                has_diff,
            });
        }
        rows
    }

    /// Perform windowed insert/delete resync diff starting at `(left_start, right_start)`.
    pub fn resync_diff_window(
        &self,
        left_start: u64,
        right_start: u64,
        max_bytes: usize,
        lookahead: usize,
        min_sync_bytes: usize,
    ) -> Vec<HexResyncChunk> {
        let lookahead = lookahead.clamp(1, 4096);
        let min_sync = min_sync_bytes.clamp(1, 64);

        let left_buf = self
            .left
            .read_slice(left_start, max_bytes.saturating_add(lookahead + min_sync));
        let right_buf = self
            .right
            .read_slice(right_start, max_bytes.saturating_add(lookahead + min_sync));

        let mut scratch = ResyncScratch::default();
        resync_diff_buffers(
            left_start,
            right_start,
            &left_buf,
            &right_buf,
            max_bytes,
            lookahead,
            min_sync,
            &mut scratch,
        )
    }

    fn row_window_resync(
        &self,
        start_row: u64,
        left_start: u64,
        right_start: u64,
        max_bytes: usize,
        lookahead: usize,
        min_sync_bytes: usize,
    ) -> Vec<HexRow> {
        let lookahead = lookahead.clamp(1, 4096);
        let min_sync = min_sync_bytes.clamp(1, 64);
        let read_len = max_bytes.saturating_add(lookahead + min_sync);

        let left_buf = self.left.read_slice(left_start, read_len);
        let right_buf = self.right.read_slice(right_start, read_len);
        let mut scratch = ResyncScratch::default();
        let chunks = resync_diff_buffers(
            left_start,
            right_start,
            &left_buf,
            &right_buf,
            max_bytes,
            lookahead,
            min_sync,
            &mut scratch,
        );
        let bpr = self.bytes_per_row.as_usize();

        type ResyncBytePair = (Option<(u64, u8)>, Option<(u64, u8)>, HexByteStatus);
        let mut pairs: Vec<ResyncBytePair> = Vec::with_capacity(max_bytes);

        for chunk in chunks {
            let l_rel = (chunk.left_offset - left_start) as usize;
            let r_rel = (chunk.right_offset - right_start) as usize;
            let l_slice = left_buf
                .get(l_rel..l_rel.saturating_add(chunk.left_len))
                .unwrap_or(&[]);
            let r_slice = right_buf
                .get(r_rel..r_rel.saturating_add(chunk.right_len))
                .unwrap_or(&[]);
            let count = chunk.left_len.max(chunk.right_len);
            for k in 0..count {
                let l_item = l_slice.get(k).map(|&b| (chunk.left_offset + k as u64, b));
                let r_item = r_slice.get(k).map(|&b| (chunk.right_offset + k as u64, b));
                pairs.push((l_item, r_item, chunk.status));
            }
        }

        let mut rows = Vec::new();
        for (r_idx, group) in pairs.chunks(bpr).enumerate() {
            let mut left_bytes = Vec::with_capacity(bpr);
            let mut right_bytes = Vec::with_capacity(bpr);
            let mut statuses = Vec::with_capacity(bpr);
            let mut left_offset = None;
            let mut right_offset = None;
            let mut has_diff = false;

            for &(l_item, r_item, st) in group {
                if left_offset.is_none() {
                    left_offset = l_item.map(|(o, _)| o);
                }
                if right_offset.is_none() {
                    right_offset = r_item.map(|(o, _)| o);
                }
                if st != HexByteStatus::Equal {
                    has_diff = true;
                }
                left_bytes.push(l_item.map(|(_, b)| b));
                right_bytes.push(r_item.map(|(_, b)| b));
                statuses.push(st);
            }
            while left_bytes.len() < bpr {
                left_bytes.push(None);
                right_bytes.push(None);
                statuses.push(HexByteStatus::Equal);
            }

            let (left_hex, left_ascii) = format_hex_and_ascii(&left_bytes);
            let (right_hex, right_ascii) = format_hex_and_ascii(&right_bytes);
            rows.push(HexRow {
                row_index: start_row + r_idx as u64,
                left_offset,
                right_offset,
                left_bytes,
                right_bytes,
                statuses,
                left_hex,
                right_hex,
                left_ascii,
                right_ascii,
                has_diff,
            });
        }
        rows
    }

    /// Find the very first differing byte offset in the comparison (O(1) RAM streaming).
    pub fn first_diff_offset(&self) -> Option<u64> {
        let max_len = self.left.len().max(self.right.len());
        if max_len == 0 {
            return None;
        }
        const CHUNK: usize = 64 * 1024;

        if let (Some(l_all), Some(r_all)) = (self.left.unpatched_slice(), self.right.unpatched_slice())
        {
            let common = l_all.len().min(r_all.len());
            let mut pos = 0usize;
            while pos < common {
                let end = (pos + CHUNK).min(common);
                if l_all[pos..end] != r_all[pos..end] {
                    let rel = l_all[pos..end]
                        .iter()
                        .zip(&r_all[pos..end])
                        .position(|(a, b)| a != b)
                        .unwrap_or(0);
                    return Some((pos + rel) as u64);
                }
                pos = end;
            }
            return if l_all.len() != r_all.len() {
                Some(common as u64)
            } else {
                None
            };
        }

        let mut l_buf = vec![0u8; CHUNK];
        let mut r_buf = vec![0u8; CHUNK];
        let mut pos = 0u64;
        while pos < max_len {
            let n = (max_len - pos).min(CHUNK as u64) as usize;
            let ln = self.left.read_slice_into(pos, &mut l_buf[..n]);
            let rn = self.right.read_slice_into(pos, &mut r_buf[..n]);
            let common = ln.min(rn);
            if l_buf[..common] != r_buf[..common] {
                let rel = l_buf[..common]
                    .iter()
                    .zip(&r_buf[..common])
                    .position(|(a, b)| a != b)
                    .unwrap_or(0);
                return Some(pos + rel as u64);
            }
            if ln != rn {
                return Some(pos + common as u64);
            }
            pos += n as u64;
        }
        None
    }

    /// Jump to the start of the next differing byte run strictly after `current_offset`.
    /// If `current_offset` is currently inside a contiguous diff run, skips past that run first.
    pub fn next_diff_offset(&self, current_offset: u64) -> Option<u64> {
        let left_len = self.left.len();
        let right_len = self.right.len();
        let min_len = left_len.min(right_len);
        let max_len = left_len.max(right_len);
        if current_offset >= max_len {
            return None;
        }

        const CHUNK: usize = 64 * 1024;
        let mut skipping_current_run = self.is_diff_at(current_offset);
        let mut pos = current_offset.saturating_add(1);
        if pos >= max_len {
            return None;
        }
        // Beyond min_len every byte is a diff, so if we're still skipping the current run
        // there can be no equal separator before EOF.
        if skipping_current_run && pos >= min_len {
            return None;
        }

        let mut l_buf = Vec::new();
        let mut r_buf = Vec::new();
        let unpatched = match (self.left.unpatched_slice(), self.right.unpatched_slice()) {
            (Some(l), Some(r)) => Some((l, r)),
            _ => {
                l_buf.resize(CHUNK, 0);
                r_buf.resize(CHUNK, 0);
                None
            }
        };

        while pos < max_len {
            if skipping_current_run && pos >= min_len {
                return None;
            }
            let n = (max_len - pos).min(CHUNK as u64) as usize;
            let (ls, rs): (&[u8], &[u8]) = if let Some((l_all, r_all)) = unpatched {
                let p = pos as usize;
                let le = p.saturating_add(n).min(l_all.len());
                let re = p.saturating_add(n).min(r_all.len());
                let l_slice = if p < le { &l_all[p..le] } else { &[] };
                let r_slice = if p < re { &r_all[p..re] } else { &[] };
                (l_slice, r_slice)
            } else {
                let ln = self.left.read_slice_into(pos, &mut l_buf[..n]);
                let rn = self.right.read_slice_into(pos, &mut r_buf[..n]);
                (&l_buf[..ln], &r_buf[..rn])
            };

            let common = ls.len().min(rs.len());
            if ls.len() == rs.len() && ls == rs {
                // Entire chunk is equal: if we were skipping a diff run, it just ended!
                skipping_current_run = false;
                pos += n as u64;
                continue;
            }

            if !skipping_current_run {
                if ls[..common] != rs[..common] {
                    let rel = ls[..common]
                        .iter()
                        .zip(&rs[..common])
                        .position(|(a, b)| a != b)
                        .unwrap_or(0);
                    return Some(pos + rel as u64);
                }
                if ls.len() != rs.len() {
                    return Some(pos + common as u64);
                }
            } else {
                // Scan until we hit an equal byte in `[0..common)`, then find first diff after it.
                let mut eq_idx = None;
                for i in 0..common {
                    if ls[i] == rs[i] {
                        eq_idx = Some(i);
                        break;
                    }
                }
                if let Some(first_eq) = eq_idx {
                    skipping_current_run = false;
                    let start = first_eq + 1;
                    if start < common && ls[start..common] != rs[start..common] {
                        let rel = ls[start..common]
                            .iter()
                            .zip(&rs[start..common])
                            .position(|(a, b)| a != b)
                            .unwrap_or(0);
                        return Some(pos + (start + rel) as u64);
                    }
                    if ls.len() != rs.len() {
                        return Some(pos + common as u64);
                    }
                }
            }

            pos += n as u64;
        }
        None
    }

    /// Jump to the start of the previous differing byte run strictly before `current_offset`.
    pub fn prev_diff_offset(&self, current_offset: u64) -> Option<u64> {
        let max_len = self.left.len().max(self.right.len());
        if current_offset == 0 || max_len == 0 {
            return None;
        }

        let mut cursor = current_offset.min(max_len);
        // First walk back to the start of the current diff run if we're inside one.
        if cursor < max_len && self.is_diff_at(cursor) {
            cursor = self.skip_back_diff_run(cursor);
        }
        if cursor == 0 {
            return None;
        }

        let found_diff_end = self.find_prev_diff_end(cursor)?;
        Some(self.skip_back_diff_run(found_diff_end))
    }

    /// Walk backward in 64 KiB chunks from `pos` over contiguous differing bytes, returning the
    /// smallest offset `start <= pos` such that `start == 0 || !is_diff_at(start - 1)`.
    fn skip_back_diff_run(&self, mut pos: u64) -> u64 {
        let min_len = self.left.len().min(self.right.len());
        if pos > min_len {
            pos = min_len;
        }
        if pos == 0 {
            return 0;
        }

        const CHUNK: u64 = 64 * 1024;
        if let (Some(l_all), Some(r_all)) = (self.left.unpatched_slice(), self.right.unpatched_slice())
        {
            while pos > 0 {
                let start = pos.saturating_sub(CHUNK);
                let s = start as usize;
                let e = pos as usize;
                let ls = &l_all[s..e];
                let rs = &r_all[s..e];
                if ls == rs {
                    return pos;
                }
                for i in (0..ls.len()).rev() {
                    if ls[i] == rs[i] {
                        return start + i as u64 + 1;
                    }
                }
                pos = start;
            }
            return 0;
        }

        let mut l_buf = vec![0u8; CHUNK as usize];
        let mut r_buf = vec![0u8; CHUNK as usize];
        while pos > 0 {
            let start = pos.saturating_sub(CHUNK);
            let n = (pos - start) as usize;
            let ln = self.left.read_slice_into(start, &mut l_buf[..n]);
            let rn = self.right.read_slice_into(start, &mut r_buf[..n]);
            let common = ln.min(rn);
            if common == n && l_buf[..n] == r_buf[..n] {
                return pos;
            }
            for i in (0..common).rev() {
                if l_buf[i] == r_buf[i] {
                    return start + i as u64 + 1;
                }
            }
            pos = start;
        }
        0
    }

    /// Stream backward in 64 KiB chunks strictly before `end` with SIMD slice equality skips to
    /// find the highest offset `< end` where left and right differ.
    fn find_prev_diff_end(&self, mut end: u64) -> Option<u64> {
        let min_len = self.left.len().min(self.right.len());
        if end == 0 {
            return None;
        }
        if end > min_len {
            return Some(end - 1);
        }

        const CHUNK: u64 = 64 * 1024;
        if let (Some(l_all), Some(r_all)) = (self.left.unpatched_slice(), self.right.unpatched_slice())
        {
            while end > 0 {
                let start = end.saturating_sub(CHUNK);
                let s = start as usize;
                let e = end as usize;
                let ls = &l_all[s..e];
                let rs = &r_all[s..e];
                if ls != rs {
                    for i in (0..ls.len()).rev() {
                        if ls[i] != rs[i] {
                            return Some(start + i as u64);
                        }
                    }
                }
                end = start;
            }
            return None;
        }

        let mut l_buf = vec![0u8; CHUNK as usize];
        let mut r_buf = vec![0u8; CHUNK as usize];
        while end > 0 {
            let start = end.saturating_sub(CHUNK);
            let n = (end - start) as usize;
            let ln = self.left.read_slice_into(start, &mut l_buf[..n]);
            let rn = self.right.read_slice_into(start, &mut r_buf[..n]);
            if ln != rn {
                return Some(start + (ln.max(rn) - 1) as u64);
            }
            if l_buf[..ln] != r_buf[..rn] {
                for i in (0..ln).rev() {
                    if l_buf[i] != r_buf[i] {
                        return Some(start + i as u64);
                    }
                }
            }
            end = start;
        }
        None
    }

    /// Search for a hex pattern, ASCII, UTF-8, or raw byte sequence on `side` starting at `start_offset`.
    pub fn search(
        &self,
        side: HexSide,
        query: &HexSearchQuery,
        start_offset: u64,
    ) -> DataResult<Option<u64>> {
        let doc = self.document(side);
        search_document(doc, query, start_offset)
    }

    /// Decode Multi-Endian Data Inspector values at `(side, offset)`.
    pub fn inspect_at(&self, side: HexSide, offset: u64) -> DataInspectorValues {
        let slice = self.document(side).read_slice(offset, 16);
        inspect_bytes(&slice)
    }

    /// Copy `[offset .. offset + len]` from `from` side to the opposite side (undoable).
    pub fn copy_range(&mut self, from: HexSide, offset: u64, len: usize) -> DataResult<()> {
        let data = self.document(from).read_slice(offset, len);
        if data.is_empty() {
            return Ok(());
        }
        self.document_mut(from.opposite()).set_bytes(offset, &data)
    }

    pub fn document(&self, side: HexSide) -> &HexDocument {
        match side {
            HexSide::Left => &self.left,
            HexSide::Right => &self.right,
        }
    }

    pub fn document_mut(&mut self, side: HexSide) -> &mut HexDocument {
        match side {
            HexSide::Left => &mut self.left,
            HexSide::Right => &mut self.right,
        }
    }

    /// Capture a thread-safe [`HexOverviewSnapshot`] for background overview scanning.
    pub fn overview_snapshot(&self) -> HexOverviewSnapshot {
        HexOverviewSnapshot {
            left_source: self.left.snapshot_source(),
            right_source: self.right.snapshot_source(),
            left_patches: self.left.patches.clone(),
            right_patches: self.right.patches.clone(),
            left_override_len: self.left.override_len,
            right_override_len: self.right.override_len,
            bytes_per_row: self.bytes_per_row,
            mode: self.mode,
        }
    }

    /// Compute `num_buckets` proportional diff-overview buckets across the entire binary comparison.
    ///
    /// - In [`HexDiffMode::ByteByByte`]:
    ///   - Files up to `64 MiB` are scanned exhaustively in reusable 256 KiB chunks (with sparse
    ///     patches applied and fast SIMD slice equality skip) so zero byte diffs are missed.
    ///   - Files larger than `64 MiB` sample an evenly distributed 4 KiB window per bucket,
    ///     classify full length-tail differences exactly, and fold in every sparse patch offset.
    /// - In [`HexDiffMode::Resync`]:
    ///   - Scans aligned windows across all rows when `total_rows <= 65_536`, or samples per
    ///     bucket on larger files, mapping Deleted/LeftOnly -> `has_removed`,
    ///     Inserted/RightOnly -> `has_added`, and Modified -> `has_modified`.
    pub fn compute_overview_buckets(&self, num_buckets: usize) -> Vec<HexOverviewBucket> {
        const FULL_BYTE_SCAN_LIMIT: u64 = 64 * 1024 * 1024;
        const FULL_RESYNC_ROW_LIMIT: u64 = 65_536;

        if num_buckets == 0 {
            return Vec::new();
        }
        let max_len = self.left.len().max(self.right.len());
        if max_len == 0 {
            return vec![HexOverviewBucket::default(); num_buckets];
        }

        match self.mode {
            HexDiffMode::ByteByByte => {
                self.compute_overview_byte_by_byte(num_buckets, FULL_BYTE_SCAN_LIMIT)
            }
            HexDiffMode::Resync {
                lookahead,
                min_sync_bytes,
            } => self.compute_overview_resync(
                num_buckets,
                lookahead,
                min_sync_bytes,
                FULL_RESYNC_ROW_LIMIT,
            ),
        }
    }

    fn compute_overview_byte_by_byte(
        &self,
        num_buckets: usize,
        full_scan_limit: u64,
    ) -> Vec<HexOverviewBucket> {
        let left_len = self.left.len();
        let right_len = self.right.len();
        let max_len = left_len.max(right_len);
        let mut buckets = vec![HexOverviewBucket::default(); num_buckets];
        if max_len == 0 {
            return buckets;
        }

        let nb = num_buckets as u128;
        let ml = max_len as u128;

        if max_len <= full_scan_limit {
            const CHUNK_CAP: usize = 256 * 1024;
            let mut l_buf = vec![0u8; CHUNK_CAP];
            let mut r_buf = vec![0u8; CHUNK_CAP];

            for (b_idx, bucket) in buckets.iter_mut().enumerate() {
                let raw_start = ((b_idx as u128) * ml / nb) as u64;
                let raw_end = (((b_idx as u128) + 1) * ml / nb) as u64;
                let (b_start, b_end) = if raw_end > raw_start {
                    (raw_start, raw_end)
                } else {
                    (raw_start, (raw_start + 1).min(max_len))
                };
                let span = b_end.saturating_sub(b_start);
                if span == 0 {
                    continue;
                }

                let mut diff_bytes = 0u64;

                // Overlapping byte range [b_start .. overlap_end)
                let overlap_end = b_end.min(left_len).min(right_len);
                let mut pos = b_start;
                while pos < overlap_end {
                    let n = (overlap_end - pos).min(CHUNK_CAP as u64) as usize;
                    let ln = self.left.read_slice_into(pos, &mut l_buf[..n]);
                    let rn = self.right.read_slice_into(pos, &mut r_buf[..n]);
                    let common = ln.min(rn);
                    if l_buf[..common] != r_buf[..common] {
                        let mut mods = 0u64;
                        for i in 0..common {
                            if l_buf[i] != r_buf[i] {
                                mods += 1;
                            }
                        }
                        if mods > 0 {
                            bucket.has_modified = true;
                            diff_bytes += mods;
                        }
                    }
                    pos += n as u64;
                }

                // Left-only tail inside this bucket
                let lo_start = b_start.max(right_len);
                let lo_end = b_end.min(left_len);
                if lo_start < lo_end {
                    bucket.has_removed = true;
                    diff_bytes += lo_end - lo_start;
                }

                // Right-only tail inside this bucket
                let ro_start = b_start.max(left_len);
                let ro_end = b_end.min(right_len);
                if ro_start < ro_end {
                    bucket.has_added = true;
                    diff_bytes += ro_end - ro_start;
                }

                bucket.diff_ratio = ((diff_bytes as f64) / (span as f64)).clamp(0.0, 1.0) as f32;
            }
        } else {
            // Multi-GB fast path: evenly distributed 4 KiB window per bucket + exact length tails
            // + every sparse patch offset folded in.
            const SAMPLE_WINDOW: usize = 4096;
            let mut l_buf = vec![0u8; SAMPLE_WINDOW];
            let mut r_buf = vec![0u8; SAMPLE_WINDOW];

            for (b_idx, bucket) in buckets.iter_mut().enumerate() {
                let raw_start = ((b_idx as u128) * ml / nb) as u64;
                let raw_end = (((b_idx as u128) + 1) * ml / nb) as u64;
                let (b_start, b_end) = if raw_end > raw_start {
                    (raw_start, raw_end)
                } else {
                    (raw_start, (raw_start + 1).min(max_len))
                };
                let span = b_end.saturating_sub(b_start);
                if span == 0 {
                    continue;
                }

                // Exact length-tail presence across the entire bucket span
                let lo_start = b_start.max(right_len);
                let lo_end = b_end.min(left_len);
                let removed_bytes = lo_end.saturating_sub(lo_start);
                if removed_bytes > 0 {
                    bucket.has_removed = true;
                }

                let ro_start = b_start.max(left_len);
                let ro_end = b_end.min(right_len);
                let added_bytes = ro_end.saturating_sub(ro_start);
                if added_bytes > 0 {
                    bucket.has_added = true;
                }

                // Sample 4 KiB window inside the overlapping portion of this bucket
                let overlap_end = b_end.min(left_len).min(right_len);
                let mut sampled_total = 0u64;
                let mut sampled_mods = 0u64;
                if b_start < overlap_end {
                    let overlap_span = overlap_end - b_start;
                    let sample_len = overlap_span.min(SAMPLE_WINDOW as u64) as usize;
                    let sample_start = b_start + (overlap_span - sample_len as u64) / 2;
                    let ln = self.left.read_slice_into(sample_start, &mut l_buf[..sample_len]);
                    let rn = self.right.read_slice_into(sample_start, &mut r_buf[..sample_len]);
                    let common = ln.min(rn);
                    sampled_total = common as u64;
                    if l_buf[..common] != r_buf[..common] {
                        for i in 0..common {
                            if l_buf[i] != r_buf[i] {
                                sampled_mods += 1;
                            }
                        }
                        if sampled_mods > 0 {
                            bucket.has_modified = true;
                        }
                    }
                }

                let tail_ratio = ((removed_bytes + added_bytes) as f64) / (span as f64);
                let overlap_weight =
                    (overlap_end.saturating_sub(b_start) as f64) / (span as f64);
                let mod_ratio = if sampled_total > 0 {
                    (sampled_mods as f64 / sampled_total as f64) * overlap_weight
                } else {
                    0.0
                };
                bucket.diff_ratio = (tail_ratio + mod_ratio).clamp(0.0, 1.0) as f32;
            }

            self.fold_sparse_patches_into_buckets(&mut buckets, max_len);
        }

        buckets
    }

    fn compute_overview_resync(
        &self,
        num_buckets: usize,
        lookahead: usize,
        min_sync_bytes: usize,
        full_row_limit: u64,
    ) -> Vec<HexOverviewBucket> {
        let total_rows = self.total_rows();
        let mut buckets = vec![HexOverviewBucket::default(); num_buckets];
        if total_rows == 0 {
            return buckets;
        }

        let bpr = self.bytes_per_row.as_usize();
        let nb = num_buckets as u128;
        let tr = total_rows as u128;

        let lookahead = lookahead.clamp(1, 4096);
        let min_sync = min_sync_bytes.clamp(1, 64);

        if total_rows <= full_row_limit {
            let mut total_counts = vec![0u64; num_buckets];
            let mut diff_counts = vec![0u64; num_buckets];

            const WINDOW_ROWS: usize = 256;
            let max_window_bytes = WINDOW_ROWS.saturating_mul(bpr);
            let buf_cap = max_window_bytes.saturating_add(lookahead + min_sync);
            let mut l_buf = vec![0u8; buf_cap];
            let mut r_buf = vec![0u8; buf_cap];
            let mut scratch = ResyncScratch::default();

            let mut start_row = 0u64;
            while start_row < total_rows {
                let rows_this = (total_rows - start_row).min(WINDOW_ROWS as u64) as usize;
                let byte_start = start_row.saturating_mul(bpr as u64);
                let max_bytes = rows_this.saturating_mul(bpr);
                let read_len = max_bytes.saturating_add(lookahead + min_sync);
                let ln = self.left.read_slice_into(byte_start, &mut l_buf[..read_len]);
                let rn = self.right.read_slice_into(byte_start, &mut r_buf[..read_len]);
                let chunks = resync_diff_buffers(
                    byte_start,
                    byte_start,
                    &l_buf[..ln],
                    &r_buf[..rn],
                    max_bytes,
                    lookahead,
                    min_sync,
                    &mut scratch,
                );

                let mut emitted = 0usize;
                for chunk in chunks {
                    let count = chunk.left_len.max(chunk.right_len);
                    if count == 0 {
                        continue;
                    }
                    // Map each row touched by this chunk into its proportional bucket(s)
                    let mut rem = count;
                    while rem > 0 {
                        let row_rel = emitted / bpr;
                        let row_rem_in_row = bpr - (emitted % bpr);
                        let step = rem.min(row_rem_in_row);
                        let row_idx = (start_row + row_rel as u64).min(total_rows - 1);

                        let b0 = ((row_idx as u128) * nb / tr) as usize;
                        let b1_raw = (((row_idx as u128) + 1) * nb / tr) as usize;
                        let b1 = b1_raw.max(b0 + 1).min(num_buckets);

                        for b in b0..b1 {
                            total_counts[b] += step as u64;
                            match chunk.status {
                                HexByteStatus::Equal => {}
                                HexByteStatus::LeftOnly | HexByteStatus::Deleted => {
                                    buckets[b].has_removed = true;
                                    diff_counts[b] += step as u64;
                                }
                                HexByteStatus::RightOnly | HexByteStatus::Inserted => {
                                    buckets[b].has_added = true;
                                    diff_counts[b] += step as u64;
                                }
                                HexByteStatus::Modified => {
                                    buckets[b].has_modified = true;
                                    diff_counts[b] += step as u64;
                                }
                            }
                        }

                        emitted += step;
                        rem -= step;
                    }
                }

                start_row += rows_this as u64;
            }

            for b in 0..num_buckets {
                if total_counts[b] > 0 {
                    buckets[b].diff_ratio =
                        ((diff_counts[b] as f64) / (total_counts[b] as f64)).clamp(0.0, 1.0) as f32;
                }
            }
        } else {
            let sample_bytes = (16 * bpr).min(4096);
            let read_len = sample_bytes.saturating_add(lookahead + min_sync);
            let mut l_buf = vec![0u8; read_len];
            let mut r_buf = vec![0u8; read_len];
            let mut scratch = ResyncScratch::default();

            for (b_idx, bucket) in buckets.iter_mut().enumerate() {
                let sample_row = ((b_idx as u128) * tr / nb) as u64;
                let byte_start = sample_row.saturating_mul(bpr as u64);
                let ln = self.left.read_slice_into(byte_start, &mut l_buf[..read_len]);
                let rn = self.right.read_slice_into(byte_start, &mut r_buf[..read_len]);
                let chunks = resync_diff_buffers(
                    byte_start,
                    byte_start,
                    &l_buf[..ln],
                    &r_buf[..rn],
                    sample_bytes,
                    lookahead,
                    min_sync,
                    &mut scratch,
                );
                let mut total_units = 0u64;
                let mut diff_units = 0u64;
                for chunk in chunks {
                    let count = chunk.left_len.max(chunk.right_len) as u64;
                    total_units += count;
                    match chunk.status {
                        HexByteStatus::Equal => {}
                        HexByteStatus::LeftOnly | HexByteStatus::Deleted => {
                            bucket.has_removed = true;
                            diff_units += count;
                        }
                        HexByteStatus::RightOnly | HexByteStatus::Inserted => {
                            bucket.has_added = true;
                            diff_units += count;
                        }
                        HexByteStatus::Modified => {
                            bucket.has_modified = true;
                            diff_units += count;
                        }
                    }
                }
                if total_units > 0 {
                    bucket.diff_ratio =
                        ((diff_units as f64) / (total_units as f64)).clamp(0.0, 1.0) as f32;
                }
            }
            let max_len = self.left.len().max(self.right.len());
            self.fold_sparse_patches_into_buckets(&mut buckets, max_len);
        }

        buckets
    }

    fn fold_sparse_patches_into_buckets(&self, buckets: &mut [HexOverviewBucket], max_len: u64) {
        if buckets.is_empty() || max_len == 0 {
            return;
        }
        let nb = buckets.len() as u128;
        let ml = max_len as u128;
        let min_ratio = (1.0 / (max_len / (buckets.len() as u64).max(1)).max(1) as f32)
            .clamp(1e-4, 1.0);

        for &off in self.left.patches.keys().chain(self.right.patches.keys()) {
            if off >= max_len {
                continue;
            }
            let b_idx = (((off as u128) * nb) / ml).min(nb - 1) as usize;
            let bucket = &mut buckets[b_idx];
            match (self.left.byte_at(off), self.right.byte_at(off)) {
                (Some(a), Some(b)) if a != b => {
                    bucket.has_modified = true;
                    bucket.diff_ratio = bucket.diff_ratio.max(min_ratio);
                }
                (Some(_), None) => {
                    bucket.has_removed = true;
                    bucket.diff_ratio = bucket.diff_ratio.max(min_ratio);
                }
                (None, Some(_)) => {
                    bucket.has_added = true;
                    bucket.diff_ratio = bucket.diff_ratio.max(min_ratio);
                }
                _ => {}
            }
        }
    }

    fn is_diff_at(&self, offset: u64) -> bool {
        self.left.byte_at(offset) != self.right.byte_at(offset)
    }
}

/// Streaming O(1)-RAM SIMD-accelerated search over a [`HexDocument`].
pub fn search_document(
    doc: &HexDocument,
    query: &HexSearchQuery,
    start_offset: u64,
) -> DataResult<Option<u64>> {
    let total = doc.len();
    if start_offset >= total {
        return Ok(None);
    }

    match query {
        HexSearchQuery::HexPattern(pat_str) => {
            let pattern = parse_hex_pattern(pat_str)?;
            if pattern.iter().all(Option::is_some) {
                let exact: Vec<u8> = pattern.into_iter().map(Option::unwrap).collect();
                Ok(stream_search_exact(doc, &exact, start_offset))
            } else {
                Ok(stream_search_masked(doc, &pattern, start_offset))
            }
        }
        HexSearchQuery::Bytes(bytes) => {
            if bytes.is_empty() {
                return Err(DataError::InvalidHexPattern("search bytes empty".into()));
            }
            Ok(stream_search_exact(doc, bytes, start_offset))
        }
        HexSearchQuery::Ascii {
            text,
            case_sensitive,
        }
        | HexSearchQuery::Utf8 {
            text,
            case_sensitive,
        } => {
            if text.is_empty() {
                return Err(DataError::InvalidHexPattern("search text empty".into()));
            }
            if *case_sensitive {
                Ok(stream_search_exact(doc, text.as_bytes(), start_offset))
            } else {
                let needle = text.to_ascii_lowercase().into_bytes();
                Ok(stream_search_ascii_ci(doc, &needle, start_offset))
            }
        }
    }
}

fn stream_search_exact(doc: &HexDocument, needle: &[u8], start_offset: u64) -> Option<u64> {
    let pat_len = needle.len();
    let total = doc.len();
    if pat_len == 0 || total.saturating_sub(start_offset) < pat_len as u64 {
        return None;
    }

    let finder = memchr::memmem::Finder::new(needle);

    if let Some(data) = doc.unpatched_slice() {
        let start = usize::try_from(start_offset).ok()?;
        if start >= data.len() || data.len() - start < pat_len {
            return None;
        }
        return finder
            .find(&data[start..])
            .map(|rel| start_offset + rel as u64);
    }

    const CHUNK: usize = 64 * 1024;
    let step = CHUNK.max(pat_len);
    let read_cap = step + pat_len - 1;
    let mut buf = vec![0u8; read_cap];
    let mut pos = start_offset;

    while pos + pat_len as u64 <= total {
        let read_len = ((total - pos) as usize).min(read_cap);
        let n = doc.read_slice_into(pos, &mut buf[..read_len]);
        if n < pat_len {
            break;
        }
        if let Some(rel) = finder.find(&buf[..n]) {
            return Some(pos + rel as u64);
        }
        if pos + n as u64 >= total {
            break;
        }
        pos = pos.saturating_add(step as u64);
    }
    None
}

fn find_masked_in_slice(
    haystack: &[u8],
    pat_len: usize,
    anchor_idx: usize,
    anchor_byte: u8,
    rest_checks: &[(usize, u8)],
) -> Option<usize> {
    if haystack.len() < pat_len {
        return None;
    }
    let search_end = haystack.len() - pat_len + anchor_idx + 1;
    let search_slice = &haystack[anchor_idx..search_end];
    memchr::memchr_iter(anchor_byte, search_slice).find(|&i| {
        rest_checks
            .iter()
            .all(|&(j, expected)| haystack[i + j] == expected)
    })
}

fn stream_search_masked(
    doc: &HexDocument,
    pattern: &[Option<u8>],
    start_offset: u64,
) -> Option<u64> {
    let pat_len = pattern.len();
    let total = doc.len();
    if pat_len == 0 || total.saturating_sub(start_offset) < pat_len as u64 {
        return None;
    }

    let Some((anchor_idx, anchor_byte)) = pattern
        .iter()
        .enumerate()
        .find_map(|(i, &opt)| opt.map(|b| (i, b)))
    else {
        // Pure wildcard pattern (`?? ?? ...`) matches immediately at `start_offset`.
        return Some(start_offset);
    };

    let rest_checks: Vec<(usize, u8)> = pattern
        .iter()
        .enumerate()
        .filter_map(|(j, &opt)| opt.filter(|_| j != anchor_idx).map(|b| (j, b)))
        .collect();

    if let Some(data) = doc.unpatched_slice() {
        let start = usize::try_from(start_offset).ok()?;
        if start >= data.len() || data.len() - start < pat_len {
            return None;
        }
        return find_masked_in_slice(&data[start..], pat_len, anchor_idx, anchor_byte, &rest_checks)
            .map(|rel| start_offset + rel as u64);
    }

    const CHUNK: usize = 64 * 1024;
    let step = CHUNK.max(pat_len);
    let read_cap = step + pat_len - 1;
    let mut buf = vec![0u8; read_cap];
    let mut pos = start_offset;

    while pos + pat_len as u64 <= total {
        let read_len = ((total - pos) as usize).min(read_cap);
        let n = doc.read_slice_into(pos, &mut buf[..read_len]);
        if n < pat_len {
            break;
        }
        if let Some(rel) =
            find_masked_in_slice(&buf[..n], pat_len, anchor_idx, anchor_byte, &rest_checks)
        {
            return Some(pos + rel as u64);
        }
        if pos + n as u64 >= total {
            break;
        }
        pos = pos.saturating_add(step as u64);
    }
    None
}

fn find_ascii_ci_in_slice(haystack: &[u8], needle_lower: &[u8]) -> Option<usize> {
    let pat_len = needle_lower.len();
    if pat_len == 0 || haystack.len() < pat_len {
        return None;
    }
    let search_slice = &haystack[..haystack.len() - pat_len + 1];
    let b0 = needle_lower[0];
    let tail = &needle_lower[1..];

    if b0.is_ascii_lowercase() {
        let b0_upper = b0.to_ascii_uppercase();
        for i in memchr::memchr2_iter(b0, b0_upper, search_slice) {
            if haystack[i + 1..i + pat_len].eq_ignore_ascii_case(tail) {
                return Some(i);
            }
        }
    } else {
        for i in memchr::memchr_iter(b0, search_slice) {
            if haystack[i + 1..i + pat_len].eq_ignore_ascii_case(tail) {
                return Some(i);
            }
        }
    }
    None
}

fn stream_search_ascii_ci(doc: &HexDocument, needle_lower: &[u8], start_offset: u64) -> Option<u64> {
    let pat_len = needle_lower.len();
    let total = doc.len();
    if pat_len == 0 || total.saturating_sub(start_offset) < pat_len as u64 {
        return None;
    }

    if let Some(data) = doc.unpatched_slice() {
        let start = usize::try_from(start_offset).ok()?;
        if start >= data.len() || data.len() - start < pat_len {
            return None;
        }
        return find_ascii_ci_in_slice(&data[start..], needle_lower)
            .map(|rel| start_offset + rel as u64);
    }

    const CHUNK: usize = 64 * 1024;
    let step = CHUNK.max(pat_len);
    let read_cap = step + pat_len - 1;
    let mut buf = vec![0u8; read_cap];
    let mut pos = start_offset;

    while pos + pat_len as u64 <= total {
        let read_len = ((total - pos) as usize).min(read_cap);
        let n = doc.read_slice_into(pos, &mut buf[..read_len]);
        if n < pat_len {
            break;
        }
        if let Some(rel) = find_ascii_ci_in_slice(&buf[..n], needle_lower) {
            return Some(pos + rel as u64);
        }
        if pos + n as u64 >= total {
            break;
        }
        pos = pos.saturating_add(step as u64);
    }
    None
}

const RESYNC_TABLE_BITS: usize = 12;
const RESYNC_TABLE_SIZE: usize = 1 << RESYNC_TABLE_BITS;
const RESYNC_NONE: u32 = u32::MAX;
const RESYNC_MAX_PROBES: usize = 64;

#[derive(Default)]
struct ResyncScratch {
    head_l: Vec<u32>,
    head_r: Vec<u32>,
    next_l: Vec<u32>,
    next_r: Vec<u32>,
}

impl ResyncScratch {
    fn build_index(&mut self, left_buf: &[u8], right_buf: &[u8], min_sync: usize) {
        if self.head_l.len() != RESYNC_TABLE_SIZE {
            self.head_l.resize(RESYNC_TABLE_SIZE, RESYNC_NONE);
            self.head_r.resize(RESYNC_TABLE_SIZE, RESYNC_NONE);
        } else {
            self.head_l.fill(RESYNC_NONE);
            self.head_r.fill(RESYNC_NONE);
        }

        let l_count = left_buf.len().saturating_add(1).saturating_sub(min_sync);
        self.next_l.resize(l_count, RESYNC_NONE);
        for pos in (0..l_count).rev() {
            let h = resync_anchor_hash(left_buf, pos, min_sync);
            self.next_l[pos] = self.head_l[h];
            self.head_l[h] = pos as u32;
        }

        let r_count = right_buf.len().saturating_add(1).saturating_sub(min_sync);
        self.next_r.resize(r_count, RESYNC_NONE);
        for pos in (0..r_count).rev() {
            let h = resync_anchor_hash(right_buf, pos, min_sync);
            self.next_r[pos] = self.head_r[h];
            self.head_r[h] = pos as u32;
        }
    }

    /// Find smallest `d` in `1..=max_d` where `left_buf[li..li+min_sync] == right_buf[ri+d..ri+d+min_sync]`.
    fn find_earliest_in_right(
        &mut self,
        left_buf: &[u8],
        li: usize,
        right_buf: &[u8],
        ri: usize,
        max_d: usize,
        min_sync: usize,
    ) -> Option<usize> {
        if li + min_sync > left_buf.len() || ri + 1 + min_sync > right_buf.len() {
            return None;
        }
        let h = resync_anchor_hash(left_buf, li, min_sync);
        let mut head = self.head_r[h];
        while head != RESYNC_NONE && (head as usize) <= ri {
            head = self.next_r[head as usize];
        }
        self.head_r[h] = head;

        let mut p = head;
        let mut probes = 0usize;
        while p != RESYNC_NONE && probes < RESYNC_MAX_PROBES {
            let pos = p as usize;
            let d = pos - ri;
            if d > max_d {
                break;
            }
            if matches_run(left_buf, li, right_buf, pos, min_sync) {
                return Some(d);
            }
            p = self.next_r[pos];
            probes += 1;
        }
        None
    }

    /// Find smallest `d` in `1..=max_d` where `left_buf[li+d..li+d+min_sync] == right_buf[ri..ri+min_sync]`.
    fn find_earliest_in_left(
        &mut self,
        left_buf: &[u8],
        li: usize,
        right_buf: &[u8],
        ri: usize,
        max_d: usize,
        min_sync: usize,
    ) -> Option<usize> {
        if ri + min_sync > right_buf.len() || li + 1 + min_sync > left_buf.len() {
            return None;
        }
        let h = resync_anchor_hash(right_buf, ri, min_sync);
        let mut head = self.head_l[h];
        while head != RESYNC_NONE && (head as usize) <= li {
            head = self.next_l[head as usize];
        }
        self.head_l[h] = head;

        let mut p = head;
        let mut probes = 0usize;
        while p != RESYNC_NONE && probes < RESYNC_MAX_PROBES {
            let pos = p as usize;
            let d = pos - li;
            if d > max_d {
                break;
            }
            if matches_run(left_buf, pos, right_buf, ri, min_sync) {
                return Some(d);
            }
            p = self.next_l[pos];
            probes += 1;
        }
        None
    }
}

#[inline]
fn resync_anchor_hash(buf: &[u8], pos: usize, min_sync: usize) -> usize {
    let key: u32 = if min_sync >= 4 {
        let first = u32::from_ne_bytes([buf[pos], buf[pos + 1], buf[pos + 2], buf[pos + 3]]);
        if min_sync > 4 {
            let end = pos + min_sync - 4;
            let last = u32::from_ne_bytes([buf[end], buf[end + 1], buf[end + 2], buf[end + 3]]);
            first ^ last.rotate_left(13)
        } else {
            first
        }
    } else {
        let mut k = 0u32;
        for i in 0..min_sync {
            k = (k << 8) | (buf[pos + i] as u32);
        }
        k
    };
    ((key.wrapping_mul(0x9E37_79B1)) >> (32 - RESYNC_TABLE_BITS)) as usize
}

#[allow(clippy::too_many_arguments)]
fn resync_diff_buffers(
    left_start: u64,
    right_start: u64,
    left_buf: &[u8],
    right_buf: &[u8],
    max_bytes: usize,
    lookahead: usize,
    min_sync: usize,
    scratch: &mut ResyncScratch,
) -> Vec<HexResyncChunk> {
    let mut chunks: Vec<HexResyncChunk> = Vec::new();
    let (mut li, mut ri) = (0usize, 0usize);
    let mut emitted = 0usize;
    let mut index_built = false;
    let mut miss_streak = 0u32;

    while emitted < max_bytes && (li < left_buf.len() || ri < right_buf.len()) {
        // Equal run (with full-remaining SIMD fast path)
        if li < left_buf.len() && ri < right_buf.len() && left_buf[li] == right_buf[ri] {
            miss_streak = 0;
            let rem = (max_bytes - emitted)
                .min(left_buf.len() - li)
                .min(right_buf.len() - ri);
            let start_l = li;
            let start_r = ri;
            if left_buf[li..li + rem] == right_buf[ri..ri + rem] {
                li += rem;
                ri += rem;
                emitted += rem;
            } else {
                let mut eq_len = 0usize;
                while eq_len < rem && left_buf[li + eq_len] == right_buf[ri + eq_len] {
                    eq_len += 1;
                }
                li += eq_len;
                ri += eq_len;
                emitted += eq_len;
            }
            push_or_merge_chunk(
                &mut chunks,
                HexResyncChunk {
                    status: HexByteStatus::Equal,
                    left_offset: left_start + start_l as u64,
                    right_offset: right_start + start_r as u64,
                    left_len: li - start_l,
                    right_len: ri - start_r,
                },
            );
            continue;
        }

        // One side exhausted
        if li >= left_buf.len() {
            let take = (right_buf.len() - ri).min(max_bytes - emitted);
            push_or_merge_chunk(
                &mut chunks,
                HexResyncChunk {
                    status: HexByteStatus::RightOnly,
                    left_offset: left_start + li as u64,
                    right_offset: right_start + ri as u64,
                    left_len: 0,
                    right_len: take,
                },
            );
            break;
        }
        if ri >= right_buf.len() {
            let take = (left_buf.len() - li).min(max_bytes - emitted);
            push_or_merge_chunk(
                &mut chunks,
                HexResyncChunk {
                    status: HexByteStatus::LeftOnly,
                    left_offset: left_start + li as u64,
                    right_offset: right_start + ri as u64,
                    left_len: take,
                    right_len: 0,
                },
            );
            break;
        }

        // Lazily build the 4-byte anchor hash chains on first divergence.
        if !index_built {
            scratch.build_index(left_buf, right_buf, min_sync);
            index_built = true;
        }

        let max_d = lookahead.min((left_buf.len() - li).max(right_buf.len() - ri));
        let d_ins = scratch.find_earliest_in_right(left_buf, li, right_buf, ri, max_d, min_sync);
        let d_del = scratch.find_earliest_in_left(left_buf, li, right_buf, ri, max_d, min_sync);

        let shift_best = match (d_ins, d_del) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };

        // Only search for an in-place modification anchor strictly closer than a found shift;
        // when neither shift exists, advancing in lockstep merges consecutive Modified bytes
        // and naturally re-enters the Equal branch as soon as streams match again.
        let mut best_sync: Option<(usize, usize)> = None;
        if let Some(limit) = shift_best {
            let max_mod = (limit - 1)
                .min(left_buf.len().saturating_sub(li + min_sync))
                .min(right_buf.len().saturating_sub(ri + min_sync));
            let mut d_mod = None;
            for d in 1..=max_mod {
                if left_buf[li + d] == right_buf[ri + d]
                    && matches_run(left_buf, li + d, right_buf, ri + d, min_sync)
                {
                    d_mod = Some(d);
                    break;
                }
            }
            if let Some(dm) = d_mod {
                best_sync = Some((dm, dm));
            } else if d_ins.is_some_and(|di| di == limit) {
                best_sync = Some((0, limit));
            } else {
                best_sync = Some((limit, 0));
            }
        }

        match best_sync {
            Some((0, ins)) => {
                miss_streak = 0;
                let take = ins.min(max_bytes - emitted);
                push_or_merge_chunk(
                    &mut chunks,
                    HexResyncChunk {
                        status: HexByteStatus::Inserted,
                        left_offset: left_start + li as u64,
                        right_offset: right_start + ri as u64,
                        left_len: 0,
                        right_len: take,
                    },
                );
                ri += take;
                emitted += take;
            }
            Some((del, 0)) => {
                miss_streak = 0;
                let take = del.min(max_bytes - emitted);
                push_or_merge_chunk(
                    &mut chunks,
                    HexResyncChunk {
                        status: HexByteStatus::Deleted,
                        left_offset: left_start + li as u64,
                        right_offset: right_start + ri as u64,
                        left_len: take,
                        right_len: 0,
                    },
                );
                li += take;
                emitted += take;
            }
            Some((dl, dr)) => {
                miss_streak = 0;
                let take = dl.min(dr).min(max_bytes - emitted);
                push_or_merge_chunk(
                    &mut chunks,
                    HexResyncChunk {
                        status: HexByteStatus::Modified,
                        left_offset: left_start + li as u64,
                        right_offset: right_start + ri as u64,
                        left_len: take,
                        right_len: take,
                    },
                );
                li += take;
                ri += take;
                emitted += take;
            }
            None => {
                // Exponential backoff when no sync anchor exists in lookahead, stopping early
                // on the first aligned matching byte so equal runs are never skipped.
                let max_step = (max_bytes - emitted)
                    .min(left_buf.len() - li)
                    .min(right_buf.len() - ri);
                let backoff_cap = (lookahead / 8).clamp(1, 64);
                let target_step = if miss_streak < 8 {
                    1
                } else {
                    (1usize << (miss_streak - 7).min(6)).min(backoff_cap)
                }
                .min(max_step);

                let mut step = 1usize;
                while step < target_step && left_buf[li + step] != right_buf[ri + step] {
                    step += 1;
                }

                push_or_merge_chunk(
                    &mut chunks,
                    HexResyncChunk {
                        status: HexByteStatus::Modified,
                        left_offset: left_start + li as u64,
                        right_offset: right_start + ri as u64,
                        left_len: step,
                        right_len: step,
                    },
                );
                li += step;
                ri += step;
                emitted += step;
                if li < left_buf.len() && ri < right_buf.len() && left_buf[li] == right_buf[ri] {
                    miss_streak = 0;
                } else {
                    miss_streak = miss_streak.saturating_add(1);
                }
            }
        }
    }

    chunks
}

fn matches_run(a: &[u8], a_off: usize, b: &[u8], b_off: usize, len: usize) -> bool {
    a_off + len <= a.len() && b_off + len <= b.len() && a[a_off..a_off + len] == b[b_off..b_off + len]
}

fn push_or_merge_chunk(chunks: &mut Vec<HexResyncChunk>, next: HexResyncChunk) {
    if let Some(last) = chunks.last_mut()
        && last.status == next.status
        && last.left_offset + last.left_len as u64 == next.left_offset
        && last.right_offset + last.right_len as u64 == next.right_offset
    {
        last.left_len += next.left_len;
        last.right_len += next.right_len;
        return;
    }
    chunks.push(next);
}

fn format_hex_and_ascii(bytes: &[Option<u8>]) -> (String, String) {
    let mut hex = String::with_capacity(bytes.len() * 3);
    let mut ascii = String::with_capacity(bytes.len());

    for (i, b) in bytes.iter().enumerate() {
        if i > 0 {
            hex.push(' ');
        }
        match b {
            Some(v) => {
                let _ = write!(hex, "{v:02X}");
                if (0x20..=0x7E).contains(v) {
                    ascii.push(*v as char);
                } else {
                    ascii.push('.');
                }
            }
            None => {
                hex.push_str("  ");
                ascii.push(' ');
            }
        }
    }

    (hex, ascii)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mmap_large_buffer_empty_file_and_windowed_rows() {
        let dir = tempfile::tempdir().unwrap();

        // Empty file must open safely without mmap failure
        let empty_path = dir.path().join("empty.bin");
        std::fs::write(&empty_path, b"").unwrap();
        let empty_doc = HexDocument::open_file(&empty_path).unwrap();
        assert!(empty_doc.is_empty());
        assert!(empty_doc.read_slice(0, 16).is_empty());

        // Large 4 MiB mmap files with targeted differences
        let size = 4 * 1024 * 1024usize;
        let mut left_data = vec![0xAAu8; size];
        let mut right_data = left_data.clone();
        left_data[128] = b'H';
        left_data[129] = b'i';
        right_data[128] = b'B';
        right_data[129] = b'y';
        right_data[2_000_000] = 0x55;

        let left_path = dir.path().join("left.bin");
        let right_path = dir.path().join("right.bin");
        std::fs::write(&left_path, &left_data).unwrap();
        std::fs::write(&right_path, &right_data).unwrap();

        let session = HexCompareSession::from_files(&left_path, &right_path).unwrap();
        assert_eq!(session.total_rows(), (size as u64) / 16);

        // Virtualized window at row 8 (offset 128)
        let rows = session.row_window(8, 2);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].left_offset, Some(128));
        assert!(rows[0].has_diff);
        assert_eq!(rows[0].statuses[0], HexByteStatus::Modified);
        assert_eq!(rows[0].statuses[1], HexByteStatus::Modified);
        assert_eq!(rows[0].statuses[2], HexByteStatus::Equal);
        assert!(rows[0].left_ascii.starts_with("Hi"));
        assert!(rows[0].right_ascii.starts_with("By"));

        // Jump next/prev diff across 2 MiB gap
        assert_eq!(session.first_diff_offset(), Some(128));
        assert_eq!(session.next_diff_offset(128), Some(2_000_000));
        assert_eq!(session.next_diff_offset(2_000_000), None);
        assert_eq!(session.prev_diff_offset(2_000_000), Some(128));
        assert_eq!(session.prev_diff_offset(128), None);

        // Search hex pattern with wildcard and ASCII
        let hit = session
            .search(HexSide::Left, &HexSearchQuery::HexPattern("48 ?? AA".into()), 0)
            .unwrap();
        assert_eq!(hit, Some(128));

        let ascii_hit = session
            .search(
                HexSide::Right,
                &HexSearchQuery::Ascii {
                    text: "by".into(),
                    case_sensitive: false,
                },
                0,
            )
            .unwrap();
        assert_eq!(ascii_hit, Some(128));
    }

    #[test]
    fn resync_diff_detects_inserted_bytes_and_realigns() {
        let left = HexDocument::from_bytes(b"HEADER_0123456789_FOOTER".to_vec());
        // Insert 3 bytes ("XXX") right after "HEADER_"
        let right = HexDocument::from_bytes(b"HEADER_XXX0123456789_FOOTER".to_vec());

        let mut session = HexCompareSession::new(left, right);
        session.set_mode(HexDiffMode::Resync {
            lookahead: 64,
            min_sync_bytes: 4,
        });

        let chunks = session.resync_diff_window(0, 0, 64, 64, 4);
        assert_eq!(chunks.len(), 3);
        assert_eq!(chunks[0].status, HexByteStatus::Equal);
        assert_eq!(chunks[0].left_len, 7); // "HEADER_"
        assert_eq!(chunks[1].status, HexByteStatus::Inserted);
        assert_eq!(chunks[1].right_len, 3); // "XXX"
        assert_eq!(chunks[2].status, HexByteStatus::Equal);
        assert_eq!(chunks[2].left_len, 17); // "0123456789_FOOTER"
    }

    #[test]
    fn byte_edit_undo_redo_copy_range_and_atomic_save_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let left_path = dir.path().join("edit_left.bin");
        let right_path = dir.path().join("edit_right.bin");
        std::fs::write(&left_path, b"ABCDEFGH").unwrap();
        std::fs::write(&right_path, b"AB1234GH").unwrap();

        let mut session = HexCompareSession::from_files(&left_path, &right_path).unwrap();
        assert_eq!(session.first_diff_offset(), Some(2));

        // Copy differing range right -> left
        session.copy_range(HexSide::Right, 2, 4).unwrap();
        assert!(session.left.is_dirty());
        assert_eq!(session.left.patch_count(), 4);
        assert_eq!(session.left.read_slice(0, 8), b"AB1234GH");
        assert_eq!(session.first_diff_offset(), None);

        // Undo restores original bytes
        assert!(session.left.undo());
        assert_eq!(session.left.read_slice(0, 8), b"ABCDEFGH");
        assert_eq!(session.left.patch_count(), 0);
        assert!(!session.left.is_dirty());

        // Redo reapplies edit
        assert!(session.left.redo());
        assert_eq!(session.left.read_slice(0, 8), b"AB1234GH");

        // Atomic save over memory-mapped file (Windows mmap unlock safe!)
        session.left.save().unwrap();
        assert!(!session.left.is_dirty());
        assert_eq!(std::fs::read(&left_path).unwrap(), b"AB1234GH");
        assert_eq!(session.left.read_slice(0, 8), b"AB1234GH");
    }

    #[test]
    fn data_inspector_multi_endian_and_text_accuracy() {
        // 8 bytes chosen to verify every LE/BE integer, float, binary, UTF-8, and UTF-16 value
        let mut buf = [0u8; 8];
        buf[0..4].copy_from_slice(&1.5f32.to_le_bytes()); // 0x00, 0x00, 0xC0, 0x3F
        buf[4..8].copy_from_slice(&0x4142_4344u32.to_be_bytes()); // "ABCD"

        let insp = inspect_bytes(&buf);
        assert_eq!(insp.byte_count, 8);
        assert_eq!(insp.u8_val, Some(0x00));
        assert_eq!(insp.i8_val, Some(0));
        assert_eq!(insp.binary_bits.as_deref(), Some("00000000"));
        assert_eq!(insp.f32_le, Some(1.5f32));
        assert_eq!(insp.u32_le, Some(0x3FC0_0000));
        assert_eq!(insp.u32_be, Some(0x0000_C03F));
        assert_eq!(insp.u16_le, Some(0x0000));
        assert_eq!(insp.u16_be, Some(0x0000));

        // Verify signed negative + f64 + UTF-8 + UTF-16
        let f64_bytes = (-42.25f64).to_be_bytes();
        let insp_f64 = inspect_bytes(&f64_bytes);
        assert_eq!(insp_f64.f64_be, Some(-42.25f64));
        assert_eq!(insp_f64.i8_val, Some(f64_bytes[0] as i8));
        assert_eq!(insp_f64.i16_be, Some(i16::from_be_bytes([f64_bytes[0], f64_bytes[1]])));
        assert_eq!(insp_f64.u64_be, Some(u64::from_be_bytes(f64_bytes)));
        assert_eq!(insp_f64.i64_le, Some(i64::from_le_bytes(f64_bytes)));

        // UTF-16 LE "Hi" = [0x48, 0x00, 0x69, 0x00]
        let utf16_le_bytes = [0x48u8, 0x00, 0x69, 0x00];
        let insp_txt = inspect_bytes(&utf16_le_bytes);
        assert_eq!(insp_txt.binary_bits.as_deref(), Some("01001000"));
        assert_eq!(insp_txt.utf8_char.as_deref(), Some("H"));
        assert_eq!(insp_txt.utf16_le.as_deref(), Some("Hi"));

        // UTF-16 BE "OK" = [0x00, 0x4F, 0x00, 0x4B]
        let utf16_be_bytes = [0x00u8, 0x4F, 0x00, 0x4B];
        assert_eq!(inspect_bytes(&utf16_be_bytes).utf16_be.as_deref(), Some("OK"));

        // Empty slice never panics
        let empty = inspect_bytes(&[]);
        assert_eq!(empty.byte_count, 0);
        assert_eq!(empty.u8_val, None);
        assert_eq!(empty.f64_le, None);
        assert_eq!(empty.utf16_le, None);
    }

    #[test]
    fn bytes_per_row_widths_utf8_search_deletion_resync_and_invalid_patterns() {
        let mut left_bytes = b"PREFIX_DEL_".to_vec();
        left_bytes.extend_from_slice("你好世界".as_bytes());
        left_bytes.extend_from_slice(b"_TAIL_0123456789");

        let mut right_bytes = b"PREFIX_".to_vec();
        right_bytes.extend_from_slice("你好世界".as_bytes());
        right_bytes.extend_from_slice(b"_TAIL_0123456789");

        let mut session = HexCompareSession::new(
            HexDocument::from_bytes(left_bytes),
            HexDocument::from_bytes(right_bytes),
        );

        // Verify 8, 16, and 32 bytes-per-row virtual row generation
        for bpr in [BytesPerRow::B8, BytesPerRow::B16, BytesPerRow::B32] {
            session.set_bytes_per_row(bpr);
            let rows = session.row_window(0, 4);
            assert!(!rows.is_empty());
            assert_eq!(rows[0].left_bytes.len(), bpr.as_usize());
        }
        assert!(BytesPerRow::from_usize(12).is_err());

        // UTF-8 search finds multi-byte Chinese string
        let utf8_hit = session
            .search(
                HexSide::Left,
                &HexSearchQuery::Utf8 {
                    text: "你好世界".into(),
                    case_sensitive: true,
                },
                0,
            )
            .unwrap();
        assert_eq!(utf8_hit, Some(11));

        // Deletion resync detects the 4 deleted bytes ("DEL_") and realigns on UTF-8 payload
        session.set_mode(HexDiffMode::Resync {
            lookahead: 32,
            min_sync_bytes: 4,
        });
        let chunks = session.resync_diff_window(0, 0, 64, 32, 4);
        assert!(chunks.iter().any(|c| c.status == HexByteStatus::Deleted && c.left_len == 4));
        let resync_rows = session.row_window(0, 4);
        assert!(!resync_rows.is_empty());
        assert!(resync_rows.iter().any(|r| r.has_diff));

        // Invalid hex search patterns return clean errors
        assert!(parse_hex_pattern("").is_err());
        assert!(parse_hex_pattern("ABC").is_err());
        assert!(parse_hex_pattern("ZZ").is_err());
    }

    #[test]
    fn overview_buckets_identical_modified_removed_added_and_sparse_patches() {
        // 1. Identical files -> all buckets zero
        let data = vec![0x42u8; 4096];
        let identical = HexCompareSession::new(
            HexDocument::from_bytes(data.clone()),
            HexDocument::from_bytes(data.clone()),
        );
        let id_buckets = identical.compute_overview_buckets(64);
        assert_eq!(id_buckets.len(), 64);
        assert!(id_buckets.iter().all(|b| !b.has_diff() && b.diff_ratio == 0.0));

        // 2. Removed-only tail (left longer than right)
        let left_longer = HexCompareSession::new(
            HexDocument::from_bytes(vec![0x11u8; 4096]),
            HexDocument::from_bytes(vec![0x11u8; 2048]),
        );
        let rem_buckets = left_longer.compute_overview_buckets(64);
        assert!(rem_buckets[..32].iter().all(|b| !b.has_diff()));
        assert!(
            rem_buckets[32..]
                .iter()
                .all(|b| b.has_removed && !b.has_added && !b.has_modified && b.diff_ratio == 1.0)
        );

        // 3. Added-only tail (right longer than left)
        let right_longer = HexCompareSession::new(
            HexDocument::from_bytes(vec![0x22u8; 2048]),
            HexDocument::from_bytes(vec![0x22u8; 4096]),
        );
        let add_buckets = right_longer.compute_overview_buckets(64);
        assert!(add_buckets[..32].iter().all(|b| !b.has_diff()));
        assert!(
            add_buckets[32..]
                .iter()
                .all(|b| b.has_added && !b.has_removed && !b.has_modified && b.diff_ratio == 1.0)
        );

        // 4. Mid-file modified bytes + sparse patch overlay + snapshot parity
        let mut right_mid = vec![0x33u8; 4096];
        right_mid[2048] = 0xFF;
        right_mid[2049] = 0xFE;
        let mut mid_session = HexCompareSession::new(
            HexDocument::from_bytes(vec![0x33u8; 4096]),
            HexDocument::from_bytes(right_mid),
        );
        let mid_buckets = mid_session.compute_overview_buckets(64);
        assert!(mid_buckets[32].has_modified);
        assert!(!mid_buckets[32].has_removed && !mid_buckets[32].has_added);
        assert!(mid_buckets[32].diff_ratio > 0.0 && mid_buckets[32].diff_ratio < 0.1);
        assert!(!mid_buckets[0].has_diff());

        // Apply sparse patch at offset 16 (bucket 0) and verify both direct and sampled paths detect it
        mid_session.left.set_byte(16, 0x99).unwrap();
        let patched_buckets = mid_session.compute_overview_buckets(64);
        assert!(patched_buckets[0].has_modified);
        assert_eq!(
            mid_session.overview_snapshot().compute_overview_buckets(64),
            patched_buckets
        );

        // Force sampled path (`full_scan_limit = 512`) and confirm sparse patch at offset 16 is still folded in
        let sampled_buckets = mid_session.compute_overview_byte_by_byte(64, 512);
        assert!(sampled_buckets[0].has_modified);
        assert!(sampled_buckets[0].diff_ratio > 0.0);

        // Undo clears the sparse patch from bucket 0
        assert!(mid_session.left.undo());
        let undone_buckets = mid_session.compute_overview_buckets(64);
        assert!(!undone_buckets[0].has_diff());
    }

    #[test]
    fn overview_buckets_resync_mode_classifies_inserted_deleted_and_modified() {
        // Left: 64 bytes of 'A', then "DEL_ME", then 64 bytes of 'B', then "OLD!", then 64 bytes of 'C'
        let mut left = vec![b'A'; 64];
        left.extend_from_slice(b"DEL_ME");
        left.extend_from_slice(&[b'B'; 64]);
        left.extend_from_slice(b"OLD!");
        left.extend_from_slice(&[b'C'; 64]);

        // Right: 64 bytes of 'A', (deleted "DEL_ME"), 64 bytes of 'B', "NEW!" (modified), 64 bytes of 'C', "ADDED_TAIL"
        let mut right = vec![b'A'; 64];
        right.extend_from_slice(&[b'B'; 64]);
        right.extend_from_slice(b"NEW!");
        right.extend_from_slice(&[b'C'; 64]);
        right.extend_from_slice(b"ADDED_TAIL");

        let mut session = HexCompareSession::new(
            HexDocument::from_bytes(left),
            HexDocument::from_bytes(right),
        );
        session.set_mode(HexDiffMode::Resync {
            lookahead: 64,
            min_sync_bytes: 4,
        });

        let buckets = session.compute_overview_buckets(32);
        assert_eq!(buckets.len(), 32);
        assert!(buckets.iter().any(|b| b.has_removed), "expected deleted bytes");
        assert!(buckets.iter().any(|b| b.has_added), "expected inserted/right-only bytes");
        assert!(buckets.iter().any(|b| b.has_modified), "expected modified bytes");
        assert!(!buckets[0].has_diff(), "identical header should remain clean");
    }

    #[test]
    fn resync_incompressible_differing_data_completes_fast_without_freeze() {
        use std::time::Instant;

        // Deterministic xorshift64 pseudo-random incompressible buffers (64 KiB each).
        let gen_random = |mut state: u64, len: usize| -> Vec<u8> {
            let mut out = Vec::with_capacity(len);
            for _ in 0..len {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                out.push((state & 0xFF) as u8);
            }
            out
        };

        let left_bytes = gen_random(0x1234_5678_9ABC_DEF0, 64 * 1024);
        let right_bytes = gen_random(0xFEDC_BA98_7654_3210, 64 * 1024);

        let mut session = HexCompareSession::new(
            HexDocument::from_bytes(left_bytes),
            HexDocument::from_bytes(right_bytes),
        );
        session.set_mode(HexDiffMode::Resync {
            lookahead: 4096,
            min_sync_bytes: 4,
        });

        let t0 = Instant::now();
        let chunks = session.resync_diff_window(0, 0, 4096, 4096, 4);
        let rows = session.row_window(0, 16);
        let overview = session.compute_overview_buckets(64);
        let elapsed = t0.elapsed();

        assert!(!chunks.is_empty());
        assert_eq!(rows.len(), 16);
        assert!(rows.iter().all(|r| r.has_diff));
        assert_eq!(overview.len(), 64);
        assert!(overview.iter().all(|b| b.has_diff()));
        assert!(
            elapsed.as_secs() < 5,
            "resync on 64 KiB incompressible data + overview should finish in milliseconds, took {elapsed:?}"
        );
    }

    #[test]
    fn search_document_exact_masked_ci_and_diff_jump_parity_across_chunks_and_patches() {
        // Construct a 140 KiB document with needles spanning the 64 KiB chunk boundary (65_536).
        let len = 140 * 1024usize;
        let mut data = vec![0x11u8; len];
        let boundary_off = 65_534usize; // crosses 65_536 boundary
        data[boundary_off..boundary_off + 6].copy_from_slice(b"HeLLo!");
        let tail_off = 135_000usize;
        data[tail_off..tail_off + 5].copy_from_slice(&[0xDE, 0xAD, 0x42, 0xBE, 0xEF]);

        let unpatched = HexDocument::from_bytes(data.clone());
        let mut patched = HexDocument::from_bytes(data.clone());
        // Patch an unrelated byte at offset 10 to force the buffered `read_slice_into` path.
        patched.set_byte(10, 0x99).unwrap();

        let queries: Vec<(HexSearchQuery, Option<u64>)> = vec![
            (HexSearchQuery::Bytes(b"HeLLo!".to_vec()), Some(boundary_off as u64)),
            (
                HexSearchQuery::HexPattern("DE AD 42 BE EF".into()),
                Some(tail_off as u64),
            ),
            (
                HexSearchQuery::HexPattern("DE ?? 42 ?? EF".into()),
                Some(tail_off as u64),
            ),
            (
                HexSearchQuery::HexPattern("?? AD ?? BE".into()),
                Some(tail_off as u64),
            ),
            (HexSearchQuery::HexPattern("?? ??".into()), Some(5)),
            (
                HexSearchQuery::Ascii {
                    text: "hello!".into(),
                    case_sensitive: false,
                },
                Some(boundary_off as u64),
            ),
            (
                HexSearchQuery::Utf8 {
                    text: "HeLLo!".into(),
                    case_sensitive: true,
                },
                Some(boundary_off as u64),
            ),
            (
                HexSearchQuery::Ascii {
                    text: "hello!".into(),
                    case_sensitive: true,
                },
                None,
            ),
        ];

        for (q, expected) in &queries {
            let start = if matches!(q, HexSearchQuery::HexPattern(s) if s == "?? ??") {
                5
            } else {
                0
            };
            assert_eq!(search_document(&unpatched, q, start).unwrap(), *expected, "unpatched {q:?}");
            assert_eq!(search_document(&patched, q, start).unwrap(), *expected, "patched {q:?}");
        }

        // Verify chunked first/next/prev_diff_offset across multi-64KiB equal gaps,
        // multi-byte diff runs, and length-tail diffs (both unpatched and patched).
        let mut right_data = data.clone();
        right_data[100] ^= 0xFF;
        right_data[101] ^= 0xFF;
        right_data[102] ^= 0xFF;
        right_data[131_072] ^= 0xAA; // 2 chunks later
        right_data.extend_from_slice(&[0x77, 0x88, 0x99]); // length tail

        let mut sess = HexCompareSession::new(
            HexDocument::from_bytes(data),
            HexDocument::from_bytes(right_data),
        );
        for pass in 0..2 {
            if pass == 1 {
                // Force patched path while keeping byte values identical
                sess.left.set_byte(100, sess.left.byte_at(100).unwrap() ^ 1).unwrap();
            }
            assert_eq!(sess.first_diff_offset(), Some(100));
            assert_eq!(sess.next_diff_offset(100), Some(131_072));
            assert_eq!(sess.next_diff_offset(101), Some(131_072));
            assert_eq!(sess.next_diff_offset(131_072), Some(len as u64));
            assert_eq!(sess.next_diff_offset(len as u64), None);
            assert_eq!(sess.prev_diff_offset(len as u64 + 2), Some(131_072));
            assert_eq!(sess.prev_diff_offset(131_072), Some(100));
            assert_eq!(sess.prev_diff_offset(102), None);
            assert_eq!(sess.prev_diff_offset(100), None);
        }
    }
}
