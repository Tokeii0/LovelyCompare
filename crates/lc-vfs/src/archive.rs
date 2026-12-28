use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File};
use std::io::{self, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use chrono::{DateTime, Datelike, NaiveDate, Timelike, Utc};
use flate2::read::GzDecoder;
use lc_core::{VfsScheme, VfsUri};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

use crate::error::{VfsError, VfsResult};
use crate::provider::{
    DeletePolicy, VfsCapabilities, VfsDirEntry, VfsEntryKind, VfsMetadata, VfsProvider,
};

static REPACK_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Internal flattened entry metadata parsed from a ZIP or TAR archive.
#[derive(Debug, Clone)]
struct ArchiveEntryInfo {
    path: String,
    is_dir: bool,
    size: u64,
    modified: Option<DateTime<Utc>>,
    permissions: Option<u32>,
}

/// Normalize an archive member path (`\` -> `/`, strip `./`, leading/trailing `/`).
/// Rejects parent-traversal (`..`) segments for archive safety.
pub(crate) fn normalize_archive_path(raw: &str) -> VfsResult<String> {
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

/// Build direct children of `target_dir` from a flat list of archive entries, synthesizing
/// implicit intermediate directories when archives omit explicit directory headers.
fn list_virtual_dir(
    entries: &[ArchiveEntryInfo],
    target_dir: &str,
    make_uri: impl Fn(&str) -> VfsUri,
) -> VfsResult<Vec<VfsDirEntry>> {
    let target = normalize_archive_path(target_dir)?;

    if !target.is_empty() {
        let mut dir_found = false;
        let prefix = format!("{target}/");
        for entry in entries {
            if entry.path == target {
                if !entry.is_dir {
                    return Err(VfsError::NotADirectory(target));
                }
                dir_found = true;
                break;
            }
            if entry.path.starts_with(&prefix) {
                dir_found = true;
                break;
            }
        }
        if !dir_found {
            return Err(VfsError::NotFound(target));
        }
    }

    let prefix = if target.is_empty() {
        String::new()
    } else {
        format!("{target}/")
    };

    let mut children: BTreeMap<String, VfsDirEntry> = BTreeMap::new();

    for entry in entries {
        if entry.path.is_empty() {
            continue;
        }
        let remainder = if prefix.is_empty() {
            entry.path.as_str()
        } else if let Some(rem) = entry.path.strip_prefix(&prefix) {
            rem
        } else {
            continue;
        };

        if remainder.is_empty() {
            continue;
        }

        match remainder.split_once('/') {
            None => {
                let name = remainder.to_string();
                let child_path = if prefix.is_empty() {
                    name.clone()
                } else {
                    format!("{prefix}{name}")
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
                    readonly: false,
                    permissions: entry.permissions,
                    is_hidden: name.starts_with('.'),
                    symlink_target: None,
                };
                children.insert(
                    name.clone(),
                    VfsDirEntry {
                        name,
                        uri: make_uri(&child_path),
                        metadata,
                    },
                );
            }
            Some((dir_name, _)) => {
                if !children.contains_key(dir_name) {
                    let child_path = if prefix.is_empty() {
                        dir_name.to_string()
                    } else {
                        format!("{prefix}{dir_name}")
                    };
                    let mut meta = VfsMetadata::dir(entry.modified);
                    meta.is_hidden = dir_name.starts_with('.');
                    children.insert(
                        dir_name.to_string(),
                        VfsDirEntry {
                            name: dir_name.to_string(),
                            uri: make_uri(&child_path),
                            metadata: meta,
                        },
                    );
                }
            }
        }
    }

    let mut result: Vec<VfsDirEntry> = children.into_values().collect();
    result.sort_by(|a, b| {
        b.metadata
            .is_dir()
            .cmp(&a.metadata.is_dir())
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
            .then_with(|| a.name.cmp(&b.name))
    });
    Ok(result)
}

fn stat_virtual_entry(
    entries: &[ArchiveEntryInfo],
    target_path: &str,
    archive_mtime: Option<DateTime<Utc>>,
) -> VfsResult<VfsMetadata> {
    let target = normalize_archive_path(target_path)?;
    if target.is_empty() {
        return Ok(VfsMetadata::dir(archive_mtime));
    }

    let prefix = format!("{target}/");
    let mut implicit_dir_mtime: Option<DateTime<Utc>> = None;
    let mut implicit_dir_exists = false;

    for entry in entries {
        if entry.path == target {
            let name = target.rsplit('/').next().unwrap_or(&target);
            return Ok(VfsMetadata {
                kind: if entry.is_dir {
                    VfsEntryKind::Directory
                } else {
                    VfsEntryKind::File
                },
                size: if entry.is_dir { 0 } else { entry.size },
                modified: entry.modified.or(archive_mtime),
                created: None,
                readonly: false,
                permissions: entry.permissions,
                is_hidden: name.starts_with('.'),
                symlink_target: None,
            });
        }
        if entry.path.starts_with(&prefix) {
            implicit_dir_exists = true;
            if implicit_dir_mtime.is_none() {
                implicit_dir_mtime = entry.modified;
            }
        }
    }

    if implicit_dir_exists {
        let name = target.rsplit('/').next().unwrap_or(&target);
        let mut meta = VfsMetadata::dir(implicit_dir_mtime.or(archive_mtime));
        meta.is_hidden = name.starts_with('.');
        Ok(meta)
    } else {
        Err(VfsError::NotFound(target))
    }
}

/// Transparent ZIP virtual filesystem supporting nested browsing, reading, and safe
/// atomic repack write-back (`write_bytes`, `create_dir_all`, `delete`, `rename`).
pub struct ZipFs {
    archive_locks: Mutex<HashMap<PathBuf, Arc<Mutex<()>>>>,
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

    fn read_zip_entries(archive_path: &Path) -> VfsResult<Vec<ArchiveEntryInfo>> {
        let file = File::open(archive_path)
            .map_err(|e| VfsError::from_io(archive_path.display().to_string(), e))?;
        let mut zip = ZipArchive::new(BufReader::new(file))
            .map_err(|e| VfsError::Archive(format!("{}: {e}", archive_path.display())))?;

        let mut entries = Vec::with_capacity(zip.len());
        for idx in 0..zip.len() {
            let entry = zip
                .by_index_raw(idx)
                .map_err(|e| VfsError::Archive(format!("{}: {e}", archive_path.display())))?;
            let raw_name = entry
                .name()
                .map_err(|e| VfsError::Archive(format!("{}: {e}", archive_path.display())))?;
            let is_dir = entry.is_dir() || raw_name.ends_with('/');
            let normalized = normalize_archive_path(&raw_name)?;
            if normalized.is_empty() {
                continue;
            }
            entries.push(ArchiveEntryInfo {
                path: normalized,
                is_dir,
                size: entry.size(),
                modified: entry.last_modified().and_then(zip_datetime_to_utc),
                permissions: entry.unix_mode(),
            });
        }
        Ok(entries)
    }

    fn mutate_zip(&self, archive_path: &Path, mutation: ZipMutation) -> VfsResult<()> {
        let lock = self.lock_for(archive_path);
        let _guard = lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        if let Some(parent) = archive_path.parent() {
            if !parent.as_os_str().is_empty() && !parent.exists() {
                fs::create_dir_all(parent)
                    .map_err(|e| VfsError::from_io(parent.display().to_string(), e))?;
            }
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
                    let raw_name = entry
                        .name()
                        .map_err(|e| VfsError::Archive(format!("{}: {e}", archive_path.display())))?;
                    let is_dir = entry.is_dir() || raw_name.ends_with('/');
                    let norm = normalize_archive_path(&raw_name)?;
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
        let entries = Self::read_zip_entries(archive)?;
        list_virtual_dir(&entries, inner, |child| VfsUri::zip(archive, child))
    }

    fn stat(&self, uri: &VfsUri) -> VfsResult<VfsMetadata> {
        let (archive, inner) = Self::extract(uri)?;
        let archive_mtime = fs::metadata(archive)
            .ok()
            .and_then(|m| m.modified().ok())
            .map(DateTime::<Utc>::from);
        let entries = Self::read_zip_entries(archive)?;
        stat_virtual_entry(&entries, inner, archive_mtime)
    }

    fn read_bytes(&self, uri: &VfsUri) -> VfsResult<Vec<u8>> {
        let (archive, inner) = Self::extract(uri)?;
        let target = normalize_archive_path(inner)?;
        if target.is_empty() {
            return Err(VfsError::NotAFile(uri.to_string()));
        }

        let file =
            File::open(archive).map_err(|e| VfsError::from_io(archive.display().to_string(), e))?;
        let mut zip = ZipArchive::new(BufReader::new(file))
            .map_err(|e| VfsError::Archive(format!("{}: {e}", archive.display())))?;

        for idx in 0..zip.len() {
            let mut entry = zip
                .by_index(idx)
                .map_err(|e| VfsError::Archive(format!("{}: {e}", archive.display())))?;
            let raw_name = entry
                .name()
                .map_err(|e| VfsError::Archive(format!("{}: {e}", archive.display())))?;
            let is_dir = entry.is_dir() || raw_name.ends_with('/');
            let norm = normalize_archive_path(&raw_name)?;
            if norm == target {
                if is_dir {
                    return Err(VfsError::NotAFile(uri.to_string()));
                }
                let mut buf = Vec::with_capacity(entry.size() as usize);
                entry
                    .read_to_end(&mut buf)
                    .map_err(|e| VfsError::from_io(uri.to_string(), e))?;
                return Ok(buf);
            }
        }

        Err(VfsError::NotFound(uri.to_string()))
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

/// Transparent read-only TAR and TAR.GZ (`.tar`, `.tar.gz`, `.tgz`) virtual filesystem.
#[derive(Debug, Default, Clone)]
pub struct TarFs;

impl TarFs {
    pub fn new() -> Self {
        Self
    }

    fn extract<'a>(uri: &'a VfsUri) -> VfsResult<(&'a Path, &'a str)> {
        match uri {
            VfsUri::Tar { archive, inner } => Ok((archive.as_path(), inner.as_str())),
            other => Err(VfsError::InvalidUri(format!(
                "TarFs only handles tar:// URIs, got {other}"
            ))),
        }
    }

    fn is_gzip_archive(archive_path: &Path) -> VfsResult<bool> {
        let mut file = File::open(archive_path)
            .map_err(|e| VfsError::from_io(archive_path.display().to_string(), e))?;
        let mut magic = [0u8; 2];
        let n = file
            .read(&mut magic)
            .map_err(|e| VfsError::from_io(archive_path.display().to_string(), e))?;
        if n == 2 && magic == [0x1f, 0x8b] {
            return Ok(true);
        }
        let lower = archive_path
            .file_name()
            .map(|s| s.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        Ok(lower.ends_with(".tar.gz") || lower.ends_with(".tgz") || lower.ends_with(".gz"))
    }

    fn with_tar_archive<T>(
        archive_path: &Path,
        f: impl FnOnce(&mut tar::Archive<Box<dyn Read>>) -> VfsResult<T>,
    ) -> VfsResult<T> {
        let is_gz = Self::is_gzip_archive(archive_path)?;
        let file = File::open(archive_path)
            .map_err(|e| VfsError::from_io(archive_path.display().to_string(), e))?;
        let reader: Box<dyn Read> = if is_gz {
            Box::new(GzDecoder::new(BufReader::new(file)))
        } else {
            Box::new(BufReader::new(file))
        };
        let mut archive = tar::Archive::new(reader);
        f(&mut archive)
    }

    fn read_tar_entries(archive_path: &Path) -> VfsResult<Vec<ArchiveEntryInfo>> {
        Self::with_tar_archive(archive_path, |archive| {
            let mut entries = Vec::new();
            let iter = archive
                .entries()
                .map_err(|e| VfsError::Archive(format!("{}: {e}", archive_path.display())))?;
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
                let raw_path = entry
                    .path()
                    .map_err(|e| VfsError::Archive(format!("{}: {e}", archive_path.display())))?
                    .to_string_lossy()
                    .into_owned();
                let norm = normalize_archive_path(&raw_path)?;
                if norm.is_empty() {
                    continue;
                }
                let is_dir = entry_type.is_dir() || raw_path.ends_with('/');
                let size = header.size().unwrap_or(0);
                let modified = header
                    .mtime()
                    .ok()
                    .and_then(|secs| DateTime::<Utc>::from_timestamp(secs as i64, 0));
                let permissions = header.mode().ok();
                entries.push(ArchiveEntryInfo {
                    path: norm,
                    is_dir,
                    size,
                    modified,
                    permissions,
                });
            }
            Ok(entries)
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
            supports_streaming_read: false,
        }
    }

    fn list_dir(&self, uri: &VfsUri) -> VfsResult<Vec<VfsDirEntry>> {
        let (archive, inner) = Self::extract(uri)?;
        let entries = Self::read_tar_entries(archive)?;
        list_virtual_dir(&entries, inner, |child| VfsUri::tar(archive, child))
    }

    fn stat(&self, uri: &VfsUri) -> VfsResult<VfsMetadata> {
        let (archive, inner) = Self::extract(uri)?;
        let archive_mtime = fs::metadata(archive)
            .ok()
            .and_then(|m| m.modified().ok())
            .map(DateTime::<Utc>::from);
        let entries = Self::read_tar_entries(archive)?;
        stat_virtual_entry(&entries, inner, archive_mtime)
    }

    fn read_bytes(&self, uri: &VfsUri) -> VfsResult<Vec<u8>> {
        let (archive, inner) = Self::extract(uri)?;
        let target = normalize_archive_path(inner)?;
        if target.is_empty() {
            return Err(VfsError::NotAFile(uri.to_string()));
        }

        Self::with_tar_archive(archive, |tar_archive| {
            let iter = tar_archive
                .entries()
                .map_err(|e| VfsError::Archive(format!("{}: {e}", archive.display())))?;
            for entry_res in iter {
                let mut entry = entry_res
                    .map_err(|e| VfsError::Archive(format!("{}: {e}", archive.display())))?;
                let raw_path = entry
                    .path()
                    .map_err(|e| VfsError::Archive(format!("{}: {e}", archive.display())))?
                    .to_string_lossy()
                    .into_owned();
                let norm = normalize_archive_path(&raw_path)?;
                if norm == target {
                    if entry.header().entry_type().is_dir() {
                        return Err(VfsError::NotAFile(uri.to_string()));
                    }
                    let mut buf = Vec::with_capacity(entry.header().size().unwrap_or(0) as usize);
                    entry
                        .read_to_end(&mut buf)
                        .map_err(|e| VfsError::from_io(uri.to_string(), e))?;
                    return Ok(buf);
                }
            }
            Err(VfsError::NotFound(uri.to_string()))
        })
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
