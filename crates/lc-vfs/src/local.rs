use std::fs::{self, File, FileTimes, OpenOptions};
use std::io::{self, Read, Write};
use std::path::Path;
use std::sync::Arc;
use std::time::SystemTime;

use chrono::{DateTime, Utc};
use lc_core::{VfsScheme, VfsUri};

use crate::error::{VfsError, VfsResult};
use crate::provider::{
    DeletePolicy, VfsCapabilities, VfsDirEntry, VfsEntryKind, VfsMetadata, VfsProvider,
};

/// Abstraction over Recycle Bin deletion so tests can verify Recycle Bin routing without
/// littering the host OS Recycle Bin, while production uses [`SystemTrashDeleter`].
pub trait TrashDeleter: Send + Sync {
    fn move_to_trash(&self, path: &Path) -> VfsResult<()>;
}

/// Production [`TrashDeleter`] backed by the cross-platform `trash` crate (OS Recycle Bin / Trash).
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemTrashDeleter;

impl TrashDeleter for SystemTrashDeleter {
    fn move_to_trash(&self, path: &Path) -> VfsResult<()> {
        trash::delete(path).map_err(|err| VfsError::Trash(format!("{}: {err}", path.display())))
    }
}

/// Local filesystem provider with streaming reads, mtime preservation, and Recycle Bin protection.
pub struct LocalFs {
    trash_deleter: Arc<dyn TrashDeleter>,
}

impl Default for LocalFs {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for LocalFs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalFs").finish()
    }
}

impl LocalFs {
    /// Construct a `LocalFs` using the host OS Recycle Bin ([`SystemTrashDeleter`]).
    pub fn new() -> Self {
        Self {
            trash_deleter: Arc::new(SystemTrashDeleter),
        }
    }

    /// Construct a `LocalFs` with a custom [`TrashDeleter`] hook (e.g. for isolated CI tests).
    pub fn with_trash_deleter(trash_deleter: Arc<dyn TrashDeleter>) -> Self {
        Self { trash_deleter }
    }

    fn extract_path<'a>(uri: &'a VfsUri) -> VfsResult<&'a Path> {
        match uri {
            VfsUri::File { path } => Ok(path.as_path()),
            other => Err(VfsError::InvalidUri(format!(
                "LocalFs only handles file:// URIs, got {other}"
            ))),
        }
    }

    pub(crate) fn metadata_from_std(path: &Path, meta: &fs::Metadata) -> VfsMetadata {
        let ft = meta.file_type();
        let kind = if ft.is_symlink() {
            VfsEntryKind::Symlink
        } else if ft.is_dir() {
            VfsEntryKind::Directory
        } else if ft.is_file() {
            VfsEntryKind::File
        } else {
            VfsEntryKind::Other
        };

        let symlink_target = if ft.is_symlink() {
            fs::read_link(path)
                .ok()
                .map(|p| p.to_string_lossy().into_owned())
        } else {
            None
        };

        let modified = meta.modified().ok().map(DateTime::<Utc>::from);
        let created = meta.created().ok().map(DateTime::<Utc>::from);
        let readonly = meta.permissions().readonly();
        let permissions = extract_permissions(meta);
        let is_hidden = is_path_hidden(path, meta);

        VfsMetadata {
            kind,
            size: if ft.is_file() { meta.len() } else { 0 },
            modified,
            created,
            readonly,
            permissions,
            is_hidden,
            symlink_target,
        }
    }
}

impl VfsProvider for LocalFs {
    fn scheme(&self) -> VfsScheme {
        VfsScheme::File
    }

    fn capabilities(&self) -> VfsCapabilities {
        VfsCapabilities {
            read: true,
            write: true,
            create_dir: true,
            delete: true,
            recycle_bin: true,
            rename: true,
            preserve_mtime: true,
            supports_streaming_read: true,
        }
    }

    fn list_dir(&self, uri: &VfsUri) -> VfsResult<Vec<VfsDirEntry>> {
        let path = Self::extract_path(uri)?;
        let meta = fs::metadata(path).map_err(|e| VfsError::from_io(path.display().to_string(), e))?;
        if !meta.is_dir() {
            return Err(VfsError::NotADirectory(path.display().to_string()));
        }

        let mut entries = Vec::new();
        let read_dir =
            fs::read_dir(path).map_err(|e| VfsError::from_io(path.display().to_string(), e))?;
        for entry_res in read_dir {
            let entry =
                entry_res.map_err(|e| VfsError::from_io(path.display().to_string(), e))?;
            let child_path = entry.path();
            let name = entry.file_name().to_string_lossy().into_owned();
            let child_meta = fs::symlink_metadata(&child_path)
                .map_err(|e| VfsError::from_io(child_path.display().to_string(), e))?;
            let metadata = Self::metadata_from_std(&child_path, &child_meta);
            entries.push(VfsDirEntry {
                name,
                uri: VfsUri::from_local_path(child_path),
                metadata,
            });
        }

        entries.sort_by(|a, b| {
            b.metadata
                .is_dir()
                .cmp(&a.metadata.is_dir())
                .then_with(|| crate::archive::cmp_name_case_insensitive(&a.name, &b.name))
        });

        Ok(entries)
    }

    fn stat(&self, uri: &VfsUri) -> VfsResult<VfsMetadata> {
        let path = Self::extract_path(uri)?;
        let meta = fs::symlink_metadata(path)
            .map_err(|e| VfsError::from_io(path.display().to_string(), e))?;
        Ok(Self::metadata_from_std(path, &meta))
    }

    fn read_bytes(&self, uri: &VfsUri) -> VfsResult<Vec<u8>> {
        let path = Self::extract_path(uri)?;
        let meta = fs::metadata(path).map_err(|e| VfsError::from_io(path.display().to_string(), e))?;
        if meta.is_dir() {
            return Err(VfsError::NotAFile(path.display().to_string()));
        }
        fs::read(path).map_err(|e| VfsError::from_io(path.display().to_string(), e))
    }

    fn open_read(&self, uri: &VfsUri) -> VfsResult<Box<dyn Read + Send>> {
        let path = Self::extract_path(uri)?;
        let file = fs::File::open(path).map_err(|e| VfsError::from_io(path.display().to_string(), e))?;
        let meta = file
            .metadata()
            .map_err(|e| VfsError::from_io(path.display().to_string(), e))?;
        if meta.is_dir() {
            return Err(VfsError::NotAFile(path.display().to_string()));
        }
        Ok(Box::new(file))
    }

    fn write_bytes(&self, uri: &VfsUri, data: &[u8]) -> VfsResult<()> {
        let path = Self::extract_path(uri)?;
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() && !parent.exists() {
                fs::create_dir_all(parent)
                    .map_err(|e| VfsError::from_io(parent.display().to_string(), e))?;
            }
        }
        fs::write(path, data).map_err(|e| VfsError::from_io(path.display().to_string(), e))
    }

    fn write_stream(&self, uri: &VfsUri, reader: &mut dyn Read) -> VfsResult<u64> {
        let path = Self::extract_path(uri)?;
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() && !parent.exists() {
                fs::create_dir_all(parent)
                    .map_err(|e| VfsError::from_io(parent.display().to_string(), e))?;
            }
        }
        let mut out =
            File::create(path).map_err(|e| VfsError::from_io(path.display().to_string(), e))?;
        let mut buf = vec![0u8; 256 * 1024];
        let mut total = 0u64;
        loop {
            let n = match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(VfsError::from_io(path.display().to_string(), e)),
            };
            out.write_all(&buf[..n])
                .map_err(|e| VfsError::from_io(path.display().to_string(), e))?;
            total += n as u64;
        }
        Ok(total)
    }

    fn create_dir_all(&self, uri: &VfsUri) -> VfsResult<()> {
        let path = Self::extract_path(uri)?;
        fs::create_dir_all(path).map_err(|e| VfsError::from_io(path.display().to_string(), e))
    }

    fn delete(&self, uri: &VfsUri, policy: DeletePolicy) -> VfsResult<()> {
        let path = Self::extract_path(uri)?;
        let meta = fs::symlink_metadata(path)
            .map_err(|e| VfsError::from_io(path.display().to_string(), e))?;

        match policy {
            DeletePolicy::RecycleBin => self.trash_deleter.move_to_trash(path),
            DeletePolicy::Permanent => {
                if meta.file_type().is_dir() && !meta.file_type().is_symlink() {
                    fs::remove_dir_all(path)
                        .map_err(|e| VfsError::from_io(path.display().to_string(), e))
                } else {
                    fs::remove_file(path)
                        .map_err(|e| VfsError::from_io(path.display().to_string(), e))
                }
            }
        }
    }

    fn rename(&self, from: &VfsUri, to: &VfsUri) -> VfsResult<()> {
        let src = Self::extract_path(from)?;
        let dst = Self::extract_path(to)?;
        if let Some(parent) = dst.parent() {
            if !parent.as_os_str().is_empty() && !parent.exists() {
                fs::create_dir_all(parent)
                    .map_err(|e| VfsError::from_io(parent.display().to_string(), e))?;
            }
        }
        fs::rename(src, dst)
            .map_err(|e| VfsError::from_io(format!("{} -> {}", src.display(), dst.display()), e))
    }

    fn set_mtime(&self, uri: &VfsUri, mtime: DateTime<Utc>) -> VfsResult<()> {
        let path = Self::extract_path(uri)?;
        let meta = fs::metadata(path)
            .map_err(|e| VfsError::from_io(path.display().to_string(), e))?;
        if meta.is_dir() {
            return Ok(());
        }
        let sys_time: SystemTime = mtime.into();
        let file = OpenOptions::new()
            .write(true)
            .open(path)
            .map_err(|e| VfsError::from_io(path.display().to_string(), e))?;
        let times = FileTimes::new().set_modified(sys_time);
        file.set_times(times)
            .map_err(|e| VfsError::from_io(path.display().to_string(), e))
    }
}

#[cfg(unix)]
fn extract_permissions(meta: &fs::Metadata) -> Option<u32> {
    use std::os::unix::fs::PermissionsExt;
    Some(meta.permissions().mode())
}

#[cfg(not(unix))]
fn extract_permissions(meta: &fs::Metadata) -> Option<u32> {
    if meta.permissions().readonly() {
        Some(0o444)
    } else {
        Some(0o666)
    }
}

#[cfg(windows)]
fn is_path_hidden(path: &Path, meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_HIDDEN: u32 = 0x2;
    let attr_hidden = (meta.file_attributes() & FILE_ATTRIBUTE_HIDDEN) != 0;
    let dot_hidden = path
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.starts_with('.') && n != "." && n != "..");
    attr_hidden || dot_hidden
}

#[cfg(not(windows))]
fn is_path_hidden(path: &Path, _meta: &fs::Metadata) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.starts_with('.') && n != "." && n != "..")
}
