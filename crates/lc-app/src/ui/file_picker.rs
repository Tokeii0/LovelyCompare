//! Non-blocking native OS file and folder chooser helpers backed by `rfd::AsyncFileDialog`
//! so GPUI's UI thread never stalls while a native dialog is open.

use std::path::PathBuf;

use gpui_kit::*;

/// Extension filter descriptor for native open/save dialogs
/// (e.g. `FileFilter::new("SQLite Database", &["db", "sqlite", "sqlite3", "db3"])`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileFilter {
    pub name: &'static str,
    pub extensions: &'static [&'static str],
}

impl FileFilter {
    pub const fn new(name: &'static str, extensions: &'static [&'static str]) -> Self {
        Self { name, extensions }
    }
}

/// Supported archive, container, and Dalvik bytecode extensions for file chooser dialogs.
pub const ARCHIVE_PICK_FILTERS: &[FileFilter] = &[
    FileFilter::new(
        "Archives (ZIP / TAR / GZ / BZ2 / XZ / ZST / 7z / RAR / JAR / APK / DEX)",
        &[
            "zip", "tar", "gz", "tgz", "bz2", "tbz2", "tbz", "xz", "txz", "zst", "tzst", "7z",
            "rar", "jar", "war", "ear", "aar", "apk", "dex",
        ],
    ),
    FileFilter::new(
        "TAR & Compressed Streams (.tar / .gz / .bz2 / .xz / .zst)",
        &[
            "tar", "gz", "tgz", "bz2", "tbz2", "tbz", "xz", "txz", "zst", "tzst",
        ],
    ),
    FileFilter::new(
        "ZIP / JAR / APK / DEX",
        &["zip", "jar", "war", "ear", "aar", "apk", "dex"],
    ),
    FileFilter::new("7-Zip & RAR (.7z / .rar)", &["7z", "rar"]),
];

/// Open a native file chooser dialog without blocking the GPUI UI thread and deliver
/// the selected [`PathBuf`] back on the foreground UI context.
pub fn pick_file_async<V: 'static>(
    title: impl Into<String>,
    filters: &'static [FileFilter],
    window: &Window,
    cx: &mut Context<V>,
    on_picked: impl FnOnce(&mut V, PathBuf, &mut Window, &mut Context<V>) + 'static,
) {
    let title = title.into();
    cx.spawn_in(window, async move |this, cx| {
        let mut dialog = rfd::AsyncFileDialog::new().set_title(&title);
        for filter in filters {
            dialog = dialog.add_filter(filter.name, filter.extensions);
        }
        if let Some(handle) = dialog.pick_file().await {
            let path = handle.path().to_path_buf();
            let _ = this.update_in(cx, |view, window, cx| {
                on_picked(view, path, window, cx);
            });
        }
    })
    .detach();
}

/// Open a native folder chooser dialog without blocking the GPUI UI thread and deliver
/// the selected directory [`PathBuf`] back on the foreground UI context.
pub fn pick_folder_async<V: 'static>(
    title: impl Into<String>,
    window: &Window,
    cx: &mut Context<V>,
    on_picked: impl FnOnce(&mut V, PathBuf, &mut Window, &mut Context<V>) + 'static,
) {
    let title = title.into();
    cx.spawn_in(window, async move |this, cx| {
        let dialog = rfd::AsyncFileDialog::new().set_title(&title);
        if let Some(handle) = dialog.pick_folder().await {
            let path = handle.path().to_path_buf();
            let _ = this.update_in(cx, |view, window, cx| {
                on_picked(view, path, window, cx);
            });
        }
    })
    .detach();
}

/// Open a native Save-As file dialog without blocking the GPUI UI thread and deliver
/// the destination [`PathBuf`] back on the foreground UI context.
pub fn save_file_async<V: 'static>(
    title: impl Into<String>,
    default_name: impl Into<String>,
    filters: &'static [FileFilter],
    window: &Window,
    cx: &mut Context<V>,
    on_picked: impl FnOnce(&mut V, PathBuf, &mut Window, &mut Context<V>) + 'static,
) {
    let title = title.into();
    let default_name = default_name.into();
    cx.spawn_in(window, async move |this, cx| {
        let mut dialog = rfd::AsyncFileDialog::new().set_title(&title);
        if !default_name.is_empty() {
            dialog = dialog.set_file_name(&default_name);
        }
        for filter in filters {
            dialog = dialog.add_filter(filter.name, filter.extensions);
        }
        if let Some(handle) = dialog.save_file().await {
            let path = handle.path().to_path_buf();
            let _ = this.update_in(cx, |view, window, cx| {
                on_picked(view, path, window, cx);
            });
        }
    })
    .detach();
}
