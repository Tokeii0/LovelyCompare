//! Real-time local directory/file watch mode powered by `notify` with configurable debouncing,
//! emitting refreshed [`FolderCompareResult`] snapshots over an `mpsc` channel.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use lc_core::VfsUri;
use notify::{Event, RecommendedWatcher, RecursiveMode, Watcher};

use crate::error::{VfsError, VfsResult};
use crate::local::LocalFs;
use crate::scanner::{FolderCompareResult, ScanOptions, compare_folders};

/// Configuration for [`start_folder_watch`].
#[derive(Debug, Clone)]
pub struct WatchConfig {
    /// Quiet period after the last filesystem event before triggering a refreshed folder diff.
    pub debounce: Duration,
    /// Folder comparison options passed to [`compare_folders`] on each debounced trigger.
    pub scan_options: ScanOptions,
    /// Watch subdirectories recursively (defaults to `true`).
    pub recursive: bool,
}

impl Default for WatchConfig {
    fn default() -> Self {
        Self {
            debounce: Duration::from_millis(300),
            scan_options: ScanOptions::default(),
            recursive: true,
        }
    }
}

/// Emitted after a debounced batch of local filesystem changes completes re-comparison.
#[derive(Debug, Clone)]
pub struct WatchEvent {
    pub changed_paths: Vec<PathBuf>,
    pub diff_tree: FolderCompareResult,
    pub timestamp: DateTime<Utc>,
}

/// Running watch session handle providing the [`WatchEvent`] receiver and clean stop controls.
pub struct FolderWatchHandle {
    receiver: Receiver<WatchEvent>,
    stop_flag: Arc<AtomicBool>,
    _watcher: RecommendedWatcher,
    worker: Option<JoinHandle<()>>,
}

impl std::fmt::Debug for FolderWatchHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FolderWatchHandle")
            .field("running", &self.is_running())
            .finish()
    }
}

impl FolderWatchHandle {
    /// Access the channel receiving debounced [`WatchEvent`] snapshots.
    pub fn receiver(&self) -> &Receiver<WatchEvent> {
        &self.receiver
    }

    /// Clone the shared stop flag (`true` requests termination).
    pub fn stop_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.stop_flag)
    }

    /// Returns `true` while the watcher has not been signaled to stop.
    pub fn is_running(&self) -> bool {
        !self.stop_flag.load(Ordering::Acquire)
    }

    /// Signal the watcher and debounce worker to stop cleanly.
    pub fn stop(&self) {
        self.stop_flag.store(true, Ordering::Release);
    }
}

impl Drop for FolderWatchHandle {
    fn drop(&mut self) {
        self.stop_flag.store(true, Ordering::Release);
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
    }
}

/// Watch `left_root` and `right_root` for filesystem changes, debouncing bursts by
/// `config.debounce` before running [`compare_folders`] and emitting [`WatchEvent`].
pub fn start_folder_watch(
    left_root: PathBuf,
    right_root: PathBuf,
    config: WatchConfig,
) -> VfsResult<FolderWatchHandle> {
    if !left_root.exists() {
        return Err(VfsError::NotFound(left_root.display().to_string()));
    }
    if !right_root.exists() {
        return Err(VfsError::NotFound(right_root.display().to_string()));
    }

    let stop_flag = Arc::new(AtomicBool::new(false));
    let (raw_tx, raw_rx) = mpsc::channel::<Vec<PathBuf>>();
    let (event_tx, event_rx) = mpsc::channel::<WatchEvent>();

    let callback_stop = Arc::clone(&stop_flag);
    let mut watcher = notify::recommended_watcher(move |res: notify::Result<Event>| {
        if callback_stop.load(Ordering::Acquire) {
            return;
        }
        if let Ok(event) = res
            && !event.paths.is_empty()
        {
            let _ = raw_tx.send(event.paths);
        }
    })
    .map_err(|e| VfsError::Watch(format!("failed to initialize OS filesystem watcher: {e}")))?;

    let mode = if config.recursive {
        RecursiveMode::Recursive
    } else {
        RecursiveMode::NonRecursive
    };

    watcher
        .watch(&left_root, mode)
        .map_err(|e| VfsError::Watch(format!("failed to watch '{}': {e}", left_root.display())))?;
    if right_root != left_root {
        watcher.watch(&right_root, mode).map_err(|e| {
            VfsError::Watch(format!("failed to watch '{}': {e}", right_root.display()))
        })?;
    }

    let worker_stop = Arc::clone(&stop_flag);
    let debounce = config.debounce.max(Duration::from_millis(20));
    let scan_options = config.scan_options;
    let left_uri = VfsUri::from_local_path(left_root);
    let right_uri = VfsUri::from_local_path(right_root);

    let worker = thread::Builder::new()
        .name("lc-vfs-watch".into())
        .spawn(move || {
            let poll_slice = Duration::from_millis(25);
            let mut pending: BTreeSet<PathBuf> = BTreeSet::new();
            let mut last_activity: Option<Instant> = None;

            while !worker_stop.load(Ordering::Acquire) {
                let wait = match last_activity {
                    Some(ts) => {
                        let elapsed = ts.elapsed();
                        if elapsed >= debounce {
                            Duration::ZERO
                        } else {
                            (debounce - elapsed).min(poll_slice)
                        }
                    }
                    None => poll_slice,
                };

                match raw_rx.recv_timeout(wait) {
                    Ok(paths) => {
                        for p in paths {
                            pending.insert(p);
                        }
                        last_activity = Some(Instant::now());
                    }
                    Err(RecvTimeoutError::Timeout) => {
                        if let Some(ts) = last_activity
                            && ts.elapsed() >= debounce
                            && !pending.is_empty()
                        {
                            let changed_paths: Vec<PathBuf> =
                                std::mem::take(&mut pending).into_iter().collect();
                            last_activity = None;

                            if worker_stop.load(Ordering::Acquire) {
                                break;
                            }

                            let local_fs = LocalFs::new();
                            if let Ok(diff_tree) = compare_folders(
                                &left_uri,
                                &right_uri,
                                &local_fs,
                                &local_fs,
                                &scan_options,
                                |_| {},
                                &worker_stop,
                            ) {
                                let watch_event = WatchEvent {
                                    changed_paths,
                                    diff_tree,
                                    timestamp: Utc::now(),
                                };
                                if event_tx.send(watch_event).is_err() {
                                    break;
                                }
                            }
                        }
                    }
                    Err(RecvTimeoutError::Disconnected) => break,
                }
            }
        })
        .map_err(|e| VfsError::Watch(format!("failed to spawn watch debounce thread: {e}")))?;

    Ok(FolderWatchHandle {
        receiver: event_rx,
        stop_flag,
        _watcher: watcher,
        worker: Some(worker),
    })
}
