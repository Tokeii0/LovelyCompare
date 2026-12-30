use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use chrono::{DateTime, Utc};
use lc_core::{ItemStatus, SyncDirection, SyncOptions, VfsScheme, VfsUri};
use serde::{Deserialize, Serialize};

use crate::archive::{ZipMutation, normalize_archive_path};
use crate::error::{VfsError, VfsResult};
use crate::provider::{DeletePolicy, VfsProvider};
use crate::scanner::{FolderCompareResult, FolderDiffNode};

static SYNC_TEMP_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Category of a single planned or executed synchronization operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncActionKind {
    CopyToRight,
    CopyToLeft,
    UpdateRight,
    UpdateLeft,
    CreateDirRight,
    CreateDirLeft,
    DeleteRight,
    DeleteLeft,
    Conflict,
}

impl SyncActionKind {
    pub const fn is_mutating(self) -> bool {
        !matches!(self, Self::Conflict)
    }

    pub const fn is_delete(self) -> bool {
        matches!(self, Self::DeleteRight | Self::DeleteLeft)
    }
}

/// A single planned file or directory mutation in a Dry-Run [`SyncPlan`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncAction {
    pub relative_path: String,
    pub is_dir: bool,
    pub kind: SyncActionKind,
    pub source_uri: Option<VfsUri>,
    pub target_uri: Option<VfsUri>,
    pub bytes: u64,
    pub source_mtime: Option<DateTime<Utc>>,
    pub reason: String,
}

/// Summary totals presented to the user in the mandatory Dry-Run preview.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncPlanSummary {
    pub copy_to_right: usize,
    pub copy_to_left: usize,
    pub update_right: usize,
    pub update_left: usize,
    pub create_dirs: usize,
    pub delete_right: usize,
    pub delete_left: usize,
    pub conflicts: usize,
    pub total_actions: usize,
    pub total_bytes_to_copy: u64,
    pub total_bytes_to_delete: u64,
    pub total_bytes: u64,
}

/// Complete Dry-Run synchronization plan generated before any filesystem mutation occurs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncPlan {
    pub direction: SyncDirection,
    pub left_root: VfsUri,
    pub right_root: VfsUri,
    pub use_trash: bool,
    pub actions: Vec<SyncAction>,
    pub summary: SyncPlanSummary,
    pub preview_confirmed: bool,
}

impl SyncPlan {
    /// Mark this Dry-Run plan as reviewed and explicitly confirmed by the user.
    pub fn confirm_preview(&mut self) {
        self.preview_confirmed = true;
    }

    /// Return `true` when there are no mutating actions to execute.
    pub fn is_empty(&self) -> bool {
        !self.actions.iter().any(|a| a.kind.is_mutating())
    }

    /// Human-readable preview summary for CLI or UI confirmation dialogs.
    pub fn format_preview(&self) -> String {
        format!(
            "Sync {:?} | copy→R: {}, copy→L: {}, update→R: {}, update→L: {}, mkdir: {}, delete R: {}, delete L: {}, conflicts: {} | copy bytes: {}, delete bytes: {}, delete policy: {}",
            self.direction,
            self.summary.copy_to_right,
            self.summary.copy_to_left,
            self.summary.update_right,
            self.summary.update_left,
            self.summary.create_dirs,
            self.summary.delete_right,
            self.summary.delete_left,
            self.summary.conflicts,
            self.summary.total_bytes_to_copy,
            self.summary.total_bytes_to_delete,
            if self.use_trash {
                "RecycleBin"
            } else {
                "Permanent"
            }
        )
    }
}

/// Live progress notification emitted during [`execute_sync`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncProgress {
    pub completed_actions: usize,
    pub total_actions: usize,
    pub bytes_transferred: u64,
    pub total_bytes: u64,
    pub current_path: Option<String>,
}

/// Per-action outcome recorded inside [`SyncReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncActionOutcome {
    pub action: SyncAction,
    pub succeeded: bool,
    pub skipped: bool,
    pub error: Option<String>,
}

/// Final audit report returned by [`execute_sync`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncReport {
    pub direction: SyncDirection,
    pub copied: usize,
    pub updated: usize,
    pub created_dirs: usize,
    pub deleted: usize,
    pub conflicts_skipped: usize,
    pub failed: usize,
    pub bytes_transferred: u64,
    pub bytes_deleted: u64,
    pub cancelled: bool,
    pub used_recycle_bin: bool,
    pub outcomes: Vec<SyncActionOutcome>,
}

/// Generate a Dry-Run [`SyncPlan`] from a [`FolderDiffNode`] tree and [`SyncOptions`].
///
/// This function is strictly read-only and never modifies either filesystem.
pub fn plan_sync(tree: &FolderDiffNode, options: &SyncOptions) -> SyncPlan {
    let left_root = tree
        .left
        .as_ref()
        .map(|l| l.uri.clone())
        .unwrap_or_else(|| VfsUri::from_local_path("."));
    let right_root = tree
        .right
        .as_ref()
        .map(|r| r.uri.clone())
        .unwrap_or_else(|| VfsUri::from_local_path("."));

    let mut create_dirs = Vec::new();
    let mut copies_and_updates = Vec::new();
    let mut delete_files = Vec::new();
    let mut delete_dirs = Vec::new();
    let mut conflicts = Vec::new();

    collect_plan_actions(
        tree,
        &left_root,
        &right_root,
        options,
        &mut create_dirs,
        &mut copies_and_updates,
        &mut delete_files,
        &mut delete_dirs,
        &mut conflicts,
    );

    // Create parent directories shallowest-first; delete directories deepest-first (post-order).
    create_dirs.sort_by_key(|a| a.relative_path.matches('/').count());
    delete_dirs.sort_by(|a, b| {
        b.relative_path
            .matches('/')
            .count()
            .cmp(&a.relative_path.matches('/').count())
            .then_with(|| a.relative_path.cmp(&b.relative_path))
    });

    let mut actions = Vec::with_capacity(
        create_dirs.len()
            + copies_and_updates.len()
            + delete_files.len()
            + delete_dirs.len()
            + conflicts.len(),
    );
    actions.extend(create_dirs);
    actions.extend(copies_and_updates);
    actions.extend(delete_files);
    actions.extend(delete_dirs);
    actions.extend(conflicts);

    let summary = summarize_actions(&actions);

    SyncPlan {
        direction: options.direction,
        left_root,
        right_root,
        use_trash: options.use_trash,
        actions,
        summary,
        preview_confirmed: false,
    }
}

/// Convenience wrapper planning sync directly from a [`FolderCompareResult`].
pub fn plan_sync_result(result: &FolderCompareResult, options: &SyncOptions) -> SyncPlan {
    plan_sync(&result.root, options)
}

#[allow(clippy::too_many_arguments)]
fn collect_plan_actions(
    node: &FolderDiffNode,
    left_root: &VfsUri,
    right_root: &VfsUri,
    options: &SyncOptions,
    create_dirs: &mut Vec<SyncAction>,
    copies_and_updates: &mut Vec<SyncAction>,
    delete_files: &mut Vec<SyncAction>,
    delete_dirs: &mut Vec<SyncAction>,
    conflicts: &mut Vec<SyncAction>,
) {
    if !node.relative_path.is_empty() {
        if node.is_dir {
            plan_dir_node(
                node,
                left_root,
                right_root,
                options,
                create_dirs,
                delete_dirs,
            );
        } else {
            plan_file_node(
                node,
                left_root,
                right_root,
                options,
                copies_and_updates,
                delete_files,
                conflicts,
            );
        }
    }

    for child in &node.children {
        collect_plan_actions(
            child,
            left_root,
            right_root,
            options,
            create_dirs,
            copies_and_updates,
            delete_files,
            delete_dirs,
            conflicts,
        );
    }
}

fn plan_dir_node(
    node: &FolderDiffNode,
    left_root: &VfsUri,
    right_root: &VfsUri,
    options: &SyncOptions,
    create_dirs: &mut Vec<SyncAction>,
    delete_dirs: &mut Vec<SyncAction>,
) {
    let left_uri = node
        .left
        .as_ref()
        .map(|l| l.uri.clone())
        .unwrap_or_else(|| left_root.join(&node.relative_path));
    let right_uri = node
        .right
        .as_ref()
        .map(|r| r.uri.clone())
        .unwrap_or_else(|| right_root.join(&node.relative_path));

    let delete_right_orphans = matches!(options.direction, SyncDirection::MirrorLeftToRight)
        || (matches!(options.direction, SyncDirection::UpdateLeftToRight)
            && options.delete_orphans);
    let delete_left_orphans = matches!(options.direction, SyncDirection::MirrorRightToLeft)
        || (matches!(options.direction, SyncDirection::UpdateRightToLeft)
            && options.delete_orphans);

    match node.status {
        ItemStatus::LeftOnly => match options.direction {
            SyncDirection::UpdateLeftToRight
            | SyncDirection::MirrorLeftToRight
            | SyncDirection::TwoWay => {
                create_dirs.push(SyncAction {
                    relative_path: node.relative_path.clone(),
                    is_dir: true,
                    kind: SyncActionKind::CreateDirRight,
                    source_uri: Some(left_uri),
                    target_uri: Some(right_uri),
                    bytes: 0,
                    source_mtime: node.left.as_ref().and_then(|l| l.modified),
                    reason: "Create missing right directory".into(),
                });
            }
            SyncDirection::MirrorRightToLeft | SyncDirection::UpdateRightToLeft
                if delete_left_orphans =>
            {
                delete_dirs.push(SyncAction {
                    relative_path: node.relative_path.clone(),
                    is_dir: true,
                    kind: SyncActionKind::DeleteLeft,
                    source_uri: None,
                    target_uri: Some(left_uri),
                    bytes: 0,
                    source_mtime: None,
                    reason: "Delete orphan left directory".into(),
                });
            }
            _ => {}
        },
        ItemStatus::RightOnly => match options.direction {
            SyncDirection::UpdateRightToLeft
            | SyncDirection::MirrorRightToLeft
            | SyncDirection::TwoWay => {
                create_dirs.push(SyncAction {
                    relative_path: node.relative_path.clone(),
                    is_dir: true,
                    kind: SyncActionKind::CreateDirLeft,
                    source_uri: Some(right_uri),
                    target_uri: Some(left_uri),
                    bytes: 0,
                    source_mtime: node.right.as_ref().and_then(|r| r.modified),
                    reason: "Create missing left directory".into(),
                });
            }
            SyncDirection::MirrorLeftToRight | SyncDirection::UpdateLeftToRight
                if delete_right_orphans =>
            {
                delete_dirs.push(SyncAction {
                    relative_path: node.relative_path.clone(),
                    is_dir: true,
                    kind: SyncActionKind::DeleteRight,
                    source_uri: None,
                    target_uri: Some(right_uri),
                    bytes: 0,
                    source_mtime: None,
                    reason: "Delete orphan right directory".into(),
                });
            }
            _ => {}
        },
        _ => {}
    }
}

fn plan_file_node(
    node: &FolderDiffNode,
    left_root: &VfsUri,
    right_root: &VfsUri,
    options: &SyncOptions,
    copies_and_updates: &mut Vec<SyncAction>,
    delete_files: &mut Vec<SyncAction>,
    conflicts: &mut Vec<SyncAction>,
) {
    let left_uri = node
        .left
        .as_ref()
        .map(|l| l.uri.clone())
        .unwrap_or_else(|| left_root.join(&node.relative_path));
    let right_uri = node
        .right
        .as_ref()
        .map(|r| r.uri.clone())
        .unwrap_or_else(|| right_root.join(&node.relative_path));
    let left_size = node.left.as_ref().map_or(0, |l| l.size);
    let right_size = node.right.as_ref().map_or(0, |r| r.size);
    let left_mtime = node.left.as_ref().and_then(|l| l.modified);
    let right_mtime = node.right.as_ref().and_then(|r| r.modified);

    match options.direction {
        SyncDirection::UpdateLeftToRight => match node.status {
            ItemStatus::LeftOnly => copies_and_updates.push(SyncAction {
                relative_path: node.relative_path.clone(),
                is_dir: false,
                kind: SyncActionKind::CopyToRight,
                source_uri: Some(left_uri),
                target_uri: Some(right_uri),
                bytes: left_size,
                source_mtime: left_mtime,
                reason: "Copy new left file to right".into(),
            }),
            ItemStatus::LeftNewer | ItemStatus::Different | ItemStatus::BinaryDifferent => {
                copies_and_updates.push(SyncAction {
                    relative_path: node.relative_path.clone(),
                    is_dir: false,
                    kind: SyncActionKind::UpdateRight,
                    source_uri: Some(left_uri),
                    target_uri: Some(right_uri),
                    bytes: left_size,
                    source_mtime: left_mtime,
                    reason: "Update right file from newer/different left".into(),
                });
            }
            ItemStatus::RightOnly if options.delete_orphans => delete_files.push(SyncAction {
                relative_path: node.relative_path.clone(),
                is_dir: false,
                kind: SyncActionKind::DeleteRight,
                source_uri: None,
                target_uri: Some(right_uri),
                bytes: right_size,
                source_mtime: None,
                reason: "Delete orphan right file".into(),
            }),
            _ => {}
        },

        SyncDirection::UpdateRightToLeft => match node.status {
            ItemStatus::RightOnly => copies_and_updates.push(SyncAction {
                relative_path: node.relative_path.clone(),
                is_dir: false,
                kind: SyncActionKind::CopyToLeft,
                source_uri: Some(right_uri),
                target_uri: Some(left_uri),
                bytes: right_size,
                source_mtime: right_mtime,
                reason: "Copy new right file to left".into(),
            }),
            ItemStatus::RightNewer | ItemStatus::Different | ItemStatus::BinaryDifferent => {
                copies_and_updates.push(SyncAction {
                    relative_path: node.relative_path.clone(),
                    is_dir: false,
                    kind: SyncActionKind::UpdateLeft,
                    source_uri: Some(right_uri),
                    target_uri: Some(left_uri),
                    bytes: right_size,
                    source_mtime: right_mtime,
                    reason: "Update left file from newer/different right".into(),
                });
            }
            ItemStatus::LeftOnly if options.delete_orphans => delete_files.push(SyncAction {
                relative_path: node.relative_path.clone(),
                is_dir: false,
                kind: SyncActionKind::DeleteLeft,
                source_uri: None,
                target_uri: Some(left_uri),
                bytes: left_size,
                source_mtime: None,
                reason: "Delete orphan left file".into(),
            }),
            _ => {}
        },

        SyncDirection::MirrorLeftToRight => match node.status {
            ItemStatus::LeftOnly => copies_and_updates.push(SyncAction {
                relative_path: node.relative_path.clone(),
                is_dir: false,
                kind: SyncActionKind::CopyToRight,
                source_uri: Some(left_uri),
                target_uri: Some(right_uri),
                bytes: left_size,
                source_mtime: left_mtime,
                reason: "Mirror: copy left file to right".into(),
            }),
            ItemStatus::LeftNewer
            | ItemStatus::RightNewer
            | ItemStatus::Different
            | ItemStatus::BinaryDifferent => copies_and_updates.push(SyncAction {
                relative_path: node.relative_path.clone(),
                is_dir: false,
                kind: SyncActionKind::UpdateRight,
                source_uri: Some(left_uri),
                target_uri: Some(right_uri),
                bytes: left_size,
                source_mtime: left_mtime,
                reason: "Mirror: overwrite right file to match left".into(),
            }),
            ItemStatus::RightOnly => delete_files.push(SyncAction {
                relative_path: node.relative_path.clone(),
                is_dir: false,
                kind: SyncActionKind::DeleteRight,
                source_uri: None,
                target_uri: Some(right_uri),
                bytes: right_size,
                source_mtime: None,
                reason: "Mirror: delete orphan right file".into(),
            }),
            _ => {}
        },

        SyncDirection::MirrorRightToLeft => match node.status {
            ItemStatus::RightOnly => copies_and_updates.push(SyncAction {
                relative_path: node.relative_path.clone(),
                is_dir: false,
                kind: SyncActionKind::CopyToLeft,
                source_uri: Some(right_uri),
                target_uri: Some(left_uri),
                bytes: right_size,
                source_mtime: right_mtime,
                reason: "Mirror: copy right file to left".into(),
            }),
            ItemStatus::LeftNewer
            | ItemStatus::RightNewer
            | ItemStatus::Different
            | ItemStatus::BinaryDifferent => copies_and_updates.push(SyncAction {
                relative_path: node.relative_path.clone(),
                is_dir: false,
                kind: SyncActionKind::UpdateLeft,
                source_uri: Some(right_uri),
                target_uri: Some(left_uri),
                bytes: right_size,
                source_mtime: right_mtime,
                reason: "Mirror: overwrite left file to match right".into(),
            }),
            ItemStatus::LeftOnly => delete_files.push(SyncAction {
                relative_path: node.relative_path.clone(),
                is_dir: false,
                kind: SyncActionKind::DeleteLeft,
                source_uri: None,
                target_uri: Some(left_uri),
                bytes: left_size,
                source_mtime: None,
                reason: "Mirror: delete orphan left file".into(),
            }),
            _ => {}
        },

        SyncDirection::TwoWay => match node.status {
            ItemStatus::LeftOnly => copies_and_updates.push(SyncAction {
                relative_path: node.relative_path.clone(),
                is_dir: false,
                kind: SyncActionKind::CopyToRight,
                source_uri: Some(left_uri),
                target_uri: Some(right_uri),
                bytes: left_size,
                source_mtime: left_mtime,
                reason: "Two-way: propagate left file to right".into(),
            }),
            ItemStatus::RightOnly => copies_and_updates.push(SyncAction {
                relative_path: node.relative_path.clone(),
                is_dir: false,
                kind: SyncActionKind::CopyToLeft,
                source_uri: Some(right_uri),
                target_uri: Some(left_uri),
                bytes: right_size,
                source_mtime: right_mtime,
                reason: "Two-way: propagate right file to left".into(),
            }),
            ItemStatus::LeftNewer => copies_and_updates.push(SyncAction {
                relative_path: node.relative_path.clone(),
                is_dir: false,
                kind: SyncActionKind::UpdateRight,
                source_uri: Some(left_uri),
                target_uri: Some(right_uri),
                bytes: left_size,
                source_mtime: left_mtime,
                reason: "Two-way: newer left updates right".into(),
            }),
            ItemStatus::RightNewer => copies_and_updates.push(SyncAction {
                relative_path: node.relative_path.clone(),
                is_dir: false,
                kind: SyncActionKind::UpdateLeft,
                source_uri: Some(right_uri),
                target_uri: Some(left_uri),
                bytes: right_size,
                source_mtime: right_mtime,
                reason: "Two-way: newer right updates left".into(),
            }),
            ItemStatus::Different | ItemStatus::BinaryDifferent => conflicts.push(SyncAction {
                relative_path: node.relative_path.clone(),
                is_dir: false,
                kind: SyncActionKind::Conflict,
                source_uri: Some(left_uri),
                target_uri: Some(right_uri),
                bytes: left_size.max(right_size),
                source_mtime: None,
                reason: "Two-way conflict: both sides differ with no newer winner".into(),
            }),
            _ => {}
        },
    }
}

fn summarize_actions(actions: &[SyncAction]) -> SyncPlanSummary {
    let mut summary = SyncPlanSummary::default();
    for action in actions {
        summary.total_actions += 1;
        match action.kind {
            SyncActionKind::CopyToRight => {
                summary.copy_to_right += 1;
                summary.total_bytes_to_copy += action.bytes;
            }
            SyncActionKind::CopyToLeft => {
                summary.copy_to_left += 1;
                summary.total_bytes_to_copy += action.bytes;
            }
            SyncActionKind::UpdateRight => {
                summary.update_right += 1;
                summary.total_bytes_to_copy += action.bytes;
            }
            SyncActionKind::UpdateLeft => {
                summary.update_left += 1;
                summary.total_bytes_to_copy += action.bytes;
            }
            SyncActionKind::CreateDirRight | SyncActionKind::CreateDirLeft => {
                summary.create_dirs += 1;
            }
            SyncActionKind::DeleteRight => {
                summary.delete_right += 1;
                summary.total_bytes_to_delete += action.bytes;
            }
            SyncActionKind::DeleteLeft => {
                summary.delete_left += 1;
                summary.total_bytes_to_delete += action.bytes;
            }
            SyncActionKind::Conflict => {
                summary.conflicts += 1;
            }
        }
    }
    summary.total_bytes = summary.total_bytes_to_copy + summary.total_bytes_to_delete;
    summary
}

/// Execute a [`SyncPlan`] against `left_vfs` and `right_vfs`, enforcing Recycle Bin deletion
/// when `options.use_trash` is enabled, preserving timestamps when requested, reporting progress,
/// and honoring cancellation.
///
/// If `options.require_dry_run_preview` is `true` and [`SyncPlan::confirm_preview`] has NOT been
/// called on `plan`, returns [`VfsError::SyncSafetyViolation`] without mutating any files.
pub fn execute_sync<F>(
    plan: &SyncPlan,
    left_vfs: &dyn VfsProvider,
    right_vfs: &dyn VfsProvider,
    options: &SyncOptions,
    mut progress: F,
    cancel: &Arc<AtomicBool>,
) -> VfsResult<SyncReport>
where
    F: FnMut(&SyncProgress),
{
    if options.require_dry_run_preview && !plan.preview_confirmed {
        return Err(VfsError::SyncSafetyViolation(
            "Dry-Run preview confirmation is required before executing sync (call plan.confirm_preview() after reviewing the plan)".into(),
        ));
    }

    let delete_policy = if options.use_trash {
        DeletePolicy::RecycleBin
    } else {
        DeletePolicy::Permanent
    };

    let mut report = SyncReport {
        direction: plan.direction,
        used_recycle_bin: options.use_trash,
        ..Default::default()
    };

    let total_actions = plan.actions.len();
    let total_bytes = plan.summary.total_bytes_to_copy;

    // Group ZIP-targeted actions per `(is_right_side, archive_path)` so syncing N files/dirs/deletes
    // into a ZIP performs ONE single atomic repack via `apply_zip_batch` instead of O(N²) repacks!
    let mut zip_batch_groups: BTreeMap<(bool, PathBuf), Vec<usize>> = BTreeMap::new();
    for (idx, action) in plan.actions.iter().enumerate() {
        if let Some((is_right, archive_path)) = zip_target_of_action(action) {
            zip_batch_groups
                .entry((is_right, archive_path))
                .or_default()
                .push(idx);
        }
    }

    let mut batched_indices: HashSet<usize> = HashSet::new();
    for indices in zip_batch_groups.values() {
        for &idx in indices {
            batched_indices.insert(idx);
        }
    }

    let mut ordered_outcomes: Vec<Option<SyncActionOutcome>> = vec![None; total_actions];
    let mut completed_count = 0usize;

    // 1. Execute all non-ZIP-batched actions (local, SFTP, WebDAV, S3, FTP, conflicts).
    for (idx, action) in plan.actions.iter().enumerate() {
        if batched_indices.contains(&idx) {
            continue;
        }
        if cancel.load(Ordering::Relaxed) {
            report.cancelled = true;
            break;
        }

        progress(&SyncProgress {
            completed_actions: completed_count,
            total_actions,
            bytes_transferred: report.bytes_transferred,
            total_bytes,
            current_path: Some(action.relative_path.clone()),
        });

        let outcome = execute_single_action(
            action,
            left_vfs,
            right_vfs,
            options,
            delete_policy,
            &mut report,
        );
        ordered_outcomes[idx] = Some(outcome);
        completed_count += 1;
    }

    // 2. Execute each ZIP archive's mutations as a single atomic repack via `apply_zip_batch`.
    for ((is_right, archive_path), indices) in zip_batch_groups {
        if report.cancelled || cancel.load(Ordering::Relaxed) {
            report.cancelled = true;
            break;
        }

        let (src_vfs, target_vfs) = if is_right {
            (left_vfs, right_vfs)
        } else {
            (right_vfs, left_vfs)
        };

        execute_zip_action_batch(
            &archive_path,
            &indices,
            &plan.actions,
            src_vfs,
            target_vfs,
            options,
            delete_policy,
            total_actions,
            total_bytes,
            &mut completed_count,
            &mut ordered_outcomes,
            &mut report,
            &mut progress,
            cancel,
        );
    }

    report.outcomes = ordered_outcomes.into_iter().flatten().collect();

    progress(&SyncProgress {
        completed_actions: report.outcomes.len(),
        total_actions,
        bytes_transferred: report.bytes_transferred,
        total_bytes,
        current_path: None,
    });

    Ok(report)
}

fn zip_target_of_action(action: &SyncAction) -> Option<(bool, PathBuf)> {
    let is_right = match action.kind {
        SyncActionKind::CreateDirRight
        | SyncActionKind::CopyToRight
        | SyncActionKind::UpdateRight
        | SyncActionKind::DeleteRight => true,
        SyncActionKind::CreateDirLeft
        | SyncActionKind::CopyToLeft
        | SyncActionKind::UpdateLeft
        | SyncActionKind::DeleteLeft => false,
        SyncActionKind::Conflict => return None,
    };
    match action.target_uri.as_ref()? {
        VfsUri::Zip { archive, .. } => Some((is_right, archive.clone())),
        _ => None,
    }
}

enum PendingZipOutcome {
    CreateDir { idx: usize },
    Transfer { idx: usize, is_update: bool, bytes: u64 },
    Delete { idx: usize, bytes: u64 },
}

#[allow(clippy::too_many_arguments)]
fn execute_zip_action_batch<F>(
    archive_path: &Path,
    indices: &[usize],
    actions: &[SyncAction],
    src_vfs: &dyn VfsProvider,
    target_vfs: &dyn VfsProvider,
    options: &SyncOptions,
    delete_policy: DeletePolicy,
    total_actions: usize,
    total_bytes: u64,
    completed_count: &mut usize,
    ordered_outcomes: &mut [Option<SyncActionOutcome>],
    report: &mut SyncReport,
    progress: &mut F,
    cancel: &Arc<AtomicBool>,
) where
    F: FnMut(&SyncProgress),
{
    let mut mutations: Vec<ZipMutation> = Vec::with_capacity(indices.len());
    let mut pending: Vec<PendingZipOutcome> = Vec::with_capacity(indices.len());
    let mut delete_paths: Vec<String> = Vec::new();
    let mut staged_bytes = 0u64;

    for &idx in indices {
        if cancel.load(Ordering::Relaxed) {
            report.cancelled = true;
            return;
        }
        let action = &actions[idx];
        progress(&SyncProgress {
            completed_actions: *completed_count,
            total_actions,
            bytes_transferred: report.bytes_transferred + staged_bytes,
            total_bytes,
            current_path: Some(action.relative_path.clone()),
        });

        let Some(VfsUri::Zip { inner, .. }) = action.target_uri.as_ref() else {
            report.failed += 1;
            ordered_outcomes[idx] = Some(SyncActionOutcome {
                action: action.clone(),
                succeeded: false,
                skipped: false,
                error: Some("missing ZIP target URI".into()),
            });
            *completed_count += 1;
            continue;
        };

        let norm_inner = match normalize_archive_path(inner) {
            Ok(p) => p,
            Err(e) => {
                report.failed += 1;
                ordered_outcomes[idx] = Some(SyncActionOutcome {
                    action: action.clone(),
                    succeeded: false,
                    skipped: false,
                    error: Some(e.to_string()),
                });
                *completed_count += 1;
                continue;
            }
        };

        match action.kind {
            SyncActionKind::CreateDirRight | SyncActionKind::CreateDirLeft => {
                mutations.push(ZipMutation::EnsureDir {
                    path: norm_inner,
                    mtime: action.source_mtime.unwrap_or_else(Utc::now),
                });
                pending.push(PendingZipOutcome::CreateDir { idx });
            }
            SyncActionKind::CopyToRight
            | SyncActionKind::UpdateRight
            | SyncActionKind::CopyToLeft
            | SyncActionKind::UpdateLeft => {
                let is_update = matches!(
                    action.kind,
                    SyncActionKind::UpdateRight | SyncActionKind::UpdateLeft
                );
                let Some(src_uri) = action.source_uri.as_ref() else {
                    report.failed += 1;
                    ordered_outcomes[idx] = Some(SyncActionOutcome {
                        action: action.clone(),
                        succeeded: false,
                        skipped: false,
                        error: Some("sync copy missing source URI".into()),
                    });
                    *completed_count += 1;
                    continue;
                };
                match src_vfs.read_bytes(src_uri) {
                    Ok(data) => {
                        let bytes = data.len() as u64;
                        staged_bytes += bytes;
                        let mtime = if options.preserve_timestamps {
                            action.source_mtime.unwrap_or_else(Utc::now)
                        } else {
                            Utc::now()
                        };
                        mutations.push(ZipMutation::UpsertFile {
                            path: norm_inner,
                            data,
                            mtime,
                        });
                        pending.push(PendingZipOutcome::Transfer {
                            idx,
                            is_update,
                            bytes,
                        });
                    }
                    Err(e) => {
                        report.failed += 1;
                        ordered_outcomes[idx] = Some(SyncActionOutcome {
                            action: action.clone(),
                            succeeded: false,
                            skipped: false,
                            error: Some(e.to_string()),
                        });
                        *completed_count += 1;
                    }
                }
            }
            SyncActionKind::DeleteRight | SyncActionKind::DeleteLeft => {
                let target_uri = action.target_uri.as_ref().unwrap();
                match target_vfs.exists(target_uri) {
                    Ok(false) => {
                        ordered_outcomes[idx] = Some(SyncActionOutcome {
                            action: action.clone(),
                            succeeded: true,
                            skipped: true,
                            error: None,
                        });
                        *completed_count += 1;
                    }
                    Err(e) => {
                        report.failed += 1;
                        ordered_outcomes[idx] = Some(SyncActionOutcome {
                            action: action.clone(),
                            succeeded: false,
                            skipped: false,
                            error: Some(e.to_string()),
                        });
                        *completed_count += 1;
                    }
                    Ok(true) => {
                        delete_paths.push(norm_inner);
                        pending.push(PendingZipOutcome::Delete {
                            idx,
                            bytes: action.bytes,
                        });
                    }
                }
            }
            SyncActionKind::Conflict => {}
        }
    }

    // Collapse redundant descendant deletes when an ancestor directory is also deleted
    // (avoids `NotFound` when an implicit virtual ZIP directory vanishes after its last child).
    if !delete_paths.is_empty() {
        delete_paths.sort_by_key(|p| (p.matches('/').count(), p.len()));
        let mut minimal_deletes: Vec<String> = Vec::with_capacity(delete_paths.len());
        for path in delete_paths {
            let covered = minimal_deletes.iter().any(|anc| {
                path == *anc
                    || (path.len() > anc.len()
                        && path.starts_with(anc.as_str())
                        && path.as_bytes()[anc.len()] == b'/')
            });
            if !covered {
                minimal_deletes.push(path);
            }
        }
        for path in minimal_deletes {
            mutations.push(ZipMutation::Delete { path });
        }
    }

    if pending.is_empty() {
        return;
    }

    match target_vfs.apply_zip_batch(archive_path, mutations) {
        Some(Ok(())) => {
            for op in pending {
                match op {
                    PendingZipOutcome::CreateDir { idx } => {
                        report.created_dirs += 1;
                        ordered_outcomes[idx] = Some(SyncActionOutcome {
                            action: actions[idx].clone(),
                            succeeded: true,
                            skipped: false,
                            error: None,
                        });
                    }
                    PendingZipOutcome::Transfer {
                        idx,
                        is_update,
                        bytes,
                    } => {
                        if is_update {
                            report.updated += 1;
                        } else {
                            report.copied += 1;
                        }
                        report.bytes_transferred += bytes;
                        ordered_outcomes[idx] = Some(SyncActionOutcome {
                            action: actions[idx].clone(),
                            succeeded: true,
                            skipped: false,
                            error: None,
                        });
                    }
                    PendingZipOutcome::Delete { idx, bytes } => {
                        report.deleted += 1;
                        report.bytes_deleted += bytes;
                        ordered_outcomes[idx] = Some(SyncActionOutcome {
                            action: actions[idx].clone(),
                            succeeded: true,
                            skipped: false,
                            error: None,
                        });
                    }
                }
                *completed_count += 1;
            }
        }
        Some(Err(err)) => {
            let msg = err.to_string();
            for op in pending {
                let idx = match op {
                    PendingZipOutcome::CreateDir { idx }
                    | PendingZipOutcome::Transfer { idx, .. }
                    | PendingZipOutcome::Delete { idx, .. } => idx,
                };
                report.failed += 1;
                ordered_outcomes[idx] = Some(SyncActionOutcome {
                    action: actions[idx].clone(),
                    succeeded: false,
                    skipped: false,
                    error: Some(msg.clone()),
                });
                *completed_count += 1;
            }
        }
        None => {
            // Provider did not advertise `apply_zip_batch`: fall back cleanly to per-action ops.
            for op in pending {
                let idx = match op {
                    PendingZipOutcome::CreateDir { idx }
                    | PendingZipOutcome::Transfer { idx, .. }
                    | PendingZipOutcome::Delete { idx, .. } => idx,
                };
                let (l_vfs, r_vfs) = match actions[idx].kind {
                    SyncActionKind::CreateDirRight
                    | SyncActionKind::CopyToRight
                    | SyncActionKind::UpdateRight
                    | SyncActionKind::DeleteRight => (src_vfs, target_vfs),
                    _ => (target_vfs, src_vfs),
                };
                let outcome = execute_single_action(
                    &actions[idx],
                    l_vfs,
                    r_vfs,
                    options,
                    delete_policy,
                    report,
                );
                ordered_outcomes[idx] = Some(outcome);
                *completed_count += 1;
            }
        }
    }
}

fn execute_single_action(
    action: &SyncAction,
    left_vfs: &dyn VfsProvider,
    right_vfs: &dyn VfsProvider,
    options: &SyncOptions,
    delete_policy: DeletePolicy,
    report: &mut SyncReport,
) -> SyncActionOutcome {
    match action.kind {
        SyncActionKind::Conflict => {
            report.conflicts_skipped += 1;
            SyncActionOutcome {
                action: action.clone(),
                succeeded: true,
                skipped: true,
                error: None,
            }
        }
        SyncActionKind::CreateDirRight => {
            let Some(target) = &action.target_uri else {
                report.failed += 1;
                return SyncActionOutcome {
                    action: action.clone(),
                    succeeded: false,
                    skipped: false,
                    error: Some("missing target URI".into()),
                };
            };
            match right_vfs.create_dir_all(target) {
                Ok(()) => {
                    report.created_dirs += 1;
                    SyncActionOutcome {
                        action: action.clone(),
                        succeeded: true,
                        skipped: false,
                        error: None,
                    }
                }
                Err(e) => {
                    report.failed += 1;
                    SyncActionOutcome {
                        action: action.clone(),
                        succeeded: false,
                        skipped: false,
                        error: Some(e.to_string()),
                    }
                }
            }
        }
        SyncActionKind::CreateDirLeft => {
            let Some(target) = &action.target_uri else {
                report.failed += 1;
                return SyncActionOutcome {
                    action: action.clone(),
                    succeeded: false,
                    skipped: false,
                    error: Some("missing target URI".into()),
                };
            };
            match left_vfs.create_dir_all(target) {
                Ok(()) => {
                    report.created_dirs += 1;
                    SyncActionOutcome {
                        action: action.clone(),
                        succeeded: true,
                        skipped: false,
                        error: None,
                    }
                }
                Err(e) => {
                    report.failed += 1;
                    SyncActionOutcome {
                        action: action.clone(),
                        succeeded: false,
                        skipped: false,
                        error: Some(e.to_string()),
                    }
                }
            }
        }
        SyncActionKind::CopyToRight | SyncActionKind::UpdateRight => {
            let is_update = action.kind == SyncActionKind::UpdateRight;
            match transfer_file(
                action,
                left_vfs,
                right_vfs,
                is_update,
                options,
                delete_policy,
            ) {
                Ok(bytes) => {
                    if is_update {
                        report.updated += 1;
                    } else {
                        report.copied += 1;
                    }
                    report.bytes_transferred += bytes;
                    SyncActionOutcome {
                        action: action.clone(),
                        succeeded: true,
                        skipped: false,
                        error: None,
                    }
                }
                Err(e) => {
                    report.failed += 1;
                    SyncActionOutcome {
                        action: action.clone(),
                        succeeded: false,
                        skipped: false,
                        error: Some(e.to_string()),
                    }
                }
            }
        }
        SyncActionKind::CopyToLeft | SyncActionKind::UpdateLeft => {
            let is_update = action.kind == SyncActionKind::UpdateLeft;
            match transfer_file(
                action,
                right_vfs,
                left_vfs,
                is_update,
                options,
                delete_policy,
            ) {
                Ok(bytes) => {
                    if is_update {
                        report.updated += 1;
                    } else {
                        report.copied += 1;
                    }
                    report.bytes_transferred += bytes;
                    SyncActionOutcome {
                        action: action.clone(),
                        succeeded: true,
                        skipped: false,
                        error: None,
                    }
                }
                Err(e) => {
                    report.failed += 1;
                    SyncActionOutcome {
                        action: action.clone(),
                        succeeded: false,
                        skipped: false,
                        error: Some(e.to_string()),
                    }
                }
            }
        }
        SyncActionKind::DeleteRight => match delete_target(action, right_vfs, delete_policy) {
            Ok(deleted) => {
                if deleted {
                    report.deleted += 1;
                    report.bytes_deleted += action.bytes;
                }
                SyncActionOutcome {
                    action: action.clone(),
                    succeeded: true,
                    skipped: !deleted,
                    error: None,
                }
            }
            Err(e) => {
                report.failed += 1;
                SyncActionOutcome {
                    action: action.clone(),
                    succeeded: false,
                    skipped: false,
                    error: Some(e.to_string()),
                }
            }
        },
        SyncActionKind::DeleteLeft => match delete_target(action, left_vfs, delete_policy) {
            Ok(deleted) => {
                if deleted {
                    report.deleted += 1;
                    report.bytes_deleted += action.bytes;
                }
                SyncActionOutcome {
                    action: action.clone(),
                    succeeded: true,
                    skipped: !deleted,
                    error: None,
                }
            }
            Err(e) => {
                report.failed += 1;
                SyncActionOutcome {
                    action: action.clone(),
                    succeeded: false,
                    skipped: false,
                    error: Some(e.to_string()),
                }
            }
        },
    }
}

fn transfer_file(
    action: &SyncAction,
    src_vfs: &dyn VfsProvider,
    dst_vfs: &dyn VfsProvider,
    is_update: bool,
    options: &SyncOptions,
    delete_policy: DeletePolicy,
) -> VfsResult<u64> {
    let src_uri = action
        .source_uri
        .as_ref()
        .ok_or_else(|| VfsError::InvalidUri("sync copy missing source URI".into()))?;
    let dst_uri = action
        .target_uri
        .as_ref()
        .ok_or_else(|| VfsError::InvalidUri("sync copy missing target URI".into()))?;

    let dst_caps = dst_vfs.capabilities_for(dst_uri);

    // Fast path: local file -> local file uses OS kernel `fs::copy` (zero user-space RAM buffer).
    if let (VfsUri::File { path: src_path }, VfsUri::File { path: dst_path }) = (src_uri, dst_uri)
        && src_vfs.scheme() == VfsScheme::File
        && dst_vfs.scheme() == VfsScheme::File
    {
        let src_meta = fs::metadata(src_path)
            .map_err(|e| VfsError::from_io(src_path.display().to_string(), e))?;
        if src_meta.is_dir() {
            return Err(VfsError::NotAFile(src_path.display().to_string()));
        }
        if let Some(parent) = dst_path.parent()
            && !parent.as_os_str().is_empty()
            && !parent.exists()
        {
            fs::create_dir_all(parent)
                .map_err(|e| VfsError::from_io(parent.display().to_string(), e))?;
        }
        if is_update && options.use_trash && dst_caps.recycle_bin && dst_vfs.exists(dst_uri)? {
            dst_vfs.delete(dst_uri, delete_policy)?;
        }
        let copied = fs::copy(src_path, dst_path).map_err(|e| {
            VfsError::from_io(format!("{} -> {}", src_path.display(), dst_path.display()), e)
        })?;
        if options.preserve_timestamps
            && dst_caps.preserve_mtime
            && let Some(mtime) = action.source_mtime
        {
            let _ = dst_vfs.set_mtime(dst_uri, mtime);
        }
        return Ok(copied);
    }

    // Open streaming reader FIRST so source errors never touch or trash the destination.
    let mut reader = src_vfs.open_read(src_uri)?;

    // For updates into a local file from any non-local VFS (e.g. archive/SFTP -> file://),
    // stream into a sibling temp file first so a mid-stream read error never destroys the target.
    let bytes_written = if is_update
        && let VfsUri::File { path: dst_path } = dst_uri
        && dst_vfs.scheme() == VfsScheme::File
    {
        if let Some(parent) = dst_path.parent()
            && !parent.as_os_str().is_empty()
            && !parent.exists()
        {
            fs::create_dir_all(parent)
                .map_err(|e| VfsError::from_io(parent.display().to_string(), e))?;
        }
        let seq = SYNC_TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let file_name = dst_path
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| "sync".into());
        let tmp_path = dst_path.with_file_name(format!(
            ".{file_name}.lc_sync_{}_{seq}.tmp",
            std::process::id()
        ));

        let streamed = (|| -> VfsResult<u64> {
            let mut out = File::create(&tmp_path)
                .map_err(|e| VfsError::from_io(tmp_path.display().to_string(), e))?;
            let mut buf = vec![0u8; 256 * 1024];
            let mut total = 0u64;
            loop {
                let n = match reader.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => n,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(VfsError::from_io(src_uri.to_string(), e)),
                };
                out.write_all(&buf[..n])
                    .map_err(|e| VfsError::from_io(tmp_path.display().to_string(), e))?;
                total += n as u64;
            }
            out.flush()
                .map_err(|e| VfsError::from_io(tmp_path.display().to_string(), e))?;
            Ok(total)
        })();

        let written = match streamed {
            Ok(n) => n,
            Err(e) => {
                let _ = fs::remove_file(&tmp_path);
                return Err(e);
            }
        };

        if options.use_trash && dst_caps.recycle_bin && dst_vfs.exists(dst_uri)? {
            if let Err(e) = dst_vfs.delete(dst_uri, delete_policy) {
                let _ = fs::remove_file(&tmp_path);
                return Err(e);
            }
        } else if dst_path.exists() {
            let _ = fs::remove_file(dst_path);
        }

        if let Err(e) = fs::rename(&tmp_path, dst_path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(VfsError::from_io(dst_path.display().to_string(), e));
        }
        written
    } else {
        if is_update && options.use_trash && dst_caps.recycle_bin && dst_vfs.exists(dst_uri)? {
            dst_vfs.delete(dst_uri, delete_policy)?;
        }
        dst_vfs.write_stream(dst_uri, &mut *reader)?
    };

    if options.preserve_timestamps
        && dst_caps.preserve_mtime
        && let Some(mtime) = action.source_mtime
    {
        let _ = dst_vfs.set_mtime(dst_uri, mtime);
    }

    Ok(bytes_written)
}

fn delete_target(
    action: &SyncAction,
    target_vfs: &dyn VfsProvider,
    policy: DeletePolicy,
) -> VfsResult<bool> {
    let target_uri = action
        .target_uri
        .as_ref()
        .ok_or_else(|| VfsError::InvalidUri("sync delete missing target URI".into()))?;

    if !target_vfs.exists(target_uri)? {
        return Ok(false);
    }

    target_vfs.delete(target_uri, policy)?;
    Ok(true)
}
