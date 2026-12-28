//! Unified virtual filesystem providers (LocalFS, ZIP/TAR ArchiveFS, SftpFS, GitFS),
//! `.gitignore` and glob/regex filtering, parallel BLAKE3 folder scanner, and mandatory
//! Dry-Run safe synchronization engine for LovelyCompare.

pub mod archive;
pub mod error;
pub mod filter;
pub mod git;
pub mod local;
pub mod provider;
pub mod scanner;
pub mod sftp;
pub mod sync;

pub use archive::{TarFs, ZipFs};
pub use error::{VfsError, VfsResult};
pub use filter::{CompiledFilter, FilterPreset, ScanFilterConfig};
pub use git::{
    GIT_REV_INDEX, GIT_REV_WORKTREE, GitBranchInfo, GitCommitInfo, GitFs, GitRepoSummary,
    GitTagInfo,
};
pub use lc_core::{
    ComparisonMode, ComparisonRules, ItemStatus, SftpAuthKind, SftpProfile, SyncDirection,
    SyncOptions, VfsScheme, VfsUri,
};
pub use local::{LocalFs, SystemTrashDeleter, TrashDeleter};
pub use provider::{
    DeletePolicy, VfsCapabilities, VfsDirEntry, VfsEntryKind, VfsMetadata, VfsProvider, VfsRouter,
};
pub use scanner::{
    FileEntryInfo, FlattenedDiffRow, FolderCompareResult, FolderDiffCounts, FolderDiffNode,
    ScanOptions, ScanPhase, ScanProgress, compare_folders, compare_folders_with_router,
    hash_vfs_file_blake3, normalize_text_for_rules,
};
pub use sftp::{
    HostKeyPolicy, ResolvedSshHost, SftpAuth, SftpConnectionConfig, SftpConnectionInfo, SftpFs,
    SshConfig, SshConfigEntry, normalize_remote_path,
};
pub use sync::{
    SyncAction, SyncActionKind, SyncActionOutcome, SyncPlan, SyncPlanSummary, SyncProgress,
    SyncReport, execute_sync, plan_sync, plan_sync_result,
};

/// Crate identifier marker.
pub const CRATE_NAME: &str = "lc-vfs";
