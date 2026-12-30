//! Unified virtual filesystem providers (LocalFS, ZIP/TAR/7z ArchiveFS, SftpFS, GitFS,
//! WebDavFS, S3FS, FtpFS), `.gitignore` and glob/regex filtering, parallel BLAKE3 folder
//! scanner, real-time Watch Mode, Git commit-range semantic review, and mandatory Dry-Run
//! safe synchronization engine for LovelyCompare.

pub mod archive;
pub mod error;
pub mod filter;
pub mod ftp;
pub mod git;
pub mod local;
pub mod provider;
pub mod rar;
pub mod s3;
pub mod scanner;
pub mod sevenz;
pub mod sftp;
pub mod sync;
pub mod watch;
pub mod webdav;

pub use archive::{
    TarFs, ZipFs, ZipMutation, decode_zip_entry_name, decompress_single_stream,
    detect_archive_uri_by_magic, promote_archive_uri,
};
pub use error::{VfsError, VfsResult};
pub use filter::{CompiledFilter, FilterPreset, ScanFilterConfig};
pub use ftp::{FtpConfig, FtpCredentials, FtpFs};
pub use git::{
    GIT_REV_INDEX, GIT_REV_WORKTREE, GitBranchInfo, GitChangeCategory, GitCommitInfo, GitFs,
    GitRangeFileChange, GitRangeReview, GitRangeSummaryCounts, GitRepoSummary, GitTagInfo,
    compare_git_range,
};
pub use lc_core::{
    ComparisonMode, ComparisonRules, ItemStatus, SftpAuthKind, SftpProfile, SyncDirection,
    SyncOptions, VfsScheme, VfsUri,
};
pub use local::{LocalFs, SystemTrashDeleter, TrashDeleter};
pub use provider::{
    DeletePolicy, VfsCapabilities, VfsDirEntry, VfsEntryKind, VfsMetadata, VfsProvider, VfsRouter,
};
pub use rar::RarFs;
pub use s3::{S3Config, S3Fs, SigV4Headers, sign_aws_v4};
pub use scanner::{
    FileEntryInfo, FlattenedDiffRow, FolderCompareResult, FolderDiffCounts, FolderDiffNode,
    ScanOptions, ScanPhase, ScanProgress, compare_folders, compare_folders_with_router,
    hash_vfs_file_blake3, normalize_text_for_rules,
};
pub use sevenz::SevenZFs;
pub use sftp::{
    HostKeyPolicy, ResolvedSshHost, SftpAuth, SftpConnectionConfig, SftpConnectionInfo, SftpFs,
    SshConfig, SshConfigEntry, normalize_remote_path,
};
pub use sync::{
    SyncAction, SyncActionKind, SyncActionOutcome, SyncPlan, SyncPlanSummary, SyncProgress,
    SyncReport, execute_sync, plan_sync, plan_sync_result,
};
pub use watch::{FolderWatchHandle, WatchConfig, WatchEvent, start_folder_watch};
pub use webdav::{WebDavAuth, WebDavConfig, WebDavFs};

/// Crate identifier marker.
pub const CRATE_NAME: &str = "lc-vfs";
