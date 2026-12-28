//! Unified virtual filesystem providers (LocalFS, ZIP/TAR ArchiveFS, SftpFS, GitFS),
//! parallel BLAKE3 folder scanner, and Dry-Run safe synchronization engine.
//! Skeleton crate ready for Wave 2 implementation.

pub use lc_core::{ComparisonMode, ComparisonRules, ItemStatus, SyncDirection, SyncOptions, VfsUri};

/// Crate version marker for workspace smoke checks.
pub const CRATE_NAME: &str = "lc-vfs";
