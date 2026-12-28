//! Table (CSV/TSV/Excel), Structured (JSON/YAML/TOML/XML), Hex/Binary mmap + Data Inspector,
//! and 4-mode Image comparison engines.
//! Skeleton crate ready for Wave 2 implementation.

pub use lc_core::{ComparisonRules, DiffKind, SessionKind};

/// Crate version marker for workspace smoke checks.
pub const CRATE_NAME: &str = "lc-data";
