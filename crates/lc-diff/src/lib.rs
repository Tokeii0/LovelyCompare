//! Text diff, move detection, 3-way merge, Tree-sitter AST semantic diff, and encoding/EOL engine.
//! Skeleton crate ready for Wave 2 implementation.

pub use lc_core::{ComparisonRules, DiffAlgorithmKind, DiffKind, EolPolicy};

/// Crate version marker for workspace smoke checks.
pub const CRATE_NAME: &str = "lc-diff";
