use globset::{Glob, GlobSet, GlobSetBuilder};
use lc_core::ComparisonRules;
use regex::RegexSet;
use serde::{Deserialize, Serialize};

use crate::error::{VfsError, VfsResult};

/// Built-in folder scan filter presets matching Beyond Compare / IDE workflows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FilterPreset {
    #[default]
    None,
    /// Include only source code, configuration, schema, and documentation files.
    SourceOnly,
    /// Exclude common build output, dependency cache, and VCS metadata directories/files.
    IgnoreBuildArtifacts,
}

impl FilterPreset {
    pub fn include_globs(self) -> &'static [&'static str] {
        match self {
            Self::SourceOnly => &[
                "*.rs",
                "*.ts",
                "*.tsx",
                "*.js",
                "*.jsx",
                "*.mjs",
                "*.cjs",
                "*.py",
                "*.pyi",
                "*.go",
                "*.c",
                "*.h",
                "*.cc",
                "*.cpp",
                "*.cxx",
                "*.hpp",
                "*.hh",
                "*.java",
                "*.kt",
                "*.kts",
                "*.cs",
                "*.rb",
                "*.php",
                "*.swift",
                "*.zig",
                "*.lua",
                "*.sql",
                "*.sh",
                "*.bash",
                "*.zsh",
                "*.ps1",
                "*.bat",
                "*.cmd",
                "*.toml",
                "*.yaml",
                "*.yml",
                "*.json",
                "*.jsonc",
                "*.xml",
                "*.html",
                "*.htm",
                "*.css",
                "*.scss",
                "*.less",
                "*.md",
                "*.txt",
                "Makefile",
                "Dockerfile",
                "CMakeLists.txt",
            ],
            Self::None | Self::IgnoreBuildArtifacts => &[],
        }
    }

    pub fn exclude_globs(self) -> &'static [&'static str] {
        match self {
            Self::IgnoreBuildArtifacts | Self::SourceOnly => &[
                ".git",
                ".hg",
                ".svn",
                "target",
                "node_modules",
                "dist",
                "build",
                "out",
                "bin",
                "obj",
                "__pycache__",
                ".pytest_cache",
                ".mypy_cache",
                ".venv",
                "venv",
                ".next",
                ".nuxt",
                ".cache",
                ".gradle",
                ".idea",
                ".DS_Store",
                "Thumbs.db",
                "*.o",
                "*.obj",
                "*.a",
                "*.lib",
                "*.exe",
                "*.dll",
                "*.so",
                "*.dylib",
                "*.pdb",
                "*.class",
                "*.pyc",
                "*.pyo",
            ],
            Self::None => &[],
        }
    }
}

/// Declarative filter configuration for parallel folder scanning.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ScanFilterConfig {
    pub respect_gitignore: bool,
    pub include_globs: Vec<String>,
    pub exclude_globs: Vec<String>,
    pub include_regexes: Vec<String>,
    pub exclude_regexes: Vec<String>,
    pub preset: FilterPreset,
    pub include_hidden: bool,
}

impl Default for ScanFilterConfig {
    fn default() -> Self {
        Self {
            respect_gitignore: true,
            include_globs: Vec::new(),
            exclude_globs: Vec::new(),
            include_regexes: Vec::new(),
            exclude_regexes: Vec::new(),
            preset: FilterPreset::None,
            include_hidden: true,
        }
    }
}

impl ScanFilterConfig {
    /// Derive a [`ScanFilterConfig`] from `lc_core::ComparisonRules`.
    ///
    /// Patterns prefixed with `re:` are compiled as regular expressions; all other
    /// patterns are compiled as globs.
    pub fn from_comparison_rules(rules: &ComparisonRules) -> Self {
        let mut include_globs = Vec::new();
        let mut include_regexes = Vec::new();
        for pat in &rules.include_patterns {
            let trimmed = pat.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Some(re) = trimmed.strip_prefix("re:") {
                include_regexes.push(re.to_string());
            } else {
                include_globs.push(trimmed.to_string());
            }
        }

        let mut exclude_globs = Vec::new();
        let mut exclude_regexes = Vec::new();
        for pat in &rules.exclude_patterns {
            let trimmed = pat.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Some(re) = trimmed.strip_prefix("re:") {
                exclude_regexes.push(re.to_string());
            } else {
                exclude_globs.push(trimmed.to_string());
            }
        }

        Self {
            respect_gitignore: rules.respect_gitignore,
            include_globs,
            exclude_globs,
            include_regexes,
            exclude_regexes,
            preset: FilterPreset::None,
            include_hidden: true,
        }
    }

    /// Compile all globs and regular expressions into a thread-safe [`CompiledFilter`].
    pub fn compile(&self) -> VfsResult<CompiledFilter> {
        let mut inc_globs: Vec<String> = self
            .preset
            .include_globs()
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        inc_globs.extend(
            self.include_globs
                .iter()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
        );

        let mut exc_globs: Vec<String> = self
            .preset
            .exclude_globs()
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        exc_globs.extend(
            self.exclude_globs
                .iter()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
        );

        let include_globset = build_globset(&inc_globs)?;
        let exclude_globset = build_globset(&exc_globs)?;

        let include_regexset = build_regexset(&self.include_regexes)?;
        let exclude_regexset = build_regexset(&self.exclude_regexes)?;

        Ok(CompiledFilter {
            respect_gitignore: self.respect_gitignore,
            include_hidden: self.include_hidden,
            include_globset,
            exclude_globset,
            include_regexset,
            exclude_regexset,
        })
    }
}

/// Pre-compiled, `Send + Sync` matcher evaluated during parallel folder traversal.
#[derive(Debug, Clone)]
pub struct CompiledFilter {
    pub respect_gitignore: bool,
    pub include_hidden: bool,
    include_globset: Option<GlobSet>,
    exclude_globset: Option<GlobSet>,
    include_regexset: Option<RegexSet>,
    exclude_regexset: Option<RegexSet>,
}

impl CompiledFilter {
    /// Whether the scanner should descend into a directory.
    ///
    /// Note: include filters apply to files, not intermediate directories, so directories are
    /// only pruned by hidden-file policy and explicit exclude rules.
    pub fn should_descend_dir(&self, rel_path: &str, name: &str, is_hidden: bool) -> bool {
        if !self.include_hidden && is_hidden {
            return false;
        }
        !self.is_excluded(rel_path, name)
    }

    /// Whether a file entry passes all hidden, exclude, and include rules.
    pub fn matches_file(&self, rel_path: &str, name: &str, is_hidden: bool) -> bool {
        if !self.include_hidden && is_hidden {
            return false;
        }
        if self.is_excluded(rel_path, name) {
            return false;
        }

        let has_include = self.include_globset.is_some() || self.include_regexset.is_some();
        if !has_include {
            return true;
        }

        let glob_ok = self
            .include_globset
            .as_ref()
            .is_some_and(|gs| gs.is_match(rel_path) || gs.is_match(name));
        let regex_ok = self
            .include_regexset
            .as_ref()
            .is_some_and(|rs| rs.is_match(rel_path) || rs.is_match(name));

        glob_ok || regex_ok
    }

    /// Whether a directory itself should be included in the tree when empty.
    pub fn matches_dir(&self, rel_path: &str, name: &str, is_hidden: bool) -> bool {
        self.should_descend_dir(rel_path, name, is_hidden)
    }

    fn is_excluded(&self, rel_path: &str, name: &str) -> bool {
        if let Some(gs) = &self.exclude_globset {
            if gs.is_match(rel_path) || gs.is_match(name) {
                return true;
            }
        }
        if let Some(rs) = &self.exclude_regexset {
            if rs.is_match(rel_path) || rs.is_match(name) {
                return true;
            }
        }
        false
    }
}

fn build_globset(patterns: &[String]) -> VfsResult<Option<GlobSet>> {
    if patterns.is_empty() {
        return Ok(None);
    }
    let mut builder = GlobSetBuilder::new();
    for raw in patterns {
        let normalized = raw.replace('\\', "/");
        let glob = Glob::new(&normalized)
            .map_err(|err| VfsError::Filter(format!("invalid glob '{raw}': {err}")))?;
        builder.add(glob);

        // Also allow simple segment patterns like `target` or `*.rs` to match nested paths.
        if !normalized.contains('/') && !normalized.starts_with("**") {
            let nested = format!("**/{normalized}");
            if let Ok(nested_glob) = Glob::new(&nested) {
                builder.add(nested_glob);
            }
        }
    }
    builder
        .build()
        .map(Some)
        .map_err(|err| VfsError::Filter(format!("failed to compile globset: {err}")))
}

fn build_regexset(patterns: &[String]) -> VfsResult<Option<RegexSet>> {
    let cleaned: Vec<&str> = patterns
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect();
    if cleaned.is_empty() {
        return Ok(None);
    }
    RegexSet::new(&cleaned)
        .map(Some)
        .map_err(|err| VfsError::Filter(format!("invalid regex filter: {err}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn presets_and_include_dir_pruning() {
        let cfg = ScanFilterConfig {
            preset: FilterPreset::SourceOnly,
            ..Default::default()
        };
        let compiled = cfg.compile().unwrap();
        // Intermediate dirs must NOT be pruned by include globs
        assert!(compiled.should_descend_dir("src/nested", "nested", false));
        // Build artifact dirs MUST be pruned
        assert!(!compiled.should_descend_dir("target", "target", false));
        assert!(!compiled.should_descend_dir("web/node_modules", "node_modules", false));
        // Source files pass; binaries fail
        assert!(compiled.matches_file("src/main.rs", "main.rs", false));
        assert!(!compiled.matches_file("assets/logo.png", "logo.png", false));
    }

    #[test]
    fn comparison_rules_glob_and_regex_extraction() {
        let rules = ComparisonRules {
            include_patterns: vec!["*.rs".into(), "re:^Cargo\\.(toml|lock)$".into()],
            exclude_patterns: vec!["target".into(), "re:_generated\\.rs$".into()],
            ..ComparisonRules::default()
        };
        let cfg = ScanFilterConfig::from_comparison_rules(&rules);
        assert_eq!(cfg.include_globs, vec!["*.rs"]);
        assert_eq!(cfg.include_regexes, vec!["^Cargo\\.(toml|lock)$"]);
        assert_eq!(cfg.exclude_globs, vec!["target"]);
        assert_eq!(cfg.exclude_regexes, vec!["_generated\\.rs$"]);

        let compiled = cfg.compile().unwrap();
        assert!(compiled.matches_file("src/lib.rs", "lib.rs", false));
        assert!(compiled.matches_file("Cargo.toml", "Cargo.toml", false));
        assert!(!compiled.matches_file("src/proto_generated.rs", "proto_generated.rs", false));
        assert!(!compiled.matches_file("README.md", "README.md", false));
    }

    #[test]
    fn hidden_files_and_invalid_pattern_errors() {
        let cfg = ScanFilterConfig {
            include_hidden: false,
            ..Default::default()
        };
        let compiled = cfg.compile().unwrap();
        assert!(!compiled.should_descend_dir(".secret", ".secret", true));
        assert!(!compiled.matches_file(".env", ".env", true));
        assert!(compiled.matches_file("visible.txt", "visible.txt", false));

        let bad_glob = ScanFilterConfig {
            include_globs: vec!["[unclosed".into()],
            ..Default::default()
        };
        assert!(matches!(bad_glob.compile(), Err(VfsError::Filter(_))));

        let bad_regex = ScanFilterConfig {
            exclude_regexes: vec!["(unclosed".into()],
            ..Default::default()
        };
        assert!(matches!(bad_regex.compile(), Err(VfsError::Filter(_))));
    }
}
