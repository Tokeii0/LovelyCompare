use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use gix::bstr::ByteSlice;
use gix::objs::tree::EntryKind;
use ignore::gitignore::GitignoreBuilder;
use lc_core::{VfsScheme, VfsUri};
use serde::{Deserialize, Serialize};

use crate::error::{VfsError, VfsResult};
use crate::local::LocalFs;
use crate::provider::{
    DeletePolicy, VfsCapabilities, VfsDirEntry, VfsEntryKind, VfsMetadata, VfsProvider,
};

/// Special `VfsUri::Git` revision token targeting the repository working tree.
pub const GIT_REV_WORKTREE: &str = "WORKTREE";
/// Special `VfsUri::Git` revision token targeting the Git staging area (`.git/index`).
pub const GIT_REV_INDEX: &str = "INDEX";

/// Metadata for a local or remote Git branch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitBranchInfo {
    pub name: String,
    pub is_remote: bool,
    pub is_head: bool,
    pub commit_id: String,
    pub short_id: String,
}

/// Metadata for a lightweight or annotated Git tag.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitTagInfo {
    pub name: String,
    pub commit_id: String,
    pub short_id: String,
    pub message: Option<String>,
}

/// Metadata for a Git commit in revision history.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitCommitInfo {
    pub id: String,
    pub short_id: String,
    pub summary: String,
    pub author_name: String,
    pub author_email: String,
    pub committed_at: DateTime<Utc>,
    pub parent_ids: Vec<String>,
}

/// Snapshot summary of a Git repository for quick-compare UI docks and CLI commands.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitRepoSummary {
    pub repo_root: PathBuf,
    pub head_ref: Option<String>,
    pub head_commit: Option<String>,
    pub branches: Vec<GitBranchInfo>,
    pub tags: Vec<GitTagInfo>,
    pub recent_commits: Vec<GitCommitInfo>,
}

/// Semantic change classification for a file changed across a `base_ref..head_ref` commit range.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GitChangeCategory {
    Added,
    Removed,
    FormattingOnly,
    Moved,
    LogicModified,
}

/// File-level semantic change entry in a [`GitRangeReview`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitRangeFileChange {
    pub path: String,
    pub previous_path: Option<String>,
    pub category: GitChangeCategory,
    pub base_size: Option<u64>,
    pub head_size: Option<u64>,
    pub is_binary: bool,
    pub lines_added: usize,
    pub lines_removed: usize,
}

/// Aggregated semantic file counts across a Git commit range review.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitRangeSummaryCounts {
    pub total_files: usize,
    pub added: usize,
    pub removed: usize,
    pub formatting_only: usize,
    pub moved: usize,
    pub logic_modified: usize,
}

/// PR / multi-commit range semantic review comparing `base_ref..head_ref`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitRangeReview {
    pub repo_root: PathBuf,
    pub base_ref: String,
    pub head_ref: String,
    pub base_commit: String,
    pub head_commit: String,
    pub commits: Vec<GitCommitInfo>,
    pub files: Vec<GitRangeFileChange>,
    pub counts: GitRangeSummaryCounts,
}

/// Compare a Git revision range (`base_ref..head_ref`), listing all commits in the range
/// and classifying every changed file into [`GitChangeCategory`] (`Added`, `Removed`,
/// `FormattingOnly`, `Moved`, or `LogicModified`).
pub fn compare_git_range(
    repo_path: &Path,
    base_ref: &str,
    head_ref: &str,
) -> VfsResult<GitRangeReview> {
    GitFs::compare_git_range(repo_path, base_ref, head_ref)
}

/// Pure-Rust Git virtual filesystem powered by `gix` (Gitoxide) and `ignore` (`.gitignore`).
///
/// Supports browsing and reading blobs from:
/// - Any commit SHA, branch name, tag name, or revision spec (`HEAD`, `HEAD~1`, `main`, `v1.0.0`)
/// - The staging area (`INDEX` / `STAGING`)
/// - The working tree (`WORKTREE`) with optional `.gitignore` filtering
#[derive(Debug, Clone)]
pub struct GitFs {
    respect_gitignore_in_worktree: bool,
}

impl Default for GitFs {
    fn default() -> Self {
        Self::new()
    }
}

impl GitFs {
    /// Create a `GitFs` that respects `.gitignore` rules when browsing `WORKTREE`.
    pub fn new() -> Self {
        Self {
            respect_gitignore_in_worktree: true,
        }
    }

    /// Control whether `.gitignore` filtering is applied when listing `WORKTREE` directories.
    pub fn with_worktree_gitignore(mut self, respect: bool) -> Self {
        self.respect_gitignore_in_worktree = respect;
        self
    }

    /// Discover the enclosing Git repository root from any file or directory path.
    pub fn discover_repo(path: &Path) -> VfsResult<PathBuf> {
        let repo = gix::discover(path)
            .map_err(|e| VfsError::Git(format!("failed to discover git repo at '{}': {e}", path.display())))?;
        let root = repo
            .workdir()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| repo.git_dir().to_path_buf());
        Ok(root)
    }

    /// List all local and remote branches in a Git repository.
    pub fn list_branches(repo_path: &Path) -> VfsResult<Vec<GitBranchInfo>> {
        let repo = open_repo(repo_path)?;
        let head_name = repo
            .head_name()
            .ok()
            .flatten()
            .map(|n| n.as_bstr().to_str_lossy().into_owned());

        let refs = repo
            .references()
            .map_err(|e| VfsError::Git(format!("failed to read references: {e}")))?;

        let mut branches = Vec::new();

        if let Ok(local) = refs.local_branches() {
            for item in local.flatten() {
                let full_name = item.name().as_bstr().to_str_lossy().into_owned();
                let short_name = full_name
                    .strip_prefix("refs/heads/")
                    .unwrap_or(&full_name)
                    .to_string();
                let is_head = head_name.as_deref() == Some(full_name.as_str());
                let mut r = item;
                if let Ok(id) = r.peel_to_id() {
                    let full_id = id.to_string();
                    let short_id = full_id.chars().take(7).collect();
                    branches.push(GitBranchInfo {
                        name: short_name,
                        is_remote: false,
                        is_head,
                        commit_id: full_id,
                        short_id,
                    });
                }
            }
        }

        if let Ok(remotes) = refs.remote_branches() {
            for item in remotes.flatten() {
                let full_name = item.name().as_bstr().to_str_lossy().into_owned();
                let short_name = full_name
                    .strip_prefix("refs/remotes/")
                    .unwrap_or(&full_name)
                    .to_string();
                let mut r = item;
                if let Ok(id) = r.peel_to_id() {
                    let full_id = id.to_string();
                    let short_id = full_id.chars().take(7).collect();
                    branches.push(GitBranchInfo {
                        name: short_name,
                        is_remote: true,
                        is_head: false,
                        commit_id: full_id,
                        short_id,
                    });
                }
            }
        }

        branches.sort_by(|a, b| {
            b.is_head
                .cmp(&a.is_head)
                .then_with(|| a.is_remote.cmp(&b.is_remote))
                .then_with(|| a.name.cmp(&b.name))
        });

        Ok(branches)
    }

    /// List all tags (lightweight and annotated) in a Git repository.
    pub fn list_tags(repo_path: &Path) -> VfsResult<Vec<GitTagInfo>> {
        let repo = open_repo(repo_path)?;
        let refs = repo
            .references()
            .map_err(|e| VfsError::Git(format!("failed to read references: {e}")))?;

        let mut tags = Vec::new();
        if let Ok(tag_iter) = refs.tags() {
            for item in tag_iter.flatten() {
                let full_name = item.name().as_bstr().to_str_lossy().into_owned();
                let name = full_name
                    .strip_prefix("refs/tags/")
                    .unwrap_or(&full_name)
                    .to_string();
                let mut r = item;
                let mut message = None;

                if let Some(obj) = r.follow_to_object().ok().and_then(|id| id.object().ok()) {
                    if obj.kind == gix::object::Kind::Tag {
                        if let Ok(tag_obj) = obj.clone().try_into_tag() {
                            if let Ok(decoded) = tag_obj.decode() {
                                let msg = decoded.message.to_str_lossy().trim().to_string();
                                if !msg.is_empty() {
                                    message = Some(msg);
                                }
                            }
                        }
                    }

                    if let Ok(commit) = obj.peel_to_commit() {
                        let cid = commit.id().to_string();
                        let short_id = cid.chars().take(7).collect();
                        tags.push(GitTagInfo {
                            name,
                            commit_id: cid,
                            short_id,
                            message,
                        });
                    }
                }
            }
        }

        tags.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(tags)
    }

    /// List up to `limit` recent commits reachable from `rev` (defaults to `HEAD`).
    pub fn list_recent_commits(
        repo_path: &Path,
        rev: Option<&str>,
        limit: usize,
    ) -> VfsResult<Vec<GitCommitInfo>> {
        let repo = open_repo(repo_path)?;
        let tip = match rev {
            Some(spec) if !spec.is_empty() => repo
                .rev_parse_single(spec)
                .map_err(|e| VfsError::Git(format!("failed to resolve rev '{spec}': {e}")))?
                .object()
                .map_err(|e| VfsError::Git(format!("failed to read object for '{spec}': {e}")))?
                .peel_to_commit()
                .map_err(|e| VfsError::Git(format!("rev '{spec}' is not a commit: {e}")))?
                .id()
                .detach(),
            _ => repo
                .head_commit()
                .map_err(|e| VfsError::Git(format!("failed to resolve HEAD commit: {e}")))?
                .id()
                .detach(),
        };

        let walk = repo
            .rev_walk([tip])
            .all()
            .map_err(|e| VfsError::Git(format!("failed to walk commits: {e}")))?;

        let mut commits = Vec::new();
        for info_res in walk.take(limit) {
            let info = info_res.map_err(|e| VfsError::Git(format!("rev walk error: {e}")))?;
            let commit = repo
                .find_commit(info.id)
                .map_err(|e| VfsError::Git(format!("failed to load commit {}: {e}", info.id)))?;

            let full_id = commit.id().to_string();
            let short_id = full_id.chars().take(7).collect();
            let summary = commit
                .message()
                .map(|m| m.title.to_str_lossy().trim().to_string())
                .unwrap_or_default();
            let (author_name, author_email) = commit
                .author()
                .map(|a| {
                    (
                        a.name.to_str_lossy().into_owned(),
                        a.email.to_str_lossy().into_owned(),
                    )
                })
                .unwrap_or_default();
            let committed_at = commit
                .time()
                .ok()
                .and_then(|t| DateTime::<Utc>::from_timestamp(t.seconds, 0))
                .unwrap_or_else(Utc::now);
            let parent_ids = commit.parent_ids().map(|id| id.to_string()).collect();

            commits.push(GitCommitInfo {
                id: full_id,
                short_id,
                summary,
                author_name,
                author_email,
                committed_at,
                parent_ids,
            });
        }

        Ok(commits)
    }

    /// Build a full [`GitRepoSummary`] containing HEAD, branches, tags, and recent commits.
    pub fn summarize_repo(repo_path: &Path, commit_limit: usize) -> VfsResult<GitRepoSummary> {
        let repo_root = Self::discover_repo(repo_path)?;
        let repo = open_repo(&repo_root)?;
        let head_ref = repo
            .head_name()
            .ok()
            .flatten()
            .map(|n| {
                let s = n.as_bstr().to_str_lossy().into_owned();
                s.strip_prefix("refs/heads/").unwrap_or(&s).to_string()
            });
        let head_commit = repo.head_commit().ok().map(|c| c.id().to_string());
        let branches = Self::list_branches(&repo_root)?;
        let tags = Self::list_tags(&repo_root)?;
        let recent_commits = Self::list_recent_commits(&repo_root, None, commit_limit)
            .unwrap_or_default();

        Ok(GitRepoSummary {
            repo_root,
            head_ref,
            head_commit,
            branches,
            tags,
            recent_commits,
        })
    }

    /// Compare two Git refs (`base_ref..head_ref`), returning the commits between them and
    /// semantically classifying each changed file (`Added`, `Removed`, `FormattingOnly`,
    /// `Moved`, or `LogicModified`).
    pub fn compare_git_range(
        repo_path: &Path,
        base_ref: &str,
        head_ref: &str,
    ) -> VfsResult<GitRangeReview> {
        let repo_root = Self::discover_repo(repo_path)?;
        let repo = open_repo(&repo_root)?;

        let base_commit = resolve_rev_commit(&repo, base_ref)?;
        let head_commit = resolve_rev_commit(&repo, head_ref)?;
        let base_id = base_commit.id().detach();
        let head_id = head_commit.id().detach();

        let base_tree = base_commit
            .tree()
            .map_err(|e| VfsError::Git(format!("failed to load base tree '{base_ref}': {e}")))?;
        let head_tree = head_commit
            .tree()
            .map_err(|e| VfsError::Git(format!("failed to load head tree '{head_ref}': {e}")))?;

        let commits = walk_commits_between(&repo, base_id, head_id)?;

        let mut base_files = BTreeMap::new();
        collect_tree_blobs(&repo, &base_tree, "", &mut base_files)?;
        let mut head_files = BTreeMap::new();
        collect_tree_blobs(&repo, &head_tree, "", &mut head_files)?;

        let mut raw_removed: Vec<String> = Vec::new();
        let mut raw_added: Vec<String> = Vec::new();
        let mut files: Vec<GitRangeFileChange> = Vec::new();

        for (path, (base_oid, base_bytes)) in &base_files {
            match head_files.get(path) {
                None => raw_removed.push(path.clone()),
                Some((head_oid, head_bytes)) if head_oid != base_oid => {
                    let is_binary = looks_binary(base_bytes) || looks_binary(head_bytes);
                    let (category, lines_added, lines_removed) = if is_binary {
                        (GitChangeCategory::LogicModified, 0, 0)
                    } else {
                        let base_txt = String::from_utf8_lossy(base_bytes);
                        let head_txt = String::from_utf8_lossy(head_bytes);
                        let (added, removed) = count_line_delta(&base_txt, &head_txt);
                        if strip_formatting(&base_txt) == strip_formatting(&head_txt) {
                            (GitChangeCategory::FormattingOnly, added, removed)
                        } else {
                            (GitChangeCategory::LogicModified, added, removed)
                        }
                    };
                    files.push(GitRangeFileChange {
                        path: path.clone(),
                        previous_path: None,
                        category,
                        base_size: Some(base_bytes.len() as u64),
                        head_size: Some(head_bytes.len() as u64),
                        is_binary,
                        lines_added,
                        lines_removed,
                    });
                }
                Some(_) => {}
            }
        }

        for path in head_files.keys() {
            if !base_files.contains_key(path) {
                raw_added.push(path.clone());
            }
        }

        // Detect renames/moves between removed and added entries (exact OID match first, then
        // formatting-normalized text identity for moved+reformatted files).
        let mut matched_removed: std::collections::HashSet<String> =
            std::collections::HashSet::new();
        let mut matched_added: std::collections::HashSet<String> =
            std::collections::HashSet::new();

        // Pass 1: exact blob OID match
        for add_path in &raw_added {
            let Some((head_oid, head_bytes)) = head_files.get(add_path) else {
                continue;
            };
            if let Some(rem_path) = raw_removed.iter().find(|r| {
                !matched_removed.contains(*r)
                    && base_files.get(*r).is_some_and(|(oid, _)| oid == head_oid)
            }) {
                let base_size = base_files.get(rem_path).map(|(_, b)| b.len() as u64);
                matched_removed.insert(rem_path.clone());
                matched_added.insert(add_path.clone());
                files.push(GitRangeFileChange {
                    path: add_path.clone(),
                    previous_path: Some(rem_path.clone()),
                    category: GitChangeCategory::Moved,
                    base_size,
                    head_size: Some(head_bytes.len() as u64),
                    is_binary: looks_binary(head_bytes),
                    lines_added: 0,
                    lines_removed: 0,
                });
            }
        }

        // Pass 2: formatting-normalized text identity match (moved + whitespace-reformatted)
        for add_path in &raw_added {
            if matched_added.contains(add_path) {
                continue;
            }
            let Some((_, head_bytes)) = head_files.get(add_path) else {
                continue;
            };
            if looks_binary(head_bytes) {
                continue;
            }
            let head_txt = String::from_utf8_lossy(head_bytes);
            let head_norm = strip_formatting(&head_txt);
            if head_norm.is_empty() {
                continue;
            }
            if let Some(rem_path) = raw_removed.iter().find(|r| {
                if matched_removed.contains(*r) {
                    return false;
                }
                base_files.get(*r).is_some_and(|(_, b)| {
                    !looks_binary(b) && strip_formatting(&String::from_utf8_lossy(b)) == head_norm
                })
            }) {
                let base_bytes = base_files.get(rem_path).map(|(_, b)| b.as_slice()).unwrap_or(&[]);
                let base_txt = String::from_utf8_lossy(base_bytes);
                let (lines_added, lines_removed) = count_line_delta(&base_txt, &head_txt);
                matched_removed.insert(rem_path.clone());
                matched_added.insert(add_path.clone());
                files.push(GitRangeFileChange {
                    path: add_path.clone(),
                    previous_path: Some(rem_path.clone()),
                    category: GitChangeCategory::Moved,
                    base_size: Some(base_bytes.len() as u64),
                    head_size: Some(head_bytes.len() as u64),
                    is_binary: false,
                    lines_added,
                    lines_removed,
                });
            }
        }

        // Remaining unmatched removed files
        for rem_path in raw_removed {
            if matched_removed.contains(&rem_path) {
                continue;
            }
            if let Some((_, base_bytes)) = base_files.get(&rem_path) {
                let is_binary = looks_binary(base_bytes);
                let lines_removed = if is_binary {
                    0
                } else {
                    String::from_utf8_lossy(base_bytes).lines().count()
                };
                files.push(GitRangeFileChange {
                    path: rem_path,
                    previous_path: None,
                    category: GitChangeCategory::Removed,
                    base_size: Some(base_bytes.len() as u64),
                    head_size: None,
                    is_binary,
                    lines_added: 0,
                    lines_removed,
                });
            }
        }

        // Remaining unmatched added files
        for add_path in raw_added {
            if matched_added.contains(&add_path) {
                continue;
            }
            if let Some((_, head_bytes)) = head_files.get(&add_path) {
                let is_binary = looks_binary(head_bytes);
                let lines_added = if is_binary {
                    0
                } else {
                    String::from_utf8_lossy(head_bytes).lines().count()
                };
                files.push(GitRangeFileChange {
                    path: add_path,
                    previous_path: None,
                    category: GitChangeCategory::Added,
                    base_size: None,
                    head_size: Some(head_bytes.len() as u64),
                    is_binary,
                    lines_added,
                    lines_removed: 0,
                });
            }
        }

        files.sort_by(|a, b| a.path.cmp(&b.path));

        let mut counts = GitRangeSummaryCounts {
            total_files: files.len(),
            ..GitRangeSummaryCounts::default()
        };
        for f in &files {
            match f.category {
                GitChangeCategory::Added => counts.added += 1,
                GitChangeCategory::Removed => counts.removed += 1,
                GitChangeCategory::FormattingOnly => counts.formatting_only += 1,
                GitChangeCategory::Moved => counts.moved += 1,
                GitChangeCategory::LogicModified => counts.logic_modified += 1,
            }
        }

        Ok(GitRangeReview {
            repo_root,
            base_ref: base_ref.to_string(),
            head_ref: head_ref.to_string(),
            base_commit: base_id.to_string(),
            head_commit: head_id.to_string(),
            commits,
            files,
            counts,
        })
    }

    /// Check whether a repository-relative path is ignored by `.gitignore` files in `repo_path`.
    pub fn is_ignored(repo_path: &Path, relative_path: &str, is_dir: bool) -> VfsResult<bool> {
        let repo_root = Self::discover_repo(repo_path)?;
        let matcher = build_repo_gitignore(&repo_root)?;
        let clean = normalize_rel_path(relative_path);
        let full = repo_root.join(&clean);
        Ok(matcher
            .matched_path_or_any_parents(&full, is_dir)
            .is_ignore())
    }

    fn extract<'a>(uri: &'a VfsUri) -> VfsResult<(&'a Path, &'a str, &'a str)> {
        match uri {
            VfsUri::Git { repo, rev, path } => Ok((repo.as_path(), rev.as_str(), path.as_str())),
            other => Err(VfsError::InvalidUri(format!(
                "GitFs only handles git:// URIs, got {other}"
            ))),
        }
    }

    fn is_worktree_rev(rev: &str) -> bool {
        rev.eq_ignore_ascii_case(GIT_REV_WORKTREE)
    }

    fn is_index_rev(rev: &str) -> bool {
        rev.eq_ignore_ascii_case(GIT_REV_INDEX) || rev.eq_ignore_ascii_case("STAGING")
    }

    fn list_worktree(
        &self,
        repo_path: &Path,
        rev: &str,
        rel_path: &str,
    ) -> VfsResult<Vec<VfsDirEntry>> {
        let repo_root = Self::discover_repo(repo_path)?;
        let clean_rel = normalize_rel_path(rel_path);
        let dir_path = if clean_rel.is_empty() {
            repo_root.clone()
        } else {
            repo_root.join(&clean_rel)
        };

        let meta = fs::metadata(&dir_path)
            .map_err(|e| VfsError::from_io(dir_path.display().to_string(), e))?;
        if !meta.is_dir() {
            return Err(VfsError::NotADirectory(dir_path.display().to_string()));
        }

        let gitignore = if self.respect_gitignore_in_worktree {
            Some(build_repo_gitignore(&repo_root)?)
        } else {
            None
        };

        let mut entries = Vec::new();
        for item in fs::read_dir(&dir_path)
            .map_err(|e| VfsError::from_io(dir_path.display().to_string(), e))?
        {
            let entry = item.map_err(|e| VfsError::from_io(dir_path.display().to_string(), e))?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if name == ".git" {
                continue;
            }
            let child_fs = entry.path();
            let child_meta_std = fs::symlink_metadata(&child_fs)
                .map_err(|e| VfsError::from_io(child_fs.display().to_string(), e))?;
            let metadata = LocalFs::metadata_from_std(&child_fs, &child_meta_std);
            let child_rel = if clean_rel.is_empty() {
                name.clone()
            } else {
                format!("{clean_rel}/{name}")
            };

            if let Some(gi) = &gitignore {
                if gi
                    .matched_path_or_any_parents(&child_fs, metadata.is_dir())
                    .is_ignore()
                {
                    continue;
                }
            }

            entries.push(VfsDirEntry {
                name,
                uri: VfsUri::git(repo_path, rev, child_rel),
                metadata,
            });
        }

        sort_entries(&mut entries);
        Ok(entries)
    }

    fn stat_worktree(repo_path: &Path, rel_path: &str) -> VfsResult<VfsMetadata> {
        let repo_root = Self::discover_repo(repo_path)?;
        let clean_rel = normalize_rel_path(rel_path);
        let full = if clean_rel.is_empty() {
            repo_root
        } else {
            repo_root.join(&clean_rel)
        };
        let meta = fs::symlink_metadata(&full)
            .map_err(|e| VfsError::from_io(full.display().to_string(), e))?;
        Ok(LocalFs::metadata_from_std(&full, &meta))
    }

    fn read_worktree(repo_path: &Path, rel_path: &str) -> VfsResult<Vec<u8>> {
        let repo_root = Self::discover_repo(repo_path)?;
        let clean_rel = normalize_rel_path(rel_path);
        if clean_rel.is_empty() {
            return Err(VfsError::NotAFile(repo_root.display().to_string()));
        }
        let full = repo_root.join(&clean_rel);
        fs::read(&full).map_err(|e| VfsError::from_io(full.display().to_string(), e))
    }

    fn list_index(repo_path: &Path, rev: &str, rel_path: &str) -> VfsResult<Vec<VfsDirEntry>> {
        let repo = open_repo(repo_path)?;
        let index = repo
            .index()
            .map_err(|e| VfsError::Git(format!("failed to read git index: {e}")))?;
        let target = normalize_rel_path(rel_path);
        let prefix = if target.is_empty() {
            String::new()
        } else {
            format!("{target}/")
        };

        let mut children: BTreeMap<String, VfsDirEntry> = BTreeMap::new();
        let mut dir_exists = target.is_empty();

        for entry in index.entries() {
            let path_str = entry.path(&index).to_str_lossy().replace('\\', "/");
            if path_str == target {
                return Err(VfsError::NotADirectory(target));
            }
            let remainder = if prefix.is_empty() {
                path_str.as_str()
            } else if let Some(rem) = path_str.strip_prefix(&prefix) {
                dir_exists = true;
                rem
            } else {
                continue;
            };
            if remainder.is_empty() {
                continue;
            }

            match remainder.split_once('/') {
                None => {
                    let name = remainder.to_string();
                    let child_rel = if prefix.is_empty() {
                        name.clone()
                    } else {
                        format!("{prefix}{name}")
                    };
                    let blob_size = repo
                        .find_blob(entry.id)
                        .map(|b| b.data.len() as u64)
                        .unwrap_or(entry.stat.size as u64);
                    let mtime =
                        DateTime::<Utc>::from_timestamp(entry.stat.mtime.secs as i64, 0);
                    let mut meta = VfsMetadata::file(blob_size, mtime);
                    meta.is_hidden = name.starts_with('.');
                    children.insert(
                        name.clone(),
                        VfsDirEntry {
                            name,
                            uri: VfsUri::git(repo_path, rev, child_rel),
                            metadata: meta,
                        },
                    );
                }
                Some((dir_name, _)) => {
                    if !children.contains_key(dir_name) {
                        let child_rel = if prefix.is_empty() {
                            dir_name.to_string()
                        } else {
                            format!("{prefix}{dir_name}")
                        };
                        let mut meta = VfsMetadata::dir(None);
                        meta.is_hidden = dir_name.starts_with('.');
                        children.insert(
                            dir_name.to_string(),
                            VfsDirEntry {
                                name: dir_name.to_string(),
                                uri: VfsUri::git(repo_path, rev, child_rel),
                                metadata: meta,
                            },
                        );
                    }
                }
            }
        }

        if !dir_exists {
            return Err(VfsError::NotFound(target));
        }

        let mut entries: Vec<VfsDirEntry> = children.into_values().collect();
        sort_entries(&mut entries);
        Ok(entries)
    }

    fn stat_index(repo_path: &Path, rel_path: &str) -> VfsResult<VfsMetadata> {
        let repo = open_repo(repo_path)?;
        let index = repo
            .index()
            .map_err(|e| VfsError::Git(format!("failed to read git index: {e}")))?;
        let target = normalize_rel_path(rel_path);
        if target.is_empty() {
            return Ok(VfsMetadata::dir(None));
        }

        let prefix = format!("{target}/");
        let mut is_dir = false;

        for entry in index.entries() {
            let path_str = entry.path(&index).to_str_lossy().replace('\\', "/");
            if path_str == target {
                let blob_size = repo
                    .find_blob(entry.id)
                    .map(|b| b.data.len() as u64)
                    .unwrap_or(entry.stat.size as u64);
                let mtime = DateTime::<Utc>::from_timestamp(entry.stat.mtime.secs as i64, 0);
                let name = target.rsplit('/').next().unwrap_or(&target);
                let mut meta = VfsMetadata::file(blob_size, mtime);
                meta.is_hidden = name.starts_with('.');
                return Ok(meta);
            }
            if path_str.starts_with(&prefix) {
                is_dir = true;
            }
        }

        if is_dir {
            let name = target.rsplit('/').next().unwrap_or(&target);
            let mut meta = VfsMetadata::dir(None);
            meta.is_hidden = name.starts_with('.');
            Ok(meta)
        } else {
            Err(VfsError::NotFound(target))
        }
    }

    fn read_index(repo_path: &Path, rel_path: &str) -> VfsResult<Vec<u8>> {
        let repo = open_repo(repo_path)?;
        let index = repo
            .index()
            .map_err(|e| VfsError::Git(format!("failed to read git index: {e}")))?;
        let target = normalize_rel_path(rel_path);
        if target.is_empty() {
            return Err(VfsError::NotAFile(target));
        }

        for entry in index.entries() {
            let path_str = entry.path(&index).to_str_lossy().replace('\\', "/");
            if path_str == target {
                let blob = repo.find_blob(entry.id).map_err(|e| {
                    VfsError::Git(format!("failed to read blob {} for '{target}': {e}", entry.id))
                })?;
                return Ok(blob.data.to_vec());
            }
        }

        Err(VfsError::NotFound(target))
    }

    fn list_commit_tree(
        repo_path: &Path,
        rev: &str,
        rel_path: &str,
    ) -> VfsResult<Vec<VfsDirEntry>> {
        let repo = open_repo(repo_path)?;
        let (root_tree, commit_time) = resolve_rev_tree(&repo, rev)?;
        let target = normalize_rel_path(rel_path);

        let dir_tree = if target.is_empty() {
            root_tree
        } else {
            let entry = root_tree
                .lookup_entry_by_path(&target)
                .map_err(|e| VfsError::Git(format!("tree lookup '{target}': {e}")))?
                .ok_or_else(|| VfsError::NotFound(format!("{rev}!/{target}")))?;
            if entry.mode().kind() != EntryKind::Tree {
                return Err(VfsError::NotADirectory(format!("{rev}!/{target}")));
            }
            repo.find_tree(entry.object_id())
                .map_err(|e| VfsError::Git(format!("find_tree '{target}': {e}")))?
        };

        let mut entries = Vec::new();
        for item_res in dir_tree.iter() {
            let item = item_res.map_err(|e| VfsError::Git(format!("tree iter error: {e}")))?;
            let name = item.filename().to_str_lossy().into_owned();
            let child_rel = if target.is_empty() {
                name.clone()
            } else {
                format!("{target}/{name}")
            };

            let kind = item.mode().kind();
            let metadata = match kind {
                EntryKind::Tree => {
                    let mut m = VfsMetadata::dir(commit_time);
                    m.is_hidden = name.starts_with('.');
                    m.readonly = true;
                    m
                }
                EntryKind::Blob | EntryKind::BlobExecutable => {
                    let size = repo
                        .find_blob(item.oid())
                        .map(|b| b.data.len() as u64)
                        .unwrap_or(0);
                    let mut m = VfsMetadata::file(size, commit_time);
                    m.is_hidden = name.starts_with('.');
                    m.readonly = true;
                    m.permissions = Some(if kind == EntryKind::BlobExecutable {
                        0o755
                    } else {
                        0o644
                    });
                    m
                }
                EntryKind::Link => {
                    let link_target = repo
                        .find_blob(item.oid())
                        .ok()
                        .map(|b| String::from_utf8_lossy(&b.data).into_owned());
                    VfsMetadata {
                        kind: VfsEntryKind::Symlink,
                        size: 0,
                        modified: commit_time,
                        created: None,
                        readonly: true,
                        permissions: Some(0o777),
                        is_hidden: name.starts_with('.'),
                        symlink_target: link_target,
                    }
                }
                EntryKind::Commit => {
                    let mut m = VfsMetadata::dir(commit_time);
                    m.is_hidden = name.starts_with('.');
                    m.readonly = true;
                    m
                }
            };

            entries.push(VfsDirEntry {
                name,
                uri: VfsUri::git(repo_path, rev, child_rel),
                metadata,
            });
        }

        sort_entries(&mut entries);
        Ok(entries)
    }

    fn stat_commit_tree(repo_path: &Path, rev: &str, rel_path: &str) -> VfsResult<VfsMetadata> {
        let repo = open_repo(repo_path)?;
        let (root_tree, commit_time) = resolve_rev_tree(&repo, rev)?;
        let target = normalize_rel_path(rel_path);
        if target.is_empty() {
            let mut m = VfsMetadata::dir(commit_time);
            m.readonly = true;
            return Ok(m);
        }

        let entry = root_tree
            .lookup_entry_by_path(&target)
            .map_err(|e| VfsError::Git(format!("tree lookup '{target}': {e}")))?
            .ok_or_else(|| VfsError::NotFound(format!("{rev}!/{target}")))?;
        let name = target.rsplit('/').next().unwrap_or(&target);
        let kind = entry.mode().kind();

        match kind {
            EntryKind::Tree | EntryKind::Commit => {
                let mut m = VfsMetadata::dir(commit_time);
                m.is_hidden = name.starts_with('.');
                m.readonly = true;
                Ok(m)
            }
            EntryKind::Blob | EntryKind::BlobExecutable => {
                let size = repo
                    .find_blob(entry.object_id())
                    .map(|b| b.data.len() as u64)
                    .unwrap_or(0);
                let mut m = VfsMetadata::file(size, commit_time);
                m.is_hidden = name.starts_with('.');
                m.readonly = true;
                m.permissions = Some(if kind == EntryKind::BlobExecutable {
                    0o755
                } else {
                    0o644
                });
                Ok(m)
            }
            EntryKind::Link => {
                let link_target = repo
                    .find_blob(entry.object_id())
                    .ok()
                    .map(|b| String::from_utf8_lossy(&b.data).into_owned());
                Ok(VfsMetadata {
                    kind: VfsEntryKind::Symlink,
                    size: 0,
                    modified: commit_time,
                    created: None,
                    readonly: true,
                    permissions: Some(0o777),
                    is_hidden: name.starts_with('.'),
                    symlink_target: link_target,
                })
            }
        }
    }

    fn read_commit_blob(repo_path: &Path, rev: &str, rel_path: &str) -> VfsResult<Vec<u8>> {
        let repo = open_repo(repo_path)?;
        let (root_tree, _) = resolve_rev_tree(&repo, rev)?;
        let target = normalize_rel_path(rel_path);
        if target.is_empty() {
            return Err(VfsError::NotAFile(format!("{rev}!/")));
        }

        let entry = root_tree
            .lookup_entry_by_path(&target)
            .map_err(|e| VfsError::Git(format!("tree lookup '{target}': {e}")))?
            .ok_or_else(|| VfsError::NotFound(format!("{rev}!/{target}")))?;

        match entry.mode().kind() {
            EntryKind::Blob | EntryKind::BlobExecutable | EntryKind::Link => {
                let blob = repo
                    .find_blob(entry.object_id())
                    .map_err(|e| VfsError::Git(format!("failed to read blob '{target}': {e}")))?;
                Ok(blob.data.to_vec())
            }
            EntryKind::Tree | EntryKind::Commit => {
                Err(VfsError::NotAFile(format!("{rev}!/{target}")))
            }
        }
    }
}

impl VfsProvider for GitFs {
    fn scheme(&self) -> VfsScheme {
        VfsScheme::Git
    }

    fn capabilities(&self) -> VfsCapabilities {
        VfsCapabilities {
            read: true,
            write: false,
            create_dir: false,
            delete: false,
            recycle_bin: false,
            rename: false,
            preserve_mtime: false,
            supports_streaming_read: false,
        }
    }

    fn list_dir(&self, uri: &VfsUri) -> VfsResult<Vec<VfsDirEntry>> {
        let (repo, rev, path) = Self::extract(uri)?;
        if Self::is_worktree_rev(rev) {
            self.list_worktree(repo, rev, path)
        } else if Self::is_index_rev(rev) {
            Self::list_index(repo, rev, path)
        } else {
            Self::list_commit_tree(repo, rev, path)
        }
    }

    fn stat(&self, uri: &VfsUri) -> VfsResult<VfsMetadata> {
        let (repo, rev, path) = Self::extract(uri)?;
        if Self::is_worktree_rev(rev) {
            Self::stat_worktree(repo, path)
        } else if Self::is_index_rev(rev) {
            Self::stat_index(repo, path)
        } else {
            Self::stat_commit_tree(repo, rev, path)
        }
    }

    fn read_bytes(&self, uri: &VfsUri) -> VfsResult<Vec<u8>> {
        let (repo, rev, path) = Self::extract(uri)?;
        if Self::is_worktree_rev(rev) {
            Self::read_worktree(repo, path)
        } else if Self::is_index_rev(rev) {
            Self::read_index(repo, path)
        } else {
            Self::read_commit_blob(repo, rev, path)
        }
    }

    fn write_bytes(&self, uri: &VfsUri, _data: &[u8]) -> VfsResult<()> {
        Err(VfsError::ReadOnly(uri.to_string()))
    }

    fn create_dir_all(&self, uri: &VfsUri) -> VfsResult<()> {
        Err(VfsError::ReadOnly(uri.to_string()))
    }

    fn delete(&self, uri: &VfsUri, _policy: DeletePolicy) -> VfsResult<()> {
        Err(VfsError::ReadOnly(uri.to_string()))
    }

    fn rename(&self, from: &VfsUri, _to: &VfsUri) -> VfsResult<()> {
        Err(VfsError::ReadOnly(from.to_string()))
    }
}

fn open_repo(repo_path: &Path) -> VfsResult<gix::Repository> {
    gix::discover(repo_path)
        .map_err(|e| VfsError::Git(format!("failed to open git repo '{}': {e}", repo_path.display())))
}

fn resolve_rev_tree<'repo>(
    repo: &'repo gix::Repository,
    rev: &str,
) -> VfsResult<(gix::Tree<'repo>, Option<DateTime<Utc>>)> {
    let spec = if rev.is_empty() { "HEAD" } else { rev };
    let obj = repo
        .rev_parse_single(spec)
        .map_err(|e| VfsError::Git(format!("cannot resolve revision '{spec}': {e}")))?
        .object()
        .map_err(|e| VfsError::Git(format!("cannot read object for revision '{spec}': {e}")))?;

    if let Ok(commit) = obj.clone().peel_to_commit() {
        let time = commit
            .time()
            .ok()
            .and_then(|t| DateTime::<Utc>::from_timestamp(t.seconds, 0));
        let tree = commit
            .tree()
            .map_err(|e| VfsError::Git(format!("failed to load tree for '{spec}': {e}")))?;
        Ok((tree, time))
    } else {
        let tree = obj
            .peel_to_tree()
            .map_err(|e| VfsError::Git(format!("revision '{spec}' does not peel to a tree: {e}")))?;
        Ok((tree, None))
    }
}

fn build_repo_gitignore(repo_root: &Path) -> VfsResult<ignore::gitignore::Gitignore> {
    let mut builder = GitignoreBuilder::new(repo_root);
    let root_ignore = repo_root.join(".gitignore");
    if root_ignore.exists() {
        if let Some(err) = builder.add(&root_ignore) {
            return Err(VfsError::Git(format!(
                "failed to parse '{}': {err}",
                root_ignore.display()
            )));
        }
    }
    let info_exclude = repo_root.join(".git").join("info").join("exclude");
    if info_exclude.exists() {
        let _ = builder.add(&info_exclude);
    }

    // Also include nested `.gitignore` files inside the repository.
    collect_nested_gitignores(repo_root, repo_root, &mut builder);

    builder
        .build()
        .map_err(|e| VfsError::Git(format!("failed to compile .gitignore matcher: {e}")))
}

fn collect_nested_gitignores(root: &Path, dir: &Path, builder: &mut GitignoreBuilder) {
    let Ok(read_dir) = fs::read_dir(dir) else {
        return;
    };
    for entry in read_dir.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        if name == ".git" {
            continue;
        }
        if path.is_dir() {
            let nested = path.join(".gitignore");
            if nested.exists() && path != root {
                let _ = builder.add(&nested);
            }
            collect_nested_gitignores(root, &path, builder);
        }
    }
}

fn normalize_rel_path(raw: &str) -> String {
    raw.replace('\\', "/").trim_matches('/').to_string()
}

fn sort_entries(entries: &mut [VfsDirEntry]) {
    entries.sort_by(|a, b| {
        b.metadata
            .is_dir()
            .cmp(&a.metadata.is_dir())
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
            .then_with(|| a.name.cmp(&b.name))
    });
}

fn resolve_rev_commit<'repo>(
    repo: &'repo gix::Repository,
    rev: &str,
) -> VfsResult<gix::Commit<'repo>> {
    let spec = if rev.is_empty() { "HEAD" } else { rev };
    repo.rev_parse_single(spec)
        .map_err(|e| VfsError::Git(format!("cannot resolve revision '{spec}': {e}")))?
        .object()
        .map_err(|e| VfsError::Git(format!("cannot load object for revision '{spec}': {e}")))?
        .peel_to_commit()
        .map_err(|e| VfsError::Git(format!("revision '{spec}' does not peel to a commit: {e}")))
}

fn walk_commits_between(
    repo: &gix::Repository,
    base_id: gix::ObjectId,
    head_id: gix::ObjectId,
) -> VfsResult<Vec<GitCommitInfo>> {
    let walk = repo
        .rev_walk([head_id])
        .with_hidden([base_id])
        .all()
        .map_err(|e| VfsError::Git(format!("failed to walk commit range: {e}")))?;

    let mut commits = Vec::new();
    for info_res in walk {
        let info = info_res.map_err(|e| VfsError::Git(format!("commit walk error: {e}")))?;
        let commit = repo
            .find_commit(info.id)
            .map_err(|e| VfsError::Git(format!("failed to read commit {}: {e}", info.id)))?;

        let full_id = commit.id().to_string();
        let short_id = full_id.chars().take(7).collect();
        let summary = commit
            .message()
            .map(|m| m.title.to_str_lossy().trim().to_string())
            .unwrap_or_default();
        let (author_name, author_email) = commit
            .author()
            .map(|a| {
                (
                    a.name.to_str_lossy().into_owned(),
                    a.email.to_str_lossy().into_owned(),
                )
            })
            .unwrap_or_default();
        let committed_at = commit
            .time()
            .ok()
            .and_then(|t| DateTime::<Utc>::from_timestamp(t.seconds, 0))
            .unwrap_or_else(Utc::now);
        let parent_ids = commit.parent_ids().map(|id| id.to_string()).collect();

        commits.push(GitCommitInfo {
            id: full_id,
            short_id,
            summary,
            author_name,
            author_email,
            committed_at,
            parent_ids,
        });
    }
    Ok(commits)
}

fn collect_tree_blobs(
    repo: &gix::Repository,
    tree: &gix::Tree<'_>,
    prefix: &str,
    out: &mut BTreeMap<String, (gix::ObjectId, Vec<u8>)>,
) -> VfsResult<()> {
    for item_res in tree.iter() {
        let item = item_res.map_err(|e| VfsError::Git(format!("tree iter error: {e}")))?;
        let name = item.filename().to_str_lossy().into_owned();
        let rel = if prefix.is_empty() {
            name
        } else {
            format!("{prefix}/{name}")
        };
        match item.mode().kind() {
            EntryKind::Tree => {
                let sub = repo
                    .find_tree(item.oid())
                    .map_err(|e| VfsError::Git(format!("find_tree '{rel}': {e}")))?;
                collect_tree_blobs(repo, &sub, &rel, out)?;
            }
            EntryKind::Blob | EntryKind::BlobExecutable | EntryKind::Link => {
                let blob = repo
                    .find_blob(item.oid())
                    .map_err(|e| VfsError::Git(format!("find_blob '{rel}': {e}")))?;
                out.insert(rel, (item.oid().to_owned(), blob.data.to_vec()));
            }
            EntryKind::Commit => {}
        }
    }
    Ok(())
}

fn looks_binary(bytes: &[u8]) -> bool {
    let sample = &bytes[..bytes.len().min(8192)];
    sample.contains(&0) || matches!(std::str::from_utf8(sample), Err(e) if e.error_len().is_some())
}

fn strip_formatting(text: &str) -> String {
    text.chars().filter(|c| !c.is_whitespace()).collect()
}

fn count_line_delta(base: &str, head: &str) -> (usize, usize) {
    let mut base_counts: BTreeMap<&str, usize> = BTreeMap::new();
    for line in base.lines() {
        *base_counts.entry(line).or_insert(0) += 1;
    }
    let mut head_counts: BTreeMap<&str, usize> = BTreeMap::new();
    for line in head.lines() {
        *head_counts.entry(line).or_insert(0) += 1;
    }
    let mut added = 0usize;
    let mut removed = 0usize;
    for (line, &h) in &head_counts {
        let b = base_counts.get(line).copied().unwrap_or(0);
        if h > b {
            added += h - b;
        }
    }
    for (line, &b) in &base_counts {
        let h = head_counts.get(line).copied().unwrap_or(0);
        if b > h {
            removed += b - h;
        }
    }
    (added, removed)
}
