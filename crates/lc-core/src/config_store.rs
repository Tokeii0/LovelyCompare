use std::fs;
use std::path::{Path, PathBuf};

use directories::BaseDirs;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{CoreError, CoreResult};
use crate::model::{AppConfig, FileFormatRule, RecentEntry, SavedSession};

/// Manages persistent application configuration, saved sessions, grammar rules, and recent history
/// under the OS standard configuration directory (`%APPDATA%\LovelyCompare` on Windows).
#[derive(Debug, Clone)]
pub struct ConfigStore {
    root: PathBuf,
}

impl ConfigStore {
    pub const APP_DIR_NAME: &'static str = "LovelyCompare";
    pub const CONFIG_JSON: &'static str = "config.json";
    pub const CONFIG_TOML: &'static str = "config.toml";
    pub const SESSIONS_JSON: &'static str = "sessions.json";
    pub const RULES_JSON: &'static str = "rules.json";
    pub const HISTORY_JSON: &'static str = "history.json";

    /// Create a [`ConfigStore`] rooted at the OS standard config directory:
    /// - Windows: `%APPDATA%\LovelyCompare`
    /// - macOS: `~/Library/Application Support/LovelyCompare`
    /// - Linux: `$XDG_CONFIG_HOME/LovelyCompare` or `~/.config/LovelyCompare`
    pub fn new() -> CoreResult<Self> {
        let base = BaseDirs::new().ok_or(CoreError::ConfigDirUnavailable)?;
        Ok(Self {
            root: base.config_dir().join(Self::APP_DIR_NAME),
        })
    }

    /// Create a [`ConfigStore`] rooted at a caller-supplied directory (ideal for isolated unit tests).
    pub fn with_root(root: PathBuf) -> Self {
        Self { root }
    }

    /// Root configuration directory path.
    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn config_json_path(&self) -> PathBuf {
        self.root.join(Self::CONFIG_JSON)
    }

    pub fn config_toml_path(&self) -> PathBuf {
        self.root.join(Self::CONFIG_TOML)
    }

    pub fn sessions_path(&self) -> PathBuf {
        self.root.join(Self::SESSIONS_JSON)
    }

    pub fn rules_path(&self) -> PathBuf {
        self.root.join(Self::RULES_JSON)
    }

    pub fn history_path(&self) -> PathBuf {
        self.root.join(Self::HISTORY_JSON)
    }

    /// Ensure the root configuration directory exists on disk.
    pub fn ensure_dir(&self) -> CoreResult<()> {
        fs::create_dir_all(&self.root).map_err(|source| CoreError::Io {
            path: self.root.clone(),
            source,
        })
    }

    /// Load [`AppConfig`], preferring `config.json`, falling back to `config.toml`, and returning
    /// [`AppConfig::default()`] when neither exists yet.
    pub fn load_config(&self) -> CoreResult<AppConfig> {
        let json_path = self.config_json_path();
        if json_path.exists() {
            return read_json(&json_path);
        }
        let toml_path = self.config_toml_path();
        if toml_path.exists() {
            return self.load_config_toml();
        }
        Ok(AppConfig::default())
    }

    /// Persist [`AppConfig`] to `config.json` atomically.
    pub fn save_config(&self, config: &AppConfig) -> CoreResult<()> {
        self.ensure_dir()?;
        write_json_atomic(&self.config_json_path(), config)
    }

    /// Load [`AppConfig`] explicitly from `config.toml`.
    pub fn load_config_toml(&self) -> CoreResult<AppConfig> {
        let path = self.config_toml_path();
        if !path.exists() {
            return Ok(AppConfig::default());
        }
        let raw = fs::read_to_string(&path).map_err(|source| CoreError::Io {
            path: path.clone(),
            source,
        })?;
        Ok(toml::from_str(&raw)?)
    }

    /// Persist [`AppConfig`] explicitly to `config.toml` atomically.
    pub fn save_config_toml(&self, config: &AppConfig) -> CoreResult<()> {
        self.ensure_dir()?;
        let content = toml::to_string_pretty(config)?;
        write_string_atomic(&self.config_toml_path(), &content)
    }

    /// Load saved sessions from `sessions.json` (empty list if absent).
    pub fn load_sessions(&self) -> CoreResult<Vec<SavedSession>> {
        let path = self.sessions_path();
        if !path.exists() {
            return Ok(Vec::new());
        }
        read_json(&path)
    }

    /// Persist all saved sessions to `sessions.json`.
    pub fn save_sessions(&self, sessions: &[SavedSession]) -> CoreResult<()> {
        self.ensure_dir()?;
        write_json_atomic(&self.sessions_path(), sessions)
    }

    /// Insert or update a saved session by `id`.
    pub fn upsert_session(&self, session: SavedSession) -> CoreResult<Vec<SavedSession>> {
        let mut sessions = self.load_sessions()?;
        if let Some(existing) = sessions.iter_mut().find(|s| s.id == session.id) {
            *existing = session;
        } else {
            sessions.push(session);
        }
        self.save_sessions(&sessions)?;
        Ok(sessions)
    }

    /// Delete a saved session by `id`. Returns `true` if a session was removed.
    pub fn delete_session(&self, id: Uuid) -> CoreResult<bool> {
        let mut sessions = self.load_sessions()?;
        let before = sessions.len();
        sessions.retain(|s| s.id != id);
        let removed = sessions.len() < before;
        if removed {
            self.save_sessions(&sessions)?;
        }
        Ok(removed)
    }

    /// Load file format & grammar rules from `rules.json`, seeding with built-in defaults if absent.
    pub fn load_rules(&self) -> CoreResult<Vec<FileFormatRule>> {
        let path = self.rules_path();
        if !path.exists() {
            return Ok(FileFormatRule::builtin_defaults());
        }
        read_json(&path)
    }

    /// Persist file format & grammar rules to `rules.json`.
    pub fn save_rules(&self, rules: &[FileFormatRule]) -> CoreResult<()> {
        self.ensure_dir()?;
        write_json_atomic(&self.rules_path(), rules)
    }

    /// Load recent comparison history from `history.json` (newest first).
    pub fn load_history(&self) -> CoreResult<Vec<RecentEntry>> {
        let path = self.history_path();
        if !path.exists() {
            return Ok(Vec::new());
        }
        read_json(&path)
    }

    /// Persist recent comparison history to `history.json`.
    pub fn save_history(&self, entries: &[RecentEntry]) -> CoreResult<()> {
        self.ensure_dir()?;
        write_json_atomic(&self.history_path(), entries)
    }

    /// Record a new recent entry, deduplicating identical `(kind, left, right, base)` entries
    /// and trimming to `max_entries`.
    pub fn record_recent(
        &self,
        entry: RecentEntry,
        max_entries: usize,
    ) -> CoreResult<Vec<RecentEntry>> {
        let mut entries = self.load_history()?;
        entries.retain(|e| {
            !(e.kind == entry.kind
                && e.left == entry.left
                && e.right == entry.right
                && e.base == entry.base)
        });
        entries.insert(0, entry);
        let limit = max_entries.max(1);
        entries.truncate(limit);
        self.save_history(&entries)?;
        Ok(entries)
    }
}

fn read_json<T: for<'de> Deserialize<'de>>(path: &Path) -> CoreResult<T> {
    let raw = fs::read_to_string(path).map_err(|source| CoreError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    Ok(serde_json::from_str(&raw)?)
}

fn write_json_atomic<T: Serialize + ?Sized>(path: &Path, value: &T) -> CoreResult<()> {
    let content = serde_json::to_string_pretty(value)?;
    write_string_atomic(path, &content)
}

fn write_string_atomic(path: &Path, content: &str) -> CoreResult<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let tmp_name = format!(
        ".{}.{}.tmp",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("file"),
        Uuid::new_v4()
    );
    let tmp_path = parent.join(tmp_name);
    fs::write(&tmp_path, content).map_err(|source| CoreError::Io {
        path: tmp_path.clone(),
        source,
    })?;

    // On Windows, `fs::rename` fails if the destination already exists unless replaced.
    if let Err(rename_err) = fs::rename(&tmp_path, path) {
        if path.exists() {
            let _ = fs::remove_file(path);
            fs::rename(&tmp_path, path).map_err(|source| CoreError::Io {
                path: path.to_path_buf(),
                source,
            })?;
        } else {
            let _ = fs::remove_file(&tmp_path);
            return Err(CoreError::Io {
                path: path.to_path_buf(),
                source: rename_err,
            });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::i18n::Locale;
    use crate::model::{SessionKind, SessionProfile};
    use crate::theme::ThemeId;
    use crate::vfs_uri::VfsUri;

    fn temp_store(label: &str) -> (ConfigStore, PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "lovelycompare-core-test-{}-{}",
            label,
            Uuid::new_v4()
        ));
        (ConfigStore::with_root(dir.clone()), dir)
    }

    #[test]
    fn config_json_and_toml_roundtrip() {
        let (store, dir) = temp_store("config");

        // Fresh directory returns defaults cleanly.
        let default_cfg = store.load_config().unwrap();
        assert_eq!(default_cfg.theme, ThemeId::PrecisionDark);
        assert_eq!(default_cfg.locale, Locale::ZhCn);

        // Save TOML and read via fallback when JSON absent.
        let mut cfg = default_cfg;
        cfg.theme = ThemeId::WarmPaper;
        cfg.locale = Locale::EnUs;
        cfg.ai.model = "claude-sonnet-4".into();
        store.save_config_toml(&cfg).unwrap();
        let from_toml = store.load_config().unwrap();
        assert_eq!(from_toml.theme, ThemeId::WarmPaper);
        assert_eq!(from_toml.locale, Locale::EnUs);
        assert_eq!(from_toml.ai.model, "claude-sonnet-4");

        // Save JSON and overwrite cleanly.
        cfg.theme = ThemeId::WarmCharcoal;
        store.save_config(&cfg).unwrap();
        let from_json = store.load_config().unwrap();
        assert_eq!(from_json.theme, ThemeId::WarmCharcoal);

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn sessions_rules_and_recent_history_lifecycle() {
        let (store, dir) = temp_store("lifecycle");

        // Sessions CRUD
        let mut profile = SessionProfile::default();
        profile.kind = SessionKind::FolderCompare;
        profile.left = Some(VfsUri::from_local_path("E:/left"));
        profile.right = Some(VfsUri::from_local_path("E:/right"));
        let mut s = SavedSession::new("Workspace Sync", profile);
        let id = s.id;
        store.upsert_session(s.clone()).unwrap();
        s.name = "Workspace Sync Updated".into();
        let list = store.upsert_session(s).unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].name, "Workspace Sync Updated");
        assert!(store.delete_session(id).unwrap());
        assert!(store.load_sessions().unwrap().is_empty());

        // Rules defaults & persistence
        let rules = store.load_rules().unwrap();
        assert!(!rules.is_empty());
        store.save_rules(&rules).unwrap();
        assert_eq!(store.load_rules().unwrap().len(), rules.len());

        // Recent deduplication & max cap
        let e1 = RecentEntry::new(
            SessionKind::TextCompare,
            VfsUri::from_local_path("E:/a.rs"),
            Some(VfsUri::from_local_path("E:/b.rs")),
            None,
        );
        let e2 = RecentEntry::new(
            SessionKind::TextCompare,
            VfsUri::from_local_path("E:/c.rs"),
            Some(VfsUri::from_local_path("E:/d.rs")),
            None,
        );
        let e1_dup = RecentEntry::new(
            SessionKind::TextCompare,
            VfsUri::from_local_path("E:/a.rs"),
            Some(VfsUri::from_local_path("E:/b.rs")),
            None,
        );
        store.record_recent(e1, 2).unwrap();
        store.record_recent(e2, 2).unwrap();
        let history = store.record_recent(e1_dup, 2).unwrap();
        assert_eq!(history.len(), 2);
        assert_eq!(history[0].left, VfsUri::from_local_path("E:/a.rs"));

        let _ = fs::remove_dir_all(dir);
    }
}
