//! Account-owned vault storage, git audit and search indexes (port of
//! cortex.vaults). Every live vault is a named account directory.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use once_cell::sync::Lazy;
use regex::Regex;

use crate::config::{resolve_path, CortexConfig, GitConfig, SyncConfig};
use crate::gitlog::{GitAudit, GitError};
use crate::search_index::SearchIndex;
use crate::vault::{py_repr, VaultError, VaultStore};

pub const MAIN_VAULT_ID: &str = "main";
pub static VAULT_ID_RE: Lazy<Regex> = Lazy::new(|| Regex::new(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$").unwrap());

#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct VaultManagerError(pub String);

impl From<VaultError> for VaultManagerError {
    fn from(e: VaultError) -> Self {
        VaultManagerError(e.0)
    }
}
impl From<GitError> for VaultManagerError {
    fn from(e: GitError) -> Self {
        VaultManagerError(e.0)
    }
}
impl From<std::io::Error> for VaultManagerError {
    fn from(e: std::io::Error) -> Self {
        VaultManagerError(e.to_string())
    }
}
impl From<rusqlite::Error> for VaultManagerError {
    fn from(e: rusqlite::Error) -> Self {
        VaultManagerError(e.to_string())
    }
}

fn vme(m: impl Into<String>) -> VaultManagerError {
    VaultManagerError(m.into())
}

/// Validate a username as a filesystem- and scope-safe vault id.
pub fn sanitize_vault_id(username: &str) -> Result<String, VaultManagerError> {
    let candidate = crate::pyfmt::py_strip(username);
    if candidate == MAIN_VAULT_ID {
        return Err(vme(format!("{} is a retired global vault id; select an account", py_repr(MAIN_VAULT_ID))));
    }
    // Python's `$` also matches before a trailing newline; strip() already
    // removed any, so a plain anchor is equivalent here.
    if !VAULT_ID_RE.is_match(candidate) {
        return Err(vme(format!(
            "invalid vault id {}: use 1-64 characters [A-Za-z0-9._-] starting with a letter or digit (no separators, no '..')",
            py_repr(username)
        )));
    }
    Ok(candidate.to_string())
}

pub fn user_actor(username: &str, via: &str) -> String {
    format!("user:{} via {}", username, via)
}

pub struct VaultBundle {
    pub vault_id: String,
    pub root: PathBuf,
    pub store: VaultStore,
    pub git: GitAudit,
    pub index: SearchIndex,
}

#[derive(Debug, Clone)]
pub struct ProvisionResult {
    pub vault_id: String,
    pub root: PathBuf,
    pub created_dir: bool,
    pub initialized_git: bool,
    pub seeded: bool,
    pub commit: Option<String>,
}

#[derive(Debug, Clone)]
pub struct RepairResult {
    pub vault_id: String,
    pub root: PathBuf,
    pub initialized_git: bool,
    pub baseline_commit: Option<String>,
    pub indexed_notes: i64,
}

pub struct VaultManager {
    pub config: Arc<CortexConfig>,
    pub root: PathBuf,
    pub index_dir: PathBuf,
    bundles: Mutex<HashMap<String, Arc<VaultBundle>>>,
}

pub const WELCOME_NOTE: &str = "---\ntitle: Welcome\n---\n# Welcome to your Cortex vault\n\nThis is your personal, private vault. Notes you keep here are yours alone; every change is committed to this vault's own git history.\n";

impl VaultManager {
    pub fn new(config: Arc<CortexConfig>) -> Self {
        let root = config.vaults.root.clone();
        let index_dir = config.vaults.index_dir.clone();
        VaultManager { config, root, index_dir, bundles: Mutex::new(HashMap::new()) }
    }

    fn git_config(&self) -> GitConfig {
        self.config.vault.git.clone()
    }

    pub fn root_for(&self, vault_id: &str) -> Result<PathBuf, VaultManagerError> {
        let safe = sanitize_vault_id(vault_id)?;
        let candidate = self.root.join(&safe);
        if candidate.is_symlink() {
            return Err(vme("account vault cannot be a symlink"));
        }
        let root = resolve_path(&candidate);
        if !root.starts_with(resolve_path(&self.root)) {
            return Err(vme(format!("vault id {} escapes the vaults root", py_repr(vault_id))));
        }
        Ok(root)
    }

    pub fn index_path_for(&self, vault_id: &str) -> Result<PathBuf, VaultManagerError> {
        let safe = sanitize_vault_id(vault_id)?;
        Ok(self.index_dir.join(format!("{}.index.sqlite", safe)))
    }

    pub fn exists(&self, vault_id: &str) -> bool {
        self.root_for(vault_id).map(|r| r.is_dir()).unwrap_or(false)
    }

    pub fn user_vault_ids(&self) -> Vec<String> {
        let Ok(entries) = fs::read_dir(&self.root) else { return vec![] };
        let mut names: Vec<String> = entries
            .flatten()
            .filter_map(|e| {
                let name = e.file_name().to_string_lossy().into_owned();
                let p = e.path();
                if p.is_symlink() || !p.is_dir() || name.starts_with('.') || name == MAIN_VAULT_ID {
                    return None;
                }
                VAULT_ID_RE.is_match(&name).then_some(name)
            })
            .collect();
        names.sort();
        names
    }

    pub fn vault_ids(&self) -> Vec<String> {
        self.user_vault_ids()
    }

    /// The cached (store, git, index) bundle for a provisioned vault.
    pub fn get(&self, vault_id: &str) -> Result<Arc<VaultBundle>, VaultManagerError> {
        let key = sanitize_vault_id(vault_id)?;
        if let Some(b) = self.bundles.lock().unwrap().get(&key) {
            return Ok(b.clone());
        }
        let root = self.root_for(&key)?;
        if !root.is_dir() {
            return Err(vme(format!(
                "vault {} is not provisioned (no directory at {})",
                py_repr(&key),
                root.display()
            )));
        }
        let store = VaultStore::new(&root)?;
        let git = GitAudit::new(&root, self.git_config());
        let idx = &self.config.index;
        let index = SearchIndex::new(store.clone(), &self.index_path_for(&key)?, idx.chunk_chars, idx.overlap, idx.enabled);
        let bundle = Arc::new(VaultBundle { vault_id: key.clone(), root, store, git, index });
        let mut map = self.bundles.lock().unwrap();
        Ok(map.entry(key).or_insert(bundle).clone())
    }

    pub fn sync_config_for(&self, vault_id: &str) -> Result<SyncConfig, VaultManagerError> {
        let safe = sanitize_vault_id(vault_id)?;
        Ok(self.config.vaults.sync_overrides.get(&safe).cloned().unwrap_or_else(|| self.config.vaults.sync.clone()))
    }

    /// Provision a user's vault: mkdir, git init + baseline commit, optional
    /// seed. Idempotent.
    pub fn provision(&self, username: &str, seed: bool) -> Result<ProvisionResult, VaultManagerError> {
        let vault_id = sanitize_vault_id(username)?;
        let root = self.root_for(&vault_id)?;
        let created_dir = !root.exists();
        fs::create_dir_all(&root)?;
        let store = VaultStore::new(&root)?;
        let mut seeded = false;
        if seed && store.list_notes().is_empty() {
            self.seed(&root)?;
            seeded = true;
        }
        let git = GitAudit::new(&root, self.git_config());
        let mut initialized_git = false;
        let mut commit = None;
        if self.git_config().enabled {
            initialized_git = git.ensure_repo()?;
            commit = git.commit("cortex-bootstrap", &format!("provision vault for {}", vault_id), None)?;
        }
        self.invalidate(&vault_id);
        Ok(ProvisionResult { vault_id, root, created_dir, initialized_git, seeded, commit })
    }

    pub fn repair(&self, vault_id: &str) -> Result<RepairResult, VaultManagerError> {
        let b = self.get(vault_id)?;
        let mut initialized = false;
        let mut commit = None;
        if self.git_config().enabled {
            initialized = b.git.ensure_repo()?;
            if initialized {
                commit = b.git.commit("cortex-repair", &format!("restore audit baseline for {}", b.vault_id), None)?;
            }
        }
        b.index.rebuild()?;
        Ok(RepairResult {
            vault_id: b.vault_id.clone(),
            root: b.root.clone(),
            initialized_git: initialized,
            baseline_commit: commit,
            indexed_notes: b.index.stats()["note_count"].as_i64().unwrap_or(0),
        })
    }

    fn seed(&self, root: &Path) -> Result<(), VaultManagerError> {
        if let Some(t) = &self.config.vaults.template_dir {
            if t.is_dir() {
                copy_tree_skip_hidden(t, root)?;
                return Ok(());
            }
        }
        let welcome = root.join("Welcome.md");
        if !welcome.exists() {
            fs::write(&welcome, WELCOME_NOTE)?;
        }
        Ok(())
    }

    /// Move a vault aside (git history and all) and drop its index.
    pub fn archive(&self, username: &str, timestamp: Option<&str>) -> Result<PathBuf, VaultManagerError> {
        let vault_id = sanitize_vault_id(username)?;
        let root = self.root_for(&vault_id)?;
        if !root.is_dir() {
            return Err(vme(format!("vault {} is not provisioned", py_repr(&vault_id))));
        }
        self.teardown_index(&vault_id);
        self.invalidate(&vault_id);
        let stamp = timestamp
            .map(String::from)
            .unwrap_or_else(|| chrono::Utc::now().format("%Y%m%dT%H%M%SZ").to_string());
        let archive_root = &self.config.vaults.archive_dir;
        fs::create_dir_all(archive_root)?;
        let dest = archive_root.join(format!("{}-{}", vault_id, stamp));
        move_path(&root, &dest)?;
        Ok(dest)
    }

    pub fn delete(&self, username: &str, force: bool) -> Result<PathBuf, VaultManagerError> {
        let vault_id = sanitize_vault_id(username)?;
        let root = self.root_for(&vault_id)?;
        if !root.is_dir() {
            return Err(vme(format!("vault {} is not provisioned", py_repr(&vault_id))));
        }
        if !force {
            return Err(vme(format!(
                "refusing to permanently delete vault {}: archive it instead (moves it aside, preserving git history), or pass force=True to destroy it irreversibly",
                py_repr(&vault_id)
            )));
        }
        self.teardown_index(&vault_id);
        self.invalidate(&vault_id);
        fs::remove_dir_all(&root)?;
        Ok(root)
    }

    fn teardown_index(&self, vault_id: &str) {
        if let Some(b) = self.bundles.lock().unwrap().get(vault_id) {
            b.index.close();
        }
        if let Ok(p) = self.index_path_for(vault_id) {
            for suffix in ["", "-wal", "-shm", "-journal"] {
                let f = PathBuf::from(format!("{}{}", p.display(), suffix));
                if f.exists() {
                    let _ = fs::remove_file(f);
                }
            }
        }
    }

    pub fn invalidate(&self, vault_id: &str) {
        if let Some(b) = self.bundles.lock().unwrap().remove(vault_id) {
            b.index.close();
        }
    }

    pub fn close(&self) {
        let mut m = self.bundles.lock().unwrap();
        for b in m.values() {
            b.index.close();
        }
        m.clear();
    }
}

/// `shutil.copytree(src, dst, dirs_exist_ok=True, ignore=ignore_patterns(".git", ".*"))`.
pub fn copy_tree_skip_hidden(src: &Path, dst: &Path) -> std::io::Result<()> {
    fs::create_dir_all(dst)?;
    let mut entries: Vec<_> = fs::read_dir(src)?.flatten().collect();
    entries.sort_by_key(|e| e.file_name());
    for e in entries {
        let name = e.file_name();
        if name.to_string_lossy().starts_with('.') {
            continue;
        }
        let from = e.path();
        let to = dst.join(&name);
        if from.is_dir() {
            copy_tree_skip_hidden(&from, &to)?;
        } else {
            fs::copy(&from, &to)?;
        }
    }
    Ok(())
}

fn move_path(src: &Path, dst: &Path) -> std::io::Result<()> {
    match fs::rename(src, dst) {
        Ok(()) => Ok(()),
        Err(_) => {
            copy_all(src, dst)?;
            fs::remove_dir_all(src)
        }
    }
}

fn copy_all(src: &Path, dst: &Path) -> std::io::Result<()> {
    fs::create_dir_all(dst)?;
    for e in fs::read_dir(src)?.flatten() {
        let (from, to) = (e.path(), dst.join(e.file_name()));
        let ft = e.file_type()?;
        if ft.is_symlink() {
            std::os::unix::fs::symlink(fs::read_link(&from)?, &to)?;
        } else if ft.is_dir() {
            copy_all(&from, &to)?;
        } else {
            fs::copy(&from, &to)?;
        }
    }
    Ok(())
}
