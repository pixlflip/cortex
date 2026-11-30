//! Write orchestration behind the MCP write tools (port of
//! cortex.note_writes). Every method checks write scope, performs one vault
//! mutation, commits it with actor and reason, and refreshes the index.

use std::collections::HashSet;
use std::path::Path;
use std::process::Command;

use base64::engine::{general_purpose::GeneralPurpose, general_purpose::GeneralPurposeConfig, DecodePaddingMode};
use base64::Engine;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::config::Principal;
use crate::memory_lifecycle::{memory_patch, parse_memory_bytes, update_metadata_bytes, validate_memory_state, vault_write_lock, MANAGED};
use crate::server::{CortexServer, ToolResult};
use crate::vault::{path_suffix, py_repr, VaultStore, FRONTMATTER_RE, NOTE_SUFFIXES};
use crate::vaults::VaultBundle;
use crate::yaml::{self, Yaml};

pub const MAX_FILE_WRITE_BYTES: usize = 8 * 1024 * 1024;

const B64: GeneralPurpose = GeneralPurpose::new(
    &base64::alphabet::STANDARD,
    GeneralPurposeConfig::new().with_decode_allow_trailing_bits(true).with_decode_padding_mode(DecodePaddingMode::RequireCanonical),
);

fn sha_hex(b: &[u8]) -> String {
    hex::encode(Sha256::digest(b))
}

fn e<T: std::fmt::Display>(x: T) -> String {
    x.to_string()
}

/// Reject content whose leading `---` block fails to parse as a mapping.
pub fn validate_frontmatter_block(content: &str, path: &str) -> ToolResult<()> {
    let Some(m) = FRONTMATTER_RE.captures(content) else { return Ok(()) };
    let raw = m.get(1).map(|g| g.as_str()).unwrap_or("");
    match yaml::safe_load(raw) {
        Err(err) => Err(format!("malformed frontmatter in {path}: {}", err.message)),
        Ok(Yaml::Null) | Ok(Yaml::Map(_)) => Ok(()),
        Ok(_) => Err(format!("malformed frontmatter in {path}: must be a mapping")),
    }
}

type Fm = Vec<(Yaml, Yaml)>;

fn get<'a>(fm: &'a Fm, key: &str) -> Option<&'a Yaml> {
    fm.iter().find(|(k, _)| k.as_str() == Some(key)).map(|(_, v)| v)
}

fn parse(raw: &[u8]) -> ToolResult<(Fm, Vec<u8>)> {
    parse_memory_bytes(raw).map_err(e)
}

fn str_list(v: Option<&Yaml>) -> Option<Vec<String>> {
    match v {
        None => Some(vec![]),
        Some(Yaml::Seq(items)) => items.iter().map(|i| i.as_str().map(String::from)).collect(),
        Some(_) => None,
    }
}

fn file_metadata(store: &VaultStore, path: &str, include_sha256: bool) -> ToolResult<Map<String, Value>> {
    let fail = || format!("file not found or not in scope: {path}");
    let resolved = store.resolve(path).map_err(|_| fail())?;
    if !resolved.is_file() {
        return Err(fail());
    }
    let size = std::fs::metadata(&resolved).map_err(|_| fail())?.len();
    let digest = if include_sha256 {
        let mut f = std::fs::File::open(&resolved).map_err(|_| fail())?;
        let mut h = Sha256::new();
        std::io::copy(&mut f, &mut h).map_err(|_| fail())?;
        json!(hex::encode(h.finalize()))
    } else {
        Value::Null
    };
    let mut m = Map::new();
    m.insert("path".into(), json!(path));
    m.insert("size".into(), json!(size));
    m.insert("media_type".into(), json!(crate::mimetypes::media_type(path)));
    m.insert("sha256".into(), digest);
    Ok(m)
}

pub fn file_metadata_pub(store: &VaultStore, path: &str, include_sha256: bool) -> ToolResult<Map<String, Value>> {
    file_metadata(store, path, include_sha256)
}

fn merge(base: Value, extra: Value) -> Value {
    let (Value::Object(mut a), Value::Object(b)) = (base, extra) else { unreachable!() };
    for (k, v) in b {
        a.insert(k, v);
    }
    Value::Object(a)
}

fn git_in(root: &Path, args: &[&str]) -> ToolResult<Vec<u8>> {
    let out = Command::new("git").args(args).current_dir(root).output().map_err(e)?;
    if !out.status.success() {
        return Err(format!(
            "Command '{}' returned non-zero exit status {}.",
            py_repr_list(&[&["git"], args].concat()),
            out.status.code().unwrap_or(-1)
        ));
    }
    Ok(out.stdout)
}

fn py_repr_list(items: &[&str]) -> String {
    format!("[{}]", items.iter().map(|s| py_repr(s)).collect::<Vec<_>>().join(", "))
}

impl CortexServer {
    fn note_bytes(store: &VaultStore, path: &str) -> ToolResult<Vec<u8>> {
        store
            .resolve(path)
            .ok()
            .and_then(|p| std::fs::read(p).ok())
            .ok_or_else(|| format!("not found or not in scope: {path}"))
    }

    /// Write, commit and roll back recoverable failures; index outcome is explicit.
    fn save_note_updates(
        &self,
        principal: &Principal,
        updates: &[(String, Vec<u8>)],
        originals: &[(String, Option<Vec<u8>>)],
        reason: &str,
        bundle: &VaultBundle,
    ) -> ToolResult<Value> {
        let (store, git, index) = (&bundle.store, &bundle.git, &bundle.index);
        if !git.config.enabled || !git.is_repo() {
            return Err("an initialized Git audit repository is required".into());
        }
        let staged = git_in(&store.root, &["diff", "--cached", "--name-only"])?;
        if !String::from_utf8_lossy(&staged).trim().is_empty() {
            return Err("vault has staged changes; finish or unstage them before writing".into());
        }
        let head = git.head();
        let paths: Vec<String> = updates.iter().map(|(p, _)| p.clone()).collect();
        let attempt = (|| -> ToolResult<Option<String>> {
            for (path, content) in updates {
                store.write_bytes(path, content).map_err(e)?;
            }
            git.commit(&CortexServer::actor(principal, bundle), reason, Some(&paths)).map_err(e)
        })();
        let commit = match attempt {
            Ok(c) => c,
            Err(err) => {
                if git.head() != head {
                    return Err("audit HEAD changed; inspect operation before retrying".into());
                }
                for (path, raw) in originals {
                    match raw {
                        None => {
                            if let Ok(t) = store.resolve(path) {
                                if t.exists() {
                                    let _ = std::fs::remove_file(t);
                                }
                            }
                        }
                        Some(raw) => {
                            store.write_bytes(path, raw).map_err(e)?;
                        }
                    }
                }
                let mut args: Vec<&str> = if head.is_some() {
                    vec!["--literal-pathspecs", "reset", "-q", "HEAD", "--"]
                } else {
                    vec!["--literal-pathspecs", "rm", "--cached", "--ignore-unmatch", "--"]
                };
                args.extend(paths.iter().map(|s| s.as_str()));
                git_in(&store.root, &args)?;
                return Err(err);
            }
        };
        let indexed = match index.sync() {
            Ok(()) => true,
            Err(_) => {
                tracing::warn!("memory index refresh pending after audited write");
                false
            }
        };
        Ok(json!({
            "vault": bundle.vault_id, "commit": commit, "saved": true, "audited": true,
            "index_status": if indexed { "ready" } else { "pending" },
        }))
    }

    fn check_hash(raw: &[u8], expected: &str) -> ToolResult<()> {
        let ok = expected.len() == 64 && expected.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        if !ok {
            return Err("expected SHA-256 must be 64 lowercase hexadecimal characters".into());
        }
        if sha_hex(raw) != expected {
            return Err("expected_sha256 mismatch; note was not changed".into());
        }
        Ok(())
    }

    /// Validate every write route and reserve relationship fields for lifecycle tools.
    fn ordinary_metadata(raw: &[u8], original: Option<&[u8]>, principal: &Principal, reason: &str, state: Option<&Yaml>) -> ToolResult<Vec<u8>> {
        let (fm, body) = parse(raw)?;
        let (old, old_body) = match original {
            Some(o) => parse(o)?,
            None => (vec![], vec![]),
        };
        if let Some(s) = get(&fm, "memory_state") {
            validate_memory_state(s).map_err(e)?;
        }
        for key in MANAGED.iter().filter(|k| **k != "memory_state") {
            if let Some(v) = get(&fm, key) {
                if Some(v) != get(&old, key) {
                    return Err("managed lifecycle metadata requires a lifecycle operation".into());
                }
            }
        }
        if let Some(s) = state {
            validate_memory_state(s).map_err(e)?;
            if let Some(cur) = get(&fm, "memory_state") {
                if cur != s && original.is_none() {
                    return Err("memory_state argument conflicts with YAML".into());
                }
            }
        }
        let unreviewed = Yaml::Str("unreviewed".into());
        let mut requested: Yaml = match state {
            Some(s) => s.clone(),
            None => get(&fm, "memory_state").or_else(|| get(&old, "memory_state")).cloned().unwrap_or(unreviewed.clone()),
        };
        validate_memory_state(&requested).map_err(e)?;
        let previous = get(&old, "memory_state").cloned().unwrap_or(unreviewed.clone());
        if original.is_some() && previous == Yaml::Str("current".into()) && state.is_none() && body != old_body {
            requested = unreviewed;
        }
        if requested == Yaml::Str("superseded".into()) && previous != Yaml::Str("superseded".into()) {
            return Err("superseded may only be set by supersede_note".into());
        }
        if get(&old, "memory_superseded_by").map(|v| v.truthy()).unwrap_or(false) && requested != previous {
            return Err("superseded records cannot be reactivated without resolving their replacement".into());
        }
        let mut patch: Vec<(String, Yaml)> = old
            .iter()
            .filter_map(|(k, v)| k.as_str().filter(|k| MANAGED.contains(k)).map(|k| (k.to_string(), v.clone())))
            .collect();
        if original.is_none() || requested != previous || state.is_some() {
            let st = requested.as_str().unwrap_or("unreviewed");
            for (k, v) in memory_patch(st, &principal.name, reason).map_err(e)? {
                match patch.iter_mut().find(|(pk, _)| *pk == k) {
                    Some(slot) => slot.1 = v,
                    None => patch.push((k, v)),
                }
            }
        }
        if patch.is_empty() {
            Ok(raw.to_vec())
        } else {
            update_metadata_bytes(raw, &patch).map_err(e)
        }
    }

    fn lock(bundle: &VaultBundle) -> ToolResult<crate::memory_lifecycle::VaultWriteGuard> {
        vault_write_lock(&bundle.store.root).map_err(e)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn do_write_note(
        &self,
        principal: &Principal,
        path: &str,
        content: &str,
        reason: &str,
        overwrite: bool,
        validate_frontmatter: bool,
        memory_state: Option<&str>,
        bundle: &VaultBundle,
    ) -> ToolResult<Value> {
        let _g = Self::lock(bundle)?;
        let path = Self::require_writable(principal, path)?;
        let store = &bundle.store;
        if validate_frontmatter {
            validate_frontmatter_block(content, &path)?;
        }
        let exists = store.exists(&path);
        if exists && !overwrite {
            return Err(format!("note already exists (pass overwrite=True to replace): {path}"));
        }
        if exists {
            Self::require_visible(principal, &path)?;
        }
        let original = if exists { Some(Self::note_bytes(store, &path)?) } else { None };
        let state = memory_state.map(|s| Yaml::Str(s.into()));
        let updated = Self::ordinary_metadata(content.as_bytes(), original.as_deref(), principal, reason, state.as_ref())?;
        let receipt = self.save_note_updates(principal, &[(path.clone(), updated.clone())], &[(path.clone(), original)], reason, bundle)?;
        Ok(merge(receipt, json!({"path": path, "created": !exists, "sha256": sha_hex(&updated)})))
    }

    pub fn do_patch_note(&self, principal: &Principal, path: &str, old_string: &str, new_string: &str, reason: &str, bundle: &VaultBundle) -> ToolResult<Value> {
        let _g = Self::lock(bundle)?;
        let path = Self::require_writable(principal, path)?;
        Self::require_visible(principal, &path)?;
        let original = Self::note_bytes(&bundle.store, &path)?;
        let text = std::str::from_utf8(&original).map_err(|err| {
            format!("'utf-8' codec can't decode byte 0x{:02x} in position {}: invalid start byte", original[err.valid_up_to()], err.valid_up_to())
        })?;
        let count = text.matches(old_string).count();
        if count == 0 {
            return Err(format!("not found in {path}: {}", py_repr(old_string)));
        }
        if count != 1 {
            return Err(format!("ambiguous: {count} matches in {path}"));
        }
        let raw = text.replacen(old_string, new_string, 1).into_bytes();
        let (old_fm, _) = parse(&original)?;
        let (new_fm, _) = parse(&raw)?;
        if MANAGED.iter().any(|k| get(&old_fm, k) != get(&new_fm, k)) {
            return Err("lifecycle metadata changes require set_memory_state or supersede_note".into());
        }
        let updated = Self::ordinary_metadata(&raw, Some(&original), principal, reason, None)?;
        let r = self.save_note_updates(principal, &[(path.clone(), updated)], &[(path.clone(), Some(original))], reason, bundle)?;
        Ok(merge(r, json!({"path": path})))
    }

    pub fn do_append_note(&self, principal: &Principal, path: &str, text: &str, reason: &str, separator: &str, bundle: &VaultBundle) -> ToolResult<Value> {
        let _g = Self::lock(bundle)?;
        let path = Self::require_writable(principal, path)?;
        Self::require_visible(principal, &path)?;
        let original = Self::note_bytes(&bundle.store, &path)?;
        let mut raw = original.clone();
        raw.extend_from_slice(separator.as_bytes());
        raw.extend_from_slice(text.as_bytes());
        let updated = Self::ordinary_metadata(&raw, Some(&original), principal, reason, None)?;
        let r = self.save_note_updates(principal, &[(path.clone(), updated)], &[(path.clone(), Some(original))], reason, bundle)?;
        Ok(merge(r, json!({"path": path})))
    }

    pub fn do_update_frontmatter(&self, principal: &Principal, path: &str, patch: &Value, reason: &str, bundle: &VaultBundle) -> ToolResult<Value> {
        let _g = Self::lock(bundle)?;
        let path = Self::require_writable(principal, path)?;
        Self::require_visible(principal, &path)?;
        let Value::Object(patch) = patch else { return Err("patch must be a mapping".into()) };
        let original = Self::note_bytes(&bundle.store, &path)?;
        if patch.keys().any(|k| k != "memory_state" && MANAGED.contains(&k.as_str())) {
            return Err("managed lifecycle metadata requires a lifecycle operation".into());
        }
        let ypatch: Vec<(String, Yaml)> = patch.iter().map(|(k, v)| (k.clone(), Yaml::from_json(v))).collect();
        let raw = update_metadata_bytes(&original, &ypatch).map_err(e)?;
        let state = patch.get("memory_state").filter(|v| !v.is_null()).map(Yaml::from_json);
        let updated = Self::ordinary_metadata(&raw, Some(&original), principal, reason, state.as_ref())?;
        let r = self.save_note_updates(principal, &[(path.clone(), updated.clone())], &[(path.clone(), Some(original))], reason, bundle)?;
        let fm = parse(&updated)?.0;
        Ok(merge(r, json!({"path": path, "frontmatter": Yaml::Map(fm).to_json()})))
    }

    pub fn do_set_memory_state(&self, principal: &Principal, path: &str, state: &str, reason: &str, expected_sha256: &str, bundle: &VaultBundle) -> ToolResult<Value> {
        let _g = Self::lock(bundle)?;
        let path = Self::require_writable(principal, path)?;
        Self::require_visible(principal, &path)?;
        let patch = memory_patch(state, &principal.name, reason).map_err(e)?;
        if state == "superseded" {
            return Err("superseded may only be set by supersede_note".into());
        }
        let original = Self::note_bytes(&bundle.store, &path)?;
        Self::check_hash(&original, expected_sha256)?;
        let (fm, _) = parse(&original)?;
        if get(&fm, "memory_superseded_by").map(|v| v.truthy()).unwrap_or(false) {
            return Err("superseded record has a replacement; cannot reactivate independently".into());
        }
        let updated = update_metadata_bytes(&original, &patch).map_err(e)?;
        let r = self.save_note_updates(principal, &[(path.clone(), updated.clone())], &[(path.clone(), Some(original))], reason, bundle)?;
        Ok(merge(r, json!({"path": path, "state": state, "sha256": sha_hex(&updated)})))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn do_supersede_note(
        &self,
        principal: &Principal,
        old_path: &str,
        replacement_path: &str,
        reason: &str,
        old_sha256: &str,
        replacement_sha256: &str,
        bundle: &VaultBundle,
    ) -> ToolResult<Value> {
        let _g = Self::lock(bundle)?;
        let old_path = Self::require_writable(principal, old_path)?;
        let replacement_path = Self::require_writable(principal, replacement_path)?;
        Self::require_visible(principal, &old_path)?;
        Self::require_visible(principal, &replacement_path)?;
        if old_path == replacement_path {
            return Err("a note cannot supersede itself".into());
        }
        let store = &bundle.store;
        let old_raw = Self::note_bytes(store, &old_path)?;
        let replacement_raw = Self::note_bytes(store, &replacement_path)?;
        Self::check_hash(&old_raw, old_sha256)?;
        Self::check_hash(&replacement_raw, replacement_sha256)?;
        let (old_fm, _) = parse(&old_raw)?;
        let (rep_fm, _) = parse(&replacement_raw)?;
        if get(&old_fm, "memory_superseded_by").map(|v| v.truthy()).unwrap_or(false) {
            return Err("old note already has a replacement".into());
        }
        if get(&rep_fm, "memory_superseded_by").map(|v| v.truthy()).unwrap_or(false)
            || get(&rep_fm, "memory_state") == Some(&Yaml::Str("superseded".into()))
        {
            return Err("replacement is itself superseded; possible cycle".into());
        }
        let mut pending: Vec<(String, bool)> = vec![(old_path.clone(), false)];
        let mut visiting: HashSet<String> = HashSet::new();
        let mut complete: HashSet<String> = HashSet::new();
        while let Some((current, exiting)) = pending.pop() {
            if exiting {
                visiting.remove(&current);
                complete.insert(current);
                continue;
            }
            if complete.contains(&current) {
                continue;
            }
            if visiting.contains(&current) {
                return Err("supersession cycle detected".into());
            }
            Self::require_visible(principal, &current)?;
            let (data, _) = parse(&Self::note_bytes(store, &current)?)?;
            let parents = str_list(get(&data, "memory_supersedes")).ok_or("invalid supersession metadata")?;
            visiting.insert(current.clone());
            pending.push((current, true));
            for parent in parents.iter().rev() {
                let parent = Self::require_visible(principal, parent)?;
                if parent == replacement_path || visiting.contains(&parent) {
                    return Err("supersession cycle detected".into());
                }
                pending.push((parent, false));
            }
            if complete.len() + visiting.len() + pending.len() > 1000 {
                return Err("supersession graph exceeds bounded validation".into());
            }
        }
        let links = str_list(get(&rep_fm, "memory_supersedes")).ok_or("invalid replacement backlinks")?;
        if links.contains(&old_path) {
            return Err("replacement already links to old note".into());
        }
        let mut old_patch = memory_patch("superseded", &principal.name, reason).map_err(e)?;
        old_patch.push(("memory_superseded_by".into(), Yaml::Str(replacement_path.clone())));
        let mut rep_patch = memory_patch("current", &principal.name, reason).map_err(e)?;
        let mut new_links: Vec<Yaml> = links.into_iter().map(Yaml::Str).collect();
        new_links.push(Yaml::Str(old_path.clone()));
        rep_patch.push(("memory_supersedes".into(), Yaml::Seq(new_links)));
        let updates = vec![
            (old_path.clone(), update_metadata_bytes(&old_raw, &old_patch).map_err(e)?),
            (replacement_path.clone(), update_metadata_bytes(&replacement_raw, &rep_patch).map_err(e)?),
        ];
        let r = self.save_note_updates(
            principal,
            &updates,
            &[(old_path.clone(), Some(old_raw)), (replacement_path.clone(), Some(replacement_raw))],
            reason,
            bundle,
        )?;
        let mut shas = Map::new();
        for (p, raw) in &updates {
            shas.insert(p.clone(), json!(sha_hex(raw)));
        }
        Ok(merge(r, json!({"old_path": old_path, "replacement_path": replacement_path, "sha256": shas})))
    }

    pub fn do_delete_note(&self, principal: &Principal, path: &str, reason: &str, bundle: &VaultBundle) -> ToolResult<Value> {
        let _g = Self::lock(bundle)?;
        let path = Self::require_writable(principal, path)?;
        bundle.store.delete_note(&path).map_err(|_| format!("not found or not in scope: {path}"))?;
        let sha = self.commit_and_reindex(principal, reason, &[path.clone()], bundle)?;
        Ok(json!({"vault": bundle.vault_id, "path": path, "deleted": true, "commit": sha}))
    }

    pub fn do_move_note(&self, principal: &Principal, src: &str, dest: &str, reason: &str, overwrite: bool, bundle: &VaultBundle) -> ToolResult<Value> {
        let _g = Self::lock(bundle)?;
        let src = Self::require_writable(principal, src)?;
        let dest = Self::require_writable(principal, dest)?;
        Self::require_visible(principal, &src)?;
        if let Err(err) = bundle.store.move_note(&src, &dest, overwrite) {
            let msg = err.to_string();
            if msg.contains("not found") || msg.contains("not a file") {
                return Err(format!("not found or not in scope: {src}"));
            }
            return Err(msg);
        }
        let sha = self.commit_and_reindex(principal, reason, &[src.clone(), dest.clone()], bundle)?;
        Ok(json!({"vault": bundle.vault_id, "src": src, "dest": dest, "moved": true, "commit": sha}))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn do_put_file(
        &self,
        principal: &Principal,
        path: &str,
        content_base64: &str,
        reason: &str,
        overwrite: bool,
        expected_sha256: Option<&str>,
        bundle: &VaultBundle,
    ) -> ToolResult<Value> {
        let _g = Self::lock(bundle)?;
        let path = Self::require_writable_file(principal, path)?;
        if NOTE_SUFFIXES.contains(&path_suffix(&path).to_lowercase().as_str()) {
            return Err("Markdown files must be written with write_note".into());
        }
        let limit = format!("file exceeds the {MAX_FILE_WRITE_BYTES}-byte put_file limit");
        if content_base64.chars().count() > (MAX_FILE_WRITE_BYTES + 2) / 3 * 4 {
            return Err(limit);
        }
        let content = B64.decode(content_base64).map_err(|_| "content_base64 must be valid RFC 4648 base64".to_string())?;
        if content.len() > MAX_FILE_WRITE_BYTES {
            return Err(limit);
        }
        let digest = sha_hex(&content);
        if let Some(exp) = expected_sha256 {
            if digest != crate::pyfmt::py_strip(exp).to_lowercase() {
                return Err("sha256 mismatch; file was not written".into());
            }
        }
        let target = bundle.store.resolve(&path).map_err(|_| format!("file not found or not in scope: {path}"))?;
        if target.exists() && !target.is_file() {
            return Err(format!("destination is not a file: {path}"));
        }
        let existed = target.is_file();
        if existed && !overwrite {
            return Err(format!("file already exists (pass overwrite=True to replace): {path}"));
        }
        bundle.store.write_bytes(&path, &content).map_err(|_| format!("file could not be written: {path}"))?;
        let sha = self.commit_and_reindex(principal, reason, &[path.clone()], bundle)?;
        Ok(json!({
            "vault": bundle.vault_id, "path": path, "created": !existed, "size": content.len(),
            "media_type": crate::mimetypes::media_type(&path), "sha256": digest, "commit": sha,
        }))
    }
}
