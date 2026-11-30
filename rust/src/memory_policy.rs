//! Always-on memory tool authorization and value-free audit (port of
//! cortex.memory_policy).

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Instant;

use once_cell::sync::Lazy;
use serde_json::{json, Map, Value};

use crate::config::{CortexConfig, Principal};
use crate::db::{AuditRecord, Row, RowExt};
use crate::pwhash::sha256_hex;
use crate::pyfmt::{dumps_with, DumpOpts};
use crate::users::IdentityService;

fn ids(names: &[&str]) -> BTreeSet<String> {
    names.iter().map(|n| format!("cortex.{n}")).collect()
}

pub static READ_TOOLS: Lazy<BTreeSet<String>> = Lazy::new(|| {
    ids(&[
        "discover_scopes", "status", "list_notes", "list_files", "get_file", "search", "read_note",
        "read_frontmatter", "read_section", "context_pack", "semantic_search",
    ])
});
pub static WRITE_TOOLS: Lazy<BTreeSet<String>> = Lazy::new(|| {
    ids(&[
        "put_file", "write_note", "patch_note", "append_note", "update_frontmatter", "set_memory_state",
        "supersede_note", "delete_note", "move_note",
    ])
});
pub static MESSAGING_TOOLS: Lazy<BTreeSet<String>> = Lazy::new(|| {
    ids(&["whoami", "set_description", "list_agents", "send_message", "read_inbox", "ack", "wait_for_messages", "read_thread"])
});

fn registered(config: &CortexConfig) -> BTreeSet<String> {
    let mut t = READ_TOOLS.clone();
    if config.writes.enabled {
        t.extend(WRITE_TOOLS.iter().cloned());
    }
    if config.messaging.enabled {
        t.extend(MESSAGING_TOOLS.iter().cloned());
    }
    t
}

/// The registered memory inventory, also used by permission previews.
pub fn memory_tool_ids(config: &CortexConfig) -> Vec<String> {
    registered(config).into_iter().collect()
}

pub fn tool_id(name: &str) -> String {
    if name.contains('.') {
        name.to_string()
    } else {
        format!("cortex.{name}")
    }
}

#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct PolicyError(pub String);

impl From<crate::db::DbError> for PolicyError {
    fn from(e: crate::db::DbError) -> Self {
        PolicyError(e.to_string())
    }
}
impl From<crate::users::IdentityError> for PolicyError {
    fn from(e: crate::users::IdentityError) -> Self {
        PolicyError(e.to_string())
    }
}

/// Memory-only deny-wins rules shared by listing, calls and API preview.
pub struct PermissionResolver {
    pub config: Arc<CortexConfig>,
    pub identity: Option<Arc<IdentityService>>,
}

impl PermissionResolver {
    pub fn new(config: Arc<CortexConfig>, identity: Option<Arc<IdentityService>>) -> Self {
        PermissionResolver { config, identity }
    }

    pub fn allowed(&self, principal: &Principal, tool_id: &str) -> Result<bool, PolicyError> {
        let known = READ_TOOLS.contains(tool_id) || WRITE_TOOLS.contains(tool_id) || MESSAGING_TOOLS.contains(tool_id);
        if !known {
            return Ok(false);
        }
        if MESSAGING_TOOLS.contains(tool_id) && !self.config.messaging.enabled {
            return Ok(false);
        }
        let Some(identity) = &self.identity else { return Ok(true) };
        let Some(user) = identity.users.get_by_username(&principal.name)? else { return Ok(true) };
        if user.flag("disabled") {
            return Ok(false);
        }
        let uid = user.i64("id").unwrap_or(0);
        let groups: Vec<i64> = identity.groups.groups_for_user(uid)?.iter().filter_map(|g| g.i64("id")).collect();
        let rules = identity.tool_permissions.matching(uid, &groups, tool_id, principal.token_id)?;
        if rules.iter().any(|r| r.str("effect") == Some("deny")) {
            return Ok(false);
        }
        if user.flag("is_admin") || rules.iter().any(|r| r.str("effect") == Some("allow")) {
            return Ok(true);
        }
        Ok(if WRITE_TOOLS.contains(tool_id) {
            self.config.memory_policy.default_write_allow
        } else {
            self.config.memory_policy.default_read_allow
        })
    }

    pub fn explain(&self, user: &Row, tool_id: &str) -> Result<Value, PolicyError> {
        let Some(identity) = &self.identity else {
            return Err(PolicyError("permission preview requires the identity database".into()));
        };
        let principal = identity.principal_for_username(user.str("username").unwrap_or(""), None)?;
        let allowed = match principal {
            Some(p) => self.allowed(&p, tool_id)?,
            None => false,
        };
        let uid = user.i64("id").unwrap_or(0);
        let groups: Vec<i64> = identity.groups.groups_for_user(uid)?.iter().filter_map(|g| g.i64("id")).collect();
        let rules = identity.tool_permissions.matching(uid, &groups, tool_id, None)?;
        Ok(json!({"tool_id": tool_id, "allowed": allowed, "rules": rules}))
    }
}

const KNOWN_KEYS: &[&str] = &[
    "vault", "path", "query", "question", "reason", "content", "body", "content_base64", "offset", "length",
    "limit", "regex", "heading", "include_frontmatter", "include_historical", "include_sha256", "max_notes",
    "budget_chars", "patch", "frontmatter", "state", "new_path", "old_path", "superseded_by", "to", "thread_id",
    "ids", "timeout_s", "description", "include_read",
];

/// Digest and bounded shape only; never bodies, credentials or error text.
pub fn audit_argument_shape(arguments: &Map<String, Value>) -> (String, String, Option<String>) {
    let encoded = dumps_with(
        &Value::Object(arguments.clone()),
        DumpOpts { sort_keys: true, compact: true, ensure_ascii: true },
    );
    let digest = sha256_hex(&encoded);
    let mut keys: Vec<&str> = arguments.keys().map(|k| k.as_str()).filter(|k| KNOWN_KEYS.contains(k)).collect();
    keys.sort();
    let summary = dumps_with(
        &json!({"keys": keys, "bytes": encoded.chars().count(), "other_keys": arguments.len() - keys.len()}),
        DumpOpts { sort_keys: false, compact: true, ensure_ascii: true },
    );
    let vault = arguments.get("vault").and_then(|v| v.as_str()).map(|s| crate::pyfmt::py_prefix(s, 64).to_string());
    (digest, summary, vault)
}

/// A failed tool call: `kind` is the Python exception class name recorded in
/// the audit (`ValueError`, `ToolError`, ...), `message` is shown to the caller.
#[derive(Debug, Clone)]
pub struct ToolFailure {
    pub kind: String,
    pub message: String,
}

impl ToolFailure {
    pub fn new(kind: &str, message: impl Into<String>) -> Self {
        ToolFailure { kind: kind.into(), message: message.into() }
    }
    pub fn value(message: impl Into<String>) -> Self {
        Self::new("ValueError", message)
    }
    pub fn tool(message: impl Into<String>) -> Self {
        Self::new("ToolError", message)
    }
}

impl std::fmt::Display for ToolFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

pub struct ToolGovernor {
    pub identity: Option<Arc<IdentityService>>,
    pub permissions: PermissionResolver,
}

impl ToolGovernor {
    pub fn new(config: Arc<CortexConfig>, identity: Option<Arc<IdentityService>>) -> Self {
        if let Some(id) = &identity {
            let before = crate::db::now() - config.memory_policy.audit_retention_days * 86400;
            if let Err(e) = id.tool_audit.prune(before) {
                tracing::warn!("tool audit prune failed: {e}");
            }
        }
        ToolGovernor { permissions: PermissionResolver::new(config, identity.clone()), identity }
    }

    pub fn allowed(&self, principal: &Principal, name: &str) -> bool {
        self.permissions.allowed(principal, &tool_id(name)).unwrap_or(false)
    }

    pub fn filter_names(&self, principal: &Principal, names: &[String]) -> BTreeSet<String> {
        names.iter().filter(|n| self.allowed(principal, n)).cloned().collect()
    }

    /// Authorize, invoke and audit one tool call.
    pub fn call<T>(
        &self,
        principal: &Principal,
        name: &str,
        arguments: &Map<String, Value>,
        invoke: impl FnOnce() -> Result<T, ToolFailure>,
    ) -> Result<T, ToolFailure> {
        let id = tool_id(name);
        let user = self
            .identity
            .as_ref()
            .and_then(|i| i.users.get_by_username(&principal.name).ok().flatten());
        let (server, tool) = id.split_once('.').map(|(a, b)| (a.to_string(), b.to_string())).unwrap_or_default();
        let (digest, summary, vault) = audit_argument_shape(arguments);
        let started = Instant::now();
        let audit = |decision: &str, error_kind: Option<String>| {
            if let Some(identity) = &self.identity {
                let rec = AuditRecord {
                    subject: if user.is_some() { format!("user:{}", principal.name) } else { principal.name.clone() },
                    server: server.clone(),
                    tool: tool.clone(),
                    decision: decision.into(),
                    user_id: user.as_ref().and_then(|u| u.i64("id")),
                    api_token_id: principal.token_id,
                    vault: vault.clone(),
                    error_kind,
                    duration_ms: Some(started.elapsed().as_millis() as i64),
                    args_digest: Some(digest.clone()),
                    args_summary: Some(summary.clone()),
                };
                if let Err(e) = identity.tool_audit.record(rec) {
                    tracing::warn!("tool audit write failed: {e}");
                }
            }
        };
        if !self.allowed(principal, name) {
            audit("denied", Some("permission_denied".into()));
            return Err(ToolFailure::tool("tool not available for this identity"));
        }
        match invoke() {
            Ok(v) => {
                audit("allowed", None);
                Ok(v)
            }
            Err(e) => {
                audit("error", Some(crate::pyfmt::py_prefix(&e.kind, 80).to_string()));
                Err(e)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audit_shape() {
        let args = json!({"path": "a.md", "secret": "x", "vault": "main"});
        let (d, s, v) = audit_argument_shape(args.as_object().unwrap());
        assert_eq!(d.len(), 64);
        assert_eq!(s, r#"{"keys":["path","vault"],"bytes":43,"other_keys":1}"#);
        assert_eq!(v.as_deref(), Some("main"));
    }
}
