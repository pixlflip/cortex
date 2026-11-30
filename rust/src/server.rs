//! The Cortex MCP server core (port of cortex.server.CortexServer): vault
//! selection, scope checks and the shared helpers behind every tool. The
//! JSON-RPC transports live in [`crate::mcp`]; tools in [`crate::mcp_tools`].

use std::sync::Arc;

use serde_json::{json, Map, Value};

use crate::access::{VaultAccessError, VaultAccessResolver};
use crate::admin::AdminStore;
use crate::auth::{AuthError, Authenticator};
use crate::config::{CortexConfig, Principal};
use crate::llm::{build_provider, LLMError, LLMProvider};
use crate::memory_policy::ToolGovernor;
use crate::messaging::AgentMessaging;
use crate::pyfmt::{py_len, py_prefix, py_rstrip, py_strip};
use crate::recall::{recall_hits, resolve_mode, RecallHit, SemanticRetrieval};
use crate::scopes::{filter_paths, path_allowed};
use crate::users::{IdentityService, ADMIN_SUBJECT_PREFIX, USER_SUBJECT_PREFIX};
use crate::vault::{canonical_asset_path, canonical_note_path};
use crate::vaults::{VaultBundle, VaultManager};

/// A tool-layer failure; the text is what the caller sees (after the
/// "Error executing tool" prefix the MCP layer adds).
pub type ToolResult<T> = Result<T, String>;

#[derive(Debug, thiserror::Error)]
pub enum ServerError {
    #[error("{0}")]
    Llm(#[from] LLMError),
    #[error("{0}")]
    Embedding(#[from] crate::embeddings::EmbeddingError),
    #[error("{0}")]
    Auth(#[from] AuthError),
}

pub struct CortexServer {
    pub config: Arc<CortexConfig>,
    /// Bound for stdio; None for HTTP, where each request resolves its own.
    pub principal: Option<Principal>,
    pub admin_store: Option<Arc<AdminStore>>,
    pub identity: Option<Arc<IdentityService>>,
    pub vault_manager: Arc<VaultManager>,
    pub vault_access: VaultAccessResolver,
    pub provider: Option<Box<dyn LLMProvider>>,
    pub semantic: Option<SemanticRetrieval>,
    pub messaging: Option<AgentMessaging>,
    pub governor: ToolGovernor,
}

impl CortexServer {
    pub fn new(
        config: Arc<CortexConfig>,
        principal: Option<Principal>,
        admin_store: Option<Arc<AdminStore>>,
        identity: Option<Arc<IdentityService>>,
    ) -> Result<Self, ServerError> {
        let admin_store = admin_store
            .or_else(|| config.admin.enabled.then(|| Arc::new(AdminStore::new(&config.admin.path))));
        let existing = identity.as_ref().and_then(|i| i.vault_manager.read().unwrap().clone());
        let vault_manager = existing.unwrap_or_else(|| Arc::new(VaultManager::new(config.clone())));
        if let Some(i) = &identity {
            *i.vault_manager.write().unwrap() = Some(vault_manager.clone());
        }
        let vault_access = VaultAccessResolver::new(config.clone(), vault_manager.clone(), identity.clone());
        let provider = build_provider(&config.llm)?;
        let semantic = SemanticRetrieval::from_config(&config.search)?;
        let messaging = match &identity {
            Some(i) if config.messaging.enabled => Some(AgentMessaging::new(i.db.clone(), config.messaging.clone())),
            _ => None,
        };
        let governor = ToolGovernor::new(config.clone(), identity.clone());
        Ok(CortexServer {
            config,
            principal,
            admin_store,
            identity,
            vault_manager,
            vault_access,
            provider,
            semantic,
            messaging,
            governor,
        })
    }

    /// A server for a local stdio connection (single local principal).
    pub fn for_stdio(config: Arc<CortexConfig>) -> Result<Self, ServerError> {
        let principal = Authenticator::new(config.clone(), None, None)?.for_stdio()?;
        Self::new(config, Some(principal), None, None)
    }

    /// Resolve a directly presented (non-OAuth) bearer's principal for this
    /// call, against exactly the store that authenticated it.
    pub fn principal_for_subject(&self, subject: &str, raw_token: Option<&str>) -> ToolResult<Principal> {
        let principal = if subject.starts_with(USER_SUBJECT_PREFIX) {
            let resolved = match &self.identity {
                Some(i) => i.resolve_api_token(raw_token).ok().flatten(),
                None => None,
            };
            resolved.and_then(|(candidate, resolved_subject)| {
                (resolved_subject == subject || format!("{USER_SUBJECT_PREFIX}{resolved_subject}") == subject)
                    .then_some(candidate)
            })
        } else if let Some(name) = subject.strip_prefix(ADMIN_SUBJECT_PREFIX) {
            self.admin_store.as_ref().and_then(|a| a.principal_by_name(name))
        } else {
            self.config.principal(subject).cloned()
        };
        principal.ok_or_else(|| "unknown principal".to_string())
    }

    pub fn select_vault(&self, principal: &Principal, vault: Option<&str>, write: bool) -> ToolResult<(Arc<VaultBundle>, Principal)> {
        self.vault_access
            .select(principal, vault, write)
            .map(|(b, p, _)| (b, p))
            .map_err(|_: VaultAccessError| "vault not found or not in scope".to_string())
    }

    // -- scope helpers -------------------------------------------------------

    pub fn require_visible(principal: &Principal, path: &str) -> ToolResult<String> {
        match canonical_note_path(path) {
            Some(n) if path_allowed(&n, &principal.scopes) => Ok(n),
            _ => Err(format!("note not found or not in scope: {path}")),
        }
    }

    fn write_scopes(principal: &Principal) -> &[crate::scopes::Scope] {
        principal.write_scopes.as_deref().unwrap_or(&principal.scopes)
    }

    pub fn require_writable(principal: &Principal, path: &str) -> ToolResult<String> {
        match canonical_note_path(path) {
            Some(n) if path_allowed(&n, Self::write_scopes(principal)) => Ok(n),
            _ => Err(format!("not found or not in scope: {path}")),
        }
    }

    pub fn require_visible_file(principal: &Principal, path: &str) -> ToolResult<String> {
        match canonical_asset_path(path) {
            Some(n) if path_allowed(&n, &principal.scopes) => Ok(n),
            _ => Err(format!("file not found or not in scope: {path}")),
        }
    }

    pub fn require_writable_file(principal: &Principal, path: &str) -> ToolResult<String> {
        match canonical_asset_path(path) {
            Some(n) if path_allowed(&n, Self::write_scopes(principal)) => Ok(n),
            _ => Err(format!("file not found or not in scope: {path}")),
        }
    }

    pub fn status_payload(&self, principal: &Principal, bundle: &VaultBundle, expose_activity: bool) -> Value {
        let visible = filter_paths(bundle.store.list_notes(), &principal.scopes);
        let stats = bundle.index.stats();
        let gate = |v: Value| if expose_activity { v } else { Value::Null };
        let mut payload = Map::new();
        payload.insert("principal".into(), json!(principal.name));
        payload.insert("visible_note_count".into(), json!(visible.len()));
        payload.insert("head_commit".into(), gate(json!(bundle.git.head())));
        payload.insert("last_commit_iso".into(), gate(json!(bundle.git.head_time())));
        payload.insert("last_indexed_iso".into(), gate(stats["last_indexed"].clone()));
        payload.insert("index_note_count".into(), gate(stats["note_count"].clone()));
        if let Some(sem) = &self.semantic {
            let model_id = sem.provider.identity();
            let emb = bundle.index.embedding_stats(Some(&model_id));
            payload.insert(
                "semantic".into(),
                json!({
                    "default_mode": self.config.search.default_mode,
                    "model": model_id,
                    "ready": bundle.index.semantic_ready(&model_id),
                    "remote_endpoint": self.config.search.semantic.allow_remote,
                    "dimensions": emb["dimensions"],
                    "pending_chunks": gate(emb["pending_chunks"].clone()),
                    "last_embedded_iso": gate(emb["last_embedded"].clone()),
                    "last_error": gate(emb["last_error"].clone()),
                }),
            );
        }
        payload.insert("vault".into(), json!(bundle.vault_id));
        Value::Object(payload)
    }

    pub fn actor(principal: &Principal, bundle: &VaultBundle) -> String {
        if bundle.vault_id == principal.name {
            format!("user:{} via mcp", principal.name)
        } else {
            format!("principal:{} via mcp", principal.name)
        }
    }

    /// Commit mutated paths under the per-vault actor convention, then
    /// refresh that vault's search index. None when nothing changed.
    pub fn commit_and_reindex(&self, principal: &Principal, reason: &str, paths: &[String], bundle: &VaultBundle) -> ToolResult<Option<String>> {
        let sha = bundle
            .git
            .commit(&Self::actor(principal, bundle), reason, Some(paths))
            .map_err(|e| e.to_string())?;
        bundle.index.ensure_fresh();
        Ok(sha)
    }

    /// Deterministically gather the top visible chunks for a query into a
    /// compact, budgeted context string (shared by context_pack and
    /// semantic_search; never calls a model).
    #[allow(clippy::too_many_arguments)]
    pub fn gather_context(
        &self,
        principal: &Principal,
        query: &str,
        max_notes: i64,
        budget_chars: i64,
        bundle: &VaultBundle,
        include_historical: bool,
        mode: Option<&str>,
    ) -> ToolResult<(Vec<String>, String)> {
        let mode = resolve_mode(mode, &self.config.search.default_mode).map_err(|e| e.to_string())?;
        let scoped = recall_hits(
            &bundle.store,
            &bundle.index,
            query,
            &principal.scopes,
            include_historical,
            false,
            &mode,
            self.semantic.as_ref(),
        )
        .map_err(|e| e.to_string())?;
        let mut best: std::collections::HashMap<String, RecallHit> = Default::default();
        let mut order: Vec<String> = vec![];
        for h in scoped {
            if !best.contains_key(&h.path) {
                order.push(h.path.clone());
                best.insert(h.path.clone(), h);
            }
            if order.len() as i64 >= max_notes.max(1) {
                break;
            }
        }
        let mut chunks = String::new();
        let mut used_paths = vec![];
        let mut used: i64 = 0;
        for rel in order {
            let hit = &best[&rel];
            let breadcrumb = if hit.headings.is_empty() { String::new() } else { format!(" \u{2014} {}", hit.headings) };
            let mut header = format!("\n## {rel}{breadcrumb} [memory_state={}]", hit.memory_state);
            if !hit.warnings.is_empty() {
                header.push_str(&format!(" [warnings={}]", hit.warnings.join(",")));
            }
            header.push_str(&format!(" [vault={}; line={}]\n", bundle.vault_id, hit.line));
            let remaining = budget_chars - used - py_len(&header) as i64;
            if remaining <= 0 {
                break;
            }
            let source = if !hit.body.is_empty() { &hit.body } else { &hit.snippet };
            let mut body = py_strip(source).to_string();
            if body.is_empty() {
                match bundle.store.read_note(&rel) {
                    Ok(n) => body = py_strip(&n.body).to_string(),
                    Err(_) => continue,
                }
            }
            if py_len(&body) as i64 > remaining {
                body = format!("{}\n\u{2026}(truncated)", py_rstrip(py_prefix(&body, remaining as usize)));
            }
            used += py_len(&header) as i64 + py_len(&body) as i64;
            chunks.push_str(&header);
            chunks.push_str(&body);
            chunks.push('\n');
            used_paths.push(rel);
        }
        Ok((used_paths, chunks))
    }
}
