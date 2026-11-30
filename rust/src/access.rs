//! Multi-vault authorization: identity → visible vaults and scopes (port of
//! cortex.access).

use std::sync::Arc;

use crate::config::{CortexConfig, Principal};
use crate::db::RowExt;
use crate::scopes::{intersect_scopes, Scope};
use crate::users::IdentityService;
use crate::vaults::{VaultBundle, VaultManager};

#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct VaultAccessError(pub String);

fn not_found() -> VaultAccessError {
    VaultAccessError("vault not found or not in scope".into())
}

#[derive(Debug, Clone, PartialEq)]
pub struct VaultGrant {
    pub vault_id: String,
    pub scopes: Vec<Scope>,
    pub write_scopes: Vec<Scope>,
    pub relation: String,
}

impl VaultGrant {
    pub fn principal(&self, source: &Principal) -> Principal {
        Principal {
            name: source.name.clone(),
            scopes: self.scopes.clone(),
            token_env: source.token_env.clone(),
            token: source.token.clone(),
            write_scopes: Some(self.write_scopes.clone()),
            ..Default::default()
        }
    }
}

pub struct VaultAccessResolver {
    pub config: Arc<CortexConfig>,
    pub manager: Arc<VaultManager>,
    pub identity: Option<Arc<IdentityService>>,
}

impl VaultAccessResolver {
    pub fn new(config: Arc<CortexConfig>, manager: Arc<VaultManager>, identity: Option<Arc<IdentityService>>) -> Self {
        VaultAccessResolver { config, manager, identity }
    }

    pub fn grants(&self, principal: &Principal) -> Vec<VaultGrant> {
        let Some(identity) = &self.identity else {
            if !self.manager.exists(&principal.name) {
                return vec![];
            }
            let writes = principal.write_scopes.clone().unwrap_or_else(|| principal.scopes.clone());
            return vec![VaultGrant {
                vault_id: principal.name.clone(),
                scopes: principal.scopes.clone(),
                write_scopes: writes,
                relation: "owner".into(),
            }];
        };
        let Ok(Some(user)) = identity.users.get_by_username(&principal.name) else { return vec![] };
        if user.flag("disabled") {
            return vec![];
        }
        let token_scopes = principal.token_scopes.clone();
        let scopes: Vec<Scope> = match &token_scopes {
            Some(ts) => ts.iter().cloned().map(Scope::Glob).collect(),
            None => vec![Scope::Glob("**".into())],
        };
        if scopes.is_empty() {
            return vec![];
        }
        let username = user.str("username").unwrap_or("").to_string();
        let is_admin = user.flag("is_admin");
        let mut ids = vec![username.clone()];
        if is_admin {
            if let Ok(all) = identity.list_users() {
                ids.extend(all.iter().filter_map(|u| u.str("username")).filter(|u| *u != username).map(String::from));
            }
        }
        let mut grants: Vec<VaultGrant> = ids
            .into_iter()
            .filter(|v| self.manager.exists(v))
            .map(|v| VaultGrant {
                relation: if v == username { "owner".into() } else { "admin".into() },
                vault_id: v,
                scopes: scopes.clone(),
                write_scopes: scopes.clone(),
            })
            .collect();
        if !is_admin {
            let rows = identity.vault_grants.list(user.i64("id"), true).unwrap_or_default();
            for row in rows {
                let strs = |k: &str| -> Vec<String> {
                    row.get(k)
                        .and_then(|v| v.as_array())
                        .map(|a| a.iter().filter_map(|s| s.as_str().map(String::from)).collect())
                        .unwrap_or_default()
                };
                let read = intersect_scopes(&strs("read_scopes"), token_scopes.as_deref());
                let write = intersect_scopes(&strs("write_scopes"), token_scopes.as_deref());
                let vault = row.str("vault").unwrap_or("").to_string();
                if (!read.is_empty() || !write.is_empty()) && self.manager.exists(&vault) {
                    grants.push(VaultGrant { vault_id: vault, scopes: read, write_scopes: write, relation: "explicit".into() });
                }
            }
        }
        grants
    }

    pub fn visible_vaults(&self, principal: &Principal) -> Vec<String> {
        self.grants(principal).into_iter().map(|g| g.vault_id).collect()
    }

    pub fn select(
        &self,
        principal: &Principal,
        requested_vault: Option<&str>,
        write: bool,
    ) -> Result<(Arc<VaultBundle>, Principal, VaultGrant), VaultAccessError> {
        let grants = self.grants(principal);
        let want = requested_vault.filter(|v| !v.is_empty()).unwrap_or(&principal.name);
        let grant = grants.into_iter().find(|g| g.vault_id == want).ok_or_else(not_found)?;
        if (if write { &grant.write_scopes } else { &grant.scopes }).is_empty() {
            return Err(not_found());
        }
        let bundle = self.manager.get(&grant.vault_id).map_err(|_| not_found())?;
        let p = grant.principal(principal);
        Ok((bundle, p, grant))
    }
}
