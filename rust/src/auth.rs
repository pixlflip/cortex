//! Map a credential to a principal (port of cortex.auth).

use std::sync::Arc;

use subtle::ConstantTimeEq;

use crate::admin::AdminStore;
use crate::config::{CortexConfig, Principal};
use crate::users::{IdentityService, ADMIN_SUBJECT_PREFIX, USER_SUBJECT_PREFIX};
use crate::vault::py_repr;

#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct AuthError(pub String);

pub struct Authenticator {
    pub config: Arc<CortexConfig>,
    pub admin_store: Option<Arc<AdminStore>>,
    pub user_service: Option<Arc<IdentityService>>,
}

pub fn compare_digest(a: &str, b: &str) -> bool {
    a.len() == b.len() && bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

impl Authenticator {
    pub fn new(
        config: Arc<CortexConfig>,
        admin_store: Option<Arc<AdminStore>>,
        user_service: Option<Arc<IdentityService>>,
    ) -> Result<Self, AuthError> {
        let a = Authenticator { config, admin_store, user_service };
        a.guard_collisions()?;
        Ok(a)
    }

    fn guard_collisions(&self) -> Result<(), AuthError> {
        let names: std::collections::BTreeSet<String> = self.config.principals.iter().map(|p| p.name.clone()).collect();
        for p in &self.config.principals {
            for prefix in [ADMIN_SUBJECT_PREFIX, USER_SUBJECT_PREFIX] {
                if p.name.starts_with(prefix) {
                    return Err(AuthError(format!(
                        "config principal name {} is reserved: names may not start with {}",
                        py_repr(&p.name),
                        py_repr(prefix)
                    )));
                }
            }
        }
        if let Some(store) = &self.admin_store {
            if store.exists() {
                let colliding: Vec<String> = store.clients().keys().filter(|k| names.contains(*k)).cloned().collect();
                if !colliding.is_empty() {
                    let mut c = colliding;
                    c.sort();
                    return Err(AuthError(format!(
                        "admin-store client name(s) collide with config principals: {} — rename the client or the principal",
                        c.join(", ")
                    )));
                }
            }
        }
        if let Some(us) = &self.user_service {
            let users = us.usernames().map_err(|e| AuthError(e.to_string()))?;
            let colliding: Vec<String> = names.intersection(&users).cloned().collect();
            if !colliding.is_empty() {
                return Err(AuthError(format!(
                    "database username(s) collide with config principals: {} — rename the user or the principal",
                    colliding.join(", ")
                )));
            }
        }
        Ok(())
    }

    pub fn for_stdio(&self) -> Result<Principal, AuthError> {
        let name = self.config.auth.local_principal.clone().filter(|n| !n.is_empty()).ok_or_else(|| {
            AuthError("stdio access denied: set auth.local_principal to a defined principal".into())
        })?;
        self.config
            .principal(&name)
            .cloned()
            .ok_or_else(|| AuthError(format!("auth.local_principal '{}' is not defined", name)))
    }

    pub fn for_token(&self, token: Option<&str>) -> Result<Principal, AuthError> {
        Ok(self.resolve_token(token)?.0)
    }

    /// Resolve a bearer token to `(principal, subject)`: config principals →
    /// SQLite user API tokens → legacy admin-store clients.
    pub fn resolve_token(&self, token: Option<&str>) -> Result<(Principal, String), AuthError> {
        let token = token.filter(|t| !t.is_empty()).ok_or_else(|| AuthError("missing bearer token".into()))?;
        // Python iterates a dict keyed by token (later duplicates win).
        let mut found: Option<&Principal> = None;
        for p in &self.config.principals {
            if let Some(t) = p.token.as_deref().filter(|t| !t.is_empty()) {
                if compare_digest(t, token) {
                    found = Some(p);
                }
            }
        }
        if let Some(p) = found {
            return Ok((p.clone(), p.name.clone()));
        }
        if let Some(us) = &self.user_service {
            if let Some((p, username)) = us.resolve_api_token(Some(token)).map_err(|e| AuthError(e.to_string()))? {
                return Ok((p, format!("{}{}", USER_SUBJECT_PREFIX, username)));
            }
        }
        if let Some(store) = &self.admin_store {
            if let Some(p) = store.principal_for_token(Some(token)) {
                let subject = format!("{}{}", ADMIN_SUBJECT_PREFIX, p.name);
                return Ok((p, subject));
            }
        }
        Err(AuthError("invalid bearer token".into()))
    }
}
