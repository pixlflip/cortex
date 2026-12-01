//! Local user accounts, groups, per-user API tokens and login sessions
//! (port of cortex.users.IdentityService).

use std::collections::BTreeSet;
use std::sync::{Arc, RwLock};

use once_cell::sync::Lazy;
use regex::Regex;
use serde_json::Value;

use crate::config::{CortexConfig, LdapConfig, Principal};
use crate::db::repos::*;
use crate::db::vault_grants::VaultGrantsRepo;
use crate::db::{now, ConnExt, Database, DbError, Row, RowExt};
use crate::pwhash::{sha256_hex, token_urlsafe};
use crate::pyfmt::py_strip;
use crate::scopes::{validate_grant_scopes, Scope};
use crate::vault::py_repr;
use crate::vaults::{sanitize_vault_id, VaultManager, VaultManagerError};

pub const DEFAULT_SESSION_TTL: i64 = 12 * 3600;
pub const USER_SUBJECT_PREFIX: &str = "user:";
pub const ADMIN_SUBJECT_PREFIX: &str = "client:";
const RESERVED_PREFIXES: [&str; 2] = [USER_SUBJECT_PREFIX, ADMIN_SUBJECT_PREFIX];

pub static USERNAME_RE: Lazy<Regex> = Lazy::new(|| Regex::new(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$").unwrap());

/// Python `re.match` with a `$` anchor also accepts one trailing "\n".
pub fn py_fullmatch_dollar(re: &Regex, s: &str) -> bool {
    re.is_match(s) || (s.ends_with('\n') && re.is_match(&s[..s.len() - 1]))
}

#[derive(Debug, thiserror::Error)]
pub enum IdentityError {
    /// IdentityError / ValueError (client error).
    #[error("{0}")]
    Value(String),
    /// AuthzError: the actor may not perform this operation.
    #[error("{0}")]
    Authz(String),
    #[error("{0}")]
    Db(DbError),
    #[error("{0}")]
    Vault(#[from] VaultManagerError),
}

impl From<DbError> for IdentityError {
    fn from(e: DbError) -> Self {
        match e {
            DbError::Value(m) => IdentityError::Value(m),
            other => IdentityError::Db(other),
        }
    }
}

fn ierr(m: impl Into<String>) -> IdentityError {
    IdentityError::Value(m.into())
}

pub type IResult<T> = Result<T, IdentityError>;

#[derive(Debug, Clone)]
pub struct LoginResult {
    pub user: Row,
    pub session_id: i64,
    pub session_token: String,
    pub csrf_token: String,
    pub expires_at: i64,
}

pub struct IdentityService {
    pub db: Database,
    pub config: Option<Arc<CortexConfig>>,
    pub session_ttl: i64,
    pub users: UsersRepo,
    pub groups: GroupsRepo,
    pub tokens: ApiTokensRepo,
    pub sessions: SessionsRepo,
    pub tool_permissions: ToolPermissionsRepo,
    pub tool_audit: ToolAuditRepo,
    pub settings: SettingsRepo,
    pub vault_grants: VaultGrantsRepo,
    pub vault_manager: RwLock<Option<Arc<VaultManager>>>,
    /// Live LDAP settings: config plus the persisted UI-editable policy.
    pub ldap: RwLock<Option<LdapConfig>>,
}

/// `None` is the trusted local operator (CLI on the server box).
pub type Actor<'a> = Option<&'a Row>;
pub const OPERATOR: Actor<'static> = None;

impl IdentityService {
    pub fn new(db: &Database, config: Option<Arc<CortexConfig>>, session_ttl: i64) -> Self {
        let ldap = config.as_ref().and_then(|c| c.ldap.clone());
        let s = IdentityService {
            db: db.clone(),
            config,
            session_ttl,
            users: UsersRepo::new(db),
            groups: GroupsRepo::new(db),
            tokens: ApiTokensRepo::new(db),
            sessions: SessionsRepo::new(db),
            tool_permissions: ToolPermissionsRepo::new(db),
            tool_audit: ToolAuditRepo::new(db),
            settings: SettingsRepo::new(db),
            vault_grants: VaultGrantsRepo::new(db),
            vault_manager: RwLock::new(None),
            ldap: RwLock::new(ldap),
        };
        s.apply_public_policy_overrides();
        s
    }

    pub fn set_vault_manager(&self, m: Arc<VaultManager>) {
        *self.vault_manager.write().unwrap() = Some(m);
    }

    pub fn vault_manager(&self) -> Option<Arc<VaultManager>> {
        self.vault_manager.read().unwrap().clone()
    }

    /// Apply persisted UI-editable LDAP policy, never connection secrets.
    pub fn apply_public_policy_overrides(&self) {
        let mut guard = self.ldap.write().unwrap();
        let Some(ldap) = guard.as_mut() else { return };
        let Ok(Some(policy)) = self.settings.get("ldap_policy") else { return };
        let Some(obj) = policy.as_object().filter(|o| !o.is_empty()) else { return };
        if let Some(Value::Bool(b)) = obj.get("jit_provisioning") {
            ldap.jit_provisioning = *b;
        }
        if let Some(Value::Object(m)) = obj.get("group_mappings") {
            if m.values().all(|v| v.is_string()) {
                ldap.group_mappings = m.iter().map(|(k, v)| (k.clone(), v.as_str().unwrap().to_string())).collect();
            }
        }
    }

    // -- authorization ----------------------------------------------------

    pub fn require_admin(&self, actor: Actor) -> IResult<()> {
        match actor {
            None => Ok(()),
            Some(a) if a.flag("is_admin") && !a.flag("disabled") => Ok(()),
            _ => Err(IdentityError::Authz("this operation requires an admin".into())),
        }
    }

    fn is_self(actor: Actor, user: &Row) -> bool {
        actor.map(|a| a.get("id") == user.get("id")).unwrap_or(false)
    }

    pub fn require_admin_or_self(&self, actor: Actor, user: &Row) -> IResult<()> {
        if actor.is_some() && Self::is_self(actor, user) && !actor.unwrap().flag("disabled") {
            return Ok(());
        }
        self.require_admin(actor)
    }

    // -- users ------------------------------------------------------------

    pub fn validate_username(&self, username: &str) -> IResult<String> {
        let username = py_strip(username).to_string();
        if !py_fullmatch_dollar(&USERNAME_RE, &username) {
            return Err(ierr(format!(
                "invalid username {}: use 1-64 characters [A-Za-z0-9._-], starting with a letter or digit",
                py_repr(&username)
            )));
        }
        let lowered = username.to_lowercase();
        for prefix in RESERVED_PREFIXES {
            if lowered.starts_with(prefix) {
                return Err(ierr(format!(
                    "invalid username {}: the {} prefix is reserved for subject namespacing",
                    py_repr(&username),
                    py_repr(prefix)
                )));
            }
        }
        if let Some(cfg) = &self.config {
            if cfg.principal(&username).is_some() {
                return Err(ierr(format!(
                    "username {} collides with a config principal — identities must be unique across all sources (#9)",
                    py_repr(&username)
                )));
            }
        }
        Ok(username)
    }

    pub fn create_user(
        &self,
        username: &str,
        password: Option<&str>,
        display_name: Option<&str>,
        email: Option<&str>,
        is_admin: bool,
        actor: Actor,
    ) -> IResult<Row> {
        self.require_admin(actor)?;
        let username = self.validate_username(username)?;
        let user = self
            .users
            .create(NewUser {
                username: username.clone(),
                display_name: display_name.map(String::from),
                email: email.map(String::from),
                auth_source: Some("local".into()),
                password: password.map(String::from),
                is_admin,
                ..Default::default()
            })
            .map_err(|e| {
                if e.is_integrity() {
                    ierr(format!("username already exists: {}", username))
                } else {
                    e.into()
                }
            })?;
        self.provision_vault(&username)?;
        Ok(user)
    }

    pub fn provision_vault(&self, username: &str) -> IResult<()> {
        let Some(m) = self.vault_manager() else { return Ok(()) };
        if let Some(cfg) = &self.config {
            if !cfg.vaults.auto_provision {
                return Ok(());
            }
        }
        m.provision(username, true)?;
        Ok(())
    }

    fn updated_user(&self, id: i64, fields: &[(&str, Value)]) -> IResult<Row> {
        self.users.update(id, fields)?.ok_or_else(|| ierr("no such user"))
    }

    pub fn get_user(&self, username: &str) -> IResult<Row> {
        self.users.get_by_username(username)?.ok_or_else(|| ierr(format!("no such user: {}", username)))
    }

    pub fn list_users(&self) -> IResult<Vec<Row>> {
        Ok(self.users.list()?)
    }

    pub fn disable_user(&self, username: &str, actor: Actor) -> IResult<Row> {
        self.require_admin(actor)?;
        let user = self.get_user(username)?;
        let id = user.i64("id").unwrap();
        let updated = self.updated_user(id, &[("disabled", Value::Bool(true))])?;
        self.sessions.delete_for_user(id)?;
        Ok(updated)
    }

    pub fn enable_user(&self, username: &str, actor: Actor) -> IResult<Row> {
        self.require_admin(actor)?;
        let user = self.get_user(username)?;
        self.updated_user(user.i64("id").unwrap(), &[("disabled", Value::Bool(false))])
    }

    pub fn delete_user(&self, username: &str, actor: Actor) -> IResult<()> {
        self.require_admin(actor)?;
        let user = self.get_user(username)?;
        self.users.delete(user.i64("id").unwrap())?;
        Ok(())
    }

    pub fn set_admin(&self, username: &str, is_admin: bool, actor: Actor) -> IResult<Row> {
        self.require_admin(actor)?;
        let user = self.get_user(username)?;
        self.updated_user(user.i64("id").unwrap(), &[("is_admin", Value::Bool(is_admin))])
    }

    pub fn set_password(&self, username: &str, password: &str, actor: Actor) -> IResult<()> {
        let user = self.get_user(username)?;
        self.require_admin_or_self(actor, &user)?;
        if password.is_empty() {
            return Err(ierr("password must not be empty"));
        }
        self.users.set_password(user.i64("id").unwrap(), password)?;
        Ok(())
    }

    // -- groups -----------------------------------------------------------

    pub fn create_group(
        &self,
        name: &str,
        scopes: Option<Vec<String>>,
        write_scopes: Option<Vec<String>>,
        actor: Actor,
    ) -> IResult<Row> {
        self.require_admin(actor)?;
        let name = py_strip(name).to_string();
        if name.is_empty() {
            return Err(ierr("group name is required"));
        }
        self.groups.create(&name, "local", None, scopes, write_scopes).map_err(|e| {
            if e.is_integrity() {
                ierr(format!("group already exists: {}", name))
            } else {
                e.into()
            }
        })
    }

    pub fn get_group(&self, name: &str) -> IResult<Row> {
        self.groups.get_by_name(name)?.ok_or_else(|| ierr(format!("no such group: {}", name)))
    }

    pub fn list_groups(&self) -> IResult<Vec<Row>> {
        Ok(self.groups.list()?)
    }

    pub fn delete_group(&self, name: &str, actor: Actor) -> IResult<()> {
        self.require_admin(actor)?;
        let g = self.get_group(name)?;
        self.groups.delete(g.i64("id").unwrap())?;
        Ok(())
    }

    pub fn set_group_scopes(
        &self,
        name: &str,
        scopes: &[String],
        write_scopes: Option<&[String]>,
        actor: Actor,
    ) -> IResult<Row> {
        self.require_admin(actor)?;
        let g = self.get_group(name)?;
        let id = g.i64("id").unwrap();
        self.groups.set_scopes(id, scopes)?;
        if let Some(w) = write_scopes {
            self.groups.set_write_scopes(id, w)?;
        }
        self.get_group(name)
    }

    pub fn add_to_group(&self, username: &str, group: &str, actor: Actor) -> IResult<bool> {
        self.require_admin(actor)?;
        let u = self.get_user(username)?;
        let g = self.get_group(group)?;
        Ok(self.groups.add_member(g.i64("id").unwrap(), u.i64("id").unwrap())?)
    }

    pub fn remove_from_group(&self, username: &str, group: &str, actor: Actor) -> IResult<bool> {
        self.require_admin(actor)?;
        let u = self.get_user(username)?;
        let g = self.get_group(group)?;
        Ok(self.groups.remove_member(g.i64("id").unwrap(), u.i64("id").unwrap())?)
    }

    // -- explicit vault grants ---------------------------------------------

    fn require_grant_admin(&self, actor: Actor) -> IResult<()> {
        let Some(a) = actor else { return Ok(()) };
        let current = match a.get("id") {
            Some(Value::Number(n)) if n.is_i64() => self.users.get(n.as_i64().unwrap())?,
            _ => None,
        };
        match current {
            None => Err(IdentityError::Authz("this operation requires an admin".into())),
            Some(c) => self.require_admin(Some(&c)),
        }
    }

    pub fn list_vault_grants(&self, actor: Actor) -> IResult<Vec<Row>> {
        self.require_grant_admin(actor)?;
        Ok(self.vault_grants.list(None, false)?)
    }

    fn grant_accounts(&self, username: &str, vault: &str) -> IResult<(Row, Row)> {
        match sanitize_vault_id(vault) {
            Ok(v) if v == vault => {}
            Ok(_) => return Err(ierr("vault must be an exact account name")),
            Err(e) => return Err(ierr(e.0)),
        }
        let principal = self.get_user(username)?;
        let owner = self.get_user(vault)?;
        if principal.get("id") == owner.get("id") {
            return Err(ierr("explicit grants must address another account"));
        }
        Ok((principal, owner))
    }

    pub fn set_vault_grant(
        &self,
        username: &str,
        vault: &str,
        read_scopes: &Value,
        write_scopes: &Value,
        actor: Actor,
    ) -> IResult<Row> {
        self.require_grant_admin(actor)?;
        let (principal, owner) = self.grant_accounts(username, vault)?;
        let read = validate_grant_scopes(read_scopes).map_err(ierr)?;
        let write = validate_grant_scopes(write_scopes).map_err(ierr)?;
        let pid = principal.i64("id").unwrap();
        let oid = owner.i64("id").unwrap();
        self.vault_grants.set(
            pid,
            oid,
            &serde_json::to_value(&read).unwrap(),
            &serde_json::to_value(&write).unwrap(),
            actor.and_then(|a| a.i64("id")),
        )?;
        self.vault_grants
            .list(Some(pid), false)?
            .into_iter()
            .find(|g| g.i64("owner_user_id") == Some(oid))
            .ok_or_else(|| ierr("grant vanished"))
    }

    pub fn revoke_vault_grant(&self, username: &str, vault: &str, actor: Actor) -> IResult<bool> {
        self.require_grant_admin(actor)?;
        let (p, o) = self.grant_accounts(username, vault)?;
        Ok(self.vault_grants.delete(p.i64("id").unwrap(), o.i64("id").unwrap())?)
    }

    // -- identity → scopes --------------------------------------------------

    pub fn scopes_for_user(&self, user: &Row) -> IResult<Vec<String>> {
        let mut seen: Vec<String> = Vec::new();
        for g in self.groups.groups_for_user(user.i64("id").unwrap_or(0))? {
            for s in parse_str_list(g.str("scopes_json")) {
                if !seen.contains(&s) {
                    seen.push(s);
                }
            }
        }
        Ok(seen)
    }

    pub fn principal_for_username(&self, username: &str, token_scopes: Option<Vec<String>>) -> IResult<Option<Principal>> {
        let Some(user) = self.users.get_by_username(username)? else { return Ok(None) };
        if user.flag("disabled") {
            return Ok(None);
        }
        let mut scopes = self.scopes_for_user(&user)?;
        if let Some(ts) = &token_scopes {
            let within = |cand: &str, grant: &str| -> bool {
                if grant == "**" || cand == grant {
                    return true;
                }
                if let Some(base) = grant.strip_suffix("/**") {
                    let prefix = base.trim_end_matches('/');
                    return cand == prefix || cand.starts_with(&format!("{}/", prefix));
                }
                false
            };
            scopes = ts.iter().filter(|c| scopes.iter().any(|g| within(c, g))).cloned().collect();
        }
        Ok(Some(Principal {
            name: username.to_string(),
            scopes: scopes.into_iter().map(Scope::Glob).collect(),
            token_scopes,
            ..Default::default()
        }))
    }

    // -- API tokens ---------------------------------------------------------

    pub fn mint_token(
        &self,
        username: &str,
        name: &str,
        scopes: Option<Vec<String>>,
        expires_in: Option<i64>,
        actor: Actor,
    ) -> IResult<CreatedApiToken> {
        let user = self.get_user(username)?;
        self.require_admin_or_self(actor, &user)?;
        if user.flag("disabled") {
            return Err(ierr(format!("user is disabled: {}", username)));
        }
        let mut expires_at = None;
        if let Some(e) = expires_in {
            if e <= 0 {
                return Err(ierr("expires_in must be positive"));
            }
            expires_at = Some(now() + e);
        }
        let name = py_strip(name).to_string();
        if !py_fullmatch_dollar(&USERNAME_RE, &name) {
            return Err(ierr(
                "token name must be 1-64 letters, digits, '.', '_' or '-', starting with a letter or digit",
            ));
        }
        match self.tokens.create(user.i64("id").unwrap(), &name, scopes, expires_at, true) {
            Err(DbError::DuplicateTokenName(_)) => Err(ierr(format!(
                "a live token named {} already exists for {}; revoke it first or pick another name",
                py_repr(&name),
                username
            ))),
            other => Ok(other?),
        }
    }

    pub fn list_tokens(&self, username: &str) -> IResult<Vec<Row>> {
        let u = self.get_user(username)?;
        Ok(self.tokens.list_for_user(u.i64("id").unwrap())?)
    }

    pub fn revoke_token(&self, username: &str, name: &str, actor: Actor) -> IResult<i64> {
        let user = self.get_user(username)?;
        self.require_admin_or_self(actor, &user)?;
        let mut revoked = 0;
        for row in self.tokens.list_for_user(user.i64("id").unwrap())? {
            if row.str("name") == Some(name)
                && row.get("revoked_at").map(|v| v.is_null()).unwrap_or(true)
                && self.tokens.revoke(row.i64("id").unwrap())?
            {
                revoked += 1;
            }
        }
        Ok(revoked)
    }

    /// Resolve a bearer token to `(principal, username)`.
    pub fn resolve_api_token(&self, token: Option<&str>) -> IResult<Option<(Principal, String)>> {
        let Some(row) = self.tokens.resolve(token, true)? else { return Ok(None) };
        let Some(user) = self.users.get(row.i64("user_id").unwrap_or(0))? else { return Ok(None) };
        if user.flag("disabled") {
            return Ok(None);
        }
        let token_scopes = row.str("scopes_json").filter(|s| !s.is_empty()).map(|s| parse_str_list(Some(s)));
        let username = user.str("username").unwrap_or("").to_string();
        let Some(mut p) = self.principal_for_username(&username, token_scopes)? else { return Ok(None) };
        p.token_id = row.i64("id");
        p.agent_name = row.str("name").map(String::from);
        Ok(Some((p, username)))
    }

    pub fn usernames(&self) -> IResult<BTreeSet<String>> {
        Ok(self
            .db
            .read(|c| Ok(c.rows("SELECT username FROM users", &[])?))?
            .into_iter()
            .filter_map(|r| r.str("username").map(String::from))
            .collect())
    }

    // -- sessions ------------------------------------------------------------

    pub fn login(&self, username: &str, password: &str) -> IResult<Option<LoginResult>> {
        match self.users.verify_password(username, password)? {
            None => Ok(None),
            Some(u) => self.start_session(&u).map(Some),
        }
    }

    pub fn start_session(&self, user: &Row) -> IResult<LoginResult> {
        if user.flag("disabled") {
            return Err(ierr(format!("user is disabled: {}", user.str("username").unwrap_or(""))));
        }
        let uid = user.i64("id").unwrap();
        let created = self.sessions.create(uid, self.session_ttl)?;
        self.users.touch_last_login(uid, None)?;
        Ok(LoginResult {
            user: user.clone(),
            session_id: created.id,
            csrf_token: Self::csrf_token_for(&created.token),
            session_token: created.token,
            expires_at: created.expires_at,
        })
    }

    pub fn csrf_token_for(session_token: &str) -> String {
        sha256_hex(&format!("cortex-csrf:{}", session_token))
    }

    /// Resolve a session cookie value to its enabled user (sliding renewal).
    pub fn resolve_session(&self, session_token: Option<&str>) -> IResult<Option<Row>> {
        let Some(row) = self.sessions.resolve(session_token, true)? else { return Ok(None) };
        let sid = row.i64("id").unwrap();
        let user = self.users.get(row.i64("user_id").unwrap_or(0))?;
        let Some(user) = user.filter(|u| !u.flag("disabled")) else {
            self.sessions.delete(sid)?;
            return Ok(None);
        };
        let n = now();
        if ((row.i64("expires_at").unwrap_or(0) - n) as f64) < self.session_ttl as f64 / 2.0 {
            self.sessions.extend(sid, n + self.session_ttl)?;
        }
        Ok(Some(user))
    }

    pub fn logout(&self, session_token: Option<&str>) -> IResult<bool> {
        match session_token.filter(|t| !t.is_empty()) {
            None => Ok(false),
            Some(t) => Ok(self.sessions.delete_by_token(t)?),
        }
    }

    pub fn purge_expired_sessions(&self) -> IResult<usize> {
        Ok(self.sessions.purge_expired(None)?)
    }

    pub fn has_admin(&self) -> IResult<bool> {
        Ok(!self
            .db
            .read(|c| Ok(c.rows("SELECT 1 FROM users WHERE is_admin = 1 AND disabled = 0 LIMIT 1", &[])?))?
            .is_empty())
    }
}

/// First-run admin creation against the DB. Returns the one-time password.
pub fn bootstrap_admin(identity: &IdentityService, username: &str) -> IResult<Option<String>> {
    if identity.has_admin()? {
        return Ok(None);
    }
    let password = token_urlsafe(18);
    match identity.users.get_by_username(username)? {
        Some(existing) => {
            let id = existing.i64("id").unwrap();
            identity.users.update(id, &[("is_admin", Value::Bool(true)), ("disabled", Value::Bool(false))])?;
            identity.users.set_password(id, &password)?;
        }
        None => {
            identity.create_user(username, Some(&password), Some("Administrator"), None, true, OPERATOR)?;
        }
    }
    Ok(Some(password))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_flow() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(&dir.path().join("c.sqlite")).unwrap();
        let ids = IdentityService::new(&db, None, DEFAULT_SESSION_TTL);
        assert!(ids.validate_username("user:x").is_err());
        assert_eq!(
            ids.validate_username("bad name").unwrap_err().to_string(),
            "invalid username 'bad name': use 1-64 characters [A-Za-z0-9._-], starting with a letter or digit"
        );
        let pw = bootstrap_admin(&ids, "admin").unwrap().unwrap();
        assert!(bootstrap_admin(&ids, "admin").unwrap().is_none());
        let login = ids.login("admin", &pw).unwrap().unwrap();
        assert!(ids.resolve_session(Some(&login.session_token)).unwrap().is_some());
        ids.create_user("bob", None, None, None, false, OPERATOR).unwrap();
        ids.create_group("eng", Some(vec!["Projects/**".into()]), None, OPERATOR).unwrap();
        ids.add_to_group("bob", "eng", OPERATOR).unwrap();
        let t = ids.mint_token("bob", "agent", Some(vec!["Projects/A/**".into(), "Other/**".into()]), None, OPERATOR).unwrap();
        let (p, u) = ids.resolve_api_token(Some(&t.token)).unwrap().unwrap();
        assert_eq!(u, "bob");
        assert_eq!(p.agent_name.as_deref(), Some("agent"));
        assert_eq!(p.scopes.len(), 1);
        assert!(ids.mint_token("bob", "Agent", None, None, OPERATOR).is_err());
        let bob = ids.get_user("bob").unwrap();
        assert!(matches!(ids.disable_user("admin", Some(&bob)), Err(IdentityError::Authz(_))));
    }
}
