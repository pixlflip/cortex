//! LDAP / Active Directory integration: search-then-bind authentication,
//! JIT provisioning and directory sync. Inert unless `ldap:` is configured.
//!
//! Service-account passwords come from the environment only; user
//! passwords are never stored or logged; usernames are escaped per RFC 4515
//! before filter substitution; an unreachable directory raises
//! `LdapError::Unavailable` and local logins never touch this module.

use std::collections::{BTreeSet, HashMap, HashSet};

use serde_json::json;

use crate::config::LdapConfig;
use crate::db::repos::NewUser;
use crate::db::{Row, RowExt};
use crate::users::{IdentityError, IdentityService, LoginResult};
use crate::vault::py_repr;

#[derive(Debug, thiserror::Error)]
pub enum LdapError {
    /// Config, protocol or missing-dependency failure.
    #[error("{0}")]
    Other(String),
    /// The directory can't be reached.
    #[error("{0}")]
    Unavailable(String),
    #[error("{0}")]
    Identity(#[from] IdentityError),
}

impl From<crate::db::DbError> for LdapError {
    fn from(e: crate::db::DbError) -> Self {
        LdapError::Identity(e.into())
    }
}

pub type LResult<T> = Result<T, LdapError>;

/// Escape a value for an LDAP search filter (RFC 4515).
pub fn escape_filter_value(value: &str) -> String {
    let mut out = String::new();
    for ch in value.chars() {
        if "\\*()".contains(ch) || (ch as u32) < 32 {
            out.push_str(&format!("\\{:02x}", ch as u32));
        } else {
            out.push(ch);
        }
    }
    out
}

#[derive(Debug, Clone, PartialEq)]
pub struct LdapGroup {
    pub dn: String,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct LdapUser {
    pub dn: String,
    pub username: String,
    pub display_name: Option<String>,
    pub email: Option<String>,
    pub groups: Vec<LdapGroup>,
}

/// One directory entry as returned by a search.
#[derive(Debug, Clone, Default)]
pub struct Entry {
    pub dn: String,
    pub attrs: HashMap<String, Vec<String>>,
}

/// A directory connection (a real ldap3 one, or a test fake).
pub trait DirectoryConn {
    /// Bind with the factory's credentials. Ok(false) = bad credentials.
    fn bind(&mut self) -> LResult<bool>;
    fn search(&mut self, base: &str, filter: &str, attributes: &[String]) -> LResult<Vec<Entry>>;
    fn unbind(&mut self);
}

/// factory(user_dn, password) -> an unbound connection.
pub type ConnectionFactory = Box<dyn Fn(Option<&str>, Option<&str>) -> LResult<Box<dyn DirectoryConn>> + Send + Sync>;

#[cfg(feature = "ldap")]
mod real {
    use super::*;
    use ldap3::{LdapConn, LdapConnSettings, Scope, SearchEntry};

    pub struct RealConn {
        pub conn: LdapConn,
        pub user: Option<String>,
        pub password: Option<String>,
    }

    impl DirectoryConn for RealConn {
        fn bind(&mut self) -> LResult<bool> {
            let user = self.user.clone().unwrap_or_default();
            let pw = self.password.clone().unwrap_or_default();
            match self.conn.simple_bind(&user, &pw) {
                Ok(r) => Ok(r.rc == 0),
                Err(e) => Err(LdapError::Unavailable(format!("cannot reach LDAP server: {e}"))),
            }
        }

        fn search(&mut self, base: &str, filter: &str, attributes: &[String]) -> LResult<Vec<Entry>> {
            match self.conn.search(base, Scope::Subtree, filter, attributes.to_vec()) {
                Ok(res) => Ok(res
                    .0
                    .into_iter()
                    .map(|e| {
                        let se = SearchEntry::construct(e);
                        Entry { dn: se.dn, attrs: se.attrs }
                    })
                    .collect()),
                Err(e) => Err(LdapError::Unavailable(format!("LDAP search failed: {e}"))),
            }
        }

        fn unbind(&mut self) {
            let _ = self.conn.unbind();
        }
    }

    pub fn connect(cfg: &LdapConfig, user: Option<&str>, password: Option<&str>) -> LResult<Box<dyn DirectoryConn>> {
        let use_ssl = cfg.server_uri.starts_with("ldaps://");
        let settings = LdapConnSettings::new()
            .set_starttls(cfg.starttls && !use_ssl)
            .set_conn_timeout(std::time::Duration::from_secs(10));
        let conn = LdapConn::with_settings(settings, &cfg.server_uri).map_err(|e| {
            if cfg.starttls && !use_ssl && e.to_string().to_lowercase().contains("tls") {
                LdapError::Other("STARTTLS negotiation failed".into())
            } else {
                LdapError::Unavailable(format!("cannot reach LDAP server: {e}"))
            }
        })?;
        Ok(Box::new(RealConn { conn, user: user.map(String::from), password: password.map(String::from) }))
    }
}

fn default_factory(cfg: LdapConfig) -> LResult<ConnectionFactory> {
    #[cfg(feature = "ldap")]
    {
        Ok(Box::new(move |u, p| real::connect(&cfg, u, p)))
    }
    #[cfg(not(feature = "ldap"))]
    {
        let _ = cfg;
        Err(LdapError::Other("LDAP support was not compiled into this cortex binary (build with --features ldap)".into()))
    }
}

pub struct LdapClient {
    pub cfg: LdapConfig,
    factory: ConnectionFactory,
}

impl LdapClient {
    pub fn new(cfg: LdapConfig) -> LResult<Self> {
        let factory = default_factory(cfg.clone())?;
        Ok(LdapClient { cfg, factory })
    }

    pub fn with_factory(cfg: LdapConfig, factory: ConnectionFactory) -> Self {
        LdapClient { cfg, factory }
    }

    fn connect(&self, user: Option<&str>, password: Option<&str>) -> LResult<Box<dyn DirectoryConn>> {
        (self.factory)(user, password)
    }

    fn service_conn(&self) -> LResult<Box<dyn DirectoryConn>> {
        let mut conn = self.connect(Some(&self.cfg.bind_dn), self.cfg.bind_password.as_deref())?;
        if !conn.bind()? {
            return Err(LdapError::Other(format!(
                "LDAP service-account bind failed — check ldap.bind_dn and the password in ${}",
                self.cfg.bind_password_env
            )));
        }
        Ok(conn)
    }

    fn attr(entry: &Entry, name: &str) -> Option<String> {
        let values = entry
            .attrs
            .get(name)
            .or_else(|| entry.attrs.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v))?;
        let first = values.first()?;
        let text = crate::pyfmt::py_strip(first);
        (!text.is_empty()).then(|| text.to_string())
    }

    fn user_attributes(&self) -> Vec<String> {
        let a = &self.cfg.attributes;
        vec![a.username.clone(), a.display_name.clone(), a.email.clone()]
    }

    fn entry_to_user(&self, conn: &mut dyn DirectoryConn, entry: &Entry) -> LResult<Option<LdapUser>> {
        let a = &self.cfg.attributes;
        let Some(username) = Self::attr(entry, &a.username) else { return Ok(None) };
        let mut user = LdapUser {
            dn: entry.dn.clone(),
            username,
            display_name: Self::attr(entry, &a.display_name),
            email: Self::attr(entry, &a.email),
            groups: vec![],
        };
        user.groups = self.groups_of(conn, &user.dn)?;
        Ok(Some(user))
    }

    pub fn find_user(&self, conn: &mut dyn DirectoryConn, username: &str) -> LResult<Option<LdapUser>> {
        let flt = self.cfg.user_filter.replace("{username}", &escape_filter_value(username));
        let entries = conn.search(&self.cfg.user_base_dn, &flt, &self.user_attributes())?;
        if entries.len() != 1 {
            return Ok(None);
        }
        self.entry_to_user(conn, &entries[0])
    }

    /// One level of group membership (no nested-group recursion).
    pub fn groups_of(&self, conn: &mut dyn DirectoryConn, user_dn: &str) -> LResult<Vec<LdapGroup>> {
        if self.cfg.group_base_dn.is_empty() {
            return Ok(vec![]);
        }
        let flt = format!(
            "(&{}({}={}))",
            self.cfg.group_filter,
            self.cfg.group_member_attr,
            escape_filter_value(user_dn)
        );
        let entries = conn.search(&self.cfg.group_base_dn, &flt, &["cn".to_string()])?;
        Ok(entries
            .iter()
            .map(|e| LdapGroup { dn: e.dn.clone(), name: Self::attr(e, "cn").unwrap_or_else(|| e.dn.clone()) })
            .collect())
    }

    /// Service-account bind round-trip (`cortex ldap check`).
    pub fn check(&self) -> LResult<()> {
        let mut conn = self.service_conn()?;
        conn.unbind();
        Ok(())
    }

    /// Search-then-bind. None on any credential failure (no oracle).
    pub fn authenticate(&self, username: &str, password: &str) -> LResult<Option<LdapUser>> {
        if username.is_empty() || password.is_empty() {
            // An empty password is an unauthenticated bind; never forward one.
            return Ok(None);
        }
        let mut conn = self.service_conn()?;
        let user = self.find_user(conn.as_mut(), username);
        conn.unbind();
        let Some(user) = user? else { return Ok(None) };
        let mut user_conn = self.connect(Some(&user.dn), Some(password))?;
        let ok = user_conn.bind();
        user_conn.unbind();
        Ok(if ok? { Some(user) } else { None })
    }

    /// All directory users matching the filter (`cortex ldap sync` input).
    pub fn search_users(&self) -> LResult<Vec<LdapUser>> {
        let flt = self.cfg.user_filter.replace("{username}", "*");
        let mut conn = self.service_conn()?;
        let result = (|| {
            let entries = conn.search(&self.cfg.user_base_dn, &flt, &self.user_attributes())?;
            let mut users = vec![];
            for e in &entries {
                if let Some(u) = self.entry_to_user(conn.as_mut(), e)? {
                    users.push(u);
                }
            }
            Ok(users)
        })();
        conn.unbind();
        result
    }
}

#[derive(Debug, Clone, Default)]
pub struct SyncReport {
    pub dry_run: bool,
    pub added: Vec<String>,
    pub updated: Vec<String>,
    pub disabled: Vec<String>,
    pub group_changes: Vec<String>,
    pub skipped: Vec<String>,
}

impl SyncReport {
    pub fn changed(&self) -> bool {
        !(self.added.is_empty() && self.updated.is_empty() && self.disabled.is_empty() && self.group_changes.is_empty())
    }
}

pub struct DirectoryService<'a> {
    pub identity: &'a IdentityService,
    pub cfg: LdapConfig,
    pub client: LdapClient,
    mappings: HashMap<String, String>,
}

fn opt_str(row: &Row, key: &str) -> Option<String> {
    row.str(key).map(String::from)
}

impl<'a> DirectoryService<'a> {
    pub fn new(identity: &'a IdentityService, cfg: LdapConfig, client: Option<LdapClient>) -> LResult<Self> {
        let client = match client {
            Some(c) => c,
            None => LdapClient::new(cfg.clone())?,
        };
        let mut mappings = HashMap::new();
        for (k, v) in &cfg.group_mappings {
            mappings.insert(k.to_lowercase(), v.clone());
        }
        Ok(DirectoryService { identity, cfg, client, mappings })
    }

    /// The login flow for an LDAP-configured deployment.
    pub fn login(&self, username: &str, password: &str) -> LResult<Option<LoginResult>> {
        let existing = self.identity.users.get_by_username(username)?;
        if let Some(e) = &existing {
            if e.str("auth_source") == Some("local") {
                return Ok(self.identity.login(username, password)?);
            }
            if e.flag("disabled") {
                return Ok(None);
            }
        } else if !self.cfg.jit_provisioning {
            return Ok(None);
        }
        let Some(record) = self.client.authenticate(username, password)? else { return Ok(None) };
        let Some(user) = self.apply_record(&record, self.cfg.jit_provisioning)? else { return Ok(None) };
        if user.flag("disabled") {
            return Ok(None);
        }
        Ok(Some(self.identity.start_session(&user)?))
    }

    fn valid_username(&self, record: &LdapUser) -> Option<String> {
        self.identity.validate_username(&record.username).ok()
    }

    fn apply_record(&self, record: &LdapUser, allow_create: bool) -> LResult<Option<Row>> {
        let Some(username) = self.valid_username(record) else { return Ok(None) };
        let row = self.identity.users.get_by_username(&username)?;
        let row = match row {
            Some(r) if r.str("auth_source") != Some("ldap") => return Ok(None),
            None if !allow_create => return Ok(None),
            None => self.identity.users.create(NewUser {
                username,
                display_name: record.display_name.clone(),
                email: record.email.clone(),
                auth_source: Some("ldap".into()),
                ldap_dn: Some(record.dn.clone()),
                ..Default::default()
            })?,
            Some(r) => {
                let updates = Self::row_updates(&r, record);
                if updates.is_empty() {
                    r
                } else {
                    let fields: Vec<(&str, serde_json::Value)> = updates.iter().map(|(k, v)| (*k, v.clone())).collect();
                    self.identity.users.update(r.i64("id").unwrap(), &fields)?.unwrap_or(r)
                }
            }
        };
        self.reconcile_groups(Some(&row), record, true)?;
        Ok(Some(row))
    }

    fn row_updates(row: &Row, record: &LdapUser) -> Vec<(&'static str, serde_json::Value)> {
        let mut out = vec![];
        if opt_str(row, "display_name") != record.display_name {
            out.push(("display_name", json!(record.display_name)));
        }
        if opt_str(row, "email") != record.email {
            out.push(("email", json!(record.email)));
        }
        if opt_str(row, "ldap_dn").as_deref() != Some(record.dn.as_str()) {
            out.push(("ldap_dn", json!(record.dn)));
        }
        out
    }

    fn desired_groups(&self, record: &LdapUser) -> Vec<(String, LdapGroup)> {
        let mut desired: Vec<(String, LdapGroup)> = vec![];
        for g in &record.groups {
            let target = self
                .mappings
                .get(&g.dn.to_lowercase())
                .filter(|t| !t.is_empty())
                .or_else(|| self.mappings.get(&g.name.to_lowercase()));
            if let Some(t) = target.filter(|t| !t.is_empty()) {
                if !desired.iter().any(|(n, _)| n == t) {
                    desired.push((t.clone(), g.clone()));
                }
            }
        }
        desired
    }

    /// Make membership in *mapped* groups match the directory; returns the
    /// `+name` / `-name` change list.
    fn reconcile_groups(&self, row: Option<&Row>, record: &LdapUser, apply: bool) -> LResult<Vec<String>> {
        let desired = self.desired_groups(record);
        let managed: HashSet<&String> = self.cfg.group_mappings.iter().map(|(_, v)| v).collect();
        let mut current: BTreeSet<String> = BTreeSet::new();
        if let Some(r) = row {
            for g in self.identity.groups.groups_for_user(r.i64("id").unwrap())? {
                let name = g.str("name").unwrap_or("").to_string();
                if managed.contains(&name) {
                    current.insert(name);
                }
            }
        }
        let desired_names: BTreeSet<String> = desired.iter().map(|(n, _)| n.clone()).collect();
        let additions: Vec<String> = desired_names.difference(&current).cloned().collect();
        let removals: Vec<String> = current.difference(&desired_names).cloned().collect();
        if let (true, Some(r)) = (apply, row) {
            let uid = r.i64("id").unwrap();
            for name in &additions {
                let group = match self.identity.groups.get_by_name(name)? {
                    Some(g) => g,
                    None => {
                        let dn = desired.iter().find(|(n, _)| n == name).map(|(_, g)| g.dn.clone());
                        self.identity.groups.create(name, "ldap", dn.as_deref(), None, None)?
                    }
                };
                self.identity.groups.add_member(group.i64("id").unwrap(), uid)?;
            }
            for name in &removals {
                if let Some(g) = self.identity.groups.get_by_name(name)? {
                    self.identity.groups.remove_member(g.i64("id").unwrap(), uid)?;
                }
            }
        }
        Ok(additions.iter().map(|n| format!("+{n}")).chain(removals.iter().map(|n| format!("-{n}"))).collect())
    }

    /// Reconcile the users table with the directory; `dry_run` writes nothing.
    pub fn sync(&self, dry_run: bool) -> LResult<SyncReport> {
        let records = self.client.search_users()?;
        let mut report = SyncReport { dry_run, ..Default::default() };
        let mut seen: HashSet<String> = HashSet::new();
        for record in &records {
            let Some(username) = self.valid_username(record) else {
                report.skipped.push(format!("{}: username {} fails Cortex name rules", record.dn, py_repr(&record.username)));
                continue;
            };
            if seen.contains(&username) {
                report.skipped.push(format!("{}: duplicate username {} in directory", record.dn, py_repr(&username)));
                continue;
            }
            seen.insert(username.clone());
            let row = self.identity.users.get_by_username(&username)?;
            if let Some(r) = &row {
                if r.str("auth_source") != Some("ldap") {
                    report.skipped.push(format!("{username}: exists as a local user — refusing to touch"));
                    continue;
                }
            }
            match &row {
                None => report.added.push(username.clone()),
                Some(r) if !Self::row_updates(r, record).is_empty() => report.updated.push(username.clone()),
                _ => {}
            }
            let changes = self.reconcile_groups(row.as_ref(), record, false)?;
            if !changes.is_empty() {
                report.group_changes.push(format!("{username}: {}", changes.join(" ")));
            }
            if !dry_run {
                self.apply_record(record, true)?;
            }
        }
        for user in self.identity.users.list()? {
            if user.str("auth_source") != Some("ldap") {
                continue;
            }
            let name = user.str("username").unwrap_or("").to_string();
            if seen.contains(&name) || user.flag("disabled") {
                continue;
            }
            report.disabled.push(name);
            if !dry_run {
                let uid = user.i64("id").unwrap();
                self.identity.users.update(uid, &[("disabled", json!(true))])?;
                self.identity.sessions.delete_for_user(uid)?;
            }
        }
        Ok(report)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    #[test]
    fn escaping() {
        assert_eq!(escape_filter_value("*)(uid=admin"), "\\2a\\29\\28uid=admin");
        assert_eq!(escape_filter_value("a\\b\u{0}"), "a\\5cb\\00");
    }

    struct Fake {
        dir: Arc<Mutex<Vec<(Entry, Option<String>)>>>,
        groups: Vec<Entry>,
        user: Option<String>,
        pw: Option<String>,
    }

    impl DirectoryConn for Fake {
        fn bind(&mut self) -> LResult<bool> {
            if self.user.as_deref() == Some("cn=svc") {
                return Ok(self.pw.as_deref() == Some("svcpw"));
            }
            let dir = self.dir.lock().unwrap();
            Ok(dir.iter().any(|(e, pw)| Some(&e.dn) == self.user.as_ref() && pw.is_some() && pw == &self.pw))
        }
        fn search(&mut self, _base: &str, filter: &str, _a: &[String]) -> LResult<Vec<Entry>> {
            if filter.starts_with("(&(objectClass=group)") {
                return Ok(self.groups.iter().filter(|g| filter.contains(&escape_filter_value(&g.attrs["member"][0]))).cloned().collect());
            }
            let dir = self.dir.lock().unwrap();
            Ok(dir
                .iter()
                .filter(|(e, _)| filter.contains("(uid=*)") || filter.contains(&format!("(uid={})", e.attrs["uid"][0])))
                .map(|(e, _)| e.clone())
                .collect())
        }
        fn unbind(&mut self) {}
    }

    fn entry(dn: &str, attrs: &[(&str, &str)]) -> Entry {
        Entry { dn: dn.into(), attrs: attrs.iter().map(|(k, v)| (k.to_string(), vec![v.to_string()])).collect() }
    }

    #[test]
    fn login_and_sync() {
        let dir = tempfile::tempdir().unwrap();
        let db = crate::db::Database::open(&dir.path().join("c.db")).unwrap();
        let identity = IdentityService::new(&db, None, 3600);
        let cfg = LdapConfig {
            server_uri: "ldaps://x".into(),
            starttls: false,
            allow_insecure: false,
            bind_dn: "cn=svc".into(),
            bind_password_env: "PW".into(),
            bind_password: Some("svcpw".into()),
            user_base_dn: "ou=people".into(),
            user_filter: "(&(objectClass=person)(uid={username}))".into(),
            attributes: crate::config::LdapAttributeMap {
                username: "uid".into(),
                display_name: "cn".into(),
                email: "mail".into(),
            },
            group_base_dn: "ou=groups".into(),
            group_filter: "(objectClass=group)".into(),
            group_member_attr: "member".into(),
            group_mappings: vec![("eng".into(), "engineers".into())],
            jit_provisioning: true,
        };
        let people = Arc::new(Mutex::new(vec![
            (entry("uid=alice,ou=people", &[("uid", "alice"), ("cn", "Alice"), ("mail", "a@x")]), Some("pw".to_string())),
            (entry("uid=bob,ou=people", &[("uid", "bob"), ("cn", "Bob")]), Some("pw2".to_string())),
        ]));
        let groups = vec![Entry {
            dn: "cn=eng,ou=groups".into(),
            attrs: [("cn".to_string(), vec!["eng".to_string()]), ("member".to_string(), vec!["uid=alice,ou=people".to_string()])].into(),
        }];
        let p2 = people.clone();
        let factory: ConnectionFactory = Box::new(move |u, p| {
            Ok(Box::new(Fake { dir: p2.clone(), groups: groups.clone(), user: u.map(String::from), pw: p.map(String::from) }))
        });
        let svc = DirectoryService::new(&identity, cfg.clone(), Some(LdapClient::with_factory(cfg, factory))).unwrap();
        assert!(svc.login("alice", "bad").unwrap().is_none());
        let r = svc.login("alice", "pw").unwrap().unwrap();
        assert_eq!(r.user.str("auth_source"), Some("ldap"));
        let alice = identity.users.get_by_username("alice").unwrap().unwrap();
        let gs = identity.groups.groups_for_user(alice.i64("id").unwrap()).unwrap();
        assert_eq!(gs[0].str("name"), Some("engineers"));
        let rep = svc.sync(true).unwrap();
        assert_eq!(rep.added, vec!["bob"]);
        people.lock().unwrap().remove(0);
        let rep = svc.sync(false).unwrap();
        assert_eq!(rep.disabled, vec!["alice"]);
        assert!(identity.users.get_by_username("alice").unwrap().unwrap().flag("disabled"));
    }
}
