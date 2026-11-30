//! Typed CRUD primitives over the identity/policy tables (port of
//! cortex.db.repos). Rows come back as plain maps, like Python's dicts.

use rusqlite::types::Value as SqlValue;
use rusqlite::{params, OptionalExtension};
use serde_json::Value;

use super::{now, ConnExt, Database, DbError, DbResult, Row, RowExt};
use crate::pwhash::{check_secret, hash_secret, sha256_hex, token_prefix, token_urlsafe};
use crate::pyfmt;

pub const TOKEN_PREFIX: &str = "ctx_";

fn json_list(v: &Option<Vec<String>>) -> Option<String> {
    v.as_ref().map(|items| {
        pyfmt::dumps(&Value::Array(items.iter().cloned().map(Value::String).collect()))
    })
}

fn py_repr(s: &str) -> String {
    if s.contains('\'') && !s.contains('"') {
        format!("\"{}\"", s)
    } else {
        format!("'{}'", s.replace('\\', "\\\\").replace('\'', "\\'"))
    }
}

// --------------------------------------------------------------------------
// users
// --------------------------------------------------------------------------

#[derive(Default, Clone, Debug)]
pub struct NewUser {
    pub username: String,
    pub display_name: Option<String>,
    pub email: Option<String>,
    pub auth_source: Option<String>,
    pub password: Option<String>,
    pub password_salt: Option<String>,
    pub password_hash: Option<String>,
    pub ldap_dn: Option<String>,
    pub is_admin: bool,
    pub disabled: bool,
}

pub const USER_UPDATABLE: [&str; 6] = ["display_name", "email", "is_admin", "disabled", "ldap_dn", "auth_source"];

#[derive(Clone)]
pub struct UsersRepo {
    pub db: Database,
}

impl UsersRepo {
    pub fn new(db: &Database) -> Self {
        UsersRepo { db: db.clone() }
    }

    pub fn create(&self, u: NewUser) -> DbResult<Row> {
        let username = crate::scopes::py_strip(&u.username).to_string();
        if username.is_empty() {
            return Err(DbError::value("username is required"));
        }
        let auth_source = u.auth_source.clone().unwrap_or_else(|| "local".into());
        if auth_source != "local" && auth_source != "ldap" {
            return Err(DbError::value(format!("invalid auth_source: {}", py_repr(&auth_source))));
        }
        let has_hash = u.password_salt.as_deref().map(|s| !s.is_empty()).unwrap_or(false)
            || u.password_hash.as_deref().map(|s| !s.is_empty()).unwrap_or(false);
        if u.password.is_some() && has_hash {
            return Err(DbError::value("pass either password or salt+hash, not both"));
        }
        if auth_source == "ldap" && (u.password.as_deref().map(|p| !p.is_empty()).unwrap_or(false) || has_hash) {
            return Err(DbError::value("ldap users carry no password material"));
        }
        let (mut salt, mut hash) = (u.password_salt.clone(), u.password_hash.clone());
        if let Some(pw) = &u.password {
            let (s, d) = hash_secret(pw, None);
            salt = Some(s);
            hash = Some(d);
        }
        self.db.transaction(|c| {
            c.execute(
                "INSERT INTO users (username, display_name, email, auth_source,
                                   password_salt, password_hash, ldap_dn,
                                   is_admin, disabled, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                params![
                    username,
                    u.display_name,
                    u.email,
                    auth_source,
                    salt,
                    hash,
                    u.ldap_dn,
                    u.is_admin as i64,
                    u.disabled as i64,
                    now()
                ],
            )?;
            let id = c.last_insert_rowid();
            Ok(c.row("SELECT * FROM users WHERE id = ?", &[&id])?.unwrap())
        })
    }

    pub fn get(&self, user_id: i64) -> DbResult<Option<Row>> {
        self.db.read(|c| Ok(c.row("SELECT * FROM users WHERE id = ?", &[&user_id])?))
    }

    pub fn get_by_username(&self, username: &str) -> DbResult<Option<Row>> {
        self.db.read(|c| Ok(c.row("SELECT * FROM users WHERE username = ?", &[&username])?))
    }

    pub fn list(&self) -> DbResult<Vec<Row>> {
        self.db.read(|c| Ok(c.rows("SELECT * FROM users ORDER BY username", &[])?))
    }

    /// Update whitelisted profile fields (in the given order).
    pub fn update(&self, user_id: i64, fields: &[(&str, Value)]) -> DbResult<Option<Row>> {
        let mut bad: Vec<&str> = fields.iter().map(|(k, _)| *k).filter(|k| !USER_UPDATABLE.contains(k)).collect();
        if !bad.is_empty() {
            bad.sort();
            return Err(DbError::value(format!("cannot update field(s): {}", bad.join(", "))));
        }
        if fields.is_empty() {
            return self.get(user_id);
        }
        let sets: Vec<String> = fields.iter().map(|(k, _)| format!("{} = ?", k)).collect();
        let mut values: Vec<SqlValue> = fields.iter().map(|(_, v)| super::sql_value(v)).collect();
        values.push(SqlValue::Integer(user_id));
        self.db.transaction(|c| {
            c.execute(
                &format!("UPDATE users SET {} WHERE id = ?", sets.join(", ")),
                rusqlite::params_from_iter(values.iter()),
            )?;
            Ok(c.row("SELECT * FROM users WHERE id = ?", &[&user_id])?)
        })
    }

    pub fn delete(&self, user_id: i64) -> DbResult<bool> {
        self.db.transaction(|c| Ok(c.execute("DELETE FROM users WHERE id = ?", [user_id])? > 0))
    }

    pub fn set_password(&self, user_id: i64, password: &str) -> DbResult<()> {
        if password.is_empty() {
            return Err(DbError::value("password is required"));
        }
        let (salt, digest) = hash_secret(password, None);
        self.db.transaction(|c| {
            let src: Option<String> = c
                .query_row("SELECT auth_source FROM users WHERE id = ?", [user_id], |r| r.get(0))
                .optional()?;
            match src {
                None => Err(DbError::value(format!("no such user id: {}", user_id))),
                Some(s) if s != "local" => Err(DbError::value("only local users carry a password")),
                Some(_) => {
                    c.execute(
                        "UPDATE users SET password_salt = ?, password_hash = ? WHERE id = ?",
                        params![salt, digest, user_id],
                    )?;
                    Ok(())
                }
            }
        })
    }

    /// Constant-time password check for a local, enabled user (no oracle).
    pub fn verify_password(&self, username: &str, password: &str) -> DbResult<Option<Row>> {
        let Some(user) = self.get_by_username(username)? else {
            return Ok(None);
        };
        if user.flag("disabled")
            || user.str("auth_source") != Some("local")
            || !user.flag("password_salt")
            || !user.flag("password_hash")
        {
            return Ok(None);
        }
        if !check_secret(password, user.str("password_salt").unwrap(), user.str("password_hash").unwrap()) {
            return Ok(None);
        }
        Ok(Some(user))
    }

    pub fn touch_last_login(&self, user_id: i64, when: Option<i64>) -> DbResult<()> {
        let when = when.filter(|w| *w != 0).unwrap_or_else(now);
        self.db.transaction(|c| {
            c.execute("UPDATE users SET last_login_at = ? WHERE id = ?", params![when, user_id])?;
            Ok(())
        })
    }
}

// --------------------------------------------------------------------------
// groups
// --------------------------------------------------------------------------

#[derive(Clone)]
pub struct GroupsRepo {
    pub db: Database,
}

impl GroupsRepo {
    pub fn new(db: &Database) -> Self {
        GroupsRepo { db: db.clone() }
    }

    pub fn create(
        &self,
        name: &str,
        source: &str,
        ldap_dn: Option<&str>,
        scopes: Option<Vec<String>>,
        write_scopes: Option<Vec<String>>,
    ) -> DbResult<Row> {
        let name = crate::scopes::py_strip(name).to_string();
        if name.is_empty() {
            return Err(DbError::value("group name is required"));
        }
        if source != "local" && source != "ldap" {
            return Err(DbError::value(format!("invalid group source: {}", py_repr(source))));
        }
        self.db.transaction(|c| {
            c.execute(
                "INSERT INTO groups (name, source, ldap_dn, scopes_json, write_scopes_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?)",
                params![name, source, ldap_dn, json_list(&scopes), json_list(&write_scopes), now()],
            )?;
            let id = c.last_insert_rowid();
            Ok(c.row("SELECT * FROM groups WHERE id = ?", &[&id])?.unwrap())
        })
    }

    pub fn get(&self, id: i64) -> DbResult<Option<Row>> {
        self.db.read(|c| Ok(c.row("SELECT * FROM groups WHERE id = ?", &[&id])?))
    }

    pub fn get_by_name(&self, name: &str) -> DbResult<Option<Row>> {
        self.db.read(|c| Ok(c.row("SELECT * FROM groups WHERE name = ?", &[&name])?))
    }

    pub fn list(&self) -> DbResult<Vec<Row>> {
        self.db.read(|c| Ok(c.rows("SELECT * FROM groups ORDER BY name", &[])?))
    }

    pub fn update(&self, id: i64, fields: &[(&str, Value)]) -> DbResult<Option<Row>> {
        let allowed = ["ldap_dn", "scopes_json", "write_scopes_json"];
        let mut bad: Vec<&str> = fields.iter().map(|(k, _)| *k).filter(|k| !allowed.contains(k)).collect();
        if !bad.is_empty() {
            bad.sort();
            return Err(DbError::value(format!("cannot update field(s): {}", bad.join(", "))));
        }
        if fields.is_empty() {
            return self.get(id);
        }
        let sets: Vec<String> = fields.iter().map(|(k, _)| format!("{} = ?", k)).collect();
        let mut values: Vec<SqlValue> = fields.iter().map(|(_, v)| super::sql_value(v)).collect();
        values.push(SqlValue::Integer(id));
        self.db.transaction(|c| {
            c.execute(
                &format!("UPDATE groups SET {} WHERE id = ?", sets.join(", ")),
                rusqlite::params_from_iter(values.iter()),
            )?;
            Ok(c.row("SELECT * FROM groups WHERE id = ?", &[&id])?)
        })
    }

    pub fn set_scopes(&self, id: i64, scopes: &[String]) -> DbResult<()> {
        self.update(id, &[("scopes_json", Value::String(json_list(&Some(scopes.to_vec())).unwrap()))])?;
        Ok(())
    }

    pub fn set_write_scopes(&self, id: i64, scopes: &[String]) -> DbResult<()> {
        self.update(id, &[("write_scopes_json", Value::String(json_list(&Some(scopes.to_vec())).unwrap()))])?;
        Ok(())
    }

    pub fn scopes(&self, id: i64) -> DbResult<Vec<String>> {
        Ok(self.get(id)?.map(|g| parse_str_list(g.str("scopes_json"))).unwrap_or_default())
    }

    pub fn write_scopes(&self, id: i64) -> DbResult<Vec<String>> {
        Ok(self.get(id)?.map(|g| parse_str_list(g.str("write_scopes_json"))).unwrap_or_default())
    }

    pub fn delete(&self, id: i64) -> DbResult<bool> {
        self.db.transaction(|c| Ok(c.execute("DELETE FROM groups WHERE id = ?", [id])? > 0))
    }

    pub fn add_member(&self, group_id: i64, user_id: i64) -> DbResult<bool> {
        self.db.transaction(|c| {
            Ok(c.execute(
                "INSERT OR IGNORE INTO user_groups (user_id, group_id) VALUES (?, ?)",
                params![user_id, group_id],
            )? > 0)
        })
    }

    pub fn remove_member(&self, group_id: i64, user_id: i64) -> DbResult<bool> {
        self.db.transaction(|c| {
            Ok(c.execute(
                "DELETE FROM user_groups WHERE user_id = ? AND group_id = ?",
                params![user_id, group_id],
            )? > 0)
        })
    }

    pub fn members(&self, group_id: i64) -> DbResult<Vec<Row>> {
        self.db.read(|c| {
            Ok(c.rows(
                "SELECT u.* FROM users u JOIN user_groups ug ON ug.user_id = u.id
                 WHERE ug.group_id = ? ORDER BY u.username",
                &[&group_id],
            )?)
        })
    }

    pub fn groups_for_user(&self, user_id: i64) -> DbResult<Vec<Row>> {
        self.db.read(|c| {
            Ok(c.rows(
                "SELECT g.* FROM groups g JOIN user_groups ug ON ug.group_id = g.id
                 WHERE ug.user_id = ? ORDER BY g.name",
                &[&user_id],
            )?)
        })
    }
}

/// `list(json.loads(text))` for a JSON list of strings ("" / NULL → []).
pub fn parse_str_list(text: Option<&str>) -> Vec<String> {
    match text {
        Some(t) if !t.is_empty() => match serde_json::from_str::<Value>(t) {
            Ok(Value::Array(a)) => a
                .into_iter()
                .map(|v| match v {
                    Value::String(s) => s,
                    other => other.to_string(),
                })
                .collect(),
            _ => vec![],
        },
        _ => vec![],
    }
}

// --------------------------------------------------------------------------
// api_tokens
// --------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct CreatedApiToken {
    pub id: i64,
    pub user_id: i64,
    pub name: String,
    pub token: String,
    pub token_prefix: String,
}

#[derive(Clone)]
pub struct ApiTokensRepo {
    pub db: Database,
}

impl ApiTokensRepo {
    pub fn new(db: &Database) -> Self {
        ApiTokensRepo { db: db.clone() }
    }

    pub fn create(
        &self,
        user_id: i64,
        name: &str,
        scopes: Option<Vec<String>>,
        expires_at: Option<i64>,
        unique_live_name: bool,
    ) -> DbResult<CreatedApiToken> {
        let name = crate::scopes::py_strip(name).to_string();
        if name.is_empty() {
            return Err(DbError::value("token name is required"));
        }
        let token = format!("{}{}", TOKEN_PREFIX, token_urlsafe(32));
        let (salt, digest) = hash_secret(&token, None);
        let prefix = token_prefix(&token);
        let id = self.db.transaction(|c| {
            if unique_live_name && live_name_taken(c, user_id, &name)? {
                return Err(DbError::DuplicateTokenName(name.clone()));
            }
            c.execute(
                "INSERT INTO api_tokens (user_id, name, token_prefix, salt,
                                        token_hash, scopes_json, created_at, expires_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                params![user_id, name, prefix, salt, digest, json_list(&scopes), now(), expires_at],
            )?;
            Ok(c.last_insert_rowid())
        })?;
        Ok(CreatedApiToken { id, user_id, name, token, token_prefix: prefix })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn import_hashed(
        &self,
        user_id: i64,
        name: &str,
        token_prefix: &str,
        salt: &str,
        token_hash: &str,
        created_at: Option<i64>,
        scopes: Option<Vec<String>>,
    ) -> DbResult<Row> {
        let created = created_at.filter(|c| *c != 0).unwrap_or_else(now);
        self.db.transaction(|c| {
            c.execute(
                "INSERT INTO api_tokens (user_id, name, token_prefix, salt,
                                        token_hash, scopes_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)",
                params![user_id, name, token_prefix, salt, token_hash, json_list(&scopes), created],
            )?;
            let id = c.last_insert_rowid();
            Ok(c.row("SELECT * FROM api_tokens WHERE id = ?", &[&id])?.unwrap())
        })
    }

    pub fn get(&self, id: i64) -> DbResult<Option<Row>> {
        self.db.read(|c| Ok(c.row("SELECT * FROM api_tokens WHERE id = ?", &[&id])?))
    }

    pub fn list_for_user(&self, user_id: i64) -> DbResult<Vec<Row>> {
        self.db.read(|c| {
            Ok(c.rows("SELECT * FROM api_tokens WHERE user_id = ? ORDER BY created_at, id", &[&user_id])?)
        })
    }

    /// Prefix lookup, then PBKDF2 verify; revoked/expired never resolve.
    pub fn resolve(&self, token: Option<&str>, touch: bool) -> DbResult<Option<Row>> {
        let Some(token) = token.filter(|t| !t.is_empty()) else {
            return Ok(None);
        };
        let prefix = token_prefix(token);
        let ts = now();
        let candidates =
            self.db.read(|c| Ok(c.rows("SELECT * FROM api_tokens WHERE token_prefix = ?", &[&prefix])?))?;
        for mut cand in candidates {
            if cand.get("revoked_at").map(|v| !v.is_null()).unwrap_or(false) {
                continue;
            }
            if let Some(exp) = cand.i64("expires_at") {
                if exp <= ts {
                    continue;
                }
            }
            let (Some(salt), Some(hash)) = (cand.str("salt"), cand.str("token_hash")) else {
                continue;
            };
            if check_secret(token, salt, hash) {
                if touch {
                    let id = cand.i64("id").unwrap_or(0);
                    self.db.transaction(|c| {
                        c.execute("UPDATE api_tokens SET last_used_at = ? WHERE id = ?", params![ts, id])?;
                        Ok(())
                    })?;
                    cand.insert("last_used_at".into(), Value::from(ts));
                }
                return Ok(Some(cand));
            }
        }
        Ok(None)
    }

    pub fn revoke(&self, id: i64) -> DbResult<bool> {
        self.db.transaction(|c| {
            Ok(c.execute(
                "UPDATE api_tokens SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL",
                params![now(), id],
            )? > 0)
        })
    }

    pub fn delete(&self, id: i64) -> DbResult<bool> {
        self.db.transaction(|c| Ok(c.execute("DELETE FROM api_tokens WHERE id = ?", [id])? > 0))
    }
}

pub fn live_name_taken(c: &rusqlite::Connection, user_id: i64, name: &str) -> DbResult<bool> {
    let row: Option<i64> = c
        .query_row(
            "SELECT 1 FROM api_tokens
            WHERE user_id = ? AND lower(name) = lower(?)
              AND revoked_at IS NULL
              AND (expires_at IS NULL OR expires_at > ?)",
            params![user_id, name, now()],
            |r| r.get(0),
        )
        .optional()?;
    Ok(row.is_some())
}

// --------------------------------------------------------------------------
// sessions
// --------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct CreatedSession {
    pub id: i64,
    pub user_id: i64,
    pub token: String,
    pub expires_at: i64,
}

#[derive(Clone)]
pub struct SessionsRepo {
    pub db: Database,
}

impl SessionsRepo {
    pub fn new(db: &Database) -> Self {
        SessionsRepo { db: db.clone() }
    }

    pub fn create(&self, user_id: i64, ttl_seconds: i64) -> DbResult<CreatedSession> {
        if ttl_seconds <= 0 {
            return Err(DbError::value("ttl_seconds must be positive"));
        }
        let token = token_urlsafe(32);
        let ts = now();
        let expires_at = ts + ttl_seconds;
        let hash = sha256_hex(&token);
        let id = self.db.transaction(|c| {
            c.execute(
                "INSERT INTO sessions (token_hash, user_id, created_at, expires_at, last_seen_at)
                VALUES (?, ?, ?, ?, ?)",
                params![hash, user_id, ts, expires_at, ts],
            )?;
            Ok(c.last_insert_rowid())
        })?;
        Ok(CreatedSession { id, user_id, token, expires_at })
    }

    pub fn resolve(&self, token: Option<&str>, touch: bool) -> DbResult<Option<Row>> {
        let Some(token) = token.filter(|t| !t.is_empty()) else {
            return Ok(None);
        };
        let ts = now();
        let hash = sha256_hex(token);
        let row = self.db.read(|c| {
            Ok(c.row("SELECT * FROM sessions WHERE token_hash = ? AND expires_at > ?", &[&hash, &ts])?)
        })?;
        let Some(mut row) = row else {
            return Ok(None);
        };
        if touch {
            let id = row.i64("id").unwrap_or(0);
            self.db.transaction(|c| {
                c.execute("UPDATE sessions SET last_seen_at = ? WHERE id = ?", params![ts, id])?;
                Ok(())
            })?;
            row.insert("last_seen_at".into(), Value::from(ts));
        }
        Ok(Some(row))
    }

    pub fn extend(&self, id: i64, expires_at: i64) -> DbResult<()> {
        self.db.transaction(|c| {
            c.execute("UPDATE sessions SET expires_at = ? WHERE id = ?", params![expires_at, id])?;
            Ok(())
        })
    }

    pub fn get(&self, id: i64) -> DbResult<Option<Row>> {
        self.db.read(|c| Ok(c.row("SELECT * FROM sessions WHERE id = ?", &[&id])?))
    }

    pub fn list_for_user(&self, user_id: i64) -> DbResult<Vec<Row>> {
        self.db.read(|c| {
            Ok(c.rows("SELECT * FROM sessions WHERE user_id = ? ORDER BY created_at, id", &[&user_id])?)
        })
    }

    pub fn delete(&self, id: i64) -> DbResult<bool> {
        self.db.transaction(|c| Ok(c.execute("DELETE FROM sessions WHERE id = ?", [id])? > 0))
    }

    pub fn delete_by_token(&self, token: &str) -> DbResult<bool> {
        let hash = sha256_hex(token);
        self.db.transaction(|c| Ok(c.execute("DELETE FROM sessions WHERE token_hash = ?", [hash])? > 0))
    }

    pub fn delete_for_user(&self, user_id: i64) -> DbResult<usize> {
        self.db.transaction(|c| Ok(c.execute("DELETE FROM sessions WHERE user_id = ?", [user_id])?))
    }

    pub fn purge_expired(&self, at: Option<i64>) -> DbResult<usize> {
        let at = at.filter(|v| *v != 0).unwrap_or_else(now);
        self.db.transaction(|c| Ok(c.execute("DELETE FROM sessions WHERE expires_at <= ?", [at])?))
    }
}

// --------------------------------------------------------------------------
// tool permissions + audit + settings
// --------------------------------------------------------------------------

#[derive(Clone)]
pub struct ToolPermissionsRepo {
    pub db: Database,
}

impl ToolPermissionsRepo {
    pub fn new(db: &Database) -> Self {
        ToolPermissionsRepo { db: db.clone() }
    }

    pub fn set(
        &self,
        subject_type: &str,
        subject_id: i64,
        tool_pattern: &str,
        effect: &str,
        created_by: Option<i64>,
    ) -> DbResult<Row> {
        if !["user", "group", "token"].contains(&subject_type) {
            return Err(DbError::value("subject_type must be user, group or token"));
        }
        if effect != "allow" && effect != "deny" {
            return Err(DbError::value("effect must be allow or deny"));
        }
        self.db.transaction(|c| {
            c.execute(
                "DELETE FROM tool_permissions
                WHERE subject_type = ? AND subject_id = ?
                  AND server_id IS ? AND tool_pattern = ?",
                params![subject_type, subject_id, Option::<i64>::None, tool_pattern],
            )?;
            c.execute(
                "INSERT INTO tool_permissions
                    (subject_type, subject_id, server_id, tool_pattern,
                     effect, created_by, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)",
                params![subject_type, subject_id, Option::<i64>::None, tool_pattern, effect, created_by, now()],
            )?;
            let id = c.last_insert_rowid();
            Ok(c.row("SELECT * FROM tool_permissions WHERE id = ?", &[&id])?.unwrap())
        })
    }

    pub fn list(&self) -> DbResult<Vec<Row>> {
        self.db.read(|c| {
            Ok(c.rows("SELECT * FROM tool_permissions ORDER BY subject_type, subject_id, tool_pattern", &[])?)
        })
    }

    pub fn delete(&self, id: i64) -> DbResult<bool> {
        self.db.transaction(|c| Ok(c.execute("DELETE FROM tool_permissions WHERE id = ?", [id])? > 0))
    }

    pub fn matching(&self, user_id: i64, group_ids: &[i64], tool_id: &str, token_id: Option<i64>) -> DbResult<Vec<Row>> {
        Ok(self
            .list()?
            .into_iter()
            .filter(|rule| {
                let st = rule.str("subject_type").unwrap_or("");
                let sid = rule.i64("subject_id").unwrap_or(i64::MIN);
                let subject_ok = (st == "user" && sid == user_id)
                    || (st == "group" && group_ids.contains(&sid))
                    || (token_id.is_some() && st == "token" && Some(sid) == token_id);
                subject_ok
                    && rule.get("server_id").map(|v| v.is_null()).unwrap_or(true)
                    && super::fnmatchcase(tool_id, rule.str("tool_pattern").unwrap_or(""))
            })
            .collect())
    }
}

#[derive(Default, Clone, Debug)]
pub struct AuditRecord {
    pub subject: String,
    pub server: String,
    pub tool: String,
    pub decision: String,
    pub user_id: Option<i64>,
    pub api_token_id: Option<i64>,
    pub vault: Option<String>,
    pub error_kind: Option<String>,
    pub duration_ms: Option<i64>,
    pub args_digest: Option<String>,
    pub args_summary: Option<String>,
}

#[derive(Default, Clone, Debug)]
pub struct AuditFilter {
    pub user_id: Option<i64>,
    pub server: Option<String>,
    pub tool: Option<String>,
    pub decision: Option<String>,
    pub since: Option<i64>,
    pub until: Option<i64>,
    pub limit: Option<i64>,
}

#[derive(Clone)]
pub struct ToolAuditRepo {
    pub db: Database,
}

impl ToolAuditRepo {
    pub fn new(db: &Database) -> Self {
        ToolAuditRepo { db: db.clone() }
    }

    pub fn record(&self, r: AuditRecord) -> DbResult<i64> {
        if !["allowed", "denied", "error"].contains(&r.decision.as_str()) {
            return Err(DbError::value("invalid audit decision"));
        }
        let summary: Option<String> = r
            .args_summary
            .as_deref()
            .map(|s| s.chars().take(512).collect::<String>())
            .filter(|s| !s.is_empty());
        self.db.transaction(|c| {
            c.execute(
                "INSERT INTO tool_call_audit
                    (ts, subject, user_id, api_token_id, server, tool, decision,
                     error_kind, duration_ms, args_digest, vault, args_summary)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                params![
                    now(),
                    r.subject,
                    r.user_id,
                    r.api_token_id,
                    r.server,
                    r.tool,
                    r.decision,
                    r.error_kind,
                    r.duration_ms,
                    r.args_digest,
                    r.vault,
                    summary
                ],
            )?;
            Ok(c.last_insert_rowid())
        })
    }

    pub fn list(&self, f: &AuditFilter) -> DbResult<Vec<Row>> {
        let mut clauses: Vec<&str> = Vec::new();
        let mut values: Vec<SqlValue> = Vec::new();
        if let Some(v) = f.user_id {
            clauses.push("user_id = ?");
            values.push(SqlValue::Integer(v));
        }
        if let Some(v) = &f.server {
            clauses.push("server = ?");
            values.push(SqlValue::Text(v.clone()));
        }
        if let Some(v) = &f.tool {
            clauses.push("tool = ?");
            values.push(SqlValue::Text(v.clone()));
        }
        if let Some(v) = &f.decision {
            clauses.push("decision = ?");
            values.push(SqlValue::Text(v.clone()));
        }
        if let Some(v) = f.since {
            clauses.push("ts >= ?");
            values.push(SqlValue::Integer(v));
        }
        if let Some(v) = f.until {
            clauses.push("ts <= ?");
            values.push(SqlValue::Integer(v));
        }
        let wh = if clauses.is_empty() { String::new() } else { format!(" WHERE {}", clauses.join(" AND ")) };
        values.push(SqlValue::Integer(f.limit.unwrap_or(200).clamp(1, 1000)));
        self.db.read(|c| {
            Ok(c.rows_v(&format!("SELECT * FROM tool_call_audit{} ORDER BY ts DESC, id DESC LIMIT ?", wh), &values)?)
        })
    }

    pub fn prune(&self, before: i64) -> DbResult<usize> {
        self.db.transaction(|c| {
            Ok(c.execute("DELETE FROM tool_call_audit WHERE server = 'cortex' AND ts < ?", [before])?)
        })
    }
}

#[derive(Clone)]
pub struct SettingsRepo {
    pub db: Database,
}

impl SettingsRepo {
    pub fn new(db: &Database) -> Self {
        SettingsRepo { db: db.clone() }
    }

    pub fn get(&self, key: &str) -> DbResult<Option<Value>> {
        let v: Option<String> = self.db.read(|c| {
            Ok(c.query_row("SELECT value_json FROM app_settings WHERE key = ?", [key], |r| r.get(0)).optional()?)
        })?;
        Ok(v.and_then(|s| serde_json::from_str(&s).ok()))
    }

    pub fn set(&self, key: &str, value: &Value) -> DbResult<Value> {
        let encoded =
            pyfmt::dumps_with(value, pyfmt::DumpOpts { sort_keys: true, compact: true, ensure_ascii: true });
        self.db.transaction(|c| {
            c.execute(
                "INSERT INTO app_settings (key, value_json, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(key) DO UPDATE SET
                    value_json = excluded.value_json,
                    updated_at = excluded.updated_at",
                params![key, encoded, now()],
            )?;
            Ok(())
        })?;
        Ok(value.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn users_tokens_sessions() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(&dir.path().join("c.sqlite")).unwrap();
        let users = UsersRepo::new(&db);
        let u = users
            .create(NewUser { username: " alice ".into(), password: Some("pw".into()), ..Default::default() })
            .unwrap();
        assert_eq!(u.str("username"), Some("alice"));
        assert!(users.verify_password("alice", "pw").unwrap().is_some());
        assert!(users.verify_password("alice", "no").unwrap().is_none());
        let uid = u.i64("id").unwrap();
        let tokens = ApiTokensRepo::new(&db);
        let t = tokens.create(uid, "bot", Some(vec!["a/**".into()]), None, true).unwrap();
        assert!(t.token.starts_with("ctx_"));
        assert!(matches!(tokens.create(uid, "BOT", None, None, true), Err(DbError::DuplicateTokenName(_))));
        let row = tokens.resolve(Some(&t.token), true).unwrap().unwrap();
        assert_eq!(row.str("scopes_json"), Some("[\"a/**\"]"));
        assert!(tokens.revoke(t.id).unwrap());
        assert!(tokens.resolve(Some(&t.token), true).unwrap().is_none());
        let sessions = SessionsRepo::new(&db);
        let s = sessions.create(uid, 60).unwrap();
        assert!(sessions.resolve(Some(&s.token), true).unwrap().is_some());
        let e = users.update(uid, &[("bogus", Value::Null)]).unwrap_err();
        assert_eq!(e.to_string(), "cannot update field(s): bogus");
    }
}
