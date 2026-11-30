//! One-shot, idempotent import of the legacy `cortex.admin.json` store
//! (port of cortex.db.admin_import).

use std::path::Path;

use serde_json::Value;

use super::repos::{ApiTokensRepo, GroupsRepo, NewUser, UsersRepo};
use super::{Database, DbError, DbResult, RowExt};

#[derive(Default, Debug, Clone)]
pub struct AdminImportReport {
    pub users_created: Vec<String>,
    pub users_skipped: Vec<String>,
    pub groups_created: Vec<String>,
    pub groups_skipped: Vec<String>,
    pub tokens_created: Vec<String>,
    pub tokens_skipped: Vec<String>,
    pub memberships_added: Vec<String>,
    pub warnings: Vec<String>,
}

impl AdminImportReport {
    pub fn changed(&self) -> bool {
        !(self.users_created.is_empty()
            && self.groups_created.is_empty()
            && self.tokens_created.is_empty()
            && self.memberships_added.is_empty())
    }
}

fn truthy(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Number(n)) => n.as_f64().map(|f| f != 0.0).unwrap_or(true),
        Some(Value::Array(a)) => !a.is_empty(),
        Some(Value::Object(o)) => !o.is_empty(),
    }
}

/// Python `str(value)` for JSON scalars.
fn py_str(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Bool(true) => "True".into(),
        Value::Bool(false) => "False".into(),
        Value::Null => "None".into(),
        other => other.to_string(),
    }
}

pub fn import_admin_state(db: &Database, admin_path: &Path) -> DbResult<AdminImportReport> {
    let mut report = AdminImportReport::default();
    if !admin_path.exists() {
        report.warnings.push(format!("admin state file not found: {}", admin_path.display()));
        return Ok(report);
    }
    let text = std::fs::read_to_string(admin_path)?;
    let data: Value = serde_json::from_str(&text).map_err(|e| DbError::value(e.to_string()))?;
    let users = UsersRepo::new(db);
    let groups = GroupsRepo::new(db);
    let tokens = ApiTokensRepo::new(db);
    let empty = serde_json::Map::new();

    let admin = data.get("admin").and_then(|v| v.as_object()).unwrap_or(&empty);
    let admin_username = admin
        .get("username")
        .filter(|v| truthy(Some(v)))
        .map(py_str)
        .unwrap_or_else(|| "admin".into());
    if users.get_by_username(&admin_username)?.is_some() {
        report.users_skipped.push(admin_username);
    } else if truthy(admin.get("salt")) && truthy(admin.get("password_hash")) {
        users.create(NewUser {
            username: admin_username.clone(),
            display_name: Some("Administrator".into()),
            password_salt: Some(py_str(&admin["salt"])),
            password_hash: Some(py_str(&admin["password_hash"])),
            is_admin: true,
            ..Default::default()
        })?;
        report.users_created.push(admin_username);
    } else {
        report.warnings.push("admin account has no password hash; not imported".into());
    }

    let roles = data.get("roles").and_then(|v| v.as_object()).unwrap_or(&empty);
    let mut role_names: Vec<&String> = roles.keys().collect();
    role_names.sort();
    for name in role_names {
        if groups.get_by_name(name)?.is_some() {
            report.groups_skipped.push(name.clone());
            continue;
        }
        let scopes: Vec<String> = roles[name].as_array().map(|a| a.iter().map(py_str).collect()).unwrap_or_default();
        groups.create(name, "local", None, Some(scopes), None)?;
        report.groups_created.push(name.clone());
    }

    let clients = data.get("clients").and_then(|v| v.as_object()).unwrap_or(&empty);
    let mut client_names: Vec<&String> = clients.keys().collect();
    client_names.sort();
    for name in client_names {
        let info = clients[name].as_object().unwrap_or(&empty);
        let (salt, hash, prefix) = (info.get("salt"), info.get("token_hash"), info.get("token_prefix"));
        if !(truthy(salt) && truthy(hash) && truthy(prefix)) {
            report.warnings.push(format!("client '{}' lacks token material; skipped", name));
            continue;
        }
        let (salt, hash, prefix) = (py_str(salt.unwrap()), py_str(hash.unwrap()), py_str(prefix.unwrap()));
        let user = match users.get_by_username(name)? {
            Some(u) => {
                report.users_skipped.push(name.clone());
                u
            }
            None => {
                let u = users.create(NewUser {
                    username: name.clone(),
                    display_name: Some(format!("AI client (imported): {}", name)),
                    ..Default::default()
                })?;
                report.users_created.push(name.clone());
                u
            }
        };
        let uid = user.i64("id").unwrap_or(0);
        let exists = tokens.list_for_user(uid)?.iter().any(|t| t.str("token_hash") == Some(hash.as_str()));
        if exists {
            report.tokens_skipped.push(format!("{}/imported", name));
        } else {
            let created = info.get("created_at").and_then(|v| v.as_i64());
            tokens.import_hashed(uid, "imported", &prefix, &salt, &hash, created, None)?;
            report.tokens_created.push(format!("{}/imported", name));
        }
        if let Some(role) = info.get("role").filter(|v| truthy(Some(v))) {
            let role = py_str(role);
            match groups.get_by_name(&role)? {
                None => report.warnings.push(format!("client '{}' references unknown role '{}'", name, role)),
                Some(g) => {
                    if groups.add_member(g.i64("id").unwrap_or(0), uid)? {
                        report.memberships_added.push(format!("{} -> {}", name, role));
                    }
                }
            }
        }
    }
    Ok(report)
}
