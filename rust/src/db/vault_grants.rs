//! Durable account-ID-bound vault grants (port of cortex.db.vault_grants).

use rusqlite::params;
use rusqlite::types::Value as SqlValue;
use serde_json::Value;

use super::{now, ConnExt, Database, DbError, DbResult, Row};
use crate::pyfmt;
use crate::scopes::validate_grant_scopes;

#[derive(Clone)]
pub struct VaultGrantsRepo {
    pub db: Database,
}

fn strs(v: &[String]) -> Value {
    Value::Array(v.iter().cloned().map(Value::String).collect())
}

impl VaultGrantsRepo {
    pub fn new(db: &Database) -> Self {
        VaultGrantsRepo { db: db.clone() }
    }

    pub fn set(
        &self,
        principal_user_id: i64,
        owner_user_id: i64,
        read_scopes: &Value,
        write_scopes: &Value,
        updated_by: Option<i64>,
    ) -> DbResult<()> {
        let read = validate_grant_scopes(read_scopes).map_err(DbError::value)?;
        let write = validate_grant_scopes(write_scopes).map_err(DbError::value)?;
        self.db.transaction(|c| {
            c.execute(
                "INSERT INTO vault_grants
                   (principal_user_id, owner_user_id, read_scopes_json,
                    write_scopes_json, updated_by, updated_at)
                   VALUES (?, ?, ?, ?, ?, ?)
                   ON CONFLICT(principal_user_id, owner_user_id) DO UPDATE SET
                     read_scopes_json = excluded.read_scopes_json,
                     write_scopes_json = excluded.write_scopes_json,
                     updated_by = excluded.updated_by,
                     updated_at = excluded.updated_at",
                params![
                    principal_user_id,
                    owner_user_id,
                    pyfmt::dumps(&strs(&read)),
                    pyfmt::dumps(&strs(&write)),
                    updated_by,
                    now()
                ],
            )?;
            Ok(())
        })
    }

    pub fn list(&self, principal_user_id: Option<i64>, active_only: bool) -> DbResult<Vec<Row>> {
        let mut sql = String::from(
            "SELECT g.*, p.username AS principal, o.username AS vault
                 FROM vault_grants g
                 JOIN users p ON p.id = g.principal_user_id
                 JOIN users o ON o.id = g.owner_user_id WHERE 1=1",
        );
        let mut vals: Vec<SqlValue> = Vec::new();
        if let Some(p) = principal_user_id {
            sql.push_str(" AND g.principal_user_id = ?");
            vals.push(SqlValue::Integer(p));
        }
        if active_only {
            sql.push_str(" AND p.disabled = 0 AND o.disabled = 0");
        }
        sql.push_str(" ORDER BY p.username, o.username");
        let rows = self.db.read(|c| Ok(c.rows_v(&sql, &vals)?))?;
        let mut out = Vec::new();
        for mut item in rows {
            let parse = |v: Option<Value>| -> Option<Vec<String>> {
                let text = v?.as_str()?.to_string();
                let parsed: Value = serde_json::from_str(&text).ok()?;
                validate_grant_scopes(&parsed).ok()
            };
            let read = parse(item.remove("read_scopes_json"));
            let write = parse(item.remove("write_scopes_json"));
            match (read, write) {
                (Some(r), Some(w)) => {
                    item.insert("read_scopes".into(), strs(&r));
                    item.insert("write_scopes".into(), strs(&w));
                    out.push(item);
                }
                _ => {
                    let pid = item.get("principal_user_id").map(|v| v.to_string()).unwrap_or_default();
                    let oid = item.get("owner_user_id").map(|v| v.to_string()).unwrap_or_default();
                    tracing::warn!("ignoring malformed vault grant for account IDs {}/{}", pid, oid);
                }
            }
        }
        Ok(out)
    }

    pub fn delete(&self, principal_user_id: i64, owner_user_id: i64) -> DbResult<bool> {
        self.db.transaction(|c| {
            Ok(c.execute(
                "DELETE FROM vault_grants WHERE principal_user_id = ? AND owner_user_id = ?",
                params![principal_user_id, owner_user_id],
            )? > 0)
        })
    }
}
