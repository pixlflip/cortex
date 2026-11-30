//! SQLite data layer (port of cortex.db).
//!
//! Connection-per-call, WAL, foreign keys on, a 10 s busy timeout and
//! `BEGIN IMMEDIATE` write transactions, exactly like the Python service.
//! The schema and its six numbered migrations are unchanged, so a database
//! written by either implementation opens in the other.

pub mod admin_import;
pub mod repos;
pub mod vault_grants;

use std::path::{Path, PathBuf};

use rusqlite::types::{Value as SqlValue, ValueRef};
use rusqlite::{params_from_iter, Connection, OptionalExtension, ToSql};
use serde_json::{Map, Value};

pub use repos::*;

pub type Row = Map<String, Value>;

const BUSY_TIMEOUT_MS: u64 = 10_000;

#[derive(Debug, thiserror::Error)]
pub enum DbError {
    #[error("{0}")]
    SchemaVersion(String),
    #[error("{0}")]
    MigrationsPending(String),
    #[error("{0}")]
    Value(String),
    #[error("{0}")]
    DuplicateTokenName(String),
    #[error("{0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("{0}")]
    Io(#[from] std::io::Error),
}

impl DbError {
    pub fn value(msg: impl Into<String>) -> Self {
        DbError::Value(msg.into())
    }

    /// True for SQLite constraint failures (Python's sqlite3.IntegrityError).
    pub fn is_integrity(&self) -> bool {
        matches!(self, DbError::Sqlite(rusqlite::Error::SqliteFailure(e, _))
            if e.code == rusqlite::ErrorCode::ConstraintViolation)
    }
}

pub type DbResult<T> = Result<T, DbError>;

pub fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Convert one SQLite row into a JSON-ish map (Python's `dict(sqlite3.Row)`).
pub fn row_to_map(row: &rusqlite::Row<'_>) -> rusqlite::Result<Row> {
    let stmt = row.as_ref();
    let mut map = Map::new();
    for i in 0..stmt.column_count() {
        let name = stmt.column_name(i)?.to_string();
        let v = match row.get_ref(i)? {
            ValueRef::Null => Value::Null,
            ValueRef::Integer(n) => Value::from(n),
            ValueRef::Real(f) => serde_json::Number::from_f64(f).map(Value::Number).unwrap_or(Value::Null),
            ValueRef::Text(t) => Value::String(String::from_utf8_lossy(t).into_owned()),
            ValueRef::Blob(b) => Value::String(hex::encode(b)),
        };
        map.insert(name, v);
    }
    Ok(map)
}

/// Positional SQL parameter built from a JSON-ish value.
pub fn sql_value(v: &Value) -> SqlValue {
    match v {
        Value::Null => SqlValue::Null,
        Value::Bool(b) => SqlValue::Integer(*b as i64),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                SqlValue::Integer(i)
            } else {
                SqlValue::Real(n.as_f64().unwrap_or(0.0))
            }
        }
        Value::String(s) => SqlValue::Text(s.clone()),
        other => SqlValue::Text(other.to_string()),
    }
}

/// Query helpers on a connection.
pub trait ConnExt {
    fn rows(&self, sql: &str, params: &[&dyn ToSql]) -> rusqlite::Result<Vec<Row>>;
    fn row(&self, sql: &str, params: &[&dyn ToSql]) -> rusqlite::Result<Option<Row>>;
    fn rows_v(&self, sql: &str, params: &[SqlValue]) -> rusqlite::Result<Vec<Row>>;
}

impl ConnExt for Connection {
    fn rows(&self, sql: &str, params: &[&dyn ToSql]) -> rusqlite::Result<Vec<Row>> {
        let mut stmt = self.prepare(sql)?;
        let mapped = stmt.query_map(params, row_to_map)?;
        mapped.collect()
    }

    fn row(&self, sql: &str, params: &[&dyn ToSql]) -> rusqlite::Result<Option<Row>> {
        let mut stmt = self.prepare(sql)?;
        stmt.query_row(params, row_to_map).optional()
    }

    fn rows_v(&self, sql: &str, params: &[SqlValue]) -> rusqlite::Result<Vec<Row>> {
        let mut stmt = self.prepare(sql)?;
        let mapped = stmt.query_map(params_from_iter(params.iter()), row_to_map)?;
        mapped.collect()
    }
}

/// Typed accessors over a row map.
pub trait RowExt {
    fn i64(&self, key: &str) -> Option<i64>;
    fn str(&self, key: &str) -> Option<&str>;
    fn flag(&self, key: &str) -> bool;
}

impl RowExt for Row {
    fn i64(&self, key: &str) -> Option<i64> {
        self.get(key).and_then(|v| v.as_i64())
    }
    fn str(&self, key: &str) -> Option<&str> {
        self.get(key).and_then(|v| v.as_str())
    }
    /// Python truthiness of a column value.
    fn flag(&self, key: &str) -> bool {
        match self.get(key) {
            None | Some(Value::Null) => false,
            Some(Value::Bool(b)) => *b,
            Some(Value::Number(n)) => n.as_f64().map(|f| f != 0.0).unwrap_or(false),
            Some(Value::String(s)) => !s.is_empty(),
            Some(_) => true,
        }
    }
}

// ---------------------------------------------------------------------------
// Migrations
// ---------------------------------------------------------------------------

pub struct Migration {
    pub version: i64,
    pub name: &'static str,
    pub apply: fn(&Connection) -> rusqlite::Result<()>,
}

const M0001: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS users (
            id            INTEGER PRIMARY KEY,
            username      TEXT NOT NULL UNIQUE,
            display_name  TEXT,
            email         TEXT,
            auth_source   TEXT NOT NULL DEFAULT 'local'
                          CHECK (auth_source IN ('local', 'ldap')),
            password_salt TEXT,             -- NULL for ldap users
            password_hash TEXT,             -- NULL for ldap users
            ldap_dn       TEXT,             -- NULL for local users
            is_admin      INTEGER NOT NULL DEFAULT 0,
            disabled      INTEGER NOT NULL DEFAULT 0,
            created_at    INTEGER NOT NULL,
            last_login_at INTEGER
        )",
    "CREATE TABLE IF NOT EXISTS groups (
            id          INTEGER PRIMARY KEY,
            name        TEXT NOT NULL UNIQUE,
            source      TEXT NOT NULL DEFAULT 'local'
                        CHECK (source IN ('local', 'ldap')),
            ldap_dn     TEXT,
            -- Shared-vault scope grants (design §6.4): JSON list of path
            -- globs. Not in the §4 sketch (which is explicitly
            -- non-exhaustive) but required so the legacy admin-store roles
            -- migrate to groups without losing their scopes.
            scopes_json TEXT,
            created_at  INTEGER NOT NULL
        )",
    "CREATE TABLE IF NOT EXISTS user_groups (
            user_id  INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            group_id INTEGER NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
            PRIMARY KEY (user_id, group_id)
        )",
    "CREATE INDEX IF NOT EXISTS idx_user_groups_group
            ON user_groups(group_id)",
    "CREATE TABLE IF NOT EXISTS sessions (
            id           INTEGER PRIMARY KEY,
            token_hash   TEXT NOT NULL UNIQUE,   -- sha256 of the random token
            user_id      INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            created_at   INTEGER NOT NULL,
            expires_at   INTEGER NOT NULL,
            last_seen_at INTEGER
        )",
    "CREATE INDEX IF NOT EXISTS idx_sessions_user
            ON sessions(user_id)",
    "CREATE TABLE IF NOT EXISTS api_tokens (
            id           INTEGER PRIMARY KEY,
            user_id      INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            name         TEXT NOT NULL,
            token_prefix TEXT NOT NULL,
            salt         TEXT NOT NULL,
            token_hash   TEXT NOT NULL,
            scopes_json  TEXT,                   -- optional narrowing, §6.2
            created_at   INTEGER NOT NULL,
            expires_at   INTEGER,
            last_used_at INTEGER,
            revoked_at   INTEGER
        )",
    "-- The #14 lesson: prefix-indexed lookup so a bearer check hashes only
        -- the candidate rows sharing the presented token's prefix.
        CREATE INDEX IF NOT EXISTS idx_api_tokens_prefix
            ON api_tokens(token_prefix)",
    "CREATE INDEX IF NOT EXISTS idx_api_tokens_user
            ON api_tokens(user_id)",
    "CREATE TABLE IF NOT EXISTS mcp_servers (
            id            INTEGER PRIMARY KEY,
            name          TEXT NOT NULL UNIQUE,
            url           TEXT,
            transport     TEXT NOT NULL DEFAULT 'streamable-http'
                          CHECK (transport IN ('streamable-http', 'sse', 'stdio-cmd')),
            auth_env      TEXT,                  -- env var NAME; never the secret
            -- NULL owner = admin/global registration. CASCADE (not SET NULL)
            -- on owner deletion: silently promoting a personal server to
            -- global would widen its audience.
            owner_user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
            visibility    TEXT NOT NULL DEFAULT 'group'
                          CHECK (visibility IN ('group', 'personal')),
            enabled       INTEGER NOT NULL DEFAULT 1,
            created_at    INTEGER NOT NULL
        )",
    "CREATE TABLE IF NOT EXISTS tool_permissions (
            id           INTEGER PRIMARY KEY,
            subject_type TEXT NOT NULL CHECK (subject_type IN ('user', 'group')),
            subject_id   INTEGER NOT NULL,
            server_id    INTEGER REFERENCES mcp_servers(id) ON DELETE CASCADE,
                                                 -- NULL = Cortex builtin tools
            tool_pattern TEXT NOT NULL,
            effect       TEXT NOT NULL CHECK (effect IN ('allow', 'deny')),
            created_by   INTEGER REFERENCES users(id) ON DELETE SET NULL,
            created_at   INTEGER NOT NULL
        )",
    "CREATE INDEX IF NOT EXISTS idx_tool_permissions_subject
            ON tool_permissions(subject_type, subject_id)",
    "CREATE TABLE IF NOT EXISTS tool_call_audit (
            id           INTEGER PRIMARY KEY,
            ts           INTEGER NOT NULL,
            subject      TEXT NOT NULL,          -- source-tagged: user:x / client:y / plain
            user_id      INTEGER REFERENCES users(id) ON DELETE SET NULL,
            api_token_id INTEGER REFERENCES api_tokens(id) ON DELETE SET NULL,
            server       TEXT NOT NULL,          -- 'cortex' or mcp_servers.name
            tool         TEXT NOT NULL,
            decision     TEXT NOT NULL CHECK (decision IN ('allowed', 'denied', 'error')),
            error_kind   TEXT,
            duration_ms  INTEGER,
            args_digest  TEXT                    -- hash/shape only: never values
        )",
    "CREATE INDEX IF NOT EXISTS idx_tool_call_audit_ts
            ON tool_call_audit(ts)",
    "CREATE INDEX IF NOT EXISTS idx_tool_call_audit_subject
            ON tool_call_audit(subject, ts)",
];

fn m0001(conn: &Connection) -> rusqlite::Result<()> {
    for stmt in M0001 {
        conn.execute(stmt, [])?;
    }
    Ok(())
}

fn m0002(conn: &Connection) -> rusqlite::Result<()> {
    for stmt in [
        "ALTER TABLE groups ADD COLUMN write_scopes_json TEXT",
        "ALTER TABLE mcp_servers ADD COLUMN description TEXT",
        "ALTER TABLE mcp_servers ADD COLUMN headers_env_json TEXT",
        "ALTER TABLE mcp_servers ADD COLUMN tools_json TEXT",
        "ALTER TABLE mcp_servers ADD COLUMN last_error TEXT",
        "ALTER TABLE mcp_servers ADD COLUMN last_checked_at INTEGER",
        "ALTER TABLE mcp_servers ADD COLUMN updated_at INTEGER",
        "ALTER TABLE tool_call_audit ADD COLUMN vault TEXT",
        "ALTER TABLE tool_call_audit ADD COLUMN args_summary TEXT",
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_tool_permissions_unique ON tool_permissions(subject_type, subject_id, server_id, tool_pattern)",
        "CREATE INDEX IF NOT EXISTS idx_mcp_servers_owner ON mcp_servers(owner_user_id, enabled)",
        "CREATE TABLE IF NOT EXISTS janitor_reports (
            id         INTEGER PRIMARY KEY,
            vault      TEXT NOT NULL,
            created_at INTEGER NOT NULL,
            dry_run    INTEGER NOT NULL DEFAULT 1,
            summary    TEXT NOT NULL,
            details_json TEXT
        )",
    ] {
        conn.execute(stmt, [])?;
    }
    Ok(())
}

fn m0003(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute(
        "CREATE TABLE app_settings (
            key        TEXT PRIMARY KEY,
            value_json TEXT NOT NULL,
            updated_at INTEGER NOT NULL
        )",
        [],
    )?;
    Ok(())
}

fn m0004(conn: &Connection) -> rusqlite::Result<()> {
    let cols: Vec<String> = {
        let mut stmt = conn.prepare("PRAGMA table_info(mcp_servers)")?;
        let names = stmt.query_map([], |r| r.get::<_, String>(1))?;
        names.collect::<rusqlite::Result<_>>()?
    };
    for name in ["command", "args_json", "env_refs_json", "cwd"] {
        if !cols.iter().any(|c| c == name) {
            conn.execute(&format!("ALTER TABLE mcp_servers ADD COLUMN {} TEXT", name), [])?;
        }
    }
    Ok(())
}

fn m0005(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute(
        "CREATE TABLE vault_grants (
            principal_user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            owner_user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            read_scopes_json TEXT NOT NULL,
            write_scopes_json TEXT NOT NULL,
            updated_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
            updated_at INTEGER NOT NULL,
            PRIMARY KEY (principal_user_id, owner_user_id),
            CHECK (principal_user_id != owner_user_id)
        )",
        [],
    )?;
    conn.execute("CREATE INDEX idx_vault_grants_owner ON vault_grants(owner_user_id)", [])?;
    Ok(())
}

fn m0006(conn: &Connection) -> rusqlite::Result<()> {
    for stmt in [
        "CREATE TABLE agent_profiles (
            token_id    INTEGER PRIMARY KEY REFERENCES api_tokens(id) ON DELETE CASCADE,
            description TEXT,
            updated_at  INTEGER NOT NULL
        )",
        "CREATE TABLE agent_messages (
            id         INTEGER PRIMARY KEY,
            user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            from_token INTEGER NOT NULL REFERENCES api_tokens(id) ON DELETE CASCADE,
            to_token   INTEGER NOT NULL REFERENCES api_tokens(id) ON DELETE CASCADE,
            thread_id  INTEGER,
            body       TEXT NOT NULL,
            created_at INTEGER NOT NULL,
            read_at    INTEGER,
            acked_at   INTEGER,
            expires_at INTEGER
        )",
        "CREATE INDEX idx_agent_messages_inbox ON agent_messages(to_token, acked_at, id)",
        "CREATE INDEX idx_agent_messages_sender ON agent_messages(from_token, created_at)",
        "CREATE INDEX idx_agent_messages_thread ON agent_messages(user_id, thread_id)",
        "CREATE INDEX idx_agent_messages_expiry ON agent_messages(expires_at)",
        "CREATE TRIGGER agent_messages_same_owner
        BEFORE INSERT ON agent_messages
        WHEN (SELECT user_id FROM api_tokens WHERE id = NEW.from_token) IS NOT NEW.user_id
          OR (SELECT user_id FROM api_tokens WHERE id = NEW.to_token) IS NOT NEW.user_id
        BEGIN
            SELECT RAISE(ABORT, 'agent message endpoints must share one owner');
        END",
        "CREATE TABLE tool_permissions_v6 (
            id           INTEGER PRIMARY KEY,
            subject_type TEXT NOT NULL CHECK (subject_type IN ('user', 'group', 'token')),
            subject_id   INTEGER NOT NULL,
            server_id    INTEGER REFERENCES mcp_servers(id) ON DELETE CASCADE,
            tool_pattern TEXT NOT NULL,
            effect       TEXT NOT NULL CHECK (effect IN ('allow', 'deny')),
            created_by   INTEGER REFERENCES users(id) ON DELETE SET NULL,
            created_at   INTEGER NOT NULL
        )",
        "INSERT INTO tool_permissions_v6
            (id, subject_type, subject_id, server_id, tool_pattern, effect,
             created_by, created_at)
        SELECT id, subject_type, subject_id, server_id, tool_pattern, effect,
               created_by, created_at
        FROM tool_permissions",
        "DROP TABLE tool_permissions",
        "ALTER TABLE tool_permissions_v6 RENAME TO tool_permissions",
        "CREATE INDEX idx_tool_permissions_subject ON tool_permissions(subject_type, subject_id)",
        "CREATE UNIQUE INDEX idx_tool_permissions_unique ON tool_permissions(subject_type, subject_id, server_id, tool_pattern)",
        "CREATE TRIGGER api_tokens_drop_token_rules
        AFTER DELETE ON api_tokens
        BEGIN
            DELETE FROM tool_permissions
            WHERE subject_type = 'token' AND subject_id = OLD.id;
        END",
    ] {
        conn.execute(stmt, [])?;
    }
    Ok(())
}

pub const MIGRATIONS: &[Migration] = &[
    Migration { version: 1, name: "initial_schema", apply: m0001 },
    Migration { version: 2, name: "gateway_and_shared_writes", apply: m0002 },
    Migration { version: 3, name: "runtime_settings", apply: m0003 },
    Migration { version: 4, name: "stdio_mcp_servers", apply: m0004 },
    Migration { version: 5, name: "vault_grants", apply: m0005 },
    Migration { version: 6, name: "agent_messaging", apply: m0006 },
];

pub fn latest_version() -> i64 {
    MIGRATIONS.last().map(|m| m.version).unwrap_or(0)
}

/// On-disk schema version without migrating (0 = absent/empty).
pub fn schema_version_of(path: &Path) -> DbResult<i64> {
    if !path.exists() {
        return Ok(0);
    }
    let conn = Connection::open(path)?;
    let has: Option<String> = conn
        .query_row(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='schema_version'",
            [],
            |r| r.get(0),
        )
        .optional()?;
    if has.is_none() {
        return Ok(0);
    }
    let v: Option<i64> = conn.query_row("SELECT MAX(version) FROM schema_version", [], |r| r.get(0))?;
    Ok(v.unwrap_or(0))
}

/// SQLite database handle: a path plus migration state, no live connection.
#[derive(Clone, Debug)]
pub struct Database {
    pub path: PathBuf,
}

impl Database {
    pub fn open(path: &Path) -> DbResult<Database> {
        Database::open_with(path, true)
    }

    pub fn open_with(path: &Path, auto_migrate: bool) -> DbResult<Database> {
        let path = crate::config::resolve_path(path);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let db = Database { path };
        let version = db.schema_version()?;
        let latest = latest_version();
        if version > latest {
            return Err(DbError::SchemaVersion(format!(
                "database {} is at schema version {}, but this Cortex build understands only up to {} — refusing to open (upgrade Cortex, or restore the matching database).",
                db.path.display(), version, latest
            )));
        }
        if version < latest {
            if !auto_migrate {
                return Err(DbError::MigrationsPending(format!(
                    "database {} is at schema version {}; {} migration(s) pending (run 'cortex db migrate').",
                    db.path.display(), version, latest - version
                )));
            }
            db.migrate()?;
        }
        Ok(db)
    }

    pub fn connect(&self) -> DbResult<Connection> {
        let conn = Connection::open(&self.path)?;
        conn.busy_timeout(std::time::Duration::from_millis(BUSY_TIMEOUT_MS))?;
        conn.pragma_update(None, "busy_timeout", BUSY_TIMEOUT_MS as i64)?;
        let _: String = conn.query_row("PRAGMA journal_mode = WAL", [], |r| r.get(0))?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        Ok(conn)
    }

    /// Run `f` inside one `BEGIN IMMEDIATE` transaction on a fresh connection.
    pub fn transaction<T>(&self, f: impl FnOnce(&Connection) -> DbResult<T>) -> DbResult<T> {
        let conn = self.connect()?;
        conn.execute_batch("BEGIN IMMEDIATE")?;
        match f(&conn) {
            Ok(v) => {
                conn.execute_batch("COMMIT")?;
                Ok(v)
            }
            Err(e) => {
                let _ = conn.execute_batch("ROLLBACK");
                Err(e)
            }
        }
    }

    /// Run `f` with a fresh read connection.
    pub fn read<T>(&self, f: impl FnOnce(&Connection) -> DbResult<T>) -> DbResult<T> {
        let conn = self.connect()?;
        f(&conn)
    }

    pub fn schema_version(&self) -> DbResult<i64> {
        schema_version_of(&self.path)
    }

    pub fn applied_migrations(&self) -> DbResult<Vec<Row>> {
        if self.schema_version()? == 0 {
            return Ok(vec![]);
        }
        self.read(|c| Ok(c.rows("SELECT version, name, applied_at FROM schema_version ORDER BY version", &[])?))
    }

    pub fn migrate(&self) -> DbResult<Vec<&'static Migration>> {
        self.transaction(|c| {
            c.execute(
                "CREATE TABLE IF NOT EXISTS schema_version (
                        version    INTEGER PRIMARY KEY,
                        name       TEXT NOT NULL,
                        applied_at INTEGER NOT NULL
                    )",
                [],
            )?;
            Ok(())
        })?;
        let mut applied = Vec::new();
        for mig in MIGRATIONS {
            let did = self.transaction(|c| {
                let exists: Option<i64> = c
                    .query_row("SELECT 1 FROM schema_version WHERE version = ?", [mig.version], |r| r.get(0))
                    .optional()?;
                if exists.is_some() {
                    return Ok(false);
                }
                (mig.apply)(c)?;
                c.execute(
                    "INSERT INTO schema_version (version, name, applied_at) VALUES (?, ?, ?)",
                    rusqlite::params![mig.version, mig.name, now()],
                )?;
                Ok(true)
            })?;
            if did {
                applied.push(mig);
            }
        }
        Ok(applied)
    }

    pub fn table_counts(&self) -> DbResult<Vec<(String, i64)>> {
        self.read(|c| {
            let names: Vec<String> = {
                let mut stmt = c.prepare(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' AND name != 'schema_version' ORDER BY name",
                )?;
                let it = stmt.query_map([], |r| r.get(0))?;
                it.collect::<rusqlite::Result<_>>()?
            };
            let mut out = Vec::new();
            for n in names {
                let count: i64 = c.query_row(&format!("SELECT COUNT(*) AS c FROM \"{}\"", n), [], |r| r.get(0))?;
                out.push((n, count));
            }
            Ok(out)
        })
    }
}

/// `fnmatch.fnmatchcase(name, pattern)`.
pub fn fnmatchcase(name: &str, pattern: &str) -> bool {
    let re = fnmatch_regex(pattern);
    regex::Regex::new(&re).map(|r| r.is_match(name)).unwrap_or(false)
}

/// Port of `fnmatch.translate`.
pub fn fnmatch_regex(pat: &str) -> String {
    let chars: Vec<char> = pat.chars().collect();
    let n = chars.len();
    let mut i = 0;
    let mut res = String::from(r"(?s)\A(?:");
    while i < n {
        let c = chars[i];
        i += 1;
        if c == '*' {
            while i < n && chars[i] == '*' {
                i += 1;
            }
            res.push_str(".*");
        } else if c == '?' {
            res.push('.');
        } else if c == '[' {
            let mut j = i;
            if j < n && chars[j] == '!' {
                j += 1;
            }
            if j < n && chars[j] == ']' {
                j += 1;
            }
            while j < n && chars[j] != ']' {
                j += 1;
            }
            if j >= n {
                res.push_str(r"\[");
            } else {
                let mut stuff: String = chars[i..j].iter().collect();
                stuff = stuff.replace('\\', r"\\");
                i = j + 1;
                if let Some(rest) = stuff.strip_prefix('!') {
                    stuff = format!("^{}", rest);
                } else if stuff.starts_with('^') || stuff.starts_with('[') {
                    stuff = format!("\\{}", stuff);
                }
                // Escape set operators the regex crate would otherwise interpret.
                let stuff = stuff.replace("&&", r"\&\&").replace("~~", r"\~\~").replace("--", r"\-\-");
                res.push('[');
                res.push_str(&stuff);
                res.push(']');
            }
        } else {
            res.push_str(&regex::escape(&c.to_string()));
        }
    }
    res.push_str(r")\z");
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn migrates_fresh_db() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(&dir.path().join("c.sqlite")).unwrap();
        assert_eq!(db.schema_version().unwrap(), 6);
        let counts = db.table_counts().unwrap();
        assert!(counts.iter().any(|(n, _)| n == "agent_messages"));
        // Re-open is a no-op.
        let db2 = Database::open(&db.path).unwrap();
        assert!(db2.migrate().unwrap().is_empty());
    }

    #[test]
    fn fnmatch() {
        assert!(fnmatchcase("cortex.read_note", "cortex.*"));
        assert!(fnmatchcase("cortex.read_note", "cortex.read_*"));
        assert!(!fnmatchcase("cortex.read_note", "cortex.write*"));
        assert!(fnmatchcase("cortex.a", "cortex.[abc]"));
        assert!(!fnmatchcase("cortex.a", "cortex.[!abc]"));
        assert!(!fnmatchcase("Cortex.a", "cortex.*"));
    }
}
