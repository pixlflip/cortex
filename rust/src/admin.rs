//! Legacy admin store: one admin login, named roles and AI clients persisted
//! in `cortex.admin.json` (port of cortex.admin).

use std::fs;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde_json::{json, Map, Value};

use crate::config::{resolve_path, Principal};
use crate::pwhash::{check_secret, hash_secret, token_hex, token_urlsafe, TOKEN_PREFIX_LEN};
use crate::pyfmt::{dumps_indent, py_prefix, py_strip};
use crate::scopes::Scope;

#[derive(Debug, thiserror::Error)]
pub enum AdminError {
    #[error("{0}")]
    NotInitialized(String),
    #[error("{0}")]
    Value(String),
    #[error("{0}")]
    Io(#[from] std::io::Error),
    #[error("{0}")]
    Json(#[from] serde_json::Error),
}

#[derive(Debug, Clone)]
pub struct CreatedClient {
    pub name: String,
    pub role: String,
    pub token: String,
}

pub struct AdminStore {
    pub path: PathBuf,
    mutex: Mutex<()>,
    cache: Mutex<Option<((i128, u64), Value)>>,
}

fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

pub fn clean_name(name: &str) -> String {
    let filtered: String =
        py_strip(name).chars().filter(|c| c.is_alphanumeric() || "-_ .".contains(*c)).collect();
    py_strip(py_prefix(&filtered, 80)).to_string()
}

fn str_list(v: Option<&Value>) -> Vec<String> {
    v.and_then(|v| v.as_array())
        .map(|a| a.iter().map(|s| s.as_str().map(String::from).unwrap_or_else(|| s.to_string())).collect())
        .unwrap_or_default()
}

fn truthy_str(v: Option<&Value>) -> Option<String> {
    match v {
        Some(Value::String(s)) if !s.is_empty() => Some(s.clone()),
        _ => None,
    }
}

impl AdminStore {
    pub fn new(path: &Path) -> Self {
        let path = resolve_path(path);
        if let Some(p) = path.parent() {
            let _ = fs::create_dir_all(p);
        }
        AdminStore { path, mutex: Mutex::new(()), cache: Mutex::new(None) }
    }

    pub fn exists(&self) -> bool {
        self.path.exists()
    }

    fn locked<T>(&self, f: impl FnOnce() -> Result<T, AdminError>) -> Result<T, AdminError> {
        let _g = self.mutex.lock().unwrap();
        let lock_path = self.path.with_file_name(format!(
            "{}.lock",
            self.path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()
        ));
        let file = fs::OpenOptions::new().write(true).create(true).truncate(false).mode(0o600).open(lock_path)?;
        unsafe {
            libc::flock(file.as_raw_fd(), libc::LOCK_EX);
        }
        let out = f();
        drop(file);
        out
    }

    pub fn load(&self) -> Result<Value, AdminError> {
        if !self.exists() {
            return Ok(json!({}));
        }
        let meta = fs::metadata(&self.path)?;
        use std::os::unix::fs::MetadataExt;
        let sig = (meta.mtime() as i128 * 1_000_000_000 + meta.mtime_nsec() as i128, meta.len());
        let mut cache = self.cache.lock().unwrap();
        if cache.as_ref().map(|c| c.0) != Some(sig) {
            let data: Value = serde_json::from_str(&fs::read_to_string(&self.path)?)?;
            *cache = Some((sig, data));
        }
        Ok(cache.as_ref().map(|c| c.1.clone()).filter(|v| !v.is_null()).unwrap_or_else(|| json!({})))
    }

    pub fn save(&self, data: &Value) -> Result<(), AdminError> {
        let payload = format!("{}\n", dumps_indent(data, 2, true));
        let dir = self.path.parent().unwrap_or(Path::new("."));
        let name = self.path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        let tmp = dir.join(format!(".{}.{}", name, token_hex(4)));
        let res = (|| -> std::io::Result<()> {
            let mut fh = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp)?;
            fh.write_all(payload.as_bytes())?;
            fh.sync_all()?;
            fs::rename(&tmp, &self.path)
        })();
        if tmp.exists() {
            let _ = fs::remove_file(&tmp);
        }
        *self.cache.lock().unwrap() = None;
        res.map_err(AdminError::from)
    }

    /// Create admin state if absent. Returns the one-time password if new.
    pub fn ensure_initialized(&self) -> Result<Option<String>, AdminError> {
        self.locked(|| {
            if self.exists() {
                return Ok(None);
            }
            let password = token_urlsafe(18);
            let (salt, digest) = hash_secret(&password, None);
            self.save(&json!({
                "admin": {"username": "admin", "salt": salt, "password_hash": digest, "cookie_secret": token_hex(32)},
                "roles": {"admin": ["**"], "public": ["Public/**"]},
                "clients": {},
                "created_at": now(),
            }))?;
            Ok(Some(password))
        })
    }

    pub fn authenticate_admin(&self, username: &str, password: &str) -> bool {
        let Ok(data) = self.load() else { return false };
        let admin = data.get("admin").cloned().unwrap_or(json!({}));
        let expected = admin.get("username").and_then(|v| v.as_str()).unwrap_or("admin");
        if username != expected {
            return false;
        }
        match (truthy_str(admin.get("salt")), truthy_str(admin.get("password_hash"))) {
            (Some(s), Some(d)) => check_secret(password, &s, &d),
            _ => false,
        }
    }

    pub fn cookie_secret(&self) -> Result<String, AdminError> {
        let admin = self.load()?.get("admin").cloned().unwrap_or(json!({}));
        if admin.as_object().map(|o| o.is_empty()).unwrap_or(true) {
            return Err(AdminError::NotInitialized(format!(
                "admin store is not initialized: {} (run 'cortex init')",
                self.path.display()
            )));
        }
        if let Some(s) = truthy_str(admin.get("cookie_secret")) {
            return Ok(s);
        }
        self.locked(|| {
            let mut data = self.load()?;
            let obj = data.as_object_mut().unwrap();
            let admin = obj.entry("admin").or_insert(json!({}));
            if truthy_str(admin.get("cookie_secret")).is_none() {
                admin["cookie_secret"] = json!(token_hex(32));
                let secret = admin["cookie_secret"].as_str().unwrap().to_string();
                self.save(&data)?;
                return Ok(secret);
            }
            Ok(admin["cookie_secret"].as_str().unwrap_or_default().to_string())
        })
    }

    pub fn roles(&self) -> Map<String, Value> {
        self.load().ok().and_then(|d| d.get("roles").and_then(|r| r.as_object().cloned())).unwrap_or_default()
    }

    pub fn add_role(&self, name: &str, scopes: &[String]) -> Result<(), AdminError> {
        let name = clean_name(name);
        let scopes: Vec<String> =
            scopes.iter().map(|s| py_strip(s).to_string()).filter(|s| !s.is_empty()).collect();
        if name.is_empty() {
            return Err(AdminError::Value("role name is required".into()));
        }
        if scopes.is_empty() {
            return Err(AdminError::Value("at least one scope is required".into()));
        }
        self.locked(|| {
            let mut data = self.load()?;
            let roles = data.as_object_mut().unwrap().entry("roles").or_insert(json!({}));
            roles[name.as_str()] = json!(scopes);
            self.save(&data)
        })
    }

    pub fn clients(&self) -> Map<String, Value> {
        self.load().ok().and_then(|d| d.get("clients").and_then(|r| r.as_object().cloned())).unwrap_or_default()
    }

    pub fn create_client(&self, name: &str, role: &str) -> Result<CreatedClient, AdminError> {
        let name = clean_name(name);
        if name.is_empty() {
            return Err(AdminError::Value("client name is required".into()));
        }
        let token = format!("ctx_{}", token_urlsafe(32));
        let (salt, digest) = hash_secret(&token, None);
        self.locked(|| {
            let mut data = self.load()?;
            let obj = data.as_object_mut().unwrap();
            let has_role = obj.entry("roles").or_insert(json!({})).get(role).is_some();
            if !has_role {
                return Err(AdminError::Value(format!("unknown role: {}", role)));
            }
            let clients = obj.entry("clients").or_insert(json!({}));
            clients[name.as_str()] = json!({
                "role": role,
                "salt": salt,
                "token_hash": digest,
                "token_prefix": py_prefix(&token, TOKEN_PREFIX_LEN),
                "created_at": now(),
            });
            self.save(&data)
        })?;
        Ok(CreatedClient { name, role: role.to_string(), token })
    }

    pub fn principal_for_token(&self, token: Option<&str>) -> Option<Principal> {
        let token = token.filter(|t| !t.is_empty())?;
        let data = self.load().ok()?;
        let roles = data.get("roles").cloned().unwrap_or(json!({}));
        let prefix = py_prefix(token, TOKEN_PREFIX_LEN);
        for (name, info) in data.get("clients").and_then(|c| c.as_object()).cloned().unwrap_or_default() {
            if info.get("token_prefix").and_then(|p| p.as_str()) != Some(prefix) {
                continue;
            }
            let (salt, digest) = (truthy_str(info.get("salt")), truthy_str(info.get("token_hash")));
            if let (Some(s), Some(d)) = (salt, digest) {
                if check_secret(token, &s, &d) {
                    let role = info.get("role").and_then(|r| r.as_str()).unwrap_or("");
                    return Some(Principal {
                        name,
                        scopes: str_list(roles.get(role)).into_iter().map(Scope::Glob).collect(),
                        ..Default::default()
                    });
                }
            }
        }
        None
    }

    pub fn principal_by_name(&self, name: &str) -> Option<Principal> {
        let data = self.load().ok()?;
        let info = data.get("clients")?.get(name)?;
        if info.as_object().map(|o| o.is_empty()).unwrap_or(true) {
            return None;
        }
        let role = info.get("role").and_then(|r| r.as_str()).unwrap_or("");
        let scopes = str_list(data.get("roles").and_then(|r| r.get(role)));
        Some(Principal { name: name.to_string(), scopes: scopes.into_iter().map(Scope::Glob).collect(), ..Default::default() })
    }
}
