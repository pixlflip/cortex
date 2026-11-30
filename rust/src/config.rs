//! Configuration loading (port of cortex.config).
//!
//! The config file is public-safe structure; secrets come from environment
//! variables referenced by name. Any string may use `${ENV_VAR}`. Relative
//! paths resolve next to the config file. Validation messages match the
//! Python service word for word.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use once_cell::sync::Lazy;
use regex::Regex;

use crate::scopes::Scope;
use crate::yaml::{self, Yaml};

#[derive(Debug, Clone)]
pub struct ConfigError(pub String);

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for ConfigError {}

fn cerr(msg: impl Into<String>) -> ConfigError {
    ConfigError(msg.into())
}

#[derive(Debug, Clone)]
pub struct GitConfig {
    pub enabled: bool,
    pub actor_name: String,
    pub actor_email: String,
}

impl Default for GitConfig {
    fn default() -> Self {
        GitConfig { enabled: true, actor_name: "cortex".into(), actor_email: "cortex@localhost".into() }
    }
}

#[derive(Debug, Clone)]
pub struct VaultConfig {
    pub path: PathBuf,
    pub git: GitConfig,
}

#[derive(Debug, Clone)]
pub struct SyncConfig {
    pub adapter: String,
    pub options: Yaml,
}

impl Default for SyncConfig {
    fn default() -> Self {
        SyncConfig { adapter: "none".into(), options: Yaml::Map(vec![]) }
    }
}

impl SyncConfig {
    pub fn option(&self, key: &str) -> Option<&Yaml> {
        self.options.get(key)
    }
    pub fn option_str(&self, key: &str) -> Option<String> {
        match self.options.get(key) {
            None | Some(Yaml::Null) => None,
            Some(v) => Some(v.py_str()),
        }
    }
}

#[derive(Debug, Clone)]
pub struct VaultsConfig {
    pub root: PathBuf,
    pub index_dir: PathBuf,
    pub template_dir: Option<PathBuf>,
    pub archive_dir: PathBuf,
    pub auto_provision: bool,
    pub sync: SyncConfig,
    pub sync_overrides: BTreeMap<String, SyncConfig>,
}

/// A named identity granted scoped access.
#[derive(Debug, Clone, Default)]
pub struct Principal {
    pub name: String,
    pub scopes: Vec<Scope>,
    pub token_env: Option<String>,
    pub token: Option<String>,
    /// None keeps the standalone read-scope fallback; Some([]) denies writes.
    pub write_scopes: Option<Vec<Scope>>,
    /// Present only for principals resolved from a user API token.
    pub token_scopes: Option<Vec<String>>,
    pub token_id: Option<i64>,
    pub agent_name: Option<String>,
}

impl Principal {
    pub fn new(name: impl Into<String>, scopes: Vec<Scope>) -> Self {
        Principal { name: name.into(), scopes, ..Default::default() }
    }
}

#[derive(Debug, Clone)]
pub struct AuthConfig {
    pub enabled: bool,
    pub local_principal: Option<String>,
    pub oauth_enabled: bool,
}

#[derive(Debug, Clone)]
pub struct AdminConfig {
    pub enabled: bool,
    pub path: PathBuf,
}

#[derive(Debug, Clone)]
pub struct DatabaseConfig {
    pub path: PathBuf,
}

#[derive(Debug, Clone)]
pub struct IndexConfig {
    pub enabled: bool,
    pub path: PathBuf,
    pub chunk_chars: i64,
    pub overlap: i64,
}

pub const SEARCH_MODES: [&str; 3] = ["auto", "lexical", "hybrid"];

#[derive(Debug, Clone)]
pub struct SemanticSearchConfig {
    pub enabled: bool,
    pub provider: String,
    pub base_url: String,
    pub model: String,
    pub api_key_env: Option<String>,
    pub api_key: Option<String>,
    pub allow_remote: bool,
    pub dimensions: Option<i64>,
    pub timeout_seconds: f64,
    pub batch_size: i64,
    pub rrf_k: i64,
    pub lexical_weight: f64,
    pub semantic_weight: f64,
    pub max_candidates: i64,
}

impl Default for SemanticSearchConfig {
    fn default() -> Self {
        SemanticSearchConfig {
            enabled: false,
            provider: "openai-compatible".into(),
            base_url: "http://127.0.0.1:11434/v1".into(),
            model: String::new(),
            api_key_env: None,
            api_key: None,
            allow_remote: false,
            dimensions: None,
            timeout_seconds: 30.0,
            batch_size: 32,
            rrf_k: 60,
            lexical_weight: 1.0,
            semantic_weight: 1.0,
            max_candidates: 200,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct SearchConfig {
    pub default_mode: String,
    pub semantic: SemanticSearchConfig,
}

#[derive(Debug, Clone)]
pub struct ServerConfig {
    pub transport: String,
    pub host: String,
    pub port: u16,
    pub path: String,
    pub public_url: Option<String>,
    pub allowed_hosts: Vec<String>,
    pub allowed_origins: Vec<String>,
    pub request_log: bool,
}

#[derive(Debug, Clone)]
pub struct LLMConfig {
    pub provider: String,
    pub model: String,
    pub api_key_env: Option<String>,
    pub api_key: Option<String>,
    pub base_url: Option<String>,
    pub options: Yaml,
}

#[derive(Debug, Clone)]
pub struct JanitorConfig {
    pub enabled: bool,
    pub dry_run: bool,
    pub interval_seconds: i64,
    pub allowed_paths: Vec<String>,
    pub forbidden_paths: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct LdapAttributeMap {
    pub username: String,
    pub display_name: String,
    pub email: String,
}

#[derive(Debug, Clone)]
pub struct LdapConfig {
    pub server_uri: String,
    pub starttls: bool,
    pub allow_insecure: bool,
    pub bind_dn: String,
    pub bind_password_env: String,
    pub bind_password: Option<String>,
    pub user_base_dn: String,
    pub user_filter: String,
    pub attributes: LdapAttributeMap,
    pub group_base_dn: String,
    pub group_filter: String,
    pub group_member_attr: String,
    /// Insertion-ordered LDAP group -> Cortex group.
    pub group_mappings: Vec<(String, String)>,
    pub jit_provisioning: bool,
}

#[derive(Debug, Clone)]
pub struct WritesConfig {
    pub enabled: bool,
}

#[derive(Debug, Clone)]
pub struct MessagingConfig {
    pub enabled: bool,
    pub max_body_bytes: i64,
    pub rate_per_minute: i64,
    pub retention_days: i64,
    pub max_wait_seconds: i64,
}

impl Default for MessagingConfig {
    fn default() -> Self {
        MessagingConfig {
            enabled: false,
            max_body_bytes: 16384,
            rate_per_minute: 60,
            retention_days: 30,
            max_wait_seconds: 60,
        }
    }
}

#[derive(Debug, Clone)]
pub struct MemoryPolicyConfig {
    pub audit_retention_days: i64,
    pub default_read_allow: bool,
    pub default_write_allow: bool,
}

impl Default for MemoryPolicyConfig {
    fn default() -> Self {
        MemoryPolicyConfig { audit_retention_days: 90, default_read_allow: true, default_write_allow: false }
    }
}

#[derive(Debug, Clone)]
pub struct CortexConfig {
    pub vault: VaultConfig,
    pub sync: SyncConfig,
    pub vaults: VaultsConfig,
    pub principals: Vec<Principal>,
    pub auth: AuthConfig,
    pub admin: AdminConfig,
    pub database: DatabaseConfig,
    pub index: IndexConfig,
    pub search: SearchConfig,
    pub server: ServerConfig,
    pub llm: LLMConfig,
    pub janitor: JanitorConfig,
    pub writes: WritesConfig,
    pub messaging: MessagingConfig,
    pub memory_policy: MemoryPolicyConfig,
    pub ldap: Option<LdapConfig>,
    /// Directory holding the config file (relative paths resolve here).
    pub base_dir: PathBuf,
}

impl CortexConfig {
    pub fn principal(&self, name: &str) -> Option<&Principal> {
        self.principals.iter().find(|p| p.name == name)
    }
}

// ---------------------------------------------------------------------------
// Python-like coercions over loaded YAML
// ---------------------------------------------------------------------------

/// `raw.get(key, {}) or {}` for a section that must be a mapping.
fn section<'a>(raw: &'a Yaml, key: &str) -> Result<Yaml, ConfigError> {
    match raw.get(key) {
        None => Ok(Yaml::Map(vec![])),
        Some(v) if !v.truthy() => Ok(Yaml::Map(vec![])),
        Some(v @ Yaml::Map(_)) => Ok(v.clone()),
        Some(_) => Err(cerr(format!("'{}' must be a mapping", key))),
    }
}

fn get_bool(m: &Yaml, key: &str, default: bool) -> bool {
    m.get(key).map(|v| v.truthy()).unwrap_or(default)
}

fn get_str(m: &Yaml, key: &str, default: &str) -> String {
    match m.get(key) {
        None => default.to_string(),
        Some(Yaml::Null) => "None".to_string(),
        Some(v) => v.py_str(),
    }
}

fn get_opt_str(m: &Yaml, key: &str) -> Option<String> {
    match m.get(key) {
        None | Some(Yaml::Null) => None,
        Some(v) => Some(v.py_str()),
    }
}

/// `int(value)`.
pub fn py_int(v: &Yaml) -> Option<i64> {
    match v {
        Yaml::Int(i) => i64::try_from(*i).ok(),
        Yaml::Bool(b) => Some(*b as i64),
        Yaml::Float(f) if f.is_finite() => Some(f.trunc() as i64),
        Yaml::Str(s) => s.trim().replace('_', "").parse().ok(),
        _ => None,
    }
}

/// `float(value)`.
pub fn py_float(v: &Yaml) -> Option<f64> {
    match v {
        Yaml::Int(i) => Some(*i as f64),
        Yaml::Bool(b) => Some(*b as i64 as f64),
        Yaml::Float(f) => Some(*f),
        Yaml::Str(s) => s.trim().parse().ok(),
        _ => None,
    }
}

fn get_int(m: &Yaml, key: &str, default: i64) -> Result<i64, ConfigError> {
    match m.get(key) {
        None => Ok(default),
        Some(v) => py_int(v).ok_or_else(|| cerr(format!("invalid integer for '{}'", key))),
    }
}

/// `list(raw.get(key, []) or [])` of strings.
fn get_str_list(m: &Yaml, key: &str) -> Vec<String> {
    match m.get(key) {
        Some(Yaml::Seq(items)) => items.iter().map(|v| v.py_str()).collect(),
        Some(Yaml::Str(s)) if !s.is_empty() => s.chars().map(|c| c.to_string()).collect(),
        _ => vec![],
    }
}

fn get_map(m: &Yaml, key: &str) -> Yaml {
    match m.get(key) {
        Some(v @ Yaml::Map(_)) => v.clone(),
        _ => Yaml::Map(vec![]),
    }
}

static ENV_PATTERN: Lazy<Regex> = Lazy::new(|| Regex::new(r"\$\{([A-Z0-9_]+)\}").unwrap());

fn interpolate(value: Yaml) -> Result<Yaml, ConfigError> {
    Ok(match value {
        Yaml::Str(s) => {
            let mut missing: Option<String> = None;
            let out = ENV_PATTERN.replace_all(&s, |c: &regex::Captures| {
                let name = &c[1];
                match std::env::var(name) {
                    Ok(v) => v,
                    Err(_) => {
                        missing.get_or_insert_with(|| name.to_string());
                        String::new()
                    }
                }
            });
            if let Some(name) = missing {
                return Err(cerr(format!("config references undefined env var ${{{}}}", name)));
            }
            Yaml::Str(out.into_owned())
        }
        Yaml::Map(entries) => Yaml::Map(
            entries
                .into_iter()
                .map(|(k, v)| Ok((k, interpolate(v)?)))
                .collect::<Result<_, ConfigError>>()?,
        ),
        Yaml::Seq(items) => {
            Yaml::Seq(items.into_iter().map(interpolate).collect::<Result<_, ConfigError>>()?)
        }
        other => other,
    })
}

/// Python's `Path.resolve()` (non-strict): absolute, symlinks resolved for
/// the existing prefix, `..` collapsed.
pub fn resolve_path(p: &Path) -> PathBuf {
    let abs = if p.is_absolute() {
        p.to_path_buf()
    } else {
        std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/")).join(p)
    };
    if let Ok(c) = std::fs::canonicalize(&abs) {
        return c;
    }
    // Lexically normalise, then canonicalise the longest existing prefix.
    let mut parts: Vec<std::ffi::OsString> = Vec::new();
    for comp in abs.components() {
        match comp {
            std::path::Component::RootDir | std::path::Component::Prefix(_) => {}
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                parts.pop();
            }
            std::path::Component::Normal(s) => parts.push(s.to_os_string()),
        }
    }
    let mut existing = PathBuf::from("/");
    let mut idx = 0;
    while idx < parts.len() {
        let next = existing.join(&parts[idx]);
        if next.exists() {
            existing = std::fs::canonicalize(&next).unwrap_or(next);
            idx += 1;
        } else {
            break;
        }
    }
    for part in &parts[idx..] {
        existing.push(part);
    }
    existing
}

fn resolve_dir(base: &Path, value: Option<&Yaml>, default: &str) -> PathBuf {
    let raw = match value {
        Some(Yaml::Null) | None => default.to_string(),
        Some(v) => v.py_str(),
    };
    let p = PathBuf::from(raw);
    if p.is_absolute() { p } else { resolve_path(&base.join(p)) }
}

// ---------------------------------------------------------------------------
// Builders
// ---------------------------------------------------------------------------

pub fn is_loopback_url(url_str: &str) -> bool {
    let host = match url::Url::parse(url_str) {
        Ok(u) => u.host_str().unwrap_or("").to_string(),
        Err(_) => String::new(),
    };
    let host = host.trim_matches(|c| c == '[' || c == ']').to_lowercase();
    if host == "localhost" || host.ends_with(".localhost") {
        return true;
    }
    match host.parse::<std::net::IpAddr>() {
        Ok(ip) => ip.is_loopback(),
        Err(_) => false,
    }
}

pub const EMBEDDING_PROVIDERS: [&str; 1] = ["openai-compatible"];

fn build_search(raw: Option<&Yaml>) -> Result<SearchConfig, ConfigError> {
    let raw = match raw {
        None => Yaml::Map(vec![]),
        Some(v) if !v.truthy() => Yaml::Map(vec![]),
        Some(v @ Yaml::Map(_)) => v.clone(),
        Some(_) => return Err(cerr("search must be a mapping")),
    };
    let mode = match raw.get("default_mode") {
        None => "auto".to_string(),
        Some(Yaml::Str(s)) => s.clone(),
        Some(other) => other.py_str() + "\u{0}",
    };
    if !SEARCH_MODES.contains(&mode.as_str()) {
        return Err(cerr(format!("search.default_mode must be one of {}", SEARCH_MODES.join(", "))));
    }
    let sem = match raw.get("semantic") {
        None => Yaml::Map(vec![]),
        Some(v) if !v.truthy() => Yaml::Map(vec![]),
        Some(v @ Yaml::Map(_)) => v.clone(),
        Some(_) => return Err(cerr("search.semantic must be a mapping")),
    };
    let d = SemanticSearchConfig::default();

    let number = |key: &str, default: f64, integer: bool, minimum: f64| -> Result<f64, ConfigError> {
        let value = sem.get(key);
        let n = match value {
            None => default,
            Some(Yaml::Bool(_)) => return Err(cerr(format!("search.semantic.{} must be a number", key))),
            Some(v) => {
                if integer {
                    py_int(v).map(|i| i as f64)
                } else {
                    py_float(v)
                }
                .ok_or_else(|| cerr(format!("search.semantic.{} must be a number", key)))?
            }
        };
        if n < minimum {
            let min = if integer { format!("{}", minimum as i64) } else { crate::pyfmt::float_repr(minimum) };
            // Python formats the minimum literal it was given (1 or 0).
            let min = if minimum.fract() == 0.0 { format!("{}", minimum as i64) } else { min };
            return Err(cerr(format!("search.semantic.{} must be at least {}", key, min)));
        }
        Ok(n)
    };

    let dimensions = match sem.get("dimensions") {
        None | Some(Yaml::Null) => None,
        Some(Yaml::Int(i)) if *i >= 1 => Some(*i as i64),
        Some(_) => return Err(cerr("search.semantic.dimensions must be a positive integer")),
    };
    let api_key_env = get_opt_str(&sem, "api_key_env");
    let cfg = SemanticSearchConfig {
        enabled: get_bool(&sem, "enabled", false),
        provider: get_str(&sem, "provider", &d.provider),
        base_url: get_str(&sem, "base_url", &d.base_url),
        model: match sem.get("model") {
            Some(v) if v.truthy() => v.py_str(),
            _ => String::new(),
        },
        api_key: api_key_env.as_ref().and_then(|e| std::env::var(e).ok()),
        api_key_env,
        allow_remote: get_bool(&sem, "allow_remote", false),
        dimensions,
        timeout_seconds: number("timeout_seconds", d.timeout_seconds, false, 1.0)?,
        batch_size: number("batch_size", d.batch_size as f64, true, 1.0)? as i64,
        rrf_k: number("rrf_k", d.rrf_k as f64, true, 1.0)? as i64,
        lexical_weight: number("lexical_weight", d.lexical_weight, false, 0.0)?,
        semantic_weight: number("semantic_weight", d.semantic_weight, false, 0.0)?,
        max_candidates: number("max_candidates", d.max_candidates as f64, true, 1.0)? as i64,
    };
    if cfg.enabled {
        if !EMBEDDING_PROVIDERS.contains(&cfg.provider.as_str()) {
            return Err(cerr(format!(
                "search.semantic.provider must be one of {}",
                EMBEDDING_PROVIDERS.join(", ")
            )));
        }
        if cfg.model.is_empty() {
            return Err(cerr("search.semantic.model is required when semantic search is enabled"));
        }
        let scheme = cfg.base_url.split(':').next().unwrap_or("").to_lowercase();
        if scheme != "http" && scheme != "https" {
            return Err(cerr("search.semantic.base_url must be an http(s) URL"));
        }
        if !is_loopback_url(&cfg.base_url) && !cfg.allow_remote {
            return Err(cerr(
                "search.semantic.base_url is not a loopback address; indexing would send note text to it. Set search.semantic.allow_remote: true to acknowledge.",
            ));
        }
    }
    if mode == "hybrid" && !cfg.enabled {
        return Err(cerr("search.default_mode: hybrid requires search.semantic.enabled"));
    }
    Ok(SearchConfig { default_mode: mode, semantic: cfg })
}

fn sync_from(m: &Yaml) -> SyncConfig {
    SyncConfig {
        adapter: get_str(m, "adapter", "none"),
        options: match m.get("options") {
            Some(v @ Yaml::Map(_)) => v.clone(),
            _ => Yaml::Map(vec![]),
        },
    }
}

fn build_messaging(raw: Option<&Yaml>) -> Result<MessagingConfig, ConfigError> {
    let raw = match raw {
        None => Yaml::Map(vec![]),
        Some(v) if !v.truthy() => Yaml::Map(vec![]),
        Some(v @ Yaml::Map(_)) => v.clone(),
        Some(_) => return Err(cerr("messaging must be a mapping")),
    };
    let enabled = match raw.get("enabled") {
        None => false,
        Some(Yaml::Bool(b)) => *b,
        Some(_) => return Err(cerr("messaging.enabled must be a boolean")),
    };
    let d = MessagingConfig::default();
    let mut vals = Vec::new();
    for (key, default) in [
        ("max_body_bytes", d.max_body_bytes),
        ("rate_per_minute", d.rate_per_minute),
        ("retention_days", d.retention_days),
        ("max_wait_seconds", d.max_wait_seconds),
    ] {
        let v = match raw.get(key) {
            None => default,
            Some(Yaml::Int(i)) if *i >= 1 && *i <= i64::MAX as i128 => *i as i64,
            Some(_) => return Err(cerr(format!("messaging.{} must be a positive integer", key))),
        };
        vals.push(v);
    }
    if vals[3] > 300 {
        return Err(cerr("messaging.max_wait_seconds must be at most 300"));
    }
    Ok(MessagingConfig {
        enabled,
        max_body_bytes: vals[0],
        rate_per_minute: vals[1],
        retention_days: vals[2],
        max_wait_seconds: vals[3],
    })
}

fn py_repr_str(s: &str) -> String {
    // repr() of a str: single quotes unless the text contains ' and not ".
    if s.contains('\'') && !s.contains('"') {
        format!("\"{}\"", s.replace('\\', "\\\\"))
    } else {
        format!("'{}'", s.replace('\\', "\\\\").replace('\'', "\\'"))
    }
}

fn build_ldap(raw: Option<&Yaml>) -> Result<Option<LdapConfig>, ConfigError> {
    let raw = match raw {
        None | Some(Yaml::Null) => return Ok(None),
        Some(v @ Yaml::Map(_)) => v.clone(),
        Some(_) => return Err(cerr("'ldap' must be a mapping")),
    };
    let attrs = match raw.get("attributes") {
        None => Yaml::Map(vec![]),
        Some(v) if !v.truthy() => Yaml::Map(vec![]),
        Some(v @ Yaml::Map(_)) => v.clone(),
        Some(_) => return Err(cerr("ldap.attributes must be a mapping")),
    };
    let attributes = LdapAttributeMap {
        username: get_str(&attrs, "username", "uid"),
        display_name: get_str(&attrs, "display_name", "cn"),
        email: get_str(&attrs, "email", "mail"),
    };
    let mappings = match raw.get("group_mappings") {
        None => vec![],
        Some(v) if !v.truthy() => vec![],
        Some(Yaml::Map(m)) => m.clone(),
        Some(_) => {
            return Err(cerr(
                "ldap.group_mappings must be a mapping of LDAP group (DN or name) -> Cortex group name",
            ))
        }
    };
    let mut group_mappings: Vec<(String, String)> = Vec::new();
    for (k, v) in mappings {
        let kg = k.py_str();
        let vg = if v.truthy() { v.py_str() } else { String::new() };
        if kg.trim().is_empty() || vg.trim().is_empty() {
            return Err(cerr(
                "ldap.group_mappings entries need a non-empty LDAP group and a non-empty Cortex group name",
            ));
        }
        let key = kg.trim().to_string();
        let val = vg.trim().to_string();
        if let Some(slot) = group_mappings.iter_mut().find(|(k, _)| *k == key) {
            slot.1 = val;
        } else {
            group_mappings.push((key, val));
        }
    }
    let bind_password_env = match raw.get("bind_password_env") {
        Some(v) if v.truthy() => v.py_str(),
        _ => String::new(),
    };
    if bind_password_env.is_empty() {
        return Err(cerr(
            "ldap.bind_password_env is required: the service-account password is supplied via an environment variable, never in the config file",
        ));
    }
    let bind_password = std::env::var(&bind_password_env).ok().filter(|s| !s.is_empty());
    if bind_password.is_none() {
        return Err(cerr(format!(
            "ldap.bind_password_env references '{}' but that env var is unset",
            bind_password_env
        )));
    }
    let str_or_empty = |key: &str| match raw.get(key) {
        Some(v) if v.truthy() => v.py_str(),
        _ => String::new(),
    };
    let cfg = LdapConfig {
        server_uri: str_or_empty("server_uri"),
        starttls: get_bool(&raw, "starttls", false),
        allow_insecure: get_bool(&raw, "allow_insecure", false),
        bind_dn: str_or_empty("bind_dn"),
        bind_password_env,
        bind_password,
        user_base_dn: str_or_empty("user_base_dn"),
        user_filter: get_str(&raw, "user_filter", "(uid={username})"),
        attributes,
        group_base_dn: str_or_empty("group_base_dn"),
        group_filter: get_str(&raw, "group_filter", "(objectClass=groupOfNames)"),
        group_member_attr: get_str(&raw, "group_member_attr", "member"),
        group_mappings,
        jit_provisioning: get_bool(&raw, "jit_provisioning", true),
    };
    if cfg.server_uri.is_empty() {
        return Err(cerr("ldap.server_uri is required"));
    }
    if !(cfg.server_uri.starts_with("ldap://") || cfg.server_uri.starts_with("ldaps://")) {
        return Err(cerr(format!(
            "ldap.server_uri must start with ldap:// or ldaps://: {}",
            py_repr_str(&cfg.server_uri)
        )));
    }
    let is_ldaps = cfg.server_uri.starts_with("ldaps://");
    if is_ldaps && cfg.starttls {
        return Err(cerr("ldap.starttls does not apply to an ldaps:// URI"));
    }
    if !is_ldaps && !cfg.starttls && !cfg.allow_insecure {
        return Err(cerr(
            "ldap binds carry user passwords: use ldaps:// or starttls: true (or set allow_insecure: true for a lab setup, at your own risk)",
        ));
    }
    if cfg.bind_dn.is_empty() {
        return Err(cerr("ldap.bind_dn (service account) is required"));
    }
    if cfg.user_base_dn.is_empty() {
        return Err(cerr("ldap.user_base_dn is required"));
    }
    if !cfg.user_filter.contains("{username}") {
        return Err(cerr(
            "ldap.user_filter must contain the {username} placeholder, e.g. (sAMAccountName={username})",
        ));
    }
    if !cfg.user_filter.starts_with('(') {
        return Err(cerr("ldap.user_filter must be a parenthesized LDAP filter"));
    }
    if !cfg.group_mappings.is_empty() && cfg.group_base_dn.is_empty() {
        return Err(cerr("ldap.group_mappings requires ldap.group_base_dn"));
    }
    if !cfg.group_base_dn.is_empty() && !cfg.group_filter.starts_with('(') {
        return Err(cerr("ldap.group_filter must be a parenthesized LDAP filter"));
    }
    Ok(Some(cfg))
}

fn principal_scope_list(v: Option<&Yaml>) -> Vec<Scope> {
    match v {
        Some(Yaml::Seq(items)) => items.iter().map(|s| Scope::Glob(s.py_str())).collect(),
        _ => vec![],
    }
}

fn build(raw: &Yaml, base_dir: &Path) -> Result<CortexConfig, ConfigError> {
    let vault_raw = section(raw, "vault")?;
    let vpath = PathBuf::from(get_str(&vault_raw, "path", "./vault"));
    let vault_path = if vpath.is_absolute() { vpath } else { resolve_path(&base_dir.join(vpath)) };
    let git_raw = get_map(&vault_raw, "git");
    let vault = VaultConfig {
        path: vault_path,
        git: GitConfig {
            enabled: get_bool(&git_raw, "enabled", true),
            actor_name: get_str(&git_raw, "actor_name", "cortex"),
            actor_email: get_str(&git_raw, "actor_email", "cortex@localhost"),
        },
    };
    let sync = sync_from(&section(raw, "sync")?);

    let vaults_raw = match raw.get("vaults") {
        None => Yaml::Map(vec![]),
        Some(v) if !v.truthy() => Yaml::Map(vec![]),
        Some(v @ Yaml::Map(_)) => v.clone(),
        Some(_) => return Err(cerr("'vaults' must be a mapping")),
    };
    let vaults_sync_raw = match vaults_raw.get("sync") {
        None => Yaml::Map(vec![]),
        Some(v) if !v.truthy() => Yaml::Map(vec![]),
        Some(v @ Yaml::Map(_)) => v.clone(),
        Some(_) => return Err(cerr("vaults.sync must be a mapping")),
    };
    let overrides_raw = match vaults_raw.get("sync_overrides") {
        None => vec![],
        Some(v) if !v.truthy() => vec![],
        Some(Yaml::Map(m)) => m.clone(),
        Some(_) => return Err(cerr("vaults.sync_overrides must be a mapping")),
    };
    let mut sync_overrides = BTreeMap::new();
    for (k, v) in overrides_raw {
        let (Yaml::Str(vault_id), Yaml::Map(_)) = (&k, &v) else {
            return Err(cerr("vaults.sync_overrides must map vault names to mappings"));
        };
        if let Some(opts) = v.get("options") {
            if opts.truthy() && !matches!(opts, Yaml::Map(_)) {
                return Err(cerr(format!("vaults.sync_overrides.{}.options must be a mapping", vault_id)));
            }
        }
        sync_overrides.insert(vault_id.clone(), sync_from(&v));
    }
    let template_dir = match vaults_raw.get("template_dir") {
        Some(v) if v.truthy() => Some(resolve_dir(base_dir, Some(v), "")),
        _ => None,
    };
    let vaults = VaultsConfig {
        root: resolve_dir(base_dir, vaults_raw.get("root"), "./data/vaults"),
        index_dir: resolve_dir(base_dir, vaults_raw.get("index_dir"), "./data/indexes"),
        template_dir,
        archive_dir: resolve_dir(base_dir, vaults_raw.get("archive_dir"), "./data/archive"),
        auto_provision: get_bool(&vaults_raw, "auto_provision", true),
        sync: sync_from(&vaults_sync_raw),
        sync_overrides,
    };

    let mut principals = Vec::new();
    if let Some(Yaml::Seq(items)) = raw.get("principals") {
        for p_raw in items {
            let name = match p_raw.get("name") {
                Some(v) if v.truthy() => v.py_str(),
                _ => return Err(cerr("each principal requires a 'name'")),
            };
            let token_env = get_opt_str(p_raw, "token_env").filter(|s| !s.is_empty());
            let mut token = None;
            if let Some(env) = &token_env {
                let v = std::env::var(env).ok().filter(|s| !s.is_empty());
                if v.is_none() {
                    return Err(cerr(format!(
                        "principal '{}' references token_env '{}' but that env var is unset",
                        name, env
                    )));
                }
                token = v;
            }
            let write_scopes = match p_raw.get("write_scopes") {
                None | Some(Yaml::Null) => None,
                Some(v) => Some(principal_scope_list(Some(v))),
            };
            principals.push(Principal {
                name,
                scopes: principal_scope_list(p_raw.get("scopes")),
                token_env,
                token,
                write_scopes,
                ..Default::default()
            });
        }
    }

    let auth_raw = section(raw, "auth")?;
    let auth = AuthConfig {
        enabled: get_bool(&auth_raw, "enabled", true),
        local_principal: get_opt_str(&auth_raw, "local_principal"),
        oauth_enabled: get_bool(&auth_raw, "oauth_enabled", false),
    };

    let admin_raw = section(raw, "admin")?;
    let apath = PathBuf::from(get_str(&admin_raw, "path", "./cortex.admin.json"));
    let admin = AdminConfig {
        enabled: get_bool(&admin_raw, "enabled", true),
        path: if apath.is_absolute() { apath } else { resolve_path(&base_dir.join(apath)) },
    };

    let db_raw = section(raw, "database")?;
    let dpath = PathBuf::from(get_str(&db_raw, "path", "./data/cortex.sqlite"));
    let database = DatabaseConfig {
        path: if dpath.is_absolute() { dpath } else { resolve_path(&base_dir.join(dpath)) },
    };

    let index_raw = section(raw, "index")?;
    let ipath = PathBuf::from(get_str(&index_raw, "path", "./cortex.index.sqlite"));
    let index = IndexConfig {
        enabled: get_bool(&index_raw, "enabled", true),
        path: if ipath.is_absolute() { ipath } else { resolve_path(&base_dir.join(ipath)) },
        chunk_chars: get_int(&index_raw, "chunk_chars", 1500)?,
        overlap: get_int(&index_raw, "overlap", 150)?,
    };

    let search = build_search(raw.get("search"))?;

    let server_raw = section(raw, "server")?;
    let server = ServerConfig {
        transport: get_str(&server_raw, "transport", "stdio"),
        host: get_str(&server_raw, "host", "127.0.0.1"),
        port: get_int(&server_raw, "port", 8765)? as u16,
        path: get_str(&server_raw, "path", "/mcp"),
        public_url: get_opt_str(&server_raw, "public_url"),
        allowed_hosts: get_str_list(&server_raw, "allowed_hosts"),
        allowed_origins: get_str_list(&server_raw, "allowed_origins"),
        request_log: get_bool(&server_raw, "request_log", false),
    };

    let llm_raw = section(raw, "llm")?;
    let api_key_env = get_opt_str(&llm_raw, "api_key_env").filter(|s| !s.is_empty());
    let llm = LLMConfig {
        provider: get_str(&llm_raw, "provider", "none"),
        model: get_str(&llm_raw, "model", ""),
        api_key: api_key_env.as_ref().and_then(|e| std::env::var(e).ok()),
        api_key_env,
        base_url: get_opt_str(&llm_raw, "base_url"),
        options: get_map(&llm_raw, "options"),
    };

    let jan_raw = section(raw, "janitor")?;
    let janitor = JanitorConfig {
        enabled: get_bool(&jan_raw, "enabled", false),
        dry_run: get_bool(&jan_raw, "dry_run", true),
        interval_seconds: get_int(&jan_raw, "interval_seconds", 3600)?,
        allowed_paths: get_str_list(&jan_raw, "allowed_paths"),
        forbidden_paths: get_str_list(&jan_raw, "forbidden_paths"),
    };

    let writes_raw = section(raw, "writes")?;
    let writes = WritesConfig { enabled: get_bool(&writes_raw, "enabled", false) };

    let messaging = build_messaging(raw.get("messaging"))?;

    let legacy = raw.get("gateway").cloned().unwrap_or(Yaml::Map(vec![]));
    let legacy = if legacy.truthy() { legacy } else { Yaml::Map(vec![]) };
    let policy_raw = raw.get("memory_policy").cloned().unwrap_or(Yaml::Map(vec![]));
    let policy_raw = if policy_raw.truthy() { policy_raw } else { Yaml::Map(vec![]) };
    if !matches!(legacy, Yaml::Map(_)) || !matches!(policy_raw, Yaml::Map(_)) {
        return Err(cerr("memory_policy and legacy gateway must be mappings"));
    }
    let pick = |key: &str| policy_raw.get(key).or_else(|| legacy.get(key)).cloned();
    let bool_value = |key: &str, default: bool| -> Result<bool, ConfigError> {
        match pick(key) {
            None => Ok(default),
            Some(Yaml::Bool(b)) => Ok(b),
            Some(_) => Err(cerr(format!("memory_policy.{} must be a boolean", key))),
        }
    };
    let default_read_allow = bool_value("default_read_allow", true)?;
    let default_write_allow = bool_value("default_write_allow", false)?;
    let audit_retention_days = match pick("audit_retention_days") {
        None => 90,
        Some(Yaml::Int(i)) if i >= 1 && i <= i64::MAX as i128 => i as i64,
        Some(_) => return Err(cerr("memory_policy.audit_retention_days must be a positive integer")),
    };
    let memory_policy = MemoryPolicyConfig { audit_retention_days, default_read_allow, default_write_allow };

    let ldap = build_ldap(raw.get("ldap"))?;

    let cfg = CortexConfig {
        vault,
        sync,
        vaults,
        principals,
        auth,
        admin,
        database,
        index,
        search,
        server,
        llm,
        janitor,
        writes,
        messaging,
        memory_policy,
        ldap,
        base_dir: base_dir.to_path_buf(),
    };
    validate(&cfg)?;
    Ok(cfg)
}

fn validate(cfg: &CortexConfig) -> Result<(), ConfigError> {
    for p in &cfg.principals {
        if p.name.starts_with("client:") {
            return Err(cerr(format!(
                "principal name {} is invalid: the 'client:' prefix is reserved for admin-store AI clients",
                py_repr_str(&p.name)
            )));
        }
        if p.name.starts_with("user:") {
            return Err(cerr(format!(
                "principal name {} is invalid: the 'user:' prefix is reserved for database user accounts",
                py_repr_str(&p.name)
            )));
        }
    }
    if let Some(lp) = &cfg.auth.local_principal {
        if !lp.is_empty() && cfg.principal(lp).is_none() {
            return Err(cerr(format!("auth.local_principal '{}' is not a defined principal", lp)));
        }
    }
    if cfg.server.transport == "http" && !cfg.auth.enabled {
        return Err(cerr("auth must be enabled for http transport (no public exposure unmapped)"));
    }
    if cfg.server.transport == "http"
        && !cfg.principals.iter().any(|p| p.token.is_some())
        && !cfg.admin.enabled
    {
        return Err(cerr(
            "http transport requires at least one principal with a token_env or admin.enabled; otherwise no client can authenticate.",
        ));
    }
    if cfg.auth.oauth_enabled && cfg.server.transport != "http" {
        return Err(cerr("auth.oauth_enabled requires server.transport: http"));
    }
    if cfg.server.transport != "stdio" && cfg.server.transport != "http" {
        return Err(cerr(format!("unknown server.transport '{}'", cfg.server.transport)));
    }
    if cfg.writes.enabled && !cfg.vault.git.enabled {
        return Err(cerr(
            "writes.enabled requires vault.git.enabled: every mutation must be a git commit (the audit trail and the only rollback mechanism), so enabling writes without git audit — which would allow unaudited, unrecoverable changes — is not permitted.",
        ));
    }
    if cfg.memory_policy.audit_retention_days < 1 {
        return Err(cerr("memory_policy.audit_retention_days must be at least 1"));
    }
    Ok(())
}

fn expanduser(p: &str) -> PathBuf {
    if p == "~" || p.starts_with("~/") {
        if let Ok(home) = std::env::var("HOME") {
            return PathBuf::from(format!("{}{}", home, &p[1..]));
        }
    }
    PathBuf::from(p)
}

/// Load and validate a config file.
pub fn load_config(path: &str) -> Result<CortexConfig, ConfigError> {
    let cfg_path = expanduser(path);
    if !cfg_path.exists() {
        return Err(cerr(format!("config file not found: {}", cfg_path.display())));
    }
    let text = std::fs::read_to_string(&cfg_path)
        .map_err(|e| cerr(format!("cannot read config file {}: {}", cfg_path.display(), e)))?;
    let raw = yaml::safe_load(&text).map_err(|e| cerr(e.message))?;
    let raw = if raw.truthy() { raw } else { Yaml::Map(vec![]) };
    let Yaml::Map(mut entries) = raw else {
        return Err(cerr("config root must be a mapping"));
    };
    for (k, v) in entries.iter_mut() {
        if k.as_str() == Some("gateway") {
            if let Yaml::Map(g) = v {
                g.retain(|(gk, _)| {
                    matches!(gk.as_str(), Some("default_read_allow" | "default_write_allow" | "audit_retention_days"))
                });
            }
        }
    }
    let raw = interpolate(Yaml::Map(entries))?;
    let base = resolve_path(&cfg_path).parent().map(Path::to_path_buf).unwrap_or_else(|| PathBuf::from("/"));
    build(&raw, &base)
}

/// Build a config from YAML text (tests and `cortex check`).
pub fn load_config_str(text: &str, base_dir: &Path) -> Result<CortexConfig, ConfigError> {
    let raw = yaml::safe_load(text).map_err(|e| cerr(e.message))?;
    let raw = if raw.truthy() { raw } else { Yaml::Map(vec![]) };
    if !matches!(raw, Yaml::Map(_)) {
        return Err(cerr("config root must be a mapping"));
    }
    build(&interpolate(raw)?, base_dir)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn example_config_loads() {
        let text = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../cortex.example.yaml")).unwrap();
        let cfg = load_config_str(&text, Path::new("/tmp/x")).unwrap();
        assert_eq!(cfg.server.port, 8765);
        assert_eq!(cfg.principals[0].name, "local");
        assert_eq!(cfg.search.default_mode, "auto");
        assert_eq!(cfg.vaults.root, PathBuf::from("/tmp/x/data/vaults"));
    }

    #[test]
    fn validation_messages() {
        let e = load_config_str("messaging: {max_wait_seconds: 301}", Path::new("/tmp")).unwrap_err();
        assert_eq!(e.0, "messaging.max_wait_seconds must be at most 300");
        let e = load_config_str("principals: [{name: 'user:x'}]", Path::new("/tmp")).unwrap_err();
        assert!(e.0.starts_with("principal name 'user:x' is invalid"));
        let e = load_config_str("search: {semantic: {batch_size: 0}}", Path::new("/tmp")).unwrap_err();
        assert_eq!(e.0, "search.semantic.batch_size must be at least 1");
    }
}
