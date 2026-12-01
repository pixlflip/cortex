//! The `/api/v1` JSON surface (port of cortex.api and cortex.api_routes):
//! headless account, policy and vault endpoints on the MCP server's app.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use super::util::*;
use crate::access::{VaultAccessError, VaultAccessResolver, VaultGrant};
use crate::auth::compare_digest;
use crate::config::{CortexConfig, Principal};
use crate::db::{DbError, Row, RowExt};
use crate::ldap::{DirectoryService, LdapError};
use crate::memory_policy::{memory_tool_ids, PermissionResolver};
use crate::recall::{recall_hits, resolve_mode, RecallError, SemanticRetrieval};
use crate::scopes::{filter_paths, path_allowed};
use crate::users::{IdentityError, IdentityService};
use crate::vault::{canonical_asset_path, canonical_note_path};
use crate::vaults::{VaultBundle, VaultManager, VaultManagerError};
use crate::yaml::Yaml;

pub const API_PREFIX: &str = "/api/v1";
const SESSION_COOKIE: &str = "cortex_session";
const CSRF_HEADER: &str = "x-cortex-csrf";
const UNAUTHENTICATED: &str = "authentication required";
const BAD_LOGIN: &str = "invalid username or password";
const NOT_FOUND: &str = "not found";

/// Everything a handler can fail with; rendered by [`ApiV1::dispatch`].
#[derive(Debug)]
pub enum ApiErr {
    Api(u16, &'static str, String),
    Identity(IdentityError),
    Access,
    VaultManager(String),
    Ldap,
    Internal(String),
}

type ApiResult<T> = Result<T, ApiErr>;

fn api(status: u16, code: &'static str, message: impl Into<String>) -> ApiErr {
    ApiErr::Api(status, code, message.into())
}

fn unauthenticated() -> ApiErr {
    api(401, "unauthenticated", UNAUTHENTICATED)
}

fn not_found() -> ApiErr {
    api(404, "not_found", NOT_FOUND)
}

fn invalid(message: impl Into<String>) -> ApiErr {
    api(400, "invalid_request", message)
}

impl From<IdentityError> for ApiErr {
    fn from(e: IdentityError) -> Self {
        ApiErr::Identity(e)
    }
}
impl From<DbError> for ApiErr {
    fn from(e: DbError) -> Self {
        ApiErr::Identity(e.into())
    }
}
impl From<VaultAccessError> for ApiErr {
    fn from(_: VaultAccessError) -> Self {
        ApiErr::Access
    }
}
impl From<VaultManagerError> for ApiErr {
    fn from(e: VaultManagerError) -> Self {
        ApiErr::VaultManager(e.to_string())
    }
}
impl From<LdapError> for ApiErr {
    fn from(e: LdapError) -> Self {
        match e {
            LdapError::Identity(i) => ApiErr::Identity(i),
            _ => ApiErr::Ldap,
        }
    }
}
impl From<crate::memory_policy::PolicyError> for ApiErr {
    fn from(e: crate::memory_policy::PolicyError) -> Self {
        ApiErr::Internal(e.to_string())
    }
}
impl From<crate::gitlog::GitError> for ApiErr {
    fn from(e: crate::gitlog::GitError) -> Self {
        ApiErr::Internal(e.to_string())
    }
}

pub fn error_response(status: u16, code: &str, message: &str) -> Resp {
    json(status, &json!({"error": {"code": code, "message": message}}))
}

/// The resolved caller of one request.
struct ApiIdentity {
    user: Row,
    via: &'static str,
    principal: Option<Principal>,
}

impl ApiIdentity {
    fn username(&self) -> String {
        self.user.str("username").unwrap_or("").to_string()
    }
    fn is_admin(&self) -> bool {
        self.user.flag("is_admin") && !self.user.flag("disabled")
    }
    fn subject(&self) -> String {
        format!("user:{}", self.username())
    }
}

/// Fixed-window failure throttle for the login route.
pub struct LoginRateLimiter {
    max_failures: usize,
    window: f64,
    failures: Mutex<HashMap<String, Vec<Instant>>>,
}

impl Default for LoginRateLimiter {
    fn default() -> Self {
        LoginRateLimiter { max_failures: 5, window: 300.0, failures: Mutex::new(HashMap::new()) }
    }
}

impl LoginRateLimiter {
    fn blocked(&self, key: &str) -> bool {
        let key = key.to_lowercase();
        let mut map = self.failures.lock().unwrap();
        let stamps: Vec<Instant> =
            map.get(&key).map(|v| v.iter().filter(|t| t.elapsed().as_secs_f64() < self.window).cloned().collect()).unwrap_or_default();
        let n = stamps.len();
        if stamps.is_empty() {
            map.remove(&key);
        } else {
            map.insert(key, stamps);
        }
        n >= self.max_failures
    }
    fn record_failure(&self, key: &str) {
        self.failures.lock().unwrap().entry(key.to_lowercase()).or_default().push(Instant::now());
    }
    fn reset(&self, key: &str) {
        self.failures.lock().unwrap().remove(&key.to_lowercase());
    }
}

pub struct ApiV1 {
    pub config: Arc<CortexConfig>,
    pub identity: Arc<IdentityService>,
    pub secure_cookies: bool,
    throttle: LoginRateLimiter,
    vault_manager: Arc<VaultManager>,
    vault_access: VaultAccessResolver,
    permissions: PermissionResolver,
    semantic: Option<SemanticRetrieval>,
}

/// Request-scoped state the access log reads.
pub struct Ctx {
    pub subject: String,
}

type Handler = fn(&ApiV1, &Req, &mut Ctx) -> ApiResult<Resp>;

/// `(path pattern, methods, handler)`; `{name}` matches one segment and
/// `{name:path}` the rest of the path.
pub fn specs() -> Vec<(String, &'static [&'static str], Handler)> {
    let p = API_PREFIX;
    let mut v: Vec<(String, &'static [&'static str], Handler)> = vec![
        (format!("{p}/auth/login"), &["POST"], ApiV1::login),
        (format!("{p}/auth/logout"), &["POST"], ApiV1::logout),
        (format!("{p}/auth/me"), &["GET"], ApiV1::me),
        (format!("{p}/users"), &["GET", "POST"], ApiV1::users_collection),
        (format!("{p}/users/{{username}}"), &["GET", "PATCH", "DELETE"], ApiV1::user_item),
        (format!("{p}/groups"), &["GET", "POST"], ApiV1::groups_collection),
        (format!("{p}/groups/{{name}}"), &["PATCH", "DELETE"], ApiV1::group_item),
        (format!("{p}/groups/{{name}}/members"), &["POST"], ApiV1::group_members),
        (format!("{p}/groups/{{name}}/members/{{username}}"), &["DELETE"], ApiV1::group_member_item),
        (format!("{p}/tokens"), &["GET", "POST"], ApiV1::tokens_collection),
        (format!("{p}/tokens/{{token_id}}"), &["DELETE"], ApiV1::token_item),
        (format!("{p}/ldap/sync"), &["POST"], ApiV1::ldap_sync),
        (format!("{p}/ldap/status"), &["GET", "PATCH"], ApiV1::ldap_status),
        (format!("{p}/admin/tokens"), &["GET"], ApiV1::admin_tokens),
        (format!("{p}/admin/vault-grants"), &["GET"], ApiV1::vault_grants_collection),
        (format!("{p}/admin/vault-grants/{{username}}/{{vault}}"), &["PUT", "DELETE"], ApiV1::vault_grant_item),
        (format!("{p}/vaults"), &["GET"], ApiV1::vaults_collection),
        (format!("{p}/vaults/{{vault}}/tree"), &["GET"], ApiV1::vault_tree),
        (format!("{p}/vaults/{{vault}}/search"), &["GET"], ApiV1::vault_search),
        (format!("{p}/vaults/{{vault}}/tags"), &["GET"], ApiV1::vault_tags),
        (format!("{p}/vaults/{{vault}}/links/{{path:path}}"), &["GET"], ApiV1::vault_links),
        (format!("{p}/vaults/{{vault}}/notes/{{path:path}}"), &["GET"], ApiV1::vault_note),
        (format!("{p}/vaults/{{vault}}/assets/{{path:path}}"), &["GET"], ApiV1::vault_asset),
        (format!("{p}/admin/vaults/{{vault}}/{{action}}"), &["POST"], ApiV1::admin_vault_action),
        (format!("{p}/audit/commits"), &["GET"], ApiV1::commit_audit),
        (format!("{p}/audit/tools"), &["GET"], ApiV1::tool_audit),
        (format!("{p}/admin/permissions"), &["GET", "POST"], ApiV1::tool_permissions),
        (format!("{p}/admin/permissions/{{permission_id}}"), &["DELETE"], ApiV1::tool_permission_item),
        (format!("{p}/admin/janitor"), &["GET"], ApiV1::janitor_status),
    ];
    v.shrink_to_fit();
    v
}

// -- body / query parsing -------------------------------------------------------

fn json_body(req: &Req) -> ApiResult<Map<String, Value>> {
    match serde_json::from_slice::<Value>(&req.body) {
        Ok(Value::Object(m)) => Ok(m),
        _ => Err(invalid("request body must be a JSON object")),
    }
}

fn str_field(body: &Map<String, Value>, name: &str, required: bool) -> ApiResult<Option<String>> {
    match body.get(name) {
        None | Some(Value::Null) => {
            if required {
                Err(invalid(format!("'{name}' is required")))
            } else {
                Ok(None)
            }
        }
        Some(Value::String(s)) if !crate::pyfmt::py_strip(s).is_empty() => Ok(Some(s.clone())),
        Some(_) => Err(invalid(format!("'{name}' must be a non-empty string"))),
    }
}

fn req_str(body: &Map<String, Value>, name: &str) -> ApiResult<String> {
    Ok(str_field(body, name, true)?.unwrap())
}

fn bool_field(body: &Map<String, Value>, name: &str) -> ApiResult<Option<bool>> {
    match body.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(*b)),
        Some(_) => Err(invalid(format!("'{name}' must be a boolean"))),
    }
}

fn scopes_field(body: &Map<String, Value>, name: &str) -> ApiResult<Option<Vec<String>>> {
    match body.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Array(items)) if items.iter().all(|s| s.as_str().map(|s| !s.is_empty()).unwrap_or(false)) => {
            Ok(Some(items.iter().map(|s| s.as_str().unwrap().to_string()).collect()))
        }
        Some(_) => Err(invalid(format!("'{name}' must be a list of non-empty strings"))),
    }
}

/// Python `int(str)` for a query value.
fn py_int(raw: &str) -> Option<i64> {
    let t = raw.trim().replace('_', "");
    if raw.trim().starts_with('_') || raw.trim().ends_with('_') || raw.contains("__") {
        return None;
    }
    t.parse::<i64>().ok()
}

fn query_int(req: &Req, name: &str, default: i64, min: i64, max: i64) -> ApiResult<i64> {
    let raw = req.query_get(name).unwrap_or_else(|| default.to_string());
    let v = py_int(&raw).ok_or_else(|| invalid(format!("'{name}' must be an integer")))?;
    Ok(v.min(max).max(min))
}

/// `datetime.fromisoformat(s).timestamp()` (naive values are local time).
pub fn iso_timestamp(s: &str) -> Option<i64> {
    use chrono::{DateTime, Local, NaiveDate, NaiveDateTime, TimeZone};
    let s = s.trim_end().replace('Z', "+00:00");
    let s = s.trim();
    let normalized = if s.len() > 10 && s.as_bytes()[10] == b' ' { format!("{}T{}", &s[..10], &s[11..]) } else { s.to_string() };
    for f in ["%Y-%m-%dT%H:%M:%S%.f%:z", "%Y-%m-%dT%H:%M%:z", "%Y-%m-%dT%H%:z", "%Y-%m-%dT%H:%M:%S%.f%z", "%Y-%m-%dT%H:%M%z"] {
        if let Ok(dt) = DateTime::parse_from_str(&normalized, f) {
            return Some(dt.timestamp());
        }
    }
    for f in ["%Y-%m-%dT%H:%M:%S%.f", "%Y-%m-%dT%H:%M", "%Y-%m-%dT%H"] {
        if let Ok(dt) = NaiveDateTime::parse_from_str(&normalized, f) {
            return Local.from_local_datetime(&dt).earliest().map(|d| d.timestamp());
        }
    }
    if normalized.len() == 10 {
        if let Ok(d) = NaiveDate::parse_from_str(&normalized, "%Y-%m-%d") {
            return Local.from_local_datetime(&d.and_hms_opt(0, 0, 0)?).earliest().map(|d| d.timestamp());
        }
    }
    None
}

fn query_time(req: &Req, name: &str) -> ApiResult<Option<i64>> {
    let Some(raw) = req.query_get(name).filter(|r| !r.is_empty()) else { return Ok(None) };
    let err = || invalid(format!("'{name}' must be ISO-8601 or Unix seconds"));
    if raw.chars().all(|c| c.is_ascii_digit()) {
        return raw.parse::<i64>().map(Some).map_err(|_| err());
    }
    iso_timestamp(&raw).map(Some).ok_or_else(err)
}

fn json_list(v: Option<&Value>) -> Option<Vec<Value>> {
    let s = v.and_then(|v| v.as_str()).filter(|s| !s.is_empty())?;
    match serde_json::from_str::<Value>(s) {
        Ok(Value::Array(a)) => Some(a),
        _ => Some(vec![]),
    }
}

fn get(row: &Row, key: &str) -> Value {
    row.get(key).cloned().unwrap_or(Value::Null)
}

fn ok(v: Value) -> ApiResult<Resp> {
    Ok(json(200, &v))
}

fn no_content() -> ApiResult<Resp> {
    Ok(empty(204))
}

fn fm_tags(fm: &Yaml) -> Vec<String> {
    match fm.get("tags") {
        None => vec![],
        Some(Yaml::Str(s)) => vec![s.clone()],
        Some(Yaml::Seq(items)) => items.iter().map(|v| v.py_str()).collect(),
        Some(Yaml::Map(m)) => m.iter().map(|(k, _)| k.py_str()).collect(),
        Some(Yaml::Null) => vec![],
        Some(other) => vec![other.py_str()],
    }
}

fn stem(path: &str) -> String {
    let name = path.rsplit('/').next().unwrap_or(path);
    match name.rfind('.') {
        Some(i) if i > 0 => name[..i].to_string(),
        _ => name.to_string(),
    }
}

// Python's `(?<![\w/])#([A-Za-z0-9_/-]+)`, without the lookbehind. fancy_regex
// needs its backtracking VM for the lookbehind, which exceeds its backtrack
// limit on large notes (~1 MB); its `captures_iter` then yields the same `Err`
// forever without advancing, so `.flatten()` spun a request at 100% CPU. The
// linear-time `regex` crate plus a check of the preceding char is equivalent:
// a tag body cannot contain `#`, so a rejected match never hides a valid one.
static INLINE_TAG: once_cell::sync::Lazy<regex::Regex> =
    once_cell::sync::Lazy::new(|| regex::Regex::new(r"#([A-Za-z0-9_/-]+)").unwrap());
static TAG_BLOCKER: once_cell::sync::Lazy<regex::Regex> =
    once_cell::sync::Lazy::new(|| regex::Regex::new(r"^[\w/]$").unwrap());

fn inline_tags(body: &str) -> Vec<String> {
    INLINE_TAG
        .captures_iter(body)
        .filter(|c| {
            let start = c.get(0).map_or(0, |m| m.start());
            match body[..start].chars().next_back() {
                Some(prev) => !TAG_BLOCKER.is_match(prev.encode_utf8(&mut [0u8; 4])),
                None => true,
            }
        })
        .map(|c| c[1].to_string())
        .collect()
}
static WIKILINK: once_cell::sync::Lazy<regex::Regex> =
    once_cell::sync::Lazy::new(|| regex::Regex::new(r"!?(?:\[\[)([^\]|#]+)(?:#[^\]|]+)?(?:\|[^\]]+)?\]\]").unwrap());

fn link_targets(body: &str) -> Vec<String> {
    WIKILINK.captures_iter(body).map(|c| c[1].to_string()).collect()
}

impl ApiV1 {
    pub fn new(config: Arc<CortexConfig>, identity: Arc<IdentityService>, vault_manager: Arc<VaultManager>) -> Result<Self, String> {
        let base = config.server.public_url.clone().unwrap_or_else(|| format!("http://{}:{}", config.server.host, config.server.port));
        let vault_access = VaultAccessResolver::new(config.clone(), vault_manager.clone(), Some(identity.clone()));
        let permissions = PermissionResolver::new(config.clone(), Some(identity.clone()));
        let semantic = SemanticRetrieval::from_config(&config.search).map_err(|e| e.to_string())?;
        Ok(ApiV1 {
            secure_cookies: base.starts_with("https://"),
            config,
            identity,
            throttle: LoginRateLimiter::default(),
            vault_manager,
            vault_access,
            permissions,
            semantic,
        })
    }

    /// Run one handler with the exception → envelope mapping.
    pub fn dispatch(&self, handler: Handler, req: &Req) -> (Resp, String) {
        let mut ctx = Ctx { subject: "-".into() };
        let resp = match handler(self, req, &mut ctx) {
            Ok(r) => r,
            Err(ApiErr::Api(s, c, m)) => error_response(s, c, &m),
            Err(ApiErr::Identity(IdentityError::Authz(m))) => error_response(403, "forbidden", &m),
            Err(ApiErr::Identity(IdentityError::Value(m))) => error_response(400, "invalid_request", &m),
            Err(ApiErr::Identity(IdentityError::Vault(e))) => error_response(400, "invalid_request", &e.to_string()),
            Err(ApiErr::Access) => error_response(404, "not_found", NOT_FOUND),
            Err(ApiErr::VaultManager(m)) => error_response(400, "invalid_request", &m),
            Err(ApiErr::Ldap) => {
                tracing::warn!("directory failure on {} {}", req.method, req.path);
                error_response(503, "directory_unavailable", "directory unreachable; try again later")
            }
            Err(ApiErr::Identity(IdentityError::Db(e))) => {
                tracing::error!("unhandled error on {} {}: {e}", req.method, req.path);
                error_response(500, "internal_error", "internal server error")
            }
            Err(ApiErr::Internal(e)) => {
                tracing::error!("unhandled error on {} {}: {e}", req.method, req.path);
                error_response(500, "internal_error", "internal server error")
            }
        };
        (resp, ctx.subject)
    }

    // -- authentication ---------------------------------------------------------

    fn resolve_bearer(&self, token: &str) -> ApiResult<ApiIdentity> {
        let Some((principal, username)) = self.identity.resolve_api_token(Some(token))? else { return Err(unauthenticated()) };
        let user = self.identity.users.get_by_username(&username)?;
        match user {
            Some(u) if !u.flag("disabled") => Ok(ApiIdentity { user: u, via: "bearer", principal: Some(principal) }),
            _ => Err(unauthenticated()),
        }
    }

    fn origin_ok(&self, req: &Req) -> bool {
        let Some(origin) = req.header("origin").filter(|o| !o.is_empty()) else { return true };
        let origin = origin.trim_end_matches('/');
        if origin == "null" {
            return false;
        }
        let mut allowed: BTreeSet<String> = self.config.server.allowed_origins.iter().map(|o| o.trim_end_matches('/').to_string()).collect();
        if let Some(p) = self.config.server.public_url.as_ref().filter(|p| !p.is_empty()) {
            allowed.insert(p.trim_end_matches('/').to_string());
        }
        if let Some(host) = req.header("host").filter(|h| !h.is_empty()) {
            allowed.insert(format!("http://{host}"));
            allowed.insert(format!("https://{host}"));
        }
        allowed.contains(origin)
    }

    fn session_token(req: &Req) -> Option<String> {
        req.cookie(SESSION_COOKIE).filter(|c| !c.is_empty())
    }

    fn csrf_ok(&self, req: &Req) -> bool {
        if matches!(req.method.as_str(), "GET" | "HEAD" | "OPTIONS") {
            return true;
        }
        let token = Self::session_token(req);
        let presented = req.header(CSRF_HEADER).unwrap_or_default();
        match token {
            Some(t) if !presented.is_empty() => compare_digest(&presented, &IdentityService::csrf_token_for(&t)),
            _ => false,
        }
    }

    fn require_identity(&self, req: &Req, ctx: &mut Ctx, admin: bool) -> ApiResult<ApiIdentity> {
        let header = req.header("authorization").unwrap_or_default();
        let ident = if header.len() >= 7 && header.is_char_boundary(7) && header[..7].eq_ignore_ascii_case("bearer ") {
            self.resolve_bearer(crate::pyfmt::py_strip(&header[7..]))?
        } else {
            let Some(user) = self.identity.resolve_session(Self::session_token(req).as_deref())? else {
                return Err(unauthenticated());
            };
            if !matches!(req.method.as_str(), "GET" | "HEAD" | "OPTIONS") {
                if !self.origin_ok(req) {
                    return Err(api(403, "origin_forbidden", "cross-origin request refused"));
                }
                if !self.csrf_ok(req) {
                    return Err(api(403, "csrf_failed", format!("missing or invalid {CSRF_HEADER} header")));
                }
            }
            ApiIdentity { user, via: "session", principal: None }
        };
        ctx.subject = ident.subject();
        if admin && !ident.is_admin() {
            return Err(api(403, "forbidden", "this operation requires an admin"));
        }
        Ok(ident)
    }

    fn set_session_cookie(&self, resp: &mut Resp, token: &str) {
        let mut c = format!("{SESSION_COOKIE}={token}; HttpOnly; Max-Age={}; Path=/; SameSite=lax", self.identity.session_ttl);
        if self.secure_cookies {
            c.push_str("; Secure");
        }
        append_header(resp, "set-cookie", &c);
    }

    fn clear_session_cookie(resp: &mut Resp) {
        let now = chrono::Utc::now().format("%a, %d %b %Y %H:%M:%S GMT");
        append_header(resp, "set-cookie", &format!("{SESSION_COOKIE}=\"\"; expires={now}; Max-Age=0; Path=/; SameSite=lax"));
    }

    // -- serializers ---------------------------------------------------------------

    fn user_summary(&self, user: &Row) -> ApiResult<Value> {
        let groups: Vec<Value> =
            self.identity.groups.groups_for_user(user.i64("id").unwrap_or(0))?.iter().map(|g| get(g, "name")).collect();
        Ok(json!({
            "username": get(user, "username"),
            "display_name": get(user, "display_name"),
            "email": get(user, "email"),
            "auth_source": get(user, "auth_source"),
            "is_admin": user.flag("is_admin"),
            "disabled": user.flag("disabled"),
            "created_at": get(user, "created_at"),
            "last_login_at": get(user, "last_login_at"),
            "groups": groups,
        }))
    }

    fn group_summary(&self, group: &Row) -> ApiResult<Value> {
        let read = json_list(group.get("scopes_json")).unwrap_or_default();
        let write = match group.get("write_scopes_json") {
            None | Some(Value::Null) => read.clone(),
            Some(Value::String(s)) => match serde_json::from_str::<Value>(s) {
                Ok(Value::Array(a)) => a,
                _ => vec![],
            },
            Some(_) => vec![],
        };
        let members: Vec<Value> =
            self.identity.groups.members(group.i64("id").unwrap_or(0))?.iter().map(|u| get(u, "username")).collect();
        Ok(json!({
            "name": get(group, "name"),
            "source": get(group, "source"),
            "scopes": read,
            "write_scopes": write,
            "members": members,
            "created_at": get(group, "created_at"),
        }))
    }

    fn token_summary(row: &Row) -> Map<String, Value> {
        let mut m = Map::new();
        m.insert("id".into(), get(row, "id"));
        m.insert("name".into(), get(row, "name"));
        m.insert("token_prefix".into(), get(row, "token_prefix"));
        m.insert("scopes".into(), json_list(row.get("scopes_json")).map(Value::Array).unwrap_or(Value::Null));
        for k in ["created_at", "expires_at", "last_used_at", "revoked_at"] {
            m.insert(k.into(), get(row, k));
        }
        m
    }

    fn user_or_404(&self, username: &str) -> ApiResult<Row> {
        self.identity.get_user(username).map_err(|e| match e {
            IdentityError::Value(_) => not_found(),
            other => other.into(),
        })
    }

    fn group_or_404(&self, name: &str) -> ApiResult<Row> {
        self.identity.get_group(name).map_err(|e| match e {
            IdentityError::Value(_) => not_found(),
            other => other.into(),
        })
    }

    fn ldap_configured(&self) -> bool {
        self.identity.ldap.read().unwrap().is_some()
    }

    fn directory(&self) -> ApiResult<DirectoryService<'_>> {
        let cfg = self.identity.ldap.read().unwrap().clone();
        let Some(cfg) = cfg else { return Err(api(400, "ldap_not_configured", "LDAP is not configured")) };
        Ok(DirectoryService::new(&self.identity, cfg, None)?)
    }

    // -- auth endpoints ----------------------------------------------------------------

    fn login(&self, req: &Req, ctx: &mut Ctx) -> ApiResult<Resp> {
        let body = json_body(req)?;
        let username = req_str(&body, "username")?;
        match body.get("password") {
            Some(Value::String(p)) if !p.is_empty() => {}
            _ => return Err(invalid("'password' is required")),
        }
        let password = body["password"].as_str().unwrap();
        if self.throttle.blocked(&username) {
            return Err(api(429, "rate_limited", "too many failed logins; try again later"));
        }
        let result = if self.ldap_configured() {
            self.directory()?.login(&username, password)?
        } else {
            self.identity.login(&username, password)?
        };
        let Some(result) = result else {
            self.throttle.record_failure(&username);
            return Err(api(401, "invalid_credentials", BAD_LOGIN));
        };
        self.throttle.reset(&username);
        ctx.subject = format!("user:{}", result.user.str("username").unwrap_or(""));
        let mut resp = json(200, &json!({"user": self.user_summary(&result.user)?, "csrf_token": result.csrf_token}));
        self.set_session_cookie(&mut resp, &result.session_token);
        Ok(resp)
    }

    fn logout(&self, req: &Req, ctx: &mut Ctx) -> ApiResult<Resp> {
        let ident = self.require_identity(req, ctx, false)?;
        if ident.via != "session" {
            return Err(invalid("logout applies to session authentication"));
        }
        let mut resp = empty(204);
        self.identity.logout(Self::session_token(req).as_deref())?;
        Self::clear_session_cookie(&mut resp);
        Ok(resp)
    }

    fn me(&self, req: &Req, ctx: &mut Ctx) -> ApiResult<Resp> {
        let ident = self.require_identity(req, ctx, false)?;
        let mut payload = Map::new();
        payload.insert("user".into(), self.user_summary(&ident.user)?);
        payload.insert("auth".into(), json!(ident.via));
        if ident.via == "session" {
            let token = Self::session_token(req).unwrap_or_default();
            payload.insert("csrf_token".into(), json!(IdentityService::csrf_token_for(&token)));
        }
        ok(Value::Object(payload))
    }

    // -- admin: users ---------------------------------------------------------------------

    fn users_collection(&self, req: &Req, ctx: &mut Ctx) -> ApiResult<Resp> {
        let ident = self.require_identity(req, ctx, true)?;
        if req.method == "GET" {
            let users = self.identity.list_users()?.iter().map(|u| self.user_summary(u)).collect::<ApiResult<Vec<_>>>()?;
            return ok(json!({"users": users}));
        }
        let body = json_body(req)?;
        let username = req_str(&body, "username")?;
        let password = str_field(&body, "password", false)?;
        let display_name = str_field(&body, "display_name", false)?;
        let email = str_field(&body, "email", false)?;
        let is_admin = bool_field(&body, "is_admin")?.unwrap_or(false);
        let user = self.identity.create_user(
            &username,
            password.as_deref(),
            display_name.as_deref(),
            email.as_deref(),
            is_admin,
            Some(&ident.user),
        )?;
        Ok(json(201, &json!({"user": self.user_summary(&user)?})))
    }

    fn user_item(&self, req: &Req, ctx: &mut Ctx) -> ApiResult<Resp> {
        let ident = self.require_identity(req, ctx, true)?;
        let username = req.path_param("username");
        let user = self.user_or_404(&username)?;
        let uname = user.str("username").unwrap_or("").to_string();
        if req.method == "GET" {
            return ok(json!({"user": self.user_summary(&user)?}));
        }
        if req.method == "DELETE" {
            self.identity.delete_user(&uname, Some(&ident.user))?;
            return no_content();
        }
        let body = json_body(req)?;
        let allowed = ["display_name", "email", "is_admin", "disabled", "password"];
        let mut unknown: Vec<&String> = body.keys().filter(|k| !allowed.contains(&k.as_str())).collect();
        if !unknown.is_empty() {
            unknown.sort();
            let list = unknown.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(", ");
            return Err(invalid(format!("unknown field(s): {list}")));
        }
        let mut profile: Vec<(&str, Value)> = vec![];
        for f in ["display_name", "email"] {
            if body.contains_key(f) {
                profile.push((f, str_field(&body, f, false)?.map(Value::String).unwrap_or(Value::Null)));
            }
        }
        if !profile.is_empty() {
            self.identity.users.update(user.i64("id").unwrap_or(0), &profile)?;
        }
        if let Some(a) = bool_field(&body, "is_admin")? {
            self.identity.set_admin(&uname, a, Some(&ident.user))?;
        }
        match bool_field(&body, "disabled")? {
            Some(true) => {
                self.identity.disable_user(&uname, Some(&ident.user))?;
            }
            Some(false) => {
                self.identity.enable_user(&uname, Some(&ident.user))?;
            }
            None => {}
        }
        if let Some(pw) = str_field(&body, "password", false)? {
            self.identity.set_password(&uname, &pw, Some(&ident.user)).map_err(|e| match e {
                IdentityError::Value(m) => invalid(m),
                other => other.into(),
            })?;
        }
        ok(json!({"user": self.user_summary(&self.identity.get_user(&username)?)?}))
    }

    // -- admin: groups ------------------------------------------------------------------------

    fn groups_collection(&self, req: &Req, ctx: &mut Ctx) -> ApiResult<Resp> {
        let ident = self.require_identity(req, ctx, true)?;
        if req.method == "GET" {
            let groups = self.identity.list_groups()?.iter().map(|g| self.group_summary(g)).collect::<ApiResult<Vec<_>>>()?;
            return ok(json!({"groups": groups}));
        }
        let body = json_body(req)?;
        let name = req_str(&body, "name")?;
        let group = self.identity.create_group(
            &name,
            scopes_field(&body, "scopes")?,
            scopes_field(&body, "write_scopes")?,
            Some(&ident.user),
        )?;
        Ok(json(201, &json!({"group": self.group_summary(&group)?})))
    }

    fn group_item(&self, req: &Req, ctx: &mut Ctx) -> ApiResult<Resp> {
        let ident = self.require_identity(req, ctx, true)?;
        let group = self.group_or_404(&req.path_param("name"))?;
        let gname = group.str("name").unwrap_or("").to_string();
        if req.method == "DELETE" {
            self.identity.delete_group(&gname, Some(&ident.user))?;
            return no_content();
        }
        let body = json_body(req)?;
        let Some(scopes) = scopes_field(&body, "scopes")? else { return Err(invalid("'scopes' is required")) };
        let write = scopes_field(&body, "write_scopes")?;
        let group = self.identity.set_group_scopes(&gname, &scopes, write.as_deref(), Some(&ident.user))?;
        ok(json!({"group": self.group_summary(&group)?}))
    }

    fn group_members(&self, req: &Req, ctx: &mut Ctx) -> ApiResult<Resp> {
        let ident = self.require_identity(req, ctx, true)?;
        let group = self.group_or_404(&req.path_param("name"))?;
        let body = json_body(req)?;
        let username = req_str(&body, "username")?;
        let user = self.user_or_404(&username)?;
        let gname = group.str("name").unwrap_or("").to_string();
        let added = self.identity.add_to_group(user.str("username").unwrap_or(""), &gname, Some(&ident.user))?;
        ok(json!({"group": self.group_summary(&self.group_or_404(&gname)?)?, "added": added}))
    }

    fn group_member_item(&self, req: &Req, ctx: &mut Ctx) -> ApiResult<Resp> {
        let ident = self.require_identity(req, ctx, true)?;
        let group = self.group_or_404(&req.path_param("name"))?;
        let user = self.user_or_404(&req.path_param("username"))?;
        self.identity.remove_from_group(user.str("username").unwrap_or(""), group.str("name").unwrap_or(""), Some(&ident.user))?;
        no_content()
    }

    // -- self-service tokens ----------------------------------------------------------------------

    fn tokens_collection(&self, req: &Req, ctx: &mut Ctx) -> ApiResult<Resp> {
        let ident = self.require_identity(req, ctx, false)?;
        if req.method == "GET" {
            let rows = self.identity.list_tokens(&ident.username())?;
            let tokens: Vec<Value> = rows.iter().map(|r| Value::Object(Self::token_summary(r))).collect();
            return ok(json!({"tokens": tokens}));
        }
        let body = json_body(req)?;
        let name = req_str(&body, "name")?;
        let expires_in = match body.get("expires_in") {
            None | Some(Value::Null) => None,
            Some(Value::Number(n)) if n.is_i64() => n.as_i64(),
            Some(_) => return Err(invalid("'expires_in' must be an integer")),
        };
        let created = self.identity.mint_token(&ident.username(), &name, scopes_field(&body, "scopes")?, expires_in, Some(&ident.user))?;
        Ok(json(
            201,
            &json!({"id": created.id, "name": created.name, "token": created.token, "token_prefix": created.token_prefix}),
        ))
    }

    fn token_item(&self, req: &Req, ctx: &mut Ctx) -> ApiResult<Resp> {
        let ident = self.require_identity(req, ctx, false)?;
        let token_id = py_int(&req.path_param("token_id")).ok_or_else(not_found)?;
        let row = self.identity.tokens.get(token_id)?;
        match row {
            Some(r) if r.i64("user_id") == ident.user.i64("id") || ident.is_admin() => {}
            _ => return Err(not_found()),
        }
        self.identity.tokens.revoke(token_id)?;
        no_content()
    }

    // -- admin: LDAP --------------------------------------------------------------------------------

    fn ldap_sync(&self, req: &Req, ctx: &mut Ctx) -> ApiResult<Resp> {
        self.require_identity(req, ctx, true)?;
        if !self.ldap_configured() {
            return Err(api(400, "ldap_not_configured", "LDAP is not configured"));
        }
        let dry_run = matches!(req.query_get("dry_run").unwrap_or_default().to_lowercase().as_str(), "1" | "true" | "yes");
        let report = self.directory()?.sync(dry_run)?;
        ok(json!({
            "dry_run": report.dry_run,
            "changed": report.changed(),
            "added": report.added,
            "updated": report.updated,
            "disabled": report.disabled,
            "group_changes": report.group_changes,
            "skipped": report.skipped,
        }))
    }

    fn ldap_status(&self, req: &Req, ctx: &mut Ctx) -> ApiResult<Resp> {
        self.require_identity(req, ctx, true)?;
        if req.method == "PATCH" {
            if !self.ldap_configured() {
                return Err(api(400, "ldap_not_configured", "LDAP is not configured"));
            }
            let body = json_body(req)?;
            let mut unknown: Vec<&String> = body.keys().filter(|k| *k != "jit_provisioning" && *k != "group_mappings").collect();
            if !unknown.is_empty() {
                unknown.sort();
                let list = unknown.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(", ");
                return Err(invalid(format!("unknown field(s): {list}")));
            }
            let jit = bool_field(&body, "jit_provisioning")?;
            let mappings = match body.get("group_mappings") {
                None | Some(Value::Null) => None,
                Some(Value::Object(m))
                    if m.iter().all(|(k, v)| {
                        !crate::pyfmt::py_strip(k).is_empty() && v.as_str().map(|s| !crate::pyfmt::py_strip(s).is_empty()).unwrap_or(false)
                    }) =>
                {
                    Some(m.clone())
                }
                Some(_) => return Err(invalid("group_mappings must map non-empty LDAP group names to Cortex groups")),
            };
            let mut guard = self.identity.ldap.write().unwrap();
            let ldap = guard.as_mut().unwrap();
            let jit = jit.unwrap_or(ldap.jit_provisioning);
            let pairs: Vec<(String, String)> = match mappings {
                Some(m) => {
                    let mut out: Vec<(String, String)> = vec![];
                    for (k, v) in m {
                        let k = crate::pyfmt::py_strip(&k).to_string();
                        let v = crate::pyfmt::py_strip(v.as_str().unwrap()).to_string();
                        if let Some(slot) = out.iter_mut().find(|(ek, _)| *ek == k) {
                            slot.1 = v;
                        } else {
                            out.push((k, v));
                        }
                    }
                    out
                }
                None => ldap.group_mappings.clone(),
            };
            let mapping_obj: Map<String, Value> = pairs.iter().map(|(k, v)| (k.clone(), json!(v))).collect();
            self.identity.settings.set("ldap_policy", &json!({"jit_provisioning": jit, "group_mappings": mapping_obj}))?;
            ldap.jit_provisioning = jit;
            ldap.group_mappings = pairs;
        }
        let guard = self.identity.ldap.read().unwrap();
        let ldap = guard.as_ref();
        let mappings: Map<String, Value> =
            ldap.map(|l| l.group_mappings.iter().map(|(k, v)| (k.clone(), json!(v))).collect()).unwrap_or_default();
        ok(json!({
            "configured": ldap.is_some(),
            "jit_provisioning": ldap.map(|l| l.jit_provisioning).unwrap_or(false),
            "server_uri": ldap.map(|l| json!(l.server_uri)).unwrap_or(Value::Null),
            "group_mappings": mappings,
        }))
    }

    // -- policy -------------------------------------------------------------------------------------

    fn tool_permissions(&self, req: &Req, ctx: &mut Ctx) -> ApiResult<Resp> {
        let ident = self.require_identity(req, ctx, true)?;
        if req.method == "GET" {
            let mut preview = vec![];
            if let Some(name) = req.query_get("user").filter(|u| !u.is_empty()) {
                let user = self.user_or_404(&name)?;
                for tool in memory_tool_ids(&self.config) {
                    preview.push(self.permissions.explain(&user, &tool)?);
                }
            }
            return ok(json!({"permissions": self.identity.tool_permissions.list()?, "preview": preview}));
        }
        let body = json_body(req)?;
        let subject_type = req_str(&body, "subject_type")?;
        let subject_name = req_str(&body, "subject")?;
        let subject = match subject_type.as_str() {
            "user" => self.user_or_404(&subject_name)?,
            "group" => self.group_or_404(&subject_name)?,
            "token" => self.live_token_or_404(&subject_name)?,
            _ => return Err(invalid("subject_type must be user, group or token")),
        };
        if !matches!(body.get("server_id"), None | Some(Value::Null)) {
            return Err(invalid("upstream tool permissions are retired"));
        }
        let pattern = req_str(&body, "tool_pattern")?;
        if !(pattern == "*" || pattern.starts_with("cortex.")) {
            return Err(invalid("only Cortex memory tool patterns are supported"));
        }
        let effect = req_str(&body, "effect")?;
        let rule = self.identity.tool_permissions.set(
            &subject_type,
            subject.i64("id").unwrap_or(0),
            &pattern,
            &effect,
            ident.user.i64("id"),
        )?;
        Ok(json(201, &json!({"permission": rule})))
    }

    fn live_token_or_404(&self, subject: &str) -> ApiResult<Row> {
        let (username, name) = match subject.split_once('/') {
            Some((u, n)) if !u.is_empty() && !n.is_empty() => (u, n),
            _ => return Err(invalid("token subject must be '<username>/<token name>'")),
        };
        let user = self.user_or_404(username)?;
        let now = now_secs();
        let matches: Vec<Row> = self
            .identity
            .tokens
            .list_for_user(user.i64("id").unwrap_or(0))?
            .into_iter()
            .filter(|r| {
                r.str("name").unwrap_or("").to_lowercase() == name.to_lowercase()
                    && r.get("revoked_at").map(|v| v.is_null()).unwrap_or(true)
                    && r.i64("expires_at").map(|e| e > now).unwrap_or(true)
            })
            .collect();
        if matches.len() != 1 {
            return Err(not_found());
        }
        Ok(matches.into_iter().next().unwrap())
    }

    fn tool_permission_item(&self, req: &Req, ctx: &mut Ctx) -> ApiResult<Resp> {
        self.require_identity(req, ctx, true)?;
        let id = py_int(&req.path_param("permission_id")).ok_or_else(not_found)?;
        if !self.identity.tool_permissions.delete(id)? {
            return Err(not_found());
        }
        no_content()
    }

    fn tool_audit(&self, req: &Req, ctx: &mut Ctx) -> ApiResult<Resp> {
        let ident = self.require_identity(req, ctx, false)?;
        let mut user_id = if ident.is_admin() { None } else { ident.user.i64("id") };
        if ident.is_admin() {
            if let Some(u) = req.query_get("user").filter(|u| !u.is_empty()) {
                user_id = self.user_or_404(&u)?.i64("id");
            }
        }
        let filter = crate::db::repos::AuditFilter {
            user_id,
            server: req.query_get("server"),
            tool: req.query_get("tool"),
            decision: req.query_get("outcome"),
            since: query_time(req, "from")?,
            until: query_time(req, "to")?,
            limit: Some(query_int(req, "limit", 200, 1, 1000)?),
        };
        ok(json!({"calls": self.identity.tool_audit.list(&filter)?}))
    }

    fn admin_tokens(&self, req: &Req, ctx: &mut Ctx) -> ApiResult<Resp> {
        self.require_identity(req, ctx, true)?;
        let mut items: Vec<Map<String, Value>> = vec![];
        for user in self.identity.list_users()? {
            for row in self.identity.tokens.list_for_user(user.i64("id").unwrap_or(0))? {
                let mut item = Self::token_summary(&row);
                item.insert("owner".into(), get(&user, "username"));
                items.push(item);
            }
        }
        items.sort_by(|a, b| {
            let ka = (a["created_at"].as_i64().unwrap_or(0), a["id"].as_i64().unwrap_or(0));
            let kb = (b["created_at"].as_i64().unwrap_or(0), b["id"].as_i64().unwrap_or(0));
            kb.cmp(&ka)
        });
        ok(json!({"tokens": items}))
    }

    fn janitor_status(&self, req: &Req, ctx: &mut Ctx) -> ApiResult<Resp> {
        self.require_identity(req, ctx, true)?;
        let reports = self.identity.db.read(|c| {
            use crate::db::ConnExt;
            Ok(c.rows("SELECT * FROM janitor_reports ORDER BY created_at DESC LIMIT 100", &[])?)
        })?;
        let j = &self.config.janitor;
        ok(json!({
            "enabled": j.enabled,
            "dry_run": true,
            "configured_dry_run": j.dry_run,
            "interval_seconds": j.interval_seconds,
            "allowed_paths": j.allowed_paths,
            "forbidden_paths": j.forbidden_paths,
            "reports": reports,
        }))
    }

    // -- vault grants ---------------------------------------------------------------------------------

    fn require_grant_admin(&self, req: &Req, ctx: &mut Ctx) -> ApiResult<ApiIdentity> {
        let ident = self.require_identity(req, ctx, true)?;
        if ident.principal.as_ref().map(|p| p.token_scopes.is_some()).unwrap_or(false) {
            return Err(api(403, "forbidden", "grant administration requires an unrestricted admin credential"));
        }
        Ok(ident)
    }

    fn vault_grants_collection(&self, req: &Req, ctx: &mut Ctx) -> ApiResult<Resp> {
        let ident = self.require_grant_admin(req, ctx)?;
        ok(json!({"grants": self.identity.list_vault_grants(Some(&ident.user))?}))
    }

    fn vault_grant_item(&self, req: &Req, ctx: &mut Ctx) -> ApiResult<Resp> {
        let ident = self.require_grant_admin(req, ctx)?;
        let username = req.path_param("username");
        let vault = req.path_param("vault");
        self.user_or_404(&username)?;
        self.user_or_404(&vault)?;
        if req.method == "DELETE" {
            self.identity.revoke_vault_grant(&username, &vault, Some(&ident.user))?;
            return no_content();
        }
        let body = json_body(req)?;
        let keys: BTreeSet<&str> = body.keys().map(|k| k.as_str()).collect();
        if keys != BTreeSet::from(["read_scopes", "write_scopes"]) {
            return Err(invalid("read_scopes and write_scopes are required; no other fields allowed"));
        }
        let grant = self.identity.set_vault_grant(&username, &vault, &body["read_scopes"], &body["write_scopes"], Some(&ident.user))?;
        ok(json!({"grant": grant}))
    }

    // -- vault content ----------------------------------------------------------------------------------

    fn api_principal(&self, ident: &ApiIdentity) -> ApiResult<Principal> {
        match &ident.principal {
            Some(p) => Ok(p.clone()),
            None => self.identity.principal_for_username(&ident.username(), None)?.ok_or_else(unauthenticated),
        }
    }

    fn select_vault(&self, ident: &ApiIdentity, vault: &str) -> ApiResult<(Arc<VaultBundle>, Principal, VaultGrant)> {
        Ok(self.vault_access.select(&self.api_principal(ident)?, Some(vault), false)?)
    }

    fn vaults_collection(&self, req: &Req, ctx: &mut Ctx) -> ApiResult<Resp> {
        let ident = self.require_identity(req, ctx, false)?;
        let principal = self.api_principal(&ident)?;
        let mut items: Vec<Value> = vec![];
        let mut default_vault = Value::Null;
        for grant in self.vault_access.grants(&principal) {
            let Ok(bundle) = self.vault_manager.get(&grant.vault_id) else { continue };
            let notes = filter_paths(bundle.store.list_notes(), &grant.scopes);
            let stats = bundle.index.stats();
            let mut size: u64 = 0;
            for path in &notes {
                if let Ok(p) = bundle.store.resolve(path) {
                    if let Ok(m) = std::fs::metadata(&p) {
                        size += m.len();
                    }
                }
            }
            let whole = grant.relation != "explicit";
            let gate = |v: Value| if whole { v } else { Value::Null };
            let adapter = if whole {
                match self.vault_manager.sync_config_for(&grant.vault_id) {
                    Ok(c) => json!(c.adapter),
                    Err(e) => return Err(e.into()),
                }
            } else {
                Value::Null
            };
            if default_vault.is_null() && grant.vault_id == principal.name {
                default_vault = json!(grant.vault_id);
            }
            items.push(json!({
                "id": grant.vault_id,
                "relation": grant.relation,
                "scopes": grant.scopes.iter().map(|s| s.to_json()).collect::<Vec<_>>(),
                "write_scopes": grant.write_scopes.iter().map(|s| s.to_json()).collect::<Vec<_>>(),
                "note_count": notes.len(),
                "size_bytes": size,
                "head_commit": gate(json!(bundle.git.head())),
                "last_commit_iso": gate(json!(bundle.git.head_time())),
                "last_indexed_iso": gate(stats["last_indexed"].clone()),
                "index_note_count": gate(stats["note_count"].clone()),
                "sync_adapter": adapter,
            }));
        }
        ok(json!({"vaults": items, "default_vault": default_vault}))
    }

    fn vault_tree(&self, req: &Req, ctx: &mut Ctx) -> ApiResult<Resp> {
        let ident = self.require_identity(req, ctx, false)?;
        let (bundle, scoped, _) = self.select_vault(&ident, &req.path_param("vault"))?;
        #[derive(Default)]
        struct Folder {
            children: indexmap::IndexMap<String, Node>,
        }
        enum Node {
            Folder(Folder),
            Note(String),
        }
        let mut root = Folder::default();
        for path in filter_paths(bundle.store.list_notes(), &scoped.scopes) {
            let parts: Vec<&str> = path.split('/').collect();
            let mut node = &mut root;
            for part in &parts[..parts.len() - 1] {
                let entry = node.children.entry(part.to_string()).or_insert_with(|| Node::Folder(Folder::default()));
                node = match entry {
                    Node::Folder(f) => f,
                    Node::Note(_) => {
                        *entry = Node::Folder(Folder::default());
                        match entry {
                            Node::Folder(f) => f,
                            _ => unreachable!(),
                        }
                    }
                };
            }
            node.children.insert(parts[parts.len() - 1].to_string(), Node::Note(path.clone()));
        }
        fn freeze(name: &str, folder: &Folder) -> Value {
            let mut children: Vec<(bool, String, Value)> = folder
                .children
                .iter()
                .map(|(n, child)| match child {
                    Node::Folder(f) => (false, n.to_lowercase(), freeze(n, f)),
                    Node::Note(p) => (true, n.to_lowercase(), json!({"name": n, "type": "note", "path": p})),
                })
                .collect();
            children.sort_by(|a, b| (a.0, &a.1).cmp(&(b.0, &b.1)));
            json!({"name": name, "type": "folder", "children": children.into_iter().map(|c| c.2).collect::<Vec<_>>()})
        }
        ok(json!({"vault": bundle.vault_id, "tree": freeze("", &root)}))
    }

    fn vault_note(&self, req: &Req, ctx: &mut Ctx) -> ApiResult<Resp> {
        let ident = self.require_identity(req, ctx, false)?;
        let (bundle, scoped, _) = self.select_vault(&ident, &req.path_param("vault"))?;
        let path = match canonical_note_path(&req.path_param("path")) {
            Some(p) if path_allowed(&p, &scoped.scopes) => p,
            _ => return Err(not_found()),
        };
        let note = bundle.store.read_note(&path).map_err(|_| not_found())?;
        let file = bundle.store.resolve(&path).map_err(|_| not_found())?;
        let content = std::fs::read(&file).map_err(|_| not_found())?;
        let etag = format!("\"{}\"", hex::encode(Sha256::digest(&content)));
        if req.header("if-none-match").as_deref() == Some(etag.as_str()) {
            return Ok(with_headers(empty(304), &[("etag", &etag)]));
        }
        let mtime = std::fs::metadata(&file)
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let body = json!({
            "vault": bundle.vault_id,
            "path": path,
            "markdown": note.body,
            "raw": note.raw(),
            "frontmatter": note.fm().to_json(),
            "memory": crate::memory_lifecycle::inspect_memory_bytes(&content),
            "etag": etag,
            "modified_at": mtime,
        });
        Ok(with_headers(json(200, &body), &[("etag", &etag), ("cache-control", "private, no-cache")]))
    }

    fn vault_search(&self, req: &Req, ctx: &mut Ctx) -> ApiResult<Resp> {
        let ident = self.require_identity(req, ctx, false)?;
        let (bundle, scoped, _) = self.select_vault(&ident, &req.path_param("vault"))?;
        let query = req.query_get("q").unwrap_or_default();
        let query = crate::pyfmt::py_strip(&query).to_string();
        if query.is_empty() {
            return ok(json!({"results": []}));
        }
        let limit = query_int(req, "limit", 50, 1, 200)?;
        let historical = req.query_get("include_historical").unwrap_or_else(|| "false".into()).to_lowercase();
        if historical != "true" && historical != "false" {
            return Err(invalid("include_historical must be true or false"));
        }
        let hits = resolve_mode(req.query_get("mode").as_deref(), &self.config.search.default_mode)
            .and_then(|mode| {
                recall_hits(&bundle.store, &bundle.index, &query, &scoped.scopes, historical == "true", false, &mode, self.semantic.as_ref())
            })
            .map_err(|e| match e {
                RecallError::SemanticUnavailable(m) => api(409, "semantic_unavailable", m),
                RecallError::Value(m) => invalid(m),
            })?;
        let folder = req.query_get("folder").filter(|f| !f.is_empty());
        let tag = req.query_get("tag").filter(|t| !t.is_empty());
        let mut results: Vec<Value> = vec![];
        for hit in hits {
            if !path_allowed(&hit.path, &scoped.scopes) {
                continue;
            }
            if let Some(f) = &folder {
                if !hit.path.starts_with(&format!("{}/", f.trim_end_matches('/'))) {
                    continue;
                }
            }
            if let Some(t) = &tag {
                let Ok(note) = bundle.store.read_note(&hit.path) else { continue };
                let want = t.trim_start_matches('#');
                if !fm_tags(&note.fm()).iter().any(|v| v.trim_start_matches('#') == want) {
                    continue;
                }
            }
            let mut m = Map::new();
            m.insert("path".into(), json!(hit.path));
            m.insert("line".into(), json!(hit.line));
            m.insert("snippet".into(), json!(hit.snippet));
            m.insert("score".into(), json!(hit.score));
            m.insert("headings".into(), json!(hit.headings));
            m.insert("memory_state".into(), json!(hit.memory_state));
            m.insert("memory_warnings".into(), json!(hit.warnings));
            m.insert("retrieval_mode".into(), json!(hit.retrieval_mode));
            if hit.retrieval_mode == "hybrid" {
                m.insert("lexical_rank".into(), json!(hit.lexical_rank));
                m.insert("semantic_rank".into(), json!(hit.semantic_rank));
                m.insert("similarity".into(), json!(hit.similarity));
            }
            results.push(Value::Object(m));
        }
        results.truncate(limit as usize);
        ok(json!({"results": results}))
    }

    fn vault_asset(&self, req: &Req, ctx: &mut Ctx) -> ApiResult<Resp> {
        let ident = self.require_identity(req, ctx, false)?;
        let (bundle, scoped, _) = self.select_vault(&ident, &req.path_param("vault"))?;
        let path = match canonical_asset_path(&req.path_param("path")) {
            Some(p) if path_allowed(&p, &scoped.scopes) => p,
            _ => return Err(not_found()),
        };
        let resolved = bundle.store.resolve(&path).map_err(|_| not_found())?;
        if !resolved.is_file() {
            return Err(not_found());
        }
        let data = std::fs::read(&resolved).map_err(|_| not_found())?;
        let media = crate::mimetypes::guess_type(&path).unwrap_or("application/octet-stream");
        let inline = media.starts_with("image/") && media != "image/svg+xml";
        let name = path.rsplit('/').next().unwrap_or(&path);
        let ct = if media.starts_with("text/") { format!("{media}; charset=utf-8") } else { media.to_string() };
        let resp = raw(200, data, Some(&ct));
        Ok(with_headers(
            resp,
            &[
                ("content-disposition", &format!("{}; filename=\"{name}\"", if inline { "inline" } else { "attachment" })),
                ("content-security-policy", "default-src 'none'; sandbox"),
                ("x-content-type-options", "nosniff"),
                ("cache-control", "private, max-age=300"),
            ],
        ))
    }

    fn vault_tags(&self, req: &Req, ctx: &mut Ctx) -> ApiResult<Resp> {
        let ident = self.require_identity(req, ctx, false)?;
        let (bundle, scoped, _) = self.select_vault(&ident, &req.path_param("vault"))?;
        let mut tags: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for path in filter_paths(bundle.store.list_notes(), &scoped.scopes) {
            let Ok(note) = bundle.store.read_note(&path) else { continue };
            let mut found: BTreeSet<String> = fm_tags(&note.fm()).iter().map(|v| v.trim_start_matches('#').to_string()).collect();
            found.extend(inline_tags(&note.body));
            for t in found {
                if !t.is_empty() {
                    tags.entry(t).or_default().push(path.clone());
                }
            }
        }
        let list: Vec<Value> = tags
            .into_iter()
            .map(|(name, mut paths)| {
                paths.sort();
                json!({"name": name, "count": paths.len(), "paths": paths})
            })
            .collect();
        ok(json!({"tags": list}))
    }

    fn vault_links(&self, req: &Req, ctx: &mut Ctx) -> ApiResult<Resp> {
        let ident = self.require_identity(req, ctx, false)?;
        let (bundle, scoped, _) = self.select_vault(&ident, &req.path_param("vault"))?;
        let path = match canonical_note_path(&req.path_param("path")) {
            Some(p) if path_allowed(&p, &scoped.scopes) => p,
            _ => return Err(not_found()),
        };
        let visible = filter_paths(bundle.store.list_notes(), &scoped.scopes);
        let mut by_key: HashMap<String, String> = HashMap::new();
        for c in &visible {
            by_key.insert(c.to_lowercase(), c.clone());
            by_key.insert(stem(c).to_lowercase(), c.clone());
        }
        let note = bundle.store.read_note(&path).map_err(|_| not_found())?;
        let outbound: Vec<Value> = link_targets(&note.body)
            .into_iter()
            .map(|raw| {
                let target = crate::pyfmt::py_strip(&raw).to_string();
                let resolved =
                    by_key.get(&target.to_lowercase()).or_else(|| by_key.get(&format!("{target}.md").to_lowercase())).cloned();
                json!({"target": target, "broken": resolved.is_none(), "path": resolved})
            })
            .map(|v| json!({"target": v["target"], "path": v["path"], "broken": v["broken"]}))
            .collect();
        let aliases = [path.to_lowercase(), stem(&path).to_lowercase()];
        let mut inbound = vec![];
        for c in &visible {
            if *c == path {
                continue;
            }
            let Ok(n) = bundle.store.read_note(c) else { continue };
            if link_targets(&n.body).iter().any(|r| aliases.contains(&crate::pyfmt::py_strip(r).to_lowercase())) {
                inbound.push(c.clone());
            }
        }
        ok(json!({"path": path, "outbound": outbound, "inbound": inbound}))
    }

    fn admin_vault_action(&self, req: &Req, ctx: &mut Ctx) -> ApiResult<Resp> {
        self.require_identity(req, ctx, true)?;
        let vault = req.path_param("vault");
        match req.path_param("action").as_str() {
            "provision" => {
                let r = self.vault_manager.provision(&vault, true)?;
                ok(json!({"vault": r.vault_id, "created": r.created_dir, "initialized_git": r.initialized_git, "seeded": r.seeded, "commit": r.commit}))
            }
            "repair" => {
                let r = self.vault_manager.repair(&vault)?;
                ok(json!({"vault": r.vault_id, "initialized_git": r.initialized_git, "baseline_commit": r.baseline_commit, "indexed_notes": r.indexed_notes}))
            }
            "archive" => {
                let p = self.vault_manager.archive(&vault, None)?;
                ok(json!({"vault": vault, "archived": true, "archive": p.to_string_lossy()}))
            }
            _ => Err(not_found()),
        }
    }

    fn commit_audit(&self, req: &Req, ctx: &mut Ctx) -> ApiResult<Resp> {
        let ident = self.require_identity(req, ctx, false)?;
        let principal = self.api_principal(&ident)?;
        let vault_filter = req.query_get("vault").filter(|v| !v.is_empty());
        let actor_filter = req
            .query_get("user")
            .filter(|u| !u.is_empty())
            .or_else(|| req.query_get("actor"))
            .unwrap_or_default()
            .to_lowercase();
        let path_filter = req.query_get("path");
        let since = query_time(req, "from")?;
        let until = query_time(req, "to")?;
        let limit = query_int(req, "limit", 100, 1, 500)?;
        let mut events: Vec<Value> = vec![];
        for grant in self.vault_access.grants(&principal) {
            if !ident.is_admin() && grant.relation != "owner" {
                continue;
            }
            if let Some(v) = &vault_filter {
                if &grant.vault_id != v {
                    continue;
                }
            }
            let bundle = self.vault_manager.get(&grant.vault_id)?;
            for commit in bundle.git.log(limit, path_filter.as_deref().filter(|p| !p.is_empty()))? {
                if !actor_filter.is_empty()
                    && !commit.actor.to_lowercase().contains(&actor_filter)
                    && !commit.subject.to_lowercase().contains(&actor_filter)
                {
                    continue;
                }
                let ts = iso_timestamp(&commit.iso_date).unwrap_or(0);
                if since.map(|s| ts < s).unwrap_or(false) || until.map(|u| ts > u).unwrap_or(false) {
                    continue;
                }
                events.push(json!({
                    "vault": grant.vault_id,
                    "sha": commit.sha,
                    "actor": commit.actor,
                    "subject": commit.subject,
                    "date": commit.iso_date,
                    "diff": bundle.git.diff_summary(&commit.sha)?,
                }));
            }
        }
        events.sort_by(|a, b| b["date"].as_str().unwrap_or("").cmp(a["date"].as_str().unwrap_or("")));
        events.truncate(limit as usize);
        ok(json!({"commits": events}))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iso_parsing() {
        assert_eq!(iso_timestamp("2026-01-01T00:00:00Z"), Some(1767225600));
        assert_eq!(iso_timestamp("2026-01-01T01:00:00+01:00"), Some(1767225600));
        assert!(iso_timestamp("nope").is_none());
    }

    #[test]
    fn links_and_tags() {
        assert_eq!(link_targets("see [[A note#h|alias]] and ![[img.png]]"), vec!["A note", "img.png"]);
        assert_eq!(inline_tags("x #a b/#c #d/e"), vec!["a", "d/e"]);
        assert_eq!(inline_tags("#start a#b é#c _#d (#e) #f#g"), vec!["start", "e", "f"]);
    }

    #[test]
    fn inline_tags_terminate_on_large_notes() {
        // A tag-free stretch of ~1.2 MB: fancy_regex scanned it under the
        // lookbehind, exceeded its backtrack limit and captures_iter never
        // advanced past the error (a real 1.1 MB vault note spun the request).
        let prose = "Some ordinary prose with words and numbers 123 but no tags at all here. ".repeat(17_000);
        let body = format!("#first {prose}#last");
        let started = std::time::Instant::now();
        assert_eq!(inline_tags(&body), vec!["first", "last"]);
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
    }
}
