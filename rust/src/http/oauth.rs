//! OAuth 2.1 authorization server for one-click MCP connector UIs (port of
//! cortex.oauth plus the mcp SDK's auth handlers it plugs into).
//!
//! The authorize step sends the browser to a Cortex consent page where the
//! user pastes their Cortex token; the issued OAuth tokens are delegated from
//! that source credential, which is re-resolved on every MCP call. Tokens are
//! in memory; dynamically registered clients persist to `oauth-clients.json`.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use base64::Engine;
use indexmap::IndexMap;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use super::util::*;
use crate::auth::{compare_digest, Authenticator};
use crate::config::Principal;
use crate::pyfmt::{dumps_with, DumpOpts};
use crate::vault::py_repr;

pub const LOGIN_PATH: &str = "/cortex/authorize";
const CODE_TTL: i64 = 600;
const ACCESS_TTL: i64 = 3600;

#[derive(Debug, Clone)]
pub struct AccessToken {
    pub token: String,
    pub client_id: String,
    pub scopes: Vec<String>,
    pub expires_at: Option<i64>,
    pub resource: Option<String>,
}

#[derive(Debug, Clone)]
struct RefreshToken {
    token: String,
    client_id: String,
    scopes: Vec<String>,
    subject: Option<String>,
}

#[derive(Debug, Clone)]
struct AuthCode {
    code: String,
    scopes: Vec<String>,
    expires_at: i64,
    client_id: String,
    code_challenge: String,
    redirect_uri: String,
    explicit: bool,
    resource: Option<String>,
    subject: Option<String>,
}

#[derive(Debug, Clone)]
struct AuthParams {
    state: Option<String>,
    scopes: Option<Vec<String>>,
    code_challenge: String,
    redirect_uri: String,
    explicit: bool,
    resource: Option<String>,
}

type Client = Map<String, Value>;

#[derive(Default)]
struct Inner {
    clients: IndexMap<String, Client>,
    codes: HashMap<String, AuthCode>,
    access: HashMap<String, AccessToken>,
    refresh: HashMap<String, RefreshToken>,
    source_by_code: HashMap<String, String>,
    source_by_access: HashMap<String, String>,
    source_by_refresh: HashMap<String, String>,
    pending: HashMap<String, (Client, AuthParams)>,
}

pub struct OAuthProvider {
    authn: Arc<Authenticator>,
    pub base: String,
    /// `AnyHttpUrl(base)` as the SDK renders the issuer.
    pub issuer: String,
    store_path: Option<PathBuf>,
    inner: Mutex<Inner>,
}

const METADATA_FIELDS: [&str; 15] = [
    "redirect_uris",
    "token_endpoint_auth_method",
    "grant_types",
    "response_types",
    "scope",
    "client_name",
    "client_uri",
    "logo_uri",
    "contacts",
    "tos_uri",
    "policy_uri",
    "jwks_uri",
    "jwks",
    "software_id",
    "software_version",
];
const FULL_FIELDS: [&str; 5] = ["client_id", "client_secret", "client_id_issued_at", "client_secret_expires_at", "issuer"];

fn url_error(v: &str, http_only: bool) -> Option<String> {
    match url::Url::parse(v) {
        Err(e) => Some(format!("Input should be a valid URL, {e}")),
        Ok(u) if http_only && !matches!(u.scheme(), "http" | "https") => Some("URL scheme should be 'http' or 'https'".into()),
        Ok(_) => None,
    }
}

/// `OAuthClientMetadata` / `OAuthClientInformationFull` validation. Returns
/// the model's full field set in declaration order (unset fields as null).
fn validate_client(v: &Value, full: bool) -> Result<Client, String> {
    let Some(obj) = v.as_object() else {
        return Err("Input should be a valid dictionary or instance of OAuthClientMetadata".into());
    };
    let mut errs: Vec<String> = vec![];
    let mut out = Client::new();
    let opt_str = |k: &str, errs: &mut Vec<String>| -> Value {
        match obj.get(k) {
            None | Some(Value::Null) => Value::Null,
            Some(Value::String(s)) => Value::String(s.clone()),
            Some(_) => {
                errs.push(format!("{k}: Input should be a valid string"));
                Value::Null
            }
        }
    };
    let str_list = |k: &str, errs: &mut Vec<String>, default: Option<Vec<&str>>| -> Value {
        match obj.get(k) {
            None => default.map(|d| json!(d)).unwrap_or(Value::Null),
            Some(Value::Null) if default.is_none() => Value::Null,
            Some(Value::Array(items)) => {
                let mut ok = vec![];
                for (i, it) in items.iter().enumerate() {
                    match it.as_str() {
                        Some(s) => ok.push(Value::String(s.into())),
                        None => errs.push(format!("{k}.{i}: Input should be a valid string")),
                    }
                }
                Value::Array(ok)
            }
            Some(_) => {
                errs.push(format!("{k}: Input should be a valid list"));
                Value::Null
            }
        }
    };
    // redirect_uris: required, list[AnyUrl] | None, min_length=1
    let redirect = match obj.get("redirect_uris") {
        None => {
            errs.push("redirect_uris: Field required".into());
            Value::Null
        }
        Some(Value::Null) => Value::Null,
        Some(Value::Array(items)) => {
            if items.is_empty() {
                errs.push("redirect_uris: List should have at least 1 item after validation, not 0".into());
            }
            let mut ok = vec![];
            for (i, it) in items.iter().enumerate() {
                match it.as_str() {
                    Some(s) => match url_error(s, false) {
                        None => ok.push(Value::String(normalize_url(s, false).unwrap())),
                        Some(e) => errs.push(format!("redirect_uris.{i}: {e}")),
                    },
                    None => errs.push(format!("redirect_uris.{i}: URL input should be a string or URL")),
                }
            }
            Value::Array(ok)
        }
        Some(_) => {
            errs.push("redirect_uris: Input should be a valid list".into());
            Value::Null
        }
    };
    out.insert("redirect_uris".into(), redirect);
    let method = match obj.get("token_endpoint_auth_method") {
        None | Some(Value::Null) => Value::Null,
        Some(Value::String(s)) if ["none", "client_secret_post", "client_secret_basic", "private_key_jwt"].contains(&s.as_str()) => {
            Value::String(s.clone())
        }
        Some(_) => {
            errs.push("token_endpoint_auth_method: Input should be 'none', 'client_secret_post', 'client_secret_basic' or 'private_key_jwt'".into());
            Value::Null
        }
    };
    out.insert("token_endpoint_auth_method".into(), method);
    out.insert("grant_types".into(), str_list("grant_types", &mut errs, Some(vec!["authorization_code", "refresh_token"])));
    out.insert("response_types".into(), str_list("response_types", &mut errs, Some(vec!["code"])));
    out.insert("scope".into(), opt_str("scope", &mut errs));
    out.insert("client_name".into(), opt_str("client_name", &mut errs));
    for k in ["client_uri", "logo_uri"] {
        out.insert(k.into(), http_url_field(obj, k, &mut errs));
    }
    out.insert("contacts".into(), str_list("contacts", &mut errs, None));
    for k in ["tos_uri", "policy_uri", "jwks_uri"] {
        out.insert(k.into(), http_url_field(obj, k, &mut errs));
    }
    out.insert("jwks".into(), obj.get("jwks").cloned().unwrap_or(Value::Null));
    out.insert("software_id".into(), opt_str("software_id", &mut errs));
    out.insert("software_version".into(), opt_str("software_version", &mut errs));
    if full {
        out.insert("client_id".into(), opt_str("client_id", &mut errs));
        out.insert("client_secret".into(), opt_str("client_secret", &mut errs));
        for k in ["client_id_issued_at", "client_secret_expires_at"] {
            let v = match obj.get(k) {
                None | Some(Value::Null) => Value::Null,
                Some(Value::Number(n)) if n.is_i64() => Value::Number(n.clone()),
                Some(Value::String(s)) if s.trim().parse::<i64>().is_ok() => json!(s.trim().parse::<i64>().unwrap()),
                Some(_) => {
                    errs.push(format!("{k}: Input should be a valid integer"));
                    Value::Null
                }
            };
            out.insert(k.into(), v);
        }
        out.insert("issuer".into(), opt_str("issuer", &mut errs));
    }
    if errs.is_empty() {
        Ok(out)
    } else {
        Err(errs.join("\n"))
    }
}

fn http_url_field(obj: &Map<String, Value>, k: &str, errs: &mut Vec<String>) -> Value {
    match obj.get(k) {
        None | Some(Value::Null) => Value::Null,
        Some(Value::String(s)) if s.is_empty() => Value::Null,
        Some(Value::String(s)) => match url_error(s, true) {
            None => Value::String(normalize_url(s, true).unwrap_or_else(|| s.clone())),
            Some(e) => {
                errs.push(format!("{k}: {e}"));
                Value::Null
            }
        },
        Some(_) => {
            errs.push(format!("{k}: URL input should be a string or URL"));
            Value::Null
        }
    }
}

fn cstr<'a>(c: &'a Client, k: &str) -> Option<&'a str> {
    c.get(k).and_then(|v| v.as_str())
}

fn str_vec(v: Option<&Value>) -> Vec<String> {
    v.and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
        .unwrap_or_default()
}

/// `client.validate_redirect_uri(redirect_uri)`.
fn validate_redirect_uri(client: &Client, redirect_uri: Option<&str>) -> Result<String, String> {
    let registered = client.get("redirect_uris").and_then(|v| v.as_array());
    match redirect_uri {
        Some(r) => match registered {
            Some(list) if list.iter().any(|u| u.as_str() == Some(r)) => Ok(r.to_string()),
            _ => Err(format!("Redirect URI '{r}' not registered for client")),
        },
        None => match registered {
            Some(list) if list.len() == 1 => Ok(list[0].as_str().unwrap_or("").to_string()),
            _ => Err("redirect_uri must be specified when client has multiple registered URIs".into()),
        },
    }
}

/// `provider.construct_redirect_uri(base, **params)`.
pub fn construct_redirect_uri(base: &str, params: &[(&str, Option<&str>)]) -> String {
    let (before_frag, frag) = match base.split_once('#') {
        Some((a, b)) => (a, Some(b)),
        None => (base, None),
    };
    let (path, query) = match before_frag.split_once('?') {
        Some((a, b)) => (a, b),
        None => (before_frag, ""),
    };
    let mut pairs: Vec<(String, String)> = parse_qsl(query).into_iter().filter(|(_, v)| !v.is_empty()).collect();
    // parse_qs groups values by key in first-seen order.
    let mut grouped: Vec<(String, String)> = vec![];
    let mut keys: Vec<String> = vec![];
    for (k, _) in &pairs {
        if !keys.contains(k) {
            keys.push(k.clone());
        }
    }
    for k in keys {
        for (k2, v) in pairs.iter().filter(|(k2, _)| *k2 == k) {
            grouped.push((k2.clone(), v.clone()));
        }
    }
    pairs = grouped;
    for (k, v) in params {
        if let Some(v) = v {
            pairs.push((k.to_string(), v.to_string()));
        }
    }
    let q = pairs.iter().map(|(k, v)| format!("{}={}", quote_plus(k), quote_plus(v))).collect::<Vec<_>>().join("&");
    let mut out = path.to_string();
    if !q.is_empty() {
        out.push('?');
        out.push_str(&q);
    }
    if let Some(f) = frag.filter(|f| !f.is_empty()) {
        out.push('#');
        out.push_str(f);
    }
    out
}

const CONSENT_PAGE: &str = r#"<!doctype html>
<html><head><meta charset="utf-8"><title>Authorize Cortex</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<style>
 body{font-family:system-ui,sans-serif;max-width:30rem;margin:4rem auto;padding:0 1rem;color:#222}
 h1{font-size:1.3rem} input{width:100%;padding:.6rem;font-size:1rem;box-sizing:border-box}
 button{margin-top:1rem;padding:.6rem 1rem;font-size:1rem;cursor:pointer}
 .err{color:#b00;margin:.5rem 0} .muted{color:#666;font-size:.9rem}
</style></head><body>
<h1>Authorize @@CLIENT@@</h1>
<p class="muted">@@CLIENT@@ wants to access your Cortex memory vault. Paste your
Cortex access token to authorize it. It will only see the notes your token's
principal is scoped to.</p>
@@ERROR@@
<form method="post" action="@@ACTION@@">
 <input type="hidden" name="txn" value="@@TXN@@">
 <input type="password" name="token" placeholder="Cortex access token" autofocus required>
 <button type="submit">Authorize</button>
</form>
</body></html>"#;

fn no_store(resp: Resp) -> Resp {
    with_headers(resp, &[("cache-control", "no-store"), ("pragma", "no-cache")])
}

fn token_error(code: u16, error: &str, description: &str) -> Resp {
    no_store(json(code, &json!({"error": error, "error_description": description})))
}

fn s256(verifier: &str) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

impl OAuthProvider {
    pub fn new(authn: Arc<Authenticator>, base_url: &str, store_path: Option<PathBuf>) -> Result<Self, String> {
        let issuer = normalize_url(base_url, true).ok_or_else(|| format!("invalid server.public_url: {base_url}"))?;
        // validate_issuer_url
        let u = url::Url::parse(&issuer).map_err(|e| e.to_string())?;
        let host = u.host_str().unwrap_or("");
        if u.scheme() != "https" && host != "localhost" && !host.starts_with("127.0.0.1") {
            return Err("Issuer URL must be HTTPS".into());
        }
        if u.fragment().is_some() {
            return Err("Issuer URL must not have a fragment".into());
        }
        if u.query().is_some() {
            return Err("Issuer URL must not have a query string".into());
        }
        let p = OAuthProvider {
            authn,
            base: base_url.trim_end_matches('/').to_string(),
            issuer,
            store_path,
            inner: Mutex::new(Inner::default()),
        };
        let clients = p.load_clients();
        p.inner.lock().unwrap().clients = clients;
        Ok(p)
    }

    fn load_clients(&self) -> IndexMap<String, Client> {
        let mut out = IndexMap::new();
        let Some(path) = &self.store_path else { return out };
        let Ok(text) = std::fs::read_to_string(path) else { return out };
        let Ok(Value::Array(items)) = serde_json::from_str::<Value>(&text) else { return out };
        for item in items {
            let Some(id) = item.get("client_id").and_then(|v| v.as_str()) else { return IndexMap::new() };
            match validate_client(&item, true) {
                Ok(c) => {
                    out.insert(id.to_string(), c);
                }
                Err(_) => return IndexMap::new(),
            }
        }
        out
    }

    fn persist_clients(&self, clients: &IndexMap<String, Client>) {
        let Some(path) = &self.store_path else { return };
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let encoded = Value::Array(clients.values().map(|c| Value::Object(c.clone())).collect());
        let mut tmp = path.clone().into_os_string();
        tmp.push(".tmp");
        let tmp = PathBuf::from(tmp);
        let text = dumps_with(&encoded, DumpOpts { sort_keys: false, compact: true, ensure_ascii: true });
        let result = std::fs::write(&tmp, text).and_then(|_| {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))?;
            std::fs::rename(&tmp, path)
        });
        let _ = std::fs::remove_file(&tmp);
        if let Err(e) = result {
            tracing::warn!("could not persist OAuth clients: {e}");
        }
    }

    fn get_client(&self, client_id: &str) -> Option<Client> {
        self.inner.lock().unwrap().clients.get(client_id).cloned()
    }

    /// Token verification for the MCP endpoint: OAuth-issued tokens, then
    /// static Cortex bearer tokens.
    pub fn load_access_token(&self, token: &str) -> Option<AccessToken> {
        {
            let mut inner = self.inner.lock().unwrap();
            if let Some(at) = inner.access.get(token).cloned() {
                if at.expires_at.map(|e| e < now_secs()).unwrap_or(false) {
                    inner.access.remove(token);
                    inner.source_by_access.remove(token);
                    return None;
                }
                return Some(at);
            }
        }
        let (_, subject) = self.authn.resolve_token(Some(token)).ok()?;
        Some(AccessToken { token: token.into(), client_id: subject, scopes: vec![], expires_at: None, resource: None })
    }

    /// Re-resolve the Cortex credential that authorized an OAuth token.
    pub fn resolve_delegated_principal(&self, access_token: &str) -> Option<(Principal, String)> {
        let source = self.inner.lock().unwrap().source_by_access.get(access_token).cloned()?;
        self.authn.resolve_token(Some(&source)).ok()
    }

    fn issue(&self, inner: &mut Inner, client_id: &str, scopes: Vec<String>, subject: Option<String>, resource: Option<String>, source: Option<String>) -> Value {
        let access = token_urlsafe(32);
        let refresh = token_urlsafe(32);
        inner.access.insert(
            access.clone(),
            AccessToken {
                token: access.clone(),
                client_id: client_id.into(),
                scopes: scopes.clone(),
                expires_at: Some(now_secs() + ACCESS_TTL),
                resource,
            },
        );
        inner.refresh.insert(
            refresh.clone(),
            RefreshToken { token: refresh.clone(), client_id: client_id.into(), scopes: scopes.clone(), subject },
        );
        if let Some(s) = source {
            inner.source_by_access.insert(access.clone(), s.clone());
            inner.source_by_refresh.insert(refresh.clone(), s);
        }
        let mut t = Map::new();
        t.insert("access_token".into(), json!(access));
        t.insert("token_type".into(), json!("Bearer"));
        t.insert("expires_in".into(), json!(ACCESS_TTL));
        if !scopes.is_empty() {
            t.insert("scope".into(), json!(scopes.join(" ")));
        }
        t.insert("refresh_token".into(), json!(refresh));
        Value::Object(t)
    }

    // -- metadata --------------------------------------------------------------

    pub fn metadata(&self) -> Value {
        let base = self.issuer.trim_end_matches('/');
        json!({
            "issuer": self.issuer,
            "authorization_endpoint": format!("{base}/authorize"),
            "token_endpoint": format!("{base}/token"),
            "registration_endpoint": format!("{base}/register"),
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "token_endpoint_auth_methods_supported": ["client_secret_post", "client_secret_basic"],
            "revocation_endpoint": format!("{base}/revoke"),
            "revocation_endpoint_auth_methods_supported": ["client_secret_post", "client_secret_basic"],
            "code_challenge_methods_supported": ["S256"],
        })
    }

    pub fn handle_metadata(&self, _req: &Req) -> Resp {
        with_headers(json(200, &self.metadata()), &[("cache-control", "public, max-age=3600")])
    }

    // -- client authentication (ClientAuthenticator) ----------------------------

    fn authenticate_client(&self, req: &Req, form: &[(String, String)]) -> Result<Client, String> {
        let client_id = multi_get(form, "client_id").filter(|c| !c.is_empty()).ok_or("Missing client_id")?;
        let client = self.get_client(&client_id).ok_or("Invalid client_id")?;
        let auth_header = req.header("authorization").unwrap_or_default();
        let method = cstr(&client, "token_endpoint_auth_method").unwrap_or("");
        let presented: Option<String> = match method {
            "client_secret_basic" => {
                let Some(encoded) = auth_header.strip_prefix("Basic ") else {
                    return Err("Missing or invalid Basic authentication in Authorization header".into());
                };
                let decoded = base64::engine::general_purpose::STANDARD
                    .decode(encoded.trim())
                    .ok()
                    .and_then(|b| String::from_utf8(b).ok())
                    .ok_or("Invalid Basic authentication header")?;
                let (id, secret) = decoded.split_once(':').ok_or("Invalid Basic authentication header")?;
                let id = percent_encoding::percent_decode_str(id).decode_utf8_lossy().into_owned();
                let secret = percent_encoding::percent_decode_str(secret).decode_utf8_lossy().into_owned();
                if id != client_id {
                    return Err("Client ID mismatch in Basic auth".into());
                }
                Some(secret)
            }
            "client_secret_post" => multi_get(form, "client_secret"),
            "none" => None,
            other => return Err(format!("Unsupported auth method: {other}")),
        };
        if let Some(secret) = cstr(&client, "client_secret").filter(|s| !s.is_empty()) {
            let presented = presented.filter(|p| !p.is_empty()).ok_or("Client secret is required")?;
            if !compare_digest(secret, &presented) {
                return Err("Invalid client_secret".into());
            }
            if let Some(exp) = client.get("client_secret_expires_at").and_then(|v| v.as_i64()) {
                if exp != 0 && exp < now_secs() {
                    return Err("Client secret has expired".into());
                }
            }
        }
        Ok(client)
    }

    // -- /register ---------------------------------------------------------------

    pub fn handle_register(&self, req: &Req) -> Resp {
        let Ok(body) = serde_json::from_slice::<Value>(&req.body) else {
            return text(500, "Internal Server Error");
        };
        let mut client = match validate_client(&body, false) {
            Ok(c) => c,
            Err(e) => return json(400, &json!({"error": "invalid_client_metadata", "error_description": e})),
        };
        let client_id = uuid::Uuid::new_v4().to_string();
        if client["token_endpoint_auth_method"].is_null() {
            client.insert("token_endpoint_auth_method".into(), json!("client_secret_post"));
        }
        let secret = (client["token_endpoint_auth_method"] != "none").then(|| token_hex(32));
        let grants = str_vec(client.get("grant_types"));
        if !(grants.iter().any(|g| g == "authorization_code") && grants.iter().any(|g| g == "refresh_token")) {
            return json(
                400,
                &json!({"error": "invalid_client_metadata", "error_description": "grant_types must be authorization_code and refresh_token"}),
            );
        }
        if !str_vec(client.get("response_types")).iter().any(|r| r == "code") {
            return json(
                400,
                &json!({"error": "invalid_client_metadata", "error_description": "response_types must include 'code' for authorization_code grant"}),
            );
        }
        let mut full = Client::new();
        for k in METADATA_FIELDS {
            full.insert(k.into(), client.get(k).cloned().unwrap_or(Value::Null));
        }
        full.insert("client_id".into(), json!(client_id));
        full.insert("client_secret".into(), secret.map(Value::String).unwrap_or(Value::Null));
        full.insert("client_id_issued_at".into(), json!(now_secs()));
        full.insert("client_secret_expires_at".into(), Value::Null);
        full.insert("issuer".into(), Value::Null);
        let _ = FULL_FIELDS;
        {
            let mut inner = self.inner.lock().unwrap();
            inner.clients.insert(client_id, full.clone());
            let snapshot = inner.clients.clone();
            drop(inner);
            self.persist_clients(&snapshot);
        }
        json(201, &exclude_none(&Value::Object(full)))
    }

    // -- /authorize ----------------------------------------------------------------

    pub fn handle_authorize(&self, req: &Req) -> Resp {
        let params: Vec<(String, String)> = if req.method == axum::http::Method::GET { req.query_params() } else { req.form() };
        let get = |k: &str| multi_get(&params, k);
        let has = |k: &str| params.iter().any(|(p, _)| p == k);
        let mut state = get("state");
        // AuthorizationRequest validation
        let mut errors: Vec<String> = vec![];
        let mut unsupported_response_type = false;
        let client_id = get("client_id");
        if client_id.is_none() {
            errors.push("client_id: Field required".into());
        }
        let redirect_raw = get("redirect_uri");
        let mut redirect_norm = None;
        if let Some(r) = &redirect_raw {
            match url_error(r, false) {
                None => redirect_norm = normalize_url(r, false),
                Some(e) => errors.push(format!("redirect_uri: {e}")),
            }
        }
        match get("response_type") {
            None => errors.push("response_type: Field required".into()),
            Some(rt) if rt != "code" => {
                errors.push("response_type: Input should be 'code'".into());
                unsupported_response_type = true;
            }
            _ => {}
        }
        let code_challenge = get("code_challenge");
        if code_challenge.is_none() {
            errors.push("code_challenge: Field required".into());
        }
        if let Some(m) = get("code_challenge_method") {
            if m != "S256" {
                errors.push("code_challenge_method: Input should be 'S256'".into());
            }
        }
        let error_response = |error: &str, description: &str, attempt_load: bool, client: Option<Client>, redirect: Option<String>, state: Option<String>| -> Resp {
            let client = client.or_else(|| {
                if !attempt_load {
                    return None;
                }
                get("client_id").filter(|c| !c.is_empty()).and_then(|c| self.get_client(&c))
            });
            let redirect = redirect.or_else(|| {
                let c = client.as_ref()?;
                let raw = if !has("redirect_uri") {
                    None
                } else {
                    Some(normalize_url(&get("redirect_uri").unwrap_or_default(), false)?)
                };
                validate_redirect_uri(c, raw.as_deref()).ok()
            });
            let state = state.or_else(|| get("state"));
            match (&redirect, &client) {
                (Some(r), Some(_)) => {
                    let url = construct_redirect_uri(
                        r,
                        &[("error", Some(error)), ("error_description", Some(description)), ("state", state.as_deref())],
                    );
                    with_headers(redirect_to(&url), &[("cache-control", "no-store")])
                }
                _ => {
                    let mut body = Map::new();
                    body.insert("error".into(), json!(error));
                    body.insert("error_description".into(), json!(description));
                    if let Some(s) = &state {
                        body.insert("state".into(), json!(s));
                    }
                    with_headers(json(400, &Value::Object(body)), &[("cache-control", "no-store")])
                }
            }
        };
        if !errors.is_empty() {
            let error = if unsupported_response_type { "unsupported_response_type" } else { "invalid_request" };
            return error_response(error, &errors.join("\n"), true, None, None, None);
        }
        let client_id = client_id.unwrap();
        let Some(client) = self.get_client(&client_id) else {
            return error_response("invalid_request", &format!("Client ID '{client_id}' not found"), false, None, None, state);
        };
        let redirect_uri = match validate_redirect_uri(&client, redirect_norm.as_deref()) {
            Ok(r) => r,
            Err(e) => return error_response("invalid_request", &e, true, Some(client), None, state),
        };
        let scopes = match get("scope") {
            None => None,
            Some(s) => {
                let requested: Vec<String> = s.split(' ').map(String::from).collect();
                let allowed: Vec<String> = cstr(&client, "scope").map(|a| a.split(' ').map(String::from).collect()).unwrap_or_default();
                if let Some(bad) = requested.iter().find(|r| !allowed.contains(r)) {
                    let msg = format!("Client was not registered with scope {bad}");
                    return error_response("invalid_scope", &msg, true, Some(client), Some(redirect_uri), state);
                }
                Some(requested)
            }
        };
        state = state.or(None);
        let params = AuthParams {
            state: state.clone(),
            scopes,
            code_challenge: code_challenge.unwrap(),
            redirect_uri,
            explicit: redirect_raw.is_some(),
            resource: get("resource"),
        };
        let txn = token_urlsafe(24);
        self.inner.lock().unwrap().pending.insert(txn.clone(), (client, params));
        with_headers(redirect_to(&format!("{}{}?txn={}", self.base, LOGIN_PATH, txn)), &[("cache-control", "no-store")])
    }

    // -- consent page ------------------------------------------------------------------

    fn render(&self, txn: &str, error: &str, status: u16) -> Resp {
        let pending_name = self
            .inner
            .lock()
            .unwrap()
            .pending
            .get(txn)
            .and_then(|(c, _)| cstr(c, "client_name").filter(|n| !n.is_empty()).map(String::from));
        let client_name = pending_name.unwrap_or_else(|| "An application".into());
        let err_html = if error.is_empty() { String::new() } else { format!("<p class=\"err\">{}</p>", html_escape(error)) };
        let page = CONSENT_PAGE
            .replace("@@CLIENT@@", &html_escape(&client_name))
            .replace("@@ACTION@@", &format!("{}{}", self.base, LOGIN_PATH))
            .replace("@@TXN@@", &html_escape(txn))
            .replace("@@ERROR@@", &err_html);
        html(status, &page)
    }

    pub fn handle_consent(&self, req: &Req) -> Resp {
        if req.method == axum::http::Method::GET {
            return self.render(&req.query_get("txn").unwrap_or_default(), "", 200);
        }
        let form = req.form();
        let txn = multi_get(&form, "txn").unwrap_or_default();
        let token = multi_get(&form, "token").unwrap_or_default();
        let pending = self.inner.lock().unwrap().pending.get(&txn).cloned();
        let Some((client, params)) = pending else {
            return html(400, "Authorization request expired. Start again.");
        };
        let Ok((_, subject)) = self.authn.resolve_token(Some(&token)) else {
            return self.render(&txn, "Invalid token \u{2014} check it and try again.", 401);
        };
        let code = token_urlsafe(32);
        let mut inner = self.inner.lock().unwrap();
        inner.pending.remove(&txn);
        inner.codes.insert(
            code.clone(),
            AuthCode {
                code: code.clone(),
                scopes: params.scopes.clone().unwrap_or_default(),
                expires_at: now_secs() + CODE_TTL,
                client_id: cstr(&client, "client_id").unwrap_or("").into(),
                code_challenge: params.code_challenge.clone(),
                redirect_uri: params.redirect_uri.clone(),
                explicit: params.explicit,
                resource: params.resource.clone(),
                subject: Some(subject),
            },
        );
        inner.source_by_code.insert(code.clone(), token);
        drop(inner);
        redirect_to(&construct_redirect_uri(&params.redirect_uri, &[("code", Some(&code)), ("state", params.state.as_deref())]))
    }

    // -- /token ------------------------------------------------------------------------

    pub fn handle_token(&self, req: &Req) -> Resp {
        let form = req.form();
        let client = match self.authenticate_client(req, &form) {
            Ok(c) => c,
            Err(e) => return token_error(401, "unauthorized_client", &e),
        };
        let get = |k: &str| multi_get(&form, k);
        let grant_type = get("grant_type");
        let required = |fields: &[&str]| -> Vec<String> {
            fields.iter().filter(|f| get(f).is_none()).map(|f| format!("{}: Field required", f)).collect()
        };
        let errors: Vec<String> = match grant_type.as_deref() {
            None => vec!["grant_type: Field required".into()],
            Some("authorization_code") => {
                let mut e = required(&["code", "client_id", "code_verifier"]);
                if let Some(r) = get("redirect_uri") {
                    if let Some(err) = url_error(&r, false) {
                        e.push(format!("authorization_code.redirect_uri: {err}"));
                    }
                }
                e.into_iter().map(|m| if m.starts_with("authorization_code.") { m } else { format!("authorization_code.{m}") }).collect()
            }
            Some("refresh_token") => required(&["refresh_token", "client_id"]).into_iter().map(|m| format!("refresh_token.{m}")).collect(),
            Some(other) => vec![format!(
                "Input tag '{other}' found using 'grant_type' does not match any of the expected tags: 'authorization_code', 'refresh_token'"
            )],
        };
        if !errors.is_empty() {
            return token_error(400, "invalid_request", &errors.join("\n"));
        }
        let grant_type = grant_type.unwrap();
        let grants = str_vec(client.get("grant_types"));
        if !grants.contains(&grant_type) {
            let repr = format!("[{}]", grants.iter().map(|g| py_repr(g)).collect::<Vec<_>>().join(", "));
            return token_error(400, "unsupported_grant_type", &format!("Unsupported grant type (supported grant types are {repr})"));
        }
        let my_client_id = cstr(&client, "client_id").unwrap_or("").to_string();
        let request_client_id = get("client_id").unwrap_or_default();
        let mut inner = self.inner.lock().unwrap();
        let tokens = if grant_type == "authorization_code" {
            let code_str = get("code").unwrap();
            let code = match inner.codes.get(&code_str).cloned() {
                Some(c) if c.client_id == my_client_id => {
                    if c.expires_at < now_secs() {
                        inner.codes.remove(&code_str);
                        inner.source_by_code.remove(&code_str);
                        None
                    } else {
                        Some(c)
                    }
                }
                _ => None,
            };
            let Some(code) = code.filter(|c| c.client_id == request_client_id) else {
                return token_error(400, "invalid_grant", "authorization code does not exist");
            };
            if (code.expires_at as f64) < now_f64() {
                return token_error(400, "invalid_grant", "authorization code has expired");
            }
            let expected = code.explicit.then(|| code.redirect_uri.clone());
            let presented = get("redirect_uri").and_then(|r| normalize_url(&r, false));
            if presented != expected {
                return token_error(400, "invalid_request", "redirect_uri did not match the one used when creating auth code");
            }
            if s256(&get("code_verifier").unwrap()) != code.code_challenge {
                return token_error(400, "invalid_grant", "incorrect code_verifier");
            }
            inner.codes.remove(&code.code);
            let source = inner.source_by_code.remove(&code.code);
            self.issue(&mut inner, &my_client_id, code.scopes.clone(), code.subject.clone(), code.resource.clone(), source)
        } else {
            let rt_str = get("refresh_token").unwrap();
            let rt = inner.refresh.get(&rt_str).cloned().filter(|r| r.client_id == my_client_id && r.client_id == request_client_id);
            let Some(rt) = rt else {
                return token_error(400, "invalid_grant", "refresh token does not exist");
            };
            let scopes: Vec<String> = match get("scope").filter(|s| !s.is_empty()) {
                Some(s) => s.split(' ').map(String::from).collect(),
                None => rt.scopes.clone(),
            };
            if let Some(bad) = scopes.iter().find(|s| !rt.scopes.contains(s)) {
                return token_error(400, "invalid_scope", &format!("cannot request scope `{bad}` not provided by refresh token"));
            }
            inner.refresh.remove(&rt.token);
            let source = inner.source_by_refresh.remove(&rt.token);
            let scopes = if scopes.is_empty() { rt.scopes.clone() } else { scopes };
            self.issue(&mut inner, &my_client_id, scopes, rt.subject.clone(), None, source)
        };
        no_store(json(200, &tokens))
    }

    // -- /revoke -----------------------------------------------------------------------

    pub fn handle_revoke(&self, req: &Req) -> Resp {
        let form = req.form();
        let client = match self.authenticate_client(req, &form) {
            Ok(c) => c,
            Err(e) => return json(401, &json!({"error": "unauthorized_client", "error_description": e})),
        };
        let get = |k: &str| multi_get(&form, k);
        let mut errors = vec![];
        for f in ["token", "client_id", "client_secret"] {
            if get(f).is_none() {
                errors.push(format!("{f}: Field required"));
            }
        }
        let hint = get("token_type_hint");
        if let Some(h) = &hint {
            if h != "access_token" && h != "refresh_token" {
                errors.push("token_type_hint: Input should be 'access_token' or 'refresh_token'".into());
            }
        }
        if !errors.is_empty() {
            return json(400, &json!({"error": "invalid_request", "error_description": errors.join("\n")}));
        }
        let token = get("token").unwrap();
        let client_id = cstr(&client, "client_id").unwrap_or("").to_string();
        let load_access = || self.load_access_token(&token).map(|a| a.client_id);
        let load_refresh = || {
            let inner = self.inner.lock().unwrap();
            inner.refresh.get(&token).filter(|r| r.client_id == client_id).map(|r| r.client_id.clone())
        };
        let owner = if hint.as_deref() == Some("refresh_token") {
            load_refresh().or_else(load_access)
        } else {
            load_access().or_else(load_refresh)
        };
        if owner.as_deref() == Some(client_id.as_str()) {
            let mut inner = self.inner.lock().unwrap();
            inner.access.remove(&token);
            inner.refresh.remove(&token);
            inner.source_by_access.remove(&token);
            inner.source_by_refresh.remove(&token);
        }
        no_store(empty(200))
    }
}

fn redirect_to(url: &str) -> Resp {
    redirect(url, 302)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redirect_uri_construction() {
        assert_eq!(
            construct_redirect_uri("https://a.example/cb?x=1&y=&x=2#f", &[("code", Some("a b/c")), ("state", None)]),
            "https://a.example/cb?x=1&x=2&code=a+b%2Fc#f"
        );
        assert_eq!(construct_redirect_uri("http://localhost:3/cb", &[("state", Some("s"))]), "http://localhost:3/cb?state=s");
    }

    #[test]
    fn client_validation() {
        let c = validate_client(&json!({"redirect_uris": ["http://Localhost:80/cb"], "client_uri": ""}), false).unwrap();
        assert_eq!(c["redirect_uris"], json!(["http://localhost/cb"]));
        assert!(c["client_uri"].is_null());
        assert_eq!(c["grant_types"], json!(["authorization_code", "refresh_token"]));
        let e = validate_client(&json!({}), false).unwrap_err();
        assert_eq!(e, "redirect_uris: Field required");
    }
}
