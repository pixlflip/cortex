//! The Streamable HTTP server (port of `build_http_server` plus the Starlette
//! app FastMCP assembled): OAuth AS routes, the authenticated MCP endpoint,
//! protected-resource metadata, the consent page, `/api/v1` and `/healthz`.
//!
//! Requests are buffered and dispatched by hand so routing follows
//! Starlette's rules (first full match wins, a path-only match gives 405,
//! slash-toggled paths redirect with 307).

pub mod api;
pub mod mcp_http;
pub mod oauth;
pub mod util;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use axum::body::Body;
use axum::extract::{ConnectInfo, State};
use axum::http::Request;
use serde_json::json;

use crate::admin::AdminStore;
use crate::auth::Authenticator;
use crate::config::CortexConfig;
use crate::db::Database;
use crate::server::CortexServer;
use crate::users::{IdentityService, DEFAULT_SESSION_TTL};
use crate::vaults::VaultManager;
use api::ApiV1;
use mcp_http::{McpHttp, TransportSecurity, MAX_BODY};
use oauth::OAuthProvider;
use util::*;

const BUFFER_LIMIT: usize = 64 * 1024 * 1024;
const PRM_PATH: &str = "/.well-known/oauth-protected-resource";
const CORS_ALLOW_HEADERS: &str = "Accept, Accept-Language, Content-Language, Content-Type, mcp-protocol-version";
const CORS_ALLOWED_HEADER_SET: [&str; 5] = ["accept", "accept-language", "content-language", "content-type", "mcp-protocol-version"];

#[derive(Clone, Copy)]
enum Kind {
    OAuthMetadata,
    Authorize,
    Token,
    Register,
    Revoke,
    Mcp,
    Prm,
    Consent,
    Api(fn(&ApiV1, &Req, &mut api::Ctx) -> Result<Resp, api::ApiErr>),
    Healthz,
}

struct Route {
    /// Literal segments and `{name}` / `{name:path}` placeholders.
    parts: Vec<Part>,
    /// None = every method.
    methods: Option<Vec<&'static str>>,
    /// CORS allow-methods when the SDK wrapped the route in CORSMiddleware.
    cors: Option<&'static str>,
    /// RequestBodyLimitMiddleware (4 MiB) around the endpoint.
    body_limit: bool,
    kind: Kind,
}

enum Part {
    Lit(String),
    Param(String),
    Rest(String),
}

fn compile(pattern: &str) -> Vec<Part> {
    let mut parts = vec![];
    let mut rest = pattern;
    while let Some(start) = rest.find('{') {
        if start > 0 {
            parts.push(Part::Lit(rest[..start].to_string()));
        }
        let end = rest[start..].find('}').map(|e| e + start).unwrap_or(rest.len() - 1);
        let inner = &rest[start + 1..end];
        match inner.split_once(':') {
            Some((name, "path")) => parts.push(Part::Rest(name.to_string())),
            Some((name, _)) => parts.push(Part::Param(name.to_string())),
            None => parts.push(Part::Param(inner.to_string())),
        }
        rest = &rest[end + 1..];
    }
    if !rest.is_empty() {
        parts.push(Part::Lit(rest.to_string()));
    }
    parts
}

/// Anchored match of `path` against compiled parts (`[^/]+` / `.*`).
fn match_parts(parts: &[Part], path: &str, out: &mut Vec<(String, String)>) -> bool {
    let Some((first, tail)) = parts.split_first() else { return path.is_empty() };
    match first {
        Part::Lit(l) => path.strip_prefix(l.as_str()).map(|r| match_parts(tail, r, out)).unwrap_or(false),
        Part::Param(name) => {
            // Greedy like the regex, backing off to satisfy the tail.
            let limit = path.find('/').unwrap_or(path.len());
            let mut ends: Vec<usize> = (1..=limit).filter(|i| path.is_char_boundary(*i)).collect();
            ends.reverse();
            for end in ends {
                let mut trial = vec![];
                if match_parts(tail, &path[end..], &mut trial) {
                    out.push((name.clone(), path[..end].to_string()));
                    out.extend(trial);
                    return true;
                }
            }
            false
        }
        Part::Rest(name) => {
            let mut ends: Vec<usize> = (0..=path.len()).filter(|i| path.is_char_boundary(*i)).collect();
            ends.reverse();
            for end in ends {
                let mut trial = vec![];
                if match_parts(tail, &path[end..], &mut trial) {
                    out.push((name.clone(), path[..end].to_string()));
                    out.extend(trial);
                    return true;
                }
            }
            false
        }
    }
}

enum Matched<'a> {
    Full(&'a Route, Vec<(String, String)>),
    Partial(&'a Route),
    None,
}

fn route_match<'a>(routes: &'a [Route], method: &str, path: &str) -> Matched<'a> {
    let mut partial = None;
    for r in routes {
        let mut params = vec![];
        if !match_parts(&r.parts, path, &mut params) {
            continue;
        }
        let allowed = match &r.methods {
            None => true,
            Some(m) => m.contains(&method) || (method == "HEAD" && m.contains(&"GET")),
        };
        if allowed {
            return Matched::Full(r, params);
        }
        if partial.is_none() {
            partial = Some(r);
        }
    }
    partial.map(Matched::Partial).unwrap_or(Matched::None)
}

pub struct App {
    config: Arc<CortexConfig>,
    routes: Vec<Route>,
    mcp: Arc<McpHttp>,
    oauth: Option<Arc<OAuthProvider>>,
    authn: Arc<Authenticator>,
    api: Option<Arc<ApiV1>>,
    vault_manager: Arc<VaultManager>,
    identity: Option<Arc<IdentityService>>,
    issuer: String,
    resource: String,
    resource_metadata_url: String,
}

fn url_path(u: &str) -> String {
    url::Url::parse(u).map(|p| p.path().to_string()).unwrap_or_else(|_| "/".into())
}

impl App {
    pub fn build(config: Arc<CortexConfig>) -> Result<Arc<App>, String> {
        let sc = &config.server;
        let base = sc.public_url.clone().filter(|p| !p.is_empty()).unwrap_or_else(|| format!("http://{}:{}", sc.host, sc.port));
        let identity = if config.database.path.exists() {
            let db = Database::open(&config.database.path).map_err(|e| e.to_string())?;
            Some(Arc::new(IdentityService::new(&db, Some(config.clone()), DEFAULT_SESSION_TTL)))
        } else {
            None
        };
        let admin_store = config.admin.enabled.then(|| Arc::new(AdminStore::new(&config.admin.path)));
        let authn = Arc::new(
            Authenticator::new(config.clone(), admin_store.clone(), identity.clone()).map_err(|e| e.to_string())?,
        );
        let restrict = !sc.allowed_hosts.is_empty() || !sc.allowed_origins.is_empty();
        let star = || vec!["*".to_string()];
        let security = TransportSecurity {
            enabled: restrict,
            allowed_hosts: if sc.allowed_hosts.is_empty() { star() } else { sc.allowed_hosts.clone() },
            allowed_origins: if sc.allowed_origins.is_empty() { star() } else { sc.allowed_origins.clone() },
        };
        let issuer = normalize_url(&base, true).ok_or_else(|| format!("invalid server.public_url: {base}"))?;
        let (oauth, resource) = if config.auth.oauth_enabled {
            let store = config.database.path.parent().map(|p| p.join("oauth-clients.json"));
            let provider = OAuthProvider::new(authn.clone(), &base, store)?;
            let resource_url = format!("{}{}", base.trim_end_matches('/'), sc.path);
            let resource = normalize_url(&resource_url, true).ok_or_else(|| format!("invalid resource URL: {resource_url}"))?;
            (Some(Arc::new(provider)), resource)
        } else {
            (None, issuer.clone())
        };
        let server = Arc::new(
            CortexServer::new(config.clone(), None, admin_store, identity.clone()).map_err(|e| e.to_string())?,
        );
        let vault_manager = server.vault_manager.clone();
        let api = match &identity {
            Some(i) => Some(Arc::new(ApiV1::new(config.clone(), i.clone(), vault_manager.clone())?)),
            None => None,
        };
        let mcp = McpHttp::new(server, oauth.clone(), security);
        let rpath = url_path(&resource);
        let prm_route = if rpath == "/" { PRM_PATH.to_string() } else { format!("{PRM_PATH}{rpath}") };
        let resource_metadata_url = {
            let u = url::Url::parse(&resource).map_err(|e| e.to_string())?;
            let netloc = match u.port() {
                Some(p) => format!("{}:{p}", u.host_str().unwrap_or("")),
                None => u.host_str().unwrap_or("").to_string(),
            };
            format!("{}://{netloc}{prm_route}", u.scheme())
        };

        let mut routes: Vec<Route> = vec![];
        let mut add = |pattern: &str, methods: Option<&[&'static str]>, cors: Option<&'static str>, body_limit: bool, kind: Kind| {
            routes.push(Route { parts: compile(pattern), methods: methods.map(|m| m.to_vec()), cors, body_limit, kind });
        };
        if oauth.is_some() {
            add("/.well-known/oauth-authorization-server", Some(&["GET", "OPTIONS"]), Some("GET, OPTIONS"), false, Kind::OAuthMetadata);
            add("/authorize", Some(&["GET", "POST"]), None, true, Kind::Authorize);
            add("/token", Some(&["POST", "OPTIONS"]), Some("POST, OPTIONS"), true, Kind::Token);
            add("/register", Some(&["POST", "OPTIONS"]), Some("POST, OPTIONS"), true, Kind::Register);
            add("/revoke", Some(&["POST", "OPTIONS"]), Some("POST, OPTIONS"), true, Kind::Revoke);
        }
        add(&sc.path, None, None, false, Kind::Mcp);
        add(&prm_route, Some(&["GET", "OPTIONS"]), Some("GET, OPTIONS"), false, Kind::Prm);
        if oauth.is_some() {
            add(oauth::LOGIN_PATH, Some(&["GET", "POST"]), None, false, Kind::Consent);
        }
        if identity.is_some() {
            for (pattern, methods, handler) in api::specs() {
                add(&pattern, Some(methods), None, false, Kind::Api(handler));
            }
            add("/healthz", Some(&["GET"]), None, false, Kind::Healthz);
        }
        Ok(Arc::new(App {
            config,
            routes,
            mcp,
            oauth,
            authn,
            api,
            vault_manager,
            identity,
            issuer,
            resource,
            resource_metadata_url,
        }))
    }

    fn unauthorized(&self) -> Resp {
        let body = r#"{"error": "invalid_token", "error_description": "Authentication required"}"#;
        let www = format!(
            "Bearer error=\"invalid_token\", error_description=\"Authentication required\", resource_metadata=\"{}\"",
            self.resource_metadata_url
        );
        with_headers(raw(401, body, Some("application/json")), &[("www-authenticate", &www)])
    }

    /// The SDK's BearerAuthBackend + verifier: `(client_id, token)` or None.
    async fn authenticate(self: &Arc<Self>, req: &Req) -> Option<(String, String)> {
        let header = req.header("authorization")?;
        if header.len() < 7 || !header.is_char_boundary(7) || !header[..7].eq_ignore_ascii_case("bearer ") {
            return None;
        }
        let token = header[7..].to_string();
        let me = self.clone();
        let t = token.clone();
        tokio::task::spawn_blocking(move || match &me.oauth {
            Some(p) => p.load_access_token(&t).and_then(|at| {
                if at.expires_at.map(|e| e < now_secs()).unwrap_or(false) {
                    None
                } else {
                    Some(at.client_id)
                }
            }),
            None => me.authn.resolve_token(Some(&t)).ok().map(|(_, subject)| subject),
        })
        .await
        .ok()
        .flatten()
        .map(|client| (client, token))
    }

    fn prm(&self) -> Resp {
        let body = json!({
            "resource": self.resource,
            "authorization_servers": [self.issuer],
            "scopes_supported": [],
            "bearer_methods_supported": ["header"],
        });
        with_headers(json(200, &body), &[("cache-control", "public, max-age=3600")])
    }

    fn healthz(&self) -> Resp {
        let storage = self.vault_manager.root.is_dir();
        let database = self.config.database.path.exists();
        let ready = storage && database;
        let body = json!({
            "status": if ready { "ok" } else { "degraded" },
            "version": env!("CARGO_PKG_VERSION"),
            "checks": {"account_storage": storage, "database": database},
        });
        with_headers(json(if ready { 200 } else { 503 }, &body), &[("cache-control", "no-store")])
    }

    async fn blocking<F>(f: F) -> Resp
    where
        F: FnOnce() -> Resp + Send + 'static,
    {
        tokio::task::spawn_blocking(f).await.unwrap_or_else(|_| plain(500, "Internal Server Error"))
    }

    async fn endpoint(self: &Arc<Self>, route: &Route, req: Req) -> Resp {
        if route.body_limit && req.body.len() > MAX_BODY {
            return plain(413, "Request body too large");
        }
        let me = self.clone();
        match route.kind {
            Kind::OAuthMetadata => me.oauth.as_ref().unwrap().handle_metadata(&req),
            Kind::Authorize => Self::blocking(move || me.oauth.as_ref().unwrap().handle_authorize(&req)).await,
            Kind::Token => Self::blocking(move || me.oauth.as_ref().unwrap().handle_token(&req)).await,
            Kind::Register => Self::blocking(move || me.oauth.as_ref().unwrap().handle_register(&req)).await,
            Kind::Revoke => Self::blocking(move || me.oauth.as_ref().unwrap().handle_revoke(&req)).await,
            Kind::Consent => Self::blocking(move || me.oauth.as_ref().unwrap().handle_consent(&req)).await,
            Kind::Prm => self.prm(),
            Kind::Healthz => self.healthz(),
            Kind::Api(handler) => {
                let start = Instant::now();
                let method = req.method.to_string();
                let path = req.path.clone();
                let log = self.config.server.request_log;
                let api = self.api.clone().unwrap();
                let (resp, subject) = tokio::task::spawn_blocking(move || api.dispatch(handler, &req))
                    .await
                    .unwrap_or_else(|_| (api::error_response(500, "internal_error", "internal server error"), "-".into()));
                if log {
                    tracing::info!(
                        target: "cortex.access",
                        "method={} path={} principal={} status={} duration_ms={:.1}",
                        method,
                        path,
                        subject,
                        resp.status().as_u16(),
                        start.elapsed().as_secs_f64() * 1000.0
                    );
                }
                resp
            }
            Kind::Mcp => match self.authenticate(&req).await {
                None => self.unauthorized(),
                Some((client_id, token)) => {
                    let declared = req.header("content-length").and_then(|v| v.trim().parse::<u64>().ok());
                    if declared.map(|n| n > MAX_BODY as u64).unwrap_or(false) || req.body.len() > MAX_BODY {
                        return plain(413, "Request body too large");
                    }
                    self.mcp.handle(req, client_id, token).await
                }
            },
        }
    }

    async fn route(self: &Arc<Self>, req: Req) -> Resp {
        let method = req.method.as_str().to_string();
        match route_match(&self.routes, &method, &req.path) {
            Matched::Full(route, params) => {
                let mut req = req;
                req.params = params;
                match route.cors {
                    Some(methods) => self.with_cors(route, methods, req).await,
                    None => self.endpoint(route, req).await,
                }
            }
            Matched::Partial(route) => {
                let mut allow: Vec<&str> = vec![];
                for m in route.methods.as_deref().unwrap_or(&[]) {
                    allow.push(m);
                    if *m == "GET" {
                        allow.push("HEAD");
                    }
                }
                with_headers(plain(405, "Method Not Allowed"), &[("allow", &allow.join(", "))])
            }
            Matched::None => {
                if req.path != "/" {
                    let toggled = match req.path.strip_suffix('/') {
                        Some(p) => p.to_string(),
                        None => format!("{}/", req.path),
                    };
                    if !matches!(route_match(&self.routes, &method, &toggled), Matched::None) {
                        let mut url = format!("{}{}", req.origin, toggled);
                        if !req.query.is_empty() {
                            url.push('?');
                            url.push_str(&req.query);
                        }
                        return redirect(&url, 307);
                    }
                }
                plain(404, "Not Found")
            }
        }
    }

    /// Starlette CORSMiddleware with `allow_origins="*"` and the
    /// `mcp-protocol-version` header.
    async fn with_cors(self: &Arc<Self>, route: &Route, methods: &'static str, req: Req) -> Resp {
        let origin = req.header("origin");
        let acrm = req.header("access-control-request-method");
        if req.method == "OPTIONS" {
            if let (Some(_), Some(requested)) = (&origin, &acrm) {
                let mut failures = vec![];
                if !methods.split(", ").any(|m| m == requested) {
                    failures.push("method");
                }
                if let Some(h) = req.header("access-control-request-headers") {
                    if h.to_lowercase().split(',').any(|x| !CORS_ALLOWED_HEADER_SET.contains(&x.trim())) {
                        failures.push("headers");
                    }
                }
                let headers = [
                    ("vary", "Origin, Access-Control-Request-Method, Access-Control-Request-Headers, Access-Control-Request-Private-Network"),
                    ("access-control-allow-origin", "*"),
                    ("access-control-allow-methods", methods),
                    ("access-control-max-age", "600"),
                    ("access-control-allow-headers", CORS_ALLOW_HEADERS),
                ];
                return if failures.is_empty() {
                    with_headers(plain(200, "OK"), &headers)
                } else {
                    with_headers(plain(400, &format!("Disallowed CORS {}", failures.join(", "))), &headers)
                };
            }
        }
        let has_cookie = req.header("cookie").is_some();
        let mut resp = self.endpoint(route, req).await;
        if let Some(o) = origin {
            if has_cookie {
                set_header(&mut resp, "access-control-allow-origin", &o);
                let vary = resp.headers().get("vary").map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned());
                let v = match vary {
                    Some(existing) if !existing.is_empty() => format!("{existing}, Origin"),
                    _ => "Origin".into(),
                };
                set_header(&mut resp, "vary", &v);
            } else {
                set_header(&mut resp, "access-control-allow-origin", "*");
            }
        }
        resp
    }
}

async fn entry(State(app): State<Arc<App>>, ConnectInfo(peer): ConnectInfo<SocketAddr>, request: Request<Body>) -> Resp {
    let start = Instant::now();
    let (parts, body) = request.into_parts();
    let bytes = match axum::body::to_bytes(body, BUFFER_LIMIT).await {
        Ok(b) => b,
        Err(_) => return plain(413, "Request body too large"),
    };
    let raw_path = parts.uri.path();
    let path = percent_encoding::percent_decode_str(raw_path).decode_utf8_lossy().into_owned();
    let query = parts.uri.query().unwrap_or("").to_string();
    let trusted = peer.ip().is_loopback();
    let header = |n: &str| parts.headers.get(n).map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned());
    let scheme = header("x-forwarded-proto")
        .filter(|_| trusted)
        .map(|p| p.split(',').next().unwrap_or("http").trim().to_string())
        .unwrap_or_else(|| "http".into());
    let host = header("host").unwrap_or_else(|| format!("{}:{}", app.config.server.host, app.config.server.port));
    let req = Req {
        method: parts.method.clone(),
        path,
        query,
        headers: parts.headers.clone(),
        body: bytes,
        origin: format!("{scheme}://{host}"),
        params: vec![],
    };
    let method = req.method.to_string();
    let path_for_log = req.path.clone();
    let resp = app.route(req).await;
    tracing::debug!(
        target: "cortex.http",
        "{} {} {} {:.1}ms",
        method,
        path_for_log,
        resp.status().as_u16(),
        start.elapsed().as_secs_f64() * 1000.0
    );
    resp
}

/// Serve Streamable HTTP until the process is stopped.
pub async fn serve(config: Arc<CortexConfig>) -> Result<(), String> {
    let app = App::build(config.clone())?;
    if config.janitor.enabled {
        if let Some(identity) = app.identity.clone() {
            let cfg = config.clone();
            tokio::spawn(async move {
                loop {
                    let c = cfg.clone();
                    let i = identity.clone();
                    if tokio::task::spawn_blocking(move || crate::janitor::run_janitor_all(c, &i.db)).await.is_err() {
                        tracing::error!(target: "cortex.janitor", "janitor heartbeat failed");
                    }
                    tokio::time::sleep(std::time::Duration::from_secs(cfg.janitor.interval_seconds.max(1) as u64)).await;
                }
            });
        }
    }
    let router = axum::Router::new().fallback(entry).with_state(app);
    let addr = format!("{}:{}", config.server.host, config.server.port);
    let listener = tokio::net::TcpListener::bind(&addr).await.map_err(|e| format!("cannot bind {addr}: {e}"))?;
    tracing::info!("Uvicorn-compatible server listening on http://{addr}");
    axum::serve(listener, router.into_make_service_with_connect_info::<SocketAddr>())
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await
        .map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn route_patterns() {
        let parts = compile("/api/v1/vaults/{vault}/notes/{path:path}");
        let mut out = vec![];
        assert!(match_parts(&parts, "/api/v1/vaults/alice/notes/a/b.md", &mut out));
        assert_eq!(out, vec![("vault".to_string(), "alice".to_string()), ("path".to_string(), "a/b.md".to_string())]);
        let mut out = vec![];
        assert!(!match_parts(&compile("/api/v1/users/{username}"), "/api/v1/users/a/b", &mut out));
        let mut out = vec![];
        assert!(match_parts(&compile("/api/v1/admin/vault-grants/{username}/{vault}"), "/api/v1/admin/vault-grants/a/b", &mut out));
        assert_eq!(out.len(), 2);
    }
}
