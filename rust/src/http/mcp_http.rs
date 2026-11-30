//! Streamable HTTP transport for MCP (the role of the Python SDK's
//! StreamableHTTPSessionManager + StreamableHTTPServerTransport, stateful
//! mode with SSE responses).

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::body::Body;
use bytes::Bytes;
use serde_json::{json, Value};
use tokio::sync::Notify;

use super::oauth::OAuthProvider;
use super::util::*;
use crate::mcp::{self, Message, SUPPORTED_PROTOCOL_VERSIONS};
use crate::server::CortexServer;

pub const MAX_BODY: usize = 4 * 1024 * 1024;
const MAX_SESSIONS: usize = 10_000;
const IDLE_TIMEOUT: Duration = Duration::from_secs(30 * 60);
const PING_EVERY: Duration = Duration::from_secs(15);
const DEFAULT_PROTOCOL: &str = "2025-03-26";
const SESSION_HEADER: &str = "mcp-session-id";
const INTERNAL_ERROR: i64 = -32603;

/// DNS-rebinding protection (`TransportSecuritySettings`).
#[derive(Debug, Clone)]
pub struct TransportSecurity {
    pub enabled: bool,
    pub allowed_hosts: Vec<String>,
    pub allowed_origins: Vec<String>,
}

fn allowed(value: &str, list: &[String]) -> bool {
    list.iter().any(|a| {
        a == value || a.strip_suffix(":*").map(|base| value.starts_with(&format!("{base}:"))).unwrap_or(false)
    })
}

impl TransportSecurity {
    fn validate(&self, req: &Req, is_post: bool) -> Option<Resp> {
        if is_post {
            let ct = req.header("content-type").unwrap_or_default();
            if !ct.to_ascii_lowercase().starts_with("application/json") {
                return Some(plain(400, "Invalid Content-Type header"));
            }
        }
        if !self.enabled {
            return None;
        }
        match req.header("host") {
            Some(h) if allowed(&h, &self.allowed_hosts) => {}
            _ => return Some(plain(421, "Invalid Host header")),
        }
        if let Some(o) = req.header("origin") {
            if !allowed(&o, &self.allowed_origins) {
                return Some(plain(403, "Invalid Origin header"));
            }
        }
        None
    }
}

struct McpSession {
    id: String,
    owner: Option<String>,
    proto: mcp::Session,
    terminated: AtomicBool,
    get_stream: AtomicBool,
    in_flight: AtomicUsize,
    last_active: Mutex<Instant>,
    closed: Notify,
}

impl McpSession {
    fn terminate(&self) {
        self.terminated.store(true, Ordering::SeqCst);
        self.closed.notify_waiters();
    }
    fn touch(&self) {
        *self.last_active.lock().unwrap() = Instant::now();
    }
}

/// Keeps a session alive while a request (or GET stream) is in flight.
struct InFlight(Arc<McpSession>);

impl InFlight {
    fn new(s: Arc<McpSession>) -> Self {
        s.in_flight.fetch_add(1, Ordering::SeqCst);
        s.touch();
        InFlight(s)
    }
}

impl Drop for InFlight {
    fn drop(&mut self) {
        self.0.touch();
        self.0.in_flight.fetch_sub(1, Ordering::SeqCst);
    }
}

pub struct McpHttp {
    pub server: Arc<CortexServer>,
    pub oauth: Option<Arc<OAuthProvider>>,
    pub security: TransportSecurity,
    sessions: Mutex<HashMap<String, Arc<McpSession>>>,
}

fn rpc_error(code: u16, rpc_code: i64, message: &str, session: Option<&str>) -> Resp {
    let body = json!({"jsonrpc": "2.0", "id": "server-error", "error": {"code": rpc_code, "message": message}});
    let mut r = json(code, &body);
    if let Some(s) = session {
        set_header(&mut r, SESSION_HEADER, s);
    }
    r
}

fn sse_event(v: &Value) -> Bytes {
    Bytes::from(format!("event: message\r\ndata: {}\r\n\r\n", serde_json::to_string(v).unwrap_or_default()))
}

fn ping() -> Bytes {
    Bytes::from(format!(": ping - {}\r\n\r\n", chrono::Utc::now().format("%Y-%m-%d %H:%M:%S%.6f%:z")))
}

fn sse_response(session: &str, body: Body) -> Resp {
    let mut r = axum::http::Response::new(body);
    for (k, v) in [
        ("cache-control", "no-cache, no-transform"),
        ("connection", "keep-alive"),
        ("content-type", "text/event-stream"),
        ("x-accel-buffering", "no"),
        (SESSION_HEADER, session),
    ] {
        set_header(&mut r, k, v);
    }
    r
}

fn accepts(req: &Req) -> (bool, bool) {
    let accept = req.header("accept").unwrap_or_default();
    let types: Vec<&str> = accept.split(',').map(|t| t.trim()).collect();
    (
        types.iter().any(|t| t.starts_with("application/json")),
        types.iter().any(|t| t.starts_with("text/event-stream")),
    )
}

impl McpHttp {
    pub fn new(server: Arc<CortexServer>, oauth: Option<Arc<OAuthProvider>>, security: TransportSecurity) -> Arc<Self> {
        let me = Arc::new(McpHttp { server, oauth, security, sessions: Mutex::new(HashMap::new()) });
        let weak = Arc::downgrade(&me);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(30)).await;
                let Some(me) = weak.upgrade() else { break };
                me.reap();
            }
        });
        me
    }

    fn reap(&self) {
        let mut sessions = self.sessions.lock().unwrap();
        sessions.retain(|_, s| {
            let idle = s.in_flight.load(Ordering::SeqCst) == 0 && s.last_active.lock().unwrap().elapsed() >= IDLE_TIMEOUT;
            if idle {
                tracing::info!("Session {} idle timeout", s.id);
                s.terminate();
            }
            !idle
        });
    }

    /// Handle one authenticated request on the MCP path.
    pub async fn handle(self: &Arc<Self>, req: Req, client_id: String, token: String) -> Resp {
        let request_session = req.header(SESSION_HEADER);
        let existing = request_session.as_ref().and_then(|id| self.sessions.lock().unwrap().get(id).cloned());
        if let Some(session) = existing {
            if session.owner.as_deref() != Some(client_id.as_str()) {
                tracing::warn!("Rejecting request for session: credential does not match the one that created the session");
                return rpc_error(404, mcp::INVALID_REQUEST, "Session not found", None);
            }
            let resp = self.transport(&session, req, token).await;
            if session.terminated.load(Ordering::SeqCst) {
                self.sessions.lock().unwrap().remove(&session.id);
            }
            return resp;
        }
        if request_session.is_some() {
            return rpc_error(404, mcp::INVALID_REQUEST, "Session not found", None);
        }
        let session = {
            let mut sessions = self.sessions.lock().unwrap();
            if sessions.len() >= MAX_SESSIONS {
                tracing::warn!("Refusing to open a new session: {MAX_SESSIONS} sessions are already open");
                return rpc_error(503, INTERNAL_ERROR, "Too many open sessions", None);
            }
            let id = uuid::Uuid::new_v4().simple().to_string();
            let s = Arc::new(McpSession {
                id: id.clone(),
                owner: Some(client_id),
                proto: mcp::Session::default(),
                terminated: AtomicBool::new(false),
                get_stream: AtomicBool::new(false),
                in_flight: AtomicUsize::new(0),
                last_active: Mutex::new(Instant::now()),
                closed: Notify::new(),
            });
            sessions.insert(id, s.clone());
            s
        };
        let resp = self.transport(&session, req, token).await;
        if resp.status().as_u16() >= 400 || session.terminated.load(Ordering::SeqCst) {
            session.terminate();
            self.sessions.lock().unwrap().remove(&session.id);
        }
        resp
    }

    fn check_session(&self, session: &McpSession, req: &Req) -> Option<Resp> {
        let sid = Some(session.id.as_str());
        match req.header(SESSION_HEADER) {
            None => return Some(rpc_error(400, mcp::INVALID_REQUEST, "Bad Request: Missing session ID", sid)),
            Some(h) if h != session.id => {
                return Some(rpc_error(404, mcp::INVALID_REQUEST, "Not Found: Invalid or expired session ID", sid))
            }
            _ => {}
        }
        let version = req.header("mcp-protocol-version").unwrap_or_else(|| DEFAULT_PROTOCOL.to_string());
        if !SUPPORTED_PROTOCOL_VERSIONS.contains(&version.as_str()) {
            let msg = format!(
                "Bad Request: Unsupported protocol version: {version}. Supported versions: {}",
                SUPPORTED_PROTOCOL_VERSIONS.join(", ")
            );
            return Some(rpc_error(400, mcp::INVALID_REQUEST, &msg, sid));
        }
        None
    }

    async fn transport(self: &Arc<Self>, session: &Arc<McpSession>, req: Req, token: String) -> Resp {
        let is_post = req.method == axum::http::Method::POST;
        if let Some(r) = self.security.validate(&req, is_post) {
            return r;
        }
        let sid = Some(session.id.as_str());
        if session.terminated.load(Ordering::SeqCst) {
            return rpc_error(404, mcp::INVALID_REQUEST, "Not Found: Session has been terminated", sid);
        }
        match req.method.as_str() {
            "POST" => self.post(session, req, token).await,
            "GET" => self.get(session, req),
            "DELETE" => {
                if let Some(r) = self.check_session(session, &req) {
                    return r;
                }
                session.terminate();
                let mut r = empty(200);
                set_header(&mut r, "content-type", "application/json");
                set_header(&mut r, SESSION_HEADER, &session.id);
                r
            }
            _ => {
                let mut r = rpc_error(405, mcp::INVALID_REQUEST, "Method Not Allowed", sid);
                set_header(&mut r, "allow", "GET, POST, DELETE");
                r
            }
        }
    }

    async fn post(self: &Arc<Self>, session: &Arc<McpSession>, req: Req, token: String) -> Resp {
        let sid = Some(session.id.as_str());
        let (json_ok, sse_ok) = accepts(&req);
        if !(json_ok && sse_ok) {
            return rpc_error(
                406,
                mcp::INVALID_REQUEST,
                "Not Acceptable: Client must accept both application/json and text/event-stream",
                sid,
            );
        }
        let ct = req.header("content-type").unwrap_or_default();
        let base = ct.split(';').next().unwrap_or("");
        if !base.split(',').any(|p| p.trim() == "application/json") {
            return rpc_error(415, mcp::INVALID_REQUEST, "Unsupported Media Type: Content-Type must be application/json", sid);
        }
        let raw: Value = match serde_json::from_slice(&req.body) {
            Ok(v) => v,
            Err(e) => return rpc_error(400, mcp::PARSE_ERROR, &format!("Parse error: {e}"), sid),
        };
        let msg = match mcp::parse_message(&raw) {
            Ok(m) => m,
            Err(e) => return rpc_error(400, mcp::INVALID_PARAMS, &format!("Validation error: {e}"), sid),
        };
        let is_init = matches!(&msg, Message::Request { method, .. } if method == "initialize");
        if is_init {
            if let Some(h) = req.header(SESSION_HEADER) {
                if h != session.id {
                    return rpc_error(404, mcp::INVALID_REQUEST, "Not Found: Invalid or expired session ID", sid);
                }
            }
        } else if let Some(r) = self.check_session(session, &req) {
            return r;
        }
        let guard = InFlight::new(session.clone());
        let is_request = matches!(msg, Message::Request { .. });
        let me = self.clone();
        let sess = session.clone();
        let work = tokio::task::spawn_blocking(move || {
            let server = &me.server;
            let client_id = sess.owner.clone().unwrap_or_default();
            let oauth = me.oauth.clone();
            let principal = || -> Result<crate::config::Principal, String> {
                if let Some(p) = &oauth {
                    if let Some((principal, _)) = p.resolve_delegated_principal(&token) {
                        return Ok(principal);
                    }
                }
                server.principal_for_subject(&client_id, Some(&token))
            };
            mcp::handle(server, &principal, &sess.proto, msg)
        });
        if !is_request {
            let _ = work.await;
            drop(guard);
            let mut r = empty(202);
            set_header(&mut r, "content-type", "application/json");
            set_header(&mut r, SESSION_HEADER, &session.id);
            return r;
        }
        let stream = async_stream::stream! {
            let _guard = guard;
            let mut work = work;
            let mut ticker = tokio::time::interval_at(tokio::time::Instant::now() + PING_EVERY, PING_EVERY);
            loop {
                tokio::select! {
                    done = &mut work => {
                        let response = match done {
                            Ok(Some(v)) => v,
                            Ok(None) => break,
                            Err(e) => {
                                tracing::error!("MCP handler crashed: {e}");
                                mcp::error_response(json!(null), INTERNAL_ERROR, "Internal error")
                            }
                        };
                        yield Ok::<Bytes, std::io::Error>(sse_event(&response));
                        break;
                    }
                    _ = ticker.tick() => {
                        yield Ok(ping());
                    }
                }
            }
        };
        sse_response(&session.id, Body::from_stream(stream))
    }

    fn get(self: &Arc<Self>, session: &Arc<McpSession>, req: Req) -> Resp {
        let sid = Some(session.id.as_str());
        let (_, sse_ok) = accepts(&req);
        if !sse_ok {
            return rpc_error(406, mcp::INVALID_REQUEST, "Not Acceptable: Client must accept text/event-stream", sid);
        }
        if let Some(r) = self.check_session(session, &req) {
            return r;
        }
        if session.get_stream.swap(true, Ordering::SeqCst) {
            return rpc_error(409, mcp::INVALID_REQUEST, "Conflict: Only one SSE stream is allowed per session", sid);
        }
        struct StreamFlag(Arc<McpSession>);
        impl Drop for StreamFlag {
            fn drop(&mut self) {
                self.0.get_stream.store(false, Ordering::SeqCst);
            }
        }
        let guard = InFlight::new(session.clone());
        let flag = StreamFlag(session.clone());
        let sess = session.clone();
        let stream = async_stream::stream! {
            let _guard = guard;
            let _flag = flag;
            let mut ticker = tokio::time::interval_at(tokio::time::Instant::now() + PING_EVERY, PING_EVERY);
            loop {
                if sess.terminated.load(Ordering::SeqCst) {
                    break;
                }
                tokio::select! {
                    _ = sess.closed.notified() => break,
                    _ = ticker.tick() => yield Ok::<Bytes, std::io::Error>(ping()),
                }
            }
        };
        sse_response(&session.id, Body::from_stream(stream))
    }
}
