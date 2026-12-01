//! Small Starlette-compatible request/response helpers for the HTTP layer.

use axum::body::Body;
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, Response, StatusCode};
use bytes::Bytes;
use serde_json::Value;

use crate::pyfmt::{dumps_with, DumpOpts};

pub type Resp = Response<Body>;

/// A fully buffered request, as the handlers see it.
#[derive(Debug, Clone)]
pub struct Req {
    pub method: Method,
    pub path: String,
    pub query: String,
    pub headers: HeaderMap,
    pub body: Bytes,
    /// `scheme://host` as the client addressed us (for absolute redirects).
    pub origin: String,
    pub params: Vec<(String, String)>,
}

impl Req {
    /// Case-insensitive header lookup; the first value, lossily decoded.
    pub fn header(&self, name: &str) -> Option<String> {
        self.headers.get(name).map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned())
    }

    pub fn query_params(&self) -> Vec<(String, String)> {
        parse_qsl(&self.query)
    }

    /// The last value for `key` (Starlette's ImmutableMultiDict semantics).
    pub fn query_get(&self, key: &str) -> Option<String> {
        multi_get(&self.query_params(), key)
    }

    pub fn path_param(&self, key: &str) -> String {
        self.params.iter().find(|(k, _)| k == key).map(|(_, v)| v.clone()).unwrap_or_default()
    }

    /// `request.form()` for an urlencoded body.
    pub fn form(&self) -> Vec<(String, String)> {
        let ct = self.header("content-type").unwrap_or_default().to_ascii_lowercase();
        if ct.starts_with("multipart/form-data") {
            return parse_multipart(&ct, &self.body);
        }
        parse_qsl(&String::from_utf8_lossy(&self.body))
    }

    pub fn cookie(&self, name: &str) -> Option<String> {
        for v in self.headers.get_all("cookie") {
            let s = String::from_utf8_lossy(v.as_bytes());
            for chunk in s.split(';') {
                let (k, val) = match chunk.split_once('=') {
                    Some((k, v)) => (k.trim(), v.trim()),
                    None => ("", chunk.trim()),
                };
                if k == name {
                    let val = val.strip_prefix('"').and_then(|v| v.strip_suffix('"')).unwrap_or(val);
                    return Some(val.to_string());
                }
            }
        }
        None
    }
}

pub fn multi_get(items: &[(String, String)], key: &str) -> Option<String> {
    items.iter().rev().find(|(k, _)| k == key).map(|(_, v)| v.clone())
}

pub fn unquote_plus(s: &str) -> String {
    let replaced = s.replace('+', " ");
    percent_encoding::percent_decode_str(&replaced).decode_utf8_lossy().into_owned()
}

/// `urllib.parse.parse_qsl(qs, keep_blank_values=True)`.
pub fn parse_qsl(qs: &str) -> Vec<(String, String)> {
    let mut out = vec![];
    for piece in qs.split('&') {
        if piece.is_empty() {
            continue;
        }
        let (k, v) = piece.split_once('=').unwrap_or((piece, ""));
        out.push((unquote_plus(k), unquote_plus(v)));
    }
    out
}

/// Minimal multipart/form-data text-field parser (no files).
fn parse_multipart(ct: &str, body: &[u8]) -> Vec<(String, String)> {
    let Some(boundary) = ct.split(';').find_map(|p| p.trim().strip_prefix("boundary=")) else { return vec![] };
    let boundary = boundary.trim_matches('"');
    let text = String::from_utf8_lossy(body);
    let delim = format!("--{boundary}");
    let mut out = vec![];
    for part in text.split(delim.as_str()).skip(1) {
        if part.starts_with("--") {
            break;
        }
        let part = part.strip_prefix("\r\n").unwrap_or(part);
        let Some((head, value)) = part.split_once("\r\n\r\n") else { continue };
        let value = value.strip_suffix("\r\n").unwrap_or(value);
        let name = head
            .split("\r\n")
            .find(|l| l.to_ascii_lowercase().starts_with("content-disposition"))
            .and_then(|l| l.split(';').find_map(|p| p.trim().strip_prefix("name=")))
            .map(|n| n.trim_matches('"').to_string());
        if let Some(n) = name {
            out.push((n, value.to_string()));
        }
    }
    out
}

pub fn status(code: u16) -> StatusCode {
    StatusCode::from_u16(code).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR)
}

pub fn set_header(resp: &mut Resp, name: &str, value: &str) {
    if let (Ok(n), Ok(v)) = (HeaderName::try_from(name), HeaderValue::from_str(value)) {
        resp.headers_mut().insert(n, v);
    }
}

pub fn append_header(resp: &mut Resp, name: &str, value: &str) {
    if let (Ok(n), Ok(v)) = (HeaderName::try_from(name), HeaderValue::from_str(value)) {
        resp.headers_mut().append(n, v);
    }
}

pub fn with_headers(mut resp: Resp, headers: &[(&str, &str)]) -> Resp {
    for (k, v) in headers {
        set_header(&mut resp, k, v);
    }
    resp
}

/// Starlette `Response(body, status_code)` with an optional media type.
pub fn raw(code: u16, body: impl Into<Bytes>, content_type: Option<&str>) -> Resp {
    let body: Bytes = body.into();
    let mut r = Response::new(Body::from(body));
    *r.status_mut() = status(code);
    if let Some(ct) = content_type {
        set_header(&mut r, "content-type", ct);
    }
    r
}

pub fn plain(code: u16, body: &str) -> Resp {
    raw(code, body.to_string(), None)
}

pub fn text(code: u16, body: &str) -> Resp {
    raw(code, body.to_string(), Some("text/plain; charset=utf-8"))
}

pub fn html(code: u16, body: &str) -> Resp {
    raw(code, body.to_string(), Some("text/html; charset=utf-8"))
}

pub fn empty(code: u16) -> Resp {
    raw(code, Bytes::new(), None)
}

/// Starlette `JSONResponse`: compact separators, non-ASCII kept.
pub fn compact_json(v: &Value) -> String {
    dumps_with(v, DumpOpts { sort_keys: false, compact: true, ensure_ascii: false })
}

pub fn json(code: u16, v: &Value) -> Resp {
    raw(code, compact_json(v), Some("application/json"))
}

/// Drop `null` members recursively from objects (pydantic `exclude_none`
/// over nested models). Arbitrary payload values (`jwks`) are left alone by
/// the callers that need it.
pub fn exclude_none(v: &Value) -> Value {
    match v {
        Value::Object(m) => Value::Object(m.iter().filter(|(_, v)| !v.is_null()).map(|(k, v)| (k.clone(), v.clone())).collect()),
        other => other.clone(),
    }
}

/// `urllib.parse.quote(url, safe=...)` as Starlette's RedirectResponse uses.
pub fn quote_redirect(url: &str) -> String {
    const SAFE: &str = ":/%#?=@[]!$&'()*+,;";
    let mut out = String::new();
    for b in url.as_bytes() {
        let c = *b as char;
        if c.is_ascii_alphanumeric() || "_.-~".contains(c) || SAFE.contains(c) {
            out.push(c);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

pub fn redirect(url: &str, code: u16) -> Resp {
    let mut r = empty(code);
    set_header(&mut r, "location", &quote_redirect(url));
    r
}

/// `urllib.parse.quote_plus(s)` (safe="").
pub fn quote_plus(s: &str) -> String {
    let mut out = String::new();
    for b in s.as_bytes() {
        let c = *b as char;
        if c.is_ascii_alphanumeric() || "_.-~".contains(c) {
            out.push(c);
        } else if c == ' ' {
            out.push('+');
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

/// `secrets.token_urlsafe(n)`.
pub fn token_urlsafe(n: usize) -> String {
    use base64::Engine;
    let mut buf = vec![0u8; n];
    rand::Rng::fill(&mut rand::rng(), buf.as_mut_slice());
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(buf)
}

/// `secrets.token_hex(n)`.
pub fn token_hex(n: usize) -> String {
    let mut buf = vec![0u8; n];
    rand::Rng::fill(&mut rand::rng(), buf.as_mut_slice());
    hex::encode(buf)
}

/// Python `html.escape(s, quote=True)`.
pub fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#x27;")
}

/// Pydantic `AnyUrl`/`AnyHttpUrl` normalisation (pydantic-core uses the same
/// WHATWG `url` crate). None when the value does not parse.
pub fn normalize_url(s: &str, http_only: bool) -> Option<String> {
    let u = url::Url::parse(s).ok()?;
    if http_only && !matches!(u.scheme(), "http" | "https") {
        return None;
    }
    if http_only && u.host_str().map(|h| h.is_empty()).unwrap_or(true) {
        return None;
    }
    Some(u.to_string())
}

pub fn now_secs() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

pub fn now_f64() -> f64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs_f64()).unwrap_or(0.0)
}
