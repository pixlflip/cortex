//! Validated YAML lifecycle metadata; note bodies remain opaque bytes
//! (port of cortex.memory_lifecycle).

use std::collections::HashMap;
use std::fs;
use std::os::unix::io::AsRawFd;
use std::path::Path;
use std::sync::{Arc, Condvar, Mutex};
use std::thread::ThreadId;

use once_cell::sync::Lazy;
use serde_json::{json, Value};

use crate::config::resolve_path;
use crate::yaml::{self, map_set, Yaml, YamlErrorKind};

pub const STATES: [&str; 5] = ["unreviewed", "draft", "current", "superseded", "disputed"];
pub const MANAGED: [&str; 6] = [
    "memory_state",
    "memory_state_changed_at",
    "memory_state_changed_by",
    "memory_state_reason",
    "memory_superseded_by",
    "memory_supersedes",
];

#[derive(Debug, Clone, thiserror::Error)]
#[error("{0}")]
pub struct LifecycleError(pub String);

fn lerr(m: impl Into<String>) -> LifecycleError {
    LifecycleError(m.into())
}

/// One raw line (bytes `splitlines(keepends=True)`: `\n`, `\r\n`, `\r`).
fn split_lines_keepends(b: &[u8]) -> Vec<&[u8]> {
    let mut out = Vec::new();
    let mut start = 0;
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'\n' => {
                out.push(&b[start..=i]);
                start = i + 1;
            }
            b'\r' => {
                if i + 1 < b.len() && b[i + 1] == b'\n' {
                    i += 1;
                }
                out.push(&b[start..=i]);
                start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    if start < b.len() {
        out.push(&b[start..]);
    }
    out
}

/// `\A---[ \t]*(?:\r\n|\n|\r)` → length of the match.
fn opening_len(raw: &[u8]) -> Option<usize> {
    if !raw.starts_with(b"---") {
        return None;
    }
    let mut i = 3;
    while i < raw.len() && (raw[i] == b' ' || raw[i] == b'\t') {
        i += 1;
    }
    if raw[i..].starts_with(b"\r\n") {
        Some(i + 2)
    } else if raw[i..].starts_with(b"\n") || raw[i..].starts_with(b"\r") {
        Some(i + 1)
    } else {
        None
    }
}

/// `---[ \t]*(?:\r\n|\n|\r)?` as a full match.
fn is_close_line(line: &[u8]) -> bool {
    if !line.starts_with(b"---") {
        return false;
    }
    let mut rest = &line[3..];
    while let Some((c, r)) = rest.split_first() {
        if *c == b' ' || *c == b'\t' {
            rest = r;
        } else {
            break;
        }
    }
    matches!(rest, b"" | b"\n" | b"\r" | b"\r\n")
}

pub struct Parsed {
    pub data: Vec<(Yaml, Yaml)>,
    pub body: Vec<u8>,
    pub nl: Option<Vec<u8>>,
    pub fm: Vec<u8>,
}

pub fn parse(raw: &[u8]) -> Result<Parsed, LifecycleError> {
    let Some(open) = opening_len(raw) else {
        if raw == b"---" {
            return Err(lerr("unclosed leading frontmatter"));
        }
        return Ok(Parsed { data: vec![], body: raw.to_vec(), nl: None, fm: vec![] });
    };
    let pos = open;
    let mut end = pos;
    for line in split_lines_keepends(&raw[pos..]) {
        if is_close_line(line) {
            let text = std::str::from_utf8(&raw[pos..end]).map_err(|_| lerr("malformed leading frontmatter"))?;
            let data = match yaml::load_unique(text) {
                Ok(v) => v,
                Err(e) => {
                    return Err(match e.kind {
                        YamlErrorKind::Yaml => lerr("malformed leading frontmatter"),
                        _ => lerr(e.message),
                    })
                }
            };
            let data = match data {
                Yaml::Null => vec![],
                Yaml::Map(m) => m,
                _ => return Err(lerr("leading frontmatter must be a mapping")),
            };
            let boundary = end + line.len();
            let nl = if raw[..open].ends_with(b"\r\n") { b"\r\n".to_vec() } else { b"\n".to_vec() };
            return Ok(Parsed { data, body: raw[boundary..].to_vec(), nl: Some(nl), fm: raw[..boundary].to_vec() });
        }
        end += line.len();
    }
    Err(lerr("malformed or unclosed leading frontmatter"))
}

pub fn inspect_memory(fm: &Yaml) -> Value {
    let Yaml::Map(_) = fm else {
        return json!({"state": "unreviewed", "warnings": ["frontmatter is not a mapping"]});
    };
    let Some(v) = fm.get("memory_state") else {
        return json!({"state": "unreviewed", "warnings": []});
    };
    let Some(s) = v.as_str().filter(|s| STATES.contains(s)) else {
        return json!({"state": "unreviewed", "warnings": ["invalid memory_state"]});
    };
    let mut warnings = vec![];
    if s == "disputed" {
        warnings.push("disputed memory: review before relying on its claims");
    } else if s == "superseded" {
        warnings.push("historical memory: superseded by a replacement");
    }
    json!({"state": s, "warnings": warnings})
}

pub fn inspect_memory_bytes(raw: &[u8]) -> Value {
    match parse(raw) {
        Ok(p) => inspect_memory(&Yaml::Map(p.data)),
        Err(_) => json!({"state": "unreviewed", "warnings": ["invalid frontmatter"]}),
    }
}

pub fn validate_memory_state(v: &Yaml) -> Result<String, LifecycleError> {
    match v.as_str().filter(|s| STATES.contains(s)) {
        Some(s) => Ok(s.to_string()),
        None => Err(lerr(format!("invalid memory_state; expected one of {}", STATES.join(", ")))),
    }
}

pub fn update_metadata_bytes(raw: &[u8], patch: &[(String, Yaml)]) -> Result<Vec<u8>, LifecycleError> {
    let p = parse(raw)?;
    let mut data = p.data;
    for (k, v) in patch {
        map_set(&mut data, Yaml::Str(k.clone()), v.clone());
    }
    let map = Yaml::Map(data);
    if let Some(v) = map.get("memory_state") {
        validate_memory_state(v)?;
    }
    let nl = p.nl.unwrap_or_else(|| b"\n".to_vec());
    let dumped = yaml::safe_dump(&map, true);
    let mut text = dumped.trim_end_matches('\n').as_bytes().to_vec();
    if nl != b"\n" {
        let s = String::from_utf8(text).unwrap().replace('\n', std::str::from_utf8(&nl).unwrap());
        text = s.into_bytes();
    }
    let mut out = b"---".to_vec();
    out.extend_from_slice(&nl);
    out.extend_from_slice(&text);
    out.extend_from_slice(&nl);
    out.extend_from_slice(b"---");
    out.extend_from_slice(&nl);
    out.extend_from_slice(&p.body);
    Ok(out)
}

pub fn utc_stamp() -> String {
    chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string()
}

pub fn memory_patch(state: &str, actor: &str, reason: &str) -> Result<Vec<(String, Yaml)>, LifecycleError> {
    validate_memory_state(&Yaml::Str(state.into()))?;
    if crate::pyfmt::py_strip(reason).is_empty() || crate::pyfmt::py_len(reason) > 2000 {
        return Err(lerr("reason must contain 1-2000 characters"));
    }
    Ok(vec![
        ("memory_state".into(), Yaml::Str(state.into())),
        ("memory_state_changed_at".into(), Yaml::Str(utc_stamp())),
        ("memory_state_changed_by".into(), Yaml::Str(actor.into())),
        ("memory_state_reason".into(), Yaml::Str(reason.into())),
    ])
}

pub fn parse_memory_bytes(raw: &[u8]) -> Result<(Vec<(Yaml, Yaml)>, Vec<u8>), LifecycleError> {
    let p = parse(raw)?;
    Ok((p.data, p.body))
}

// -- write coordination --------------------------------------------------------

#[derive(Default)]
struct ReLock {
    state: Mutex<(Option<ThreadId>, usize, Option<fs::File>)>,
    cv: Condvar,
}

static LOCKS: Lazy<Mutex<HashMap<String, Arc<ReLock>>>> = Lazy::new(|| Mutex::new(HashMap::new()));

pub struct VaultWriteGuard {
    lock: Arc<ReLock>,
}

impl Drop for VaultWriteGuard {
    fn drop(&mut self) {
        let mut st = self.lock.state.lock().unwrap();
        st.1 -= 1;
        if st.1 == 0 {
            if let Some(f) = st.2.take() {
                unsafe {
                    libc::flock(f.as_raw_fd(), libc::LOCK_UN);
                }
            }
            st.0 = None;
            self.lock.cv.notify_all();
        }
    }
}

/// Coordinate Cortex writers in this process and, via flock, other processes.
pub fn vault_write_lock(root: &Path) -> std::io::Result<VaultWriteGuard> {
    let key = resolve_path(root).to_string_lossy().into_owned();
    let lock = LOCKS.lock().unwrap().entry(key).or_default().clone();
    let me = std::thread::current().id();
    let mut st = lock.state.lock().unwrap();
    loop {
        match st.0 {
            Some(owner) if owner == me => {
                st.1 += 1;
                drop(st);
                return Ok(VaultWriteGuard { lock });
            }
            None => break,
            Some(_) => st = lock.cv.wait(st).unwrap(),
        }
    }
    let lock_dir = if root.join(".git").is_dir() { root.join(".git") } else { root.to_path_buf() };
    let f = fs::OpenOptions::new().append(true).create(true).read(true).open(lock_dir.join(".cortex-write.lock"))?;
    unsafe {
        libc::flock(f.as_raw_fd(), libc::LOCK_EX);
    }
    *st = (Some(me), 1, Some(f));
    drop(st);
    Ok(VaultWriteGuard { lock })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metadata_roundtrip() {
        let raw = b"---\r\ntitle: Caf\xc3\xa9\r\n---\r\nbody\r\n";
        let patch = vec![("memory_state".to_string(), Yaml::Str("current".into()))];
        let out = update_metadata_bytes(raw, &patch).unwrap();
        assert_eq!(out, b"---\r\ntitle: Caf\xc3\xa9\r\nmemory_state: current\r\n---\r\nbody\r\n".to_vec());
        assert!(parse(b"---\na: 1\na: 2\n---\n").err().unwrap().0 == "duplicate frontmatter key");
        assert_eq!(parse(b"---\n[a\n---\n").err().unwrap().0, "malformed leading frontmatter");
        assert_eq!(parse(b"---\n- a\n---\n").err().unwrap().0, "leading frontmatter must be a mapping");
        assert_eq!(parse(b"---\na: 1\n").err().unwrap().0, "malformed or unclosed leading frontmatter");
        assert_eq!(parse(b"plain").unwrap().body, b"plain".to_vec());
        let bad = update_metadata_bytes(b"x", &[("memory_state".into(), Yaml::Str("nope".into()))]);
        assert!(bad.is_err());
        let dir = tempfile::tempdir().unwrap();
        let g1 = vault_write_lock(dir.path()).unwrap();
        let g2 = vault_write_lock(dir.path()).unwrap();
        drop(g2);
        drop(g1);
    }
}
