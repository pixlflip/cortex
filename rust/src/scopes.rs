//! Scoping: which vault paths a principal may see (port of cortex.scopes).
//!
//! A scope is a glob over vault-relative POSIX paths. `*` stays inside one
//! path segment, `**` crosses `/`, `?` is one non-`/` character. A path is
//! visible when it matches any term; a conjunction term (built only by
//! [`intersect_scopes`]) needs every glob to match.

use std::collections::HashMap;
use std::sync::Mutex;

use once_cell::sync::Lazy;
use regex::Regex;
use serde_json::Value;

/// One scope term: a glob, or a conjunction of globs (all must match).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Scope {
    Glob(String),
    All(Vec<String>),
}

impl Scope {
    pub fn glob(s: impl Into<String>) -> Scope {
        Scope::Glob(s.into())
    }

    /// JSON discovery form: a string, or an array of globs for a conjunction.
    pub fn to_json(&self) -> Value {
        match self {
            Scope::Glob(g) => Value::String(g.clone()),
            Scope::All(gs) => Value::Array(gs.iter().cloned().map(Value::String).collect()),
        }
    }
}

pub fn globs(items: &[&str]) -> Vec<Scope> {
    items.iter().map(|s| Scope::glob(*s)).collect()
}

pub fn from_strings(items: &[String]) -> Vec<Scope> {
    items.iter().map(|s| Scope::Glob(s.clone())).collect()
}

/// Exact intersection of two glob unions (AND distributed over OR).
/// `None` means no restriction; an empty list denies everything.
pub fn intersect_scopes(grants: &[String], limits: Option<&[String]>) -> Vec<Scope> {
    let Some(limits) = limits else {
        return from_strings(grants);
    };
    let mut terms: Vec<Scope> = Vec::new();
    for grant in grants {
        for limit in limits {
            let term = if grant == limit {
                Scope::Glob(grant.clone())
            } else {
                Scope::All(vec![grant.clone(), limit.clone()])
            };
            if !terms.contains(&term) {
                terms.push(term);
            }
        }
    }
    terms
}

pub const INVALID_SCOPES_LIST: &str = "scopes must be a list of at most 128 path globs";
pub const INVALID_SCOPES_GLOB: &str = "scopes must contain canonical vault-relative path globs";

/// Validate explicit, vault-relative globs without repairing input.
pub fn validate_grant_scopes(value: &Value) -> Result<Vec<String>, String> {
    let Value::Array(items) = value else {
        return Err(INVALID_SCOPES_LIST.into());
    };
    if items.len() > 128 {
        return Err(INVALID_SCOPES_LIST.into());
    }
    let mut out: Vec<String> = Vec::new();
    for item in items {
        let Value::String(p) = item else {
            return Err(INVALID_SCOPES_GLOB.into());
        };
        if !glob_is_canonical(p) {
            return Err(INVALID_SCOPES_GLOB.into());
        }
        if !out.contains(p) {
            out.push(p.clone());
        }
    }
    Ok(out)
}

fn glob_is_canonical(p: &str) -> bool {
    !p.is_empty()
        && p.chars().count() <= 1024
        && p == py_strip(p)
        && !p.contains('\\')
        && !p.chars().any(|c| (c as u32) < 32 || c as u32 == 127)
        && !p.split('/').any(|part| part.is_empty() || part.starts_with('.'))
}

/// Python's `str.strip()` (strips Unicode whitespace).
pub fn py_strip(s: &str) -> &str {
    s.trim_matches(|c: char| c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c))
}

static CACHE: Lazy<Mutex<HashMap<String, Regex>>> = Lazy::new(|| Mutex::new(HashMap::new()));

fn compile(pattern: &str) -> Regex {
    if let Some(r) = CACHE.lock().unwrap().get(pattern) {
        return r.clone();
    }
    let p = pattern.trim_start_matches('/');
    let chars: Vec<char> = p.chars().collect();
    let mut out = String::from(r"\A(?:");
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c == '*' {
            if i + 1 < chars.len() && chars[i + 1] == '*' {
                out.push_str(".*");
                i += 2;
            } else {
                out.push_str("[^/]*");
                i += 1;
            }
        } else if c == '?' {
            out.push_str("[^/]");
            i += 1;
        } else {
            out.push_str(&regex::escape(&c.to_string()));
            i += 1;
        }
    }
    out.push_str(r")\z");
    let re = Regex::new(&out).expect("scope regex");
    let mut cache = CACHE.lock().unwrap();
    if cache.len() > 512 {
        cache.clear();
    }
    cache.insert(pattern.to_string(), re.clone());
    re
}

fn match_one(path: &str, pattern: &str) -> bool {
    compile(pattern).is_match(path.trim_start_matches('/'))
}

/// Match a union of globs/conjunctions. Empty or invalid terms deny.
pub fn path_allowed(path: &str, scopes: &[Scope]) -> bool {
    scopes.iter().any(|scope| match scope {
        Scope::Glob(g) => match_one(path, g),
        Scope::All(gs) => !gs.is_empty() && gs.iter().all(|g| match_one(path, g)),
    })
}

pub fn filter_paths(paths: Vec<String>, scopes: &[Scope]) -> Vec<String> {
    paths.into_iter().filter(|p| path_allowed(p, scopes)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn globs_are_segment_bounded() {
        let s = globs(&["Notes/*.md"]);
        assert!(path_allowed("Notes/a.md", &s));
        assert!(!path_allowed("Notes/sub/a.md", &s));
        assert!(path_allowed("Notes/sub/a.md", &globs(&["Notes/**"])));
        assert!(path_allowed("anything/at/all", &globs(&["**"])));
        assert!(path_allowed("a.md", &globs(&["?.md"])));
        assert!(!path_allowed("a.md", &[]));
        assert!(!path_allowed("a.md", &[Scope::All(vec![])]));
        assert!(path_allowed("/Notes/a.md", &s));
    }

    #[test]
    fn intersection() {
        let grants = vec!["Projects/**".to_string()];
        let t = intersect_scopes(&grants, Some(&["**".to_string(), "Projects/**".to_string()]));
        assert_eq!(t.len(), 2);
        assert!(path_allowed("Projects/x.md", &t));
        assert!(!path_allowed("Other/x.md", &t));
        assert!(intersect_scopes(&grants, Some(&[])).is_empty());
    }

    #[test]
    fn validation() {
        assert_eq!(validate_grant_scopes(&json!(["a/**", "a/**"])).unwrap(), vec!["a/**"]);
        assert!(validate_grant_scopes(&json!([".git/**"])).is_err());
        assert!(validate_grant_scopes(&json!(["a//b"])).is_err());
        assert!(validate_grant_scopes(&json!([" a"])).is_err());
        assert!(validate_grant_scopes(&json!("a")).is_err());
    }
}
