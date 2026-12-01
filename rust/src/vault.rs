//! Vault Store — deterministic filesystem primitives over an Obsidian vault
//! (port of cortex.vault). Notes are addressed by relative POSIX path.

use std::fs;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use once_cell::sync::Lazy;
use regex::Regex;

use crate::config::resolve_path;
use crate::pyfmt::{py_len, py_prefix, py_splitlines, py_strip, universal_newlines};
use crate::yaml::{self, Yaml};

pub static FRONTMATTER_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?s)\A---\r?\n(.*?)\r?\n---\r?\n?(.*)\z").unwrap());
pub static HEADING_RE: Lazy<Regex> = Lazy::new(|| Regex::new(r"^(#{1,6})\s+(.*?)\s*#*\s*$").unwrap());

pub const NOTE_SUFFIXES: [&str; 2] = [".md", ".markdown"];

/// `PurePath(name).suffix` (Python 3.13 semantics).
pub fn path_suffix(name: &str) -> &str {
    match name.rfind('.') {
        Some(i) if i > 0 && i < name.len() - 1 => &name[i..],
        _ => "",
    }
}

fn is_note_name(name: &str) -> bool {
    NOTE_SUFFIXES.contains(&path_suffix(name).to_lowercase().as_str())
}

fn canonical_parts(path: &str) -> Option<Vec<&str>> {
    if path.is_empty() || path.contains('\0') || path.contains('\\') {
        return None;
    }
    if path.starts_with('/') || path.chars().nth(1) == Some(':') {
        return None;
    }
    let mut parts = Vec::new();
    for seg in path.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." || seg.starts_with('.') {
            return None;
        }
        parts.push(seg);
    }
    Some(parts)
}

/// Canonical, hidden-file-safe note path used before authorization.
pub fn canonical_note_path(path: &str) -> Option<String> {
    let parts = canonical_parts(path)?;
    if parts.is_empty() || !is_note_name(parts[parts.len() - 1]) {
        return None;
    }
    Some(parts.join("/"))
}

/// Canonicalize an attachment path while excluding hidden components.
pub fn canonical_asset_path(path: &str) -> Option<String> {
    let parts = canonical_parts(path)?;
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("/"))
    }
}

#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct VaultError(pub String);

fn verr(msg: impl Into<String>) -> VaultError {
    VaultError(msg.into())
}

/// Python `repr(str)` (enough for messages: picks quotes like CPython).
pub fn py_repr(s: &str) -> String {
    let quote = if s.contains('\'') && !s.contains('"') { '"' } else { '\'' };
    let mut out = String::new();
    out.push(quote);
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c == quote => {
                out.push('\\');
                out.push(c);
            }
            c if (c as u32) < 0x20 || c as u32 == 0x7f => out.push_str(&format!("\\x{:02x}", c as u32)),
            c if (0x80..0xa0).contains(&(c as u32)) => out.push_str(&format!("\\x{:02x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push(quote);
    out
}

#[derive(Debug, Clone, PartialEq)]
pub struct SearchHit {
    pub path: String,
    pub line: usize,
    pub snippet: String,
}

#[derive(Debug, Clone)]
pub struct Note {
    pub path: String,
    pub frontmatter: Vec<(Yaml, Yaml)>,
    pub body: String,
}

impl Note {
    /// The note rendered back to text (frontmatter via PyYAML-compatible dump).
    pub fn raw(&self) -> String {
        if self.frontmatter.is_empty() {
            return self.body.clone();
        }
        let dumped = yaml::safe_dump(&Yaml::Map(self.frontmatter.clone()), false);
        format!("---\n{}\n---\n{}", py_strip(&dumped), self.body)
    }

    pub fn fm(&self) -> Yaml {
        Yaml::Map(self.frontmatter.clone())
    }
}

/// Split a document into (frontmatter, body). Empty frontmatter if none.
pub fn split_frontmatter(text: &str) -> (Vec<(Yaml, Yaml)>, String) {
    let Some(m) = FRONTMATTER_RE.captures(text) else {
        return (vec![], text.to_string());
    };
    let raw = m.get(1).unwrap().as_str();
    let body = m.get(2).unwrap().as_str();
    match yaml::safe_load(raw) {
        Ok(Yaml::Map(map)) => (map, body.to_string()),
        Ok(Yaml::Null) => (vec![], body.to_string()),
        // `yaml.safe_load(...) or {}`: falsy scalars become {}.
        Ok(v) if !v.truthy() => (vec![], body.to_string()),
        _ => (vec![], text.to_string()),
    }
}

#[derive(Clone, Debug)]
pub struct VaultStore {
    pub root: PathBuf,
}

/// Walk `root` depth-first, returning every entry's path relative to `root`,
/// sorted like Python's `sorted(root.rglob("*"))` (component-wise). Symlinked
/// directories are not descended (Python 3.13 rglob semantics); hidden
/// directories are skipped since every caller filters them out.
fn walk(root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![PathBuf::new()];
    while let Some(rel) = stack.pop() {
        let Ok(entries) = fs::read_dir(root.join(&rel)) else { continue };
        for e in entries.flatten() {
            let child = rel.join(e.file_name());
            let ft = match e.file_type() {
                Ok(t) => t,
                Err(_) => continue,
            };
            if ft.is_dir() && !e.file_name().to_string_lossy().starts_with('.') {
                stack.push(child.clone());
            }
            out.push(child);
        }
    }
    out.sort();
    out
}

fn posix(rel: &Path) -> String {
    rel.components().map(|c| c.as_os_str().to_string_lossy().into_owned()).collect::<Vec<_>>().join("/")
}

impl VaultStore {
    pub fn new(root: &Path) -> Result<Self, VaultError> {
        let root = resolve_path(root);
        if !root.exists() {
            return Err(verr(format!("vault path does not exist: {}", root.display())));
        }
        if !root.is_dir() {
            return Err(verr(format!("vault path is not a directory: {}", root.display())));
        }
        Ok(VaultStore { root })
    }

    /// Resolve a vault-relative path, rejecting traversal and symlinks.
    pub fn resolve(&self, rel_path: &str) -> Result<PathBuf, VaultError> {
        let mut current = self.root.clone();
        for part in Path::new(rel_path).components() {
            current.push(part.as_os_str());
            if current.is_symlink() {
                return Err(verr(format!("symlink paths are not allowed: {}", py_repr(rel_path))));
            }
        }
        let candidate = resolve_path(&self.root.join(rel_path));
        if !candidate.starts_with(&self.root) {
            return Err(verr(format!("path escapes the vault: {}", py_repr(rel_path))));
        }
        Ok(candidate)
    }

    pub fn exists(&self, rel_path: &str) -> bool {
        self.resolve(rel_path).map(|p| p.is_file()).unwrap_or(false)
    }

    pub fn list_notes(&self) -> Vec<String> {
        walk(&self.root)
            .into_iter()
            .filter(|rel| {
                let full = self.root.join(rel);
                if !full.is_file() {
                    return false;
                }
                let name = rel.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
                is_note_name(&name)
            })
            .map(|rel| posix(&rel))
            .collect()
    }

    pub fn list_files(&self) -> Vec<String> {
        walk(&self.root)
            .into_iter()
            .filter(|rel| {
                let full = self.root.join(rel);
                if full.is_symlink() || !full.is_file() {
                    return false;
                }
                !rel.components().any(|c| c.as_os_str().to_string_lossy().starts_with('.'))
            })
            .map(|rel| posix(&rel))
            .collect()
    }

    pub fn read_text(&self, rel_path: &str) -> Result<String, VaultError> {
        let path = self.resolve(rel_path)?;
        if !path.is_file() {
            return Err(verr(format!("note not found: {}", rel_path)));
        }
        let bytes = fs::read(&path).map_err(|e| verr(e.to_string()))?;
        Ok(universal_newlines(&String::from_utf8_lossy(&bytes)))
    }

    pub fn read_bytes(&self, rel_path: &str, offset: i64, length: Option<i64>) -> Result<Vec<u8>, VaultError> {
        if offset < 0 || length.map(|l| l < 0).unwrap_or(false) {
            return Err(verr("offset and length must be non-negative"));
        }
        let path = self.resolve(rel_path)?;
        if !path.is_file() {
            return Err(verr(format!("file not found: {}", rel_path)));
        }
        let mut f = fs::File::open(&path).map_err(|e| verr(e.to_string()))?;
        f.seek(SeekFrom::Start(offset as u64)).map_err(|e| verr(e.to_string()))?;
        let mut buf = Vec::new();
        match length {
            None => {
                f.read_to_end(&mut buf).map_err(|e| verr(e.to_string()))?;
            }
            Some(l) => {
                f.take(l as u64).read_to_end(&mut buf).map_err(|e| verr(e.to_string()))?;
            }
        }
        Ok(buf)
    }

    pub fn read_note(&self, rel_path: &str) -> Result<Note, VaultError> {
        let text = self.read_text(rel_path)?;
        let (frontmatter, body) = split_frontmatter(&text);
        Ok(Note { path: rel_path.to_string(), frontmatter, body })
    }

    pub fn read_frontmatter(&self, rel_path: &str) -> Result<Vec<(Yaml, Yaml)>, VaultError> {
        Ok(self.read_note(rel_path)?.frontmatter)
    }

    /// Body of the section under `heading` up to the next heading of the
    /// same or shallower depth (case-insensitive heading match).
    pub fn read_section(&self, rel_path: &str, heading: &str) -> Result<String, VaultError> {
        let note = self.read_note(rel_path)?;
        let target = py_strip(heading).to_lowercase();
        let mut start: Option<usize> = None;
        let mut depth = 0;
        let mut out: Vec<&str> = Vec::new();
        for (i, line) in py_splitlines(&note.body).into_iter().enumerate() {
            let m = HEADING_RE.captures(line);
            if start.is_none() {
                if let Some(m) = &m {
                    if py_strip(m.get(2).unwrap().as_str()).to_lowercase() == target {
                        start = Some(i);
                        depth = m.get(1).unwrap().as_str().len();
                        out.push(line);
                    }
                }
                continue;
            }
            if let Some(m) = &m {
                if m.get(1).unwrap().as_str().len() <= depth {
                    break;
                }
            }
            out.push(line);
        }
        if start.is_none() {
            return Err(verr(format!("section {} not found in {}", py_repr(heading), rel_path)));
        }
        Ok(py_strip(&out.join("\n")).to_string())
    }

    /// Substring or regex search across note bodies (one hit per line).
    pub fn search(
        &self,
        query: &str,
        regex: bool,
        case_sensitive: bool,
        limit: usize,
        snippet_chars: usize,
    ) -> Result<Vec<SearchHit>, VaultError> {
        let pat = if regex { query.to_string() } else { fancy_regex::escape(query).into_owned() };
        let pat = if case_sensitive { pat } else { format!("(?i){}", pat) };
        let re = fancy_regex::Regex::new(&pat).map_err(|e| verr(format!("invalid regex: {}", e)))?;
        let mut hits = Vec::new();
        for rel in self.list_notes() {
            let Ok(text) = self.read_text(&rel) else { continue };
            for (i, line) in py_splitlines(&text).into_iter().enumerate() {
                if re.is_match(line).unwrap_or(false) {
                    let mut snippet = py_strip(line).to_string();
                    if py_len(&snippet) > snippet_chars {
                        snippet = format!("{}…", py_prefix(&snippet, snippet_chars).trim_end_matches(crate::pyfmt::is_py_space));
                    }
                    hits.push(SearchHit { path: rel.clone(), line: i + 1, snippet });
                    if hits.len() >= limit {
                        return Ok(hits);
                    }
                }
            }
        }
        Ok(hits)
    }

    fn atomic_write(&self, path: &Path, content: &[u8]) -> Result<(), VaultError> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| verr(e.to_string()))?;
        }
        let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        let tmp = path.with_file_name(format!(".{}.{}.tmp", name, std::process::id()));
        let res = fs::write(&tmp, content).and_then(|_| fs::rename(&tmp, path));
        if tmp.exists() {
            let _ = fs::remove_file(&tmp);
        }
        res.map_err(|e| verr(e.to_string()))
    }

    pub fn write_text(&self, rel_path: &str, text: &str) -> Result<PathBuf, VaultError> {
        let path = self.resolve(rel_path)?;
        self.atomic_write(&path, text.as_bytes())?;
        Ok(path)
    }

    pub fn write_bytes(&self, rel_path: &str, content: &[u8]) -> Result<PathBuf, VaultError> {
        let path = self.resolve(rel_path)?;
        self.atomic_write(&path, content)?;
        Ok(path)
    }

    pub fn create_note(&self, rel_path: &str, content: &str) -> Result<PathBuf, VaultError> {
        let path = self.resolve(rel_path)?;
        if path.exists() {
            return Err(verr(format!("note already exists: {}", rel_path)));
        }
        self.write_text(rel_path, content)
    }

    pub fn append(&self, rel_path: &str, text: &str, separator: &str) -> Result<PathBuf, VaultError> {
        let existing = self.read_text(rel_path)?;
        self.write_text(rel_path, &format!("{}{}{}", existing, separator, text))
    }

    pub fn delete_note(&self, rel_path: &str) -> Result<(), VaultError> {
        let path = self.resolve(rel_path)?;
        if !path.exists() {
            return Err(verr(format!("note not found: {}", rel_path)));
        }
        if !path.is_file() {
            return Err(verr(format!("not a file: {}", rel_path)));
        }
        fs::remove_file(&path).map_err(|e| verr(e.to_string()))
    }

    pub fn move_note(&self, src: &str, dest: &str, overwrite: bool) -> Result<PathBuf, VaultError> {
        let sp = self.resolve(src)?;
        if !sp.exists() {
            return Err(verr(format!("note not found: {}", src)));
        }
        if !sp.is_file() {
            return Err(verr(format!("not a file: {}", src)));
        }
        let dp = self.resolve(dest)?;
        if dp == sp {
            return Err(verr(format!("source and destination are the same: {}", src)));
        }
        if dp.is_dir() {
            return Err(verr(format!("destination is a directory: {}", dest)));
        }
        if dp.exists() && !overwrite {
            return Err(verr(format!("note already exists: {}", dest)));
        }
        if let Some(parent) = dp.parent() {
            fs::create_dir_all(parent).map_err(|e| verr(e.to_string()))?;
        }
        fs::rename(&sp, &dp).map_err(|e| verr(e.to_string()))?;
        Ok(dp)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_paths() {
        assert_eq!(canonical_note_path("a//./b.MD").as_deref(), Some("a/b.MD"));
        assert_eq!(canonical_note_path("../x.md"), None);
        assert_eq!(canonical_note_path(".obsidian/x.md"), None);
        assert_eq!(canonical_note_path("x.txt"), None);
        assert_eq!(canonical_note_path("C:x.md"), None);
        assert_eq!(canonical_asset_path("img/a.png").as_deref(), Some("img/a.png"));
    }

    #[test]
    fn store_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let s = VaultStore::new(dir.path()).unwrap();
        s.create_note("P/a.md", "---\ntitle: A\n---\n# H\nx\n## Sub\ny\n# Next\n").unwrap();
        s.write_text(".hidden/b.md", "z").unwrap();
        assert_eq!(s.list_notes(), vec!["P/a.md"]);
        let n = s.read_note("P/a.md").unwrap();
        assert_eq!(n.raw(), "---\ntitle: A\n---\n# H\nx\n## Sub\ny\n# Next\n");
        assert_eq!(s.read_section("P/a.md", "h").unwrap(), "# H\nx\n## Sub\ny");
        let hits = s.search("Y", false, false, 50, 160).unwrap();
        assert_eq!(hits, vec![SearchHit { path: "P/a.md".into(), line: 7, snippet: "y".into() }]);
        std::os::unix::fs::symlink(dir.path().join("P"), dir.path().join("L")).unwrap();
        assert!(s.read_text("L/a.md").unwrap_err().0.starts_with("symlink paths are not allowed"));
    }
}
