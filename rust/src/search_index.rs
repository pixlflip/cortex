//! Search Index — SQLite FTS5/BM25 ranked keyword search over a vault, plus
//! the optional semantic vector store (port of cortex.search_index).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use once_cell::sync::Lazy;
use regex::Regex;
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Value};

use crate::embeddings::{dot, normalized, pack_normalized, unpack, EmbeddingError, EmbeddingProvider};
use crate::pwhash::sha256_hex;
use crate::pyfmt::{py_len, py_prefix, py_rstrip, py_split, py_splitlines, py_strip};
use crate::vault::{VaultStore, HEADING_RE};
use crate::yaml::Yaml;

pub const SCHEMA_VERSION: &str = "1";
const W_TITLE: f64 = 5.0;
const W_HEADINGS: f64 = 3.0;
const W_TAGS: f64 = 4.0;
const W_BODY: f64 = 1.0;
const COL_BODY: i64 = 4;

static FTS_OPERATOR_CHARS: Lazy<Regex> = Lazy::new(|| Regex::new(r#"["*^:(){}\[\]]"#).unwrap());
static QUOTED_PHRASE_RE: Lazy<Regex> = Lazy::new(|| Regex::new(r#""([^"]+)""#).unwrap());

#[derive(Debug, Clone, PartialEq)]
pub struct IndexHit {
    pub path: String,
    pub score: f64,
    pub snippet: String,
    pub line: i64,
    pub headings: String,
    pub body: String,
}

pub fn utcnow_iso() -> String {
    chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string()
}

pub fn split_tags(raw: Option<&Yaml>) -> String {
    match raw {
        None | Some(Yaml::Null) => String::new(),
        Some(Yaml::Seq(items)) => items
            .iter()
            .map(|t| py_strip(&t.py_str()).to_string())
            .filter(|t| !t.is_empty())
            .collect::<Vec<_>>()
            .join(" "),
        Some(Yaml::Str(s)) => s.split(',').map(py_strip).filter(|t| !t.is_empty()).collect::<Vec<_>>().join(" "),
        Some(other) => other.py_str(),
    }
}

/// `Path(rel).stem`.
pub fn path_stem(rel: &str) -> &str {
    let name = rel.rsplit('/').next().unwrap_or(rel);
    match name.rfind('.') {
        Some(i) if i > 0 && i < name.len() - 1 => &name[..i],
        _ => name,
    }
}

pub fn derive_title(rel: &str, fm: &[(Yaml, Yaml)], body: &str) -> String {
    if let Some(t) = Yaml::Map(fm.to_vec()).get("title") {
        if t.truthy() {
            return t.py_str();
        }
    }
    for line in py_splitlines(body) {
        if let Some(m) = HEADING_RE.captures(line) {
            if m.get(1).unwrap().as_str().len() == 1 {
                return py_strip(m.get(2).unwrap().as_str()).to_string();
            }
        }
    }
    path_stem(rel).to_string()
}

#[derive(Debug, Clone, PartialEq)]
pub struct Chunk {
    pub headings: String,
    pub start_line: i64,
    pub text: String,
}

fn py_suffix(s: &str, n: usize) -> &str {
    let len = py_len(s);
    if n >= len {
        return s;
    }
    match s.char_indices().nth(len - n) {
        Some((i, _)) => &s[i..],
        None => "",
    }
}

fn split_paragraphs_with_overlap(lines: &[&str], start_line: i64, chunk_chars: i64, overlap: i64) -> Vec<(i64, String)> {
    let text = lines.join("\n");
    if py_len(&text) as i64 <= chunk_chars {
        return if py_strip(&text).is_empty() { vec![] } else { vec![(start_line, text)] };
    }
    let mut paragraphs: Vec<(i64, String)> = Vec::new();
    let mut buf: Vec<&str> = Vec::new();
    let mut buf_start = start_line;
    for (i, line) in lines.iter().enumerate() {
        let lineno = start_line + i as i64;
        if py_strip(line).is_empty() {
            if !buf.is_empty() {
                paragraphs.push((buf_start, buf.join("\n")));
                buf.clear();
            }
            continue;
        }
        if buf.is_empty() {
            buf_start = lineno;
        }
        buf.push(line);
    }
    if !buf.is_empty() {
        paragraphs.push((buf_start, buf.join("\n")));
    }
    let min_fill = std::cmp::max(1, (chunk_chars as f64 * 0.4) as i64);
    let mut out = Vec::new();
    let mut cur_start = paragraphs.first().map(|p| p.0).unwrap_or(start_line);
    let mut cur_parts: Vec<String> = Vec::new();
    let mut cur_len: i64 = 0;
    for (p_start, p_text) in paragraphs {
        let plen = py_len(&p_text) as i64;
        if !cur_parts.is_empty() && cur_len >= min_fill && cur_len + plen + 2 > chunk_chars {
            let joined = py_strip(&cur_parts.join("\n\n")).to_string();
            if !joined.is_empty() {
                out.push((cur_start, joined.clone()));
            }
            let carry = if overlap > 0 { py_suffix(&joined, overlap as usize).to_string() } else { String::new() };
            cur_len = py_len(&carry) as i64;
            cur_parts = if carry.is_empty() { vec![] } else { vec![carry] };
            cur_start = p_start;
        }
        cur_parts.push(p_text);
        cur_len += plen + 2;
    }
    if !cur_parts.is_empty() {
        let joined = py_strip(&cur_parts.join("\n\n")).to_string();
        if !joined.is_empty() {
            out.push((cur_start, joined));
        }
    }
    out
}

fn flush<'a>(sections: &mut Vec<(String, i64, Vec<&'a str>)>, crumb: &str, start: i64, lines: &[&'a str]) {
    if !lines.is_empty() && lines.iter().any(|l| !py_strip(l).is_empty()) {
        sections.push((crumb.to_string(), start, lines.to_vec()));
    }
}

/// Split a note body into heading-aware chunks.
pub fn chunk_note(body: &str, chunk_chars: i64, overlap: i64) -> Vec<Chunk> {
    let lines = py_splitlines(body);
    let mut sections: Vec<(String, i64, Vec<&str>)> = Vec::new();
    let mut stack: Vec<(usize, String)> = Vec::new();
    let mut crumb = String::new();
    let mut cur_start: i64 = 1;
    let mut cur_lines: Vec<&str> = Vec::new();
    for (i, line) in lines.iter().enumerate() {
        if let Some(m) = HEADING_RE.captures(line) {
            flush(&mut sections, &crumb, cur_start, &cur_lines);
            let depth = m.get(1).unwrap().as_str().len();
            let text = py_strip(m.get(2).unwrap().as_str()).to_string();
            stack.retain(|s| s.0 < depth);
            stack.push((depth, text));
            crumb = stack.iter().map(|s| s.1.as_str()).collect::<Vec<_>>().join(" > ");
            cur_start = i as i64 + 1;
            cur_lines = vec![line];
        } else {
            cur_lines.push(line);
        }
    }
    flush(&mut sections, &crumb, cur_start, &cur_lines);
    if sections.is_empty() {
        sections.push((String::new(), 1, lines.clone()));
    }
    let mut chunks = Vec::new();
    for (crumb, start, sec_lines) in sections {
        for (ps, pt) in split_paragraphs_with_overlap(&sec_lines, start, chunk_chars, overlap) {
            if !py_strip(&pt).is_empty() {
                chunks.push(Chunk { headings: crumb.clone(), start_line: ps, text: pt });
            }
        }
    }
    chunks
}

/// Turn arbitrary user input into a safe FTS5 MATCH expression.
pub fn sanitize_fts_query(raw: &str) -> String {
    if raw.is_empty() || py_strip(raw).is_empty() {
        return String::new();
    }
    let mut parts: Vec<String> = Vec::new();
    let remainder = QUOTED_PHRASE_RE.replace_all(raw, |c: &regex::Captures| {
        let phrase = py_strip(c.get(1).unwrap().as_str());
        if !phrase.is_empty() {
            let cleaned = phrase.replace('"', " ");
            let cleaned = py_strip(&cleaned);
            if !cleaned.is_empty() {
                parts.push(format!("\"{}\"", cleaned));
            }
        }
        " ".to_string()
    });
    for tok in py_split(&remainder) {
        let cleaned = FTS_OPERATOR_CHARS.replace_all(tok, "");
        let cleaned = py_strip(&cleaned);
        if !cleaned.is_empty() {
            parts.push(format!("\"{}\"", cleaned));
        }
    }
    parts.join(" OR ")
}

/// Python's `os.stat().st_mtime` (double from sec + nsec * 1e-9).
pub fn py_mtime(meta: &std::fs::Metadata) -> f64 {
    use std::os::unix::fs::MetadataExt;
    meta.mtime() as f64 + meta.mtime_nsec() as f64 * 1e-9
}

pub struct SearchIndex {
    pub vault: VaultStore,
    pub path: PathBuf,
    pub chunk_chars: i64,
    pub overlap: i64,
    pub enabled: bool,
    state: Mutex<State>,
}

struct State {
    conn: Option<Connection>,
    fts_available: bool,
}

type SqlResult<T> = rusqlite::Result<T>;

fn open(path: &Path) -> SqlResult<Connection> {
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let conn = Connection::open(path)?;
    conn.busy_timeout(std::time::Duration::from_millis(5000))?;
    Ok(conn)
}

fn init_schema(conn: &Connection) -> SqlResult<bool> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS notes ( path TEXT PRIMARY KEY, mtime REAL, size INTEGER, title TEXT);
         CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);
         CREATE TABLE IF NOT EXISTS chunk_embeddings ( path TEXT NOT NULL, start_line INTEGER NOT NULL, content_hash TEXT NOT NULL, model_id TEXT NOT NULL, dimensions INTEGER NOT NULL, vector BLOB NOT NULL, updated_at TEXT NOT NULL, PRIMARY KEY (path, start_line, model_id));
         CREATE INDEX IF NOT EXISTS chunk_embeddings_model ON chunk_embeddings(model_id);",
    )?;
    if let Err(e) = conn.execute(
        "CREATE VIRTUAL TABLE IF NOT EXISTS chunks USING fts5( path UNINDEXED, title, headings, tags, body, start_line UNINDEXED, tokenize='porter unicode61')",
        [],
    ) {
        tracing::warn!("FTS5 virtual table creation failed ({}); disabling ranked search.", e);
        return Ok(false);
    }
    conn.execute(
        "INSERT INTO meta (key, value) VALUES ('schema_version', ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        [SCHEMA_VERSION],
    )?;
    Ok(true)
}

fn meta_get(conn: &Connection, key: &str) -> SqlResult<Option<String>> {
    conn.query_row("SELECT value FROM meta WHERE key = ?", [key], |r| r.get::<_, Option<String>>(0))
        .optional()
        .map(|v| v.flatten())
}

fn meta_set(conn: &Connection, key: &str, value: Option<&str>) -> SqlResult<()> {
    match value {
        None => conn.execute("DELETE FROM meta WHERE key = ?", [key])?,
        Some(v) => conn.execute(
            "INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            [key, v],
        )?,
    };
    Ok(())
}

pub fn embedding_text(title: &str, headings: &str, tags: &str, body: &str) -> String {
    format!("Title: {}\nHeadings: {}\nTags: {}\n\n{}", title, headings, tags, body)
}

fn snippet_of(body: &str, snippet_chars: usize) -> String {
    let mut s = py_strip(py_prefix(body, snippet_chars)).to_string();
    if py_len(body) > snippet_chars {
        s = format!("{}…", py_rstrip(&s));
    }
    s
}

impl SearchIndex {
    pub fn new(vault: VaultStore, path: &Path, chunk_chars: i64, overlap: i64, enabled: bool) -> Self {
        let mut state = State { conn: None, fts_available: false };
        if enabled {
            match open(path) {
                Ok(c) => {
                    state.fts_available = init_schema(&c).unwrap_or(false);
                    if !state.fts_available {
                        tracing::warn!("SQLite FTS5 is not available; SearchIndex falls back to VaultStore substring search for all queries.");
                    }
                    state.conn = Some(c);
                }
                Err(e) => tracing::warn!("search index open failed: {}", e),
            }
        }
        SearchIndex {
            vault,
            path: path.to_path_buf(),
            chunk_chars,
            overlap,
            enabled,
            state: Mutex::new(state),
        }
    }

    pub fn fts_available(&self) -> bool {
        self.state.lock().unwrap().fts_available
    }

    fn with_conn<T>(&self, default: T, f: impl FnOnce(&Connection) -> SqlResult<T>) -> SqlResult<T> {
        let st = self.state.lock().unwrap();
        if !self.enabled || !st.fts_available {
            return Ok(default);
        }
        match &st.conn {
            Some(c) => f(c),
            None => Ok(default),
        }
    }

    pub fn ensure_fresh(&self) {
        if let Err(e) = self.sync() {
            tracing::warn!("search index sync failed: {}", e);
        }
    }

    /// Incrementally bring the index up to date with the vault on disk.
    pub fn sync(&self) -> SqlResult<()> {
        let vault = self.vault.clone();
        let (cc, ov) = (self.chunk_chars, self.overlap);
        self.with_conn((), |conn| sync_conn(conn, &vault, cc, ov))
    }

    pub fn rebuild(&self) -> SqlResult<()> {
        if !self.enabled {
            return Ok(());
        }
        let mut st = self.state.lock().unwrap();
        st.conn = None;
        for suffix in ["", "-wal", "-shm", "-journal"] {
            let p = PathBuf::from(format!("{}{}", self.path.display(), suffix));
            if p.exists() {
                let _ = std::fs::remove_file(&p);
            }
        }
        let conn = open(&self.path)?;
        st.fts_available = init_schema(&conn)?;
        if st.fts_available {
            sync_conn(&conn, &self.vault, self.chunk_chars, self.overlap)?;
        }
        st.conn = Some(conn);
        Ok(())
    }

    /// Ranked search across chunks; falls back to the substring search when
    /// FTS5 is unavailable, the query sanitizes to nothing, or MATCH fails.
    pub fn search(&self, query: &str, limit: i64, snippet_chars: usize) -> Vec<IndexHit> {
        let fts = sanitize_fts_query(query);
        if !fts.is_empty() {
            let res = self.with_conn(None, |conn| fts_search(conn, &fts, limit, snippet_chars).map(Some));
            match res {
                Ok(Some(hits)) => return hits,
                Ok(None) => {}
                Err(e) => tracing::warn!("FTS5 MATCH query failed ({}); falling back to substring search.", e),
            }
        }
        self.fallback_search(query, limit, snippet_chars)
    }

    fn fallback_search(&self, query: &str, limit: i64, snippet_chars: usize) -> Vec<IndexHit> {
        self.vault
            .search(query, false, false, limit.max(0) as usize, snippet_chars)
            .unwrap_or_default()
            .into_iter()
            .map(|h| IndexHit {
                path: h.path,
                score: 0.0,
                snippet: h.snippet.clone(),
                line: h.line as i64,
                headings: String::new(),
                body: h.snippet,
            })
            .collect()
    }

    /// Embed new/changed chunks and drop stale vectors for this model.
    pub fn sync_embeddings(&self, provider: &dyn EmbeddingProvider, batch_size: usize) -> Value {
        let st = self.state.lock().unwrap();
        let conn = match (&st.conn, self.enabled && st.fts_available) {
            (Some(c), true) => c,
            _ => return json!({"embedded": 0, "removed": 0, "error": "search index unavailable"}),
        };
        match sync_embeddings_conn(conn, &self.vault, self.chunk_chars, self.overlap, provider, batch_size) {
            Ok(v) => v,
            Err(e) => json!({"embedded": 0, "removed": 0, "error": e.to_string()}),
        }
    }

    pub fn semantic_ready(&self, model_id: &str) -> bool {
        self.with_conn(false, |conn| {
            if meta_get(conn, "embedding_model")?.as_deref() != Some(model_id) {
                return Ok(false);
            }
            Ok(conn
                .query_row("SELECT 1 FROM chunk_embeddings WHERE model_id = ? LIMIT 1", [model_id], |_| Ok(()))
                .optional()?
                .is_some())
        })
        .unwrap_or(false)
    }

    /// Top `limit` chunks by cosine similarity among paths `allowed` admits.
    pub fn semantic_search(
        &self,
        query_vector: &[f64],
        model_id: &str,
        allowed: &dyn Fn(&str) -> bool,
        limit: i64,
        snippet_chars: usize,
    ) -> Vec<(IndexHit, f64)> {
        if limit < 1 {
            return vec![];
        }
        let Ok(query) = normalized(query_vector) else { return vec![] };
        self.with_conn(vec![], |conn| {
            let mut cache: HashMap<String, bool> = HashMap::new();
            let mut cands: Vec<(f64, String, i64)> = Vec::new();
            let mut stmt =
                conn.prepare("SELECT path, start_line, dimensions, vector FROM chunk_embeddings WHERE model_id = ?")?;
            let mut rows = stmt.query([model_id])?;
            while let Some(r) = rows.next()? {
                let path: String = r.get(0)?;
                let ok = *cache.entry(path.clone()).or_insert_with(|| allowed(&path));
                let dims: i64 = r.get(2)?;
                if !ok || dims as usize != query.len() {
                    continue;
                }
                let blob: Vec<u8> = r.get(3)?;
                cands.push((dot(&query, &unpack(&blob)), path, r.get(1)?));
            }
            cands.sort_by(|a, b| {
                b.0.partial_cmp(&a.0).unwrap_or(std::cmp::Ordering::Equal).then_with(|| b.1.cmp(&a.1)).then(b.2.cmp(&a.2))
            });
            cands.truncate(limit as usize);
            let mut out = Vec::new();
            for (sim, path, line) in cands {
                let row: Option<(Option<String>, Option<String>)> = conn
                    .query_row(
                        "SELECT headings, body FROM chunks WHERE path = ? AND start_line = ? LIMIT 1",
                        params![path, line],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .optional()?;
                let Some((headings, body)) = row else { continue };
                let body = body.unwrap_or_default();
                out.push((
                    IndexHit {
                        path,
                        score: -sim,
                        snippet: snippet_of(&body, snippet_chars),
                        line,
                        headings: headings.unwrap_or_default(),
                        body,
                    },
                    sim,
                ));
            }
            Ok(out)
        })
        .unwrap_or_default()
    }

    pub fn embedding_stats(&self, model_id: Option<&str>) -> Value {
        let empty = json!({"model": null, "dimensions": null, "vector_count": 0, "pending_chunks": 0,
            "last_embedded": null, "last_error": null, "last_error_at": null});
        self.with_conn(empty.clone(), |conn| {
            let model = match model_id.filter(|m| !m.is_empty()) {
                Some(m) => Some(m.to_string()),
                None => meta_get(conn, "embedding_model")?,
            };
            let mut count = 0i64;
            let mut pending: i64 = conn.query_row("SELECT COUNT(*) FROM chunks", [], |r| r.get(0))?;
            if let Some(m) = model.as_deref().filter(|m| !m.is_empty()) {
                count = conn.query_row("SELECT COUNT(*) FROM chunk_embeddings WHERE model_id = ?", [m], |r| r.get(0))?;
                let current = current_hashes(conn)?;
                let stored = stored_hashes(conn, m)?;
                pending = current.iter().filter(|(k, d)| stored.get(*k) != Some(*d)).count() as i64;
            }
            let dims = meta_get(conn, "embedding_dimensions")?;
            Ok(json!({
                "model": model,
                "dimensions": dims.filter(|d| !d.is_empty()).and_then(|d| d.parse::<i64>().ok()),
                "vector_count": count,
                "pending_chunks": pending,
                "last_embedded": meta_get(conn, "last_embedded")?,
                "last_error": meta_get(conn, "embedding_error")?,
                "last_error_at": meta_get(conn, "embedding_error_at")?,
            }))
        })
        .unwrap_or(empty)
    }

    pub fn stats(&self) -> Value {
        let empty = json!({"note_count": 0, "chunk_count": 0, "last_indexed": null});
        self.with_conn(empty.clone(), |conn| {
            let n: i64 = conn.query_row("SELECT COUNT(*) FROM notes", [], |r| r.get(0))?;
            let c: i64 = conn.query_row("SELECT COUNT(*) FROM chunks", [], |r| r.get(0))?;
            Ok(json!({"note_count": n, "chunk_count": c, "last_indexed": meta_get(conn, "last_indexed")?}))
        })
        .unwrap_or(empty)
    }

    pub fn close(&self) {
        self.state.lock().unwrap().conn = None;
    }
}

fn sync_conn(conn: &Connection, vault: &VaultStore, chunk_chars: i64, overlap: i64) -> SqlResult<()> {
    let on_disk: BTreeSet<String> = vault.list_notes().into_iter().collect();
    let mut existing: BTreeMap<String, (Option<f64>, Option<i64>)> = BTreeMap::new();
    {
        let mut stmt = conn.prepare("SELECT path, mtime, size FROM notes")?;
        let mut rows = stmt.query([])?;
        while let Some(r) = rows.next()? {
            existing.insert(r.get(0)?, (r.get(1)?, r.get(2)?));
        }
    }
    conn.execute_batch("BEGIN")?;
    let res = (|| -> SqlResult<()> {
        let mut changed = false;
        for rel in &on_disk {
            let Ok(full) = vault.resolve(rel) else { continue };
            let Ok(meta) = std::fs::metadata(&full) else { continue };
            let (mtime, size) = (py_mtime(&meta), meta.len() as i64);
            if existing.get(rel) == Some(&(Some(mtime), Some(size))) {
                continue;
            }
            index_note(conn, vault, rel, mtime, size, chunk_chars, overlap)?;
            changed = true;
        }
        for rel in existing.keys() {
            if !on_disk.contains(rel) {
                conn.execute("DELETE FROM chunks WHERE path = ?", [rel])?;
                conn.execute("DELETE FROM notes WHERE path = ?", [rel])?;
                changed = true;
            }
        }
        if changed || meta_get(conn, "last_indexed")?.is_none() && !meta_has(conn, "last_indexed")? {
            meta_set(conn, "last_indexed", Some(&utcnow_iso()))?;
        }
        Ok(())
    })();
    match res {
        Ok(()) => conn.execute_batch("COMMIT"),
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK");
            Err(e)
        }
    }
}

fn meta_has(conn: &Connection, key: &str) -> SqlResult<bool> {
    Ok(conn.query_row("SELECT 1 FROM meta WHERE key = ?", [key], |_| Ok(())).optional()?.is_some())
}

fn index_note(
    conn: &Connection,
    vault: &VaultStore,
    rel: &str,
    mtime: f64,
    size: i64,
    chunk_chars: i64,
    overlap: i64,
) -> SqlResult<()> {
    let Ok(note) = vault.read_note(rel) else { return Ok(()) };
    let title = derive_title(rel, &note.frontmatter, &note.body);
    let tags = split_tags(Yaml::Map(note.frontmatter.clone()).get("tags"));
    conn.execute("DELETE FROM chunks WHERE path = ?", [rel])?;
    conn.execute(
        "INSERT INTO notes (path, mtime, size, title) VALUES (?, ?, ?, ?) ON CONFLICT(path) DO UPDATE SET mtime=excluded.mtime, size=excluded.size, title=excluded.title",
        params![rel, mtime, size, title],
    )?;
    for c in chunk_note(&note.body, chunk_chars, overlap) {
        conn.execute(
            "INSERT INTO chunks (path, title, headings, tags, body, start_line) VALUES (?, ?, ?, ?, ?, ?)",
            params![rel, title, c.headings, tags, c.text, c.start_line],
        )?;
    }
    Ok(())
}

fn fts_search(conn: &Connection, q: &str, limit: i64, snippet_chars: usize) -> SqlResult<Vec<IndexHit>> {
    let sql = format!(
        "SELECT path, headings, start_line, body,  bm25(chunks, ?, ?, ?, ?) AS score,  snippet(chunks, {}, '', '', '…', 12) AS snip FROM chunks WHERE chunks MATCH ? ORDER BY score ASC LIMIT ?",
        COL_BODY
    );
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(params![W_TITLE, W_HEADINGS, W_TAGS, W_BODY, q, limit], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, Option<String>>(1)?,
            r.get::<_, rusqlite::types::Value>(2)?,
            r.get::<_, Option<String>>(3)?,
            r.get::<_, f64>(4)?,
            r.get::<_, Option<String>>(5)?,
        ))
    })?;
    let mut hits = Vec::new();
    for row in rows {
        let (path, headings, line, body, score, snip) = row?;
        let body = body.unwrap_or_default();
        let mut s = py_strip(&snip.unwrap_or_default()).to_string();
        if py_len(&s) > snippet_chars {
            s = format!("{}…", py_rstrip(py_prefix(&s, snippet_chars)));
        }
        if s.is_empty() {
            s = snippet_of(&body, snippet_chars);
        }
        let line = match line {
            rusqlite::types::Value::Integer(i) => i,
            rusqlite::types::Value::Real(f) => f as i64,
            rusqlite::types::Value::Text(t) => t.trim().parse().unwrap_or(0),
            _ => 0,
        };
        hits.push(IndexHit { path, score, snippet: s, line, headings: headings.unwrap_or_default(), body });
    }
    Ok(hits)
}

fn chunk_texts(conn: &Connection) -> SqlResult<BTreeMap<(String, i64), String>> {
    let mut stmt = conn.prepare("SELECT path, start_line, title, headings, tags, body FROM chunks")?;
    let rows = stmt.query_map([], |r| {
        Ok((
            (r.get::<_, String>(0)?, r.get::<_, i64>(1)?),
            embedding_text(
                &r.get::<_, Option<String>>(2)?.unwrap_or_default(),
                &r.get::<_, Option<String>>(3)?.unwrap_or_default(),
                &r.get::<_, Option<String>>(4)?.unwrap_or_default(),
                &r.get::<_, Option<String>>(5)?.unwrap_or_default(),
            ),
        ))
    })?;
    rows.collect()
}

fn current_hashes(conn: &Connection) -> SqlResult<BTreeMap<(String, i64), String>> {
    Ok(chunk_texts(conn)?.into_iter().map(|(k, t)| (k, sha256_hex(&t))).collect())
}

fn stored_hashes(conn: &Connection, model: &str) -> SqlResult<BTreeMap<(String, i64), String>> {
    let mut stmt = conn.prepare("SELECT path, start_line, content_hash FROM chunk_embeddings WHERE model_id = ?")?;
    let rows = stmt.query_map([model], |r| Ok(((r.get(0)?, r.get(1)?), r.get(2)?)))?;
    rows.collect()
}

fn sync_embeddings_conn(
    conn: &Connection,
    vault: &VaultStore,
    chunk_chars: i64,
    overlap: i64,
    provider: &dyn EmbeddingProvider,
    batch_size: usize,
) -> SqlResult<Value> {
    sync_conn(conn, vault, chunk_chars, overlap)?;
    let model_id = provider.identity();
    let texts = chunk_texts(conn)?;
    let current: BTreeMap<_, _> = texts.iter().map(|(k, t)| (k.clone(), sha256_hex(t))).collect();
    let existing = stored_hashes(conn, &model_id)?;
    let missing: Vec<(String, i64)> =
        current.iter().filter(|(k, d)| existing.get(*k) != Some(*d)).map(|(k, _)| k.clone()).collect();
    let bs = batch_size.max(1);
    let attempt = (|| -> Result<Vec<((String, i64), Vec<u8>, usize)>, EmbeddingError> {
        let mut vectors = Vec::new();
        for batch in missing.chunks(bs) {
            let inputs: Vec<String> = batch.iter().map(|k| texts[k].clone()).collect();
            let result = provider.embed(&inputs)?;
            if result.len() != batch.len() {
                return Err(EmbeddingError("embedding provider returned the wrong vector count".into()));
            }
            for (k, v) in batch.iter().zip(result) {
                vectors.push((k.clone(), pack_normalized(&v)?, v.len()));
            }
        }
        let mut widths: BTreeSet<usize> = vectors.iter().map(|v| v.2).collect();
        if let Ok(Some(stored)) = meta_get(conn, "embedding_dimensions") {
            if !stored.is_empty() && meta_get(conn, "embedding_model").ok().flatten().as_deref() == Some(model_id.as_str()) {
                if let Ok(w) = stored.parse::<usize>() {
                    widths.insert(w);
                }
            }
        }
        if widths.len() > 1 {
            return Err(EmbeddingError("embedding dimensions changed without a model change".into()));
        }
        Ok(vectors)
    })();
    let vectors = match attempt {
        Ok(v) => v,
        Err(e) => {
            let msg = e.to_string();
            meta_set(conn, "embedding_error", Some(py_prefix(&msg, 200)))?;
            meta_set(conn, "embedding_error_at", Some(&utcnow_iso()))?;
            tracing::warn!("embedding refresh failed; keeping previous vectors: {}", msg);
            return Ok(json!({"embedded": 0, "removed": 0, "pending": missing.len(), "error": msg}));
        }
    };
    let now = utcnow_iso();
    conn.execute_batch("BEGIN")?;
    let res = (|| -> SqlResult<i64> {
        let mut removed = 0i64;
        for ((path, line), blob, width) in &vectors {
            conn.execute(
                "INSERT INTO chunk_embeddings (path, start_line, content_hash, model_id, dimensions, vector, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT(path, start_line, model_id) DO UPDATE SET content_hash=excluded.content_hash, dimensions=excluded.dimensions, vector=excluded.vector, updated_at=excluded.updated_at",
                params![path, line, current[&(path.clone(), *line)], model_id, *width as i64, blob, now],
            )?;
        }
        for (path, line) in existing.keys() {
            if !current.contains_key(&(path.clone(), *line)) {
                conn.execute(
                    "DELETE FROM chunk_embeddings WHERE path = ? AND start_line = ? AND model_id = ?",
                    params![path, line, model_id],
                )?;
                removed += 1;
            }
        }
        removed += conn.execute("DELETE FROM chunk_embeddings WHERE model_id != ?", [&model_id])? as i64;
        let dims = match vectors.first() {
            Some(v) => Some(v.2.to_string()),
            None => meta_get(conn, "embedding_dimensions")?,
        };
        meta_set(conn, "embedding_model", Some(&model_id))?;
        meta_set(conn, "embedding_dimensions", dims.as_deref())?;
        meta_set(conn, "last_embedded", Some(&now))?;
        meta_set(conn, "embedding_error", None)?;
        meta_set(conn, "embedding_error_at", None)?;
        Ok(removed)
    })();
    match res {
        Ok(removed) => {
            conn.execute_batch("COMMIT")?;
            Ok(json!({"embedded": vectors.len(), "removed": removed, "pending": 0, "error": null}))
        }
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK");
            Err(e)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize() {
        assert_eq!(sanitize_fts_query("hello \"a:b c\" x(y) -"), "\"a:b c\" OR \"hello\" OR \"xy\" OR \"-\"");
        assert_eq!(sanitize_fts_query("  "), "");
        assert_eq!(sanitize_fts_query("()"), "");
    }

    #[test]
    fn chunking() {
        let c = chunk_note("# Top\nintro\n## Sub\nbody\n", 1500, 150);
        assert_eq!(
            c,
            vec![
                Chunk { headings: "Top".into(), start_line: 1, text: "# Top\nintro".into() },
                Chunk { headings: "Top > Sub".into(), start_line: 3, text: "## Sub\nbody".into() },
            ]
        );
        let long = (0..10).map(|i| format!("para {} {}", i, "x".repeat(40))).collect::<Vec<_>>().join("\n\n");
        let c = chunk_note(&long, 100, 10);
        assert!(c.len() > 2);
        assert_eq!(c[0].start_line, 1);
    }

    #[test]
    fn fts_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("v")).unwrap();
        let store = VaultStore::new(&dir.path().join("v")).unwrap();
        store.write_text("a.md", "---\ntitle: Alpha\ntags: [x, y]\n---\nThe running fox\n").unwrap();
        store.write_text("b.md", "nothing here\n").unwrap();
        let idx = SearchIndex::new(store.clone(), &dir.path().join("i.sqlite"), 1500, 150, true);
        assert!(idx.fts_available());
        idx.sync().unwrap();
        let hits = idx.search("runs", 10, 160);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].path, "a.md");
        assert_eq!(idx.stats()["note_count"], 2);
        std::fs::remove_file(dir.path().join("v/b.md")).unwrap();
        idx.sync().unwrap();
        assert_eq!(idx.stats()["note_count"], 1);
    }
}

#[cfg(test)]
mod parity {
    use super::*;

    #[test]
    fn matches_python_fixtures() {
        let data: Value =
            serde_json::from_str(&std::fs::read_to_string("tests/data/search_parity.json").unwrap()).unwrap();
        for case in data["chunks"].as_array().unwrap() {
            let got: Vec<Value> = chunk_note(
                case["body"].as_str().unwrap(),
                case["cc"].as_i64().unwrap(),
                case["ov"].as_i64().unwrap(),
            )
            .into_iter()
            .map(|c| json!([c.headings, c.start_line, c.text]))
            .collect();
            assert_eq!(Value::Array(got), case["out"], "body={:?}", case["body"]);
        }
        for pair in data["fts"].as_array().unwrap() {
            assert_eq!(sanitize_fts_query(pair[0].as_str().unwrap()), pair[1].as_str().unwrap());
        }
    }
}
