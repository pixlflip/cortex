//! Lifecycle-aware retrieval shared by MCP and REST (port of cortex.recall).

use std::collections::HashMap;

use crate::config::SearchConfig;
use crate::scopes::Scope;
use crate::embeddings::{build_embedding_provider, EmbeddingError, EmbeddingProvider};
use crate::memory_lifecycle::{inspect_memory_bytes, parse_memory_bytes};
use crate::scopes::path_allowed;
use crate::search_index::{IndexHit, SearchIndex};
use crate::vault::VaultStore;
use crate::yaml::Yaml;

pub const MODES: [&str; 3] = ["auto", "lexical", "hybrid"];
const UNBOUNDED: i64 = (1 << 31) - 1;

#[derive(Debug, thiserror::Error)]
pub enum RecallError {
    /// `mode="hybrid"` was requested but no healthy semantic index exists.
    #[error("{0}")]
    SemanticUnavailable(String),
    #[error("{0}")]
    Value(String),
}

#[derive(Debug, Clone, PartialEq)]
pub struct RecallHit {
    pub path: String,
    pub line: i64,
    pub snippet: String,
    pub score: f64,
    pub headings: String,
    pub body: String,
    pub memory_state: String,
    pub warnings: Vec<String>,
    pub state_changed_at: Option<String>,
    pub retrieval_mode: String,
    pub lexical_rank: Option<i64>,
    pub semantic_rank: Option<i64>,
    pub similarity: Option<f64>,
}

pub struct SemanticRetrieval {
    pub provider: Box<dyn EmbeddingProvider>,
    pub rrf_k: i64,
    pub lexical_weight: f64,
    pub semantic_weight: f64,
    pub max_candidates: i64,
}

impl SemanticRetrieval {
    pub fn from_config(cfg: &SearchConfig) -> Result<Option<SemanticRetrieval>, EmbeddingError> {
        let Some(provider) = build_embedding_provider(&cfg.semantic)? else { return Ok(None) };
        let s = &cfg.semantic;
        Ok(Some(SemanticRetrieval {
            provider,
            rrf_k: s.rrf_k,
            lexical_weight: s.lexical_weight,
            semantic_weight: s.semantic_weight,
            max_candidates: s.max_candidates,
        }))
    }
}

pub fn resolve_mode(requested: Option<&str>, default: &str) -> Result<String, RecallError> {
    let mode = requested.filter(|m| !m.is_empty()).unwrap_or(default);
    if !MODES.contains(&mode) {
        return Err(RecallError::Value(format!("mode must be one of {}", MODES.join(", "))));
    }
    Ok(mode.to_string())
}

#[derive(Default, Clone)]
struct Provenance {
    retrieval_mode: &'static str,
    score: Option<f64>,
    lexical_rank: Option<i64>,
    semantic_rank: Option<i64>,
    similarity: Option<f64>,
}

fn ranked(
    index: &SearchIndex,
    query: &str,
    scopes: &[Scope],
    mode: &str,
    semantic: Option<&SemanticRetrieval>,
) -> Result<Vec<(IndexHit, Provenance)>, RecallError> {
    index.ensure_fresh();
    let lexical: Vec<IndexHit> =
        index.search(query, UNBOUNDED, 160).into_iter().filter(|h| path_allowed(&h.path, scopes)).collect();
    let lexical_only = || {
        lexical
            .iter()
            .enumerate()
            .map(|(i, h)| {
                (h.clone(), Provenance { retrieval_mode: "lexical", lexical_rank: Some(i as i64 + 1), ..Default::default() })
            })
            .collect::<Vec<_>>()
    };
    if mode == "lexical" {
        return Ok(lexical_only());
    }
    let model_id = semantic.map(|s| s.provider.identity());
    let ready = matches!(&model_id, Some(m) if index.semantic_ready(m));
    if !ready {
        if mode == "hybrid" {
            return Err(RecallError::SemanticUnavailable(
                "hybrid search is unavailable: semantic search is not configured or the embedding index has not been built (run `cortex index --embeddings`)".into(),
            ));
        }
        return Ok(lexical_only());
    }
    let semantic = semantic.unwrap();
    let model_id = model_id.unwrap();
    let qvec = match semantic.provider.embed(&[query.to_string()]) {
        Ok(mut v) if !v.is_empty() => v.swap_remove(0),
        Ok(_) => {
            let msg = "list index out of range";
            if mode == "hybrid" {
                return Err(RecallError::SemanticUnavailable(format!("hybrid search is unavailable: {msg}")));
            }
            tracing::warn!("query embedding failed; using lexical search: {msg}");
            return Ok(lexical_only());
        }
        Err(e) => {
            if mode == "hybrid" {
                return Err(RecallError::SemanticUnavailable(format!("hybrid search is unavailable: {e}")));
            }
            tracing::warn!("query embedding failed; using lexical search: {e}");
            return Ok(lexical_only());
        }
    };
    let sem_hits = index.semantic_search(&qvec, &model_id, &|p| path_allowed(p, scopes), semantic.max_candidates, 160);

    struct Entry {
        hit: IndexHit,
        score: f64,
        lexical_rank: Option<i64>,
        semantic_rank: Option<i64>,
        similarity: Option<f64>,
    }
    let mut order: Vec<(String, i64)> = vec![];
    let mut fused: HashMap<(String, i64), Entry> = HashMap::new();
    let mut entry = |hit: &IndexHit| -> (String, i64) {
        let key = (hit.path.clone(), hit.line);
        if !fused.contains_key(&key) {
            order.push(key.clone());
            fused.insert(
                key.clone(),
                Entry { hit: hit.clone(), score: 0.0, lexical_rank: None, semantic_rank: None, similarity: None },
            );
        }
        key
    };
    let mut keys_l = vec![];
    for h in &lexical {
        keys_l.push(entry(h));
    }
    let mut keys_s = vec![];
    for (h, _) in &sem_hits {
        keys_s.push(entry(h));
    }
    for (i, k) in keys_l.iter().enumerate() {
        let rank = i as i64 + 1;
        let e = fused.get_mut(k).unwrap();
        e.lexical_rank = Some(rank);
        e.score += semantic.lexical_weight / (semantic.rrf_k + rank) as f64;
    }
    for (i, k) in keys_s.iter().enumerate() {
        let rank = i as i64 + 1;
        let e = fused.get_mut(k).unwrap();
        e.semantic_rank = Some(rank);
        e.similarity = Some(sem_hits[i].1);
        e.score += semantic.semantic_weight / (semantic.rrf_k + rank) as f64;
    }
    let mut entries: Vec<Entry> = order.into_iter().map(|k| fused.remove(&k).unwrap()).collect();
    entries.sort_by(|a, b| {
        (-a.score)
            .partial_cmp(&-b.score)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then(a.lexical_rank.unwrap_or(UNBOUNDED).cmp(&b.lexical_rank.unwrap_or(UNBOUNDED)))
            .then(a.hit.path.cmp(&b.hit.path))
            .then(a.hit.line.cmp(&b.hit.line))
    });
    Ok(entries
        .into_iter()
        .map(|e| {
            let p = Provenance {
                retrieval_mode: "hybrid",
                score: Some(-e.score),
                lexical_rank: e.lexical_rank,
                semantic_rank: e.semantic_rank,
                similarity: e.similarity,
            };
            (e.hit, p)
        })
        .collect())
}

struct Meta {
    state: String,
    warnings: Vec<String>,
    changed_at: Option<String>,
}

fn yaml_truthy(v: &Yaml) -> bool {
    match v {
        Yaml::Null => false,
        Yaml::Bool(b) => *b,
        Yaml::Int(i) => *i != 0,
        Yaml::Float(f) => *f != 0.0,
        Yaml::Str(s) => !s.is_empty(),
        Yaml::Seq(s) => !s.is_empty(),
        Yaml::Map(m) => !m.is_empty(),
        _ => true,
    }
}

#[allow(clippy::too_many_arguments)]
pub fn recall_hits(
    store: &VaultStore,
    index: &SearchIndex,
    query: &str,
    scopes: &[Scope],
    include_historical: bool,
    regex: bool,
    mode: &str,
    semantic: Option<&SemanticRetrieval>,
) -> Result<Vec<RecallHit>, RecallError> {
    let candidates: Vec<(IndexHit, Provenance)> = if regex {
        store
            .search(query, true, false, UNBOUNDED as usize, 160)
            .map_err(|e| RecallError::Value(e.to_string()))?
            .into_iter()
            .filter(|h| path_allowed(&h.path, scopes))
            .map(|h| {
                (
                    IndexHit { path: h.path, score: 0.0, snippet: h.snippet.clone(), line: h.line as i64, headings: String::new(), body: h.snippet },
                    Provenance { retrieval_mode: "regex", ..Default::default() },
                )
            })
            .collect()
    } else {
        ranked(index, query, scopes, &resolve_mode(Some(mode), "lexical")?, semantic)?
    };
    let mut metadata: HashMap<String, Meta> = HashMap::new();
    let mut out = vec![];
    for (hit, prov) in candidates {
        if !path_allowed(&hit.path, scopes) {
            continue;
        }
        if !metadata.contains_key(&hit.path) {
            let raw = match store.resolve(&hit.path).ok().and_then(|p| std::fs::read(p).ok()) {
                Some(r) => r,
                None => continue,
            };
            let memory = inspect_memory_bytes(&raw);
            let fm = parse_memory_bytes(&raw).map(|(f, _)| Yaml::Map(f)).unwrap_or(Yaml::Map(vec![]));
            let changed = fm
                .get("memory_state_changed_at")
                .filter(|v| yaml_truthy(v))
                .map(|v| crate::pyfmt::py_prefix(&v.py_str(), 64).to_string());
            metadata.insert(
                hit.path.clone(),
                Meta {
                    state: memory["state"].as_str().unwrap_or("unreviewed").to_string(),
                    warnings: memory["warnings"]
                        .as_array()
                        .map(|a| a.iter().filter_map(|w| w.as_str().map(String::from)).collect())
                        .unwrap_or_default(),
                    changed_at: changed,
                },
            );
        }
        let m = &metadata[&hit.path];
        if m.state == "superseded" && !include_historical {
            continue;
        }
        out.push(RecallHit {
            score: prov.score.unwrap_or(hit.score),
            line: hit.line,
            snippet: hit.snippet,
            headings: hit.headings,
            body: hit.body,
            path: hit.path,
            memory_state: m.state.clone(),
            warnings: m.warnings.clone(),
            state_changed_at: m.changed_at.clone(),
            retrieval_mode: prov.retrieval_mode.to_string(),
            lexical_rank: prov.lexical_rank,
            semantic_rank: prov.semantic_rank,
            similarity: prov.similarity,
        });
    }
    // Stable sort keeps relevance ordering within lifecycle groups.
    out.sort_by_key(|h| h.memory_state != "current");
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lifecycle_ordering_and_scope() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("v");
        std::fs::create_dir_all(root.join("a")).unwrap();
        std::fs::write(root.join("a/old.md"), "---\nmemory_state: superseded\n---\nzebra facts\n").unwrap();
        std::fs::write(root.join("a/new.md"), "---\nmemory_state: current\nmemory_state_changed_at: 2026-01-01T00:00:00Z\n---\nzebra facts zebra\n").unwrap();
        std::fs::write(root.join("a/draft.md"), "zebra zebra zebra\n").unwrap();
        std::fs::write(root.join("secret.md"), "zebra\n").unwrap();
        let store = VaultStore::new(&root).unwrap();
        let idx = SearchIndex::new(store.clone(), &dir.path().join("i.sqlite"), 1500, 150, true);
        let scopes = crate::scopes::globs(&["a/**"]);
        let hits = recall_hits(&store, &idx, "zebra", &scopes, false, false, "lexical", None).unwrap();
        let paths: Vec<&str> = hits.iter().map(|h| h.path.as_str()).collect();
        assert_eq!(paths[0], "a/new.md");
        assert!(!paths.contains(&"a/old.md") && !paths.contains(&"secret.md"));
        assert_eq!(hits[0].state_changed_at.as_deref(), Some("2026-01-01 00:00:00+00:00"));
        let all = recall_hits(&store, &idx, "zebra", &scopes, true, false, "auto", None).unwrap();
        assert_eq!(all.len(), 3);
        assert!(matches!(
            recall_hits(&store, &idx, "zebra", &scopes, false, false, "hybrid", None),
            Err(RecallError::SemanticUnavailable(_))
        ));
        let rx = recall_hits(&store, &idx, "z.bra", &scopes, false, true, "lexical", None).unwrap();
        assert!(rx.iter().all(|h| h.retrieval_mode == "regex"));
    }
}
