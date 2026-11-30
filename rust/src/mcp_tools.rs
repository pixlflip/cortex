//! The Cortex MCP tools (port of cortex.mcp_tools). Names, argument schemas
//! and descriptions come from `mcp_tools.json`, generated from the Python
//! tool functions, so clients see the same surface.

use std::time::{Duration, Instant};

use base64::Engine;
use once_cell::sync::Lazy;
use serde_json::{json, Map, Value};

use crate::config::Principal;
use crate::messaging::{Agent, AgentMessaging, NOTICE};
use crate::note_writes::file_metadata_pub;
use crate::recall::{recall_hits, resolve_mode};
use crate::scopes::filter_paths;
use crate::server::{CortexServer, ToolResult};
use crate::yaml::Yaml;

pub const MAX_FILE_CHUNK_BYTES: i64 = 1024 * 1024;
const POLL_INTERVAL: Duration = Duration::from_millis(500);

#[derive(Debug, Clone)]
pub struct ToolDef {
    pub name: String,
    pub description: String,
    pub input_schema: Value,
    pub output_schema: Option<Value>,
}

pub static MANIFEST: Lazy<Vec<ToolDef>> = Lazy::new(|| {
    let raw: Vec<Value> = serde_json::from_str(include_str!("mcp_tools.json")).expect("tool manifest");
    raw.into_iter()
        .map(|t| ToolDef {
            name: t["name"].as_str().unwrap().to_string(),
            description: t["description"].as_str().unwrap_or("").to_string(),
            input_schema: t["inputSchema"].clone(),
            output_schema: Some(t["outputSchema"].clone()).filter(|v| !v.is_null()),
        })
        .collect()
});

const READ: &[&str] = &[
    "discover_scopes", "status", "list_notes", "list_files", "get_file", "search", "read_note",
    "read_frontmatter", "read_section", "context_pack", "semantic_search",
];
const WRITE: &[&str] = &[
    "put_file", "write_note", "set_memory_state", "supersede_note", "patch_note", "append_note",
    "update_frontmatter", "delete_note", "move_note",
];
const MESSAGING: &[&str] = &["whoami", "set_description", "list_agents", "send_message", "read_inbox", "ack", "wait_for_messages", "read_thread"];

/// The tools registered on this server, in registration order.
pub fn registered(server: &CortexServer) -> Vec<&'static ToolDef> {
    MANIFEST
        .iter()
        .filter(|t| {
            let n = t.name.as_str();
            READ.contains(&n)
                || (WRITE.contains(&n) && server.config.writes.enabled)
                || (MESSAGING.contains(&n) && server.config.messaging.enabled)
        })
        .collect()
}

// -- argument access (values are already schema-validated) -------------------

struct Args<'a>(&'a Map<String, Value>);

impl<'a> Args<'a> {
    fn s(&self, k: &str) -> &'a str {
        self.0.get(k).and_then(|v| v.as_str()).unwrap_or("")
    }
    fn os(&self, k: &str) -> Option<&'a str> {
        self.0.get(k).and_then(|v| v.as_str())
    }
    fn i(&self, k: &str, d: i64) -> i64 {
        match self.0.get(k) {
            Some(Value::Number(n)) => n.as_i64().or_else(|| n.as_f64().map(|f| f as i64)).unwrap_or(d),
            _ => d,
        }
    }
    fn oi(&self, k: &str) -> Option<i64> {
        match self.0.get(k) {
            Some(Value::Number(n)) => n.as_i64().or_else(|| n.as_f64().map(|f| f as i64)),
            _ => None,
        }
    }
    fn b(&self, k: &str, d: bool) -> bool {
        self.0.get(k).and_then(|v| v.as_bool()).unwrap_or(d)
    }
}

fn e<T: std::fmt::Display>(x: T) -> String {
    x.to_string()
}

/// Run one registered tool. Errors are the message text only; the MCP
/// layer adds the "Error executing tool" prefix.
pub fn call(server: &CortexServer, p: &Principal, name: &str, args: &Map<String, Value>) -> ToolResult<Value> {
    let a = Args(args);
    match name {
        "discover_scopes" => {
            let mut vaults = vec![];
            let mut total = 0usize;
            for g in server.vault_access.grants(p) {
                let Ok(bundle) = server.vault_manager.get(&g.vault_id) else { continue };
                let count = filter_paths(bundle.store.list_notes(), &g.scopes).len();
                total += count;
                vaults.push(json!({
                    "vault": g.vault_id, "relation": g.relation,
                    "scopes": g.scopes.iter().map(|s| s.to_json()).collect::<Vec<_>>(),
                    "write_scopes": g.write_scopes.iter().map(|s| s.to_json()).collect::<Vec<_>>(),
                    "visible_note_count": count,
                }));
            }
            Ok(json!({
                "principal": p.name,
                "scopes": p.scopes.iter().map(|s| s.to_json()).collect::<Vec<_>>(),
                "vaults": vaults, "visible_note_count": total,
            }))
        }
        "status" => {
            let (bundle, scoped, grant) =
                server.vault_access.select(p, a.os("vault"), false).map_err(|_| "vault not found or not in scope".to_string())?;
            Ok(server.status_payload(&scoped, &bundle, grant.relation != "explicit"))
        }
        "list_notes" => {
            let (b, sp) = server.select_vault(p, a.os("vault"), false)?;
            Ok(json!(filter_paths(b.store.list_notes(), &sp.scopes)))
        }
        "list_files" => {
            let (b, sp) = server.select_vault(p, a.os("vault"), false)?;
            let capped = a.i("limit", 200).clamp(1, 500) as usize;
            let mut out = vec![];
            for path in filter_paths(b.store.list_files(), &sp.scopes).into_iter().take(capped) {
                let mut m = file_metadata_pub(&b.store, &path, false)?;
                m.remove("sha256");
                out.push(Value::Object(m));
            }
            Ok(Value::Array(out))
        }
        "get_file" => {
            let (b, sp) = server.select_vault(p, a.os("vault"), false)?;
            let path = CortexServer::require_visible_file(&sp, a.s("path"))?;
            let offset = a.i("offset", 0);
            let length = a.i("length", 262144);
            if offset < 0 {
                return Err("offset must be non-negative".into());
            }
            if length < 1 {
                return Err("length must be at least 1".into());
            }
            let meta = file_metadata_pub(&b.store, &path, a.b("include_sha256", true))?;
            let content = b
                .store
                .read_bytes(&path, offset, Some(length.min(MAX_FILE_CHUNK_BYTES)))
                .map_err(|_| format!("file not found or not in scope: {path}"))?;
            let returned = content.len() as i64;
            let size = meta["size"].as_i64().unwrap_or(0);
            let mut out = Map::new();
            out.insert("vault".into(), json!(b.vault_id));
            out.extend(meta);
            out.insert("offset".into(), json!(offset));
            out.insert("length".into(), json!(returned));
            out.insert("next_offset".into(), json!(offset + returned));
            out.insert("eof".into(), json!(offset + returned >= size));
            out.insert("content_base64".into(), json!(base64::engine::general_purpose::STANDARD.encode(&content)));
            Ok(Value::Object(out))
        }
        "search" => {
            let (b, sp) = server.select_vault(p, a.os("vault"), false)?;
            let capped = a.i("limit", 50).clamp(1, 200) as usize;
            let mode = resolve_mode(a.os("mode"), &server.config.search.default_mode).map_err(e)?;
            let hits = recall_hits(
                &b.store, &b.index, a.s("query"), &sp.scopes, a.b("include_historical", false),
                a.b("regex", false), &mode, server.semantic.as_ref(),
            )
            .map_err(e)?;
            Ok(Value::Array(
                hits.into_iter()
                    .take(capped)
                    .map(|h| {
                        let mut item = json!({
                            "path": h.path, "line": h.line, "snippet": h.snippet, "score": h.score,
                            "memory_state": h.memory_state, "warnings": h.warnings,
                            "state_changed_at": h.state_changed_at, "retrieval_mode": h.retrieval_mode,
                        });
                        if h.retrieval_mode == "hybrid" {
                            let m = item.as_object_mut().unwrap();
                            m.insert("lexical_rank".into(), json!(h.lexical_rank));
                            m.insert("semantic_rank".into(), json!(h.semantic_rank));
                            m.insert("similarity".into(), json!(h.similarity));
                        }
                        item
                    })
                    .collect(),
            ))
        }
        "read_note" => {
            let (b, sp) = server.select_vault(p, a.os("vault"), false)?;
            let path = CortexServer::require_visible(&sp, a.s("path"))?;
            let note = b.store.read_note(&path).map_err(|_| format!("note not found or not in scope: {path}"))?;
            Ok(json!(if a.b("include_frontmatter", true) { note.raw() } else { note.body }))
        }
        "read_frontmatter" => {
            let (b, sp) = server.select_vault(p, a.os("vault"), false)?;
            let path = CortexServer::require_visible(&sp, a.s("path"))?;
            let fm = b.store.read_frontmatter(&path).map_err(|_| format!("note not found or not in scope: {path}"))?;
            Ok(Yaml::Map(fm).to_json())
        }
        "read_section" => {
            let (b, sp) = server.select_vault(p, a.os("vault"), false)?;
            let path = CortexServer::require_visible(&sp, a.s("path"))?;
            Ok(json!(b.store.read_section(&path, a.s("heading")).map_err(e)?))
        }
        "context_pack" => {
            let (b, sp) = server.select_vault(p, a.os("vault"), false)?;
            let query = a.s("query");
            let (used, ctx) = server.gather_context(
                &sp, query, a.i("max_notes", 5), a.i("budget_chars", 6000), &b,
                a.b("include_historical", false), a.os("mode"),
            )?;
            Ok(json!(if used.is_empty() {
                format!("# Context pack for: {query}\n\n_No visible notes matched this query._\n")
            } else {
                format!("# Context pack for: {query}\n{ctx}")
            }))
        }
        "semantic_search" => {
            let (b, sp) = server.select_vault(p, a.os("vault"), false)?;
            let Some(provider) = &server.provider else {
                return Ok(json!("semantic_search is disabled: no LLM provider configured (llm.provider = none). Use search / context_pack for deterministic retrieval, or configure a provider."));
            };
            let question = a.s("question");
            let (used, ctx) =
                server.gather_context(&sp, question, a.i("max_notes", 8), 12000, &b, a.b("include_historical", false), None)?;
            if used.is_empty() {
                return Ok(json!("No notes in your scope matched that question, so there is nothing to synthesize. Try different terms or a broader scope."));
            }
            let system = "You are Cortex, a memory assistant. Answer the user's question using ONLY the provided vault notes. If the notes do not contain the answer, say so plainly \u{2014} do not invent facts. Cite the note path(s) you drew from in parentheses. Be concise.";
            let prompt = format!("Question: {question}\n\nVault notes:\n{ctx}");
            let max_tokens = match server.config.llm.options.get("max_tokens") {
                Some(Yaml::Int(i)) => *i as i64,
                Some(Yaml::Float(f)) => *f as i64,
                Some(Yaml::Str(s)) => s.trim().parse().map_err(|_| format!("invalid literal for int() with base 10: {}", crate::vault::py_repr(s)))?,
                _ => 1500,
            };
            let result = provider.complete(system, &prompt, max_tokens).map_err(|err| format!("semantic_search failed: {err}"))?;
            Ok(json!(format!(
                "{}\n\n\u{2014} synthesized by {} from: {}",
                crate::pyfmt::py_rstrip(&result.text),
                result.model,
                used.join(", ")
            )))
        }
        // -- writes --------------------------------------------------------
        "put_file" => {
            let (b, sp) = server.select_vault(p, a.os("vault"), true)?;
            server.do_put_file(&sp, a.s("path"), a.s("content_base64"), a.s("reason"), a.b("overwrite", false), a.os("expected_sha256"), &b)
        }
        "write_note" => {
            let (b, sp) = server.select_vault(p, a.os("vault"), true)?;
            server.do_write_note(
                &sp, a.s("path"), a.s("content"), a.s("reason"), a.b("overwrite", false),
                a.b("validate_frontmatter", true), a.os("memory_state"), &b,
            )
        }
        "set_memory_state" => {
            let (b, sp) = server.select_vault(p, a.os("vault"), true)?;
            server.do_set_memory_state(&sp, a.s("path"), a.s("memory_state"), a.s("reason"), a.s("expected_sha256"), &b)
        }
        "supersede_note" => {
            let (b, sp) = server.select_vault(p, a.os("vault"), true)?;
            server.do_supersede_note(
                &sp, a.s("old_path"), a.s("replacement_path"), a.s("reason"), a.s("old_sha256"), a.s("replacement_sha256"), &b,
            )
        }
        "patch_note" => {
            let (b, sp) = server.select_vault(p, a.os("vault"), true)?;
            server.do_patch_note(&sp, a.s("path"), a.s("old_string"), a.s("new_string"), a.s("reason"), &b)
        }
        "append_note" => {
            let (b, sp) = server.select_vault(p, a.os("vault"), true)?;
            server.do_append_note(&sp, a.s("path"), a.s("text"), a.s("reason"), a.os("separator").unwrap_or("\n\n"), &b)
        }
        "update_frontmatter" => {
            let (b, sp) = server.select_vault(p, a.os("vault"), true)?;
            server.do_update_frontmatter(&sp, a.s("path"), args.get("patch").unwrap_or(&Value::Null), a.s("reason"), &b)
        }
        "delete_note" => {
            let (b, sp) = server.select_vault(p, a.os("vault"), true)?;
            server.do_delete_note(&sp, a.s("path"), a.s("reason"), &b)
        }
        "move_note" => {
            let (b, sp) = server.select_vault(p, a.os("vault"), true)?;
            server.do_move_note(&sp, a.s("src"), a.s("dest"), a.s("reason"), a.b("overwrite", false), &b)
        }
        // -- messaging -----------------------------------------------------
        "whoami" => msg(server, p, |m, ag| m.whoami(ag)),
        "set_description" => msg(server, p, |m, ag| m.set_description(ag, a.s("description"))),
        "list_agents" => msg(server, p, |m, ag| m.list_agents(ag).map(Value::Array)),
        "send_message" => msg(server, p, |m, ag| m.send(ag, a.s("to"), a.s("body"), a.oi("thread_id"))),
        "read_inbox" => msg(server, p, |m, ag| m.inbox(ag, a.i("limit", 20), a.b("include_read", false))),
        "ack" => {
            let ids: Vec<i64> = args
                .get("ids")
                .and_then(|v| v.as_array())
                .map(|a| a.iter().filter_map(|v| v.as_i64().or_else(|| v.as_f64().map(|f| f as i64))).collect())
                .unwrap_or_default();
            msg(server, p, |m, ag| m.ack(ag, &ids))
        }
        "read_thread" => msg(server, p, |m, ag| m.thread(ag, a.i("thread_id", 0))),
        "wait_for_messages" => {
            let (svc, agent) = caller(server, p)?;
            let cap = server.config.messaging.max_wait_seconds;
            let limit = a.i("limit", 20);
            let deadline = Instant::now() + Duration::from_secs(a.i("timeout_s", 30).min(cap).max(0) as u64);
            loop {
                if svc.pending_count(&agent).map_err(e)? > 0 {
                    let live = svc.agent_for(Some(agent.token_id), Some(&agent.name)).map_err(e)?;
                    let mut result = svc.inbox(&live, limit, false).map_err(e)?;
                    result["timed_out"] = json!(false);
                    return Ok(result);
                }
                let now = Instant::now();
                if now >= deadline {
                    return Ok(json!({"notice": NOTICE, "messages": [], "timed_out": true}));
                }
                std::thread::sleep(POLL_INTERVAL.min(deadline - now));
            }
        }
        other => Err(format!("Unknown tool: {other}")),
    }
}

fn caller<'a>(server: &'a CortexServer, p: &Principal) -> ToolResult<(&'a AgentMessaging, Agent)> {
    let Some(m) = &server.messaging else {
        return Err("messaging requires the Cortex identity database".into());
    };
    let agent = m.agent_for(p.token_id, p.agent_name.as_deref()).map_err(e)?;
    Ok((m, agent))
}

fn msg<T: Into<Value>>(
    server: &CortexServer,
    p: &Principal,
    f: impl FnOnce(&AgentMessaging, &Agent) -> Result<T, crate::messaging::MessagingError>,
) -> ToolResult<Value> {
    let (m, agent) = caller(server, p)?;
    f(m, &agent).map(Into::into).map_err(e)
}
