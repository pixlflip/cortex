//! MCP JSON-RPC protocol handling shared by the stdio and Streamable HTTP
//! transports (the role the Python MCP SDK's FastMCP server played).

pub mod stdio;
pub mod validate;

use serde_json::{json, Map, Value};

use crate::config::Principal;
use crate::mcp_tools;
use crate::memory_policy::ToolFailure;
use crate::server::CortexServer;

pub const SUPPORTED_PROTOCOL_VERSIONS: [&str; 4] = ["2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25"];
pub const LATEST_PROTOCOL_VERSION: &str = "2025-11-25";

pub const PARSE_ERROR: i64 = -32700;
pub const INVALID_REQUEST: i64 = -32600;
pub const METHOD_NOT_FOUND: i64 = -32601;
pub const INVALID_PARAMS: i64 = -32602;

pub fn error_response(id: Value, code: i64, message: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}})
}

fn ok(id: Value, result: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "result": result})
}

/// FastMCP's `_convert_to_content`: lists flatten per item, strings pass
/// through, everything else becomes indented JSON text.
pub fn convert_to_content(v: &Value) -> Vec<Value> {
    match v {
        Value::Null => vec![],
        Value::Array(items) => items.iter().flat_map(convert_to_content).collect(),
        Value::String(s) => vec![json!({"type": "text", "text": s})],
        other => vec![json!({"type": "text", "text": serde_json::to_string_pretty(other).unwrap_or_default()})],
    }
}

fn error_result(text: &str) -> Value {
    json!({"content": [{"type": "text", "text": text}], "isError": true})
}

pub fn initialize_result(requested: Option<&str>) -> Value {
    let version = requested.filter(|v| SUPPORTED_PROTOCOL_VERSIONS.contains(v)).unwrap_or(LATEST_PROTOCOL_VERSION);
    json!({
        "protocolVersion": version,
        "capabilities": {
            "experimental": {},
            "prompts": {"listChanged": false},
            "resources": {"subscribe": false, "listChanged": false},
            "tools": {"listChanged": false},
        },
        "serverInfo": {"name": "cortex", "version": env!("CARGO_PKG_VERSION")},
    })
}

/// Resolves the principal for one call: the bound stdio principal or the
/// one mapped from the request's bearer.
pub type PrincipalFn<'a> = &'a dyn Fn() -> Result<Principal, String>;

pub fn list_tools(server: &CortexServer, principal: PrincipalFn) -> Result<Value, String> {
    let p = principal()?;
    let tools: Vec<Value> = mcp_tools::registered(server)
        .into_iter()
        .filter(|t| server.governor.allowed(&p, &t.name))
        .map(|t| {
            let mut m = Map::new();
            m.insert("name".into(), json!(t.name));
            m.insert("description".into(), json!(t.description));
            m.insert("inputSchema".into(), t.input_schema.clone());
            if let Some(o) = &t.output_schema {
                m.insert("outputSchema".into(), o.clone());
            }
            Value::Object(m)
        })
        .collect();
    Ok(json!({"tools": tools}))
}

/// `tools/call`, returning a CallToolResult (errors become `isError` results).
pub fn call_tool(server: &CortexServer, principal: PrincipalFn, name: &str, arguments: &Map<String, Value>) -> Value {
    let p = match principal() {
        Ok(p) => p,
        Err(e) => return error_result(&e),
    };
    let def = mcp_tools::registered(server).into_iter().find(|t| t.name == name);
    if let Some(def) = def {
        if server.governor.allowed(&p, name) {
            if let Err(msg) = validate::validate(arguments, &def.input_schema) {
                return error_result(&format!("Input validation error: {msg}"));
            }
        }
    }
    let outcome = server.governor.call(&p, name, arguments, || match def {
        None => Err(ToolFailure::tool(format!("Unknown tool: {name}"))),
        Some(_) => mcp_tools::call(server, &p, name, arguments)
            .map_err(|e| ToolFailure::tool(format!("Error executing tool {name}: {e}"))),
    });
    match outcome {
        Err(f) => error_result(&f.message),
        Ok(value) => {
            let mut m = Map::new();
            m.insert("content".into(), Value::Array(convert_to_content(&value)));
            if def.and_then(|d| d.output_schema.as_ref()).is_some() {
                m.insert("structuredContent".into(), json!({"result": value}));
            }
            m.insert("isError".into(), json!(false));
            Value::Object(m)
        }
    }
}

/// Per-connection protocol state (the SDK's ServerSession).
#[derive(Debug, Default)]
pub struct Session {
    pub initialized: std::sync::atomic::AtomicBool,
}

/// A structurally valid JSON-RPC message (the SDK's `JSONRPCMessage`).
pub enum Message {
    Request { id: Value, method: String, params: Value },
    Notification { method: String },
    Response,
}

/// Validate one JSON-RPC message the way `JSONRPCMessage.model_validate` does.
pub fn parse_message(v: &Value) -> Result<Message, String> {
    let obj = v.as_object().ok_or("Input should be an object")?;
    if obj.get("jsonrpc").and_then(|j| j.as_str()) != Some("2.0") {
        return Err("jsonrpc: Input should be '2.0'".into());
    }
    let params_ok = |p: Option<&Value>| matches!(p, None | Some(Value::Null) | Some(Value::Object(_)));
    let id_ok = |i: &Value| i.is_string() || i.is_i64() || i.is_u64();
    if let Some(method) = obj.get("method") {
        let method = method.as_str().ok_or("method: Input should be a valid string")?.to_string();
        if !params_ok(obj.get("params")) {
            return Err("params: Input should be a valid dictionary".into());
        }
        let params = match obj.get("params") {
            Some(Value::Object(m)) => Value::Object(m.clone()),
            _ => Value::Null,
        };
        return match obj.get("id") {
            Some(id) if id_ok(id) => Ok(Message::Request { id: id.clone(), method, params }),
            Some(_) => Err("id: Input should be a valid integer or string".into()),
            None => Ok(Message::Notification { method }),
        };
    }
    match (obj.get("id"), obj.get("result"), obj.get("error")) {
        (Some(id), Some(Value::Object(_)), _) if id_ok(id) => Ok(Message::Response),
        (Some(id), _, Some(Value::Object(e))) if id_ok(id) && e.get("code").map(|c| c.is_i64()).unwrap_or(false) => {
            Ok(Message::Response)
        }
        _ => Err("Input does not match any JSON-RPC message type".into()),
    }
}

/// Valid client request methods the server has no handler for.
const UNHANDLED_CLIENT_METHODS: [&str; 8] = [
    "completion/complete",
    "logging/setLevel",
    "resources/subscribe",
    "resources/unsubscribe",
    "tasks/get",
    "tasks/result",
    "tasks/list",
    "tasks/cancel",
];

fn invalid_params(id: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": INVALID_PARAMS, "message": "Invalid request parameters", "data": ""}})
}

/// The `notifications/message` the SDK emits for an unreadable message.
pub fn internal_error_log() -> Value {
    json!({"jsonrpc": "2.0", "method": "notifications/message",
           "params": {"level": "error", "logger": "mcp.server.exception_handler", "data": "Internal Server Error"}})
}

/// Handle one validated message. Returns the response for requests and None
/// for notifications and responses.
pub fn handle(server: &CortexServer, principal: PrincipalFn, session: &Session, msg: Message) -> Option<Value> {
    use std::sync::atomic::Ordering;
    let (id, method, params) = match msg {
        Message::Request { id, method, params } => (id, method, params),
        Message::Notification { method } => {
            if method == "notifications/initialized" {
                session.initialized.store(true, Ordering::SeqCst);
            }
            return None;
        }
        Message::Response => return None,
    };
    let str_param = |k: &str| params.get(k).and_then(|v| v.as_str());
    match method.as_str() {
        "initialize" => {
            let Some(version) = str_param("protocolVersion") else { return Some(invalid_params(id)) };
            if !params.get("capabilities").map(|c| c.is_object()).unwrap_or(false)
                || !params.get("clientInfo").map(|c| c.is_object()).unwrap_or(false)
            {
                return Some(invalid_params(id));
            }
            let r = ok(id, initialize_result(Some(version)));
            session.initialized.store(true, Ordering::SeqCst);
            return Some(r);
        }
        "ping" => return Some(ok(id, json!({}))),
        _ => {}
    }
    let known = matches!(
        method.as_str(),
        "tools/list" | "tools/call" | "resources/list" | "resources/templates/list" | "resources/read" | "prompts/list" | "prompts/get"
    ) || UNHANDLED_CLIENT_METHODS.contains(&method.as_str());
    if !known || !session.initialized.load(Ordering::SeqCst) {
        return Some(invalid_params(id));
    }
    let code0 = |m: String| Err::<Value, (i64, String)>((0, m));
    let result: Result<Value, (i64, String)> = match method.as_str() {
        "tools/list" => list_tools(server, principal).or_else(code0),
        "tools/call" => {
            let Some(name) = str_param("name") else { return Some(invalid_params(id)) };
            let args = match params.get("arguments") {
                None | Some(Value::Null) => Map::new(),
                Some(Value::Object(m)) => m.clone(),
                Some(_) => return Some(invalid_params(id)),
            };
            Ok(call_tool(server, principal, name, &args))
        }
        "resources/list" => Ok(json!({"resources": []})),
        "resources/templates/list" => Ok(json!({"resourceTemplates": []})),
        "prompts/list" => Ok(json!({"prompts": []})),
        "resources/read" => match str_param("uri") {
            Some(uri) => code0(format!("Unknown resource: {uri}")),
            None => return Some(invalid_params(id)),
        },
        "prompts/get" => match str_param("name") {
            Some(name) => code0(format!("Unknown prompt: {name}")),
            None => return Some(invalid_params(id)),
        },
        _ => Err((METHOD_NOT_FOUND, "Method not found".into())),
    };
    Some(match result {
        Ok(r) => ok(id, r),
        Err((code, message)) => error_response(id, code, &message),
    })
}
