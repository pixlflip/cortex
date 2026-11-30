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

/// Handle one JSON-RPC message. Returns the response for requests and None
/// for notifications and responses.
pub fn handle(server: &CortexServer, principal: PrincipalFn, msg: &Value) -> Option<Value> {
    let Some(obj) = msg.as_object() else {
        return Some(error_response(Value::Null, INVALID_REQUEST, "Invalid request"));
    };
    let Some(method) = obj.get("method").and_then(|m| m.as_str()) else {
        // A response or malformed message; nothing to answer.
        return None;
    };
    let id = obj.get("id").cloned();
    let params = obj.get("params").cloned().unwrap_or(json!({}));
    let id = id?; // notifications get no response
    let result: Result<Value, (i64, String)> = match method {
        "initialize" => Ok(initialize_result(params.get("protocolVersion").and_then(|v| v.as_str()))),
        "ping" => Ok(json!({})),
        "tools/list" => list_tools(server, principal).map_err(|e| (0, e)),
        "tools/call" => {
            let name = params.get("name").and_then(|n| n.as_str());
            match name {
                None => Err((INVALID_PARAMS, "Invalid request parameters".into())),
                Some(name) => {
                    let empty = Map::new();
                    let args = params.get("arguments").and_then(|a| a.as_object()).unwrap_or(&empty);
                    Ok(call_tool(server, principal, name, args))
                }
            }
        }
        "resources/list" => Ok(json!({"resources": []})),
        "resources/templates/list" => Ok(json!({"resourceTemplates": []})),
        "prompts/list" => Ok(json!({"prompts": []})),
        _ => Err((METHOD_NOT_FOUND, "Method not found".into())),
    };
    Some(match result {
        Ok(r) => ok(id, r),
        Err((code, message)) => error_response(id, code, &message),
    })
}
