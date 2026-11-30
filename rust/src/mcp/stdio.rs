//! MCP over stdio: newline-delimited JSON-RPC on stdin/stdout.

use std::io::{BufRead, Write};

use serde_json::Value;

use super::{error_response, handle, PARSE_ERROR};
use crate::server::CortexServer;

pub fn serve(server: &CortexServer) -> std::io::Result<()> {
    let principal = server.principal.clone().ok_or_else(|| std::io::Error::other("stdio requires a bound principal"))?;
    let get = move || Ok(principal.clone());
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout().lock();
    for line in stdin.lock().lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let response = match serde_json::from_str::<Value>(&line) {
            Ok(msg) => handle(server, &get, &msg),
            Err(e) => Some(error_response(Value::Null, PARSE_ERROR, &format!("Parse error: {e}"))),
        };
        if let Some(r) = response {
            serde_json::to_writer(&mut stdout, &r)?;
            stdout.write_all(b"\n")?;
            stdout.flush()?;
        }
    }
    Ok(())
}
