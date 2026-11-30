//! MCP over stdio: newline-delimited JSON-RPC on stdin/stdout.

use std::io::{BufRead, Write};

use serde_json::Value;

use super::{handle, internal_error_log, parse_message, Session};
use crate::server::CortexServer;

pub fn serve(server: &CortexServer) -> std::io::Result<()> {
    let principal = server.principal.clone().ok_or_else(|| std::io::Error::other("stdio requires a bound principal"))?;
    let get = move || Ok(principal.clone());
    let session = Session::default();
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout().lock();
    for line in stdin.lock().lines() {
        let line = line?;
        let parsed = serde_json::from_str::<Value>(&line).map_err(|e| e.to_string()).and_then(|v| parse_message(&v));
        let out = match parsed {
            Ok(msg) => handle(server, &get, &session, msg),
            Err(_) => Some(internal_error_log()),
        };
        if let Some(r) = out {
            serde_json::to_writer(&mut stdout, &r)?;
            stdout.write_all(b"\n")?;
            stdout.flush()?;
        }
    }
    Ok(())
}
