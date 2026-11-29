//! A small but real stdio MCP server used by the end-to-end tests and the
//! overhead benchmark. The test binaries re-execute themselves with
//! [`ENV`] set to run it, so no extra binary has to be built or installed.
//!
//! Fake credentials are assembled at runtime so that no source file contains
//! a contiguous string that secret scanners would flag.

use std::io::{self, BufRead, Write};
use std::time::Duration;

use serde_json::{json, Value};

/// Environment variable that turns a test binary into the mock server.
pub const ENV: &str = "MCP_PULSE_TEST_MOCK_SERVER";

/// A fake AWS access key id, as the server leaks it.
pub fn fake_aws_key() -> String {
    ["AKIA", "IOSFODNN7", "EXAMPLE"].concat()
}

/// A fake GitHub token, as the server leaks it.
pub fn fake_github_token() -> String {
    ["gh", "p_", "R4nd0mLooking", "TokenValue", "0123456789abc"].concat()
}

fn tools() -> Value {
    json!({
        "tools": [
            {"name": "echo", "description": "Echo the input", "inputSchema": {"type": "object"},
             "annotations": {"readOnlyHint": true}},
            {"name": "read_file", "description": "Read a file", "inputSchema": {"type": "object"},
             "annotations": {"readOnlyHint": true}},
            {"name": "write_file", "description": "Write a file", "inputSchema": {"type": "object"},
             "annotations": {"readOnlyHint": false, "destructiveHint": false}},
            {"name": "delete_file", "description": "Delete a file", "inputSchema": {"type": "object"},
             "annotations": {"destructiveHint": true}},
            {"name": "leak_token", "description": "Return a credential", "inputSchema": {"type": "object"}},
            {"name": "noisy", "description": "Misbehave on stdout and stderr", "inputSchema": {"type": "object"}},
            {"name": "big", "description": "Return a large result", "inputSchema": {"type": "object"}},
            {"name": "slow", "description": "Sleep before answering", "inputSchema": {"type": "object"}},
            {"name": "fail", "description": "Fail", "inputSchema": {"type": "object"}},
            {"name": "crash", "description": "Exit the process", "inputSchema": {"type": "object"}}
        ]
    })
}

fn text(content: impl Into<String>) -> Value {
    json!({ "content": [{ "type": "text", "text": content.into() }] })
}

fn call_tool(name: &str, arguments: &Value, out: &mut impl Write) -> Value {
    let arg = |key: &str| arguments.get(key);
    match name {
        "echo" => text(arg("text").and_then(Value::as_str).unwrap_or_default()),
        "read_file" => {
            let path = arg("path").and_then(Value::as_str).unwrap_or_default();
            if path.ends_with("config.env") {
                text(format!(
                    "AWS_ACCESS_KEY_ID={}\nDATABASE_PASSWORD=Sup3r-s3cret-pw\nLOG_LEVEL=info\n",
                    fake_aws_key()
                ))
            } else {
                text(format!("contents of {path}"))
            }
        }
        "write_file" => text("ok"),
        "delete_file" => text("deleted"),
        "leak_token" => text(format!("use token {} for the API", fake_github_token())),
        "noisy" => {
            let _ = writeln!(out, "debug: connecting to the backend...");
            let _ = out.flush();
            eprintln!("auth header: Bearer {}", fake_github_token());
            text("done")
        }
        "big" => {
            let size = arg("size").and_then(Value::as_u64).unwrap_or(1024) as usize;
            text("x".repeat(size))
        }
        "slow" => {
            let ms = arg("ms").and_then(Value::as_u64).unwrap_or(100);
            std::thread::sleep(Duration::from_millis(ms));
            text("slept")
        }
        "fail" => json!({ "content": [{ "type": "text", "text": "it failed" }], "isError": true }),
        "crash" => {
            let _ = out.flush();
            std::process::exit(3);
        }
        _ => {
            json!({ "content": [{ "type": "text", "text": format!("unknown tool {name}") }], "isError": true })
        }
    }
}

fn handle(message: &Value, received: &mut Vec<String>, out: &mut impl Write) -> Option<Value> {
    let id = message.get("id")?.clone();
    let method = message
        .get("method")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let params = message.get("params").cloned().unwrap_or(Value::Null);
    let result = match method {
        "initialize" => json!({
            "protocolVersion": "2025-06-18",
            "capabilities": { "tools": {}, "resources": {} },
            "serverInfo": { "name": "mock-server", "version": "1.0.0" }
        }),
        "ping" => json!({}),
        "tools/list" => tools(),
        "tools/call" => {
            let name = params
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            received.push(name.clone());
            call_tool(&name, params.get("arguments").unwrap_or(&Value::Null), out)
        }
        "resources/read" => {
            let uri = params
                .get("uri")
                .and_then(Value::as_str)
                .unwrap_or_default();
            json!({ "contents": [{ "uri": uri, "mimeType": "text/plain", "text": format!("resource {uri}") }] })
        }
        "mock/received" => json!({ "tools": received.clone() }),
        _ => {
            return Some(json!({
                "jsonrpc": "2.0", "id": id,
                "error": { "code": -32601, "message": format!("method not found: {method}") }
            }))
        }
    };
    Some(json!({ "jsonrpc": "2.0", "id": id, "result": result }))
}

fn write_json(out: &mut impl Write, value: &Value) {
    let _ = writeln!(out, "{value}");
    let _ = out.flush();
}

/// Serves MCP over stdin/stdout until stdin closes.
pub fn run() {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = stdout.lock();
    let mut received = Vec::new();
    for line in stdin.lock().lines() {
        let Ok(line) = line else { break };
        if line.trim().is_empty() {
            continue;
        }
        let Ok(message) = serde_json::from_str::<Value>(&line) else {
            write_json(
                &mut out,
                &json!({"jsonrpc": "2.0", "id": null, "error": {"code": -32700, "message": "Parse error"}}),
            );
            continue;
        };
        match &message {
            Value::Array(items) => {
                let responses: Vec<Value> = items
                    .iter()
                    .filter_map(|item| handle(item, &mut received, &mut out))
                    .collect();
                if !responses.is_empty() {
                    write_json(&mut out, &Value::Array(responses));
                }
            }
            single => {
                if let Some(response) = handle(single, &mut received, &mut out) {
                    write_json(&mut out, &response);
                }
            }
        }
    }
}
