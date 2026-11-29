//! # mcp-pulse
//!
//! A security and observability proxy for [Model Context Protocol] servers.
//!
//! `mcp-pulse` sits between an MCP client (Claude Desktop, Claude Code, an
//! IDE or any agent) and a stdio MCP server it launches as a child process.
//! Without changing either side it:
//!
//! * enforces a declarative TOML **policy** on `tools/call` and
//!   `resources/read`: tool allow/deny globs, read-only mode driven by MCP
//!   tool annotations, regex argument rules with path canonicalization,
//!   payload size caps and rolling-minute rate limits ([`policy`]);
//! * **redacts secrets** (cloud keys, API tokens, JWTs, private keys,
//!   credentials in URLs, ...) from everything the server sends back, before
//!   it can reach a model's context window, and from the server's stderr
//!   ([`redact`]);
//! * **measures** every request: latency, payload sizes and outcome, written
//!   to a JSONL audit log and exported as Prometheus metrics ([`audit`],
//!   [`metrics`], [`stats`]).
//!
//! The binary is the main interface; the library exposes the same building
//! blocks for embedding:
//!
//! ```
//! use std::time::Instant;
//!
//! use mcp_pulse::config::PolicyFile;
//! use mcp_pulse::policy::{Policy, ToolCall};
//! use mcp_pulse::redact::{Redactor, Report};
//! use serde_json::json;
//!
//! let file = PolicyFile::from_toml(r#"
//!     [tools]
//!     deny = ["*delete*"]
//!
//!     [[rules]]
//!     name = "dotenv"
//!     pattern = '(^|/)\.env$'
//! "#)?;
//! let policy = Policy::from_config(&file)?;
//!
//! let args = json!({ "path": "notes.txt" });
//! let call = ToolCall { name: "delete_file", arguments: Some(&args) };
//! let violation = policy.evaluate_tool_call(&call, 64, Instant::now()).unwrap();
//! assert_eq!(violation.reason(), "tool_denied");
//!
//! let args = json!({ "path": "/srv/app/./.env" });
//! let call = ToolCall { name: "read_file", arguments: Some(&args) };
//! assert_eq!(policy.evaluate_tool_call(&call, 64, Instant::now()).unwrap().reason(), "argument_rule");
//!
//! let redactor = Redactor::default();
//! let mut report = Report::default();
//! let text = redactor.redact_text("postgres://app:hunter2@db/app", &mut report);
//! assert_eq!(text, "postgres://app:[REDACTED:url_credentials]@db/app");
//! assert_eq!(report.total(), 1);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! [Model Context Protocol]: https://modelcontextprotocol.io

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod audit;
pub mod check;
pub mod config;
pub mod framing;
pub mod glob;
pub mod jsonrpc;
pub mod metrics;
pub mod policy;
pub mod proxy;
pub mod redact;
pub mod stats;
mod stdio;
pub mod templates;
pub mod timefmt;

use std::sync::{Mutex, MutexGuard, PoisonError};

/// Locks a mutex, recovering the data if a thread panicked while holding it.
/// The protected values (counters, maps of pending requests) stay usable
/// after a panic, and the proxy should keep relaying rather than abort.
pub(crate) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}
