//! Audit records and the JSONL audit log.
//!
//! Every request the client sends produces one `call` record once its fate is
//! known (answered, blocked, cancelled or left unanswered). Redactions in
//! notifications and stderr, malformed lines, and session boundaries get
//! records of their own. Records never contain raw tool arguments unless
//! `[audit].include_arguments` is set, and even then arguments are redacted
//! and size-capped first.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{self, LineWriter, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::Mutex;
use std::thread::JoinHandle;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{lock, timefmt};

/// What a record describes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Event {
    /// The proxy started the server.
    SessionStart,
    /// A client request and its outcome.
    #[default]
    Call,
    /// Secrets were masked outside of a tracked response.
    Redaction,
    /// A line could not be parsed or was too large.
    Malformed,
    /// The session ended.
    SessionEnd,
    /// A record type written by a newer version.
    #[serde(other)]
    Unknown,
}

/// Final status of a call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    /// Forwarded and answered successfully.
    Allowed,
    /// Forwarded and answered; secrets were masked in the response.
    Redacted,
    /// Answered with a JSON-RPC error or a tool result with `isError`.
    Error,
    /// Blocked by the policy and never forwarded.
    Blocked,
    /// Cancelled by the client before the server answered.
    Cancelled,
    /// Still unanswered when the session ended.
    Unanswered,
    /// A status written by a newer version.
    #[serde(other)]
    Unknown,
}

impl Status {
    /// The snake_case name used in records and metrics.
    pub fn as_str(self) -> &'static str {
        match self {
            Status::Allowed => "allowed",
            Status::Redacted => "redacted",
            Status::Error => "error",
            Status::Blocked => "blocked",
            Status::Cancelled => "cancelled",
            Status::Unanswered => "unanswered",
            Status::Unknown => "unknown",
        }
    }
}

/// The policy decision for a call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    /// No rule objected.
    Allow,
    /// Blocked (enforce mode).
    Block,
    /// Would have been blocked; forwarded because the policy is in audit mode.
    Flag,
    /// A decision written by a newer version.
    #[serde(other)]
    Unknown,
}

/// Direction of travel of a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    /// From the MCP client to the server.
    ClientToServer,
    /// From the MCP server to the client.
    ServerToClient,
}

impl Direction {
    /// The snake_case name used in records and metrics.
    pub fn as_str(self) -> &'static str {
        match self {
            Direction::ClientToServer => "client_to_server",
            Direction::ServerToClient => "server_to_client",
        }
    }
}

/// One line of the audit log.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Record {
    /// RFC 3339 UTC timestamp.
    pub ts: String,
    /// Record type.
    pub event: Event,
    /// JSON-RPC id of the request.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<Value>,
    /// JSON-RPC method.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    /// Tool name for `tools/call`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool: Option<String>,
    /// Final status of a call.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<Status>,
    /// Policy decision for a call.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decision: Option<Decision>,
    /// Machine-readable reason for a block or flag.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Rule, pattern or budget responsible for a block or flag.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
    /// Human-readable detail.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    /// Round-trip time from forwarding the request to receiving the response.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latency_us: Option<u64>,
    /// Size of the request line.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_bytes: Option<u64>,
    /// Size of the response line as sent by the server.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub response_bytes: Option<u64>,
    /// JSON-RPC error code of an error response.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_code: Option<i64>,
    /// Secrets masked, per detector.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub redactions: BTreeMap<String, u64>,
    /// Tools removed from a `tools/list` response.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub hidden_tools: Vec<String>,
    /// Where a redaction happened (`stderr`, `notification`, ...).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// Direction of a malformed message.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub direction: Option<Direction>,
    /// Redacted, size-capped tool arguments (opt-in).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub arguments: Option<Value>,
    /// Server program (session start) or `serverInfo` (initialize).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server: Option<String>,
    /// Policy mode (session start).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    /// Process id of the server (session start).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    /// Exit code of the server (session end).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    /// Session duration (session end).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
}

impl Record {
    /// A new record of the given type, stamped with the current time.
    pub fn new(event: Event) -> Self {
        Self {
            ts: timefmt::now_rfc3339(),
            event,
            ..Self::default()
        }
    }
}

/// An append-only JSONL audit log written by a background thread, so that a
/// slow disk never stalls the message relay.
#[derive(Debug)]
pub struct AuditLog {
    sender: Mutex<Option<mpsc::Sender<String>>>,
    worker: Mutex<Option<JoinHandle<io::Result<()>>>>,
    failed: AtomicBool,
}

impl AuditLog {
    /// Opens (or creates) the log for appending. Missing parent directories
    /// are created. On Unix the file is created with mode `0600`.
    pub fn open(path: &Path) -> io::Result<Self> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let mut options = OpenOptions::new();
        options.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let file = options.open(path)?;
        let (sender, receiver) = mpsc::channel::<String>();
        let worker = std::thread::Builder::new()
            .name("mcp-pulse-audit".to_owned())
            .spawn(move || {
                let mut out = LineWriter::new(file);
                for line in receiver {
                    writeln!(out, "{line}")?;
                }
                out.flush()
            })?;
        Ok(Self {
            sender: Mutex::new(Some(sender)),
            worker: Mutex::new(Some(worker)),
            failed: AtomicBool::new(false),
        })
    }

    /// Queues a record for writing.
    pub fn write(&self, record: &Record) {
        let line = match serde_json::to_string(record) {
            Ok(line) => line,
            Err(err) => {
                tracing::warn!("could not serialize audit record: {err}");
                return;
            }
        };
        let sent = lock(&self.sender)
            .as_ref()
            .is_some_and(|sender| sender.send(line).is_ok());
        if !sent && !self.failed.swap(true, Ordering::Relaxed) {
            tracing::warn!("the audit log writer stopped; further records are dropped");
        }
    }

    /// Flushes queued records and closes the file.
    pub fn close(&self) -> io::Result<()> {
        drop(lock(&self.sender).take());
        match lock(&self.worker).take() {
            Some(worker) => worker
                .join()
                .unwrap_or_else(|_| Err(io::Error::other("audit writer thread panicked"))),
            None => Ok(()),
        }
    }
}

impl Drop for AuditLog {
    fn drop(&mut self) {
        if let Err(err) = self.close() {
            tracing::warn!("failed to finish writing the audit log: {err}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn records_serialize_compactly() {
        let mut record = Record::new(Event::Call);
        record.id = Some(json!(1));
        record.tool = Some("read_file".into());
        record.status = Some(Status::Allowed);
        record.latency_us = Some(1500);
        let line = serde_json::to_string(&record).unwrap();
        assert!(line.contains(r#""event":"call""#), "{line}");
        assert!(line.contains(r#""status":"allowed""#), "{line}");
        assert!(!line.contains("redactions"), "{line}");
        assert!(!line.contains("arguments"), "{line}");
        let back: Record = serde_json::from_str(&line).unwrap();
        assert_eq!(back, record);
    }

    #[test]
    fn unknown_values_from_newer_versions_still_parse() {
        let record: Record = serde_json::from_str(
            r#"{"ts":"x","event":"teleport","status":"quantum","decision":"maybe","extra":1}"#,
        )
        .unwrap();
        assert_eq!(record.event, Event::Unknown);
        assert_eq!(record.status, Some(Status::Unknown));
        assert_eq!(record.decision, Some(Decision::Unknown));
    }

    #[test]
    fn log_appends_lines() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nested/audit.jsonl");
        let log = AuditLog::open(&path).unwrap();
        log.write(&Record::new(Event::SessionStart));
        log.write(&Record::new(Event::SessionEnd));
        log.close().unwrap();
        let log = AuditLog::open(&path).unwrap();
        log.write(&Record::new(Event::Call));
        drop(log);
        let contents = fs::read_to_string(&path).unwrap();
        let events: Vec<Event> = contents
            .lines()
            .map(|l| serde_json::from_str::<Record>(l).unwrap().event)
            .collect();
        assert_eq!(
            events,
            [Event::SessionStart, Event::SessionEnd, Event::Call]
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }
}
