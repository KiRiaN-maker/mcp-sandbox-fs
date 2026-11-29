//! The stdio proxy.
//!
//! [`run`] spawns the MCP server as a child process and relays
//! newline-delimited JSON-RPC between the client (this process's stdin and
//! stdout) and the server (the child's stdin and stdout):
//!
//! ```text
//! client ──stdin──▶ parse ─▶ policy ─┬─▶ server stdin
//!                                    └─▶ error response ─┐
//! client ◀─stdout── writer ◀─ redact ◀─ tools/list filter ◀┴─ server stdout
//!                   stderr ◀─ redact ◀─ server stderr
//! ```
//!
//! Design choices that matter for security:
//!
//! * Client lines that are not valid JSON are answered with a JSON-RPC parse
//!   error and **never forwarded**: a more lenient parser in the server could
//!   otherwise read a request the policy never saw.
//! * Lines larger than `max_message_bytes` are dropped in both directions
//!   without being buffered; the pending request is failed cleanly.
//! * Non-JSON output a server writes to stdout is kept off the protocol
//!   stream and logged (redacted) to stderr instead.
//! * Unmodified messages are forwarded byte for byte; only messages that
//!   were filtered or redacted are re-serialized.

use std::borrow::Cow;
use std::collections::HashMap;
use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{ExitStatus, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use tokio::io::{AsyncBufRead, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, Command};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tokio::time::MissedTickBehavior;
use tracing::{debug, info, warn};

use crate::audit::{Decision, Direction, Event, Record, Status};
use crate::framing::{Frame, LineReader};
use crate::jsonrpc::{self, codes, methods, Kind};
use crate::lock;
use crate::metrics::Telemetry;
use crate::policy::{Policy, ToolCall, Violation};
use crate::redact::{LineRedactor, Redactor, Report};
use crate::stdio::{spawn_writer, ThreadedReader};

/// Default cap on a single JSON-RPC line, in bytes.
pub const DEFAULT_MAX_MESSAGE_BYTES: usize = 64 * 1024 * 1024;

/// Cap on a single line of server stderr; longer lines are truncated.
const MAX_STDERR_LINE: usize = 1024 * 1024;

/// Largest serialized argument payload kept in an audit record.
const MAX_LOGGED_ARGUMENTS: usize = 8 * 1024;

/// How long to wait for output still in flight once the server has exited.
const DRAIN_TIMEOUT: Duration = Duration::from_secs(2);

const IO_BUFFER: usize = 64 * 1024;

/// Settings for one proxy session.
#[derive(Debug, Clone)]
pub struct ProxyOptions {
    /// Server program.
    pub program: OsString,
    /// Server arguments.
    pub args: Vec<OsString>,
    /// Hard cap on a single JSON-RPC line, in both directions.
    pub max_message_bytes: usize,
    /// How long to wait for the server to exit after its stdin is closed
    /// before killing it.
    pub shutdown_timeout: Duration,
    /// Write Prometheus metrics to this file.
    pub metrics_file: Option<PathBuf>,
    /// How often to rewrite the metrics file.
    pub metrics_interval: Duration,
    /// Redact the server's stderr (requires a redactor).
    pub redact_stderr: bool,
    /// Store redacted tool arguments in audit records.
    pub include_arguments: bool,
}

impl ProxyOptions {
    /// Options with defaults for everything but the command.
    pub fn new(program: impl Into<OsString>, args: Vec<OsString>) -> Self {
        Self {
            program: program.into(),
            args,
            max_message_bytes: DEFAULT_MAX_MESSAGE_BYTES,
            shutdown_timeout: Duration::from_secs(5),
            metrics_file: None,
            metrics_interval: Duration::from_secs(10),
            redact_stderr: true,
            include_arguments: false,
        }
    }
}

/// Errors that end a proxy session.
#[derive(Debug, thiserror::Error)]
pub enum ProxyError {
    /// The server could not be started.
    #[error("failed to start MCP server `{program}`: {source}")]
    Spawn {
        /// Program that failed to start.
        program: String,
        /// Underlying error.
        #[source]
        source: io::Error,
    },
    /// An I/O error while relaying.
    #[error(transparent)]
    Io(#[from] io::Error),
}

struct Pending {
    method: String,
    tool: Option<String>,
    started: Instant,
    request_bytes: usize,
    flagged: Option<Violation>,
    arguments: Option<Value>,
}

enum Route {
    Forward,
    Reply(Value),
}

/// State shared by the relay tasks.
struct Relay {
    policy: Policy,
    redactor: Option<Redactor>,
    include_arguments: bool,
    max_message_bytes: usize,
    telemetry: Arc<Telemetry>,
    pending: Mutex<HashMap<String, Pending>>,
}

impl Relay {
    fn call_record(&self, id: Value, pending: &Pending, status: Status) -> Record {
        let mut record = Record::new(Event::Call);
        record.id = Some(id);
        record.method = Some(pending.method.clone());
        record.tool = pending.tool.clone();
        record.status = Some(status);
        record.request_bytes = Some(pending.request_bytes as u64);
        record.arguments = pending.arguments.clone();
        match &pending.flagged {
            Some(violation) => {
                record.decision = Some(Decision::Flag);
                record.reason = Some(violation.reason().to_owned());
                record.rule = violation.rule().map(str::to_owned);
                record.message = Some(violation.message(pending.tool.as_deref()));
            }
            None => record.decision = Some(Decision::Allow),
        }
        record
    }

    fn loggable_arguments(&self, arguments: &Value) -> Value {
        let mut arguments = arguments.clone();
        if let Some(redactor) = &self.redactor {
            redactor.redact_value(&mut arguments, &mut Report::default());
        }
        let size = serde_json::to_vec(&arguments).map_or(0, |v| v.len());
        if size > MAX_LOGGED_ARGUMENTS {
            return json!({ "truncated": true, "bytes": size });
        }
        arguments
    }

    fn malformed(&self, direction: Direction, bytes: usize, detail: &str) {
        let mut record = Record::new(Event::Malformed);
        record.direction = Some(direction);
        record.request_bytes = Some(bytes as u64);
        record.message = Some(detail.to_owned());
        self.telemetry.emit(record);
    }

    // ----- client → server ------------------------------------------------

    fn on_client_message(&self, message: &Value, raw_len: usize) -> Route {
        match jsonrpc::classify(message) {
            Kind::Request { id, method } => self.on_client_request(message, id, method, raw_len),
            Kind::Notification { method } => {
                if method == methods::CANCELLED {
                    self.on_cancelled(message);
                }
                Route::Forward
            }
            Kind::Response { .. } | Kind::Invalid(_) => Route::Forward,
        }
    }

    fn on_client_request(
        &self,
        message: &Value,
        id: Value,
        method: String,
        raw_len: usize,
    ) -> Route {
        let params = message.get("params");
        let now = Instant::now();
        let mut tool = None;
        let mut arguments = None;
        let violation = match method.as_str() {
            methods::TOOLS_CALL => match ToolCall::from_params(params) {
                Ok(call) => {
                    tool = Some(call.name.to_owned());
                    if self.include_arguments {
                        arguments = call.arguments.map(|a| self.loggable_arguments(a));
                    }
                    self.policy.evaluate_tool_call(&call, raw_len, now)
                }
                Err(violation) => Some(violation),
            },
            methods::RESOURCES_READ => self.policy.evaluate_resource_read(params, raw_len),
            _ => None,
        };

        if let Some(violation) = &violation {
            if self.policy.enforcing() {
                let reply = self
                    .policy
                    .block_response(&id, &method, tool.as_deref(), violation);
                let mut record = Record::new(Event::Call);
                record.id = Some(id);
                record.method = Some(method);
                record.status = Some(Status::Blocked);
                record.decision = Some(Decision::Block);
                record.reason = Some(violation.reason().to_owned());
                record.rule = violation.rule().map(str::to_owned);
                record.message = Some(violation.message(tool.as_deref()));
                record.request_bytes = Some(raw_len as u64);
                record.tool = tool;
                record.arguments = arguments;
                self.telemetry.emit(record);
                return Route::Reply(reply);
            }
            debug!(
                reason = violation.reason(),
                "audit mode: forwarding a request the policy would block"
            );
        }

        lock(&self.pending).insert(
            jsonrpc::id_key(&id),
            Pending {
                method,
                tool,
                started: now,
                request_bytes: raw_len,
                flagged: violation,
                arguments,
            },
        );
        Route::Forward
    }

    fn on_cancelled(&self, message: &Value) {
        let Some(request_id) = message.pointer("/params/requestId") else {
            return;
        };
        let cancelled = lock(&self.pending).remove(&jsonrpc::id_key(request_id));
        if let Some(pending) = cancelled {
            let mut record = self.call_record(request_id.clone(), &pending, Status::Cancelled);
            record.latency_us = Some(micros_since(pending.started));
            self.telemetry.emit(record);
        }
    }

    // ----- server → client ------------------------------------------------

    /// Inspects (and possibly rewrites) a message from the server. Returns
    /// `true` if the message was modified and must be re-serialized.
    fn on_server_message(&self, message: &mut Value, raw_len: usize) -> bool {
        if let Value::Array(items) = message {
            let mut modified = false;
            for item in items.iter_mut() {
                let len = serde_json::to_vec(item).map_or(0, |v| v.len());
                modified |= self.on_server_single(item, len);
            }
            return modified;
        }
        self.on_server_single(message, raw_len)
    }

    fn on_server_single(&self, message: &mut Value, raw_len: usize) -> bool {
        match jsonrpc::classify(message) {
            Kind::Response { id, is_error } => {
                self.on_server_response(message, &id, is_error, raw_len)
            }
            Kind::Request { method, .. } => {
                self.redact_passthrough(message, "server_request", Some(method))
            }
            Kind::Notification { method } => {
                self.redact_passthrough(message, "notification", Some(method))
            }
            Kind::Invalid(_) => self.redact_passthrough(message, "unknown", None),
        }
    }

    fn on_server_response(
        &self,
        message: &mut Value,
        id: &Value,
        is_error: bool,
        raw_len: usize,
    ) -> bool {
        let pending = lock(&self.pending).remove(&jsonrpc::id_key(id));
        let mut modified = false;
        let mut report = Report::default();
        let mut hidden_tools = Vec::new();
        let mut oversized: Option<usize> = None;

        if let Some(limit) = self.policy.max_response_bytes() {
            if raw_len > limit {
                oversized = Some(limit);
            }
        }
        match oversized {
            Some(limit) if self.policy.enforcing() => {
                *message = jsonrpc::error_response(
                    id,
                    codes::PAYLOAD_TOO_LARGE,
                    &format!("Blocked by mcp-pulse: the server's response is {raw_len} bytes, which exceeds the {limit}-byte limit."),
                    Some(json!({ "source": "mcp-pulse", "reason": "response_too_large" })),
                );
                modified = true;
            }
            _ => {
                if let Some(pending) = &pending {
                    if pending.method == methods::TOOLS_LIST && !is_error {
                        if let Some(result) = message.get_mut("result") {
                            hidden_tools = self.policy.process_tools_list(result);
                            modified |= !hidden_tools.is_empty();
                        }
                    }
                }
                if let Some(redactor) = &self.redactor {
                    report = redactor.redact_message(message);
                    modified |= !report.is_empty();
                }
            }
        }

        let Some(pending) = pending else {
            if !report.is_empty() {
                let mut record = Record::new(Event::Redaction);
                record.source = Some("untracked_response".to_owned());
                record.redactions = report.into_counts();
                self.telemetry.emit(record);
            }
            return modified;
        };

        let error_code = message.pointer("/error/code").and_then(Value::as_i64);
        let tool_error = message.pointer("/result/isError").and_then(Value::as_bool) == Some(true);
        let status = if error_code.is_some() || tool_error {
            Status::Error
        } else if !report.is_empty() {
            Status::Redacted
        } else {
            Status::Allowed
        };
        let mut record = self.call_record(id.clone(), &pending, status);
        record.latency_us = Some(micros_since(pending.started));
        record.response_bytes = Some(raw_len as u64);
        record.error_code = error_code;
        record.redactions = report.into_counts();
        record.hidden_tools = hidden_tools;
        if pending.method == methods::INITIALIZE {
            record.server = server_info(message);
        }
        if let Some(limit) = oversized {
            let decision = if self.policy.enforcing() {
                Decision::Block
            } else {
                Decision::Flag
            };
            if record.decision != Some(Decision::Flag) || decision == Decision::Block {
                record.decision = Some(decision);
                record.reason = Some("response_too_large".to_owned());
                record.rule = Some("limits.max_response_bytes".to_owned());
                record.message = Some(format!(
                    "response of {raw_len} bytes exceeds the {limit}-byte limit"
                ));
            }
        }
        self.telemetry.emit(record);
        modified
    }

    fn redact_passthrough(
        &self,
        message: &mut Value,
        source: &str,
        method: Option<String>,
    ) -> bool {
        let Some(redactor) = &self.redactor else {
            return false;
        };
        let report = redactor.redact_message(message);
        if report.is_empty() {
            return false;
        }
        let mut record = Record::new(Event::Redaction);
        record.source = Some(source.to_owned());
        record.method = method;
        record.redactions = report.into_counts();
        self.telemetry.emit(record);
        true
    }

    /// Handles a server line that exceeded the size cap: fails the request
    /// it answers, if that request can be identified.
    fn on_oversized_server_line(&self, len: usize, head: &[u8], tail: &[u8]) -> Option<Value> {
        self.malformed(
            Direction::ServerToClient,
            len,
            "message exceeds the size cap",
        );
        warn!(
            bytes = len,
            limit = self.max_message_bytes,
            "dropped an oversized message from the server"
        );
        let id = jsonrpc::sniff_id(head, tail)?;
        let pending = lock(&self.pending).remove(&jsonrpc::id_key(&id))?;
        let message = format!(
            "mcp-pulse: the server's response is {len} bytes, which exceeds the {}-byte message cap.",
            self.max_message_bytes
        );
        let mut record = self.call_record(id.clone(), &pending, Status::Error);
        record.latency_us = Some(micros_since(pending.started));
        record.response_bytes = Some(len as u64);
        record.error_code = Some(codes::PAYLOAD_TOO_LARGE);
        record.decision = Some(Decision::Block);
        record.reason = Some("response_too_large".to_owned());
        record.rule = Some("--max-message-bytes".to_owned());
        record.message = Some(message.clone());
        self.telemetry.emit(record);
        Some(jsonrpc::error_response(
            &id,
            codes::PAYLOAD_TOO_LARGE,
            &message,
            Some(json!({ "source": "mcp-pulse", "reason": "response_too_large" })),
        ))
    }

    fn on_server_noise(&self, line: &[u8]) {
        let text = String::from_utf8_lossy(line);
        let mut report = Report::default();
        let shown: Cow<'_, str> = match &self.redactor {
            Some(redactor) => redactor.redact_text(&text, &mut report),
            None => Cow::Borrowed(&text),
        };
        let preview: String = shown.chars().take(300).collect();
        warn!("ignored non-JSON output on the server's stdout: {preview}");
        self.malformed(Direction::ServerToClient, line.len(), "not valid JSON");
        if !report.is_empty() {
            let mut record = Record::new(Event::Redaction);
            record.source = Some("stdout_noise".to_owned());
            record.redactions = report.into_counts();
            self.telemetry.emit(record);
        }
    }

    /// Records calls that never got an answer.
    fn finish(&self) {
        let leftovers: Vec<(String, Pending)> = lock(&self.pending).drain().collect();
        for (key, pending) in leftovers {
            let id = key_to_id(&key);
            let mut record = self.call_record(id, &pending, Status::Unanswered);
            record.latency_us = Some(micros_since(pending.started));
            self.telemetry.emit(record);
        }
    }
}

fn key_to_id(key: &str) -> Value {
    match key.split_once(':') {
        Some(("s", s)) => Value::from(s),
        Some((_, raw)) => serde_json::from_str(raw).unwrap_or(Value::Null),
        None => Value::Null,
    }
}

fn server_info(message: &Value) -> Option<String> {
    let info = message.pointer("/result/serverInfo")?;
    let name = info.get("name").and_then(Value::as_str)?;
    Some(match info.get("version").and_then(Value::as_str) {
        Some(version) => format!("{name} {version}"),
        None => name.to_owned(),
    })
}

fn micros_since(start: Instant) -> u64 {
    u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX)
}

fn is_blank(line: &[u8]) -> bool {
    line.iter().all(u8::is_ascii_whitespace)
}

fn to_line(value: &Value) -> Vec<u8> {
    // Serializing a `Value` cannot fail: keys are strings and numbers are
    // finite by construction.
    serde_json::to_vec(value).unwrap_or_default()
}

async fn send(out: &mpsc::Sender<Vec<u8>>, value: &Value) -> bool {
    out.send(to_line(value)).await.is_ok()
}

async fn client_to_server<R>(
    relay: Arc<Relay>,
    mut input: LineReader<R>,
    mut server_in: ChildStdin,
    out: mpsc::Sender<Vec<u8>>,
    mut shutdown: watch::Receiver<bool>,
) -> io::Result<()>
where
    R: AsyncBufRead + Unpin,
{
    loop {
        let frame = tokio::select! {
            biased;
            _ = shutdown.changed() => break,
            frame = input.next_frame() => frame?,
        };
        let Some(frame) = frame else {
            debug!("client closed stdin");
            break;
        };
        let mut line = match frame {
            Frame::Line(line) => line,
            Frame::Oversized { len, head, tail } => {
                relay.malformed(
                    Direction::ClientToServer,
                    len,
                    "message exceeds the size cap",
                );
                let id = jsonrpc::sniff_id(&head, &tail).unwrap_or(Value::Null);
                let reply = jsonrpc::error_response(
                    &id,
                    codes::PAYLOAD_TOO_LARGE,
                    &format!(
                        "mcp-pulse: message of {len} bytes exceeds the {}-byte message cap.",
                        relay.max_message_bytes
                    ),
                    Some(json!({ "source": "mcp-pulse", "reason": "message_too_large" })),
                );
                send(&out, &reply).await;
                continue;
            }
        };
        if is_blank(&line) {
            continue;
        }
        relay
            .telemetry
            .add_bytes(Direction::ClientToServer, line.len());

        let message = match jsonrpc::parse(&line) {
            Ok(message) => message,
            Err(err) => {
                relay.malformed(Direction::ClientToServer, line.len(), &err.to_string());
                let reply = jsonrpc::error_response(
                    &Value::Null,
                    codes::PARSE_ERROR,
                    "Parse error",
                    Some(json!({ "source": "mcp-pulse", "detail": err.to_string() })),
                );
                send(&out, &reply).await;
                continue;
            }
        };

        let forward = match &message {
            Value::Array(items) if items.is_empty() => {
                let reply = jsonrpc::error_response(
                    &Value::Null,
                    codes::INVALID_REQUEST,
                    "Invalid Request: empty batch",
                    None,
                );
                send(&out, &reply).await;
                None
            }
            Value::Array(items) => {
                let mut forwarded = Vec::with_capacity(items.len());
                let mut replies = Vec::new();
                for item in items {
                    let len = serde_json::to_vec(item).map_or(0, |v| v.len());
                    match relay.on_client_message(item, len) {
                        Route::Forward => forwarded.push(item.clone()),
                        Route::Reply(reply) => replies.push(reply),
                    }
                }
                if !replies.is_empty() {
                    send(&out, &Value::Array(replies)).await;
                }
                match forwarded.len() {
                    0 => None,
                    n if n == items.len() => Some(line),
                    _ => Some(to_line(&Value::Array(forwarded))),
                }
            }
            single => match relay.on_client_message(single, line.len()) {
                Route::Forward => Some(line),
                Route::Reply(reply) => {
                    send(&out, &reply).await;
                    None
                }
            },
        };

        if let Some(bytes) = forward {
            line = bytes;
            line.push(b'\n');
            let written = async {
                server_in.write_all(&line).await?;
                server_in.flush().await
            }
            .await;
            if let Err(err) = written {
                if err.kind() == io::ErrorKind::BrokenPipe {
                    debug!("the server closed its stdin");
                    break;
                }
                return Err(err);
            }
        }
    }
    // Dropping the handle closes the server's stdin: the MCP stdio signal
    // for "the session is over".
    drop(server_in);
    Ok(())
}

async fn server_to_client<R>(
    relay: Arc<Relay>,
    mut output: LineReader<R>,
    out: mpsc::Sender<Vec<u8>>,
) -> io::Result<()>
where
    R: AsyncBufRead + Unpin,
{
    while let Some(frame) = output.next_frame().await? {
        let line = match frame {
            Frame::Line(line) => line,
            Frame::Oversized { len, head, tail } => {
                if let Some(reply) = relay.on_oversized_server_line(len, &head, &tail) {
                    if !send(&out, &reply).await {
                        break;
                    }
                }
                continue;
            }
        };
        if is_blank(&line) {
            continue;
        }
        relay
            .telemetry
            .add_bytes(Direction::ServerToClient, line.len());
        let Ok(mut message) = jsonrpc::parse(&line) else {
            relay.on_server_noise(&line);
            continue;
        };
        let bytes = if relay.on_server_message(&mut message, line.len()) {
            to_line(&message)
        } else {
            line
        };
        if out.send(bytes).await.is_err() {
            break;
        }
    }
    debug!("server closed stdout");
    Ok(())
}

async fn relay_stderr<R>(relay: Arc<Relay>, mut input: LineReader<R>) -> io::Result<()>
where
    R: AsyncBufRead + Unpin,
{
    let mut stderr = tokio::io::stderr();
    let mut lines = relay.redactor.as_ref().map(LineRedactor::new);
    while let Some(frame) = input.next_frame().await? {
        let bytes = match frame {
            Frame::Line(line) => line,
            Frame::Oversized { len, mut head, .. } => {
                let dropped = len - head.len();
                head.extend_from_slice(
                    format!(" … [{dropped} more bytes dropped by mcp-pulse]").as_bytes(),
                );
                head
            }
        };
        let text = String::from_utf8_lossy(&bytes);
        let mut report = Report::default();
        let shown = match &mut lines {
            Some(lines) => lines.redact_line(&text, &mut report),
            None => Some(Cow::Borrowed(text.as_ref())),
        };
        if !report.is_empty() {
            let mut record = Record::new(Event::Redaction);
            record.source = Some("stderr".to_owned());
            record.redactions = report.into_counts();
            relay.telemetry.emit(record);
        }
        if let Some(shown) = shown {
            stderr.write_all(shown.as_bytes()).await?;
            stderr.write_all(b"\n").await?;
            stderr.flush().await?;
        }
    }
    Ok(())
}

async fn write_metrics_periodically(telemetry: Arc<Telemetry>, path: PathBuf, every: Duration) {
    let mut ticker = tokio::time::interval(every.max(Duration::from_secs(1)));
    ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);
    loop {
        ticker.tick().await;
        if let Err(err) = telemetry.write_metrics_file(&path) {
            warn!("failed to write metrics to {}: {err}", path.display());
        }
    }
}

/// Resolves when the process is asked to terminate.
async fn termination_signal() -> &'static str {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let registered = (
            signal(SignalKind::terminate()),
            signal(SignalKind::interrupt()),
            signal(SignalKind::hangup()),
        );
        match registered {
            (Ok(mut term), Ok(mut int), Ok(mut hup)) => tokio::select! {
                _ = term.recv() => "SIGTERM",
                _ = int.recv() => "SIGINT",
                _ = hup.recv() => "SIGHUP",
            },
            _ => {
                warn!("could not install signal handlers");
                std::future::pending().await
            }
        }
    }
    #[cfg(not(unix))]
    {
        match tokio::signal::ctrl_c().await {
            Ok(()) => "Ctrl-C",
            Err(_) => std::future::pending().await,
        }
    }
}

/// Waits for the server to exit after its stdin was closed, killing it if
/// it takes longer than `timeout`.
async fn stop_server(child: &mut Child, timeout: Duration) -> io::Result<ExitStatus> {
    match tokio::time::timeout(timeout, child.wait()).await {
        Ok(status) => status,
        Err(_) => {
            warn!(
                "the server did not exit within {timeout:?} after its stdin was closed; killing it"
            );
            if let Err(err) = child.start_kill() {
                debug!("kill failed: {err}");
            }
            child.wait().await
        }
    }
}

async fn finish_task(name: &str, mut task: JoinHandle<io::Result<()>>, timeout: Duration) {
    match tokio::time::timeout(timeout, &mut task).await {
        Ok(Ok(Ok(()))) => {}
        Ok(Ok(Err(err))) => debug!("{name} stopped with an error: {err}"),
        Ok(Err(err)) => warn!("{name} task failed: {err}"),
        Err(_) => {
            debug!("{name} did not finish within {timeout:?}; aborting it");
            task.abort();
        }
    }
}

/// Exit code to report for the server's exit status (128 + signal number
/// when it was killed by a signal, as shells do).
pub fn exit_code(status: ExitStatus) -> i32 {
    if let Some(code) = status.code() {
        return code;
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(signal) = status.signal() {
            return 128 + signal;
        }
    }
    1
}

fn program_name(program: &OsString) -> String {
    Path::new(program)
        .file_name()
        .unwrap_or(program.as_os_str())
        .to_string_lossy()
        .into_owned()
}

/// Runs one proxy session: spawns the server, relays until either side is
/// done, shuts the server down and returns its exit code.
pub async fn run(
    options: ProxyOptions,
    policy: Policy,
    redactor: Option<Redactor>,
    telemetry: Arc<Telemetry>,
) -> Result<i32, ProxyError> {
    let started = Instant::now();
    let pump_stderr = options.redact_stderr && redactor.is_some();
    let mut command = Command::new(&options.program);
    command
        .args(&options.args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(if pump_stderr {
            Stdio::piped()
        } else {
            Stdio::inherit()
        })
        .kill_on_drop(true);
    let mut child = command.spawn().map_err(|source| ProxyError::Spawn {
        program: options.program.to_string_lossy().into_owned(),
        source,
    })?;
    let missing = || io::Error::other("child stdio was not captured");
    let server_in = child.stdin.take().ok_or_else(missing)?;
    let server_out = child.stdout.take().ok_or_else(missing)?;
    let server_err = child.stderr.take();

    let mut start = Record::new(Event::SessionStart);
    start.server = Some(program_name(&options.program));
    start.pid = child.id();
    start.mode = Some(policy.mode().as_str().to_owned());
    telemetry.emit(start);
    info!(
        pid = child.id(),
        mode = policy.mode().as_str(),
        "started {}",
        program_name(&options.program)
    );

    let relay = Arc::new(Relay {
        policy,
        redactor,
        include_arguments: options.include_arguments,
        max_message_bytes: options.max_message_bytes,
        telemetry: Arc::clone(&telemetry),
        pending: Mutex::new(HashMap::new()),
    });

    let (out_tx, out_rx) = mpsc::channel::<Vec<u8>>(1024);
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let writer = spawn_writer("mcp-pulse-stdout", io::stdout(), out_rx)?;
    let mut client_reader = tokio::spawn(client_to_server(
        Arc::clone(&relay),
        LineReader::new(
            ThreadedReader::spawn("mcp-pulse-stdin", io::stdin())?,
            options.max_message_bytes,
        ),
        server_in,
        out_tx.clone(),
        shutdown_rx,
    ));
    let server_reader = tokio::spawn(server_to_client(
        Arc::clone(&relay),
        LineReader::new(
            BufReader::with_capacity(IO_BUFFER, server_out),
            options.max_message_bytes,
        ),
        out_tx,
    ));
    let stderr_relay = server_err.map(|stderr| {
        tokio::spawn(relay_stderr(
            Arc::clone(&relay),
            LineReader::new(BufReader::new(stderr), MAX_STDERR_LINE),
        ))
    });
    let metrics_task = options.metrics_file.clone().map(|path| {
        tokio::spawn(write_metrics_periodically(
            Arc::clone(&telemetry),
            path,
            options.metrics_interval,
        ))
    });

    let mut client_done = false;
    let status = tokio::select! {
        status = child.wait() => status?,
        joined = &mut client_reader => {
            client_done = true;
            match joined {
                Ok(Ok(())) => {}
                Ok(Err(err)) => warn!("client relay stopped: {err}"),
                Err(err) => warn!("client relay task failed: {err}"),
            }
            stop_server(&mut child, options.shutdown_timeout).await?
        }
        signal = termination_signal() => {
            info!("received {signal}; closing the server's stdin");
            let _ = shutdown_tx.send(true);
            stop_server(&mut child, options.shutdown_timeout).await?
        }
    };
    let code = exit_code(status);
    debug!("server exited with {status}");

    // Stop reading from the client, then let in-flight output drain.
    let _ = shutdown_tx.send(true);
    finish_task("server reader", server_reader, DRAIN_TIMEOUT).await;
    if let Some(task) = stderr_relay {
        finish_task("stderr relay", task, DRAIN_TIMEOUT).await;
    }
    if !client_done {
        finish_task("client reader", client_reader, DRAIN_TIMEOUT).await;
    }
    match tokio::time::timeout(DRAIN_TIMEOUT, writer).await {
        Ok(Ok(Ok(()))) => {}
        Ok(Ok(Err(err))) => debug!("client writer stopped with an error: {err}"),
        Ok(Err(_)) => debug!("client writer thread exited without reporting"),
        Err(_) => debug!("client writer did not finish within {DRAIN_TIMEOUT:?}"),
    }

    relay.finish();
    let mut end = Record::new(Event::SessionEnd);
    end.exit_code = Some(code);
    end.duration_ms = Some(u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX));
    telemetry.emit(end);

    if let Some(task) = metrics_task {
        task.abort();
    }
    if let Some(path) = &options.metrics_file {
        if let Err(err) = telemetry.write_metrics_file(path) {
            warn!("failed to write metrics to {}: {err}", path.display());
        }
    }
    if let Err(err) = telemetry.close() {
        warn!("failed to finish the audit log: {err}");
    }
    Ok(code)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::PolicyFile;

    fn relay(policy_source: &str) -> Relay {
        Relay {
            policy: Policy::from_config(&PolicyFile::from_toml(policy_source).unwrap()).unwrap(),
            redactor: Some(Redactor::default()),
            include_arguments: true,
            max_message_bytes: 1024,
            telemetry: Arc::new(Telemetry::new(None)),
            pending: Mutex::new(HashMap::new()),
        }
    }

    fn request(id: u64, tool: &str, arguments: Value) -> Value {
        json!({"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": {"name": tool, "arguments": arguments}})
    }

    #[test]
    fn blocked_requests_get_a_reply_and_are_not_tracked() {
        let relay = relay("[tools]\ndeny = [\"rm\"]\n");
        match relay.on_client_message(&request(1, "rm", json!({})), 80) {
            Route::Reply(reply) => {
                assert_eq!(reply["error"]["code"], json!(codes::POLICY_VIOLATION))
            }
            Route::Forward => panic!("expected a reply"),
        }
        assert!(lock(&relay.pending).is_empty());
        let metrics = relay.telemetry.snapshot().render_prometheus();
        assert!(
            metrics.contains(r#"mcp_pulse_policy_blocks_total{reason="tool_denied"} 1"#),
            "{metrics}"
        );
    }

    #[test]
    fn audit_mode_forwards_and_flags() {
        let relay = relay("mode = \"audit\"\n[tools]\ndeny = [\"rm\"]\n");
        assert!(matches!(
            relay.on_client_message(&request(1, "rm", json!({})), 80),
            Route::Forward
        ));
        let mut response = json!({"jsonrpc": "2.0", "id": 1, "result": {"content": []}});
        assert!(!relay.on_server_message(&mut response, 50));
        let metrics = relay.telemetry.snapshot().render_prometheus();
        assert!(
            metrics.contains(r#"mcp_pulse_policy_flags_total{reason="tool_denied"} 1"#),
            "{metrics}"
        );
        assert!(metrics.contains(r#"status="allowed""#), "{metrics}");
    }

    #[test]
    fn responses_are_redacted_and_matched_to_requests() {
        let relay = relay("");
        assert!(matches!(
            relay.on_client_message(&request(7, "env", json!({})), 80),
            Route::Forward
        ));
        let secret = ["AKIA", "IOSFODNN7EXAMPLE"].concat();
        let mut response = json!({"jsonrpc": "2.0", "id": 7, "result": {"content": [{"type": "text", "text": format!("key={secret}")}]}});
        assert!(relay.on_server_message(&mut response, 120));
        assert_eq!(
            response["result"]["content"][0]["text"],
            json!("key=[REDACTED:aws_access_key_id]")
        );
        assert!(lock(&relay.pending).is_empty());
        let metrics = relay.telemetry.snapshot().render_prometheus();
        assert!(
            metrics.contains(r#"mcp_pulse_tool_calls_total{tool="env",status="redacted"} 1"#),
            "{metrics}"
        );
    }

    #[test]
    fn tools_list_responses_are_filtered() {
        let relay = relay("[tools]\ndeny = [\"*delete*\"]\n");
        let list = json!({"jsonrpc": "2.0", "id": "l", "method": "tools/list"});
        assert!(matches!(relay.on_client_message(&list, 40), Route::Forward));
        let mut response = json!({"jsonrpc": "2.0", "id": "l", "result": {"tools": [{"name": "read"}, {"name": "delete_file"}]}});
        assert!(relay.on_server_message(&mut response, 100));
        assert_eq!(response["result"]["tools"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn oversized_responses_are_replaced_in_enforce_mode() {
        let relay = relay("[limits]\nmax_response_bytes = 10\n");
        relay.on_client_message(&request(3, "big", json!({})), 60);
        let mut response = json!({"jsonrpc": "2.0", "id": 3, "result": {"content": []}});
        assert!(relay.on_server_message(&mut response, 5000));
        assert_eq!(response["error"]["code"], json!(codes::PAYLOAD_TOO_LARGE));
        assert_eq!(response["id"], json!(3));
    }

    #[test]
    fn cancellation_and_unanswered_requests_are_recorded() {
        let relay = relay("");
        relay.on_client_message(&request(1, "slow", json!({})), 60);
        relay.on_client_message(&request(2, "slow", json!({})), 60);
        let cancel = json!({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 1}});
        assert!(matches!(
            relay.on_client_message(&cancel, 60),
            Route::Forward
        ));
        relay.finish();
        let metrics = relay.telemetry.snapshot().render_prometheus();
        assert!(metrics.contains(r#"status="cancelled"} 1"#), "{metrics}");
        assert!(metrics.contains(r#"status="unanswered"} 1"#), "{metrics}");
    }

    #[test]
    fn oversized_server_lines_fail_the_pending_request() {
        let relay = relay("");
        relay.on_client_message(&request(5, "huge", json!({})), 60);
        let reply = relay
            .on_oversized_server_line(
                10_000,
                br#"{"jsonrpc":"2.0","id":5,"result":{"content":[{"text":"xxxx"#,
                b"",
            )
            .unwrap();
        assert_eq!(reply["id"], json!(5));
        assert_eq!(reply["error"]["code"], json!(codes::PAYLOAD_TOO_LARGE));
        assert!(relay
            .on_oversized_server_line(10_000, b"garbage", b"")
            .is_none());
    }

    #[test]
    fn logged_arguments_are_redacted_and_capped() {
        let relay = relay("");
        let token = ["gh", "p_", &"q".repeat(36)].concat();
        let logged = relay.loggable_arguments(&json!({"auth": token}));
        assert_eq!(logged["auth"], json!("[REDACTED:github_token]"));
        let big = relay.loggable_arguments(&json!({"data": "x".repeat(20_000)}));
        assert_eq!(big["truncated"], json!(true));
    }

    #[test]
    fn id_keys_round_trip() {
        for id in [json!(1), json!("abc:def"), json!(-5)] {
            assert_eq!(key_to_id(&jsonrpc::id_key(&id)), id);
        }
    }
}
