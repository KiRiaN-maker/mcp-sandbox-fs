//! Helpers for driving a real `mcp-pulse wrap` process in tests.

pub mod mock_server;

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, ExitStatus, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use tempfile::TempDir;

/// Path of the binary under test.
pub const BIN: &str = env!("CARGO_BIN_EXE_mcp-pulse");

const TIMEOUT: Duration = Duration::from_secs(20);

pub type TestResult = Result<(), libtest_mimic::Failed>;

/// Fails the current test with a message.
macro_rules! ensure {
    ($cond:expr, $($fmt:tt)+) => {
        if !$cond {
            return Err(format!($($fmt)+).into());
        }
    };
}

/// A running `mcp-pulse wrap` session around the mock server.
pub struct Session {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: Receiver<String>,
    stderr: Option<JoinHandle<String>>,
    next_id: u64,
    dir: Option<TempDir>,
}

/// What a finished session left behind.
pub struct Finished {
    pub status: ExitStatus,
    pub stderr: String,
    pub audit: Vec<Value>,
    pub dir: TempDir,
}

impl Finished {
    /// Audit records of `event` type.
    pub fn events(&self, event: &str) -> Vec<&Value> {
        self.audit.iter().filter(|r| r["event"] == event).collect()
    }

    /// The `call` record for request `id`.
    pub fn call(&self, id: u64) -> Option<&Value> {
        self.audit
            .iter()
            .find(|r| r["event"] == "call" && r["id"] == json!(id))
    }

    pub fn audit_path(&self) -> PathBuf {
        self.dir.path().join("audit.jsonl")
    }
}

impl Session {
    /// Starts a session with the given policy.
    pub fn start(policy: &str) -> Self {
        Self::start_with(policy, &[])
    }

    /// Starts a session with the given policy and extra `wrap` arguments.
    pub fn start_with(policy: &str, extra: &[&str]) -> Self {
        Self::spawn(policy, extra, None)
    }

    /// Starts a session wrapping an arbitrary command instead of the mock.
    pub fn spawn(policy: &str, extra: &[&str], server: Option<&[&str]>) -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let policy_path = dir.path().join("policy.toml");
        fs::write(&policy_path, policy).expect("write policy");
        let mut command = Command::new(BIN);
        command
            .arg("wrap")
            .arg("--config")
            .arg(&policy_path)
            .arg("--audit-log")
            .arg(dir.path().join("audit.jsonl"))
            .args(extra)
            .arg("--");
        match server {
            Some(argv) => {
                command.args(argv);
            }
            None => {
                command
                    .arg(std::env::current_exe().expect("current exe"))
                    .env(mock_server::ENV, "1");
            }
        }
        let mut child = command
            .env("MCP_PULSE_LOG", "warn")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn mcp-pulse");

        let stdout = child.stdout.take().expect("stdout");
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                let Ok(line) = line else { break };
                if tx.send(line).is_err() {
                    break;
                }
            }
        });
        let mut stderr = child.stderr.take().expect("stderr");
        let stderr = thread::spawn(move || {
            let mut text = String::new();
            let _ = stderr.read_to_string(&mut text);
            text
        });
        Self {
            stdin: child.stdin.take(),
            child,
            stdout: rx,
            stderr: Some(stderr),
            next_id: 1,
            dir: Some(dir),
        }
    }

    /// Writes one raw line to the proxy.
    pub fn send_raw(&mut self, line: &str) {
        let stdin = self.stdin.as_mut().expect("stdin open");
        stdin.write_all(line.as_bytes()).expect("write");
        stdin.write_all(b"\n").expect("write");
        stdin.flush().expect("flush");
    }

    /// Writes one JSON message.
    pub fn send(&mut self, message: &Value) {
        self.send_raw(&message.to_string());
    }

    /// Next line from the proxy's stdout, parsed.
    pub fn recv(&self) -> Result<Value, String> {
        let line = self.recv_line()?;
        serde_json::from_str(&line).map_err(|e| format!("proxy wrote invalid JSON {line:?}: {e}"))
    }

    /// Next raw line from the proxy's stdout.
    pub fn recv_line(&self) -> Result<String, String> {
        match self.stdout.recv_timeout(TIMEOUT) {
            Ok(line) => Ok(line),
            Err(RecvTimeoutError::Timeout) => Err("timed out waiting for the proxy".into()),
            Err(RecvTimeoutError::Disconnected) => Err("the proxy closed stdout".into()),
        }
    }

    /// Sends a request and waits for its response.
    pub fn request(&mut self, method: &str, params: Value) -> Result<(u64, Value), String> {
        let id = self.next_id;
        self.next_id += 1;
        self.send(&json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}));
        let deadline = Instant::now() + TIMEOUT;
        while Instant::now() < deadline {
            let message = self.recv()?;
            if message["id"] == json!(id) {
                return Ok((id, message));
            }
        }
        Err(format!("no response to request {id}"))
    }

    /// Calls a tool and returns `(id, response)`.
    pub fn call(&mut self, tool: &str, arguments: Value) -> Result<(u64, Value), String> {
        self.request("tools/call", json!({"name": tool, "arguments": arguments}))
    }

    /// Performs the MCP handshake.
    pub fn initialize(&mut self) -> Result<Value, String> {
        let (_, response) = self.request(
            "initialize",
            json!({"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "e2e", "version": "0"}}),
        )?;
        self.send(&json!({"jsonrpc": "2.0", "method": "notifications/initialized"}));
        Ok(response)
    }

    /// Tools the mock server actually received.
    pub fn received_tools(&mut self) -> Result<Vec<String>, String> {
        let (_, response) = self.request("mock/received", json!({}))?;
        Ok(response["result"]["tools"]
            .as_array()
            .ok_or("bad mock/received response")?
            .iter()
            .filter_map(|v| v.as_str().map(str::to_owned))
            .collect())
    }

    /// Process id of the proxy.
    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    /// Closes stdin and waits for the proxy to exit.
    pub fn finish(mut self) -> Result<Finished, String> {
        drop(self.stdin.take());
        let status = wait_with_timeout(&mut self.child, TIMEOUT)?;
        Ok(self.conclude(status))
    }

    /// Waits for the proxy to exit on its own (without closing stdin).
    pub fn wait_exit(mut self) -> Result<Finished, String> {
        let status = wait_with_timeout(&mut self.child, TIMEOUT)?;
        drop(self.stdin.take());
        Ok(self.conclude(status))
    }

    fn conclude(&mut self, status: ExitStatus) -> Finished {
        let stderr = self
            .stderr
            .take()
            .and_then(|h| h.join().ok())
            .unwrap_or_default();
        let dir = self.dir.take().expect("session already concluded");
        let audit = read_audit(&dir.path().join("audit.jsonl"));
        Finished {
            status,
            stderr,
            audit,
            dir,
        }
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn wait_with_timeout(child: &mut Child, timeout: Duration) -> Result<ExitStatus, String> {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(status) = child.try_wait().map_err(|e| e.to_string())? {
            return Ok(status);
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            return Err("the proxy did not exit in time".into());
        }
        thread::sleep(Duration::from_millis(10));
    }
}

/// Parses a JSONL audit log.
pub fn read_audit(path: &Path) -> Vec<Value> {
    fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect()
}

/// Runs the binary with arguments and optional stdin, returning
/// `(exit code, stdout, stderr)`.
pub fn run_cli(args: &[&str], stdin: Option<&str>) -> (i32, String, String) {
    let mut child = Command::new(BIN)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn mcp-pulse");
    let mut input = child.stdin.take().expect("stdin");
    let data = stdin.unwrap_or_default().to_owned();
    let writer = thread::spawn(move || {
        let _ = input.write_all(data.as_bytes());
    });
    let output = child.wait_with_output().expect("wait");
    let _ = writer.join();
    (
        output.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}
