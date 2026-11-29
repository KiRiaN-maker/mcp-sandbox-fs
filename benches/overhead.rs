//! Measures the latency mcp-pulse adds to MCP round trips.
//!
//! ```text
//! cargo bench --bench overhead
//! ```
//!
//! Each scenario sends sequential `tools/call` requests to the mock stdio
//! server, once directly and once through `mcp-pulse wrap` with a full
//! configuration (deny list, five argument rules, secret redaction, JSONL
//! audit log), and reports latency percentiles. Under `cargo test` (no
//! `--bench` flag) it runs a short smoke version.

#[path = "../tests/support/mock_server.rs"]
mod mock_server;

use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

const POLICY: &str = r#"
[tools]
deny = ["*delete*", "*remove*", "*destroy*", "*drop_*", "*truncate*"]

[[rules]]
name = "dotenv-files"
pattern = '''(?i)(^|[\s/\\'"=:])\.env(rc)?($|[\s.\\/'";:|&)])'''

[[rules]]
name = "ssh-keys"
pattern = '''(?i)(^|[\s/\\'"=:~])\.ssh([\\/]|$)|(^|[\s/\\'"=:])id_(rsa|dsa|ecdsa|ed25519)($|[\s'"])'''

[[rules]]
name = "cloud-credentials"
pattern = '''(?i)(^|[\s/\\'"=:~])\.(aws[\\/]credentials|kube[\\/]config|docker[\\/]config\.json|netrc|pgpass|git-credentials|npmrc|pypirc)($|[\s'"\\/])'''

[[rules]]
name = "system-credentials"
pattern = '''(^|[\s'"=:(])/etc/(shadow|gshadow|sudoers)\b'''

[[rules]]
name = "destructive-shell"
pattern = '''(?i)\brm\s+(-[a-z]*r[a-z]*f|-[a-z]*f[a-z]*r)\b|\bmkfs(\.\w+)?\b'''
tools = ["*shell*", "*exec*"]
"#;

struct Server {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    next_id: u64,
}

impl Server {
    fn spawn(mut command: Command) -> Self {
        let mut child = command
            .env(mock_server::ENV, "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn server");
        let stdin = child.stdin.take().expect("stdin");
        let stdout = BufReader::new(child.stdout.take().expect("stdout"));
        let mut server = Self {
            child,
            stdin,
            stdout,
            next_id: 1,
        };
        server.round_trip("initialize", json!({"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "bench", "version": "0"}}));
        server.round_trip("tools/list", json!({}));
        server
    }

    fn round_trip(&mut self, method: &str, params: Value) -> Duration {
        let id = self.next_id;
        self.next_id += 1;
        let mut line =
            json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}).to_string();
        line.push('\n');
        let mut response = String::new();
        let start = Instant::now();
        self.stdin.write_all(line.as_bytes()).expect("write");
        self.stdin.flush().expect("flush");
        loop {
            response.clear();
            self.stdout.read_line(&mut response).expect("read");
            assert!(!response.is_empty(), "server closed stdout");
            if response.contains(&format!("\"id\":{id},"))
                || response.contains(&format!("\"id\":{id}}}"))
            {
                break;
            }
        }
        start.elapsed()
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn percentile(sorted: &[Duration], p: usize) -> Duration {
    let rank = (p * sorted.len()).div_ceil(100).max(1);
    sorted[rank.min(sorted.len()) - 1]
}

fn measure(
    mut server: Server,
    tool: &str,
    arguments: &Value,
    warmup: usize,
    iterations: usize,
) -> Vec<Duration> {
    let params = json!({"name": tool, "arguments": arguments});
    for _ in 0..warmup {
        server.round_trip("tools/call", params.clone());
    }
    let mut samples: Vec<Duration> = (0..iterations)
        .map(|_| server.round_trip("tools/call", params.clone()))
        .collect();
    samples.sort_unstable();
    samples
}

fn micros(d: Duration) -> f64 {
    d.as_secs_f64() * 1e6
}

fn main() {
    if std::env::var_os(mock_server::ENV).is_some() {
        mock_server::run();
        return;
    }
    let bench_mode = std::env::args().any(|a| a == "--bench");
    let (warmup, iterations) = if bench_mode { (500, 5_000) } else { (5, 50) };

    let dir = tempfile::tempdir().expect("tempdir");
    let policy = dir.path().join("policy.toml");
    std::fs::write(&policy, POLICY).expect("write policy");
    let audit = dir.path().join("audit.jsonl");
    let me = std::env::current_exe().expect("current exe");

    let direct = || Command::new(&me);
    let proxied = || {
        let mut command = Command::new(env!("CARGO_BIN_EXE_mcp-pulse"));
        command
            .arg("wrap")
            .arg("--config")
            .arg(&policy)
            .arg("--audit-log")
            .arg(&audit)
            .arg("--")
            .arg(&me);
        command
    };

    let scenarios: [(&str, &str, Value); 3] = [
        ("small result (echo)", "echo", json!({"text": "hello"})),
        (
            "result with 2 secrets",
            "read_file",
            json!({"path": "/srv/config.env"}),
        ),
        ("64 KiB result", "big", json!({"size": 65_536})),
    ];

    println!("mcp-pulse overhead: {iterations} sequential tools/call round trips per run ({warmup} warm-up)\n");
    println!("| scenario | direct p50 | proxied p50 | added p50 | direct p99 | proxied p99 | added p99 |");
    println!("|---|---:|---:|---:|---:|---:|---:|");
    for (name, tool, arguments) in &scenarios {
        let base = measure(Server::spawn(direct()), tool, arguments, warmup, iterations);
        let via = measure(
            Server::spawn(proxied()),
            tool,
            arguments,
            warmup,
            iterations,
        );
        let (b50, v50) = (percentile(&base, 50), percentile(&via, 50));
        let (b99, v99) = (percentile(&base, 99), percentile(&via, 99));
        println!(
            "| {name} | {:.0} µs | {:.0} µs | {:+.0} µs | {:.0} µs | {:.0} µs | {:+.0} µs |",
            micros(b50),
            micros(v50),
            micros(v50) - micros(b50),
            micros(b99),
            micros(v99),
            micros(v99) - micros(b99),
        );
    }
}
