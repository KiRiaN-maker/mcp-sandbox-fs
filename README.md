# mcp-pulse

[![CI](https://github.com/KiRiaN-maker/mcp-sandbox-fs/actions/workflows/ci.yml/badge.svg)](https://github.com/KiRiaN-maker/mcp-sandbox-fs/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/KiRiaN-maker/mcp-sandbox-fs/badge)](https://securityscorecards.dev/viewer/?uri=github.com/KiRiaN-maker/mcp-sandbox-fs)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license)
[![Rust 1.85+](https://img.shields.io/badge/rust-1.85%2B-orange.svg)](https://www.rust-lang.org)
[![Release](https://img.shields.io/github/v/release/KiRiaN-maker/mcp-sandbox-fs?sort=semver)](https://github.com/KiRiaN-maker/mcp-sandbox-fs/releases)

**A security and observability proxy for [Model Context Protocol](https://modelcontextprotocol.io) servers.**
Put `mcp-pulse` in front of any stdio MCP server, without changing the server or the client, to enforce a
tool policy, mask secrets before they reach the model, and measure every call.

```console
$ mcp-pulse wrap --config mcp-pulse.toml -- npx -y @modelcontextprotocol/server-filesystem ~/project
```

```text
client ─▶ tools/call read_text_file {"path": "~/project/config/../config/.env"}
       ◀─ error -32050  Blocked by mcp-pulse: the arguments of `read_text_file` match rule `dotenv-files`
client ─▶ tools/call read_text_file {"path": "~/project/docs/deploy.md"}
       ◀─ "CI pushes with token [REDACTED:github_token] and connects to
           postgres://deploy:[REDACTED:url_credentials]@db.internal:5432/app"
```

## Why this exists

MCP made it trivial to give a model dozens of tools: filesystems, shells, databases, cloud consoles, issue
trackers. The protocol deliberately leaves trust and safety to the host, and in practice that leaves three gaps:

1. **Secrets leak into model context.** A server that reads a `.env` file, prints a config or returns a
   database URL hands credentials straight to the model, and from there to transcripts, logs and any
   prompt-injected exfiltration path. Servers' stderr, which clients write to log files, leaks them too.
2. **There is no declarative, per-server policy.** Clients ask "allow this tool?", but there is no
   reviewable file that says *this server may read but not write, never touch `~/.ssh`, and make at most
   60 calls a minute*, and nothing that enforces it for every client the same way.
3. **There is no observability.** Which tools are called, how often, how slowly, how large the results
   are, how many calls failed: none of this is visible without patching each server.

`mcp-pulse` closes these gaps at the one place every message passes through: the stdio pipe between client
and server. It is a single static binary with no runtime dependencies, adds well under a millisecond per
call (see [Performance](#performance)), and works with every MCP client that launches servers as processes:
Claude Desktop, Claude Code, IDEs and custom agents.

## Features

- **Transparent JSON-RPC 2.0 stdio proxy.** Spawns the server as a child process and relays
  newline-delimited messages both ways, including batches, notifications and server-to-client requests
  (sampling, elicitation). Unmodified messages are forwarded byte for byte. The child's exit code is
  propagated and `SIGTERM`/`SIGINT` become the standard MCP shutdown sequence.
- **Policy guard** (`policy.toml`):
  - `enforce` or `audit` mode (record what *would* be blocked before switching it on);
  - tool allow/deny lists with `*`/`?` globs, deny always winning;
  - **read-only mode driven by MCP tool annotations**: only tools the server marks `readOnlyHint: true`
    (plus any you list) may run;
  - blocked tools are **removed from `tools/list`**, so the model never sees them;
  - **argument rules**: regexes matched against every string in the arguments and every `resources/read`
    URI, also after percent-decoding and `.`/`..` path normalization, so `/etc/./shadow`,
    `C:\keys\..\keys\id_rsa` or `file:///etc/%73hadow` do not slip past a rule;
  - payload and response size caps, and rolling-minute rate limits, globally and per tool pattern;
  - blocked calls get a well-formed JSON-RPC error (or, optionally, a tool result the model can read)
    and the session carries on.
- **Secret redaction** in everything the server sends: results, errors, notifications and server-to-client
  requests, plus its stderr. Eighteen built-in detectors (cloud keys, API tokens, JWTs, PEM private keys,
  credentials in URLs, `KEY=value` assignments, ...), a structured detector for JSON fields named like
  secrets, and custom regexes. Markers name what was removed: `[REDACTED:aws_access_key_id]`.
- **Observability**: per-call latency (µs), request and response bytes, decision and outcome in a JSONL
  audit log; live Prometheus metrics; `mcp-pulse stats` for percentiles, top tools, blocks and redactions.
- **Hardened by default**: malformed client JSON is answered with a parse error and never forwarded (so a
  lenient server-side parser cannot read a request the policy never saw), oversized lines are dropped
  without buffering, non-JSON server output is kept off the protocol stream, the audit log is created
  `0600`, and the crate forbids `unsafe` code.
- **Tooling**: `mcp-pulse init` writes a starter policy from four profiles, `mcp-pulse check` validates a
  policy and reports conflicts, `mcp-pulse redact` scrubs log files.

## How it works

```mermaid
flowchart LR
    C["MCP client<br/>Claude Desktop · Claude Code · IDE · agent"]
    subgraph P["mcp-pulse (one process per server)"]
        direction TB
        F["Framing + strict JSON-RPC parsing<br/>size-capped, fail-closed"]
        G["Policy guard<br/>allow/deny · read-only · argument rules · limits"]
        R["Secret redaction<br/>18 detectors · JSON fields · custom"]
        M["Metrics + audit<br/>latency · bytes · outcome → JSONL / Prometheus"]
    end
    S["Any stdio MCP server<br/>(unmodified child process)"]
    C -- "stdin: requests" --> F --> G
    G -- "allowed" --> S
    G -. "blocked: JSON-RPC error" .-> C
    S -- "stdout: responses, notifications" --> R
    S -- "stderr" --> R
    R -- "masked" --> C
    G --> M
    R --> M
```

For every client request the proxy records the time it was forwarded; when the matching response arrives it
computes the round-trip latency, applies the `tools/list` filter and redaction, writes one audit record and
updates the metrics. Requests that are blocked never reach the server.

## Quick start

### Install

**Prebuilt binaries.** Every [release](https://github.com/KiRiaN-maker/mcp-sandbox-fs/releases) has static
binaries for Linux (x86_64, aarch64) and macOS (Intel, Apple Silicon), a `SHA256SUMS` file and signed
build-provenance attestations:

```bash
curl -LO https://github.com/KiRiaN-maker/mcp-sandbox-fs/releases/download/v1.0.4/mcp-pulse-v1.0.4-x86_64-unknown-linux-musl.tar.gz
```

```bash
gh attestation verify mcp-pulse-v1.0.4-x86_64-unknown-linux-musl.tar.gz --repo KiRiaN-maker/mcp-sandbox-fs
```

```bash
tar xzf mcp-pulse-v1.0.4-x86_64-unknown-linux-musl.tar.gz && sudo mv mcp-pulse /usr/local/bin/
```

**With Cargo** (Rust 1.85 or newer):

```bash
cargo install --locked --git https://github.com/KiRiaN-maker/mcp-sandbox-fs mcp-pulse
```

**From source:**

```bash
git clone https://github.com/KiRiaN-maker/mcp-sandbox-fs && cd mcp-sandbox-fs && cargo build --release
```

### First run

```bash
mcp-pulse init                      # writes mcp-pulse.toml (profile "balanced")
mcp-pulse check mcp-pulse.toml      # validates it and reports conflicts
mcp-pulse wrap --config mcp-pulse.toml --audit-log audit.jsonl -- \
  npx -y @modelcontextprotocol/server-filesystem ~/project
```

`init --profile` offers `balanced`, `strict-readonly`, `claude-code-dev` and `audit-only`; the same files
live in [`examples/`](examples). Without `--config`, every request is allowed and only redaction and metrics
are active.

### Claude Desktop

Edit `claude_desktop_config.json` (Settings → Developer → Edit Config) and put `mcp-pulse` in front of the
server command. Use absolute paths: desktop apps do not see your shell's `PATH`.

```json
{
  "mcpServers": {
    "filesystem": {
      "command": "/Users/you/.cargo/bin/mcp-pulse",
      "args": [
        "wrap",
        "--config", "/Users/you/.config/mcp-pulse/filesystem.toml",
        "--audit-log", "/Users/you/.local/state/mcp-pulse/filesystem.jsonl",
        "--",
        "npx", "-y", "@modelcontextprotocol/server-filesystem", "/Users/you/projects"
      ]
    }
  }
}
```

### Claude Code

```bash
claude mcp add filesystem -- mcp-pulse wrap --config mcp-pulse.toml --audit-log .mcp-pulse/audit.jsonl -- npx -y @modelcontextprotocol/server-filesystem .
```

or commit a project-scoped `.mcp.json` so the whole team gets the same guard rails
([example](examples/mcp.json)):

```json
{
  "mcpServers": {
    "filesystem": {
      "command": "mcp-pulse",
      "args": ["wrap", "--config", "mcp-pulse.toml", "--audit-log", ".mcp-pulse/audit.jsonl", "--",
               "npx", "-y", "@modelcontextprotocol/server-filesystem", "."]
    }
  }
}
```

Tool names in the policy are the names the *server* exposes (`read_text_file`), not the client-side
`mcp__filesystem__read_text_file` form.

## Policy reference

A policy is a TOML file. Every key is optional; unknown keys are rejected, so a typo fails loudly instead of
silently disabling a rule.

```toml
mode = "enforce"              # "enforce" blocks violations; "audit" only records them
block_response = "error"      # "error": JSON-RPC error; "tool_result": CallToolResult with isError = true

[tools]
allow = []                    # glob patterns; empty = every tool not denied
deny = ["*delete*", "*remove*", "*destroy*"]
read_only = false             # only allow tools known to be read-only
read_only_tools = []          # treated as read-only in addition to annotated tools
trust_annotations = true      # honor readOnlyHint from the server's tools/list
hide_denied = true            # drop blocked tools from tools/list

[limits]                      # 0 disables a limit
max_payload_bytes = 1_048_576 # largest tools/call or resources/read request
max_response_bytes = 0        # largest server response forwarded
calls_per_minute = 300        # rolling-minute budget for all tools/call

[limits.per_tool]             # budgets shared by all tools matching a pattern
"fetch*" = 30

[[rules]]                     # repeatable
name = "dotenv-files"
description = ".env files usually hold credentials"
pattern = '''(?i)(^|[\s/\\'"=:])\.env(rc)?($|[\s.\\/'";:|&)])'''
tools = []                    # globs; empty = all tools and resources/read URIs

[redaction]
enabled = true
stderr = true                 # also scrub the server's stderr
disable = []                  # built-in detectors to turn off

[[redaction.custom]]          # repeatable
name = "internal_token"
pattern = 'itk_[A-Za-z0-9]{32}'   # a capture group named `secret` limits the mask to that group

[audit]
path = "mcp-pulse-audit.jsonl"    # relative to the policy file; --audit-log overrides it
include_arguments = false         # log redacted tool arguments (capped at 8 KiB)
```

### Evaluation order

Each `tools/call` is checked in this order; the first violation wins.

| Step | Check | Reason in audit log / error data | Error code |
|---|---|---|---|
| 1 | request larger than `limits.max_payload_bytes` | `payload_too_large` | `-32052` |
| 2 | tool matches `tools.deny` | `tool_denied` | `-32050` |
| 3 | `tools.allow` is set and the tool matches none of it | `tool_not_allowed` | `-32050` |
| 4 | `read_only` is on and the tool is not annotated read-only nor in `read_only_tools` | `read_only` | `-32050` |
| 5 | a string in the arguments matches an argument rule | `argument_rule` | `-32050` |
| 6 | a call budget is exhausted | `rate_limited` | `-32051` |

`resources/read` is checked against steps 1 and 5 (its `uri`, with rules that have no `tools` filter).
Responses larger than `limits.max_response_bytes` are replaced by a `-32052` error. Blocked calls do not
consume rate-limit budget. In `audit` mode nothing is blocked; the audit record carries
`"decision": "flag"` with the reason instead.

Error responses carry machine-readable data:

```json
{"jsonrpc":"2.0","id":4,"error":{"code":-32050,
 "message":"Blocked by mcp-pulse: the arguments of `read_text_file` match rule `dotenv-files` (.env files usually hold credentials).",
 "data":{"source":"mcp-pulse","reason":"argument_rule","rule":"dotenv-files","tool":"read_text_file"}}}
```

Protocol-level problems are answered by the proxy itself: malformed JSON with `-32700`, an empty batch with
`-32600`, a `tools/call` without a tool name with `-32602`, and a line over `--max-message-bytes`
(default 64 MiB) with `-32052` for the request it belonged to.

### Validating policies

```console
$ mcp-pulse check examples/claude-code-dev.toml
examples/claude-code-dev.toml: OK (mode=enforce · tools: 0 allow / 4 deny pattern(s) · 5 argument rule(s) · limits: payload ≤ 4194304 B, response ≤ 8388608 B, 600 calls/min · redaction: 19 detector(s) incl. stderr)
```

`check` reports every error at once (bad globs and regexes, regexes that match the empty string, duplicate
names, unknown detectors) and warns about policies that are valid but probably wrong: allow entries
shadowed by deny patterns, rules or custom detectors that match ordinary text such as `src/main.rs`, budgets
that can never trigger, read-only setups that block everything. `--strict` turns warnings into failures.

## Secret redaction

`mcp-pulse detectors` lists the built-in detectors:

| Detector | Finds |
|---|---|
| `private_key` | PEM private keys (RSA, EC, DSA, OpenSSH, PKCS#8, PGP), including truncated ones |
| `aws_access_key_id` | AWS access key ids (`AKIA…`, `ASIA…`, …) |
| `aws_secret_access_key` | AWS secret access keys next to an `aws_secret_access_key` key |
| `anthropic_api_key` | Anthropic API, admin and OAuth keys (`sk-ant-…`) |
| `openai_api_key` | OpenAI API keys (`sk-proj-…`, `sk-svcacct-…`, legacy `sk-…`) |
| `github_token` | GitHub personal, OAuth, app and fine-grained tokens |
| `gitlab_token` | GitLab personal access tokens |
| `slack_token`, `slack_webhook` | Slack tokens and incoming webhook URLs |
| `stripe_key` | Stripe secret and restricted keys |
| `google_api_key` | Google API keys |
| `npm_token`, `huggingface_token` | npm and Hugging Face access tokens |
| `jwt` | JSON Web Tokens |
| `url_credentials` | passwords in URLs (`scheme://user:password@host`) |
| `bearer_token`, `basic_auth` | credentials in `Authorization` headers |
| `secret_assignment` | values assigned to password/secret/token/api-key-like names (`KEY=value`, `key: value`, `"key": "value"`) |
| `sensitive_field` | string values of JSON members named like secrets (`password`, `apiKey`, `client_secret`, …) |

Contextual detectors keep the context and mask only the value (`DB_PASSWORD=[REDACTED:secret_assignment]`).
Heuristics keep ordinary content intact: values that look like code (`os.environ["KEY"]`), environment
references (`${TOKEN}`), placeholders (`changeme`, `<your-key>`) or prose are left alone, and protocol fields
such as `progressToken` and pagination cursors are never touched. Binary payloads (`blob`, image and audio
`data`) are not scanned, so base64 content is never corrupted. The test suite checks every detector against
positive samples and a corpus of benign text, code and non-English prose.

The same engine scrubs existing logs:

```console
$ mcp-pulse redact --summary < server.log > server.redacted.log
2 secret(s) masked
  github_token: 1
  url_credentials: 1
```

## Observability

### Audit log

`--audit-log FILE` (or `[audit].path`) appends one JSON object per line. Records are written by a background
thread, so a slow disk never stalls the relay. Excerpt from a real session with the official filesystem
server:

```json
{"ts":"2026-11-29T23:42:47.508977Z","event":"call","id":2,"method":"tools/list","status":"allowed","decision":"allow","latency_us":7929,"request_bytes":65,"response_bytes":13157,"hidden_tools":["write_file","edit_file","create_directory","move_file"]}
{"ts":"2026-11-29T23:42:47.514418Z","event":"call","id":4,"method":"tools/call","tool":"read_text_file","status":"blocked","decision":"block","reason":"argument_rule","rule":"dotenv-files","message":"Blocked by mcp-pulse: the arguments of `read_text_file` match rule `dotenv-files` (.env files usually hold credentials).","request_bytes":230}
{"ts":"2026-11-29T23:42:47.516121Z","event":"call","id":6,"method":"tools/call","tool":"read_text_file","status":"redacted","decision":"allow","latency_us":1219,"request_bytes":233,"response_bytes":396,"redactions":{"github_token":2,"url_credentials":2}}
```

`status` is one of `allowed`, `redacted`, `error` (JSON-RPC error or tool result with `isError`), `blocked`,
`cancelled` or `unanswered`; `decision` is `allow`, `block` or `flag` (audit mode). Other event types are
`session_start`, `session_end`, `redaction` (secrets masked in notifications or stderr) and `malformed`.
Tool arguments are not logged unless `include_arguments = true`, and then only after redaction.

### `mcp-pulse stats`

Real output for a session of 646 tool calls against `@modelcontextprotocol/server-filesystem` 1.0.0 with a
read-only policy (latencies include the server's own processing time):

```text
mcp-pulse audit summary
  window    2026-11-29T23:42:47.297314Z → 2026-11-29T23:42:47.971928Z (0.7s)
  records   650 in 1 session(s)
  servers   secure-filesystem-server 1.0.0
  tools     646 calls: 621 allowed, 21 redacted, 0 errors, 4 blocked, 0 flagged
  latency   p50 465µs · p95 966µs · p99 1.72ms · max 5.49ms (answered calls)

Tools
  TOOL            CALLS  ERR  BLOCK  REDACT     P50     P95     P99     MAX  AVG OUT
  read_text_file    224    0      2      21   532µs   873µs  1.49ms  4.53ms    213 B
  get_file_info     200    0      0       0   427µs   696µs   890µs  1.17ms    671 B
  list_directory    200    0      0       0   418µs   695µs  1.04ms  1.22ms    215 B
  search_files       20    0      0       0  1.51ms  2.76ms  5.49ms  5.49ms    334 B
  move_file           1    0      1       0       -       -       -       -        -
  write_file          1    0      1       0       -       -       -       -        -

Other requests
  METHOD      CALLS  ERR     P50     P95     MAX
  initialize      1    0   203ms   203ms   203ms
  tools/list      1    0  7.93ms  7.93ms  7.93ms

Blocked by reason
  argument_rule  2
  read_only      2

Blocked by rule
  dotenv-files  2

Secrets redacted by detector
  github_token     42
  url_credentials  42

Secrets redacted by source
  response  84
```

`--format json` emits the same data for scripts and `--format prometheus` emits it as Prometheus metrics with
exact quantiles. Percentiles use the nearest-rank method over every recorded latency.

### Live Prometheus metrics

`--metrics-file mcp.prom` rewrites a Prometheus text-format file every `--metrics-interval` seconds (default
10) and on exit, atomically, ready for node_exporter's textfile collector. Excerpt from the same demo scenario:

```text
mcp_pulse_tool_calls_total{tool="read_text_file",status="allowed"} 201
mcp_pulse_tool_calls_total{tool="read_text_file",status="redacted"} 21
mcp_pulse_tool_calls_total{tool="read_text_file",status="blocked"} 2
mcp_pulse_tool_call_duration_seconds_bucket{tool="read_text_file",le="0.001"} 216
mcp_pulse_policy_blocks_total{reason="argument_rule"} 2
mcp_pulse_policy_blocks_total{reason="read_only"} 2
mcp_pulse_redactions_total{detector="github_token",source="response"} 42
mcp_pulse_bytes_total{direction="server_to_client"} 244896
```

Also exported: `mcp_pulse_requests_total{method,status}`, `mcp_pulse_policy_flags_total{reason}`,
`mcp_pulse_malformed_messages_total{direction}` and `mcp_pulse_start_time_seconds`.

## Performance

The proxy runs a single-threaded Tokio runtime plus one thread each for the client's stdin, stdout and the
audit log. Overhead was measured with [`benches/overhead.rs`](benches/overhead.rs) (`cargo bench --bench
overhead`): 5,000 sequential `tools/call` round trips against a stdio server, once directly and once through
`mcp-pulse` with a full configuration (deny list, five argument rules, all detectors, JSONL audit log).
Measured on a 4-vCPU Intel Xeon (2.1 GHz) Linux VM:

| Scenario | Direct p50 | Proxied p50 | Added p50 | Direct p99 | Proxied p99 | Added p99 |
|---|---:|---:|---:|---:|---:|---:|
| small result (`echo`) | 33 µs | 108 µs | **+74 µs** | 79 µs | 186 µs | +107 µs |
| result containing 2 secrets (redacted) | 31 µs | 116 µs | **+85 µs** | 74 µs | 196 µs | +122 µs |
| 64 KiB result | 105 µs | 424 µs | **+320 µs** | 212 µs | 907 µs | +695 µs |

Against the official Node.js filesystem server (2,000 calls each, same configuration, Python client):
`list_directory` went from 352 µs to 420 µs at p50 (+68 µs) and `read_text_file` of a file containing two
secrets from 312 µs to 440 µs (+127 µs). A model turn takes seconds; the proxy's cost is in the tens of
microseconds.

Redaction is designed to stay out of the way: strings are screened in one pass when short; long strings run
each detector with its own literal prefilter, and assignment-style detection is anchored on a SIMD search for
`=`/`:` instead of scanning with a prefix-less regex. 64 KiB of text is scanned in about 80 µs.

## Security model and limitations

`mcp-pulse` protects the user from what flows through the MCP pipe: a model (possibly prompt-injected) asking
for dangerous tool calls, and servers returning secrets into the model's context. Be clear about what it is
not:

- **Not a sandbox.** Argument rules are pattern matching on canonicalized strings; they do not resolve
  symlinks or the server's working directory. Run untrusted servers in a container or VM and use
  `mcp-pulse` as defense in depth.
- **Redaction is best effort.** Pattern-based detection misses novel formats, secrets split across messages
  and encoded secrets (base64 inside text, binary blobs). Treat it as a strong safety net, not a guarantee.
- **Read-only mode trusts annotations** from the server's `tools/list` unless `trust_annotations = false`;
  a malicious server can mislabel its tools.
- **stdio only.** Streamable HTTP servers are not proxied yet (see the roadmap).
- The audit log records tool names, sizes and outcomes (and redacted arguments if enabled); it is created
  with mode `0600`, keep it that way.

Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

## Library use

The crate is also a library; the binary is a thin CLI over it:

```rust
use std::time::Instant;
use mcp_pulse::config::PolicyFile;
use mcp_pulse::policy::{Policy, ToolCall};
use mcp_pulse::redact::{Redactor, Report};
use serde_json::json;

let policy = Policy::from_config(&PolicyFile::from_toml("[tools]\ndeny = [\"*delete*\"]")?)?;
let args = json!({ "path": "notes.txt" });
let call = ToolCall { name: "delete_file", arguments: Some(&args) };
assert_eq!(policy.evaluate_tool_call(&call, 64, Instant::now()).unwrap().reason(), "tool_denied");

let mut report = Report::default();
let text = Redactor::default().redact_text("postgres://app:hunter2@db/app", &mut report);
assert_eq!(text, "postgres://app:[REDACTED:url_credentials]@db/app");
```

## Roadmap

- Streamable HTTP transport (reverse-proxy mode for remote MCP servers).
- Policy hot reload on `SIGHUP` and an `mcp-pulse diff` for policy reviews.
- OpenTelemetry (OTLP) traces with one span per tool call.
- Human-in-the-loop approval for flagged calls via MCP elicitation.
- Response rules: block or flag results that match patterns, such as prompt-injection markers in fetched
  content.
- Windows release binaries and CI, a Homebrew formula and crates.io releases.

## Contributing

Contributions are welcome: bug reports, new secret detectors (with positive and benign test cases), policy
profiles and documentation. See [CONTRIBUTING.md](CONTRIBUTING.md) for the development workflow; this project
follows the [Contributor Covenant](CODE_OF_CONDUCT.md).

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT) at your
option. Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in this
project by you, as defined in the Apache-2.0 license, shall be dual licensed as above, without any additional
terms or conditions.
