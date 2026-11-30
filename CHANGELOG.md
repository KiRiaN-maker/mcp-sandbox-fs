# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.0.4] - 2026-11-30

The project moves to the 1.0 release line. There are no functional changes
since 0.1.0: the proxy, the policy format, the audit-log schema and the
command-line interface are unchanged.

### Changed

- Every GitHub Action used by CI, CodeQL, Scorecard and the release workflow
  is pinned to a full commit SHA, with the version tag kept in a comment for
  Dependabot.

## [0.1.0] - 2026-11-30

First public release.

### Added

- `mcp-pulse wrap` (alias `proxy`): a transparent stdio JSON-RPC 2.0 proxy that
  launches any MCP server as a child process and relays requests, responses,
  notifications, batches and server-to-client requests. Unmodified messages are
  forwarded byte for byte, the server's exit code is propagated, and
  `SIGTERM`/`SIGINT`/`SIGHUP` trigger the MCP stdio shutdown sequence.
- Policy engine configured in TOML:
  - `enforce` and `audit` modes;
  - tool allow/deny lists with `*`/`?` globs;
  - read-only mode based on MCP `readOnlyHint` tool annotations, with an
    explicit `read_only_tools` list and a switch to distrust annotations;
  - removal of blocked tools from `tools/list` responses;
  - argument rules (regular expressions) applied to every string in
    `tools/call` arguments and to `resources/read` URIs, including
    percent-decoded and path-normalized variants;
  - request and response size limits and rolling-minute rate limits, global
    and per tool pattern;
  - blocked calls answered with JSON-RPC errors (`-32050`, `-32051`,
    `-32052`) or, optionally, tool results with `isError: true`.
- Secret redaction of results, errors, notifications, server-to-client
  requests and the server's stderr: 18 built-in detectors (PEM private keys,
  AWS, Anthropic, OpenAI, GitHub, GitLab, Slack, Stripe, Google, npm and
  Hugging Face credentials, JWTs, credentials in URLs, bearer and basic auth,
  secret assignments), a structured detector for JSON fields named like
  secrets, and custom detectors with optional `secret` capture groups.
- JSONL audit log with per-call latency, request and response sizes,
  decisions, outcomes and redaction counts, written by a background thread
  with `0600` permissions.
- Live Prometheus metrics written atomically to a file (`--metrics-file`).
- `mcp-pulse stats`: summaries of audit logs as a table, JSON or Prometheus
  text, with exact p50/p95/p99 latencies, top tools, blocks and redactions.
- `mcp-pulse check`: policy validation that reports all errors at once and
  warns about conflicting or ineffective rules.
- `mcp-pulse init` with four profiles: `balanced`, `strict-readonly`,
  `claude-code-dev` and `audit-only`.
- `mcp-pulse redact` to scrub secrets from log files and `mcp-pulse detectors`
  to list the detectors.
- Hardening: malformed client JSON is rejected instead of forwarded, lines over
  `--max-message-bytes` are dropped without buffering and their requests are
  failed cleanly, non-JSON server output is kept off the protocol stream, and
  the crate forbids `unsafe` code.
- 106 unit tests, 20 end-to-end tests against a real stdio MCP server, a
  latency overhead benchmark, CI on Linux and macOS, an MSRV (1.85) check,
  CodeQL, OpenSSF Scorecard and a release workflow with build provenance
  attestations.

[Unreleased]: https://github.com/KiRiaN-maker/mcp-sandbox-fs/compare/v1.0.4...HEAD
[1.0.4]: https://github.com/KiRiaN-maker/mcp-sandbox-fs/compare/v0.1.0...v1.0.4
[0.1.0]: https://github.com/KiRiaN-maker/mcp-sandbox-fs/releases/tag/v0.1.0
