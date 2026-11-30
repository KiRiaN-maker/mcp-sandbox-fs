# Security Policy

mcp-pulse is a security tool: people rely on it to keep dangerous tool calls
away from their machines and secrets out of model context. Reports that help
it do that job better are very welcome.

## Supported versions

| Version | Supported |
|---------|-----------|
| 1.0.x   | Yes       |
| 0.1.x   | No        |

Security fixes are released as patch versions of the latest minor release.

## Reporting a vulnerability

**Please do not open a public issue for security problems.** Report them
privately through GitHub's private vulnerability reporting:

<https://github.com/KiRiaN-maker/mcp-sandbox-fs/security/advisories/new>

Please include:

- the mcp-pulse version (`mcp-pulse --version`), OS and architecture;
- the policy file involved (remove anything sensitive) and the command line;
- the JSON-RPC messages or steps that reproduce the problem;
- what you expected to happen and what the impact is.

Use fake credentials in reproductions. If you believe real credentials were
exposed, rotate them first.

## What to expect

- An acknowledgement within 3 business days.
- An initial assessment, including whether the report is accepted, within
  7 days.
- A fix, a GitHub security advisory (with a CVE where appropriate) and a
  release, coordinated with you. The target for public disclosure is 90 days
  after the report, sooner when a fix is available.
- Credit in the advisory and the release notes, unless you prefer to stay
  anonymous.

## Scope

In scope:

- **Policy bypasses**: a request that the configured policy should block
  reaches the server (for example through encoding tricks, parser
  differentials, batching or framing).
- **Redaction bypasses** for formats a built-in detector claims to cover.
- Crashes, hangs or unbounded memory use triggered by input from the client
  or the server.
- Anything that lets one side of the proxy tamper with the audit log or
  metrics.
- Vulnerabilities in release artifacts, the build or the GitHub Actions
  workflows of this repository.

Out of scope (documented limitations, see the README):

- Secrets in formats no detector covers, secrets split across messages, or
  encoded secrets (for example base64 inside text).
- A server that mislabels its tools while `trust_annotations = true`.
- Attacks that require write access to the policy file, the mcp-pulse binary
  or the host.
