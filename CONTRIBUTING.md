# Contributing to mcp-pulse

Thank you for helping make MCP safer to use. Bug reports, secret detectors,
policy profiles, documentation fixes and code are all welcome.

## Ground rules

- Be kind: this project follows the [Code of Conduct](CODE_OF_CONDUCT.md).
- Security problems go through [SECURITY.md](SECURITY.md), never public
  issues.
- For larger changes (new features, new dependencies, changes to the policy
  format or the audit-log schema) please open an issue first so we can agree
  on the design before you invest time in it.

## Development setup

You need a stable Rust toolchain, 1.85 or newer, with `rustfmt` and `clippy`:

```bash
rustup component add rustfmt clippy
```

Nothing else is required: the end-to-end tests ship their own mock MCP server,
so Node.js or Python are not needed.

## Checks

CI runs exactly these commands on Linux and macOS; run them before you push:

```bash
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-targets
cargo test --doc
cargo build --release
```

Warnings are errors. Please fix the cause instead of adding `#[allow(...)]`.

To measure the proxy's latency overhead:

```bash
cargo bench --bench overhead
```

## Project layout

| Path | Contents |
|------|----------|
| `src/jsonrpc.rs` | JSON-RPC 2.0 classification, error responses, id recovery |
| `src/framing.rs` | newline-delimited framing with a hard size cap |
| `src/config.rs` | the `policy.toml` schema |
| `src/policy.rs` | the policy engine: globs, read-only mode, argument rules, limits |
| `src/redact.rs` | secret detectors and the JSON walker |
| `src/proxy.rs` | the stdio relay, request tracking and shutdown |
| `src/stdio.rs` | the client's stdin/stdout on dedicated threads |
| `src/audit.rs`, `src/metrics.rs` | audit records, the JSONL writer, Prometheus metrics |
| `src/stats.rs`, `src/check.rs` | `mcp-pulse stats` and `mcp-pulse check` |
| `examples/` | policy profiles (embedded by `mcp-pulse init`) and client configs |
| `tests/e2e.rs` | end-to-end tests that drive the real binary |
| `tests/support/` | the session helper and the mock MCP server |
| `benches/overhead.rs` | the latency overhead benchmark |

## Writing tests

- Unit tests live next to the code they test.
- End-to-end tests in `tests/e2e.rs` run `mcp-pulse wrap` against the test
  binary itself, which acts as a stdio MCP server when
  `MCP_PULSE_TEST_MOCK_SERVER` is set (see `tests/support/mock_server.rs`).
- **Never commit real credentials, and avoid even fake ones as contiguous
  strings.** Assemble test secrets at runtime from fragments (see `fake()` in
  `src/redact.rs`) so that secret scanners do not flag the repository.

## Adding a secret detector

1. Add an entry to `BUILTINS` in `src/redact.rs`. Order matters: more
   specific detectors come first. Prefer patterns that start with a literal
   (`ghp_`, `AKIA`, ...); the regex engine uses it to skip ahead, which keeps
   redaction fast.
2. Add a positive case to `detects_every_builtin_token_shape` and benign
   near-misses to `ordinary_text_is_left_alone`.
3. Add the detector to the table in the README.

## Commits and pull requests

- Use [Conventional Commits](https://www.conventionalcommits.org): `feat:`,
  `fix:`, `docs:`, `test:`, `perf:`, `refactor:`, `ci:`, `chore:`.
- Keep pull requests focused on one change and describe what it changes and
  how you tested it.
- Add an entry to the `Unreleased` section of [CHANGELOG.md](CHANGELOG.md)
  for user-visible changes.
- CI must be green before review. Maintainers review every pull request
  before it is merged.

## Releasing (maintainers)

1. Update `version` in `Cargo.toml` and move the `Unreleased` changelog
   entries under the new version.
2. Merge to `main`, then push a `vX.Y.Z` tag. The release workflow checks
   that the tag matches `Cargo.toml`, builds the binaries, attests their
   provenance and publishes the GitHub release.

By contributing, you agree that your contributions are dual licensed under
the MIT and Apache-2.0 licenses, as described in the README.
