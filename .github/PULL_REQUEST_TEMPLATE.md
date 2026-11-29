## What this changes

<!-- A short description of the change and why it is needed. Link issues with
"Fixes #123". -->

## How it was tested

<!-- New or updated tests, manual checks, benchmark results for
performance-sensitive changes. -->

## Checklist

- [ ] `cargo fmt --all -- --check`, `cargo clippy --all-targets --all-features -- -D warnings` and `cargo test --all-targets` pass locally
- [ ] Tests cover the change (detectors need positive and benign cases)
- [ ] Documentation (README, examples) is updated where behavior changed
- [ ] `CHANGELOG.md` has an entry under "Unreleased" for user-visible changes
- [ ] No real credentials, internal hostnames or personal data in code, tests or fixtures
