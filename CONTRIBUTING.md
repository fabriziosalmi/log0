# Contributing to log0

Thank you for your interest in contributing to `log0`.

## Prerequisites

- Rust stable toolchain (Edition 2024, Rust 1.85+) with `rustfmt` and `clippy`
- Optional for integration tests: Docker (Grafana Compose stack and Garage S3 tests) and Python 3.10+

## Development Workflow

1. Fork the repository and create a feature branch from `main`.
2. Make focused, minimal changes and add unit or integration tests covering your change.
3. Run the verification suite locally before opening a pull request:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --release --workspace
```

4. If your change affects query execution, storage encoding, or pruning, include a break-test or exactness check against `log0-bench oracle` (see [bench/RESULTS_SMOKE.md](bench/RESULTS_SMOKE.md)).

## Commit Messages

Use Conventional Commits with a clear scope:

- `feat(storage): ...`
- `fix(query): ...`
- `perf(ingest): ...`
- `docs: ...`
- `chore(release): ...`

## Security

Do not open public issues for security vulnerabilities. Follow [SECURITY.md](SECURITY.md) for private coordinated disclosure.
