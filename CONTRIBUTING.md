# Contributing to hardground

Thank you for contributing to `hardground`. All contributions are licensed under the [Apache-2.0 License](LICENSE).

## Prerequisites

- Rust toolchain (`rustfmt`, `clippy`) via `rustup` (`~/.cargo/bin`)
- `cargo-deny` (`cargo install cargo-deny`)
- Python 3.11+ with `uv`, `maturin`, `pytest`, `ruff`, and `pyarrow`

## Local Verification Gates

All pull requests must pass every check with zero warnings and zero skipped tests:

```bash
# Rust format, lint, docs, tests, and supply chain
cargo fmt --all -- --check
cargo fmt --manifest-path crates/hardground-py/Cargo.toml -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy --manifest-path crates/hardground-py/Cargo.toml -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
cargo test --workspace --locked
cargo deny check advisories bans licenses sources
cargo deny --manifest-path crates/hardground-py/Cargo.toml check advisories bans licenses sources

# Python native build, lint, and zero-skip tests
maturin develop --uv
ruff check python tests examples scripts
ruff format --check python tests examples scripts
mypy --strict python tests
pytest -v -p no:cacheprovider -rs tests

# Repository hygiene (ASCII-only identifiers/paths, zero IDE artifact dirs)
python3 scripts/check_hygiene.py
```

## Coding Standards

- Use ASCII-only filenames, identifiers, comments, and documentation.
- Do not commit editor/agent scratch files (`.agents/`, `.claude/`, `AGENTS.md`, `CLAUDE.md`, etc.).
- Keep `hardground` completely standalone and vendor-neutral.
