# Contributing to `binvet`

## Engineering invariants

Every crate in this workspace enforces `#![forbid(unsafe_code)]` and denies `clippy::unwrap_used`, `clippy::expect_used`, `clippy::panic`, `clippy::indexing_slicing`, and `clippy::exit` (with `std::process::exit` allowed solely on `fn main` in `binvet-cli`).

Untrusted `.whl` and ELF inputs must never trigger panics, unbounded memory allocation, infinite loops, or external command execution.

## Running checks locally

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

All default `cargo test --workspace` suites are deterministic and offline (using in-memory fixtures and loopback mock servers). Live registry smoke tests are marked `#[ignore = "live_network"]`.

## Updating embedded policy tables

`data/manylinux-policy.json`, `data/musllinux-policy.json`, `data/cpython-stable-abi.json`, and `data/PROVENANCE.json` are synchronized deterministically using only the Python 3.11+ standard library:

```bash
python3 scripts/sync-policies.py --auditwheel-tag 6.8.2 --cpython-tag v3.15.2
python3 scripts/sync-policies.py --check
```

`binvet-policy` unit tests verify that the `SHA-256` digests in `data/PROVENANCE.json` match the committed files in `data/`.
