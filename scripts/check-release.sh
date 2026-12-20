#!/bin/sh
set -eu
cargo audit
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo build --release --locked
python3 tests/cli.py
