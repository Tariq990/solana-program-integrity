#!/usr/bin/env bash
# Run the project's locked validation locally when GitHub Actions is unavailable.
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."

if ! command -v cargo >/dev/null 2>&1; then
  printf '%s\n' 'Cargo is required. Install Rust with rustup, then try again.' >&2
  exit 127
fi

if command -v sha256sum >/dev/null 2>&1; then
  checksum=(sha256sum)
elif command -v shasum >/dev/null 2>&1; then
  checksum=(shasum -a 256)
else
  printf '%s\n' 'Install sha256sum or shasum to fingerprint the WASI component.' >&2
  exit 127
fi

# Use one explicit output directory for Cargo and for looking up the artifact.
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-target}"
artifact="$CARGO_TARGET_DIR/wasm32-wasip2/release/solana_program_integrity.wasm"

cargo metadata --locked --format-version 1 --no-deps >/dev/null
cargo fmt --all -- --check
cargo test --locked
cargo clippy --locked --all-targets -- -D warnings
cargo clippy --locked --target wasm32-wasip2 -- -D warnings
cargo build --locked --target wasm32-wasip2 --release
test -s "$artifact"
"${checksum[@]}" -- "$artifact"
