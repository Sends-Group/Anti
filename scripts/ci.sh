#!/usr/bin/env bash
# Offline-reproducible core checks for the Antibody workspace.
# Tests perform no network I/O; only the initial cargo dependency fetch needs crates.io.
set -euo pipefail

cd "$(dirname "$0")/.."
if [ -d "${HOME}/.cargo/bin" ]; then
  export PATH="${HOME}/.cargo/bin:${PATH}"
fi

echo "==> cargo fmt --all -- --check"
cargo fmt --all -- --check

echo "==> cargo clippy --workspace --all-targets --locked -- -D warnings"
cargo clippy --workspace --all-targets --locked -- -D warnings

echo "==> cargo test --workspace --locked"
cargo test --workspace --locked

# BPF build isolation: the stable workspace build above already compiles the
# antibody-collector-linux skeleton without nightly. The nightly BPF build only
# runs when the toolchain is available; otherwise we report an explicit SKIP.
if command -v rustup >/dev/null 2>&1 \
  && rustup toolchain list 2>/dev/null | grep -q '^nightly' \
  && command -v bpf-linker >/dev/null 2>&1; then
  echo "==> nightly + bpf-linker detected: cargo +nightly check -p antibody-collector-linux --features bpf"
  cargo +nightly check -p antibody-collector-linux --features bpf --locked
else
  echo "SKIP: BPF toolchain (nightly + bpf-linker) not available; antibody-collector-linux compiled on stable as an isolated shell (S8 enables the BPF build)"
fi
