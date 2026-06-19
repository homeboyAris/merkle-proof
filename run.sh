#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

RUST="nix-shell -p rustup --run"
RUST_ENV="RUSTUP_HOME=$HOME/.rustup CARGO_HOME=$HOME/.cargo"

red()   { printf '\033[1;31m%s\033[0m\n' "$*"; }
green() { printf '\033[1;32m%s\033[0m\n' "$*"; }
bold()  { printf '\033[1m%s\033[0m\n' "$*"; }

run_rust() {
  $RUST "$RUST_ENV $*"
}

test_rust() {
  bold "rust"
  # --features keccak is additive (keeps sha256), so this runs every test.
  (cd rust && run_rust "cargo test --features keccak")
}

test_ts() {
  bold "typescript"
  (cd typescript && npx vitest run)
}

test_py() {
  bold "python"
  (cd python && .venv/bin/python -m pytest tests/ -v)
}

test_move() {
  bold "move"
  (cd move && aptos move test --named-addresses sparse_merkle=0x1)
}

test_spec() {
  bold "lean formal spec"
  (cd spec && lake build)
}

bench_rust() {
  bold "rust benchmarks"
  (cd rust && run_rust "cargo bench")
}

bench_ts() {
  bold "typescript benchmarks"
  (cd typescript && npx vitest bench)
}

cross_verify() {
  bold "cross-verification matrix"
  # regenerate each language's proofs
  (cd rust && run_rust "cargo test --test generate_cross")
  (cd typescript && npx vitest run tests/gen_cross.test.ts)
  (cd python && .venv/bin/python -m pytest tests/test_gen_cross.py -q)
  # each language verifies the others' proofs
  (cd rust && run_rust "cargo test --test cross_verify")
  (cd typescript && npx vitest run tests/cross_verify.test.ts)
  (cd python && .venv/bin/python -m pytest tests/test_cross_verify.py -q)
  (cd move && aptos move test --named-addresses sparse_merkle=0x1 --filter cross_verify)
}

batch() {
  bold "batch multiproofs + keccak domain"
  # regenerate the corpus from the Rust reference, replay through every impl
  (cd rust && run_rust "cargo test --features keccak --test generate_batch")
  (cd typescript && npx vitest run tests/batch.test.ts)
  (cd python && .venv/bin/python -m pytest tests/test_batch.py -q)
  (cd move && aptos move test --named-addresses sparse_merkle=0x1 --filter batch)
  (cd move && aptos move test --named-addresses sparse_merkle=0x1 --filter keccak)
}

case "${1:-test}" in
  test)
    test_rust
    test_ts
    test_py
    test_move
    green "all tests passed"
    ;;
  test-rust)  test_rust ;;
  test-ts)    test_ts ;;
  test-py)    test_py ;;
  test-move)  test_move ;;
  spec)       test_spec ;;
  bench)
    bench_rust
    bench_ts
    ;;
  vectors)
    (cd rust && run_rust "cargo test --test generate_vectors")
    ;;
  cross-verify) cross_verify ;;
  batch) batch ;;
  check)
    "$0" test
    "$0" cross-verify
    "$0" batch
    test_spec
    "$0" bench
    green "all checks passed"
    ;;
  *)
    echo "usage: $0 {test|test-rust|test-ts|test-py|test-move|spec|bench|vectors|cross-verify|batch|check}"
    exit 1
    ;;
esac
