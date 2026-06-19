SHELL := /usr/bin/env bash
RUST_SH := nix-shell -p rustup --run "RUSTUP_HOME=$$HOME/.rustup CARGO_HOME=$$HOME/.cargo $(CMD)"

.PHONY: test test-rust test-ts test-py test-move spec bench vectors cross-verify batch check clean

test: test-rust test-ts test-py test-move

# --features keccak is additive (keeps sha256), so this runs every test, both domains.
test-rust:
	cd rust && nix-shell -p rustup --run "RUSTUP_HOME=$$HOME/.rustup CARGO_HOME=$$HOME/.cargo cargo test --features keccak"

test-ts:
	cd typescript && npx vitest run

test-py:
	cd python && .venv/bin/python -m pytest tests/ -v

test-move:
	cd move && aptos move test --named-addresses sparse_merkle=0x1

# Lean formal spec: machine-checks the invariants the property tests assert
# (completeness, soundness/tamper-evidence, domain separation). Needs elan/lake.
spec:
	cd spec && lake build

vectors:
	cd rust && nix-shell -p rustup --run "RUSTUP_HOME=$$HOME/.rustup CARGO_HOME=$$HOME/.cargo cargo test --test generate_vectors"
	cd rust && nix-shell -p rustup --run "RUSTUP_HOME=$$HOME/.rustup CARGO_HOME=$$HOME/.cargo cargo test --features keccak --test generate_batch"

# Batch multiproofs + keccak domain: regenerate the corpus from the Rust
# reference, then replay it through every implementation (byte-identical proofs,
# both hash domains). The Move module's own tests cover the on-chain verifier.
batch:
	cd rust && nix-shell -p rustup --run "RUSTUP_HOME=$$HOME/.rustup CARGO_HOME=$$HOME/.cargo cargo test --features keccak --test generate_batch"
	cd typescript && npx vitest run tests/batch.test.ts
	cd python && .venv/bin/python -m pytest tests/test_batch.py -q
	cd move && aptos move test --named-addresses sparse_merkle=0x1 --filter batch
	cd move && aptos move test --named-addresses sparse_merkle=0x1 --filter keccak

bench:
	cd rust && nix-shell -p rustup --run "RUSTUP_HOME=$$HOME/.rustup CARGO_HOME=$$HOME/.cargo cargo bench"
	cd typescript && npx vitest bench

# Regenerate each language's cross_<lang>.json, then have every language verify
# the proofs produced by the others (prove(A) -> verify(B) for all A != B).
cross-verify:
	cd rust && nix-shell -p rustup --run "RUSTUP_HOME=$$HOME/.rustup CARGO_HOME=$$HOME/.cargo cargo test --test generate_cross"
	cd typescript && npx vitest run tests/gen_cross.test.ts
	cd python && .venv/bin/python -m pytest tests/test_gen_cross.py -q
	cd rust && nix-shell -p rustup --run "RUSTUP_HOME=$$HOME/.rustup CARGO_HOME=$$HOME/.cargo cargo test --test cross_verify"
	cd typescript && npx vitest run tests/cross_verify.test.ts
	cd python && .venv/bin/python -m pytest tests/test_cross_verify.py -q
	cd move && aptos move test --named-addresses sparse_merkle=0x1 --filter cross_verify

check: test cross-verify batch spec bench
	@echo "All checks passed."

clean:
	cd rust && nix-shell -p rustup --run "RUSTUP_HOME=$$HOME/.rustup CARGO_HOME=$$HOME/.cargo cargo clean" 2>/dev/null || true
	cd typescript && rm -rf node_modules dist
	cd python && rm -rf .venv __pycache__ .pytest_cache
