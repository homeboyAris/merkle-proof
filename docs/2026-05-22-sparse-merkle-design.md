# Sparse Merkle Tree: Cross-Language Module

## What

Sparse merkle tree (256-bit key space) in Rust, Move, TypeScript, Python.
Formal spec in Lean4. Rust→WASM bridge. Visual proof explorer.

## Scope

| Layer | Purpose |
|---|---|
| `spec/` | Lean4 formal proofs: insert/verify/order-independence/tamper-detection |
| `vectors/` | JSON test vectors generated from Rust, consumed by all languages |
| `rust/` | Reference implementation. Full tree + WASM target. Proptest, cargo-fuzz, criterion |
| `move/` | On-chain verifier only. Witness-pattern generics for hasher |
| `typescript/` | Full tree + WASM consumer. Vitest, fast-check, bench |
| `python/` | Full tree. Pytest, hypothesis, pytest-benchmark |
| `explorer/` | Single HTML file. Loads WASM. Paste proof → animated SVG verification |

## Crypto

Domain-separated hashing:
- `H_leaf(k, v) = H(0x00 || k || v)`
- `H_node(l, r) = H(0x01 || l || r)`
- `H_empty[256] = H_leaf(0, 0)`, `H_empty[n] = H_node(H_empty[n+1], H_empty[n+1])`

Pluggable hasher: SHA-256 default, Keccak-256 optional. Each language expresses it idiomatically (Rust trait, Move phantom generic, TS interface, Python Protocol).

## API

5 functions per language (Move: verify only):

| Function | Signature pattern |
|---|---|
| `new(hasher)` | → empty tree |
| `insert(key, value)` | → new root hash |
| `get(key)` | → value or none |
| `prove(key)` | → proof (inclusion or non-inclusion) |
| `verify(proof, root)` | → bool (standalone, no tree needed) |

## Proof Format

```json
{
  "key": "hex",
  "value": "hex | null",
  "siblings": ["hex..."],
  "bitmap": "hex"
}
```

`value: null` = non-inclusion. Bitmap marks default-empty siblings (omitted from array).

## Security

| Threat | Mitigation |
|---|---|
| Second preimage | Domain prefix (0x00 leaf / 0x01 node) |
| Timing | Constant-time comparison in all languages |
| Malleability | Canonical encoding enforced, non-canonical rejected |
| Parsing bombs | Depth bounded to 256, field lengths validated before crypto |
| Length extension | Domain prefix prevents reinterpretation |

Constant-time: Rust fold-xor, TS loop-xor, Python hmac.compare_digest, Move bytewise fold.

Not protected: access pattern privacy, key privacy, post-quantum.

## Verification Chain

```
Lean4 proofs
  ↓ invariants map to
Property tests (proptest / fast-check / hypothesis)
  ↓ exercised against
4 implementations (Rust, Move, TS, Python)
  ↓ cross-verified via
Shared vectors + cross-generation matrix
  ↓ plus
WASM bridge (Rust→WASM, TS parity tests)
  ↓ rendered in
Proof explorer (HTML + WASM, animated SVG)
```

## Cross-Verification Matrix

Each language generates proofs. Every other language verifies them.

```
Generator →   Rust    TS    Python
Verifier ↓
Rust           ✓       ✓      ✓
Move           ✓       ✓      ✓
TypeScript     ✓       ✓      ✓
Python         ✓       ✓      ✓
WASM           ✓       ✓      ✓
```

## Testing

| Layer | Tool | What |
|---|---|---|
| Vectors | all languages | 4 JSON files: basic, non_inclusion, edge_cases, adversarial |
| Properties | proptest/fast-check/hypothesis | 6 invariants from Lean spec |
| Fuzzing | cargo-fuzz | verify never panics, roundtrip always holds |
| Benchmarks | criterion/vitest-bench/pytest-benchmark | insert, prove, verify at 1K and 10K leaves |
| WASM parity | vitest | native TS vs WASM bit-for-bit on all vectors |
| Cross-verify | CI matrix | generator×verifier full grid |

## Dependencies

Minimal:
- Rust: `sha2`, `wasm-bindgen` (wasm feature)
- Move: `aptos_std::hash`
- TS: `@noble/hashes`
- Python: `hashlib` (stdlib only)

## Build

```makefile
make test       # all languages
make vectors    # regenerate from Rust
make bench      # all benchmarks
make fuzz       # 60s fuzzing
make wasm       # build + parity tests
make explorer   # open in browser
make lean       # check formal proofs
make check      # everything
```

## Structure

```
merkle-proof/
├── spec/                        Lean4
├── vectors/                     JSON test vectors + schema
├── rust/src/                    lib, tree, proof, hasher, verify, constant_time, wasm
├── rust/tests/                  vectors, properties, cross_verify
├── rust/fuzz/                   verify, roundtrip
├── rust/benches/                criterion
├── move/sources/                sparse_merkle, hasher, tests
├── typescript/src/              index, tree, proof, hasher, verify, wasm
├── typescript/tests/            vectors, properties, wasm_parity
├── typescript/bench/            vitest bench
├── python/src/sparse_merkle/    tree, proof, hasher, verify
├── python/tests/                vectors, properties
├── python/bench/                pytest-benchmark
├── explorer/index.html          single-file proof visualizer
├── Makefile
├── README.md
├── SECURITY.md
└── .github/workflows/ci.yml
```
