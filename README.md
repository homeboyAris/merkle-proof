# Sparse Merkle Tree

[![CI](https://github.com/homeboyAris/merkle-proof/actions/workflows/ci.yml/badge.svg)](https://github.com/homeboyAris/merkle-proof/actions/workflows/ci.yml)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license)
[![Audit](https://img.shields.io/badge/audit-internal%20(see%20AUDIT.md)-success.svg)](AUDIT.md)

A sparse merkle tree with 256-bit key space, implemented in four languages from a single specification, plus a Lean formal proof of its invariants.

Supports inclusion proofs, non-inclusion proofs, **batch multiproofs** (one proof for many keys), pluggable hash functions with **SHA-256 and Keccak-256 (EVM) domains**, and domain-separated hashing.

## What it's for

A sparse Merkle tree commits an entire key→value map to a single 32-byte root, then proves facts about individual keys without revealing or transmitting the whole map. Because it is *sparse* (a 2²⁵⁶ keyspace where almost every leaf is empty), it can prove a key is **absent** as cheaply as proving it is present, which is the property a plain Merkle tree lacks. Typical uses:

- **Verifiable / authenticated key-value stores.** A server commits to its state; clients verify individual reads against the root and detect any equivocation, including "this key genuinely does not exist" (non-inclusion).
- **Blockchain & rollup state commitments.** Anchor a root on-chain; prove account/storage entries against it. The Move verifier checks off-chain proofs **on-chain**, and the Keccak-256 domain lets the same proof verify in an EVM/Solidity contract.
- **Allowlists, airdrops, revocation & nullifier sets.** Prove membership *or* non-membership against a published root. **Batch multiproofs** prove a whole set of keys in one compact proof (up to ~72% smaller than N single proofs).
- **Cross-chain / cross-language interop.** Proofs are **byte-identical** across Rust, TypeScript, Python, and Move. Produce a proof off-chain in one language, verify it on-chain or in another, bit-for-bit.
- **Stateless / light clients.** Hold only the 32-byte root; request proofs for individual entries on demand instead of storing the full state.

It is a **library / data structure**, not a service or a deployed protocol; you embed it in your own system. See [SECURITY.md](SECURITY.md) for the threat model and [AUDIT.md](AUDIT.md) for an internal adversarial audit (findings + resolutions). It has not had an independent third-party audit.

## Languages

| Language | Role | Tests |
|---|---|---|
| **Rust** | Reference implementation. Generates canonical test vectors. | proptest, criterion |
| **Move** | On-chain verifier (verify-only): single + batch, both hash domains. | inline + corpus vectors |
| **TypeScript** | Full implementation. | vitest, fast-check |
| **Python** | Full implementation (dependency-free Keccak). | pytest, hypothesis |
| **Lean 4** | Formal spec: machine-checked completeness, soundness, domain separation. | `lake build` |

All four executable languages produce **byte-identical** proofs from one spec; the Lean spec machine-checks the core invariants (see [Formal verification](#formal-verification-lean-4) for exactly what is and isn't covered).

## Architecture

```
vectors/                 ← canonical truth (generated from Rust)
  basic.json               inclusion proofs
  non_inclusion.json       non-inclusion proofs
  edge_cases.json          edge cases
  adversarial.json         proofs that MUST fail
  cross_rust.json          proofs PRODUCED by each language, for the others
  cross_typescript.json      to verify (the cross-verification matrix)
  cross_python.json
  diff_fuzz.json           differential-fuzz corpus (256 op sequences)
  batch.json               batch-multiproof corpus, sha256 + keccak256 (128 scenarios)

rust/                    ← reference (tree + proof + batch + verify)
typescript/              ← full port
python/                  ← full port (+ vendored Keccak)
move/                    ← verify-only (single + batch, sha256 + keccak)
spec/                    ← Lean 4 formal specification + proofs
explorer/                ← visual proof explorer (HTML)
```

## How It Works

A sparse merkle tree is a binary trie with 2^256 possible leaves. Most leaves are empty. The tree stores only populated subtrees; empty subtrees have precomputed hashes at each depth.

```
           root
          /    \
       h01      h01
      /    \      \
   leaf_a  empty   leaf_b
```

**Domain separation** prevents a leaf, an internal node, and an empty subtree from ever being confused. Each hashes under a distinct one-byte prefix:

```
H_leaf(key, value)  = H(0x00 || key || value)
H_node(left, right) = H(0x01 || left || right)
H_empty             = H(0x02)            // empty-leaf sentinel
```

The three distinct prefixes (`0x00`/`0x01`/`0x02`) hold for all key/value lengths, so no leaf preimage can collide with a node or with the empty sentinel. In particular, a real leaf of `(key=0…0, value=0…0)` can never be mistaken for an empty subtree.

**Non-inclusion proofs** prove a key is absent by showing the path leads to an empty leaf.

**Proof format** uses a bitmap to compress away default-empty siblings:

```json
{
  "key": "0x...",
  "value": "0x..." or null,
  "siblings": ["0x...", ...],
  "bitmap": "0x..."
}
```

Bitmap bit `i` = 1 means sibling at depth `i` is the default empty hash (omitted from `siblings`).

### Hash domains: SHA-256 and Keccak-256 (EVM)

The hasher is pluggable. Two domains ship:

- **SHA-256**: the default.
- **Keccak-256**: the Ethereum/EVM variant (`keccak256`, **not** NIST SHA3-256; the two differ in padding and produce different digests). A proof built under this domain reconstructs the root with `keccak256`, so it can be verified on-chain by a Solidity contract (the `KECCAK256` opcode) on an EVM bridge, or on Aptos via `aptos_hash::keccak256` (`verify_keccak` / `verify_batch_keccak`). The whole tree must use one domain consistently. Python's Keccak is a vendored dependency-free `Keccak-f[1600]`, verified byte-identical against `@noble/hashes` and the Aptos native.

### Batch multiproofs

`prove_batch(keys)` produces **one** proof for a *set* of keys against a single root. A naive batch is N independent proofs, each repeating the shared upper-tree siblings; a multiproof reconstructs the root from all queried leaves at once, supplying only the *frontier* siblings (the boundary of the queried set). Keys that share a path contribute their common ancestors for free, so the proof is strictly smaller than N single proofs. Inclusion and non-inclusion may be mixed in one proof.

The encoding is canonical (keys sorted ascending and distinct, a packed decision bitmap, frontier siblings in consume order), so a given (key-set, root) admits exactly **one** accepting proof, and every implementation emits byte-identical bytes. The verifier rejects non-canonical forms: unsorted/duplicate keys, dangling siblings, over-long or non-zero-padded bitmaps, **and a default-empty sibling supplied explicitly instead of via the bitmap** (the same canonicality rule applies to single proofs). Each rejection is covered by a cross-language test.

```json
{
  "keys":     ["0x...", ...],          // sorted ascending, distinct
  "values":   ["0x..." or null, ...],  // per key; null = non-inclusion
  "siblings": ["0x...", ...],          // frontier siblings, in consume order
  "bitmap":   "0x..."                   // packed decision bits (1 = default sibling)
}
```

### Formal verification (Lean 4)

`spec/` is a machine-checked specification. The hash is idealized as an injective encoding (`H_injective`: collision-*freedom*, the one cryptographic assumption, stated honestly and consistently). The theorem names line up 1:1 with the property tests:

| Lean theorem | Property test |
|---|---|
| `prove_reconstructs` | round-trip: build → prove → verify = true |
| `verify_insert` / `verify_non_member` | inclusion / non-inclusion proofs verify |
| `soundness`, `verify_sound` | tamper-evidence: no forged value matches the root |
| `hleaf_ne_hnode`, … | domain separation |
| `nonmalleable` (Canonical.lean) | proof canonicality / non-malleability (property #7) |

`cd spec && lake build` checks them (no `sorry`/`admit`; `H_injective` is the only axiom).

**Scope of the proof.** The Lean model proves the *abstract algorithm* over a positional sibling tree: completeness, soundness against forged values (modulo the injective-hash assumption), and domain separation. The compressed *wire encoding* (bitmap / default-omission) is modelled separately in `Canonical.lean`, which proves **non-malleability**: for a fixed key and leaf, at most one canonical compressed proof reconstructs a given root (`nonmalleable`, via `reconstruct_inj` ∘ `decode_canonical_inj`). So the canonicality / non-malleability property enforced by the verifiers (audit finding M-1) is *proven*, not only tested. The remaining gap between spec and bytes, namely that the four implementations realize this model faithfully, is covered by the cross-language differential corpus and the regression tests. (This boundary was made explicit following an internal audit; see [`AUDIT.md`](AUDIT.md).)

## API

Same in every language (Move: verify only). Hashers: `Sha256Hasher`, `Keccak256Hasher`.

| Function | Returns |
|---|---|
| `new(hasher)` | Empty tree |
| `insert(key, value)` | New root hash |
| `get(key)` | Value or none |
| `prove(key)` | Proof (inclusion or non-inclusion) |
| `verify(proof, root)` | bool |
| `prove_batch(keys)` | Batch multiproof for a key set |
| `verify_batch(proof, root)` | bool |

Move additionally exposes `verify_keccak` / `verify_batch_keccak` for the EVM domain.

## Usage

**Rust**
```rust
use sparse_merkle::{SparseMerkleTree, Sha256Hasher, verify};

let mut tree = SparseMerkleTree::<Sha256Hasher>::new();
tree.insert(key, b"value");
let proof = tree.prove(&key);
assert!(verify::<Sha256Hasher>(&proof, &tree.root()));
```

**TypeScript**
```typescript
import { SparseMerkleTree, Sha256Hasher, verify } from "./src";

const tree = new SparseMerkleTree(new Sha256Hasher());
tree.insert(key, value);
const proof = tree.prove(key);
verify(new Sha256Hasher(), proof, tree.root()); // true
```

**Python**
```python
from sparse_merkle import SparseMerkleTree, Sha256Hasher, verify

tree = SparseMerkleTree(Sha256Hasher())
tree.insert(key, b"value")
proof = tree.prove(key)
assert verify(Sha256Hasher(), proof, tree.root())
```

**Move** (verify only)
```move
use sparse_merkle::sparse_merkle;

let proof = sparse_merkle::new_proof(key, value, true, siblings, bitmap);
assert!(sparse_merkle::verify(&proof, &root), 1);
```

## Testing

```
make test          # all 4 languages
make cross-verify  # each language verifies the others' proofs
make batch         # batch multiproofs + keccak domain, replayed everywhere
make spec          # Lean formal proofs (lake build)
make bench         # Rust + TypeScript benchmarks
make vectors       # regenerate test vectors from Rust
make check         # test + cross-verify + batch + spec + bench
```

### Cross-language verification

The four implementations don't just pass the same Rust-generated vectors. Each
one **generates** proofs (`vectors/cross_<lang>.json`) that the others verify.
For every foreign proof, a verifier both rebuilds the tree from `tree_state`
(confirming its root matches) and accepts the proof. This exercises every
`prove(A) → verify(B)` path for A ≠ B.

The proofs are in fact **byte-identical** across Rust, TypeScript, and Python:
a single specification realized in four codebases, producing the same bytes.

### Continuous integration

[`.github/workflows/ci.yml`](.github/workflows/ci.yml) runs the Rust (test +
clippy `--all-features` + fmt, both hash domains), TypeScript, Python, Move, and
Lean (`lake build`) suites, then dedicated cross-verification and batch/keccak
jobs, on every push and pull request (status badge at the top of this file).

### Property & canonicality tests (tested in Rust/TS/Python; 1 to 6 are fast-check/hypothesis property invariants, 7 is a regression test in all four languages)

1. Insert then prove then verify = true
2. Absent key produces valid non-inclusion proof
3. Any tampering with proof value is detected
4. Insert order does not affect root hash
5. Inserting a new key, or changing an existing key's value, changes the root (re-inserting the same key/value is idempotent and leaves it unchanged)
6. Wrong root always fails verification
7. A default-empty sibling supplied explicitly (rather than via the bitmap) is rejected: proof canonicality / non-malleability, single and batch

### Benchmarks (Rust, 10K-leaf tree)

Indicative single-machine figures (run `make bench` to reproduce on your hardware); not gated in CI.

| Operation | Time |
|---|---|
| Prove | ~30 µs |
| Verify | ~30 µs |
| Insert 10K | ~1.2 s |

## Deploy

The Move verifier is **ready for testnet** (verify-only library, 15/15 tests, accepts the off-chain
impls' byte-identical proofs). Publishing is irreversible + costs gas, so it is opt-in and gated:

```bash
cd move
./deploy.sh                                   # tests + publish plan, no chain
./deploy.sh --publish --addr=0x<deployer> --profile=testnet
```

See [`move/DEPLOY.md`](move/DEPLOY.md) for the full readiness checklist.

## Dependencies

Minimal. No frameworks, no bloat.

- **Rust**: `sha2`, `serde`, `serde_json` (+ `sha3` under the `keccak` feature)
- **Move**: `std::hash` + `aptos_std::aptos_hash` (Aptos stdlib)
- **TypeScript**: `@noble/hashes`
- **Python**: `hashlib` (stdlib only; Keccak-256 is vendored, no deps)
- **Lean**: `lean4` toolchain (no Mathlib, core only)

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE) or <http://www.apache.org/licenses/LICENSE-2.0>)
- MIT license ([LICENSE-MIT](LICENSE-MIT) or <http://opensource.org/licenses/MIT>)

at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in this work by you, as defined in the Apache-2.0 license, shall be
dual licensed as above, without any additional terms or conditions.
