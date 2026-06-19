"""Batch multiproof + Keccak cross-language replay (Python).

Replays vectors/batch.json (Rust reference) under BOTH hash domains. For each
scenario: rebuild the tree from the same ops, regenerate the batch proof, and
assert it is byte-identical to Rust's, then verify it. A corrupted root must
fail. This proves the keccak domain and the batch prove/verify paths agree
byte-for-byte across Rust, TypeScript, and Python.
"""
import json
from pathlib import Path

import pytest

from sparse_merkle import (
    Sha256Hasher,
    Keccak256Hasher,
    SparseMerkleTree,
    BatchProof,
    prove_batch,
    verify_batch,
)
from sparse_merkle.proof import hex_to_bytes, bytes_to_hex

VECTOR_DIR = Path(__file__).parent.parent.parent / "vectors"
_FILE = json.loads((VECTOR_DIR / "batch.json").read_text())
SCENARIOS = [(f'{s["hasher"]}-{s["seed"]}', s) for s in _FILE["scenarios"]]


def _hasher_for(name: str):
    return Keccak256Hasher() if name == "keccak256" else Sha256Hasher()


def test_corpus_covers_both_domains():
    domains = {s["hasher"] for s in _FILE["scenarios"]}
    assert "sha256" in domains
    assert "keccak256" in domains
    assert len(SCENARIOS) >= 64


@pytest.mark.parametrize("name,s", SCENARIOS, ids=[n for n, _ in SCENARIOS])
def test_batch(name, s):
    hasher = _hasher_for(s["hasher"])
    tree = SparseMerkleTree(hasher)
    for op in s["ops"]:
        tree.insert(hex_to_bytes(op["key"]), hex_to_bytes(op["value"]))

    # keccak vs sha256 must yield the reference root for this domain
    assert bytes_to_hex(tree.root()) == s["root"], f"root mismatch {name}"

    query_keys = [hex_to_bytes(q) for q in s["queries"]]
    regen = prove_batch(tree, query_keys)
    # byte-identical to the Rust reference batch proof
    assert regen.to_dict() == s["batch_proof"], f"batch proof mismatch {name}"

    root = hex_to_bytes(s["root"])
    proof = BatchProof.from_dict(s["batch_proof"])
    assert verify_batch(hasher, proof, root) is True, f"verify failed {name}"

    # adversarial: corrupting the root must fail
    bad = bytearray(root)
    bad[0] ^= 0xFF
    assert verify_batch(hasher, proof, bytes(bad)) is False
