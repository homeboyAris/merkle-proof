"""Cross-verification generator (Python source).

Writes proofs over the SHARED deterministic tree states to
``vectors/cross_python.json``. Inputs are byte-identical to the Rust and
TypeScript generators::

    key(seed)   = sha256([seed])
    value(seed) = [seed] * 8
    sizes       = [1, 2, 4, 8, 16]

Following the project convention (rust/tests/generate_vectors.rs), the
generator runs as a test and rewrites its committed output deterministically.
"""
import hashlib
import json
from pathlib import Path

from sparse_merkle import Sha256Hasher, SparseMerkleTree
from sparse_merkle.proof import bytes_to_hex

VECTOR_DIR = Path(__file__).parent.parent.parent / "vectors"
SIZES = [1, 2, 4, 8, 16]


def make_key(seed: int) -> bytes:
    return hashlib.sha256(bytes([seed])).digest()


def make_value(seed: int) -> bytes:
    return bytes([seed]) * 8


def build(count: int):
    tree = SparseMerkleTree(Sha256Hasher())
    pairs = []
    for i in range(count):
        k = make_key(i)
        v = make_value(i)
        tree.insert(k, v)
        pairs.append((k, v))
    return tree, pairs


def state_of(pairs):
    return [{"key": bytes_to_hex(k), "value": bytes_to_hex(v)} for k, v in pairs]


def test_generate_cross_vectors():
    entries = []

    for n in SIZES:
        tree, pairs = build(n)
        root = bytes_to_hex(tree.root())

        entries.append({
            "source": "python",
            "description": f"inclusion first key, {n}-leaf tree",
            "tree_state": state_of(pairs),
            "operation": "prove_inclusion",
            "proof": tree.prove(pairs[0][0]).to_dict(),
            "root": root,
            "expected": True,
        })

        if n > 1:
            entries.append({
                "source": "python",
                "description": f"inclusion last key, {n}-leaf tree",
                "tree_state": state_of(pairs),
                "operation": "prove_inclusion",
                "proof": tree.prove(pairs[n - 1][0]).to_dict(),
                "root": root,
                "expected": True,
            })

        absent = make_key((n + 100) & 0xFF)
        entries.append({
            "source": "python",
            "description": f"non-inclusion absent key, {n}-leaf tree",
            "tree_state": state_of(pairs),
            "operation": "prove_non_inclusion",
            "proof": tree.prove(absent).to_dict(),
            "root": root,
            "expected": True,
        })

    # Empty-value inclusion (P1 fix: Move must accept these; cross-impl must agree)
    tree_ev, pairs_ev = build(3)
    empty_key = make_key(42)
    tree_ev.insert(empty_key, b"")   # empty-byte value
    root_ev = bytes_to_hex(tree_ev.root())
    pairs_ev.append((empty_key, b""))
    entries.append({
        "source": "python",
        "description": "inclusion empty-value leaf, 4-leaf tree",
        "tree_state": state_of(pairs_ev),
        "operation": "prove_inclusion",
        "proof": tree_ev.prove(empty_key).to_dict(),
        "root": root_ev,
        "expected": True,
    })

    out = VECTOR_DIR / "cross_python.json"
    out.write_text(json.dumps({"version": 1, "source": "python", "entries": entries}, indent=2) + "\n")
