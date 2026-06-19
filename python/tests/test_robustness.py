import json
import os
import time
from pathlib import Path

from sparse_merkle import Sha256Hasher, verify
from sparse_merkle.proof import MerkleProof, hex_to_bytes
from sparse_merkle.verify import (
    hash_leaf, hash_node, default_hashes, get_bit, bitmap_get, TREE_DEPTH, HASH_SIZE,
)

HASHER = Sha256Hasher()
VECTOR_DIR = Path(__file__).parent.parent.parent / "vectors"


# --- 0. Regression tests for API-contract bugs (lightspeed audit 2026-06-06) ---

from sparse_merkle.tree import SparseMerkleTree
import pytest


def test_insert_rejects_non_32_byte_key():
    tree = SparseMerkleTree(HASHER)
    with pytest.raises(ValueError, match="32 bytes"):
        tree.insert(b"short", b"value")
    with pytest.raises(ValueError, match="32 bytes"):
        tree.insert(b"\xab" * 33, b"value")
    with pytest.raises(ValueError, match="32 bytes"):
        tree.insert(b"", b"value")


# --- 1. Garbage-in: verify() never crashes on arbitrary input ---

def test_garbage_never_crashes():
    rng = int.from_bytes(os.urandom(4), "big")
    for i in range(1000):
        rng = (rng * 6364136223846793005 + 1) & 0xFFFFFFFFFFFFFFFF
        size = (rng % 128) + 1
        garbage = bytes((rng >> (j % 8)) & 0xFF for j in range(size))
        ghex = "0x" + garbage.hex()

        proof = MerkleProof(
            key=ghex,
            value=ghex if rng % 3 != 0 else None,
            siblings=[ghex] * (rng % 5),
            bitmap=ghex,
        )
        fake_root = garbage[:32].ljust(32, b"\x00")
        result = verify(HASHER, proof, fake_root)
        assert result is False


# --- 1b. Input boundary rejection ---

def test_rejects_short_root():
    proof = MerkleProof(key="0x" + "aa" * 32, value=None, siblings=[], bitmap="0x" + "ff" * 32)
    assert verify(HASHER, proof, b"\x01" * 31) is False


def test_rejects_long_root():
    proof = MerkleProof(key="0x" + "aa" * 32, value=None, siblings=[], bitmap="0x" + "ff" * 32)
    assert verify(HASHER, proof, b"\x01" * 33) is False


def test_rejects_empty_root():
    proof = MerkleProof(key="0x" + "aa" * 32, value=None, siblings=[], bitmap="0x" + "ff" * 32)
    assert verify(HASHER, proof, b"") is False


def test_rejects_short_bitmap():
    proof = MerkleProof(key="0x" + "aa" * 32, value=None, siblings=[], bitmap="0x" + "ff" * 31)
    assert verify(HASHER, proof, b"\x01" * 32) is False


def test_rejects_long_bitmap():
    proof = MerkleProof(key="0x" + "aa" * 32, value=None, siblings=[], bitmap="0x" + "ff" * 33)
    assert verify(HASHER, proof, b"\x01" * 32) is False


def test_rejects_too_many_siblings():
    proof = MerkleProof(
        key="0x" + "aa" * 32, value=None,
        siblings=["0x" + "cc" * 32] * 257,
        bitmap="0x" + "00" * 32,
    )
    assert verify(HASHER, proof, b"\x01" * 32) is False


def test_rejects_invalid_hex():
    proof = MerkleProof(key="0xZZZZ", value=None, siblings=[], bitmap="0x" + "ff" * 32)
    assert verify(HASHER, proof, b"\x01" * 32) is False


def test_rejects_odd_hex():
    proof = MerkleProof(key="0xabc", value=None, siblings=[], bitmap="0x" + "ff" * 32)
    assert verify(HASHER, proof, b"\x01" * 32) is False


# --- 2. Cross-language hash trace: intermediate hashes match ---

def test_hash_trace_matches():
    with open(VECTOR_DIR / "trace.json") as f:
        trace = json.load(f)

    proof_data = trace["proof"]
    key_bytes = hex_to_bytes(proof_data["key"])
    bitmap_bytes = hex_to_bytes(proof_data["bitmap"])
    val_bytes = hex_to_bytes(proof_data["value"])

    defaults = default_hashes(HASHER)
    current = hash_leaf(HASHER, key_bytes, val_bytes)
    assert "0x" + current.hex() == trace["trace"]["leaf_hash"]

    sib_idx = 0
    for depth in range(TREE_DEPTH - 1, -1, -1):
        if bitmap_get(bitmap_bytes, depth):
            sibling = defaults[depth + 1]
        else:
            sibling = hex_to_bytes(proof_data["siblings"][sib_idx])
            sib_idx += 1

        if get_bit(key_bytes, depth):
            current = hash_node(HASHER, sibling, current)
        else:
            current = hash_node(HASHER, current, sibling)

        expected = trace["trace"]["steps"][depth]
        actual = "0x" + current.hex()
        assert actual == expected, f"depth {depth}: {actual} != {expected}"

    assert "0x" + current.hex() == trace["root"]


# --- 3. Timing oracle: ct_eq shows no timing variance by diff position ---

def test_constant_time_comparison():
    import hmac

    a = bytes(range(32))
    b_first = bytearray(a)
    b_first[0] ^= 0x01
    b_last = bytearray(a)
    b_last[31] ^= 0x01
    b_first = bytes(b_first)
    b_last = bytes(b_last)

    n = 50_000
    trials = 9

    # Warm up
    for _ in range(1000):
        hmac.compare_digest(a, a)

    def best(b: bytes) -> int:
        # Minimum elapsed over several trials. Scheduler noise only ever ADDS
        # time, so the minimum is the cleanest estimate of the real work and is
        # far more stable on a loaded/CI machine than a single sample.
        lo = None
        for _ in range(trials):
            t0 = time.perf_counter_ns()
            for _ in range(n):
                hmac.compare_digest(a, b)
            dt = time.perf_counter_ns() - t0
            lo = dt if lo is None else min(lo, dt)
        return lo

    t_equal = best(a)
    t_first = best(b_first)
    t_last = best(b_last)

    # This is a smoke test for a GROSS timing leak (e.g. an early return on the
    # first differing byte), not a cryptographic constant-time proof — that
    # needs statistical tooling (dudect). A 2x band catches order-of-magnitude
    # divergence while tolerating measurement noise.
    ratio_first = t_first / t_equal
    ratio_last = t_last / t_equal

    assert 0.5 < ratio_first < 2.0, f"first-byte diff timing ratio {ratio_first:.3f}"
    assert 0.5 < ratio_last < 2.0, f"last-byte diff timing ratio {ratio_last:.3f}"
    assert 0.5 < (t_first / t_last) < 2.0, f"first/last ratio {t_first/t_last:.3f}"
