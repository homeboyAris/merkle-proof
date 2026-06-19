import hashlib
from dataclasses import replace
from hypothesis import given, settings
from hypothesis import strategies as st
from sparse_merkle import Sha256Hasher, SparseMerkleTree, verify
from sparse_merkle.proof import bytes_to_hex, hex_to_bytes

HASHER = Sha256Hasher()


def make_key(seed: bytes) -> bytes:
    return hashlib.sha256(seed).digest()


@settings(max_examples=500)
@given(seed=st.binary(min_size=1, max_size=64), value=st.binary(min_size=0, max_size=64))
def test_p1_verify_insert(seed: bytes, value: bytes):
    key = make_key(seed)
    tree = SparseMerkleTree(HASHER)
    tree.insert(key, value)
    proof = tree.prove(key)
    assert verify(HASHER, proof, tree.root())


@settings(max_examples=500)
@given(
    seed_a=st.binary(min_size=1, max_size=64),
    seed_b=st.binary(min_size=1, max_size=64),
    value=st.binary(min_size=0, max_size=64),
)
def test_p2_verify_non_member(seed_a: bytes, seed_b: bytes, value: bytes):
    key_a = make_key(seed_a)
    key_b = make_key(seed_b)
    if key_a == key_b:
        return
    tree = SparseMerkleTree(HASHER)
    tree.insert(key_a, value)
    proof = tree.prove(key_b)
    assert proof.value is None
    assert verify(HASHER, proof, tree.root())


@settings(max_examples=500)
@given(seed=st.binary(min_size=1, max_size=64), value=st.binary(min_size=0, max_size=64))
def test_p3_tamper_detected(seed: bytes, value: bytes):
    key = make_key(seed)
    tree = SparseMerkleTree(HASHER)
    tree.insert(key, value)
    proof = tree.prove(key)
    # empty value: tamper by adding a byte; non-empty: flip bit 0
    if len(value) == 0:
        tampered = b"\x42"
    else:
        tampered = bytes([value[0] ^ 0x01]) + value[1:]
    tampered_proof = replace(proof, value=bytes_to_hex(tampered))
    assert not verify(HASHER, tampered_proof, tree.root())


@settings(max_examples=200)
@given(
    seeds=st.lists(st.binary(min_size=1, max_size=32), min_size=2, max_size=6),
)
def test_p4_insert_order_independent(seeds: list[bytes]):
    pairs = {}
    for i, s in enumerate(seeds):
        k = make_key(s)
        pairs[k] = bytes([i & 0xFF] * 4)
    if len(pairs) < 2:
        return

    items = list(pairs.items())

    t1 = SparseMerkleTree(HASHER)
    for k, v in items:
        t1.insert(k, v)

    t2 = SparseMerkleTree(HASHER)
    for k, v in reversed(items):
        t2.insert(k, v)

    assert t1.root() == t2.root()


@settings(max_examples=500)
@given(seed=st.binary(min_size=1, max_size=64), value=st.binary(min_size=0, max_size=64))
def test_p5_insert_changes_root(seed: bytes, value: bytes):
    key = make_key(seed)
    tree = SparseMerkleTree(HASHER)
    before = tree.root()
    tree.insert(key, value)
    assert tree.root() != before


@settings(max_examples=500)
@given(
    seed=st.binary(min_size=1, max_size=64),
    value=st.binary(min_size=0, max_size=64),
    fake_root=st.binary(min_size=32, max_size=32),
)
def test_p6_wrong_root_fails(seed: bytes, value: bytes, fake_root: bytes):
    key = make_key(seed)
    tree = SparseMerkleTree(HASHER)
    tree.insert(key, value)
    proof = tree.prove(key)
    if tree.root() == fake_root:
        return
    assert not verify(HASHER, proof, fake_root)
