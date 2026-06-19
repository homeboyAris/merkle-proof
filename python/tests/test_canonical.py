"""Audit regressions: proof canonicality (no malleability) and verify totality."""
from sparse_merkle import Sha256Hasher, verify, MerkleProof
from sparse_merkle.batch import verify_batch, BatchProof
from sparse_merkle.verify import default_hashes
from sparse_merkle.proof import bytes_to_hex


def test_single_rejects_explicit_default_sibling():
    hasher = Sha256Hasher()
    defaults = default_hashes(hasher)
    root = defaults[0]  # empty-tree root
    key = bytes_to_hex(b"\x11" * 32)

    canonical = MerkleProof(key=key, value=None, siblings=[], bitmap=bytes_to_hex(b"\xff" * 32))
    assert verify(hasher, canonical, root) is True

    bm = bytearray(b"\xff" * 32)
    bm[0] &= 0x7F  # clear depth-0 decision bit
    malleable = MerkleProof(
        key=key, value=None, siblings=[bytes_to_hex(defaults[1])], bitmap=bytes_to_hex(bytes(bm))
    )
    assert verify(hasher, malleable, root) is False


def test_batch_rejects_explicit_default_sibling():
    hasher = Sha256Hasher()
    defaults = default_hashes(hasher)
    root = defaults[0]
    key = bytes_to_hex(b"\x22" * 32)

    canonical = BatchProof(keys=[key], values=[None], siblings=[], bitmap=bytes_to_hex(b"\xff" * 32))
    assert verify_batch(hasher, canonical, root) is True

    bm = bytearray(b"\xff" * 32)
    bm[31] &= 0xFE  # clear depth-0 decision bit (last)
    malleable = BatchProof(
        keys=[key], values=[None], siblings=[bytes_to_hex(defaults[1])], bitmap=bytes_to_hex(bytes(bm))
    )
    assert verify_batch(hasher, malleable, root) is False


def test_verify_total_on_malformed_input():
    hasher = Sha256Hasher()
    root = b"\x00" * 32
    # non-string / wrong-typed fields must return False, never raise
    assert verify(hasher, MerkleProof(key=123, value=None, siblings=[], bitmap=None), root) is False
    assert verify(hasher, MerkleProof(key=None, value=None, siblings=None, bitmap="0x00"), root) is False


def test_verify_batch_total_on_malformed_input():
    hasher = Sha256Hasher()
    root = b"\x00" * 32
    assert verify_batch(hasher, BatchProof(keys=None, values=None, siblings=[], bitmap="0x"), root) is False
    assert verify_batch(hasher, BatchProof(keys=[123], values=[None], siblings=[], bitmap=None), root) is False


def test_rejects_whitespace_laced_hex():
    # bytes.fromhex tolerates whitespace; our strict parser must not (cross-impl parity).
    hasher = Sha256Hasher()
    defaults = default_hashes(hasher)
    root = defaults[0]
    # canonical empty-tree non-inclusion, but with a space injected into the key hex
    key_with_space = "0x" + "11" * 31 + "1 1"
    proof = MerkleProof(key=key_with_space, value=None, siblings=[], bitmap=bytes_to_hex(b"\xff" * 32))
    assert verify(hasher, proof, root) is False
