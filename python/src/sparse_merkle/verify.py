from __future__ import annotations
import hmac
from .hasher import Hasher
from .proof import MerkleProof, hex_to_bytes

LEAF_PREFIX = b"\x00"
INTERNAL_PREFIX = b"\x01"
EMPTY_PREFIX = b"\x02"
TREE_DEPTH = 256
HASH_SIZE = 32


def hash_leaf(hasher: Hasher, key: bytes, value: bytes) -> bytes:
    return hasher.hash(LEAF_PREFIX + key + value)


def hash_node(hasher: Hasher, left: bytes, right: bytes) -> bytes:
    return hasher.hash(INTERNAL_PREFIX + left + right)


def hash_empty(hasher: Hasher) -> bytes:
    return hasher.hash(EMPTY_PREFIX)


def default_hashes(hasher: Hasher) -> list[bytes]:
    hashes = [b"\x00" * HASH_SIZE] * (TREE_DEPTH + 1)
    hashes[TREE_DEPTH] = hash_empty(hasher)
    for i in range(TREE_DEPTH - 1, -1, -1):
        hashes[i] = hash_node(hasher, hashes[i + 1], hashes[i + 1])
    return hashes


def get_bit(key: bytes, depth: int) -> bool:
    byte_idx = depth // 8
    bit_idx = 7 - (depth % 8)
    if byte_idx < len(key):
        return ((key[byte_idx] >> bit_idx) & 1) == 1
    return False


def bitmap_get(bitmap: bytes, idx: int) -> bool:
    byte_idx = idx // 8
    bit_idx = 7 - (idx % 8)
    if byte_idx < len(bitmap):
        return ((bitmap[byte_idx] >> bit_idx) & 1) == 1
    return False


def verify(hasher: Hasher, proof: MerkleProof, root: bytes) -> bool:
    # Total function: any malformed input returns False, never raises.
    try:
        return _verify_impl(hasher, proof, root)
    except (ValueError, TypeError, AttributeError, IndexError):
        return False


def _verify_impl(hasher: Hasher, proof: MerkleProof, root: bytes) -> bool:
    if len(root) != HASH_SIZE:
        return False

    if len(proof.siblings) > TREE_DEPTH:
        return False

    try:
        key_bytes = hex_to_bytes(proof.key)
        bitmap_bytes = hex_to_bytes(proof.bitmap)
    except (ValueError, TypeError):
        return False

    if len(key_bytes) != HASH_SIZE:
        return False

    if len(bitmap_bytes) != HASH_SIZE:
        return False

    defaults = default_hashes(hasher)

    if proof.value is not None:
        try:
            val_bytes = hex_to_bytes(proof.value)
        except (ValueError, TypeError):
            return False
        current = hash_leaf(hasher, key_bytes, val_bytes)
    else:
        current = defaults[TREE_DEPTH]

    sib_idx = 0
    for depth in range(TREE_DEPTH - 1, -1, -1):
        if bitmap_get(bitmap_bytes, depth):
            sibling = defaults[depth + 1]
        else:
            if sib_idx >= len(proof.siblings):
                return False
            try:
                sibling = hex_to_bytes(proof.siblings[sib_idx])
            except (ValueError, TypeError):
                return False
            sib_idx += 1
            if len(sibling) != HASH_SIZE:
                return False
            # Canonical: default siblings must be encoded via the bitmap.
            if sibling == defaults[depth + 1]:
                return False

        if get_bit(key_bytes, depth):
            current = hash_node(hasher, sibling, current)
        else:
            current = hash_node(hasher, current, sibling)

    if sib_idx != len(proof.siblings):
        return False

    return hmac.compare_digest(current, root)
