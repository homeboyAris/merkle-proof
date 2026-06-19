"""Batch multiproofs: one proof for a SET of keys against a single root.

Mirrors the Rust reference (rust/src/batch.rs); the encoding is canonical so
every implementation produces a byte-identical BatchProof. See that file for the
algorithm contract: sort keys ascending, fold level by level from depth 256 to
0, merging shared-parent siblings for free and emitting one decision bit per
lone node (1 = default/empty sibling, 0 = a provided frontier sibling).
"""
from __future__ import annotations
import hmac
from dataclasses import dataclass

from .hasher import Hasher
from .proof import bytes_to_hex, hex_to_bytes
from .verify import hash_leaf, hash_node, default_hashes, get_bit

TREE_DEPTH = 256
HASH_SIZE = 32


@dataclass(frozen=True)
class BatchProof:
    keys: list[str]
    values: list[str | None]
    siblings: list[str]
    bitmap: str

    def to_dict(self) -> dict:
        return {
            "keys": list(self.keys),
            "values": list(self.values),
            "siblings": list(self.siblings),
            "bitmap": self.bitmap,
        }

    @classmethod
    def from_dict(cls, d: dict) -> "BatchProof":
        return cls(
            keys=d["keys"],
            values=d["values"],
            siblings=d["siblings"],
            bitmap=d["bitmap"],
        )


def same_prefix(a: bytes, b: bytes, nbits: int) -> bool:
    full = nbits // 8
    if a[:full] != b[:full]:
        return False
    rem = nbits % 8
    if rem == 0:
        return True
    mask = (0xFF << (8 - rem)) & 0xFF
    return (a[full] & mask) == (b[full] & mask)


def pack_bits(bits: list[bool]) -> bytes:
    out = bytearray((len(bits) + 7) // 8)
    for i, b in enumerate(bits):
        if b:
            out[i // 8] |= 1 << (7 - (i % 8))
    return bytes(out)


def _bitmap_get(bitmap: bytes, idx: int) -> bool:
    byte_idx = idx // 8
    bit_idx = 7 - (idx % 8)
    if byte_idx < len(bitmap):
        return ((bitmap[byte_idx] >> bit_idx) & 1) == 1
    return False


def prove_batch(tree, keys: list[bytes]) -> BatchProof:
    """Prove a set of keys against `tree`'s current root. Keys are sorted and
    de-duplicated; absent keys become non-inclusion entries (value None)."""
    seen: set[bytes] = set()
    ks: list[bytes] = []
    for k in keys:
        if k not in seen:
            seen.add(k)
            ks.append(k)
    ks.sort()

    sibs = [tree._collect_siblings(k) for k in ks]
    values = [tree.get(k) for k in ks]
    defaults = tree._defaults
    hasher = tree._hasher

    level: list[tuple[int, bytes]] = []
    for i, k in enumerate(ks):
        v = values[i]
        leaf = hash_leaf(hasher, k, v) if v is not None else defaults[TREE_DEPTH]
        level.append((i, leaf))

    siblings_out: list[bytes] = []
    bits: list[bool] = []

    d = TREE_DEPTH
    while d > 0:
        depth = d - 1
        nxt: list[tuple[int, bytes]] = []
        i = 0
        while i < len(level):
            rep, h = level[i]
            merge = i + 1 < len(level) and same_prefix(ks[rep], ks[level[i + 1][0]], depth)
            if merge:
                rep2, h2 = level[i + 1]
                if get_bit(ks[rep], depth):
                    left, right, prep = h2, h, rep2
                else:
                    left, right, prep = h, h2, rep
                nxt.append((prep, hash_node(hasher, left, right)))
                i += 2
            else:
                sib = sibs[rep][depth]
                if sib == defaults[depth + 1]:
                    bits.append(True)
                else:
                    bits.append(False)
                    siblings_out.append(sib)
                parent = (
                    hash_node(hasher, sib, h)
                    if get_bit(ks[rep], depth)
                    else hash_node(hasher, h, sib)
                )
                nxt.append((rep, parent))
                i += 1
        level = nxt
        d -= 1

    return BatchProof(
        keys=[bytes_to_hex(k) for k in ks],
        values=[bytes_to_hex(v) if v is not None else None for v in values],
        siblings=[bytes_to_hex(s) for s in siblings_out],
        bitmap=bytes_to_hex(pack_bits(bits)),
    )


def verify_batch(hasher: Hasher, proof: BatchProof, root: bytes) -> bool:
    # Total function: any malformed input returns False, never raises.
    try:
        return _verify_batch_impl(hasher, proof, root)
    except (ValueError, TypeError, AttributeError, IndexError):
        return False


def _verify_batch_impl(hasher: Hasher, proof: BatchProof, root: bytes) -> bool:
    n = len(proof.keys)
    if n == 0 or len(proof.values) != n:
        return False
    if len(root) != HASH_SIZE:
        return False

    try:
        keys = [hex_to_bytes(kh) for kh in proof.keys]
    except (ValueError, TypeError):
        return False
    if any(len(k) != HASH_SIZE for k in keys):
        return False
    for i in range(1, len(keys)):
        if keys[i - 1] >= keys[i]:  # strictly ascending, distinct
            return False

    try:
        bitmap = hex_to_bytes(proof.bitmap)
        sibs = [hex_to_bytes(sh) for sh in proof.siblings]
    except (ValueError, TypeError):
        return False
    if any(len(s) != HASH_SIZE for s in sibs):
        return False

    defaults = default_hashes(hasher)

    level: list[tuple[bytes, bytes]] = []
    for i in range(n):
        v = proof.values[i]
        if v is not None:
            try:
                vb = hex_to_bytes(v)
            except (ValueError, TypeError):
                return False
            leaf = hash_leaf(hasher, keys[i], vb)
        else:
            leaf = defaults[TREE_DEPTH]
        level.append((keys[i], leaf))

    sib_idx = 0
    bit_idx = 0
    d = TREE_DEPTH
    while d > 0:
        depth = d - 1
        nxt: list[tuple[bytes, bytes]] = []
        i = 0
        while i < len(level):
            pfx, h = level[i]
            merge = i + 1 < len(level) and same_prefix(pfx, level[i + 1][0], depth)
            if merge:
                h2 = level[i + 1][1]
                left, right = (h2, h) if get_bit(pfx, depth) else (h, h2)
                nxt.append((pfx, hash_node(hasher, left, right)))
                i += 2
            else:
                is_default = _bitmap_get(bitmap, bit_idx)
                bit_idx += 1
                if is_default:
                    sib = defaults[depth + 1]
                else:
                    if sib_idx >= len(sibs):
                        return False
                    sib = sibs[sib_idx]
                    sib_idx += 1
                    # Canonical: a default sibling must be encoded via the bitmap.
                    if sib == defaults[depth + 1]:
                        return False
                parent = (
                    hash_node(hasher, sib, h)
                    if get_bit(pfx, depth)
                    else hash_node(hasher, h, sib)
                )
                nxt.append((pfx, parent))
                i += 1
        level = nxt
        d -= 1

    if len(level) != 1 or sib_idx != len(sibs):
        return False
    if len(bitmap) != (bit_idx + 7) // 8:
        return False
    for j in range(bit_idx, len(bitmap) * 8):
        if _bitmap_get(bitmap, j):
            return False

    return hmac.compare_digest(level[0][1], root)
