from __future__ import annotations
from .hasher import Hasher
from .proof import MerkleProof, bytes_to_hex
from .verify import hash_leaf, hash_node, default_hashes, get_bit


TREE_DEPTH = 256


class _Leaf:
    __slots__ = ("key", "value")
    def __init__(self, key: bytes, value: bytes):
        self.key = key
        self.value = value


class _Internal:
    __slots__ = ("left", "right")
    def __init__(self, left: bytes, right: bytes):
        self.left = left
        self.right = right


class SparseMerkleTree:
    def __init__(self, hasher: Hasher):
        self._hasher = hasher
        self._defaults = default_hashes(hasher)
        self._root = self._defaults[0]
        self._nodes: dict[bytes, _Leaf | _Internal] = {}

    def root(self) -> bytes:
        return self._root

    def insert(self, key: bytes, value: bytes) -> bytes:
        if len(key) != 32:
            raise ValueError(f"key must be 32 bytes, got {len(key)}")
        leaf_hash = hash_leaf(self._hasher, key, value)
        self._nodes[leaf_hash] = _Leaf(key, value)

        path_hashes = [b""] * (TREE_DEPTH + 1)
        path_hashes[TREE_DEPTH] = leaf_hash

        siblings = self._collect_siblings(key)

        for depth in range(TREE_DEPTH - 1, -1, -1):
            sibling = siblings[depth]
            child = path_hashes[depth + 1]

            if get_bit(key, depth):
                left, right = sibling, child
            else:
                left, right = child, sibling

            parent = hash_node(self._hasher, left, right)
            self._nodes[parent] = _Internal(left, right)
            path_hashes[depth] = parent

        self._root = path_hashes[0]
        return self._root

    def get(self, key: bytes) -> bytes | None:
        current = self._root
        for depth in range(TREE_DEPTH):
            if current == self._defaults[depth]:
                return None
            node = self._nodes.get(current)
            if node is None:
                return None
            if isinstance(node, _Leaf):
                return node.value if node.key == key else None
            current = node.right if get_bit(key, depth) else node.left

        node = self._nodes.get(current)
        if isinstance(node, _Leaf) and node.key == key:
            return node.value
        return None

    def prove(self, key: bytes) -> MerkleProof:
        siblings = self._collect_siblings(key)
        proof_siblings: list[str] = []
        bitmap = bytearray(32)

        for depth in range(TREE_DEPTH - 1, -1, -1):
            if siblings[depth] == self._defaults[depth + 1]:
                byte_idx = depth // 8
                bit_idx = 7 - (depth % 8)
                bitmap[byte_idx] |= 1 << bit_idx
            else:
                proof_siblings.append(bytes_to_hex(siblings[depth]))

        value = self.get(key)

        return MerkleProof(
            key=bytes_to_hex(key),
            value=bytes_to_hex(value) if value is not None else None,
            siblings=proof_siblings,
            bitmap=bytes_to_hex(bytes(bitmap)),
        )

    def _collect_siblings(self, key: bytes) -> list[bytes]:
        siblings = [b""] * TREE_DEPTH
        current = self._root

        for depth in range(TREE_DEPTH):
            if current == self._defaults[depth]:
                for d in range(depth, TREE_DEPTH):
                    siblings[d] = self._defaults[d + 1]
                return siblings

            node = self._nodes.get(current)
            if node is None or isinstance(node, _Leaf):
                for d in range(depth, TREE_DEPTH):
                    siblings[d] = self._defaults[d + 1]
                return siblings

            if get_bit(key, depth):
                siblings[depth] = node.left
                current = node.right
            else:
                siblings[depth] = node.right
                current = node.left

        return siblings
