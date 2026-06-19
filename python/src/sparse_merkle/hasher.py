from typing import Protocol
import hashlib

from ._keccak import keccak256


class Hasher(Protocol):
    @property
    def name(self) -> str: ...
    def hash(self, data: bytes) -> bytes: ...


class Sha256Hasher:
    @property
    def name(self) -> str:
        return "sha256"

    def hash(self, data: bytes) -> bytes:
        return hashlib.sha256(data).digest()


class Keccak256Hasher:
    """Keccak-256 (Ethereum/EVM variant) domain, for proofs an EVM bridge or
    Aptos `aptos_hash::keccak256` can verify on-chain."""

    @property
    def name(self) -> str:
        return "keccak256"

    def hash(self, data: bytes) -> bytes:
        return keccak256(data)
