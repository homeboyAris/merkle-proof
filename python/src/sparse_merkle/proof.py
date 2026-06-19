from __future__ import annotations
from dataclasses import dataclass


@dataclass(frozen=True)
class MerkleProof:
    key: str
    value: str | None
    siblings: list[str]
    bitmap: str

    def to_dict(self) -> dict:
        return {
            "key": self.key,
            "value": self.value,
            "siblings": list(self.siblings),
            "bitmap": self.bitmap,
        }

    @classmethod
    def from_dict(cls, d: dict) -> MerkleProof:
        return cls(
            key=d["key"],
            value=d.get("value"),
            siblings=d["siblings"],
            bitmap=d["bitmap"],
        )


_HEX_DIGITS = frozenset("0123456789abcdefABCDEF")


def hex_to_bytes(h: str) -> bytes:
    s = h[2:] if h.startswith("0x") else h
    # Strict, byte-pair hex only. bytes.fromhex() silently skips ASCII
    # whitespace; rejecting it here keeps Python byte-for-byte as strict as the
    # Rust / TypeScript / Move parsers (no cross-implementation divergence).
    if len(s) % 2 != 0 or any(c not in _HEX_DIGITS for c in s):
        raise ValueError("invalid hex")
    return bytes.fromhex(s)


def bytes_to_hex(b: bytes) -> str:
    return "0x" + b.hex()
