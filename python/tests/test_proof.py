from sparse_merkle.proof import MerkleProof


def test_to_dict_roundtrip():
    proof = MerkleProof(
        key="0x" + "aa" * 32,
        value="0x" + "bb" * 4,
        siblings=["0x" + "cc" * 32],
        bitmap="0x" + "ff" * 32,
    )
    d = proof.to_dict()
    restored = MerkleProof.from_dict(d)
    assert restored == proof


def test_to_dict_non_inclusion():
    proof = MerkleProof(
        key="0x" + "aa" * 32,
        value=None,
        siblings=[],
        bitmap="0x" + "ff" * 32,
    )
    d = proof.to_dict()
    assert d["value"] is None
    restored = MerkleProof.from_dict(d)
    assert restored == proof
