import json
from pathlib import Path
import pytest
from sparse_merkle import Sha256Hasher, verify
from sparse_merkle.proof import MerkleProof, hex_to_bytes

VECTOR_DIR = Path(__file__).parent.parent.parent / "vectors"
HASHER = Sha256Hasher()


def load_vectors(name: str):
    with open(VECTOR_DIR / f"{name}.json") as f:
        data = json.load(f)
    return [(v["description"], v) for v in data["vectors"]]


def run_vector(v: dict):
    proof = MerkleProof.from_dict(v["proof"])
    root = hex_to_bytes(v["root"])
    result = verify(HASHER, proof, root)
    assert result == v["expected"], f"Failed: {v['description']}"


@pytest.mark.parametrize("desc,v", load_vectors("basic"), ids=lambda x: x if isinstance(x, str) else "")
def test_basic(desc, v):
    run_vector(v)


@pytest.mark.parametrize("desc,v", load_vectors("non_inclusion"), ids=lambda x: x if isinstance(x, str) else "")
def test_non_inclusion(desc, v):
    run_vector(v)


@pytest.mark.parametrize("desc,v", load_vectors("edge_cases"), ids=lambda x: x if isinstance(x, str) else "")
def test_edge_cases(desc, v):
    run_vector(v)


@pytest.mark.parametrize("desc,v", load_vectors("adversarial"), ids=lambda x: x if isinstance(x, str) else "")
def test_adversarial(desc, v):
    run_vector(v)
