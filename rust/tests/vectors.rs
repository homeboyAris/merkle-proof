use serde::Deserialize;
use sparse_merkle::{verify, MerkleProof, Sha256Hasher};

#[derive(Deserialize)]
struct TestVector {
    description: String,
    #[allow(dead_code)]
    hasher: String,
    #[allow(dead_code)]
    tree_state: Vec<KVPair>,
    #[allow(dead_code)]
    operation: String,
    proof: MerkleProof,
    root: String,
    expected: bool,
}

#[derive(Deserialize)]
struct KVPair {
    #[allow(dead_code)]
    key: String,
    #[allow(dead_code)]
    value: String,
}

#[derive(Deserialize)]
struct VectorFile {
    #[allow(dead_code)]
    version: u32,
    vectors: Vec<TestVector>,
}

fn hex_to_32(s: &str) -> [u8; 32] {
    let s = s.strip_prefix("0x").unwrap_or(s);
    let bytes: Vec<u8> = (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&bytes);
    arr
}

fn run_vector_file(path: &str) {
    let data =
        std::fs::read_to_string(path).unwrap_or_else(|_| panic!("missing vector file: {path}"));
    let file: VectorFile = serde_json::from_str(&data).unwrap();

    for v in &file.vectors {
        let root = hex_to_32(&v.root);
        let result = verify::<Sha256Hasher>(&v.proof, &root);
        assert_eq!(
            result, v.expected,
            "FAILED: {} — expected {}, got {}",
            v.description, v.expected, result
        );
    }
}

#[test]
fn basic_vectors() {
    run_vector_file("../vectors/basic.json");
}

#[test]
fn non_inclusion_vectors() {
    run_vector_file("../vectors/non_inclusion.json");
}

#[test]
fn edge_case_vectors() {
    run_vector_file("../vectors/edge_cases.json");
}

#[test]
fn adversarial_vectors() {
    run_vector_file("../vectors/adversarial.json");
}
