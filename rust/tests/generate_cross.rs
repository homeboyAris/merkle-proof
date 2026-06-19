// Cross-verification generator (Rust source).
//
// Emits proofs over a SHARED, deterministic set of tree states to
// `vectors/cross_rust.json`. The TypeScript and Python generators emit the
// exact same tree states to their own files. Each language then verifies the
// OTHER languages' proofs (see `cross_verify.rs` and siblings), proving that a
// proof PRODUCED by one implementation is accepted by every other one.
//
// The inputs here MUST stay byte-identical to the TS/Python generators:
//   key(seed)   = sha256([seed])
//   value(seed) = [seed; 8]
//   sizes       = [1, 2, 4, 8, 16]

use serde::Serialize;
use sparse_merkle::{MerkleProof, Sha256Hasher, SparseMerkleTree};
use std::fs;

const SIZES: &[u8] = &[1, 2, 4, 8, 16];

type Pairs = Vec<([u8; 32], Vec<u8>)>;

#[derive(Serialize)]
struct KVPair {
    key: String,
    value: String,
}

#[derive(Serialize)]
struct CrossEntry {
    source: String,
    description: String,
    tree_state: Vec<KVPair>,
    operation: String,
    proof: MerkleProof,
    root: String,
    expected: bool,
}

#[derive(Serialize)]
struct CrossFile {
    version: u32,
    source: String,
    entries: Vec<CrossEntry>,
}

fn hex(b: &[u8]) -> String {
    format!(
        "0x{}",
        b.iter().map(|x| format!("{x:02x}")).collect::<String>()
    )
}

fn make_key(seed: u8) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update([seed]);
    h.finalize().into()
}

fn make_value(seed: u8) -> Vec<u8> {
    vec![seed; 8]
}

fn build(count: u8) -> (SparseMerkleTree<Sha256Hasher>, Pairs) {
    let mut tree = SparseMerkleTree::<Sha256Hasher>::new();
    let mut pairs = Vec::new();
    for i in 0..count {
        let k = make_key(i);
        let v = make_value(i);
        tree.insert(k, &v);
        pairs.push((k, v));
    }
    (tree, pairs)
}

fn state(pairs: &[([u8; 32], Vec<u8>)]) -> Vec<KVPair> {
    pairs
        .iter()
        .map(|(k, v)| KVPair {
            key: hex(k),
            value: hex(v),
        })
        .collect()
}

#[test]
fn generate_cross_vectors() {
    let mut entries = Vec::new();

    for &n in SIZES {
        let (tree, pairs) = build(n);
        let root = hex(&tree.root());

        // inclusion: first key
        entries.push(CrossEntry {
            source: "rust".into(),
            description: format!("inclusion first key, {n}-leaf tree"),
            tree_state: state(&pairs),
            operation: "prove_inclusion".into(),
            proof: tree.prove(&pairs[0].0),
            root: root.clone(),
            expected: true,
        });

        // inclusion: last key (skip when it duplicates the first)
        if n > 1 {
            entries.push(CrossEntry {
                source: "rust".into(),
                description: format!("inclusion last key, {n}-leaf tree"),
                tree_state: state(&pairs),
                operation: "prove_inclusion".into(),
                proof: tree.prove(&pairs[(n - 1) as usize].0),
                root: root.clone(),
                expected: true,
            });
        }

        // non-inclusion: a key never inserted
        let absent = make_key(n.wrapping_add(100));
        entries.push(CrossEntry {
            source: "rust".into(),
            description: format!("non-inclusion absent key, {n}-leaf tree"),
            tree_state: state(&pairs),
            operation: "prove_non_inclusion".into(),
            proof: tree.prove(&absent),
            root,
            expected: true,
        });
    }

    let file = CrossFile {
        version: 1,
        source: "rust".into(),
        entries,
    };
    let json = serde_json::to_string_pretty(&file).unwrap();
    fs::write("../vectors/cross_rust.json", json).unwrap();
}
