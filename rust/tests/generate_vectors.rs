use serde::{Deserialize, Serialize};
use sparse_merkle::{MerkleProof, Sha256Hasher, SparseMerkleTree};
use std::fs;

#[derive(Serialize, Deserialize)]
struct TestVector {
    description: String,
    hasher: String,
    tree_state: Vec<KVPair>,
    operation: String,
    proof: MerkleProof,
    root: String,
    expected: bool,
}

#[derive(Clone, Serialize, Deserialize)]
struct KVPair {
    key: String,
    value: String,
}

#[derive(Serialize, Deserialize)]
struct VectorFile {
    version: u32,
    vectors: Vec<TestVector>,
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

type KVPairs = Vec<([u8; 32], Vec<u8>)>;

fn build_tree(count: u8) -> (SparseMerkleTree<Sha256Hasher>, KVPairs) {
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

fn state_from_pairs(pairs: &[([u8; 32], Vec<u8>)]) -> Vec<KVPair> {
    pairs
        .iter()
        .map(|(k, v)| KVPair {
            key: hex(k),
            value: hex(v),
        })
        .collect()
}

fn inclusion_vector(
    desc: &str,
    tree: &SparseMerkleTree<Sha256Hasher>,
    pairs: &[([u8; 32], Vec<u8>)],
    key_idx: usize,
) -> TestVector {
    let (k, _) = &pairs[key_idx];
    let proof = tree.prove(k);
    TestVector {
        description: desc.to_string(),
        hasher: "sha256".to_string(),
        tree_state: state_from_pairs(pairs),
        operation: "prove_inclusion".to_string(),
        proof,
        root: hex(&tree.root()),
        expected: true,
    }
}

fn non_inclusion_vector(
    desc: &str,
    tree: &SparseMerkleTree<Sha256Hasher>,
    pairs: &[([u8; 32], Vec<u8>)],
    absent_seed: u8,
) -> TestVector {
    let absent = make_key(absent_seed);
    let proof = tree.prove(&absent);
    TestVector {
        description: desc.to_string(),
        hasher: "sha256".to_string(),
        tree_state: state_from_pairs(pairs),
        operation: "prove_non_inclusion".to_string(),
        proof,
        root: hex(&tree.root()),
        expected: true,
    }
}

#[test]
fn generate_basic_vectors() {
    let mut vectors = Vec::new();

    for &count in &[1u8, 2, 4, 8, 16, 32, 64, 100] {
        let (tree, pairs) = build_tree(count);
        vectors.push(inclusion_vector(
            &format!("inclusion proof in {count}-leaf tree"),
            &tree,
            &pairs,
            0,
        ));
        if count > 1 {
            vectors.push(inclusion_vector(
                &format!("inclusion proof for last key in {count}-leaf tree"),
                &tree,
                &pairs,
                (count - 1) as usize,
            ));
        }
    }

    let file = VectorFile {
        version: 1,
        vectors,
    };
    let json = serde_json::to_string_pretty(&file).unwrap();
    fs::write("../vectors/basic.json", json).unwrap();
}

#[test]
fn generate_non_inclusion_vectors() {
    let mut vectors = Vec::new();

    for &count in &[1u8, 2, 4, 8, 16, 32, 64, 100] {
        let (tree, pairs) = build_tree(count);
        vectors.push(non_inclusion_vector(
            &format!("non-inclusion in {count}-leaf tree, absent key"),
            &tree,
            &pairs,
            count + 10,
        ));
    }

    // empty tree non-inclusion
    let empty = SparseMerkleTree::<Sha256Hasher>::new();
    let absent = make_key(42);
    let proof = empty.prove(&absent);
    vectors.push(TestVector {
        description: "non-inclusion in empty tree".to_string(),
        hasher: "sha256".to_string(),
        tree_state: vec![],
        operation: "prove_non_inclusion".to_string(),
        proof,
        root: hex(&empty.root()),
        expected: true,
    });

    // adjacent keys: keys that differ only in last bit
    let mut tree = SparseMerkleTree::<Sha256Hasher>::new();
    let mut k1 = make_key(200);
    k1[31] &= 0xFE; // last bit = 0
    let mut k2 = k1;
    k2[31] |= 0x01; // last bit = 1
    tree.insert(k1, b"left");
    let proof = tree.prove(&k2);
    vectors.push(TestVector {
        description: "non-inclusion for key differing only in last bit".to_string(),
        hasher: "sha256".to_string(),
        tree_state: vec![KVPair {
            key: hex(&k1),
            value: hex(b"left"),
        }],
        operation: "prove_non_inclusion".to_string(),
        proof,
        root: hex(&tree.root()),
        expected: true,
    });

    let file = VectorFile {
        version: 1,
        vectors,
    };
    let json = serde_json::to_string_pretty(&file).unwrap();
    fs::write("../vectors/non_inclusion.json", json).unwrap();
}

#[test]
fn generate_edge_cases() {
    let mut vectors = Vec::new();

    // empty tree root proof
    let empty = SparseMerkleTree::<Sha256Hasher>::new();
    let k = [0u8; 32];
    let proof = empty.prove(&k);
    vectors.push(TestVector {
        description: "proof against empty tree for zero key".to_string(),
        hasher: "sha256".to_string(),
        tree_state: vec![],
        operation: "prove_non_inclusion".to_string(),
        proof,
        root: hex(&empty.root()),
        expected: true,
    });

    // single leaf tree
    let mut tree = SparseMerkleTree::<Sha256Hasher>::new();
    let k = make_key(1);
    tree.insert(k, b"only");
    let proof = tree.prove(&k);
    vectors.push(TestVector {
        description: "single leaf tree, prove the only key".to_string(),
        hasher: "sha256".to_string(),
        tree_state: vec![KVPair {
            key: hex(&k),
            value: hex(b"only"),
        }],
        operation: "prove_inclusion".to_string(),
        proof,
        root: hex(&tree.root()),
        expected: true,
    });

    // value update: insert then overwrite
    let mut tree = SparseMerkleTree::<Sha256Hasher>::new();
    let k = make_key(5);
    tree.insert(k, b"v1");
    tree.insert(k, b"v2");
    let proof = tree.prove(&k);
    vectors.push(TestVector {
        description: "value updated, proof reflects new value".to_string(),
        hasher: "sha256".to_string(),
        tree_state: vec![KVPair {
            key: hex(&k),
            value: hex(b"v2"),
        }],
        operation: "prove_inclusion".to_string(),
        proof,
        root: hex(&tree.root()),
        expected: true,
    });

    // two keys that share a long common prefix
    let mut tree = SparseMerkleTree::<Sha256Hasher>::new();
    let mut k1 = [0u8; 32];
    let mut k2 = [0u8; 32];
    k1[0] = 0x80; // first bit = 1
    k2[0] = 0x80;
    k2[31] = 0x01; // differ only at bit 255
    tree.insert(k1, b"first");
    tree.insert(k2, b"second");
    let proof1 = tree.prove(&k1);
    let proof2 = tree.prove(&k2);
    let state = vec![
        KVPair {
            key: hex(&k1),
            value: hex(b"first"),
        },
        KVPair {
            key: hex(&k2),
            value: hex(b"second"),
        },
    ];
    vectors.push(TestVector {
        description: "two keys sharing 254-bit prefix, prove first".to_string(),
        hasher: "sha256".to_string(),
        tree_state: state.clone(),
        operation: "prove_inclusion".to_string(),
        proof: proof1,
        root: hex(&tree.root()),
        expected: true,
    });
    vectors.push(TestVector {
        description: "two keys sharing 254-bit prefix, prove second".to_string(),
        hasher: "sha256".to_string(),
        tree_state: state,
        operation: "prove_inclusion".to_string(),
        proof: proof2,
        root: hex(&tree.root()),
        expected: true,
    });

    let file = VectorFile {
        version: 1,
        vectors,
    };
    let json = serde_json::to_string_pretty(&file).unwrap();
    fs::write("../vectors/edge_cases.json", json).unwrap();
}

#[test]
fn generate_adversarial_vectors() {
    let mut vectors = Vec::new();

    // build a reference tree
    let (tree, pairs) = build_tree(10);
    let root = tree.root();
    let valid_proof = tree.prove(&pairs[0].0);

    // 1. wrong value
    let mut p = valid_proof.clone();
    p.value = Some(hex(&[0xff; 8]));
    vectors.push(TestVector {
        description: "tampered value".to_string(),
        hasher: "sha256".to_string(),
        tree_state: state_from_pairs(&pairs),
        operation: "verify_invalid".to_string(),
        proof: p,
        root: hex(&root),
        expected: false,
    });

    // 2. wrong root
    vectors.push(TestVector {
        description: "valid proof, wrong root".to_string(),
        hasher: "sha256".to_string(),
        tree_state: state_from_pairs(&pairs),
        operation: "verify_invalid".to_string(),
        proof: valid_proof.clone(),
        root: hex(&[0xee; 32]),
        expected: false,
    });

    // 3. flipped bitmap bit
    let mut p = valid_proof.clone();
    let mut bm = hex_to_bytes(&p.bitmap);
    bm[0] ^= 0x80;
    p.bitmap = hex(&bm);
    vectors.push(TestVector {
        description: "flipped bitmap bit".to_string(),
        hasher: "sha256".to_string(),
        tree_state: state_from_pairs(&pairs),
        operation: "verify_invalid".to_string(),
        proof: p,
        root: hex(&root),
        expected: false,
    });

    // 4. extra sibling appended
    let mut p = valid_proof.clone();
    p.siblings.push(hex(&[0xdd; 32]));
    vectors.push(TestVector {
        description: "extra sibling appended".to_string(),
        hasher: "sha256".to_string(),
        tree_state: state_from_pairs(&pairs),
        operation: "verify_invalid".to_string(),
        proof: p,
        root: hex(&root),
        expected: false,
    });

    // 5. missing sibling
    let mut p = valid_proof.clone();
    if !p.siblings.is_empty() {
        p.siblings.pop();
    }
    vectors.push(TestVector {
        description: "missing last sibling".to_string(),
        hasher: "sha256".to_string(),
        tree_state: state_from_pairs(&pairs),
        operation: "verify_invalid".to_string(),
        proof: p,
        root: hex(&root),
        expected: false,
    });

    // 6. swapped siblings
    let mut p = valid_proof.clone();
    if p.siblings.len() >= 2 {
        let len = p.siblings.len();
        p.siblings.swap(0, len - 1);
    }
    vectors.push(TestVector {
        description: "swapped first and last siblings".to_string(),
        hasher: "sha256".to_string(),
        tree_state: state_from_pairs(&pairs),
        operation: "verify_invalid".to_string(),
        proof: p,
        root: hex(&root),
        expected: false,
    });

    // 7. truncated key
    let mut p = valid_proof.clone();
    p.key = "0xaabb".to_string();
    vectors.push(TestVector {
        description: "truncated key (not 32 bytes)".to_string(),
        hasher: "sha256".to_string(),
        tree_state: state_from_pairs(&pairs),
        operation: "verify_invalid".to_string(),
        proof: p,
        root: hex(&root),
        expected: false,
    });

    // 8. null value for existing key (claim non-inclusion when included)
    let mut p = valid_proof.clone();
    p.value = None;
    vectors.push(TestVector {
        description: "claim non-inclusion for included key".to_string(),
        hasher: "sha256".to_string(),
        tree_state: state_from_pairs(&pairs),
        operation: "verify_invalid".to_string(),
        proof: p,
        root: hex(&root),
        expected: false,
    });

    // 9. all-zero siblings
    let mut p = valid_proof.clone();
    for s in &mut p.siblings {
        *s = hex(&[0u8; 32]);
    }
    vectors.push(TestVector {
        description: "all siblings zeroed".to_string(),
        hasher: "sha256".to_string(),
        tree_state: state_from_pairs(&pairs),
        operation: "verify_invalid".to_string(),
        proof: p,
        root: hex(&root),
        expected: false,
    });

    // 10. valid proof from different tree
    let (tree2, pairs2) = build_tree(5);
    let proof2 = tree2.prove(&pairs2[0].0);
    vectors.push(TestVector {
        description: "proof from different tree applied to wrong root".to_string(),
        hasher: "sha256".to_string(),
        tree_state: state_from_pairs(&pairs),
        operation: "verify_invalid".to_string(),
        proof: proof2,
        root: hex(&root),
        expected: false,
    });

    // 11-20: generate proofs with random corruptions
    for i in 0..10u8 {
        let mut p = valid_proof.clone();
        if !p.siblings.is_empty() {
            let idx = (i as usize) % p.siblings.len();
            let mut sib = hex_to_bytes(&p.siblings[idx]);
            sib[i as usize % 32] ^= 1 << (i % 8);
            p.siblings[idx] = hex(&sib);
        }
        vectors.push(TestVector {
            description: format!("single bit flip in sibling {i}"),
            hasher: "sha256".to_string(),
            tree_state: state_from_pairs(&pairs),
            operation: "verify_invalid".to_string(),
            proof: p,
            root: hex(&root),
            expected: false,
        });
    }

    let file = VectorFile {
        version: 1,
        vectors,
    };
    let json = serde_json::to_string_pretty(&file).unwrap();
    fs::write("../vectors/adversarial.json", json).unwrap();
}

fn hex_to_bytes(s: &str) -> Vec<u8> {
    let s = s.strip_prefix("0x").unwrap_or(s);
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn generate_trace() {
    use sha2::{Digest, Sha256};

    fn sha256(data: &[u8]) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(data);
        h.finalize().into()
    }
    fn t_hash_leaf(key: &[u8; 32], value: &[u8]) -> [u8; 32] {
        let mut d = vec![0x00u8];
        d.extend_from_slice(key);
        d.extend_from_slice(value);
        sha256(&d)
    }
    fn t_hash_node(l: &[u8; 32], r: &[u8; 32]) -> [u8; 32] {
        let mut d = [0u8; 65];
        d[0] = 0x01;
        d[1..33].copy_from_slice(l);
        d[33..65].copy_from_slice(r);
        sha256(&d)
    }
    fn t_hash_empty() -> [u8; 32] {
        sha256(&[0x02])
    }
    fn t_default_hashes() -> Vec<[u8; 32]> {
        let mut h = vec![[0u8; 32]; 257];
        h[256] = t_hash_empty();
        for i in (0..256).rev() {
            h[i] = t_hash_node(&h[i + 1], &h[i + 1]);
        }
        h
    }
    fn t_get_bit(key: &[u8], depth: usize) -> bool {
        (key[depth / 8] >> (7 - (depth % 8))) & 1 == 1
    }

    // 16-leaf tree, trace for the last key (index 15) — same scenario as before.
    let (tree, pairs) = build_tree(16);
    let (key, value) = &pairs[15];
    let proof = tree.prove(key);
    let root = tree.root();

    let defaults = t_default_hashes();
    let bmp_bytes = hex_to_bytes(&proof.bitmap);
    let leaf_hash = t_hash_leaf(key, value);

    let mut current = leaf_hash;
    let mut sib_idx = 0;
    let mut steps: Vec<String> = Vec::with_capacity(256);

    for depth in (0..256usize).rev() {
        let sibling = if (bmp_bytes[depth / 8] >> (7 - (depth % 8))) & 1 == 1 {
            defaults[depth + 1]
        } else {
            let s = hex_to_bytes(&proof.siblings[sib_idx]);
            sib_idx += 1;
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&s);
            arr
        };
        current = if t_get_bit(key, depth) {
            t_hash_node(&sibling, &current)
        } else {
            t_hash_node(&current, &sibling)
        };
        steps.push(hex(&current));
    }
    // steps[i] = hash after processing depth (255-i); reverse so steps[depth] = hash at that depth.
    steps.reverse();

    let trace = serde_json::json!({
        "description": "Intermediate hash trace for cross-language verification",
        "source_vector": "inclusion proof for last key in 16-leaf tree",
        "proof": proof,
        "root": hex(&root),
        "trace": {
            "leaf_hash": hex(&leaf_hash),
            "steps": steps
        }
    });
    fs::write(
        "../vectors/trace.json",
        serde_json::to_string_pretty(&trace).unwrap(),
    )
    .unwrap();
}
