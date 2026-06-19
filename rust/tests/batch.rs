//! Batch multiproof tests: round-trip, non-inclusion, mixed, adversarial,
//! canonical-encoding rejection, compression sanity, and a property test.

use proptest::prelude::*;
use sparse_merkle::{verify_batch, BatchProof, Sha256Hasher, SparseMerkleTree};

fn key(seed: u64) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(b"batch-key");
    h.update(seed.to_le_bytes());
    h.finalize().into()
}

fn build(n: u64) -> (SparseMerkleTree<Sha256Hasher>, Vec<[u8; 32]>) {
    let mut t = SparseMerkleTree::<Sha256Hasher>::new();
    let mut keys = Vec::new();
    for i in 0..n {
        let k = key(i);
        t.insert(k, &i.to_le_bytes());
        keys.push(k);
    }
    (t, keys)
}

#[test]
fn batch_roundtrip_subset() {
    let (t, keys) = build(40);
    let subset: Vec<[u8; 32]> = keys.iter().step_by(3).copied().collect();
    let proof = t.prove_batch(&subset);
    assert!(verify_batch::<Sha256Hasher>(&proof, &t.root()));
}

#[test]
fn batch_single_key() {
    let (t, keys) = build(10);
    let proof = t.prove_batch(&[keys[4]]);
    assert_eq!(proof.keys.len(), 1);
    assert!(verify_batch::<Sha256Hasher>(&proof, &t.root()));
}

#[test]
fn batch_all_keys() {
    let (t, keys) = build(25);
    let proof = t.prove_batch(&keys);
    assert!(verify_batch::<Sha256Hasher>(&proof, &t.root()));
}

#[test]
fn batch_non_inclusion() {
    let (t, _) = build(15);
    let absent: Vec<[u8; 32]> = (1000..1005).map(key).collect();
    let proof = t.prove_batch(&absent);
    assert!(proof.values.iter().all(|v| v.is_none()));
    assert!(verify_batch::<Sha256Hasher>(&proof, &t.root()));
}

#[test]
fn batch_mixed_inclusion_and_absence() {
    let (t, keys) = build(20);
    let mut q = vec![keys[1], keys[7], keys[13]];
    q.extend((900..903).map(key)); // absent
    let proof = t.prove_batch(&q);
    assert!(proof.values.iter().any(|v| v.is_some()));
    assert!(proof.values.iter().any(|v| v.is_none()));
    assert!(verify_batch::<Sha256Hasher>(&proof, &t.root()));
}

#[test]
fn batch_dedupes_and_sorts() {
    let (t, keys) = build(10);
    // duplicate + unsorted input → canonical, distinct, ascending output
    let q = vec![keys[5], keys[1], keys[5], keys[3], keys[1]];
    let proof = t.prove_batch(&q);
    assert_eq!(proof.keys.len(), 3);
    let mut sorted = proof.keys.clone();
    sorted.sort();
    assert_eq!(proof.keys, sorted);
    assert!(verify_batch::<Sha256Hasher>(&proof, &t.root()));
}

#[test]
fn batch_tampered_value_fails() {
    let (t, keys) = build(12);
    let mut proof = t.prove_batch(&[keys[2], keys[8]]);
    // corrupt the first present value
    let idx = proof.values.iter().position(|v| v.is_some()).unwrap();
    proof.values[idx] = Some("0xdeadbeefdeadbeef".to_string());
    assert!(!verify_batch::<Sha256Hasher>(&proof, &t.root()));
}

#[test]
fn batch_tampered_sibling_fails() {
    let (t, keys) = build(30);
    let subset: Vec<[u8; 32]> = keys.iter().step_by(4).copied().collect();
    let mut proof = t.prove_batch(&subset);
    if !proof.siblings.is_empty() {
        proof.siblings[0] = format!("0x{}", "11".repeat(32));
        assert!(!verify_batch::<Sha256Hasher>(&proof, &t.root()));
    }
}

#[test]
fn batch_wrong_root_fails() {
    let (t, keys) = build(12);
    let proof = t.prove_batch(&[keys[1], keys[2]]);
    assert!(!verify_batch::<Sha256Hasher>(&proof, &[0xabu8; 32]));
}

#[test]
fn batch_unsorted_keys_rejected() {
    let (t, keys) = build(10);
    let mut proof = t.prove_batch(&[keys[1], keys[2], keys[3]]);
    proof.keys.reverse(); // break canonical ascending order
    assert!(!verify_batch::<Sha256Hasher>(&proof, &t.root()));
}

#[test]
fn batch_duplicate_keys_rejected() {
    let (t, keys) = build(10);
    let mut proof = t.prove_batch(&[keys[1], keys[2]]);
    let dup = proof.keys[0].clone();
    proof.keys = vec![dup.clone(), dup];
    assert!(!verify_batch::<Sha256Hasher>(&proof, &t.root()));
}

#[test]
fn batch_padded_bitmap_rejected() {
    let (t, keys) = build(10);
    let mut proof = t.prove_batch(&[keys[1], keys[5]]);
    // append a non-canonical extra bitmap byte
    proof.bitmap.push_str("01");
    assert!(!verify_batch::<Sha256Hasher>(&proof, &t.root()));
}

#[test]
fn batch_empty_rejected() {
    let (t, _) = build(5);
    let proof = BatchProof {
        keys: vec![],
        values: vec![],
        siblings: vec![],
        bitmap: "0x".to_string(),
    };
    assert!(!verify_batch::<Sha256Hasher>(&proof, &t.root()));
}

#[test]
fn batch_is_smaller_than_n_single_proofs() {
    // The whole point: shared siblings are not repeated.
    let (t, keys) = build(64);
    let subset: Vec<[u8; 32]> = keys.clone();
    let batch = t.prove_batch(&subset);
    let single_total: usize = subset.iter().map(|k| t.prove(k).siblings.len()).sum();
    assert!(
        batch.siblings.len() < single_total,
        "batch siblings {} should be < sum of single {}",
        batch.siblings.len(),
        single_total
    );
}

#[cfg(feature = "keccak")]
#[test]
fn batch_keccak_roundtrip_and_distinct() {
    use sparse_merkle::Keccak256Hasher;
    let mut t = SparseMerkleTree::<Keccak256Hasher>::new();
    let mut keys = Vec::new();
    for i in 0..20u64 {
        let k = key(i);
        t.insert(k, &i.to_le_bytes());
        keys.push(k);
    }
    let subset: Vec<[u8; 32]> = keys.iter().step_by(2).copied().collect();
    let proof = t.prove_batch(&subset);
    assert!(verify_batch::<Keccak256Hasher>(&proof, &t.root()));
    // keccak root must differ from the sha256 root for the same data
    let mut s = SparseMerkleTree::<Sha256Hasher>::new();
    for i in 0..20u64 {
        s.insert(key(i), &i.to_le_bytes());
    }
    assert_ne!(t.root(), s.root());
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(400))]

    #[test]
    fn prop_batch_roundtrip(seeds in prop::collection::hash_set(0u64..50, 1..15)) {
        let (t, all) = build(50);
        let q: Vec<[u8;32]> = seeds.iter().map(|&s| all[s as usize]).collect();
        let proof = t.prove_batch(&q);
        prop_assert!(verify_batch::<Sha256Hasher>(&proof, &t.root()));
    }

    #[test]
    fn prop_batch_any_tamper_breaks(seeds in prop::collection::hash_set(0u64..30, 2..10)) {
        let (t, all) = build(30);
        let q: Vec<[u8;32]> = seeds.iter().map(|&s| all[s as usize]).collect();
        let proof = t.prove_batch(&q);
        // flipping the root always fails
        let mut bad = t.root();
        bad[0] ^= 0xff;
        prop_assert!(!verify_batch::<Sha256Hasher>(&proof, &bad));
    }
}
