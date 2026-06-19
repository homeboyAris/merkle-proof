use proptest::prelude::*;
use sparse_merkle::{verify, Sha256Hasher, SparseMerkleTree};

fn make_key(seed: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(seed);
    h.finalize().into()
}

// P1: insert then prove then verify = true — value range 0..64 covers the
// empty-byte leaf case (the cross-language compat bug fixed in Move P1).
proptest! {
    #![proptest_config(ProptestConfig::with_cases(1000))]
    #[test]
    fn verify_insert(seed in proptest::collection::vec(any::<u8>(), 1..64),
                     value in proptest::collection::vec(any::<u8>(), 0..64)) {
        let key = make_key(&seed);
        let mut tree = SparseMerkleTree::<Sha256Hasher>::new();
        tree.insert(key, &value);
        let proof = tree.prove(&key);
        let root = tree.root();
        prop_assert!(verify::<Sha256Hasher>(&proof, &root));
    }
}

// P2: prove absent key → non-inclusion proof verifies
proptest! {
    #![proptest_config(ProptestConfig::with_cases(1000))]
    #[test]
    fn verify_non_member(seed_a in proptest::collection::vec(any::<u8>(), 1..64),
                         seed_b in proptest::collection::vec(any::<u8>(), 1..64),
                         value in proptest::collection::vec(any::<u8>(), 0..64)) {
        let key_a = make_key(&seed_a);
        let key_b = make_key(&seed_b);
        prop_assume!(key_a != key_b);

        let mut tree = SparseMerkleTree::<Sha256Hasher>::new();
        tree.insert(key_a, &value);
        let proof = tree.prove(&key_b);
        prop_assert!(proof.value.is_none());
        prop_assert!(verify::<Sha256Hasher>(&proof, &tree.root()));
    }
}

// P3: tamper proof value → verify = false.
// Empty value: tamper by substituting a non-empty byte.
// Non-empty value: tamper by flipping bit 0 of first byte.
proptest! {
    #![proptest_config(ProptestConfig::with_cases(1000))]
    #[test]
    fn tamper_detected(seed in proptest::collection::vec(any::<u8>(), 1..64),
                       value in proptest::collection::vec(any::<u8>(), 0..64)) {
        let key = make_key(&seed);
        let mut tree = SparseMerkleTree::<Sha256Hasher>::new();
        tree.insert(key, &value);
        let mut proof = tree.prove(&key);
        let root = tree.root();

        let tampered: Vec<u8> = if value.is_empty() {
            vec![0x42]
        } else {
            let mut t = value.clone();
            t[0] ^= 0x01;
            t
        };
        prop_assume!(tampered != value);
        let hex = format!("0x{}", tampered.iter().map(|b| format!("{b:02x}")).collect::<String>());
        proof.value = Some(hex);

        prop_assert!(!verify::<Sha256Hasher>(&proof, &root));
    }
}

// P4: insert order independent
proptest! {
    #![proptest_config(ProptestConfig::with_cases(200))]
    #[test]
    fn insert_order_independent(
        seeds in proptest::collection::vec(proptest::collection::vec(any::<u8>(), 1..32), 2..8)
    ) {
        let pairs: Vec<([u8; 32], Vec<u8>)> = seeds.iter().enumerate()
            .map(|(i, s)| (make_key(s), vec![i as u8; 4]))
            .collect();

        // deduplicate keys
        let mut keys = std::collections::HashSet::new();
        let pairs: Vec<_> = pairs.into_iter().filter(|(k, _)| keys.insert(*k)).collect();
        prop_assume!(pairs.len() >= 2);

        let mut t1 = SparseMerkleTree::<Sha256Hasher>::new();
        for (k, v) in &pairs {
            t1.insert(*k, v);
        }

        let mut t2 = SparseMerkleTree::<Sha256Hasher>::new();
        for (k, v) in pairs.iter().rev() {
            t2.insert(*k, v);
        }

        prop_assert_eq!(t1.root(), t2.root());
    }
}

// P5: each insert changes root
proptest! {
    #![proptest_config(ProptestConfig::with_cases(1000))]
    #[test]
    fn insert_changes_root(seed in proptest::collection::vec(any::<u8>(), 1..64),
                           value in proptest::collection::vec(any::<u8>(), 0..64)) {
        let key = make_key(&seed);
        let mut tree = SparseMerkleTree::<Sha256Hasher>::new();
        let before = tree.root();
        tree.insert(key, &value);
        prop_assert_ne!(tree.root(), before);
    }
}

// P6: verify with wrong root = false
proptest! {
    #![proptest_config(ProptestConfig::with_cases(1000))]
    #[test]
    fn wrong_root_fails(seed in proptest::collection::vec(any::<u8>(), 1..64),
                        value in proptest::collection::vec(any::<u8>(), 0..64),
                        fake_root in proptest::array::uniform32(any::<u8>())) {
        let key = make_key(&seed);
        let mut tree = SparseMerkleTree::<Sha256Hasher>::new();
        tree.insert(key, &value);
        let proof = tree.prove(&key);
        let real_root = tree.root();
        prop_assume!(fake_root != real_root);
        prop_assert!(!verify::<Sha256Hasher>(&proof, &fake_root));
    }
}
