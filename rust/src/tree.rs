use crate::batch::{pack_bits, same_prefix, BatchProof};
use crate::hasher::Hasher;
use crate::proof::{bytes_to_hex, default_hashes, get_bit, hash_leaf, hash_node, MerkleProof};
use std::collections::HashMap;

const TREE_DEPTH: usize = 256;

#[derive(Clone)]
enum Node {
    Leaf { key: [u8; 32], value: Vec<u8> },
    Internal { left: [u8; 32], right: [u8; 32] },
}

pub struct SparseMerkleTree<H: Hasher> {
    nodes: HashMap<[u8; 32], Node>,
    root: [u8; 32],
    defaults: &'static [[u8; 32]; TREE_DEPTH + 1],
    _hasher: std::marker::PhantomData<H>,
}

impl<H: Hasher> SparseMerkleTree<H> {
    pub fn new() -> Self {
        let defaults = default_hashes::<H>();
        let root = defaults[0];
        Self {
            nodes: HashMap::new(),
            root,
            defaults,
            _hasher: std::marker::PhantomData,
        }
    }

    pub fn root(&self) -> [u8; 32] {
        self.root
    }

    pub fn insert(&mut self, key: [u8; 32], value: &[u8]) -> [u8; 32] {
        let leaf_hash = hash_leaf::<H>(&key, value);
        self.nodes.insert(
            leaf_hash,
            Node::Leaf {
                key,
                value: value.to_vec(),
            },
        );

        let mut path_hashes = vec![[0u8; 32]; TREE_DEPTH + 1];
        path_hashes[TREE_DEPTH] = leaf_hash;

        let siblings = self.collect_siblings(&key);

        for depth in (0..TREE_DEPTH).rev() {
            let sibling = siblings[depth];
            let child = path_hashes[depth + 1];

            let (left, right) = if get_bit(&key, depth) {
                (sibling, child)
            } else {
                (child, sibling)
            };

            let parent = hash_node::<H>(&left, &right);
            self.nodes.insert(parent, Node::Internal { left, right });
            path_hashes[depth] = parent;
        }

        self.root = path_hashes[0];
        self.root
    }

    pub fn get(&self, key: &[u8; 32]) -> Option<Vec<u8>> {
        let mut current = self.root;

        for depth in 0..TREE_DEPTH {
            if current == self.defaults[depth] {
                return None;
            }

            match self.nodes.get(&current) {
                Some(Node::Internal { left, right }) => {
                    current = if get_bit(key, depth) { *right } else { *left };
                }
                Some(Node::Leaf { key: k, value }) => {
                    return if k == key { Some(value.clone()) } else { None };
                }
                None => return None,
            }
        }

        match self.nodes.get(&current) {
            Some(Node::Leaf { key: k, value }) if k == key => Some(value.clone()),
            _ => None,
        }
    }

    pub fn prove(&self, key: &[u8; 32]) -> MerkleProof {
        let siblings = self.collect_siblings(key);

        let mut proof_siblings = Vec::new();
        let mut bitmap = vec![0u8; 32];

        for depth in (0..TREE_DEPTH).rev() {
            if siblings[depth] == self.defaults[depth + 1] {
                let byte_idx = depth / 8;
                let bit_idx = 7 - (depth % 8);
                bitmap[byte_idx] |= 1 << bit_idx;
            } else {
                proof_siblings.push(bytes_to_hex(&siblings[depth]));
            }
        }

        let value = self.get(key).map(|v| bytes_to_hex(&v));

        MerkleProof {
            key: bytes_to_hex(key),
            value,
            siblings: proof_siblings,
            bitmap: bytes_to_hex(&bitmap),
        }
    }

    /// Prove a SET of keys against the current root with a single multiproof.
    /// Keys are sorted + de-duplicated; absent keys become non-inclusion entries.
    /// Output is canonical and byte-identical across conforming implementations.
    pub fn prove_batch(&self, keys: &[[u8; 32]]) -> BatchProof {
        let mut ks: Vec<[u8; 32]> = keys.to_vec();
        ks.sort_unstable();
        ks.dedup();

        let sibs: Vec<Vec<[u8; 32]>> = ks.iter().map(|k| self.collect_siblings(k)).collect();
        let values: Vec<Option<Vec<u8>>> = ks.iter().map(|k| self.get(k)).collect();

        // Each level entry: (representative key index into ks, node hash).
        let mut level: Vec<(usize, [u8; 32])> = ks
            .iter()
            .enumerate()
            .map(|(i, k)| {
                let leaf = match &values[i] {
                    Some(v) => hash_leaf::<H>(k, v),
                    None => self.defaults[TREE_DEPTH],
                };
                (i, leaf)
            })
            .collect();

        let mut siblings_out: Vec<[u8; 32]> = Vec::new();
        let mut bits: Vec<bool> = Vec::new(); // true = default sibling (matches single-proof bitmap)

        let mut d = TREE_DEPTH;
        while d > 0 {
            let depth = d - 1;
            let mut next: Vec<(usize, [u8; 32])> = Vec::with_capacity(level.len());
            let mut i = 0;
            while i < level.len() {
                let (rep, h) = level[i];
                let merge =
                    i + 1 < level.len() && same_prefix(&ks[rep], &ks[level[i + 1].0], depth);
                if merge {
                    let (rep2, h2) = level[i + 1];
                    let (left, right, prep) = if get_bit(&ks[rep], depth) {
                        (h2, h, rep2)
                    } else {
                        (h, h2, rep)
                    };
                    next.push((prep, hash_node::<H>(&left, &right)));
                    i += 2;
                } else {
                    let sib = sibs[rep][depth];
                    if sib == self.defaults[depth + 1] {
                        bits.push(true);
                    } else {
                        bits.push(false);
                        siblings_out.push(sib);
                    }
                    let parent = if get_bit(&ks[rep], depth) {
                        hash_node::<H>(&sib, &h)
                    } else {
                        hash_node::<H>(&h, &sib)
                    };
                    next.push((rep, parent));
                    i += 1;
                }
            }
            level = next;
            d -= 1;
        }

        BatchProof {
            keys: ks.iter().map(|k| bytes_to_hex(k)).collect(),
            values: values
                .iter()
                .map(|v| v.as_ref().map(|x| bytes_to_hex(x)))
                .collect(),
            siblings: siblings_out.iter().map(|s| bytes_to_hex(s)).collect(),
            bitmap: bytes_to_hex(&pack_bits(&bits)),
        }
    }

    fn collect_siblings(&self, key: &[u8; 32]) -> Vec<[u8; 32]> {
        let mut siblings = vec![[0u8; 32]; TREE_DEPTH];
        let mut current = self.root;

        for depth in 0..TREE_DEPTH {
            if current == self.defaults[depth] {
                siblings[depth..TREE_DEPTH]
                    .copy_from_slice(&self.defaults[depth + 1..TREE_DEPTH + 1]);
                break;
            }

            match self.nodes.get(&current) {
                Some(Node::Internal { left, right }) => {
                    if get_bit(key, depth) {
                        siblings[depth] = *left;
                        current = *right;
                    } else {
                        siblings[depth] = *right;
                        current = *left;
                    }
                }
                _ => {
                    siblings[depth..TREE_DEPTH]
                        .copy_from_slice(&self.defaults[depth + 1..TREE_DEPTH + 1]);
                    break;
                }
            }
        }

        siblings
    }

    pub fn entries(&self) -> Vec<([u8; 32], Vec<u8>)> {
        // Traverse reachable nodes from root only — scanning all HashMap nodes
        // would include orphaned leaves left behind by key updates.
        // Hashes absent from self.nodes are default (empty) subtrees; skip them.
        let mut result = Vec::new();
        let mut stack = vec![self.root];
        while let Some(hash) = stack.pop() {
            match self.nodes.get(&hash) {
                Some(Node::Leaf { key, value }) => result.push((*key, value.clone())),
                Some(Node::Internal { left, right }) => {
                    stack.push(*left);
                    stack.push(*right);
                }
                None => {} // empty subtree (default hash) — skip
            }
        }
        result.sort_unstable_by_key(|(k, _)| *k);
        result
    }
}

impl<H: Hasher> Default for SparseMerkleTree<H> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proof::verify;
    use crate::Sha256Hasher;

    fn test_key(byte: u8) -> [u8; 32] {
        let mut k = [0u8; 32];
        k[0] = byte;
        k
    }

    #[test]
    fn empty_tree_has_deterministic_root() {
        let t1 = SparseMerkleTree::<Sha256Hasher>::new();
        let t2 = SparseMerkleTree::<Sha256Hasher>::new();
        assert_eq!(t1.root(), t2.root());
    }

    #[test]
    fn insert_changes_root() {
        let mut tree = SparseMerkleTree::<Sha256Hasher>::new();
        let r0 = tree.root();
        tree.insert(test_key(1), b"hello");
        assert_ne!(tree.root(), r0);
    }

    #[test]
    fn get_returns_inserted_value() {
        let mut tree = SparseMerkleTree::<Sha256Hasher>::new();
        let k = test_key(1);
        tree.insert(k, b"value1");
        assert_eq!(tree.get(&k), Some(b"value1".to_vec()));
    }

    #[test]
    fn get_returns_none_for_absent() {
        let mut tree = SparseMerkleTree::<Sha256Hasher>::new();
        tree.insert(test_key(1), b"value1");
        assert_eq!(tree.get(&test_key(2)), None);
    }

    #[test]
    fn inclusion_proof_verifies() {
        let mut tree = SparseMerkleTree::<Sha256Hasher>::new();
        let k = test_key(0xaa);
        tree.insert(k, b"data");
        let proof = tree.prove(&k);
        let root = tree.root();
        assert!(verify::<Sha256Hasher>(&proof, &root));
    }

    #[test]
    fn non_inclusion_proof_verifies() {
        let mut tree = SparseMerkleTree::<Sha256Hasher>::new();
        tree.insert(test_key(1), b"data");
        let absent = test_key(2);
        let proof = tree.prove(&absent);
        assert!(proof.value.is_none());
        assert!(verify::<Sha256Hasher>(&proof, &tree.root()));
    }

    #[test]
    fn tampered_proof_fails() {
        let mut tree = SparseMerkleTree::<Sha256Hasher>::new();
        let k = test_key(0xaa);
        tree.insert(k, b"data");
        let mut proof = tree.prove(&k);
        proof.value = Some(bytes_to_hex(b"tampered"));
        assert!(!verify::<Sha256Hasher>(&proof, &tree.root()));
    }

    #[test]
    fn wrong_root_fails() {
        let mut tree = SparseMerkleTree::<Sha256Hasher>::new();
        let k = test_key(1);
        tree.insert(k, b"data");
        let proof = tree.prove(&k);
        let wrong_root = [0xffu8; 32];
        assert!(!verify::<Sha256Hasher>(&proof, &wrong_root));
    }

    #[test]
    fn update_value_changes_root() {
        let mut tree = SparseMerkleTree::<Sha256Hasher>::new();
        let k = test_key(1);
        tree.insert(k, b"v1");
        let r1 = tree.root();
        tree.insert(k, b"v2");
        assert_ne!(tree.root(), r1);
        assert_eq!(tree.get(&k), Some(b"v2".to_vec()));
    }

    #[test]
    fn insert_order_independent() {
        let mut t1 = SparseMerkleTree::<Sha256Hasher>::new();
        t1.insert(test_key(1), b"a");
        t1.insert(test_key(2), b"b");
        t1.insert(test_key(3), b"c");

        let mut t2 = SparseMerkleTree::<Sha256Hasher>::new();
        t2.insert(test_key(3), b"c");
        t2.insert(test_key(1), b"a");
        t2.insert(test_key(2), b"b");

        assert_eq!(t1.root(), t2.root());
    }

    #[test]
    fn entries_returns_all_leaves() {
        let mut tree = SparseMerkleTree::<Sha256Hasher>::new();
        tree.insert(test_key(1), b"a");
        tree.insert(test_key(2), b"b");
        tree.insert(test_key(3), b"c");
        let mut entries = tree.entries();
        entries.sort_by_key(|(k, _)| *k);
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0].1, b"a");
        assert_eq!(entries[1].1, b"b");
        assert_eq!(entries[2].1, b"c");
    }

    // Regression: entries() previously scanned all HashMap nodes, returning
    // orphaned leaves from key updates. Now it traverses from root only.
    #[test]
    fn entries_after_update_no_stale_leaf() {
        let mut tree = SparseMerkleTree::<Sha256Hasher>::new();
        let k = test_key(0x42);
        tree.insert(k, b"v1");
        tree.insert(k, b"v2"); // update same key
        let entries = tree.entries();
        assert_eq!(entries.len(), 1, "stale orphan leaf must not appear");
        assert_eq!(entries[0].1, b"v2");
    }

    // Regression for the empty-leaf sentinel collision bug:
    // inserting key=[0;32] value=[0;32] previously left root unchanged (== empty-tree root)
    // and made get() return None.
    #[test]
    fn zero_key_zero_value_does_not_collide_with_sentinel() {
        let mut tree = SparseMerkleTree::<Sha256Hasher>::new();
        let empty_root = tree.root();
        let zero_key = [0u8; 32];
        tree.insert(zero_key, &[0u8; 32]);
        assert_ne!(tree.root(), empty_root, "insertion must change root");
        assert_eq!(tree.get(&zero_key), Some(vec![0u8; 32]));
        let proof = tree.prove(&zero_key);
        assert_eq!(proof.value, Some(crate::proof::bytes_to_hex(&[0u8; 32])));
        assert!(verify::<Sha256Hasher>(&proof, &tree.root()));
    }

    #[test]
    fn multiple_inserts_all_provable() {
        let mut tree = SparseMerkleTree::<Sha256Hasher>::new();
        for i in 0..20u8 {
            tree.insert(test_key(i), &[i; 8]);
        }
        let root = tree.root();
        for i in 0..20u8 {
            let proof = tree.prove(&test_key(i));
            assert!(verify::<Sha256Hasher>(&proof, &root), "failed for key {i}");
        }
    }
}
