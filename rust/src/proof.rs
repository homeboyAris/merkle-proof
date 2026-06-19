use crate::constant_time::ct_eq;
use crate::hasher::Hasher;
use serde::{Deserialize, Serialize};

const LEAF_PREFIX: u8 = 0x00;
const INTERNAL_PREFIX: u8 = 0x01;
// Distinct from LEAF_PREFIX so no (key, value) input can equal the empty sentinel.
// Used by hash_empty (test + cross-lang spec parity with python/ts verify); allow keeps
// `cargo check` (no --tests) quiet without dropping the sentinel-collision-fix constant.
#[allow(dead_code)]
const EMPTY_PREFIX: u8 = 0x02;
const TREE_DEPTH: usize = 256;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MerkleProof {
    pub key: String,
    pub value: Option<String>,
    pub siblings: Vec<String>,
    pub bitmap: String,
}

pub(crate) fn hex_to_bytes(s: &str) -> Option<Vec<u8>> {
    let s = s.strip_prefix("0x").unwrap_or(s);
    // Operate on raw bytes, never on char-boundary string slices: a non-ASCII
    // input (multi-byte UTF-8) would make `&s[i..i+2]` panic. Any byte that is
    // not an ASCII hex digit fails `to_digit` and rejects the whole string.
    let bytes = s.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return None;
    }
    bytes
        .chunks_exact(2)
        .map(|pair| {
            let hi = (pair[0] as char).to_digit(16)?;
            let lo = (pair[1] as char).to_digit(16)?;
            Some(((hi << 4) | lo) as u8)
        })
        .collect()
}

pub(crate) fn bytes_to_hex(b: &[u8]) -> String {
    format!(
        "0x{}",
        b.iter().map(|x| format!("{x:02x}")).collect::<String>()
    )
}

#[allow(dead_code)] // test-only use (proof.rs tests) + parity with python/ts verify.hash_empty
pub(crate) fn hash_empty<H: Hasher>() -> [u8; 32] {
    H::hash(&[EMPTY_PREFIX])
}

pub(crate) fn hash_leaf<H: Hasher>(key: &[u8], value: &[u8]) -> [u8; 32] {
    let mut data = Vec::with_capacity(1 + key.len() + value.len());
    data.push(LEAF_PREFIX);
    data.extend_from_slice(key);
    data.extend_from_slice(value);
    H::hash(&data)
}

pub(crate) fn hash_node<H: Hasher>(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut data = [0u8; 65];
    data[0] = INTERNAL_PREFIX;
    data[1..33].copy_from_slice(left);
    data[33..65].copy_from_slice(right);
    H::hash(&data)
}

/// Returns cached default hashes (computed once per hasher type via OnceLock).
pub(crate) fn default_hashes<H: Hasher>() -> &'static [[u8; 32]; TREE_DEPTH + 1] {
    H::cached_defaults()
}

pub(crate) fn get_bit(key: &[u8], depth: usize) -> bool {
    let byte_idx = depth / 8;
    let bit_idx = 7 - (depth % 8);
    if byte_idx < key.len() {
        (key[byte_idx] >> bit_idx) & 1 == 1
    } else {
        false
    }
}

pub(crate) fn bitmap_get(bitmap: &[u8], idx: usize) -> bool {
    let byte_idx = idx / 8;
    let bit_idx = 7 - (idx % 8);
    if byte_idx < bitmap.len() {
        (bitmap[byte_idx] >> bit_idx) & 1 == 1
    } else {
        false
    }
}

#[must_use]
pub fn verify<H: Hasher>(proof: &MerkleProof, root: &[u8; 32]) -> bool {
    let Some(key_bytes) = hex_to_bytes(&proof.key) else {
        return false;
    };
    if key_bytes.len() != 32 {
        return false;
    }

    let Some(bitmap_bytes) = hex_to_bytes(&proof.bitmap) else {
        return false;
    };
    if bitmap_bytes.len() != 32 {
        return false;
    }

    if proof.siblings.len() > TREE_DEPTH {
        return false;
    }

    let defaults = default_hashes::<H>();

    let mut current = match &proof.value {
        Some(val) => {
            let Some(val_bytes) = hex_to_bytes(val) else {
                return false;
            };
            hash_leaf::<H>(&key_bytes, &val_bytes)
        }
        None => defaults[TREE_DEPTH],
    };

    let mut sibling_idx = 0;
    for depth in (0..TREE_DEPTH).rev() {
        let sibling = if bitmap_get(&bitmap_bytes, depth) {
            defaults[depth + 1]
        } else {
            if sibling_idx >= proof.siblings.len() {
                return false;
            }
            let Some(s) = hex_to_bytes(&proof.siblings[sibling_idx]) else {
                return false;
            };
            sibling_idx += 1;
            if s.len() != 32 {
                return false;
            }
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&s);
            // Canonical form: a default-empty sibling MUST be encoded via the
            // bitmap, never supplied explicitly. Rejecting an explicit default
            // makes each (key, value, root) admit exactly one accepting proof.
            if arr == defaults[depth + 1] {
                return false;
            }
            arr
        };

        if get_bit(&key_bytes, depth) {
            current = hash_node::<H>(&sibling, &current);
        } else {
            current = hash_node::<H>(&current, &sibling);
        }
    }

    if sibling_idx != proof.siblings.len() {
        return false;
    }

    ct_eq(&current, root)
}

impl MerkleProof {
    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).unwrap()
    }

    pub fn from_json(s: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Sha256Hasher;

    #[test]
    fn domain_separation_differs() {
        let data = [0xabu8; 32];
        let leaf = hash_leaf::<Sha256Hasher>(&data, &data);
        let node = hash_node::<Sha256Hasher>(&data, &data);
        assert_ne!(leaf, node);
    }

    #[test]
    fn default_hashes_are_deterministic() {
        let a = default_hashes::<Sha256Hasher>();
        let b = default_hashes::<Sha256Hasher>();
        assert_eq!(a, b);
    }

    #[test]
    fn json_roundtrip() {
        let proof = MerkleProof {
            key: format!("0x{}", "aa".repeat(32)),
            value: Some(format!("0x{}", "bb".repeat(32))),
            siblings: vec![format!("0x{}", "cc".repeat(32))],
            bitmap: format!("0x{}", "ff".repeat(32)),
        };
        let decoded = MerkleProof::from_json(&proof.to_json()).unwrap();
        assert_eq!(proof, decoded);
    }

    #[test]
    fn unknown_json_field_rejected() {
        let json = r#"{"key":"0xaa","value":null,"siblings":[],"bitmap":"0xbb","extra":true}"#;
        assert!(MerkleProof::from_json(json).is_err());
    }

    #[test]
    fn empty_leaf_domain_distinct_from_leaf_domain() {
        // hash_empty must differ from hash_leaf([0;32],[0;32]) — the sentinel collision fix.
        let empty = hash_empty::<Sha256Hasher>();
        let zero_leaf = hash_leaf::<Sha256Hasher>(&[0u8; 32], &[0u8; 32]);
        assert_ne!(empty, zero_leaf);
    }

    #[test]
    fn rejects_explicit_default_sibling_single() {
        // Audit finding (canonicality): a default-empty sibling re-encoded as an
        // explicit sibling must NOT yield a second accepting proof.
        let defaults = default_hashes::<Sha256Hasher>();
        let root = defaults[0]; // empty-tree root
        let key = [0x11u8; 32];

        // Canonical non-inclusion proof: every sibling is default (bitmap-encoded).
        let canonical = MerkleProof {
            key: bytes_to_hex(&key),
            value: None,
            siblings: vec![],
            bitmap: bytes_to_hex(&[0xffu8; 32]),
        };
        assert!(
            verify::<Sha256Hasher>(&canonical, &root),
            "canonical proof must still verify"
        );

        // Malleable variant: same fact + same root, but the depth-0 default is
        // supplied explicitly (its bitmap bit cleared). Must be rejected.
        let mut bm = [0xffu8; 32];
        bm[0] &= 0x7f; // clear depth-0 decision bit (idx 0 = MSB of byte 0)
        let malleable = MerkleProof {
            key: bytes_to_hex(&key),
            value: None,
            siblings: vec![bytes_to_hex(&defaults[1])],
            bitmap: bytes_to_hex(&bm),
        };
        assert!(
            !verify::<Sha256Hasher>(&malleable, &root),
            "explicit default sibling must be rejected (proof uniqueness)"
        );
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(2000))]

        // Generalized malleability: for random trees, the canonical proof must
        // verify, and re-encoding ANY default-marked level as an explicit
        // sibling must be rejected. Turns the single hand-built regression into
        // thousands of randomized cases over varied tree shapes and query keys.
        #[test]
        fn malleable_single_proof_always_rejected(
            keys in proptest::collection::vec(proptest::array::uniform32(proptest::prelude::any::<u8>()), 1..8),
            query in proptest::array::uniform32(proptest::prelude::any::<u8>()),
        ) {
            use crate::SparseMerkleTree;
            let defaults = default_hashes::<Sha256Hasher>();
            let mut tree = SparseMerkleTree::<Sha256Hasher>::new();
            for k in &keys {
                tree.insert(*k, b"v");
            }
            let root = tree.root();
            let proof = tree.prove(&query);
            proptest::prop_assert!(verify::<Sha256Hasher>(&proof, &root), "canonical proof must verify");

            let bm = hex_to_bytes(&proof.bitmap).unwrap();
            for d in (0..TREE_DEPTH).rev() {
                if bitmap_get(&bm, d) {
                    // malleable variant: clear depth-d's bit, splice defaults[d+1]
                    // into the siblings list at its consume position.
                    let mut nb = bm.clone();
                    nb[d / 8] &= !(1u8 << (7 - (d % 8)));
                    let pos = (d + 1..TREE_DEPTH).filter(|&dd| !bitmap_get(&bm, dd)).count();
                    let mut sibs = proof.siblings.clone();
                    sibs.insert(pos, bytes_to_hex(&defaults[d + 1]));
                    let mal = MerkleProof {
                        key: proof.key.clone(),
                        value: proof.value.clone(),
                        siblings: sibs,
                        bitmap: bytes_to_hex(&nb),
                    };
                    proptest::prop_assert!(
                        !verify::<Sha256Hasher>(&mal, &root),
                        "malleable variant (depth {d}) must be rejected"
                    );
                    break; // first (highest) default level suffices; randomness covers the rest
                }
            }
        }
    }

    #[test]
    fn get_bit_works() {
        let mut key = [0u8; 32];
        key[0] = 0b10110000;
        assert!(get_bit(&key, 0));
        assert!(!get_bit(&key, 1));
        assert!(get_bit(&key, 2));
        assert!(get_bit(&key, 3));
        assert!(!get_bit(&key, 4));
    }
}
