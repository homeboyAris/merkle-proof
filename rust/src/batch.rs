//! Batch multiproofs: one proof for a SET of keys against a single root.
//!
//! A naive batch is N independent proofs — each repeating the shared upper-tree
//! siblings. A multiproof reconstructs the root from all queried leaves at once,
//! supplying only the *frontier* siblings (nodes on the boundary of the queried
//! set that cannot be derived from the queried leaves themselves). Two queried
//! keys that share a path contribute their shared ancestors for free.
//!
//! Encoding is canonical and deterministic, so every conforming implementation
//! (Rust / TypeScript / Python) produces a byte-identical `BatchProof`, and the
//! on-chain Move verifier accepts it. The algorithm: sort keys ascending, then
//! fold level by level from depth 256 to 0. At each level, adjacent nodes that
//! share a parent merge for free; a lone node consumes one *decision bit*
//! (1 = the missing sibling is a default/empty subtree, 0 = it follows in
//! `siblings`). Supports mixed inclusion / non-inclusion in one proof.

use crate::constant_time::ct_eq;
use crate::hasher::Hasher;
use crate::proof::{bitmap_get, default_hashes, get_bit, hash_leaf, hash_node, hex_to_bytes};
use serde::{Deserialize, Serialize};

const TREE_DEPTH: usize = 256;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchProof {
    /// Queried keys, sorted ascending and distinct (canonical).
    pub keys: Vec<String>,
    /// Per-key value; `null` marks a non-inclusion (absence) proof.
    pub values: Vec<Option<String>>,
    /// Frontier siblings, in the order the verifier consumes them.
    pub siblings: Vec<String>,
    /// Packed decision bits (MSB-first): one per lone-node merge, `1` = default.
    pub bitmap: String,
}

/// First `nbits` bits of `a` and `b` are equal (i.e. same depth-`nbits` prefix).
pub(crate) fn same_prefix(a: &[u8; 32], b: &[u8; 32], nbits: usize) -> bool {
    let full = nbits / 8;
    if a[..full] != b[..full] {
        return false;
    }
    let rem = nbits % 8;
    if rem == 0 {
        return true;
    }
    let mask = 0xffu8 << (8 - rem);
    (a[full] & mask) == (b[full] & mask)
}

pub(crate) fn pack_bits(bits: &[bool]) -> Vec<u8> {
    let mut out = vec![0u8; bits.len().div_ceil(8)];
    for (i, &b) in bits.iter().enumerate() {
        if b {
            out[i / 8] |= 1 << (7 - (i % 8));
        }
    }
    out
}

impl BatchProof {
    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).unwrap()
    }
    pub fn from_json(s: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(s)
    }
}

/// Verify a batch multiproof against `root`. Rejects non-canonical encodings
/// (unsorted/duplicate keys, dangling siblings, wrong-length or non-zero-padded
/// bitmap) so a given (key-set, root) admits exactly one accepting proof.
#[must_use]
pub fn verify_batch<H: Hasher>(proof: &BatchProof, root: &[u8; 32]) -> bool {
    let n = proof.keys.len();
    if n == 0 || proof.values.len() != n {
        return false;
    }

    // Parse + enforce strictly-ascending, distinct keys (canonical order).
    let mut keys: Vec<[u8; 32]> = Vec::with_capacity(n);
    for kh in &proof.keys {
        let Some(kb) = hex_to_bytes(kh) else {
            return false;
        };
        if kb.len() != 32 {
            return false;
        }
        let mut k = [0u8; 32];
        k.copy_from_slice(&kb);
        keys.push(k);
    }
    if keys.windows(2).any(|w| w[0] >= w[1]) {
        return false;
    }

    let Some(bitmap) = hex_to_bytes(&proof.bitmap) else {
        return false;
    };
    let mut sibs: Vec<[u8; 32]> = Vec::with_capacity(proof.siblings.len());
    for sh in &proof.siblings {
        let Some(sb) = hex_to_bytes(sh) else {
            return false;
        };
        if sb.len() != 32 {
            return false;
        }
        let mut s = [0u8; 32];
        s.copy_from_slice(&sb);
        sibs.push(s);
    }

    let defaults = default_hashes::<H>();

    // Leaf level: (prefix = full key, hash).
    let mut level: Vec<([u8; 32], [u8; 32])> = Vec::with_capacity(n);
    for (i, key) in keys.iter().enumerate() {
        let leaf = match &proof.values[i] {
            Some(v) => {
                let Some(vb) = hex_to_bytes(v) else {
                    return false;
                };
                hash_leaf::<H>(key, &vb)
            }
            None => defaults[TREE_DEPTH],
        };
        level.push((*key, leaf));
    }

    let mut sib_idx = 0usize;
    let mut bit_idx = 0usize;
    let mut d = TREE_DEPTH;
    while d > 0 {
        let depth = d - 1; // bit that splits children at this level
        let mut next: Vec<([u8; 32], [u8; 32])> = Vec::with_capacity(level.len());
        let mut i = 0;
        while i < level.len() {
            let (pfx, h) = level[i];
            let merge = i + 1 < level.len() && same_prefix(&pfx, &level[i + 1].0, depth);
            if merge {
                let (_, h2) = level[i + 1];
                let (left, right) = if get_bit(&pfx, depth) {
                    (h2, h)
                } else {
                    (h, h2)
                };
                next.push((pfx, hash_node::<H>(&left, &right)));
                i += 2;
            } else {
                let is_default = bitmap_get(&bitmap, bit_idx);
                bit_idx += 1;
                let sib = if is_default {
                    defaults[depth + 1]
                } else {
                    if sib_idx >= sibs.len() {
                        return false;
                    }
                    let s = sibs[sib_idx];
                    sib_idx += 1;
                    // Canonical: a default sibling must be encoded via the
                    // bitmap, never supplied explicitly (proof uniqueness).
                    if s == defaults[depth + 1] {
                        return false;
                    }
                    s
                };
                let parent = if get_bit(&pfx, depth) {
                    hash_node::<H>(&sib, &h)
                } else {
                    hash_node::<H>(&h, &sib)
                };
                next.push((pfx, parent));
                i += 1;
            }
        }
        level = next;
        d -= 1;
    }

    if level.len() != 1 || sib_idx != sibs.len() {
        return false;
    }
    // Canonical bitmap: exactly ceil(decisions/8) bytes, trailing pad bits zero.
    if bitmap.len() != bit_idx.div_ceil(8) {
        return false;
    }
    for j in bit_idx..bitmap.len() * 8 {
        if bitmap_get(&bitmap, j) {
            return false;
        }
    }

    ct_eq(&level[0].1, root)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proof::bytes_to_hex;
    use crate::Sha256Hasher;

    #[test]
    fn rejects_explicit_default_sibling_batch() {
        // Audit finding (canonicality): the batch verifier must reject a default
        // sibling supplied explicitly, so a (key-set, root) admits one proof.
        let defaults = default_hashes::<Sha256Hasher>();
        let root = defaults[0]; // empty-tree root
        let key = [0x22u8; 32];

        // Canonical: single absent key, all siblings default (bitmap-encoded).
        let canonical = BatchProof {
            keys: vec![bytes_to_hex(&key)],
            values: vec![None],
            siblings: vec![],
            bitmap: bytes_to_hex(&[0xffu8; 32]),
        };
        assert!(
            verify_batch::<Sha256Hasher>(&canonical, &root),
            "canonical batch proof must still verify"
        );

        // Malleable: re-encode the depth-0 default decision as an explicit sibling.
        let mut bm = [0xffu8; 32];
        bm[31] &= 0xfe; // clear the last decision bit (depth 0 == decision idx 255)
        let malleable = BatchProof {
            keys: vec![bytes_to_hex(&key)],
            values: vec![None],
            siblings: vec![bytes_to_hex(&defaults[1])],
            bitmap: bytes_to_hex(&bm),
        };
        assert!(
            !verify_batch::<Sha256Hasher>(&malleable, &root),
            "explicit default sibling must be rejected in batch (proof uniqueness)"
        );
    }
}
