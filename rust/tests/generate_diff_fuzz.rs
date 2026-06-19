// Differential-fuzz corpus generator (Rust reference).
//
// Emits `vectors/diff_fuzz.json`: 256 randomized scenarios, each a sequence of
// insert operations (with deliberate key collisions, i.e. UPDATES) plus a set
// of inclusion / non-inclusion proofs against the final tree.
//
// The TypeScript and Python replayers (diff_fuzz tests) apply the SAME ordered
// ops and assert their computed root and regenerated proofs are byte-identical
// to this reference. That catches any divergence in the insert/update/prove
// paths that the static cross-verification vectors cannot reach.

use serde::Serialize;
use sparse_merkle::{MerkleProof, Sha256Hasher, SparseMerkleTree};
use std::collections::BTreeSet;
use std::fs;

const SCENARIOS: u64 = 256;
const KEY_POOL: u64 = 12; // small pool => frequent collisions => update path

fn boundary_key(variant: u8) -> [u8; 32] {
    [variant; 32]
}

#[derive(Serialize)]
struct Op {
    key: String,
    value: String,
}

#[derive(Serialize)]
struct ProofCase {
    key: String,
    included: bool,
    proof: MerkleProof,
}

#[derive(Serialize)]
struct Scenario {
    seed: u64,
    ops: Vec<Op>,
    root: String,
    proofs: Vec<ProofCase>,
}

#[derive(Serialize)]
struct DiffFile {
    version: u32,
    scenarios: Vec<Scenario>,
}

// Deterministic, portable PRNG. Same constants reproduce the same stream in
// any language, but only Rust needs it here — the replayers consume the ops.
struct SplitMix64(u64);
impl SplitMix64 {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
}

fn hex(b: &[u8]) -> String {
    format!(
        "0x{}",
        b.iter().map(|x| format!("{x:02x}")).collect::<String>()
    )
}

fn key_for(pool_idx: u64) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(b"diff-key");
    h.update(pool_idx.to_le_bytes());
    h.finalize().into()
}

#[test]
fn generate_diff_fuzz() {
    let mut scenarios = Vec::new();

    for seed in 0..SCENARIOS {
        let mut rng = SplitMix64(seed.wrapping_mul(0x1000_0000_0000_0001).wrapping_add(1));
        let num_ops = (rng.next() % 24) + 1;

        let mut tree = SparseMerkleTree::<Sha256Hasher>::new();
        let mut ops = Vec::new();
        let mut live_keys = BTreeSet::new();

        for _ in 0..num_ops {
            let pool_idx = rng.next() % KEY_POOL;
            let key = key_for(pool_idx);
            // ~12% of ops use an empty value — exercises the cross-language
            // empty-byte leaf path (the bug fixed in Move P1).
            let value: Vec<u8> = if rng.next().is_multiple_of(8) {
                vec![]
            } else {
                (0..8).map(|_| (rng.next() & 0xff) as u8).collect()
            };
            tree.insert(key, &value);
            ops.push(Op {
                key: hex(&key),
                value: hex(&value),
            });
            live_keys.insert(pool_idx);
        }

        // Every 32nd scenario: also insert boundary keys (all-0x00, all-0xff)
        // to exercise path extremes and ensure they round-trip correctly.
        if seed % 32 == 0 {
            for &byte in &[0x00u8, 0xffu8] {
                let bkey = boundary_key(byte);
                let bval: Vec<u8> = if seed % 64 == 0 {
                    vec![]
                } else {
                    vec![byte; 4]
                };
                tree.insert(bkey, &bval);
                ops.push(Op {
                    key: hex(&bkey),
                    value: hex(&bval),
                });
                // boundary keys go into a sentinel pool index beyond KEY_POOL
                live_keys.insert(KEY_POOL + byte as u64);
            }
        }

        let root = hex(&tree.root());

        let mut proofs = Vec::new();
        // inclusion proofs for every key that ended up in the tree
        for &idx in &live_keys {
            let key = if idx >= KEY_POOL {
                boundary_key((idx - KEY_POOL) as u8)
            } else {
                key_for(idx)
            };
            proofs.push(ProofCase {
                key: hex(&key),
                included: true,
                proof: tree.prove(&key),
            });
        }
        // non-inclusion proofs for keys from outside the pool
        for extra in 0..3u64 {
            let idx = KEY_POOL + 1 + extra;
            let key = key_for(idx);
            proofs.push(ProofCase {
                key: hex(&key),
                included: false,
                proof: tree.prove(&key),
            });
        }

        scenarios.push(Scenario {
            seed,
            ops,
            root,
            proofs,
        });
    }

    let file = DiffFile {
        version: 1,
        scenarios,
    };
    let json = serde_json::to_string(&file).unwrap();
    fs::write("../vectors/diff_fuzz.json", json).unwrap();
}
