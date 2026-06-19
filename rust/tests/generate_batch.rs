// Batch-multiproof + Keccak cross-language corpus generator (Rust reference).
//
// Emits `vectors/batch.json`: randomized scenarios under BOTH hash domains
// (sha256 and keccak256). Each scenario is an insert sequence (building a tree),
// a mixed query set (present + absent keys), the resulting root, and the
// canonical BatchProof. The TypeScript and Python replayers apply the same ops,
// regenerate the batch proof, and assert it is BYTE-IDENTICAL to this reference,
// then verify it. This simultaneously proves (a) the keccak domain matches
// across languages and (b) the batch prove/verify paths agree byte-for-byte.
//
// Gated on the `keccak` feature so the committed corpus always carries both
// domains; regenerate with `cargo test --features keccak --test generate_batch`.
#![cfg(feature = "keccak")]

use serde::Serialize;
use sparse_merkle::{BatchProof, Hasher, Keccak256Hasher, Sha256Hasher, SparseMerkleTree};
use std::collections::BTreeSet;
use std::fs;

const SCENARIOS: u64 = 64;
const KEY_POOL: u64 = 24;

#[derive(Serialize)]
struct Op {
    key: String,
    value: String,
}

#[derive(Serialize)]
struct Scenario {
    hasher: String,
    seed: u64,
    ops: Vec<Op>,
    root: String,
    queries: Vec<String>,
    batch_proof: BatchProof,
}

#[derive(Serialize)]
struct BatchFile {
    version: u32,
    scenarios: Vec<Scenario>,
}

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
    h.update(b"batch-pool");
    h.update(pool_idx.to_le_bytes());
    h.finalize().into()
}

fn gen<H: Hasher>(name: &str, scenarios: &mut Vec<Scenario>) {
    for seed in 0..SCENARIOS {
        let mut rng = SplitMix64(seed.wrapping_mul(0x1000_0000_0000_0001).wrapping_add(7));
        let num_ops = (rng.next() % 20) + 1;

        let mut tree = SparseMerkleTree::<H>::new();
        let mut ops = Vec::new();
        let mut live = BTreeSet::new();
        for _ in 0..num_ops {
            let idx = rng.next() % KEY_POOL;
            let key = key_for(idx);
            // ~12% empty values — covers the cross-language empty-byte leaf path.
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
            live.insert(idx);
        }
        let root = hex(&tree.root());

        // Query set: ~70% present keys, ~30% absent (non-inclusion in the batch).
        let mut qset = BTreeSet::new();
        let qcount = (rng.next() % 8) + 1;
        let live_vec: Vec<u64> = live.iter().copied().collect();
        for _ in 0..qcount {
            let idx = if rng.next() % 10 < 7 && !live_vec.is_empty() {
                live_vec[(rng.next() as usize) % live_vec.len()]
            } else {
                KEY_POOL + 1 + (rng.next() % 8)
            };
            qset.insert(idx);
        }
        let queries: Vec<[u8; 32]> = qset.iter().map(|&i| key_for(i)).collect();
        let proof = tree.prove_batch(&queries);

        scenarios.push(Scenario {
            hasher: name.to_string(),
            seed,
            ops,
            root,
            queries: queries.iter().map(|k| hex(k)).collect(),
            batch_proof: proof,
        });
    }
}

#[test]
fn generate_batch() {
    let mut scenarios = Vec::new();
    gen::<Sha256Hasher>("sha256", &mut scenarios);
    gen::<Keccak256Hasher>("keccak256", &mut scenarios);
    let file = BatchFile {
        version: 1,
        scenarios,
    };
    fs::write(
        "../vectors/batch.json",
        serde_json::to_string(&file).unwrap(),
    )
    .unwrap();
}
