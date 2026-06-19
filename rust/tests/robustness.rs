use sha2::{Digest, Sha256};
use sparse_merkle::{verify, MerkleProof, Sha256Hasher};
use std::time::Instant;

const LEAF_PREFIX: u8 = 0x00;
const INTERNAL_PREFIX: u8 = 0x01;
const EMPTY_PREFIX: u8 = 0x02;
const TREE_DEPTH: usize = 256;
fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().into()
}

fn leaf_hash(key: &[u8], value: &[u8]) -> [u8; 32] {
    let mut data = vec![LEAF_PREFIX];
    data.extend_from_slice(key);
    data.extend_from_slice(value);
    sha256(&data)
}

fn node_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut data = vec![INTERNAL_PREFIX];
    data.extend_from_slice(left);
    data.extend_from_slice(right);
    sha256(&data)
}

fn hex_decode(s: &str) -> Vec<u8> {
    let s = s.strip_prefix("0x").unwrap_or(s);
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn hex_encode(b: &[u8]) -> String {
    let mut s = String::from("0x");
    for byte in b {
        s.push_str(&format!("{byte:02x}"));
    }
    s
}

fn get_bit(key: &[u8], depth: usize) -> bool {
    let byte_idx = depth / 8;
    let bit_idx = 7 - (depth % 8);
    byte_idx < key.len() && (key[byte_idx] >> bit_idx) & 1 == 1
}

fn bitmap_get(bitmap: &[u8], idx: usize) -> bool {
    let byte_idx = idx / 8;
    let bit_idx = 7 - (idx % 8);
    byte_idx < bitmap.len() && (bitmap[byte_idx] >> bit_idx) & 1 == 1
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

// --- 1. Garbage-in: verify() never panics on arbitrary input ---

#[test]
fn garbage_never_panics() {
    let mut rng: u64 = 0xDEAD_BEEF_CAFE_BABE;
    for _ in 0..1000 {
        rng = rng.wrapping_mul(6364136223846793005).wrapping_add(1);
        let size = (rng % 128) as usize + 1;
        let garbage: Vec<u8> = (0..size).map(|j| ((rng >> (j % 8)) & 0xFF) as u8).collect();
        let ghex = hex_encode(&garbage);

        let proof = MerkleProof {
            key: ghex.clone(),
            value: if !rng.is_multiple_of(3) {
                Some(ghex.clone())
            } else {
                None
            },
            siblings: vec![ghex.clone(); (rng % 5) as usize],
            bitmap: ghex,
        };
        let mut fake_root = [0u8; 32];
        let copy_len = garbage.len().min(32);
        fake_root[..copy_len].copy_from_slice(&garbage[..copy_len]);

        assert!(!verify::<Sha256Hasher>(&proof, &fake_root));
    }
}

// --- 1b. Input boundary rejection ---

#[test]
fn rejects_bitmap_shorter_than_32() {
    let proof = MerkleProof {
        key: hex_encode(&[0xaa; 32]),
        value: None,
        siblings: vec![],
        bitmap: hex_encode(&[0xff; 31]),
    };
    assert!(!verify::<Sha256Hasher>(&proof, &[0x01; 32]));
}

#[test]
fn rejects_bitmap_longer_than_32() {
    let proof = MerkleProof {
        key: hex_encode(&[0xaa; 32]),
        value: None,
        siblings: vec![],
        bitmap: hex_encode(&[0xff; 33]),
    };
    assert!(!verify::<Sha256Hasher>(&proof, &[0x01; 32]));
}

#[test]
fn rejects_too_many_siblings() {
    let proof = MerkleProof {
        key: hex_encode(&[0xaa; 32]),
        value: None,
        siblings: vec![hex_encode(&[0xcc; 32]); 257],
        bitmap: hex_encode(&[0x00; 32]),
    };
    assert!(!verify::<Sha256Hasher>(&proof, &[0x01; 32]));
}

#[test]
fn rejects_invalid_hex_key() {
    let proof = MerkleProof {
        key: "0xZZZZ".to_string(),
        value: None,
        siblings: vec![],
        bitmap: hex_encode(&[0xff; 32]),
    };
    assert!(!verify::<Sha256Hasher>(&proof, &[0x01; 32]));
}

#[test]
fn rejects_odd_hex_key() {
    let proof = MerkleProof {
        key: "0xabc".to_string(),
        value: None,
        siblings: vec![],
        bitmap: hex_encode(&[0xff; 32]),
    };
    assert!(!verify::<Sha256Hasher>(&proof, &[0x01; 32]));
}

#[test]
fn rejects_key_shorter_than_32() {
    let proof = MerkleProof {
        key: hex_encode(&[0xaa; 16]),
        value: None,
        siblings: vec![],
        bitmap: hex_encode(&[0xff; 32]),
    };
    assert!(!verify::<Sha256Hasher>(&proof, &[0x01; 32]));
}

#[test]
fn rejects_unicode_in_hex_field() {
    // Regression (found by fuzz.rs): a multi-byte UTF-8 char straddling a hex
    // byte-pair boundary used to panic verify() via `&s[i..i+2]` slicing.
    // "aλb" is bytes [0x61, 0xce, 0xbb, 0x62] — even length, but byte index 2
    // is mid-`λ`, so the old slice panicked. Must now reject cleanly as false.
    let proof = MerkleProof {
        key: format!("0xa{}b", '\u{03bb}'),
        value: None,
        siblings: vec![],
        bitmap: hex_encode(&[0xff; 32]),
    };
    assert!(!verify::<Sha256Hasher>(&proof, &[0x01; 32]));
}

#[test]
fn rejects_sibling_wrong_length() {
    let proof = MerkleProof {
        key: hex_encode(&[0xaa; 32]),
        value: Some(hex_encode(&[0xbb; 8])),
        siblings: vec![hex_encode(&[0xcc; 16])],
        bitmap: hex_encode(&[0x00; 32]),
    };
    assert!(!verify::<Sha256Hasher>(&proof, &[0x01; 32]));
}

// --- 2. Cross-language hash trace: intermediate hashes match ---

#[test]
fn hash_trace_matches() {
    let trace_json = std::fs::read_to_string("../vectors/trace.json").unwrap();
    let trace: serde_json::Value = serde_json::from_str(&trace_json).unwrap();

    let proof_data = &trace["proof"];
    let key_bytes = hex_decode(proof_data["key"].as_str().unwrap());
    let bmp_bytes = hex_decode(proof_data["bitmap"].as_str().unwrap());
    let val_bytes = hex_decode(proof_data["value"].as_str().unwrap());

    let mut defaults = vec![[0u8; 32]; TREE_DEPTH + 1];
    defaults[TREE_DEPTH] = sha256(&[EMPTY_PREFIX]);
    for i in (0..TREE_DEPTH).rev() {
        defaults[i] = node_hash(&defaults[i + 1], &defaults[i + 1]);
    }

    let mut current = leaf_hash(&key_bytes, &val_bytes);
    assert_eq!(
        hex_encode(&current),
        trace["trace"]["leaf_hash"].as_str().unwrap()
    );

    let siblings: Vec<&str> = proof_data["siblings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    let mut sib_idx = 0;

    for depth in (0..TREE_DEPTH).rev() {
        let sibling: [u8; 32] = if bitmap_get(&bmp_bytes, depth) {
            defaults[depth + 1]
        } else {
            let s = hex_decode(siblings[sib_idx]);
            sib_idx += 1;
            s.try_into().unwrap()
        };

        current = if get_bit(&key_bytes, depth) {
            node_hash(&sibling, &current)
        } else {
            node_hash(&current, &sibling)
        };

        let expected = trace["trace"]["steps"][depth].as_str().unwrap();
        assert_eq!(hex_encode(&current), expected, "mismatch at depth {depth}");
    }

    assert_eq!(hex_encode(&current), trace["root"].as_str().unwrap());
}

// --- 3. Timing oracle: ct_eq shows no timing variance by diff position ---

#[test]
fn constant_time_comparison() {
    let a: [u8; 32] = core::array::from_fn(|i| i as u8);
    let mut b_first = a;
    b_first[0] ^= 0x01;
    let mut b_last = a;
    b_last[31] ^= 0x01;

    let n = 50_000;
    let trials = 9;

    for _ in 0..1000 {
        std::hint::black_box(ct_eq(&a, &a));
    }

    // Minimum elapsed over several trials. Scheduler noise only ever ADDS time,
    // so the minimum is the cleanest estimate of the real work and is far more
    // stable on a loaded/CI machine than a single sample.
    let best = |b: &[u8; 32]| -> f64 {
        let mut lo = f64::INFINITY;
        for _ in 0..trials {
            let t0 = Instant::now();
            for _ in 0..n {
                std::hint::black_box(ct_eq(&a, b));
            }
            lo = lo.min(t0.elapsed().as_nanos() as f64);
        }
        lo
    };

    let t_equal = best(&a);
    let t_first = best(&b_first);
    let t_last = best(&b_last);

    let ratio_first = t_first / t_equal;
    let ratio_last = t_last / t_equal;

    // Smoke test for a GROSS timing leak (e.g. an early return on the first
    // differing byte), not a cryptographic constant-time proof — that needs
    // statistical tooling (dudect). A 2x band catches order-of-magnitude
    // divergence while tolerating measurement noise.
    assert!(
        ratio_first > 0.5 && ratio_first < 2.0,
        "first-byte diff timing ratio {ratio_first:.3}"
    );
    assert!(
        ratio_last > 0.5 && ratio_last < 2.0,
        "last-byte diff timing ratio {ratio_last:.3}"
    );
    let fl_ratio = t_first / t_last;
    assert!(
        fl_ratio > 0.5 && fl_ratio < 2.0,
        "first/last ratio {fl_ratio:.3}"
    );
}
