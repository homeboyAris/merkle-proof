// Panic-safety fuzzing — stable-toolchain analogue of a cargo-fuzz target
// (plan task 1.5, which required a nightly toolchain).
//
// The contract: `verify()` must NEVER panic. For ANY input — malformed hex,
// odd-length strings, unicode, oversized sibling lists — it must return a
// plain `true`/`false`. A panic fails the test, and proptest shrinks it to a
// minimal reproducer.
//
// This complements the deterministic `robustness.rs` cases (which pin specific
// boundaries) with broad randomized coverage of the parse + validation path.

use proptest::prelude::*;
use sparse_merkle::{verify, MerkleProof, Sha256Hasher};

fn hex(b: &[u8]) -> String {
    format!(
        "0x{}",
        b.iter().map(|x| format!("{x:02x}")).collect::<String>()
    )
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(5000))]

    // Arbitrary strings in every field: invalid hex, odd lengths, unicode,
    // empty. Exercises the hex parser's failure path.
    #[test]
    fn verify_never_panics_on_arbitrary_strings(
        key in ".*",
        has_value in any::<bool>(),
        value in ".*",
        siblings in proptest::collection::vec(".*", 0..300),
        bitmap in ".*",
        root in proptest::array::uniform32(any::<u8>()),
    ) {
        let proof = MerkleProof {
            key,
            value: if has_value { Some(value) } else { None },
            siblings,
            bitmap,
        };
        // Property is total termination with a bool — the result is irrelevant,
        // a panic is the only failure.
        let _ = verify::<Sha256Hasher>(&proof, &root);
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(5000))]

    // Well-formed hex of arbitrary byte length: gets past the parser so the
    // length-validation guards (key==32, bitmap==32, sibling==32, count<=256)
    // are the ones under test.
    #[test]
    fn verify_never_panics_on_arbitrary_hex(
        key in proptest::collection::vec(any::<u8>(), 0..64),
        value in proptest::collection::vec(any::<u8>(), 0..64),
        siblings in proptest::collection::vec(
            proptest::collection::vec(any::<u8>(), 0..64), 0..300),
        bitmap in proptest::collection::vec(any::<u8>(), 0..64),
        has_value in any::<bool>(),
        root in proptest::array::uniform32(any::<u8>()),
    ) {
        let proof = MerkleProof {
            key: hex(&key),
            value: if has_value { Some(hex(&value)) } else { None },
            siblings: siblings.iter().map(|s| hex(s)).collect(),
            bitmap: hex(&bitmap),
        };
        let _ = verify::<Sha256Hasher>(&proof, &root);
    }
}
