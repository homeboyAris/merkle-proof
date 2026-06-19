use sha2::{Digest, Sha256};
use std::sync::OnceLock;

const TREE_DEPTH: usize = 256;
type Hash32 = [u8; 32];
type DefaultsArray = [Hash32; TREE_DEPTH + 1];

pub trait Hasher: Clone + Send + Sync + 'static {
    fn hash(data: &[u8]) -> [u8; 32];
    fn cached_defaults() -> &'static DefaultsArray;
}

fn compute_defaults<H: Hasher>() -> DefaultsArray {
    let mut h = [[0u8; 32]; TREE_DEPTH + 1];
    // EMPTY_PREFIX = 0x02 sentinel — distinct from any leaf input
    h[TREE_DEPTH] = H::hash(&[0x02]);
    for i in (0..TREE_DEPTH).rev() {
        let prev = h[i + 1];
        let mut data = [0u8; 65];
        data[0] = 0x01;
        data[1..33].copy_from_slice(&prev);
        data[33..65].copy_from_slice(&prev);
        h[i] = H::hash(&data);
    }
    h
}

#[derive(Clone)]
pub struct Sha256Hasher;

impl Hasher for Sha256Hasher {
    fn hash(data: &[u8]) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(data);
        h.finalize().into()
    }

    fn cached_defaults() -> &'static DefaultsArray {
        static CELL: OnceLock<DefaultsArray> = OnceLock::new();
        CELL.get_or_init(compute_defaults::<Sha256Hasher>)
    }
}

#[cfg(feature = "keccak")]
#[derive(Clone)]
pub struct Keccak256Hasher;

#[cfg(feature = "keccak")]
impl Hasher for Keccak256Hasher {
    fn hash(data: &[u8]) -> [u8; 32] {
        use sha3::{Digest as _, Keccak256};
        let mut h = Keccak256::new();
        h.update(data);
        h.finalize().into()
    }

    fn cached_defaults() -> &'static DefaultsArray {
        static CELL: OnceLock<DefaultsArray> = OnceLock::new();
        CELL.get_or_init(compute_defaults::<Keccak256Hasher>)
    }
}
