pub mod batch;
pub(crate) mod constant_time;
pub mod hasher;
pub mod proof;
pub mod tree;

pub use batch::{verify_batch, BatchProof};
#[cfg(feature = "keccak")]
pub use hasher::Keccak256Hasher;
pub use hasher::{Hasher, Sha256Hasher};
pub use proof::{verify, MerkleProof};
pub use tree::SparseMerkleTree;
