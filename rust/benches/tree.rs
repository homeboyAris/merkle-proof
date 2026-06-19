use criterion::{criterion_group, criterion_main, Criterion};
use sparse_merkle::{verify, Sha256Hasher, SparseMerkleTree};

fn make_key(i: u32) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(i.to_be_bytes());
    h.finalize().into()
}

fn build_tree(n: u32) -> SparseMerkleTree<Sha256Hasher> {
    let mut tree = SparseMerkleTree::<Sha256Hasher>::new();
    for i in 0..n {
        tree.insert(make_key(i), &i.to_be_bytes());
    }
    tree
}

fn bench_insert(c: &mut Criterion) {
    let mut group = c.benchmark_group("insert");

    group.bench_function("1K leaves", |b| {
        b.iter(|| build_tree(1_000));
    });

    group.bench_function("10K leaves", |b| {
        b.iter(|| build_tree(10_000));
    });

    group.finish();
}

fn bench_prove(c: &mut Criterion) {
    let mut group = c.benchmark_group("prove");
    let tree_1k = build_tree(1_000);
    let tree_10k = build_tree(10_000);
    let key = make_key(500);

    group.bench_function("in 1K tree", |b| {
        b.iter(|| tree_1k.prove(&key));
    });

    group.bench_function("in 10K tree", |b| {
        b.iter(|| tree_10k.prove(&key));
    });

    group.finish();
}

fn bench_verify(c: &mut Criterion) {
    let mut group = c.benchmark_group("verify");
    let tree = build_tree(10_000);
    let key = make_key(500);
    let proof = tree.prove(&key);
    let root = tree.root();

    group.bench_function("10K tree proof", |b| {
        b.iter(|| verify::<Sha256Hasher>(&proof, &root));
    });

    group.finish();
}

criterion_group!(benches, bench_insert, bench_prove, bench_verify);
criterion_main!(benches);
