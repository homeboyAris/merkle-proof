// Cross-verification generator (TypeScript source).
//
// Writes proofs over the SHARED deterministic tree states to
// `vectors/cross_typescript.json`. Inputs are byte-identical to the Rust and
// Python generators:
//   key(seed)   = sha256([seed])
//   value(seed) = [seed; 8]
//   sizes       = [1, 2, 4, 8, 16]
//
// Following the project convention (see rust/tests/generate_vectors.rs), the
// generator runs as a test and rewrites its committed output deterministically.
import { it } from "vitest";
import { writeFileSync } from "fs";
import { resolve } from "path";
import { sha256 } from "@noble/hashes/sha2";
import { SparseMerkleTree } from "../src/tree.js";
import { bytesToHex } from "../src/proof.js";
import type { MerkleProof } from "../src/proof.js";
import { Sha256Hasher } from "../src/hasher.js";

const SIZES = [1, 2, 4, 8, 16];

interface CrossEntry {
  source: string;
  description: string;
  tree_state: { key: string; value: string }[];
  operation: string;
  proof: MerkleProof;
  root: string;
  expected: boolean;
}

const makeKey = (seed: number): Uint8Array => sha256(new Uint8Array([seed]));
const makeValue = (seed: number): Uint8Array => new Uint8Array(8).fill(seed);

function build(count: number): {
  tree: SparseMerkleTree;
  pairs: [Uint8Array, Uint8Array][];
} {
  const tree = new SparseMerkleTree(new Sha256Hasher());
  const pairs: [Uint8Array, Uint8Array][] = [];
  for (let i = 0; i < count; i++) {
    const k = makeKey(i);
    const v = makeValue(i);
    tree.insert(k, v);
    pairs.push([k, v]);
  }
  return { tree, pairs };
}

const stateOf = (pairs: [Uint8Array, Uint8Array][]) =>
  pairs.map(([k, v]) => ({ key: bytesToHex(k), value: bytesToHex(v) }));

it("generate cross-verification vectors (typescript source)", () => {
  const entries: CrossEntry[] = [];

  for (const n of SIZES) {
    const { tree, pairs } = build(n);
    const root = bytesToHex(tree.root());

    entries.push({
      source: "typescript",
      description: `inclusion first key, ${n}-leaf tree`,
      tree_state: stateOf(pairs),
      operation: "prove_inclusion",
      proof: tree.prove(pairs[0][0]),
      root,
      expected: true,
    });

    if (n > 1) {
      entries.push({
        source: "typescript",
        description: `inclusion last key, ${n}-leaf tree`,
        tree_state: stateOf(pairs),
        operation: "prove_inclusion",
        proof: tree.prove(pairs[n - 1][0]),
        root,
        expected: true,
      });
    }

    const absent = makeKey((n + 100) & 0xff);
    entries.push({
      source: "typescript",
      description: `non-inclusion absent key, ${n}-leaf tree`,
      tree_state: stateOf(pairs),
      operation: "prove_non_inclusion",
      proof: tree.prove(absent),
      root,
      expected: true,
    });
  }

  // Empty-value inclusion (P1 fix: cross-impl must agree on empty-byte leaves)
  {
    const { tree: tree3, pairs: pairs3 } = build(3);
    const emptyKey = makeKey(42);
    tree3.insert(emptyKey, new Uint8Array(0));
    const rootEv = bytesToHex(tree3.root());
    const pairsEv = [...pairs3, [emptyKey, new Uint8Array(0)]] as [Uint8Array, Uint8Array][];
    entries.push({
      source: "typescript",
      description: "inclusion empty-value leaf, 4-leaf tree",
      tree_state: stateOf(pairsEv),
      operation: "prove_inclusion",
      proof: tree3.prove(emptyKey),
      root: rootEv,
      expected: true,
    });
  }

  const file = { version: 1, source: "typescript", entries };
  const out = resolve(__dirname, "../../vectors/cross_typescript.json");
  writeFileSync(out, JSON.stringify(file, null, 2) + "\n");
});
