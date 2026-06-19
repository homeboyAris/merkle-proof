// Batch multiproof + Keccak cross-language replay (TypeScript).
//
// Replays vectors/batch.json (Rust reference) under BOTH hash domains. For each
// scenario: rebuild the tree from the same ops, regenerate the batch proof, and
// assert it is byte-identical to Rust's, then verify it. Tampered cases must
// fail. This proves the keccak domain and the batch prove/verify paths agree
// byte-for-byte across Rust, TypeScript, and Python.
import { describe, it, expect } from "vitest";
import { readFileSync } from "fs";
import { resolve } from "path";
import { SparseMerkleTree } from "../src/tree.js";
import { Sha256Hasher, Keccak256Hasher, type Hasher } from "../src/hasher.js";
import { verifyBatch, type BatchProof } from "../src/batch.js";
import { hexToBytes, bytesToHex } from "../src/proof.js";

interface Scenario {
  hasher: string;
  seed: number;
  ops: { key: string; value: string }[];
  root: string;
  queries: string[];
  batch_proof: BatchProof;
}

function hasherFor(name: string): Hasher {
  return name === "keccak256" ? new Keccak256Hasher() : new Sha256Hasher();
}

const file = JSON.parse(
  readFileSync(resolve(__dirname, "../../vectors/batch.json"), "utf-8"),
) as { version: number; scenarios: Scenario[] };

describe("batch multiproof + keccak (replay Rust scenarios)", () => {
  it("corpus covers both hash domains", () => {
    const domains = new Set(file.scenarios.map(s => s.hasher));
    expect(domains.has("sha256")).toBe(true);
    expect(domains.has("keccak256")).toBe(true);
    expect(file.scenarios.length).toBeGreaterThanOrEqual(64);
  });

  for (const s of file.scenarios) {
    it(`${s.hasher} scenario ${s.seed} (${s.ops.length} ops, ${s.queries.length} queries)`, () => {
      const hasher = hasherFor(s.hasher);
      const tree = new SparseMerkleTree(hasher);
      for (const op of s.ops) {
        tree.insert(hexToBytes(op.key)!, hexToBytes(op.value)!);
      }
      // keccak vs sha256 must yield the reference root for this domain
      expect(bytesToHex(tree.root())).toBe(s.root);

      const queryKeys = s.queries.map(q => hexToBytes(q)!);
      const regen = tree.proveBatch(queryKeys);
      // byte-identical to the Rust reference batch proof
      expect(regen).toEqual(s.batch_proof);

      const root = hexToBytes(s.root)!;
      expect(verifyBatch(hasher, s.batch_proof, root)).toBe(true);

      // adversarial: corrupting the root must fail
      const badRoot = hexToBytes(s.root)!;
      badRoot[0] ^= 0xff;
      expect(verifyBatch(hasher, s.batch_proof, badRoot)).toBe(false);
    });
  }
});
