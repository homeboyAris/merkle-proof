import { describe, it, expect } from "vitest";
import * as fc from "fast-check";
import { sha256 } from "@noble/hashes/sha2";
import { SparseMerkleTree } from "../src/tree.js";
import { Sha256Hasher } from "../src/hasher.js";
import { verify } from "../src/verify.js";
import { bytesToHex } from "../src/proof.js";

const hasher = new Sha256Hasher();

function makeKey(seed: Uint8Array): Uint8Array {
  return sha256(seed);
}

describe("property tests", () => {
  it("P1: insert then prove then verify = true", () => {
    fc.assert(
      fc.property(
        fc.uint8Array({ minLength: 1, maxLength: 64 }),
        fc.uint8Array({ minLength: 0, maxLength: 64 }),
        (seed, value) => {
          const key = makeKey(seed);
          const tree = new SparseMerkleTree(hasher);
          tree.insert(key, value);
          const proof = tree.prove(key);
          return verify(hasher, proof, tree.root());
        }
      ),
      { numRuns: 500 }
    );
  });

  it("P2: absent key → non-inclusion proof verifies", () => {
    fc.assert(
      fc.property(
        fc.uint8Array({ minLength: 1, maxLength: 64 }),
        fc.uint8Array({ minLength: 1, maxLength: 64 }),
        fc.uint8Array({ minLength: 0, maxLength: 64 }),
        (seedA, seedB, value) => {
          const keyA = makeKey(seedA);
          const keyB = makeKey(seedB);
          if (bytesToHex(keyA) === bytesToHex(keyB)) return true;

          const tree = new SparseMerkleTree(hasher);
          tree.insert(keyA, value);
          const proof = tree.prove(keyB);
          return proof.value === null && verify(hasher, proof, tree.root());
        }
      ),
      { numRuns: 500 }
    );
  });

  it("P3: tampered value → verify = false", () => {
    fc.assert(
      fc.property(
        fc.uint8Array({ minLength: 1, maxLength: 64 }),
        fc.uint8Array({ minLength: 0, maxLength: 64 }),
        (seed, value) => {
          const key = makeKey(seed);
          const tree = new SparseMerkleTree(hasher);
          tree.insert(key, value);
          const proof = tree.prove(key);
          // empty value: tamper by adding a byte; non-empty: flip bit 0
          const tampered = value.length === 0
            ? new Uint8Array([0x42])
            : (() => { const t = new Uint8Array(value); t[0] ^= 0x01; return t; })();
          proof.value = bytesToHex(tampered);
          return !verify(hasher, proof, tree.root());
        }
      ),
      { numRuns: 500 }
    );
  });

  it("P4: insert order independent", () => {
    fc.assert(
      fc.property(
        fc.array(fc.uint8Array({ minLength: 1, maxLength: 32 }), { minLength: 2, maxLength: 6 }),
        (seeds) => {
          const pairs = [...new Map(seeds.map((s, i) => [bytesToHex(makeKey(s)), { key: makeKey(s), val: new Uint8Array([i]) }])).values()];
          if (pairs.length < 2) return true;

          const t1 = new SparseMerkleTree(hasher);
          for (const { key, val } of pairs) t1.insert(key, val);

          const t2 = new SparseMerkleTree(hasher);
          for (const { key, val } of [...pairs].reverse()) t2.insert(key, val);

          return bytesToHex(t1.root()) === bytesToHex(t2.root());
        }
      ),
      { numRuns: 200 }
    );
  });

  it("P5: each insert changes root", () => {
    fc.assert(
      fc.property(
        fc.uint8Array({ minLength: 1, maxLength: 64 }),
        fc.uint8Array({ minLength: 1, maxLength: 64 }),
        (seed, value) => {
          const key = makeKey(seed);
          const tree = new SparseMerkleTree(hasher);
          const before = bytesToHex(tree.root());
          tree.insert(key, value);
          return bytesToHex(tree.root()) !== before;
        }
      ),
      { numRuns: 500 }
    );
  });

  it("P6: wrong root → verify = false", () => {
    fc.assert(
      fc.property(
        fc.uint8Array({ minLength: 1, maxLength: 64 }),
        fc.uint8Array({ minLength: 1, maxLength: 64 }),
        fc.uint8Array({ minLength: 32, maxLength: 32 }),
        (seed, value, fakeRoot) => {
          const key = makeKey(seed);
          const tree = new SparseMerkleTree(hasher);
          tree.insert(key, value);
          const proof = tree.prove(key);
          if (bytesToHex(tree.root()) === bytesToHex(fakeRoot)) return true;
          return !verify(hasher, proof, fakeRoot);
        }
      ),
      { numRuns: 500 }
    );
  });
});
