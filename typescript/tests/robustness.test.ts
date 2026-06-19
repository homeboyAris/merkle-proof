import { describe, it, expect } from "vitest";
import { readFileSync } from "fs";
import { resolve } from "path";
import { verify } from "../src/verify.js";
import { SparseMerkleTree } from "../src/tree.js";
import { Sha256Hasher } from "../src/hasher.js";
import { hexToBytes, bytesToHex, ctEq } from "../src/proof.js";
import { defaultHashes, hashLeaf, hashNode, getBit } from "../src/verify.js";
import type { MerkleProof } from "../src/proof.js";

const hasher = new Sha256Hasher();
const vectorDir = resolve(__dirname, "../../vectors");

// --- 0. Regression tests for API-contract bugs (lightspeed audit 2026-06-06) ---

describe("tree API contract regressions", () => {
  it("insert rejects non-32-byte key", () => {
    const tree = new SparseMerkleTree(hasher);
    expect(() => tree.insert(new Uint8Array(16), new Uint8Array(4))).toThrow("32 bytes");
    expect(() => tree.insert(new Uint8Array(0), new Uint8Array(4))).toThrow("32 bytes");
    expect(() => tree.insert(new Uint8Array(33), new Uint8Array(4))).toThrow("32 bytes");
  });

  it("mutating key buffer after insert does not corrupt prove()", () => {
    const tree = new SparseMerkleTree(hasher);
    const key = new Uint8Array(32).fill(0xab);
    const val = new Uint8Array(8).fill(0x01);
    tree.insert(key, val);
    const root = tree.root();
    key.fill(0x00);  // clobber caller's buffer
    const proof = tree.prove(new Uint8Array(32).fill(0xab));
    expect(verify(hasher, proof, root)).toBe(true);
  });

  it("mutating value buffer after insert does not corrupt prove()", () => {
    const tree = new SparseMerkleTree(hasher);
    const key = new Uint8Array(32).fill(0xcd);
    const val = new Uint8Array(8).fill(0x02);
    tree.insert(key, val);
    const root = tree.root();
    val.fill(0xff);  // clobber caller's buffer
    const proof = tree.prove(key);
    expect(verify(hasher, proof, root)).toBe(true);
  });

  it("mutating the returned root() does not corrupt internal tree state", () => {
    const tree = new SparseMerkleTree(hasher);
    const key = new Uint8Array(32).fill(0x77);
    tree.insert(key, new Uint8Array(4).fill(0x03));
    const root1 = tree.root();
    root1.fill(0x00);  // clobber the returned copy
    const root2 = tree.root();
    expect(root2.every(b => b === 0x00)).toBe(false);
    const proof = tree.prove(key);
    expect(verify(hasher, proof, root2)).toBe(true);
  });
});

// --- 1. Garbage-in: verify() never throws on arbitrary input ---

describe("garbage-in resilience", () => {
  it("verify returns false on 1000 random inputs, never throws", () => {
    let rng = Date.now() >>> 0;
    for (let i = 0; i < 1000; i++) {
      rng = (Math.imul(rng, 1664525) + 1013904223) >>> 0;
      const size = (rng % 128) + 1;
      const garbage = new Uint8Array(size);
      for (let j = 0; j < size; j++) garbage[j] = (rng >> (j % 8)) & 0xff;
      const ghex = bytesToHex(garbage);

      const proof: MerkleProof = {
        key: ghex,
        value: rng % 3 !== 0 ? ghex : null,
        siblings: Array(rng % 5).fill(ghex),
        bitmap: ghex,
      };
      const fakeRoot = new Uint8Array(32);
      fakeRoot.set(garbage.slice(0, Math.min(32, garbage.length)));

      const result = verify(hasher, proof, fakeRoot);
      expect(result).toBe(false);
    }
  });
});

// --- 1b. Input boundary rejection ---

describe("input boundary rejection", () => {
  const validKey = "0x" + "aa".repeat(32);
  const validBitmap = "0x" + "ff".repeat(32);
  const validRoot = new Uint8Array(32).fill(0x01);

  it("rejects root shorter than 32 bytes", () => {
    const proof: MerkleProof = { key: validKey, value: null, siblings: [], bitmap: validBitmap };
    expect(verify(hasher, proof, new Uint8Array(31))).toBe(false);
  });

  it("rejects root longer than 32 bytes", () => {
    const proof: MerkleProof = { key: validKey, value: null, siblings: [], bitmap: validBitmap };
    expect(verify(hasher, proof, new Uint8Array(33))).toBe(false);
  });

  it("rejects empty root", () => {
    const proof: MerkleProof = { key: validKey, value: null, siblings: [], bitmap: validBitmap };
    expect(verify(hasher, proof, new Uint8Array(0))).toBe(false);
  });

  it("rejects bitmap shorter than 32 bytes", () => {
    const proof: MerkleProof = { key: validKey, value: null, siblings: [], bitmap: "0x" + "ff".repeat(31) };
    expect(verify(hasher, proof, validRoot)).toBe(false);
  });

  it("rejects bitmap longer than 32 bytes", () => {
    const proof: MerkleProof = { key: validKey, value: null, siblings: [], bitmap: "0x" + "ff".repeat(33) };
    expect(verify(hasher, proof, validRoot)).toBe(false);
  });

  it("rejects more than 256 siblings", () => {
    const proof: MerkleProof = {
      key: validKey, value: null,
      siblings: Array(257).fill("0x" + "cc".repeat(32)),
      bitmap: "0x" + "00".repeat(32),
    };
    expect(verify(hasher, proof, validRoot)).toBe(false);
  });

  it("rejects invalid hex in key", () => {
    const proof: MerkleProof = { key: "0xZZZZ", value: null, siblings: [], bitmap: validBitmap };
    expect(verify(hasher, proof, validRoot)).toBe(false);
  });

  it("rejects odd-length hex", () => {
    const proof: MerkleProof = { key: "0xabc", value: null, siblings: [], bitmap: validBitmap };
    expect(verify(hasher, proof, validRoot)).toBe(false);
  });
});

// --- 2. Cross-language hash trace: intermediate hashes match ---

describe("cross-language hash trace", () => {
  it("every intermediate hash matches the canonical trace", () => {
    const trace = JSON.parse(readFileSync(resolve(vectorDir, "trace.json"), "utf-8"));
    const proof = trace.proof;

    const keyBytes = hexToBytes(proof.key)!;
    const bitmapBytes = hexToBytes(proof.bitmap)!;
    const valBytes = hexToBytes(proof.value)!;

    const defaults = defaultHashes(hasher);
    let current = hashLeaf(hasher, keyBytes, valBytes);
    expect(bytesToHex(current)).toBe(trace.trace.leaf_hash);

    let sibIdx = 0;
    for (let depth = 255; depth >= 0; depth--) {
      let sibling: Uint8Array;
      const byteIdx = Math.floor(depth / 8);
      const bitIdx = 7 - (depth % 8);
      const isDefault =
        byteIdx < bitmapBytes.length
          ? ((bitmapBytes[byteIdx] >> bitIdx) & 1) === 1
          : false;

      if (isDefault) {
        sibling = defaults[depth + 1];
      } else {
        sibling = hexToBytes(proof.siblings[sibIdx])!;
        sibIdx++;
      }

      if (getBit(keyBytes, depth)) {
        current = hashNode(hasher, sibling, current);
      } else {
        current = hashNode(hasher, current, sibling);
      }

      expect(bytesToHex(current)).toBe(trace.trace.steps[depth]);
    }

    expect(bytesToHex(current)).toBe(trace.root);
  });
});

// --- 3. Timing oracle: ctEq shows no timing variance by diff position ---

describe("constant-time comparison", () => {
  it("equal vs first-byte-diff vs last-byte-diff have similar timing", () => {
    const a = new Uint8Array(32);
    for (let i = 0; i < 32; i++) a[i] = i;

    const bFirst = new Uint8Array(a);
    bFirst[0] ^= 0x01;
    const bLast = new Uint8Array(a);
    bLast[31] ^= 0x01;

    const n = 50_000;
    const trials = 9;

    for (let i = 0; i < 1000; i++) ctEq(a, a);

    // Minimum elapsed over several trials. Scheduler/JIT/GC noise only ever
    // ADDS time, so the minimum is the cleanest estimate of the real work and
    // is far more stable on a loaded/CI machine than a single sample.
    const best = (b: Uint8Array): number => {
      let lo = Infinity;
      for (let t = 0; t < trials; t++) {
        const t0 = performance.now();
        for (let i = 0; i < n; i++) ctEq(a, b);
        lo = Math.min(lo, performance.now() - t0);
      }
      return lo;
    };

    const tEqual = best(a);
    const tFirst = best(bFirst);
    const tLast = best(bLast);

    // Smoke test for a GROSS timing leak (e.g. an early return on the first
    // differing byte), not a cryptographic constant-time proof — that needs
    // statistical tooling (dudect). A 2x band catches order-of-magnitude
    // divergence while tolerating measurement noise.
    expect(tFirst / tEqual).toBeGreaterThan(0.5);
    expect(tFirst / tEqual).toBeLessThan(2.0);
    expect(tLast / tEqual).toBeGreaterThan(0.5);
    expect(tLast / tEqual).toBeLessThan(2.0);
    expect(tFirst / tLast).toBeGreaterThan(0.5);
    expect(tFirst / tLast).toBeLessThan(2.0);
  });
});
