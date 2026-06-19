import { describe, it, expect } from "vitest";
import { Sha256Hasher } from "../src/hasher.js";
import { verify, defaultHashes } from "../src/verify.js";
import { verifyBatch } from "../src/batch.js";
import { bytesToHex } from "../src/proof.js";
import type { MerkleProof } from "../src/proof.js";
import type { BatchProof } from "../src/batch.js";

// Audit regression: a default-empty sibling re-encoded as an explicit sibling
// must NOT yield a second accepting proof (proof uniqueness / canonicality).
describe("canonical encoding (no malleability)", () => {
  const hasher = new Sha256Hasher();
  const defaults = defaultHashes(hasher);
  const root = defaults[0]; // empty-tree root
  const ff = () => new Uint8Array(32).fill(0xff);

  it("single: rejects an explicitly-supplied default sibling", () => {
    const key = bytesToHex(new Uint8Array(32).fill(0x11));
    const canonical: MerkleProof = { key, value: null, siblings: [], bitmap: bytesToHex(ff()) };
    expect(verify(hasher, canonical, root)).toBe(true);

    const bm = ff();
    bm[0] &= 0x7f; // clear depth-0 decision bit
    const malleable: MerkleProof = {
      key,
      value: null,
      siblings: [bytesToHex(defaults[1])],
      bitmap: bytesToHex(bm),
    };
    expect(verify(hasher, malleable, root)).toBe(false);
  });

  it("batch: rejects an explicitly-supplied default sibling", () => {
    const key = bytesToHex(new Uint8Array(32).fill(0x22));
    const canonical: BatchProof = { keys: [key], values: [null], siblings: [], bitmap: bytesToHex(ff()) };
    expect(verifyBatch(hasher, canonical, root)).toBe(true);

    const bm = ff();
    bm[31] &= 0xfe; // clear depth-0 decision bit (last)
    const malleable: BatchProof = {
      keys: [key],
      values: [null],
      siblings: [bytesToHex(defaults[1])],
      bitmap: bytesToHex(bm),
    };
    expect(verifyBatch(hasher, malleable, root)).toBe(false);
  });
});

// Audit regression: verify / verifyBatch are total — any malformed input
// returns false, never throws.
describe("verify is total (never throws)", () => {
  const hasher = new Sha256Hasher();
  const root = new Uint8Array(32);

  it("single: malformed/structurally-invalid input returns false", () => {
    expect(verify(hasher, {} as never, root)).toBe(false);
    expect(verify(hasher, { key: 123, value: null, siblings: null, bitmap: undefined } as never, root)).toBe(false);
    expect(verify(hasher, { key: "0xzz", value: null, siblings: [], bitmap: "0x00" } as never, root)).toBe(false);
  });

  it("batch: malformed/structurally-invalid input returns false", () => {
    expect(verifyBatch(hasher, {} as never, root)).toBe(false);
    expect(verifyBatch(hasher, { keys: null, values: 5, siblings: {}, bitmap: 7 } as never, root)).toBe(false);
  });
});
