import type { Hasher } from "./hasher.js";
import { hexToBytes, bytesToHex, ctEq } from "./proof.js";
import { defaultHashes, hashLeaf, hashNode, getBit } from "./verify.js";

const TREE_DEPTH = 256;
const HASH_SIZE = 32;

/** Batch multiproof: one proof for a set of keys against a single root.
 *  Mirrors the Rust reference; the encoding is canonical and byte-identical
 *  across implementations. See rust/src/batch.rs for the algorithm contract. */
export interface BatchProof {
  keys: string[];
  values: (string | null)[];
  siblings: string[];
  bitmap: string;
}

/** First `nbits` bits of a and b are equal. */
export function samePrefix(a: Uint8Array, b: Uint8Array, nbits: number): boolean {
  const full = Math.floor(nbits / 8);
  for (let i = 0; i < full; i++) if (a[i] !== b[i]) return false;
  const rem = nbits % 8;
  if (rem === 0) return true;
  const mask = (0xff << (8 - rem)) & 0xff;
  return (a[full] & mask) === (b[full] & mask);
}

export function packBits(bits: boolean[]): Uint8Array {
  const out = new Uint8Array(Math.ceil(bits.length / 8));
  for (let i = 0; i < bits.length; i++) {
    if (bits[i]) out[Math.floor(i / 8)] |= 1 << (7 - (i % 8));
  }
  return out;
}

function bitmapGet(bitmap: Uint8Array, idx: number): boolean {
  const byteIdx = Math.floor(idx / 8);
  const bitIdx = 7 - (idx % 8);
  return byteIdx < bitmap.length ? ((bitmap[byteIdx] >> bitIdx) & 1) === 1 : false;
}

function bytesGe(a: Uint8Array, b: Uint8Array): boolean {
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) return a[i] > b[i];
  }
  return true; // equal
}

export function verifyBatch(hasher: Hasher, proof: BatchProof, root: Uint8Array): boolean {
  // Total function: any malformed input returns false, never throws.
  try {
    return verifyBatchImpl(hasher, proof, root);
  } catch {
    return false;
  }
}

function verifyBatchImpl(hasher: Hasher, proof: BatchProof, root: Uint8Array): boolean {
  const n = proof.keys.length;
  if (n === 0 || proof.values.length !== n) return false;
  if (root.length !== HASH_SIZE) return false;

  const keys: Uint8Array[] = [];
  for (const kh of proof.keys) {
    const kb = hexToBytes(kh);
    if (!kb || kb.length !== HASH_SIZE) return false;
    keys.push(kb);
  }
  for (let i = 1; i < keys.length; i++) {
    if (bytesGe(keys[i - 1], keys[i])) return false; // strictly ascending, distinct
  }

  const bitmap = hexToBytes(proof.bitmap);
  if (!bitmap) return false;
  const sibs: Uint8Array[] = [];
  for (const sh of proof.siblings) {
    const sb = hexToBytes(sh);
    if (!sb || sb.length !== HASH_SIZE) return false;
    sibs.push(sb);
  }

  const defaults = defaultHashes(hasher);

  let level: [Uint8Array, Uint8Array][] = [];
  for (let i = 0; i < n; i++) {
    let leaf: Uint8Array;
    if (proof.values[i] !== null) {
      const vb = hexToBytes(proof.values[i] as string);
      if (!vb) return false;
      leaf = hashLeaf(hasher, keys[i], vb);
    } else {
      leaf = defaults[TREE_DEPTH];
    }
    level.push([keys[i], leaf]);
  }

  let sibIdx = 0;
  let bitIdx = 0;
  for (let d = TREE_DEPTH; d > 0; d--) {
    const depth = d - 1;
    const next: [Uint8Array, Uint8Array][] = [];
    let i = 0;
    while (i < level.length) {
      const [pfx, h] = level[i];
      const merge = i + 1 < level.length && samePrefix(pfx, level[i + 1][0], depth);
      if (merge) {
        const h2 = level[i + 1][1];
        const [left, right] = getBit(pfx, depth) ? [h2, h] : [h, h2];
        next.push([pfx, hashNode(hasher, left, right)]);
        i += 2;
      } else {
        const isDefault = bitmapGet(bitmap, bitIdx);
        bitIdx++;
        let sib: Uint8Array;
        if (isDefault) {
          sib = defaults[depth + 1];
        } else {
          if (sibIdx >= sibs.length) return false;
          sib = sibs[sibIdx++];
          // Canonical: a default sibling must be encoded via the bitmap.
          if (ctEq(sib, defaults[depth + 1])) return false;
        }
        const parent = getBit(pfx, depth)
          ? hashNode(hasher, sib, h)
          : hashNode(hasher, h, sib);
        next.push([pfx, parent]);
        i += 1;
      }
    }
    level = next;
  }

  if (level.length !== 1 || sibIdx !== sibs.length) return false;
  if (bitmap.length !== Math.ceil(bitIdx / 8)) return false;
  for (let j = bitIdx; j < bitmap.length * 8; j++) {
    if (bitmapGet(bitmap, j)) return false;
  }

  return ctEq(level[0][1], root);
}

export { bytesGe, bytesToHex };
