import type { Hasher } from "./hasher.js";
import type { MerkleProof } from "./proof.js";
import { hexToBytes, ctEq } from "./proof.js";

const LEAF_PREFIX = 0x00;
const INTERNAL_PREFIX = 0x01;
const EMPTY_PREFIX = 0x02;
const TREE_DEPTH = 256;
const HASH_SIZE = 32;

function hashLeaf(hasher: Hasher, key: Uint8Array, value: Uint8Array): Uint8Array {
  const data = new Uint8Array(1 + key.length + value.length);
  data[0] = LEAF_PREFIX;
  data.set(key, 1);
  data.set(value, 1 + key.length);
  return hasher.hash(data);
}

function hashEmpty(hasher: Hasher): Uint8Array {
  return hasher.hash(new Uint8Array([EMPTY_PREFIX]));
}

function hashNode(hasher: Hasher, left: Uint8Array, right: Uint8Array): Uint8Array {
  const data = new Uint8Array(1 + HASH_SIZE + HASH_SIZE);
  data[0] = INTERNAL_PREFIX;
  data.set(left, 1);
  data.set(right, 1 + HASH_SIZE);
  return hasher.hash(data);
}

export function defaultHashes(hasher: Hasher): Uint8Array[] {
  const hashes: Uint8Array[] = new Array(TREE_DEPTH + 1);
  hashes[TREE_DEPTH] = hashEmpty(hasher);
  for (let i = TREE_DEPTH - 1; i >= 0; i--) {
    hashes[i] = hashNode(hasher, hashes[i + 1], hashes[i + 1]);
  }
  return hashes;
}

function getBit(key: Uint8Array, depth: number): boolean {
  const byteIdx = Math.floor(depth / 8);
  const bitIdx = 7 - (depth % 8);
  return byteIdx < key.length ? ((key[byteIdx] >> bitIdx) & 1) === 1 : false;
}

function bitmapGet(bitmap: Uint8Array, idx: number): boolean {
  const byteIdx = Math.floor(idx / 8);
  const bitIdx = 7 - (idx % 8);
  return byteIdx < bitmap.length ? ((bitmap[byteIdx] >> bitIdx) & 1) === 1 : false;
}

export function verify(hasher: Hasher, proof: MerkleProof, root: Uint8Array): boolean {
  // Total function: any malformed input returns false, never throws.
  try {
    return verifyImpl(hasher, proof, root);
  } catch {
    return false;
  }
}

function verifyImpl(hasher: Hasher, proof: MerkleProof, root: Uint8Array): boolean {
  if (root.length !== HASH_SIZE) return false;

  const keyBytes = hexToBytes(proof.key);
  if (!keyBytes || keyBytes.length !== HASH_SIZE) return false;

  const bitmapBytes = hexToBytes(proof.bitmap);
  if (!bitmapBytes || bitmapBytes.length !== HASH_SIZE) return false;

  if (proof.siblings.length > TREE_DEPTH) return false;

  const defaults = defaultHashes(hasher);

  let current: Uint8Array;
  if (proof.value !== null) {
    const valBytes = hexToBytes(proof.value);
    if (!valBytes) return false;
    current = hashLeaf(hasher, keyBytes, valBytes);
  } else {
    current = defaults[TREE_DEPTH];
  }

  let sibIdx = 0;
  for (let depth = TREE_DEPTH - 1; depth >= 0; depth--) {
    let sibling: Uint8Array;
    if (bitmapGet(bitmapBytes, depth)) {
      sibling = defaults[depth + 1];
    } else {
      if (sibIdx >= proof.siblings.length) return false;
      const s = hexToBytes(proof.siblings[sibIdx]);
      if (!s || s.length !== HASH_SIZE) return false;
      sibling = s;
      sibIdx++;
      // Canonical: default siblings must be encoded via the bitmap, not listed.
      if (ctEq(sibling, defaults[depth + 1])) return false;
    }

    if (getBit(keyBytes, depth)) {
      current = hashNode(hasher, sibling, current);
    } else {
      current = hashNode(hasher, current, sibling);
    }
  }

  if (sibIdx !== proof.siblings.length) return false;

  return ctEq(current, root);
}

export { hashLeaf, hashNode, getBit };
