import type { Hasher } from "./hasher.js";
import type { MerkleProof } from "./proof.js";
import { bytesToHex } from "./proof.js";
import { defaultHashes, hashLeaf, hashNode, getBit } from "./verify.js";
import type { BatchProof } from "./batch.js";
import { samePrefix, packBits } from "./batch.js";

type Node =
  | { type: "leaf"; key: Uint8Array; value: Uint8Array }
  | { type: "internal"; left: Uint8Array; right: Uint8Array };

const TREE_DEPTH = 256;

export class SparseMerkleTree {
  private nodes = new Map<string, Node>();
  private _root: Uint8Array;
  private defaults: Uint8Array[];
  private hasher: Hasher;

  constructor(hasher: Hasher) {
    this.hasher = hasher;
    this.defaults = defaultHashes(hasher);
    this._root = this.defaults[0];
  }

  root(): Uint8Array {
    return this._root.slice(); // return copy — callers must not mutate internal state
  }

  insert(key: Uint8Array, value: Uint8Array): Uint8Array {
    if (key.length !== 32) throw new Error(`key must be 32 bytes, got ${key.length}`);
    const keyCopy   = key.slice();
    const valueCopy = value.slice();
    const leafHash = hashLeaf(this.hasher, keyCopy, valueCopy);
    this.nodes.set(bytesToHex(leafHash), { type: "leaf", key: keyCopy, value: valueCopy });

    const pathHashes = new Array<Uint8Array>(TREE_DEPTH + 1);
    pathHashes[TREE_DEPTH] = leafHash;

    const siblings = this.collectSiblings(key);

    for (let depth = TREE_DEPTH - 1; depth >= 0; depth--) {
      const sibling = siblings[depth];
      const child = pathHashes[depth + 1];

      let left: Uint8Array, right: Uint8Array;
      if (getBit(key, depth)) {
        left = sibling;
        right = child;
      } else {
        left = child;
        right = sibling;
      }

      const parent = hashNode(this.hasher, left, right);
      this.nodes.set(bytesToHex(parent), { type: "internal", left, right });
      pathHashes[depth] = parent;
    }

    this._root = pathHashes[0];
    return this._root;
  }

  get(key: Uint8Array): Uint8Array | null {
    let current = this._root;

    for (let depth = 0; depth < TREE_DEPTH; depth++) {
      if (bytesToHex(current) === bytesToHex(this.defaults[depth])) return null;

      const node = this.nodes.get(bytesToHex(current));
      if (!node) return null;

      if (node.type === "leaf") {
        return this.arraysEqual(node.key, key) ? node.value : null;
      }

      current = getBit(key, depth) ? node.right : node.left;
    }

    const node = this.nodes.get(bytesToHex(current));
    if (node?.type === "leaf" && this.arraysEqual(node.key, key)) {
      return node.value;
    }
    return null;
  }

  prove(key: Uint8Array): MerkleProof {
    const siblings = this.collectSiblings(key);
    const proofSiblings: string[] = [];
    const bitmap = new Uint8Array(32);

    for (let depth = TREE_DEPTH - 1; depth >= 0; depth--) {
      if (bytesToHex(siblings[depth]) === bytesToHex(this.defaults[depth + 1])) {
        const byteIdx = Math.floor(depth / 8);
        const bitIdx = 7 - (depth % 8);
        bitmap[byteIdx] |= 1 << bitIdx;
      } else {
        proofSiblings.push(bytesToHex(siblings[depth]));
      }
    }

    const value = this.get(key);

    return {
      key: bytesToHex(key),
      value: value ? bytesToHex(value) : null,
      siblings: proofSiblings,
      bitmap: bytesToHex(bitmap),
    };
  }

  /** Prove a SET of keys with one multiproof. Canonical output, byte-identical
   *  to the Rust/Python references. Absent keys become non-inclusion entries. */
  proveBatch(keys: Uint8Array[]): BatchProof {
    const seen = new Set<string>();
    const ks: Uint8Array[] = [];
    for (const k of keys) {
      const h = bytesToHex(k);
      if (!seen.has(h)) {
        seen.add(h);
        ks.push(k);
      }
    }
    ks.sort((a, b) => {
      for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return a[i] - b[i];
      return 0;
    });

    const sibs = ks.map(k => this.collectSiblings(k));
    const values = ks.map(k => this.get(k));

    let level: [number, Uint8Array][] = ks.map((k, i) => {
      const v = values[i];
      const leaf = v !== null ? hashLeaf(this.hasher, k, v) : this.defaults[TREE_DEPTH];
      return [i, leaf];
    });

    const siblingsOut: string[] = [];
    const bits: boolean[] = [];

    for (let d = TREE_DEPTH; d > 0; d--) {
      const depth = d - 1;
      const next: [number, Uint8Array][] = [];
      let i = 0;
      while (i < level.length) {
        const [rep, h] = level[i];
        const merge =
          i + 1 < level.length && samePrefix(ks[rep], ks[level[i + 1][0]], depth);
        if (merge) {
          const [rep2, h2] = level[i + 1];
          let left: Uint8Array, right: Uint8Array, prep: number;
          if (getBit(ks[rep], depth)) {
            left = h2; right = h; prep = rep2;
          } else {
            left = h; right = h2; prep = rep;
          }
          next.push([prep, hashNode(this.hasher, left, right)]);
          i += 2;
        } else {
          const sib = sibs[rep][depth];
          if (this.arraysEqual(sib, this.defaults[depth + 1])) {
            bits.push(true);
          } else {
            bits.push(false);
            siblingsOut.push(bytesToHex(sib));
          }
          const parent = getBit(ks[rep], depth)
            ? hashNode(this.hasher, sib, h)
            : hashNode(this.hasher, h, sib);
          next.push([rep, parent]);
          i += 1;
        }
      }
      level = next;
    }

    return {
      keys: ks.map(k => bytesToHex(k)),
      values: values.map(v => (v !== null ? bytesToHex(v) : null)),
      siblings: siblingsOut,
      bitmap: bytesToHex(packBits(bits)),
    };
  }

  private collectSiblings(key: Uint8Array): Uint8Array[] {
    const siblings = new Array<Uint8Array>(TREE_DEPTH);
    let current = this._root;

    for (let depth = 0; depth < TREE_DEPTH; depth++) {
      if (bytesToHex(current) === bytesToHex(this.defaults[depth])) {
        for (let d = depth; d < TREE_DEPTH; d++) {
          siblings[d] = this.defaults[d + 1];
        }
        return siblings;
      }

      const node = this.nodes.get(bytesToHex(current));
      if (!node || node.type !== "internal") {
        for (let d = depth; d < TREE_DEPTH; d++) {
          siblings[d] = this.defaults[d + 1];
        }
        return siblings;
      }

      if (getBit(key, depth)) {
        siblings[depth] = node.left;
        current = node.right;
      } else {
        siblings[depth] = node.right;
        current = node.left;
      }
    }

    return siblings;
  }

  private arraysEqual(a: Uint8Array, b: Uint8Array): boolean {
    if (a.length !== b.length) return false;
    for (let i = 0; i < a.length; i++) {
      if (a[i] !== b[i]) return false;
    }
    return true;
  }
}
