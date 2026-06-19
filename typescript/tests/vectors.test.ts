import { describe, it, expect } from "vitest";
import { readFileSync } from "fs";
import { resolve } from "path";
import { verify } from "../src/verify.js";
import { Sha256Hasher } from "../src/hasher.js";
import { hexToBytes } from "../src/proof.js";
import type { MerkleProof } from "../src/proof.js";

interface TestVector {
  description: string;
  hasher: string;
  tree_state: { key: string; value: string }[];
  operation: string;
  proof: MerkleProof;
  root: string;
  expected: boolean;
}

interface VectorFile {
  version: number;
  vectors: TestVector[];
}

const hasher = new Sha256Hasher();
const vectorDir = resolve(__dirname, "../../vectors");

function loadVectors(name: string): VectorFile {
  const data = readFileSync(resolve(vectorDir, `${name}.json`), "utf-8");
  return JSON.parse(data);
}

function runVectors(name: string) {
  const file = loadVectors(name);
  for (const v of file.vectors) {
    it(v.description, () => {
      const root = hexToBytes(v.root)!;
      const result = verify(hasher, v.proof, root);
      expect(result).toBe(v.expected);
    });
  }
}

describe("basic vectors", () => runVectors("basic"));
describe("non-inclusion vectors", () => runVectors("non_inclusion"));
describe("edge case vectors", () => runVectors("edge_cases"));
describe("adversarial vectors", () => runVectors("adversarial"));
