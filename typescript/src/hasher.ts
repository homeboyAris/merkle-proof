import { sha256 } from "@noble/hashes/sha2";
import { keccak_256 } from "@noble/hashes/sha3";

export interface Hasher {
  readonly name: string;
  hash(data: Uint8Array): Uint8Array;
}

export class Sha256Hasher implements Hasher {
  readonly name = "sha256";
  hash(data: Uint8Array): Uint8Array {
    return sha256(data);
  }
}

/** Keccak-256 (Ethereum/EVM variant) domain — proofs verifiable on-chain by an
 *  EVM contract (keccak256 opcode) or Aptos `aptos_hash::keccak256`. */
export class Keccak256Hasher implements Hasher {
  readonly name = "keccak256";
  hash(data: Uint8Array): Uint8Array {
    return keccak_256(data);
  }
}
