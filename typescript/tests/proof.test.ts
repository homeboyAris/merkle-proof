import { describe, it, expect } from "vitest";
import { ctEq, hexToBytes, bytesToHex } from "../src/proof.js";

describe("ctEq", () => {
  it("equal values return true", () => {
    const a = new Uint8Array(32).fill(0xab);
    expect(ctEq(a, a)).toBe(true);
  });

  it("different values return false", () => {
    const a = new Uint8Array(32).fill(0xab);
    const b = new Uint8Array(32).fill(0xab);
    b[31] = 0xac;
    expect(ctEq(a, b)).toBe(false);
  });

  it("single bit difference detected", () => {
    const a = new Uint8Array(32);
    const b = new Uint8Array(32);
    b[0] = 1;
    expect(ctEq(a, b)).toBe(false);
  });

  it("different lengths return false", () => {
    const a = new Uint8Array(32);
    const b = new Uint8Array(16);
    expect(ctEq(a, b)).toBe(false);
  });
});

describe("hex roundtrip", () => {
  it("bytesToHex then hexToBytes is identity", () => {
    const original = new Uint8Array(32);
    for (let i = 0; i < 32; i++) original[i] = i;
    const hex = bytesToHex(original);
    const restored = hexToBytes(hex)!;
    expect(ctEq(original, restored)).toBe(true);
  });
});
