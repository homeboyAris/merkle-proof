# Security Model

## What this protects against

| Threat | Mitigation |
|---|---|
| **Forged inclusion proofs** | Proof must reconstruct exact root hash via 256 hash steps. Forging requires a SHA-256 collision. |
| **Forged non-inclusion proofs** | Non-inclusion proof must reconstruct root using default empty-leaf hash at the target path. |
| **Second-preimage attacks** | Domain separation: leaf hash uses prefix `0x00`, internal node uses `0x01`. A leaf cannot be reinterpreted as a node. |
| **Timing side-channels** | All implementations use constant-time hash comparison. Rust: XOR fold. TypeScript: XOR loop. Python: `hmac.compare_digest`. Move: bytewise XOR fold. No early return on mismatch. |
| **Proof malleability** | Canonical encoding enforced. Sibling count must match bitmap exactly. Non-canonical proofs (extra siblings, wrong bitmap) are rejected before any hash computation. |
| **Malformed input DoS** | Root, key, and bitmap must each be exactly 32 bytes; each sibling exactly 32 bytes; sibling count capped at 256. Hex fields are parsed byte-wise; non-ASCII (multi-byte UTF-8) and odd-length input are rejected as invalid, never sliced across a char boundary. `verify()` is **total**: every input returns `true`/`false`, never panics. Proven by 10k-case property fuzzing (`rust/tests/fuzz.rs`) plus deterministic regression cases. |

## What this does NOT protect against

| Non-threat | Why |
|---|---|
| **Access pattern privacy** | An observer can see which paths are queried. Use ORAM if path privacy is required. |
| **Key privacy** | Keys are hashed to derive paths, but the key itself appears in the proof. |
| **Quantum adversaries** | SHA-256 provides 128-bit security against quantum search (Grover). Not post-quantum for collision resistance. |
| **Availability** | This is a data structure, not a service. Denial-of-service is the caller's problem. |

## Constant-time comparison

Each language implements hash comparison without branching on secret data:

- **Rust**: `for i in 0..32 { diff |= a[i] ^ b[i]; } diff == 0`
- **TypeScript**: `for (let i = 0; i < 32; i++) diff |= a[i] ^ b[i]`
- **Python**: `hmac.compare_digest(a, b)` (C-level, constant-time by spec)
- **Move**: `while (i < len) { diff = diff | (a[i] ^ b[i]); i = i + 1 }`

The XOR accumulator ensures every byte is compared regardless of where a difference occurs.

**Scope of this property (be precise).** Proofs and roots are *public* data, so the final root comparison is not protecting a secret; constant-time comparison here is defensive hygiene (and correct behaviour if a caller ever compares a secret-derived digest with these helpers), not a mitigation for a secret-dependent timing channel. The rest of `verify` (the 256-step hash fold) is intentionally and observably data-dependent in running time, which is not a vulnerability, because nothing in a verification is secret.

## Totality

`verify` and `verify_batch` are **total** in all four implementations: any input (malformed hex, wrong lengths, wrong JSON shape, wrong field types) returns `true`/`false` and never panics, throws, or aborts. Rust is total by construction (proven by 10k-case fuzzing); TypeScript and Python wrap the verifier so structurally-malformed input returns `false`; Move returns `false` rather than aborting on attacker-supplied proof data.

## Reporting

Please report security vulnerabilities privately rather than in a public issue.
Use GitHub's [private vulnerability reporting](https://github.com/homeboyAris/merkle-proof/security/advisories/new)
(Security → Report a vulnerability) so a fix can ship before disclosure.

This is research-grade software. It has property tests, differential fuzzing
across four implementations, a Lean 4 formal spec, and has undergone an internal
adversarial audit ([`AUDIT.md`](AUDIT.md)) whose findings are resolved, but it
has **not** undergone an independent third-party security audit. Review it
yourself before relying on it in production.
