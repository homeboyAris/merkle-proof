# Deploy: `sparse_merkle` Move verifier

## What deploys

A **verify-only library** module `sparse_merkle::sparse_merkle`, with no `entry`
functions, no stored state, no admin/capabilities. Other Move modules import it
and call its `public fun`s:

| Function | Purpose |
|---|---|
| `verify(proof, root)` / `verify_keccak(...)` | single inclusion / non-inclusion proof, SHA-256 / Keccak-256 |
| `verify_batch(proof, root)` / `verify_batch_keccak(...)` | batch multiproof (a key SET), both domains |
| `new_proof(...)` / `new_batch_proof(...)` | construct a proof struct from off-chain data |

Because there are no `entry` functions, "deploy" = `aptos move publish` to make
the library callable on-chain; there is nothing to initialize and no privileged
state to guard. The verifier is a pure trust boundary: it lets any on-chain
caller confirm that an off-chain prover did not equivocate about committed state.

## Verified state (why it's ready)

- All Move unit tests pass: `aptos move test` → **15/15** (single + batch, SHA-256 + Keccak-256, canonical-order rejection, explicit-default-sibling rejection).
- The proofs it accepts are **byte-identical** to those produced off-chain by the Rust / TypeScript / Python implementations (corpus `../vectors/batch.json`, replayed in CI).

An earlier build was exercised on Aptos **testnet** (off-chain Rust/TS/Python
batch proofs accepted by the deployed verifier under both hash domains; a
tampered root returned `false`). That run is **not** reproduced in CI, there is
**no** mainnet deployment, and the module is unaudited. See
[`../SECURITY.md`](../SECURITY.md). The authoritative, reproducible guarantee is
the local test suite (`aptos move test` → 15/15) plus the cross-language
byte-identical corpus replayed in CI.

## Prerequisites

1. `aptos` CLI on PATH.
2. A funded account on your target network:
   `aptos init --network testnet --profile testnet`, then fund it at the faucet.
3. The deployer address (the named address `sparse_merkle` resolves to it).

## Deploy (gated)

```bash
cd move
./deploy.sh                                   # SAFE: runs tests + prints the plan, no chain
./deploy.sh --publish --addr=0x<deployer> --profile=testnet --network=testnet
```

`deploy.sh` runs the test gate first and refuses to publish without `--addr`.
The `--publish` step is the only chain-touching action and is opt-in. Publishing
is irreversible and costs gas.

## After publish

Import from a consuming module:

```move
use sparse_merkle::sparse_merkle;
// verify a prover's batch state proof against an anchored root
assert!(sparse_merkle::verify_batch(&proof, &committed_root), E_BAD_PROOF);
```

The module is upgrade-compatible; new functions are additive. Republish with
the same `./deploy.sh --publish` flow.

For an EVM bridge, build proofs under the Keccak domain off-chain and verify with
`verify_batch_keccak` on Aptos (or the `KECCAK256` opcode in a Solidity contract). Same bytes either side.

## On-chain cost & benchmarks

The figures below are **indicative**, measured once on testnet (SHA-256, via the
metered `bench_verify_batch` entry + simulation); they are not reproduced in CI
and will shift with gas-schedule changes. Treat them as orders of magnitude, and
re-measure against your target network before relying on them.

**Proof-size compression**: batch vs N independent single proofs (on-chain bytes):

| set size | single Σ bytes | batch bytes | shrink |
|---:|---:|---:|---:|
| 2 | 688 | 464 | 33% |
| 8 | 2624 | 1725 | 34% |
| 16 | 5376 | 2774 | 48% |
| 64 | 21472 | 7819 | 64% |
| 128 | 43168 | 12131 | **72%** |

The win grows with the set: proving a whole set of keys in one proof is far
cheaper than N proofs. This is the dominant saving on EVM (calldata).

**Aptos execution gas** (`verify_batch` inside a transaction):

| keys | gas units | ~APT | fits 9,200-unit cap? |
|---:|---:|---:|:--|
| 1 | 3,590 | 0.0036 | yes |
| 2 | 6,081 | 0.0061 | yes |
| 3 | ~8,570 | 0.0086 | yes (margin) |
| ≥4 | >9,200 | n/a | **no, exceeds `max_execution_gas`** |

Aptos caps **execution** gas per transaction at `0x1::gas_schedule` `max_execution_gas`
= **9,200 units** (testnet & mainnet). A 256-deep SMT verify is ~2,490 gas/key (the
authentication-path fold, irreducible at this depth), so a single transaction
verifies up to **~3 keys**. Precomputing the default-subtree roots (a constant table
instead of 256 hashes/call) trims a flat ~1,250 units, ~20% cheaper, and lifts the
per-txn limit from 2 to 3 keys.

For larger batches, three options, in order:
1. **EVM/calldata path**: verify under the Keccak domain in a Solidity contract; there the compression table above (up to 72%) is the dominant cost, and `keccak256` is a cheap opcode.
2. **Split**: verify ≤3 keys per Aptos transaction across a few txns.
3. **Shallower tree**: if the keyspace allows a depth < 256, the per-key fold drops proportionally.

`#[view]` calls (`view_verify*`) are read-only and free for off-chain clients; the
gas cap above applies only when a Move *transaction* invokes the verifier.

## Sponsored verification (when end users hold no APT)

If your users do not hold APT, the verifying transaction can be paid by a sponsor
via Aptos fee-payer (sponsored) transactions: the user signs; a sponsor account
pays the gas (and can sponsor account creation). Two facts matter for throughput,
both verified against the Aptos framework source:

1. **No sequence contention (good).** A fee-payer tx consumes only the *sender's*
   sequence number, never the payer's, so many users can share one sponsor with no
   sequence-number serialization.

2. **Balance-write DOES serialize (bottleneck).** Gas is burned from the payer via
   `transaction_fee::burn_fee → fungible_asset::unchecked_withdraw`, which for a
   *default* APT store does `store.balance -= amount`, a read-modify-write on one
   field. Under Block-STM every sponsored tx from the same payer conflicts on that
   field and is **serialized**. Being batched into the same block is *not* parallel
   execution; block membership ≠ parallel execution.

**Therefore high-concurrency sponsorship requires one of:**
- **Sponsor pool**: N fee-payer accounts, round-robin users across them. Each has a
  separate `store.balance` → conflicts only within a shard → **N-way parallelism**.
  Simplest, works today.
- **Concurrent fungible balance on the sponsor**: migrate the payer's APT store so
  its value lives in a `ConcurrentFungibleBalance` aggregator (`store.balance == 0`
  + the resource present). The burn then takes the `balance.try_sub(amount)` path:
  a commutative aggregator delta that does **not** conflict → parallel from a single
  account.

Separately, submit throughput is capped by the public fullnode's per-IP compute
limit; a dedicated/keyed RPC or parallel submitters lifts it (an infra knob). The
sponsor-balance serialization above is the protocol-level item that bounds
throughput from a single sponsor account.
