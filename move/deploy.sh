#!/usr/bin/env bash
# Guarded deploy for the sparse_merkle Move verifier library.
#
# Default (no flags): VERIFY ONLY — run the test suite and print the publish
# plan. Nothing touches the chain. Publishing is irreversible and costs gas, so
# it is strictly opt-in via --publish, and refuses to run without a real --addr.
#
#   ./deploy.sh                                  # tests + plan (safe, no chain)
#   ./deploy.sh --publish --addr=0x<deployer>    # actually publish (gated)
#
# Target is Aptos TESTNET by default (not devnet — testnet is the durable target).
set -euo pipefail
cd "$(dirname "$0")"

NETWORK="${NETWORK:-testnet}"
PROFILE="${PROFILE:-testnet}"
ADDR="${SPARSE_MERKLE_ADDR:-}"
PUBLISH=0
for a in "$@"; do
  case "$a" in
    --publish)     PUBLISH=1 ;;
    --network=*)   NETWORK="${a#*=}" ;;
    --profile=*)   PROFILE="${a#*=}" ;;
    --addr=*)      ADDR="${a#*=}" ;;
    *) echo "unknown arg: $a"; exit 2 ;;
  esac
done

echo "== sparse_merkle deploy (network=$NETWORK, profile=$PROFILE) =="

# 1) Gate: the verifier must pass its full suite before it can ship.
echo "-- move unit tests (gate) --"
aptos move test --named-addresses sparse_merkle="${ADDR:-0x1}"

# 2) Compile-check against the deployer address when provided.
if [ -n "$ADDR" ]; then
  echo "-- compile for $ADDR --"
  aptos move compile --named-addresses sparse_merkle="$ADDR" >/dev/null
  echo "   ok"
fi

if [ "$PUBLISH" -ne 1 ]; then
  cat <<EOF

-- DRY RUN (no --publish). Tests passed; module is publish-ready.
   To publish to $NETWORK:
     aptos init --network $NETWORK --profile $PROFILE     # once; faucet-funds the account
     ./deploy.sh --publish --addr=0x<deployer> --profile=$PROFILE --network=$NETWORK
EOF
  exit 0
fi

# 3) Publish (irreversible, costs gas). Reached only with --publish + a real addr.
[ -n "$ADDR" ] || { echo "refusing to publish without --addr=0x<deployer>"; exit 1; }
echo "-- PUBLISHING sparse_merkle to $NETWORK as $ADDR --"
aptos move publish --named-addresses sparse_merkle="$ADDR" --profile "$PROFILE" --assume-yes
echo "-- published. Other Move modules can now call sparse_merkle::verify / verify_batch / *_keccak. --"
