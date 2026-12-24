#!/usr/bin/env bash
set -euo pipefail

# One-click build & deploy script for OrbitEscrowContract on Stellar Testnet.
# Safety guard: refuses Mainnet deployment by default unless ALLOW_MAINNET_DEPLOY=1 is explicitly set.

NETWORK="${STELLAR_NETWORK:-testnet}"
SOURCE_IDENTITY="${STELLAR_SOURCE_IDENTITY:-orbit-deployer}"

if [[ "${NETWORK}" == "mainnet" && "${ALLOW_MAINNET_DEPLOY:-0}" != "1" ]]; then
  echo "ERROR: Refusing mainnet deploy without ALLOW_MAINNET_DEPLOY=1" >&2
  exit 1
fi

if ! command -v stellar >/dev/null 2>&1; then
  echo "ERROR: stellar CLI not found. Install via https://developers.stellar.org/docs/tools/cli" >&2
  exit 1
fi

echo "==> Building Soroban contract..."
stellar contract build

WASM_PATH=""
for candidate in \
  "target/wasm32v1-none/release/orbit_escrow.wasm" \
  "target/wasm32-unknown-unknown/release/orbit_escrow.wasm"; do
  if [[ -f "${candidate}" ]]; then
    WASM_PATH="${candidate}"
    break
  fi
done

if [[ -z "${WASM_PATH}" ]]; then
  echo "ERROR: Expected compiled orbit_escrow.wasm under target/" >&2
  find target -name "*.wasm" || true
  exit 1
fi

if ! stellar keys address "${SOURCE_IDENTITY}" >/dev/null 2>&1; then
  if [[ "${NETWORK}" == "testnet" ]]; then
    echo "==> Generating and funding Testnet identity '${SOURCE_IDENTITY}' via Friendbot..."
    stellar keys generate --fund "${SOURCE_IDENTITY}" --network testnet
  else
    echo "ERROR: Identity '${SOURCE_IDENTITY}' does not exist locally." >&2
    exit 1
  fi
fi

DEPLOYER_ADDR="$(stellar keys address "${SOURCE_IDENTITY}")"
echo "==> Deploying ${WASM_PATH} to ${NETWORK} from ${DEPLOYER_ADDR}..."
CONTRACT_ID="$(stellar contract deploy --wasm "${WASM_PATH}" --source "${SOURCE_IDENTITY}" --network "${NETWORK}")"

echo ""
echo "DEPLOYMENT_OK=true"
echo "STELLAR_NETWORK=${NETWORK}"
echo "DEPLOYER_ADDRESS=${DEPLOYER_ADDR}"
echo "ORBIT_ESCROW_CONTRACT_ID=${CONTRACT_ID}"
echo "EXPLORER_URL=https://stellar.expert/explorer/${NETWORK}/contract/${CONTRACT_ID}"
