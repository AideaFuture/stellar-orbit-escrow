#!/usr/bin/env bash
set -euo pipefail

# Live End-to-End Soroban Testnet Verification Script for OrbitEscrowContract.
# Executes REAL on-chain split-escrow (create -> commit -> release) and
# envelope-drop (create -> claim odd-stroop shares) transactions on Stellar Testnet.

NETWORK="${STELLAR_NETWORK:-testnet}"
CONTRACT_ID="${ORBIT_ESCROW_CONTRACT_ID:-CA5YORM2DHM7RDTDL4L2YAE4YNYZLFSBIMWU5PX3GPHUBDF6QXJUSB7E}"
BUYER_ID="${ORBIT_BUYER_IDENTITY:-orbit-buyer}"
WORKER_ID="${ORBIT_WORKER_IDENTITY:-orbit-worker}"
AUDITOR_ID="${ORBIT_AUDITOR_IDENTITY:-orbit-auditor}"

if [[ "${NETWORK}" != "testnet" ]]; then
  echo "ERROR: scripts/run_testnet_e2e.sh is restricted to Stellar Testnet (got '${NETWORK}')." >&2
  exit 1
fi

if ! [[ "${CONTRACT_ID}" =~ ^C[A-Z2-7]{55}$ ]]; then
  echo "ERROR: Invalid Soroban contract ID: ${CONTRACT_ID}" >&2
  exit 1
fi

if ! command -v stellar >/dev/null 2>&1; then
  echo "ERROR: stellar CLI not found." >&2
  exit 1
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

sha256_hex() {
  printf '%s' "$1" | sha256sum | awk '{print $1}'
}

ensure_funded_identity() {
  local name="$1"
  if ! stellar keys address "${name}" >/dev/null 2>&1; then
    echo "==> Generating & funding Testnet identity '${name}' via Friendbot..." >&2
    stellar keys generate --fund "${name}" --network "${NETWORK}" >/dev/null
  else
    echo "==> Funding existing Testnet identity '${name}' via Friendbot (best-effort)..." >&2
    stellar keys fund "${name}" --network "${NETWORK}" >/dev/null 2>&1 || true
  fi
  stellar keys address "${name}"
}

extract_tx_hash() {
  local err_file="$1"
  local hash=""
  hash="$(grep -i 'Signing transaction:' "${err_file}" | grep -oE '[0-9a-fA-F]{64}' | tail -n 1 || true)"
  if [[ -z "${hash}" ]]; then
    hash="$(grep -oE '[0-9a-fA-F]{64}' "${err_file}" | tail -n 1 || true)"
  fi
  printf '%s' "${hash}"
}

invoke_write() {
  local label="$1"
  local source_id="$2"
  shift 2
  local out_file="${TMP_DIR}/${label}.out"
  local err_file="${TMP_DIR}/${label}.err"

  echo "==> [${label}] Invoking contract as ${source_id}..." >&2
  if ! stellar contract invoke \
    --id "${CONTRACT_ID}" \
    --source "${source_id}" \
    --network "${NETWORK}" \
    -- "$@" >"${out_file}" 2>"${err_file}"; then
    echo "ERROR: [${label}] failed. stderr:" >&2
    cat "${err_file}" >&2
    exit 1
  fi

  local tx_hash
  tx_hash="$(extract_tx_hash "${err_file}")"
  local ret_val
  ret_val="$(tr -d '\r\n' < "${out_file}")"
  echo "${tx_hash}" > "${TMP_DIR}/${label}.tx"
  echo "${ret_val}" > "${TMP_DIR}/${label}.ret"
  echo "    [${label}] return=${ret_val:-void} tx=${tx_hash:-unknown}" >&2
}

invoke_read() {
  local label="$1"
  local source_id="$2"
  shift 2
  local out_file="${TMP_DIR}/${label}.out"
  local err_file="${TMP_DIR}/${label}.err"

  if ! stellar contract invoke \
    --id "${CONTRACT_ID}" \
    --source "${source_id}" \
    --network "${NETWORK}" \
    --send=no \
    -- "$@" >"${out_file}" 2>"${err_file}"; then
    echo "ERROR: [${label}] read failed. stderr:" >&2
    cat "${err_file}" >&2
    exit 1
  fi
  tr -d '\r\n' < "${out_file}"
}

echo "==> Running Live Stellar Testnet E2E against ${CONTRACT_ID}"
BUYER_ADDR="$(ensure_funded_identity "${BUYER_ID}")"
WORKER_ADDR="$(ensure_funded_identity "${WORKER_ID}")"
AUDITOR_ADDR="$(ensure_funded_identity "${AUDITOR_ID}")"

NATIVE_SAC="$(stellar contract id asset --asset native --network "${NETWORK}")"
echo "==> Native XLM SAC Token ID: ${NATIVE_SAC}"
echo "==> Buyer   : ${BUYER_ADDR}"
echo "==> Worker  : ${WORKER_ADDR}"
echo "==> Auditor : ${AUDITOR_ADDR}"

RUN_TS="$(date -u +%s)"
DEADLINE="$((RUN_TS + 3600))"
SPEC_HASH="$(sha256_hex "stellar-orbit-escrow-e2e-spec:${CONTRACT_ID}:${RUN_TS}")"
DELIVERABLE_JSON="{\"repo\":\"AideaFuture/stellar-orbit-escrow\",\"contractId\":\"${CONTRACT_ID}\",\"timestamp\":${RUN_TS},\"status\":\"verified\"}"
ARTIFACT_SHA256="$(sha256_hex "${DELIVERABLE_JSON}")"
ENVELOPE_CID="orbit-e2ee://sha256/$(sha256_hex "envelope:${ARTIFACT_SHA256}")"
POOL_SPEC_HASH="$(sha256_hex "stellar-orbit-envelope-pool:${CONTRACT_ID}:${RUN_TS}")"

# 1. create_escrow: 10 XLM (100_000_000 stroops) split 8.5 XLM worker + 1.5 XLM auditor
RECIPIENTS_JSON="[{\"address\":\"${WORKER_ADDR}\",\"amount\":\"85000000\"},{\"address\":\"${AUDITOR_ADDR}\",\"amount\":\"15000000\"}]"
invoke_write "create_escrow" "${BUYER_ID}" \
  create_escrow \
  --client "${BUYER_ADDR}" \
  --recipients "${RECIPIENTS_JSON}" \
  --token "${NATIVE_SAC}" \
  --total_amount 100000000 \
  --spec_hash "${SPEC_HASH}" \
  --deadline "${DEADLINE}"

ESCROW_ID="$(tr -d '[:space:]' < "${TMP_DIR}/create_escrow.ret")"
TX_CREATE_ESCROW="$(cat "${TMP_DIR}/create_escrow.tx")"

# 2. commit_deliverable: Worker commits SHA-256 artifact hash + E2EE envelope CID
invoke_write "commit_deliverable" "${WORKER_ID}" \
  commit_deliverable \
  --worker "${WORKER_ADDR}" \
  --escrow_id "${ESCROW_ID}" \
  --artifact_sha256 "${ARTIFACT_SHA256}" \
  --encrypted_envelope_cid "${ENVELOPE_CID}"
TX_COMMIT="$(cat "${TMP_DIR}/commit_deliverable.tx")"

# 3. release_split: Buyer atomically releases 8.5 XLM + 1.5 XLM
invoke_write "release_split" "${BUYER_ID}" \
  release_split \
  --client "${BUYER_ADDR}" \
  --escrow_id "${ESCROW_ID}"
TX_RELEASE_SPLIT="$(cat "${TMP_DIR}/release_split.tx")"

# 4. create_envelope_pool: 1.0000001 XLM (10_000_001 stroops) across 2 shares -> 5000001 + 5000000
invoke_write "create_envelope_pool" "${BUYER_ID}" \
  create_envelope_pool \
  --creator "${BUYER_ADDR}" \
  --token "${NATIVE_SAC}" \
  --total_amount 10000001 \
  --total_claims 2 \
  --duration_seconds 600 \
  --spec_hash "${POOL_SPEC_HASH}"

POOL_ID="$(tr -d '[:space:]' < "${TMP_DIR}/create_envelope_pool.ret")"
TX_CREATE_POOL="$(cat "${TMP_DIR}/create_envelope_pool.tx")"

# 5. claim_envelope: Worker claims first deterministic share (0.5000001 XLM = 5_000_001 stroops)
invoke_write "claim_envelope" "${WORKER_ID}" \
  claim_envelope \
  --claimer "${WORKER_ADDR}" \
  --pool_id "${POOL_ID}"
CLAIM_PAYOUT="$(tr -d '[:space:]' < "${TMP_DIR}/claim_envelope.ret")"
TX_CLAIM_POOL="$(cat "${TMP_DIR}/claim_envelope.tx")"

# 6. Read-only verification via get_escrow & get_pool
ESCROW_STATE="$(invoke_read "get_escrow" "${BUYER_ID}" get_escrow --escrow_id "${ESCROW_ID}")"
POOL_STATE="$(invoke_read "get_pool" "${BUYER_ID}" get_pool --pool_id "${POOL_ID}")"

EXP_BASE="https://stellar.expert/explorer/testnet"

echo ""
echo "### Live Stellar Testnet E2E Results"
echo ""
echo "- **Contract ID**: \`${CONTRACT_ID}\` ([Stellar Expert](${EXP_BASE}/contract/${CONTRACT_ID}))"
echo "- **Native XLM SAC**: \`${NATIVE_SAC}\`"
echo "- **Escrow ID**: \`#${ESCROW_ID}\` (10.0000000 XLM -> 8.5000000 Worker + 1.5000000 Auditor)"
echo "- **Pool ID**: \`#${POOL_ID}\` (1.0000001 XLM / 2 claims -> Worker claimed \`${CLAIM_PAYOUT}\` stroops)"
echo "- **Artifact SHA-256**: \`${ARTIFACT_SHA256}\`"
echo "- **Encrypted Envelope CID**: \`${ENVELOPE_CID}\`"
echo ""
echo "| Step | Transaction Hash | Stellar Expert |"
echo "| :--- | :--- | :--- |"
echo "| \`create_escrow\` | \`${TX_CREATE_ESCROW}\` | ${EXP_BASE}/tx/${TX_CREATE_ESCROW} |"
echo "| \`commit_deliverable\` | \`${TX_COMMIT}\` | ${EXP_BASE}/tx/${TX_COMMIT} |"
echo "| \`release_split\` | \`${TX_RELEASE_SPLIT}\` | ${EXP_BASE}/tx/${TX_RELEASE_SPLIT} |"
echo "| \`create_envelope_pool\` | \`${TX_CREATE_POOL}\` | ${EXP_BASE}/tx/${TX_CREATE_POOL} |"
echo "| \`claim_envelope\` | \`${TX_CLAIM_POOL}\` | ${EXP_BASE}/tx/${TX_CLAIM_POOL} |"
echo ""
echo "TX_CREATE_ESCROW=${TX_CREATE_ESCROW}"
echo "TX_COMMIT=${TX_COMMIT}"
echo "TX_RELEASE_SPLIT=${TX_RELEASE_SPLIT}"
echo "TX_CREATE_POOL=${TX_CREATE_POOL}"
echo "TX_CLAIM_POOL=${TX_CLAIM_POOL}"
echo "ESCROW_STATE=${ESCROW_STATE}"
echo "POOL_STATE=${POOL_STATE}"
echo "E2E_TESTNET_OK=true"
