/**
 * Encrypted Deliverable Bridge & Soroban Settlement Orchestrator.
 * Connects zero-dependency NaCl Box E2EE (`nacl_box_zero_dep.mjs`) with
 * `OrbitEscrowContract` split-escrow and envelope-drop execution.
 */

import crypto from "node:crypto";
import {
  decryptDirectMessage,
  encryptDirectMessage,
  formatSidebarPreview,
  generateE2eeKeypair,
} from "./crypto/nacl_box_zero_dep.mjs";
import {
  amountToStroops,
  scVal,
  stroopsToAmount,
  SorobanRpcError,
} from "./soroban-rpc-client.mjs";

export function canonicalJson(value) {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJson(item)).join(",")}]`;
  }
  const keys = Object.keys(value).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(",")}}`;
}

export function sha256Hex(data) {
  const input =
    typeof data === "string"
      ? Buffer.from(data, "utf8")
      : data instanceof Uint8Array
        ? Buffer.from(data)
        : Buffer.from(canonicalJson(data), "utf8");
  return crypto.createHash("sha256").update(input).digest("hex");
}

export function createAgentIdentity(userId, accountId, label) {
  return {
    userId,
    accountId,
    label,
    e2eeKeys: generateE2eeKeypair(),
  };
}

/**
 * Encrypts a deliverable payload strictly client-side and binds it to a SHA-256 commitment digest.
 */
export function sealDeliverableEnvelope(deliverablePayload, workerIdentity, buyerPublicKeyB64) {
  const plaintext =
    typeof deliverablePayload === "string"
      ? deliverablePayload
      : canonicalJson(deliverablePayload);
  const artifactSha256 = sha256Hex(plaintext);
  const envelopeJson = encryptDirectMessage(
    plaintext,
    workerIdentity.e2eeKeys,
    buyerPublicKeyB64,
  );
  const envelopeSha256 = sha256Hex(envelopeJson);
  const encryptedEnvelopeCid = `orbit-e2ee://sha256/${envelopeSha256}`;

  return {
    plaintext,
    artifactSha256,
    envelopeJson,
    envelopeSha256,
    encryptedEnvelopeCid,
  };
}

/**
 * Decrypts a deliverable envelope and validates SHA-256 integrity against the on-chain commitment.
 * Works bidirectionally for both Buyer (recipient) AND Worker (sender reloading history).
 */
export function verifyDeliverableEnvelope({
  envelopeJson,
  viewerUserId,
  senderUserId,
  viewerSecretKeyB64,
  expectedArtifactSha256,
}) {
  const decrypted = decryptDirectMessage(
    envelopeJson,
    viewerUserId,
    senderUserId,
    viewerSecretKeyB64,
  );
  if (!decrypted.ok) {
    return {
      ok: false,
      reason: decrypted.reason || "auth_failed",
      display: decrypted.display,
      actualSha256: null,
    };
  }
  const actualSha256 = sha256Hex(decrypted.display);
  if (
    expectedArtifactSha256 &&
    actualSha256.toLowerCase() !== expectedArtifactSha256.toLowerCase()
  ) {
    return {
      ok: false,
      reason: "hash_mismatch",
      display: "Deliverable SHA-256 does not match on-chain commitment",
      actualSha256,
    };
  }
  return {
    ok: true,
    reason: null,
    display: decrypted.display,
    actualSha256,
  };
}

/**
 * Full end-to-end encrypted split-escrow flow:
 * 1) Buyer hashes task spec & funds split escrow on Soroban ledger.
 * 2) Worker encrypts deliverable (NaCl Box) & commits SHA-256 + CID on-chain.
 * 3) Buyer decrypts + verifies SHA-256; Worker reloads history & self-decrypts.
 * 4) Buyer seals encrypted settlement receipt & releases split atomically.
 * 5) Audits exact BigInt stroop conservation.
 */
export function runEncryptedSplitEscrowFlow({
  ledger,
  token,
  buyer,
  worker,
  auditor,
  taskSpec,
  deliverable,
  workerAmount,
  auditorAmount,
  deadlineOffsetSeconds = 3600,
}) {
  const workerStroops = amountToStroops(workerAmount);
  const auditorStroops = amountToStroops(auditorAmount);
  const totalStroops = workerStroops + auditorStroops;
  const specHash = sha256Hex(taskSpec);
  const deadline = ledger.timestamp + BigInt(deadlineOffsetSeconds);

  const recipients = [
    { address: worker.accountId, amount: workerStroops },
    { address: auditor.accountId, amount: auditorStroops },
  ];

  // 1. Create split-escrow
  const createTx = ledger.invoke(
    "create_escrow",
    buyer.accountId,
    { recipients, token, totalAmount: totalStroops, specHash, deadline },
    [
      scVal.address(buyer.accountId),
      scVal.vec(recipients.map((r) => scVal.recipientShare(r.address, r.amount))),
      scVal.address(token),
      scVal.i128(totalStroops),
      scVal.bytes32(specHash),
      scVal.u64(deadline),
    ],
  );
  const escrowId = createTx.returnValue;

  // 2. Worker seals E2EE deliverable & commits hash + CID on-chain
  const sealed = sealDeliverableEnvelope(deliverable, worker, buyer.e2eeKeys.publicKeyB64);
  const commitTx = ledger.invoke(
    "commit_deliverable",
    worker.accountId,
    {
      escrowId,
      artifactSha256: sealed.artifactSha256,
      encryptedEnvelopeCid: sealed.encryptedEnvelopeCid,
    },
    [
      scVal.address(worker.accountId),
      scVal.u32(escrowId),
      scVal.bytes32(sealed.artifactSha256),
      scVal.string(sealed.encryptedEnvelopeCid),
    ],
  );

  // 3. Buyer verifies deliverable & Worker verifies history reload self-decryption
  const onChain = ledger.invoke("get_escrow", buyer.accountId, { escrowId }).returnValue;
  const buyerCheck = verifyDeliverableEnvelope({
    envelopeJson: sealed.envelopeJson,
    viewerUserId: buyer.userId,
    senderUserId: worker.userId,
    viewerSecretKeyB64: buyer.e2eeKeys.secretKeyB64,
    expectedArtifactSha256: onChain.artifactSha256,
  });
  if (!buyerCheck.ok) {
    throw new SorobanRpcError("VERIFICATION_FAILED", buyerCheck.display);
  }

  const workerReloadCheck = verifyDeliverableEnvelope({
    envelopeJson: sealed.envelopeJson,
    viewerUserId: worker.userId,
    senderUserId: worker.userId,
    viewerSecretKeyB64: worker.e2eeKeys.secretKeyB64,
    expectedArtifactSha256: onChain.artifactSha256,
  });
  if (!workerReloadCheck.ok) {
    throw new SorobanRpcError("VERIFICATION_FAILED", workerReloadCheck.display);
  }

  // Ensure unauthorized sidebar preview never leaks raw ciphertext JSON
  const outsiderPreview = formatSidebarPreview(
    { text: sealed.envelopeJson, senderId: worker.userId, isEncrypted: true },
    auditor.userId,
    auditor.e2eeKeys.secretKeyB64,
    true,
  );

  // 4. Buyer releases split atomically & generates E2EE audit receipt
  const releaseTx = ledger.invoke(
    "release_split",
    buyer.accountId,
    { escrowId },
    [scVal.address(buyer.accountId), scVal.u32(escrowId)],
  );

  const receiptPayload = {
    escrowId,
    specHash,
    artifactSha256: onChain.artifactSha256,
    releaseTxHash: releaseTx.txHash,
    workerPaid: stroopsToAmount(workerStroops, false),
    auditorPaid: stroopsToAmount(auditorStroops, false),
    settledAtLedger: releaseTx.ledger,
  };
  const receiptEnvelope = encryptDirectMessage(
    canonicalJson(receiptPayload),
    buyer.e2eeKeys,
    worker.e2eeKeys.publicKeyB64,
  );

  const conservation = ledger.auditTokenConservation(token);

  return {
    escrowId,
    specHash,
    artifactSha256: sealed.artifactSha256,
    encryptedEnvelopeCid: sealed.encryptedEnvelopeCid,
    deliverableEnvelope: sealed.envelopeJson,
    receiptEnvelope,
    outsiderPreview,
    createTxHash: createTx.txHash,
    commitTxHash: commitTx.txHash,
    releaseTxHash: releaseTx.txHash,
    buyerVerified: buyerCheck.ok,
    workerReloadVerified: workerReloadCheck.ok,
    conservation,
  };
}

/**
 * Full envelope-drop distribution flow with exact stroops conservation.
 */
export function runEnvelopeDropFlow({
  ledger,
  token,
  creator,
  claimers,
  totalAmount,
  durationSeconds = 600,
  label = "Orbit Agent Reward Pool",
}) {
  const totalStroops = amountToStroops(totalAmount);
  const specHash = sha256Hex({ label, totalClaims: claimers.length, totalStroops: totalStroops.toString() });

  const createTx = ledger.invoke(
    "create_envelope_pool",
    creator.accountId,
    {
      token,
      totalAmount: totalStroops,
      totalClaims: claimers.length,
      durationSeconds,
      specHash,
    },
    [
      scVal.address(creator.accountId),
      scVal.address(token),
      scVal.i128(totalStroops),
      scVal.u32(claimers.length),
      scVal.u64(durationSeconds),
      scVal.bytes32(specHash),
    ],
  );
  const poolId = createTx.returnValue;

  const payouts = [];
  let sumClaimed = 0n;
  for (const claimer of claimers) {
    const claimTx = ledger.invoke(
      "claim_envelope",
      claimer.accountId,
      { poolId },
      [scVal.address(claimer.accountId), scVal.u32(poolId)],
    );
    const amt = claimTx.returnValue;
    sumClaimed += amt;
    payouts.push({
      accountId: claimer.accountId,
      label: claimer.label,
      amountStroops: amt,
      amountFormatted: stroopsToAmount(amt, false),
      txHash: claimTx.txHash,
    });
  }

  return {
    poolId,
    totalStroops,
    sumClaimedStroops: sumClaimed,
    exactMatch: sumClaimed === totalStroops,
    createTxHash: createTx.txHash,
    payouts,
    conservation: ledger.auditTokenConservation(token),
  };
}
