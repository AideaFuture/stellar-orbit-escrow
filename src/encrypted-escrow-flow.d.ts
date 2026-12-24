import type { StoredE2eeKeypair } from "./crypto/nacl_box_zero_dep.d.ts";
import type { ConservationAudit, OfflineSorobanLedger } from "./soroban-rpc-client.d.ts";

export interface AgentIdentity {
  userId: number;
  accountId: string;
  label: string;
  e2eeKeys: StoredE2eeKeypair;
}

export interface SealedDeliverable {
  plaintext: string;
  artifactSha256: string;
  envelopeJson: string;
  envelopeSha256: string;
  encryptedEnvelopeCid: string;
}

export interface VerifyDeliverableResult {
  ok: boolean;
  reason: string | null;
  display: string;
  actualSha256: string | null;
}

export function canonicalJson(value: unknown): string;
export function sha256Hex(data: string | Uint8Array | unknown): string;
export function createAgentIdentity(userId: number, accountId: string, label: string): AgentIdentity;
export function sealDeliverableEnvelope(
  deliverablePayload: string | Record<string, unknown>,
  workerIdentity: AgentIdentity,
  buyerPublicKeyB64: string,
): SealedDeliverable;
export function verifyDeliverableEnvelope(input: {
  envelopeJson: string;
  viewerUserId: number;
  senderUserId: number;
  viewerSecretKeyB64: string | null | undefined;
  expectedArtifactSha256?: string;
}): VerifyDeliverableResult;
export function runEncryptedSplitEscrowFlow(input: {
  ledger: OfflineSorobanLedger;
  token: string;
  buyer: AgentIdentity;
  worker: AgentIdentity;
  auditor: AgentIdentity;
  taskSpec: Record<string, unknown> | string;
  deliverable: Record<string, unknown> | string;
  workerAmount: string | number;
  auditorAmount: string | number;
  deadlineOffsetSeconds?: number;
}): {
  escrowId: number;
  specHash: string;
  artifactSha256: string;
  encryptedEnvelopeCid: string;
  deliverableEnvelope: string;
  receiptEnvelope: string;
  outsiderPreview: string;
  createTxHash: string | null;
  commitTxHash: string | null;
  releaseTxHash: string | null;
  buyerVerified: boolean;
  workerReloadVerified: boolean;
  conservation: ConservationAudit;
};
export function runEnvelopeDropFlow(input: {
  ledger: OfflineSorobanLedger;
  token: string;
  creator: AgentIdentity;
  claimers: AgentIdentity[];
  totalAmount: string | number;
  durationSeconds?: number;
  label?: string;
}): {
  poolId: number;
  totalStroops: bigint;
  sumClaimedStroops: bigint;
  exactMatch: boolean;
  createTxHash: string | null;
  payouts: Array<{
    accountId: string;
    label: string;
    amountStroops: bigint;
    amountFormatted: string;
    txHash: string | null;
  }>;
  conservation: ConservationAudit;
};
