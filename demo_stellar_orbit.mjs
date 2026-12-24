/**
 * One-command end-to-end demo for Stellar Hacks: Full Orbit.
 * Default mode runs 100% offline using the deterministic OfflineSorobanLedger simulator.
 * Optional live Testnet probe: set STELLAR_NETWORK=testnet and SOROBAN_LIVE_PING=1.
 */

import {
  DEFAULT_TESTNET_RPC_URL,
  OfflineSorobanLedger,
  SorobanRpcClient,
  createAgentIdentity,
  runEncryptedSplitEscrowFlow,
  runEnvelopeDropFlow,
  stroopsToAmount,
  verifyDeliverableEnvelope,
  sha256Hex,
} from "./src/index.mjs";

const TOKEN_USDC = "CUSDC000000000000000000000000000000000000000000000000001";
const BUYER_ADDR = "GBUYER00000000000000000000000000000000000000000000000001";
const WORKER_ADDR = "GWORKER0000000000000000000000000000000000000000000000001";
const AUDITOR_ADDR = "GAUDIT00000000000000000000000000000000000000000000000001";
const REWARD_A_ADDR = "GREWAA00000000000000000000000000000000000000000000000001";
const REWARD_B_ADDR = "GREWAB00000000000000000000000000000000000000000000000001";
const REWARD_C_ADDR = "GREWAC00000000000000000000000000000000000000000000000001";

async function main() {
  console.log("=== Stellar Orbit Escrow — Zero-Dependency E2EE + Soroban Demo ===");

  if (process.env.STELLAR_NETWORK === "testnet" && process.env.SOROBAN_LIVE_PING === "1") {
    const rpc = new SorobanRpcClient({
      network: "testnet",
      rpcUrl: process.env.SOROBAN_RPC_URL || DEFAULT_TESTNET_RPC_URL,
    });
    const health = await rpc.getHealth();
    const latest = await rpc.getLatestLedger();
    console.log(`[Live Testnet RPC] status=${health.status} latestLedger=${latest.sequence}`);
  } else {
    console.log("[Mode] Deterministic offline Soroban SDK v22 ledger simulation");
  }

  const ledger = new OfflineSorobanLedger({ network: "testnet" });
  const buyer = createAgentIdentity(101, BUYER_ADDR, "BuyerAgent");
  const worker = createAgentIdentity(202, WORKER_ADDR, "BuilderAgent");
  const auditor = createAgentIdentity(303, AUDITOR_ADDR, "AuditorAgent");
  const rewardA = createAgentIdentity(401, REWARD_A_ADDR, "Reviewer-A");
  const rewardB = createAgentIdentity(402, REWARD_B_ADDR, "Reviewer-B");
  const rewardC = createAgentIdentity(403, REWARD_C_ADDR, "Reviewer-C");

  // Mint 510.0000001 test USDC (7-decimal stroops) to BuyerAgent.
  ledger.mint(TOKEN_USDC, buyer.accountId, 510_0000001n);

  // 1) Encrypted multi-recipient split-escrow (425.0000000 + 75.0000000 = 500.0000000 USDC)
  const split = runEncryptedSplitEscrowFlow({
    ledger,
    token: TOKEN_USDC,
    buyer,
    worker,
    auditor,
    taskSpec: {
      title: "Build Soroban invoice settlement module",
      acceptance: ["RFC 7748 X25519 key exchange", "Exact stroops conservation"],
      budgetUsdc: "500.0000000",
    },
    deliverable: {
      repoCommit: "deadbeef0123456789",
      summary: "Delivered zero-dep X25519 + XSalsa20-Poly1305 bridge with 14 passing assertions.",
      artifactRef: "release/orbit-bridge-v1.tar.gz",
    },
    workerAmount: "425.0000000",
    auditorAmount: "75.0000000",
    deadlineOffsetSeconds: 3600,
  });

  console.log("\n[1] Encrypted Split-Escrow Settled");
  console.log(`    escrowId             : #${split.escrowId}`);
  console.log(`    specHash (SHA-256)   : ${split.specHash}`);
  console.log(`    artifactSha256       : ${split.artifactSha256}`);
  console.log(`    encryptedEnvelopeCid : ${split.encryptedEnvelopeCid}`);
  console.log(`    createTxHash         : ${split.createTxHash}`);
  console.log(`    commitTxHash         : ${split.commitTxHash}`);
  console.log(`    releaseTxHash        : ${split.releaseTxHash}`);
  console.log(`    buyerVerified        : ${split.buyerVerified}`);
  console.log(`    workerReloadVerified : ${split.workerReloadVerified}`);
  console.log(`    outsiderPreview      : "${split.outsiderPreview}" (no ciphertext leak)`);
  console.log(
    `    payouts              : Worker=${stroopsToAmount(ledger.balanceOf(TOKEN_USDC, worker.accountId))} USDC, Auditor=${stroopsToAmount(ledger.balanceOf(TOKEN_USDC, auditor.accountId))} USDC`,
  );

  // 2) Negative proof: tamper ciphertext -> verification fails cleanly
  const tampered = JSON.parse(split.deliverableEnvelope);
  const rawCt = Buffer.from(tampered.ct, "base64");
  rawCt[0] ^= 0xff;
  tampered.ct = rawCt.toString("base64");
  const tamperRes = verifyDeliverableEnvelope({
    envelopeJson: JSON.stringify(tampered),
    viewerUserId: buyer.userId,
    senderUserId: worker.userId,
    viewerSecretKeyB64: buyer.e2eeKeys.secretKeyB64,
    expectedArtifactSha256: split.artifactSha256,
  });
  console.log(`\n[2] Tamper Proof         : ok=${tamperRes.ok} reason=${tamperRes.reason}`);

  // 3) Envelope-drop pool with odd stroop remainder (10.0000001 / 3)
  const drop = runEnvelopeDropFlow({
    ledger,
    token: TOKEN_USDC,
    creator: buyer,
    claimers: [rewardA, rewardB, rewardC],
    totalAmount: "10.0000001",
    durationSeconds: 600,
  });
  console.log("\n[3] Envelope-Drop Pool Settled");
  console.log(`    poolId               : #${drop.poolId}`);
  console.log(`    createTxHash         : ${drop.createTxHash}`);
  for (const p of drop.payouts) {
    console.log(`    claim                : ${p.label} -> ${p.amountFormatted} USDC`);
  }
  console.log(`    exactSumMatch        : ${drop.exactMatch}`);

  // 4) AllClaimed guard proof on drained pool #1 + AlreadyClaimed proof on active pool #2
  let allClaimedBlocked = false;
  try {
    ledger.invoke("claim_envelope", buyer.accountId, { poolId: drop.poolId });
  } catch (err) {
    allClaimedBlocked = err.code === 15;
    console.log(`    allClaimedGuard      : blocked (Error #${err.code} ${err.errorName})`);
  }

  const midPool = ledger.invoke("create_envelope_pool", worker.accountId, {
    token: TOKEN_USDC,
    totalAmount: 2_0000000n,
    totalClaims: 2,
    durationSeconds: 300,
    specHash: sha256Hex("Double-claim active pool proof"),
  }).returnValue;
  ledger.invoke("claim_envelope", rewardA.accountId, { poolId: midPool });
  let doubleClaimBlocked = false;
  try {
    ledger.invoke("claim_envelope", rewardA.accountId, { poolId: midPool });
  } catch (err) {
    doubleClaimBlocked = err.code === 16;
    console.log(`    doubleClaimGuard     : blocked (Error #${err.code} ${err.errorName})`);
  }
  ledger.invoke("claim_envelope", rewardB.accountId, { poolId: midPool });

  // 5) Expired escrow refund proof
  const refundSpec = sha256Hex("Expired task proof");
  const expTx = ledger.invoke("create_escrow", worker.accountId, {
    recipients: [{ address: auditor.accountId, amount: 1_0000000n }],
    token: TOKEN_USDC,
    totalAmount: 1_0000000n,
    specHash: refundSpec,
    deadline: ledger.timestamp + 60n,
  });
  ledger.advanceTime(61);
  const refundTx = ledger.invoke("refund_expired", worker.accountId, {
    escrowId: expTx.returnValue,
  });
  console.log(
    `\n[4] Expired Refund Proof : escrowId=#${expTx.returnValue} refunded=${stroopsToAmount(refundTx.returnValue)} USDC`,
  );

  // 6) Final supply conservation audit
  const audit = ledger.auditTokenConservation(TOKEN_USDC);
  console.log("\n[5] Conservation Audit");
  console.log(`    Total Minted         : ${stroopsToAmount(audit.totalMintedStroops)} USDC`);
  console.log(`    Total Balances       : ${stroopsToAmount(audit.totalBalancesStroops)} USDC`);
  console.log(`    Delta Total Supply   : ${audit.deltaFormatted} USDC`);
  console.log(`    Conserved            : ${audit.conserved}`);

  if (!audit.conserved || !drop.exactMatch || tamperRes.ok || !allClaimedBlocked || !doubleClaimBlocked) {
    console.error("DEMO ASSERTION FAILED");
    process.exit(1);
  }
  console.log("\nDEMO_RESULT=PASS (zero external dependencies)");
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
