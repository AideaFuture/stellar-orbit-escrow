import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import {
  DEFAULT_TESTNET_RPC_URL,
  FALLBACK_SIDEBAR,
  OfflineSorobanLedger,
  SorobanRpcClient,
  amountToStroops,
  boxBefore,
  buildJsonRpcRequest,
  createAgentIdentity,
  explorerContractUrl,
  explorerTxUrl,
  nacl,
  poly1305,
  runEncryptedSplitEscrowFlow,
  runEnvelopeDropFlow,
  scalarMult,
  scalarMultBase,
  sealDeliverableEnvelope,
  sha256Hex,
  stroopsToAmount,
  verifyDeliverableEnvelope,
} from "../src/index.mjs";

const TOKEN = "CUSDC000000000000000000000000000000000000000000000000001";
const BUYER = "GBUYER00000000000000000000000000000000000000000000000001";
const WORKER = "GWORKER0000000000000000000000000000000000000000000000001";
const AUDITOR = "GAUDIT00000000000000000000000000000000000000000000000001";
const OUTSIDER = "GOUTSD00000000000000000000000000000000000000000000000001";

const X25519_PKCS8_PREFIX = Buffer.from("302e020100300506032b656e04220420", "hex");
const X25519_SPKI_PREFIX = Buffer.from("302a300506032b656e032100", "hex");

function hexToBytes(hex) {
  return Uint8Array.from(Buffer.from(hex, "hex"));
}
function bytesToHex(bytes) {
  return Buffer.from(bytes).toString("hex");
}

test("1. RFC 7748 Section 6.1 X25519 Alice/Bob official test vector", () => {
  const alicePriv = hexToBytes("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
  const bobPriv = hexToBytes("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
  const alicePub = scalarMultBase(alicePriv);
  const bobPub = scalarMultBase(bobPriv);
  assert.equal(bytesToHex(alicePub), "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
  assert.equal(bytesToHex(bobPub), "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
  assert.equal(
    bytesToHex(scalarMult(alicePriv, bobPub)),
    "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742",
  );
});

test("2. RFC 7748 Section 5.2 arbitrary vector + 1,000-iteration X25519 vector", () => {
  const scalar = hexToBytes("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4");
  const uCoord = hexToBytes("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c");
  assert.equal(
    bytesToHex(scalarMult(scalar, uCoord)),
    "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552",
  );

  let k = new Uint8Array(32);
  let u = new Uint8Array(32);
  k[0] = 9;
  u[0] = 9;
  for (let i = 1; i <= 1000; i++) {
    const next = scalarMult(k, u);
    u = k;
    k = next;
  }
  assert.equal(
    bytesToHex(k),
    "684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51",
  );
});

test("3. NaCl crypto_box_beforenm firstkey & RFC 8439 Section 2.5.2 Poly1305", () => {
  const alicePriv = hexToBytes("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
  const bobPub = hexToBytes("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
  assert.equal(
    bytesToHex(boxBefore(bobPub, alicePriv)),
    "1b27556473e985d462cd51197a9a46c76009549eac6474f206c4ee0844f68389",
  );

  const key = hexToBytes("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b");
  const msg = new TextEncoder().encode("Cryptographic Forum Research Group");
  assert.equal(bytesToHex(poly1305(msg, key)), "a8061dc1305136c6c22b8baf0c0127a9");
});

test("4. X25519 pure-ESM matches Node native OpenSSL node:crypto", () => {
  for (let i = 0; i < 4; i++) {
    const a = nacl.box.keyPair();
    const b = nacl.box.keyPair();
    const pureShared = scalarMult(a.secretKey, b.publicKey);
    const nodePriv = crypto.createPrivateKey({
      key: Buffer.concat([X25519_PKCS8_PREFIX, Buffer.from(a.secretKey)]),
      format: "der",
      type: "pkcs8",
    });
    const nodePub = crypto.createPublicKey({
      key: Buffer.concat([X25519_SPKI_PREFIX, Buffer.from(b.publicKey)]),
      format: "der",
      type: "spki",
    });
    const nodeShared = crypto.diffieHellman({ privateKey: nodePriv, publicKey: nodePub });
    assert.equal(bytesToHex(pureShared), nodeShared.toString("hex"));
  }
});

test("5. Exact BigInt 7-decimal stroop math rejects invalid inputs", () => {
  assert.equal(amountToStroops("0.0000001"), 1n);
  assert.equal(amountToStroops("425.1234567"), 425_1234567n);
  assert.equal(stroopsToAmount(425_1234567n, false), "425.1234567");
  assert.equal(stroopsToAmount(500_0000000n, true), "500");

  for (const bad of ["0", "0.0", "-1", "1.12345678", "1e5", "NaN", ""]) {
    assert.throws(() => amountToStroops(bad), /Amount/i);
  }
});

test("6. End-to-end encrypted split-escrow settles with exact stroops conservation", () => {
  const ledger = new OfflineSorobanLedger();
  const buyer = createAgentIdentity(1, BUYER, "Buyer");
  const worker = createAgentIdentity(2, WORKER, "Worker");
  const auditor = createAgentIdentity(3, AUDITOR, "Auditor");
  ledger.mint(TOKEN, buyer.accountId, 500_0000000n);

  const res = runEncryptedSplitEscrowFlow({
    ledger,
    token: TOKEN,
    buyer,
    worker,
    auditor,
    taskSpec: { task: "Audit bridge" },
    deliverable: { result: "All invariants verified 🔒", score: 100 },
    workerAmount: "425.0000000",
    auditorAmount: "75.0000000",
  });

  assert.equal(res.escrowId, 1);
  assert.equal(res.buyerVerified, true);
  assert.equal(res.workerReloadVerified, true);
  assert.equal(res.outsiderPreview, FALLBACK_SIDEBAR);
  assert.equal(res.deliverableEnvelope.includes("All invariants"), false);
  assert.equal(ledger.balanceOf(TOKEN, buyer.accountId), 0n);
  assert.equal(ledger.balanceOf(TOKEN, worker.accountId), 425_0000000n);
  assert.equal(ledger.balanceOf(TOKEN, auditor.accountId), 75_0000000n);
  assert.equal(ledger.balanceOf(TOKEN, ledger.contractId), 0n);
  assert.equal(res.conservation.conserved, true);
  assert.equal(res.conservation.deltaFormatted, "+0.0000000");

  // Receipt envelope decryptable by Worker
  const receiptCheck = verifyDeliverableEnvelope({
    envelopeJson: res.receiptEnvelope,
    viewerUserId: worker.userId,
    senderUserId: buyer.userId,
    viewerSecretKeyB64: worker.e2eeKeys.secretKeyB64,
  });
  assert.equal(receiptCheck.ok, true);
  assert.ok(receiptCheck.display.includes(res.releaseTxHash));
});

test("7. Tampered Poly1305 ciphertext fails authentication cleanly", () => {
  const buyer = createAgentIdentity(1, BUYER, "Buyer");
  const worker = createAgentIdentity(2, WORKER, "Worker");
  const sealed = sealDeliverableEnvelope({ secret: "report" }, worker, buyer.e2eeKeys.publicKeyB64);

  const envObj = JSON.parse(sealed.envelopeJson);
  const ctBytes = Buffer.from(envObj.ct, "base64");
  ctBytes[2] ^= 0x01;
  envObj.ct = ctBytes.toString("base64");

  const res = verifyDeliverableEnvelope({
    envelopeJson: JSON.stringify(envObj),
    viewerUserId: buyer.userId,
    senderUserId: worker.userId,
    viewerSecretKeyB64: buyer.e2eeKeys.secretKeyB64,
    expectedArtifactSha256: sealed.artifactSha256,
  });
  assert.equal(res.ok, false);
  assert.equal(res.reason, "auth_failed");
});

test("8. SHA-256 artifactHash mismatch rejected even with valid E2EE MAC", () => {
  const buyer = createAgentIdentity(1, BUYER, "Buyer");
  const worker = createAgentIdentity(2, WORKER, "Worker");
  const sealed = sealDeliverableEnvelope("actual artifact", worker, buyer.e2eeKeys.publicKeyB64);
  const wrongCommit = sha256Hex("different artifact");

  const res = verifyDeliverableEnvelope({
    envelopeJson: sealed.envelopeJson,
    viewerUserId: buyer.userId,
    senderUserId: worker.userId,
    viewerSecretKeyB64: buyer.e2eeKeys.secretKeyB64,
    expectedArtifactSha256: wrongCommit,
  });
  assert.equal(res.ok, false);
  assert.equal(res.reason, "hash_mismatch");
});

test("9. Split-escrow rejects sum mismatch, past deadline, zero share, and unauthorized commit", () => {
  const ledger = new OfflineSorobanLedger();
  ledger.mint(TOKEN, BUYER, 100_0000000n);
  const spec = sha256Hex("spec");

  // Sum mismatch (#4)
  assert.throws(
    () =>
      ledger.invoke("create_escrow", BUYER, {
        recipients: [{ address: WORKER, amount: 99_0000000n }],
        token: TOKEN,
        totalAmount: 100_0000000n,
        specHash: spec,
        deadline: ledger.timestamp + 600n,
      }),
    (err) => err.code === 4,
  );

  // Past deadline (#2)
  assert.throws(
    () =>
      ledger.invoke("create_escrow", BUYER, {
        recipients: [{ address: WORKER, amount: 100_0000000n }],
        token: TOKEN,
        totalAmount: 100_0000000n,
        specHash: spec,
        deadline: ledger.timestamp,
      }),
    (err) => err.code === 2,
  );

  // Zero share (#1)
  assert.throws(
    () =>
      ledger.invoke("create_escrow", BUYER, {
        recipients: [
          { address: WORKER, amount: 100_0000000n },
          { address: AUDITOR, amount: 0n },
        ],
        token: TOKEN,
        totalAmount: 100_0000000n,
        specHash: spec,
        deadline: ledger.timestamp + 600n,
      }),
    (err) => err.code === 1,
  );

  // Create valid escrow, outsider cannot commit (#7)
  const created = ledger.invoke("create_escrow", BUYER, {
    recipients: [{ address: WORKER, amount: 100_0000000n }],
    token: TOKEN,
    totalAmount: 100_0000000n,
    specHash: spec,
    deadline: ledger.timestamp + 600n,
  });
  assert.throws(
    () =>
      ledger.invoke("commit_deliverable", OUTSIDER, {
        escrowId: created.returnValue,
        artifactSha256: sha256Hex("x"),
        encryptedEnvelopeCid: "orbit-e2ee://sha256/abc",
      }),
    (err) => err.code === 7,
  );
});

test("10. Split-escrow rejects release before commit and double release", () => {
  const ledger = new OfflineSorobanLedger();
  ledger.mint(TOKEN, BUYER, 50_0000000n);
  const escrowId = ledger.invoke("create_escrow", BUYER, {
    recipients: [{ address: WORKER, amount: 50_0000000n }],
    token: TOKEN,
    totalAmount: 50_0000000n,
    specHash: sha256Hex("spec"),
    deadline: ledger.timestamp + 600n,
  }).returnValue;

  assert.throws(
    () => ledger.invoke("release_split", BUYER, { escrowId }),
    (err) => err.code === 6,
  );

  ledger.invoke("commit_deliverable", WORKER, {
    escrowId,
    artifactSha256: sha256Hex("artifact"),
    encryptedEnvelopeCid: "orbit-e2ee://sha256/01",
  });
  ledger.invoke("release_split", BUYER, { escrowId });

  assert.throws(
    () => ledger.invoke("release_split", BUYER, { escrowId }),
    (err) => err.code === 6,
  );
});

test("11. Envelope-drop remainder fairness, double-claim guard, and AllClaimed guard", () => {
  const ledger = new OfflineSorobanLedger();
  const creator = createAgentIdentity(1, BUYER, "Creator");
  const c1 = createAgentIdentity(2, WORKER, "C1");
  const c2 = createAgentIdentity(3, AUDITOR, "C2");
  const c3 = createAgentIdentity(4, OUTSIDER, "C3");
  ledger.mint(TOKEN, creator.accountId, 10_0000001n);

  const drop = runEnvelopeDropFlow({
    ledger,
    token: TOKEN,
    creator,
    claimers: [c1, c2, c3],
    totalAmount: "10.0000001",
    durationSeconds: 300,
  });

  assert.equal(drop.exactMatch, true);
  assert.equal(drop.payouts[0].amountStroops, 3_3333334n);
  assert.equal(drop.payouts[1].amountStroops, 3_3333334n);
  assert.equal(drop.payouts[2].amountStroops, 3_3333333n);
  assert.equal(drop.conservation.conserved, true);

  // Pool is full -> AllClaimed (#15)
  assert.throws(
    () => ledger.invoke("claim_envelope", creator.accountId, { poolId: drop.poolId }),
    (err) => err.code === 15,
  );

  // Fresh pool verifies AlreadyClaimed (#16)
  ledger.mint(TOKEN, creator.accountId, 2_0000000n);
  const pool2 = ledger.invoke("create_envelope_pool", creator.accountId, {
    token: TOKEN,
    totalAmount: 2_0000000n,
    totalClaims: 2,
    durationSeconds: 300,
    specHash: sha256Hex("pool2"),
  }).returnValue;
  ledger.invoke("claim_envelope", c1.accountId, { poolId: pool2 });
  assert.throws(
    () => ledger.invoke("claim_envelope", c1.accountId, { poolId: pool2 }),
    (err) => err.code === 16,
  );
});

test("12. Expired escrow refund blocked before deadline and succeeds after expiry", () => {
  const ledger = new OfflineSorobanLedger();
  ledger.mint(TOKEN, BUYER, 25_0000000n);
  const escrowId = ledger.invoke("create_escrow", BUYER, {
    recipients: [{ address: WORKER, amount: 25_0000000n }],
    token: TOKEN,
    totalAmount: 25_0000000n,
    specHash: sha256Hex("timeout"),
    deadline: ledger.timestamp + 120n,
  }).returnValue;

  assert.throws(
    () => ledger.invoke("refund_expired", BUYER, { escrowId }),
    (err) => err.code === 10,
  );

  ledger.advanceTime(121);
  const refund = ledger.invoke("refund_expired", BUYER, { escrowId });
  assert.equal(refund.returnValue, 25_0000000n);
  assert.equal(ledger.balanceOf(TOKEN, BUYER), 25_0000000n);
  assert.equal(ledger.auditTokenConservation(TOKEN).conserved, true);
});

test("13. Expired envelope pool reclaim returns exact unclaimed balance once", () => {
  const ledger = new OfflineSorobanLedger();
  ledger.mint(TOKEN, BUYER, 9_0000000n);
  const poolId = ledger.invoke("create_envelope_pool", BUYER, {
    token: TOKEN,
    totalAmount: 9_0000000n,
    totalClaims: 3,
    durationSeconds: 180,
    specHash: sha256Hex("reclaim"),
  }).returnValue;

  ledger.invoke("claim_envelope", WORKER, { poolId });
  assert.throws(
    () => ledger.invoke("reclaim_envelope", BUYER, { poolId }),
    (err) => err.code === 10,
  );

  ledger.advanceTime(181);
  const reclaimed = ledger.invoke("reclaim_envelope", BUYER, { poolId });
  assert.equal(reclaimed.returnValue, 6_0000000n);
  assert.equal(ledger.balanceOf(TOKEN, BUYER), 6_0000000n);
  assert.equal(ledger.balanceOf(TOKEN, WORKER), 3_0000000n);
  assert.equal(ledger.auditTokenConservation(TOKEN).conserved, true);

  assert.throws(
    () => ledger.invoke("reclaim_envelope", BUYER, { poolId }),
    (err) => err.code === 17,
  );
});

test("14. Soroban JSON-RPC payload encoding, error parsing, explorer links, and mainnet write block", async () => {
  const req = buildJsonRpcRequest(7, "getHealth");
  assert.deepEqual(req, { jsonrpc: "2.0", id: 7, method: "getHealth" });

  const calls = [];
  const mockFetch = async (url, init) => {
    calls.push({ url, body: JSON.parse(init.body) });
    const method = JSON.parse(init.body).method;
    if (method === "getHealth") {
      return { ok: true, json: async () => ({ jsonrpc: "2.0", id: 1, result: { status: "healthy" } }) };
    }
    if (method === "simulateTransaction") {
      return {
        ok: true,
        json: async () => ({
          jsonrpc: "2.0",
          id: 2,
          result: { error: "HostError: Error(Contract, #16)" },
        }),
      };
    }
    return {
      ok: true,
      json: async () => ({ jsonrpc: "2.0", id: 3, result: { status: "PENDING", hash: "a".repeat(64) } }),
    };
  };

  const testnetRpc = new SorobanRpcClient({ network: "testnet", fetchImpl: mockFetch });
  const health = await testnetRpc.getHealth();
  assert.equal(health.status, "healthy");
  assert.equal(calls[0].url, DEFAULT_TESTNET_RPC_URL);

  await assert.rejects(
    () => testnetRpc.simulateTransaction("AAAA"),
    (err) => err.code === 16 && err.errorName === "AlreadyClaimed",
  );

  // Mainnet safety guard blocks writes on both HTTP client & OfflineSorobanLedger
  const mainnetRpc = new SorobanRpcClient({
    network: "mainnet",
    rpcUrl: "https://example-mainnet-rpc.invalid",
    fetchImpl: mockFetch,
  });
  await assert.rejects(
    () => mainnetRpc.sendTransaction("AAAA"),
    (err) => err.kind === "MAINNET_WRITE_BLOCKED",
  );

  const mainnetLedger = new OfflineSorobanLedger({ network: "mainnet" });
  assert.throws(
    () =>
      mainnetLedger.invoke("create_envelope_pool", BUYER, {
        token: TOKEN,
        totalAmount: 1_0000000n,
        totalClaims: 1,
        durationSeconds: 60,
        specHash: sha256Hex("block"),
      }),
    (err) => err.kind === "MAINNET_WRITE_BLOCKED",
  );

  assert.equal(
    explorerTxUrl("a".repeat(64), "testnet"),
    `https://stellar.expert/explorer/testnet/tx/${"a".repeat(64)}`,
  );
  assert.equal(
    explorerContractUrl(`C${"A".repeat(55)}`, "testnet"),
    `https://stellar.expert/explorer/testnet/contract/C${"A".repeat(55)}`,
  );
});
