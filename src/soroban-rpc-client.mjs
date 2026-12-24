/**
 * Zero-dependency Soroban JSON-RPC 2.0 client + deterministic OfflineSorobanLedger simulator.
 * Strictly aligned with `contracts/orbit_escrow/src/lib.rs` (Soroban SDK v22, Error codes 1..18).
 *
 * Safety defaults:
 * - Mainnet writes are BLOCKED by default unless `allowMainnetWrites: true` is explicitly passed.
 * - Zero floating-point math: strict BigInt 7-decimal stroop conversions (`10_000_000n` stroops/unit).
 */

import crypto from "node:crypto";

export const STELLAR_DECIMALS = 7;
export const STROOPS_PER_UNIT = 10_000_000n;
export const MAX_U32 = 4_294_967_295;
export const DEFAULT_TESTNET_RPC_URL = "https://soroban-testnet.stellar.org";
export const DEFAULT_TESTNET_PASSPHRASE = "Test SDF Network ; September 2015";
export const DEFAULT_MAINNET_PASSPHRASE = "Public Global Stellar Network ; September 2015";
export const DEFAULT_CONTRACT_ID = "CORB1TESCR0W00000000000000000000000000000000000000000000";

// Exact error table matching contracts/orbit_escrow/src/lib.rs enum Error (1..18)
export const ORBIT_ESCROW_ERRORS = Object.freeze({
  1: { name: "InvalidAmount", message: "Amount must be strictly greater than zero" },
  2: { name: "InvalidDeadline", message: "Deadline must be strictly in the future" },
  3: { name: "InvalidRecipients", message: "At least one recipient share is required" },
  4: { name: "SplitSumMismatch", message: "Sum of recipient shares must equal total_amount" },
  5: { name: "EscrowNotFound", message: "Escrow ID not found" },
  6: { name: "InvalidStatus", message: "Escrow state does not permit this operation" },
  7: { name: "Unauthorized", message: "Caller is not authorized for this action" },
  8: { name: "InvalidCommitment", message: "Encrypted envelope CID cannot be empty" },
  9: { name: "DeadlinePassed", message: "Escrow deadline has already passed" },
  10: { name: "NotExpired", message: "Escrow/pool has not expired yet" },
  11: { name: "InvalidClaims", message: "total_claims must be at least 1" },
  12: { name: "InvalidDuration", message: "duration_seconds must be greater than zero" },
  13: { name: "PoolNotFound", message: "Envelope pool ID not found" },
  14: { name: "PoolExpired", message: "Envelope pool has expired" },
  15: { name: "AllClaimed", message: "All shares in this envelope pool have been claimed" },
  16: { name: "AlreadyClaimed", message: "Address has already claimed from this envelope pool" },
  17: { name: "NothingToReclaim", message: "No unclaimed balance remaining to reclaim" },
  18: { name: "Overflow", message: "Arithmetic overflow in OrbitEscrow contract" },
});

export class SorobanRpcError extends Error {
  constructor(kind, message, extra = {}) {
    super(message);
    this.name = "SorobanRpcError";
    this.kind = kind;
    this.code = extra.code;
    this.errorName = extra.errorName;
    this.txHash = extra.txHash;
  }
}

export function isValidContractId(id) {
  return typeof id === "string" && /^C[A-Z2-7]{55}$/.test(id);
}

export function isValidAccountId(id) {
  return typeof id === "string" && /^G[A-Z2-7]{55}$/.test(id);
}

export function isValidTxHash(hash) {
  return typeof hash === "string" && /^[0-9a-fA-F]{64}$/.test(hash);
}

export function isValidSha256Hex(hex) {
  return typeof hex === "string" && /^[0-9a-fA-F]{64}$/.test(hex);
}

export function explorerTxUrl(txHash, network = "testnet") {
  if (!isValidTxHash(txHash)) {
    throw new SorobanRpcError("INVALID_INPUT", "Invalid 64-hex Stellar transaction hash");
  }
  return `https://stellar.expert/explorer/${network === "mainnet" ? "public" : "testnet"}/tx/${txHash}`;
}

export function explorerContractUrl(contractId, network = "testnet") {
  if (!isValidContractId(contractId)) {
    throw new SorobanRpcError("INVALID_INPUT", "Invalid Soroban C... contract ID");
  }
  return `https://stellar.expert/explorer/${network === "mainnet" ? "public" : "testnet"}/contract/${contractId}`;
}

/**
 * Strict decimal-to-stroops BigInt conversion (ZERO floating-point drift).
 */
export function amountToStroops(amount) {
  const raw = typeof amount === "number" ? amount.toString() : String(amount ?? "").trim();
  if (!/^\d+(\.\d{1,7})?$/.test(raw)) {
    throw new SorobanRpcError(
      "INVALID_INPUT",
      `Amount "${raw}" must be a positive decimal with at most 7 decimal places`,
    );
  }
  const [whole, frac = ""] = raw.split(".");
  const stroops = BigInt(whole) * STROOPS_PER_UNIT + BigInt(frac.padEnd(STELLAR_DECIMALS, "0"));
  if (stroops <= 0n) {
    throw new SorobanRpcError("INVALID_INPUT", "Amount must be strictly greater than zero");
  }
  return stroops;
}

export function stroopsToAmount(stroops, trimTrailingZeros = false) {
  if (typeof stroops !== "bigint" || stroops < 0n) {
    throw new SorobanRpcError("INVALID_INPUT", "Stroops must be a non-negative bigint");
  }
  const whole = stroops / STROOPS_PER_UNIT;
  const frac = (stroops % STROOPS_PER_UNIT).toString().padStart(STELLAR_DECIMALS, "0");
  if (!trimTrailingZeros) return `${whole}.${frac}`;
  const trimmed = frac.replace(/0+$/, "");
  return trimmed.length ? `${whole}.${trimmed}` : `${whole}`;
}

export function formatSignedStroopsDelta(delta) {
  if (typeof delta !== "bigint") {
    throw new SorobanRpcError("INVALID_INPUT", "Delta must be a bigint");
  }
  const sign = delta < 0n ? "-" : "+";
  const abs = delta < 0n ? -delta : delta;
  return `${sign}${stroopsToAmount(abs, false)}`;
}

// --- Typed Soroban ScVal JSON descriptors ---
export const scVal = Object.freeze({
  address: (value) => ({ type: "scvAddress", value }),
  i128: (value) => {
    const v = BigInt(value);
    return { type: "scvI128", value: v.toString() };
  },
  u32: (value) => {
    if (!Number.isInteger(value) || value < 0 || value > MAX_U32) {
      throw new SorobanRpcError("INVALID_INPUT", `Invalid u32: ${value}`);
    }
    return { type: "scvU32", value };
  },
  u64: (value) => {
    const v = BigInt(value);
    if (v < 0n || v > 0xffff_ffff_ffff_ffffn) {
      throw new SorobanRpcError("INVALID_INPUT", `Invalid u64: ${value}`);
    }
    return { type: "scvU64", value: v.toString() };
  },
  bytes32: (hex) => {
    if (!isValidSha256Hex(hex)) {
      throw new SorobanRpcError("INVALID_INPUT", "bytes32 requires a 64-character hex digest");
    }
    return { type: "scvBytes", length: 32, value: hex.toLowerCase() };
  },
  string: (value) => {
    if (typeof value !== "string") {
      throw new SorobanRpcError("INVALID_INPUT", "scVal.string expects a string");
    }
    return { type: "scvString", value };
  },
  vec: (items) => {
    if (!Array.isArray(items)) {
      throw new SorobanRpcError("INVALID_INPUT", "scVal.vec expects an array");
    }
    return { type: "scvVec", value: items };
  },
  recipientShare: (address, amountStroops) => ({
    type: "scvMap",
    value: [
      { key: { type: "scvSymbol", value: "address" }, val: scVal.address(address) },
      { key: { type: "scvSymbol", value: "amount" }, val: scVal.i128(amountStroops) },
    ],
  }),
});

export function buildJsonRpcRequest(id, method, params = undefined) {
  const payload = { jsonrpc: "2.0", id, method };
  if (params !== undefined) payload.params = params;
  return payload;
}

export function encodeContractInvocationEnvelope({
  networkPassphrase = DEFAULT_TESTNET_PASSPHRASE,
  contractId,
  method,
  args,
  caller,
}) {
  if (!contractId || typeof method !== "string" || !method.length) {
    throw new SorobanRpcError("INVALID_INPUT", "contractId and method are required");
  }
  const canonical = {
    networkPassphrase,
    contractId,
    method,
    caller: caller || null,
    args: Array.isArray(args) ? args : [],
  };
  return Buffer.from(JSON.stringify(canonical), "utf8").toString("base64");
}

export function parseContractError(rawError) {
  const text =
    typeof rawError === "string"
      ? rawError
      : rawError && typeof rawError === "object"
        ? `${rawError.message ?? ""} ${JSON.stringify(rawError)}`
        : String(rawError ?? "");
  const m =
    text.match(/Error\(\s*Contract\s*,\s*#(\d+)\s*\)/i) ||
    text.match(/contract\s+error\s*[:#]?\s*(\d+)/i);
  if (!m) return null;
  const code = Number(m[1]);
  const hit = ORBIT_ESCROW_ERRORS[code];
  return hit ? { code, name: hit.name, message: hit.message } : null;
}

/**
 * Pure ESM Soroban JSON-RPC 2.0 HTTP Client (compatible with Testnet & custom RPC nodes).
 */
export class SorobanRpcClient {
  constructor(options = {}) {
    const env = options.env || (typeof process !== "undefined" ? process.env : {});
    this.network = options.network || (env.STELLAR_NETWORK === "mainnet" ? "mainnet" : "testnet");
    this.allowMainnetWrites = Boolean(options.allowMainnetWrites);
    this.rpcUrl = (
      options.rpcUrl ||
      env.SOROBAN_RPC_URL ||
      (this.network === "testnet" ? DEFAULT_TESTNET_RPC_URL : "")
    ).trim();
    this.networkPassphrase =
      options.networkPassphrase ||
      env.STELLAR_NETWORK_PASSPHRASE ||
      (this.network === "mainnet" ? DEFAULT_MAINNET_PASSPHRASE : DEFAULT_TESTNET_PASSPHRASE);
    this.fetchImpl = options.fetchImpl || globalThis.fetch;
    this._nextRpcId = 1;
  }

  _assertRpcReady() {
    if (!this.rpcUrl) {
      throw new SorobanRpcError(
        "INVALID_CONFIG",
        "SOROBAN_RPC_URL is required when connecting to mainnet",
      );
    }
    if (typeof this.fetchImpl !== "function") {
      throw new SorobanRpcError("INVALID_CONFIG", "globalThis.fetch is unavailable");
    }
  }

  _assertWriteAllowed() {
    if (this.network === "mainnet" && !this.allowMainnetWrites) {
      throw new SorobanRpcError(
        "MAINNET_WRITE_BLOCKED",
        "Refusing state-changing transaction on Stellar Mainnet (read-only safety guard active). Set allowMainnetWrites: true to override.",
      );
    }
  }

  async callRpc(method, params) {
    this._assertRpcReady();
    const id = this._nextRpcId++;
    const body = buildJsonRpcRequest(id, method, params);
    const res = await this.fetchImpl(this.rpcUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    if (!res.ok) {
      throw new SorobanRpcError("RPC_HTTP_ERROR", `Soroban RPC HTTP ${res.status} on ${method}`);
    }
    const json = await res.json();
    if (json?.error) {
      const parsed = parseContractError(json.error);
      if (parsed) {
        throw new SorobanRpcError("CONTRACT_ERROR", parsed.message, {
          code: parsed.code,
          errorName: parsed.name,
        });
      }
      throw new SorobanRpcError(
        "RPC_ERROR",
        json.error.message || JSON.stringify(json.error),
      );
    }
    return json.result;
  }

  getHealth() {
    return this.callRpc("getHealth");
  }

  getLatestLedger() {
    return this.callRpc("getLatestLedger");
  }

  getAccount(address) {
    if (!isValidAccountId(address)) {
      throw new SorobanRpcError("INVALID_INPUT", `Invalid Stellar account ID: ${address}`);
    }
    return this.callRpc("getAccount", { address });
  }

  async simulateTransaction(transactionXdr) {
    const result = await this.callRpc("simulateTransaction", { transaction: transactionXdr });
    if (result?.error) {
      const parsed = parseContractError(result.error);
      if (parsed) {
        throw new SorobanRpcError("CONTRACT_ERROR", parsed.message, {
          code: parsed.code,
          errorName: parsed.name,
        });
      }
      throw new SorobanRpcError("SIMULATION_ERROR", result.error);
    }
    return result;
  }

  async sendTransaction(transactionXdr) {
    this._assertWriteAllowed();
    const result = await this.callRpc("sendTransaction", { transaction: transactionXdr });
    if (result?.status === "ERROR") {
      const parsed = parseContractError(result.errorResult);
      if (parsed) {
        throw new SorobanRpcError("CONTRACT_ERROR", parsed.message, {
          code: parsed.code,
          errorName: parsed.name,
        });
      }
      throw new SorobanRpcError("SEND_ERROR", "Soroban sendTransaction returned ERROR");
    }
    return result;
  }

  getTransaction(hash) {
    if (!isValidTxHash(hash)) {
      throw new SorobanRpcError("INVALID_INPUT", `Invalid transaction hash: ${hash}`);
    }
    return this.callRpc("getTransaction", { hash });
  }
}

/**
 * Deterministic in-memory Soroban Ledger Simulator mirroring `contracts/orbit_escrow/src/lib.rs`.
 * Supports full `simulateTransaction` -> `sendTransaction` -> `getTransaction` lifecycle,
 * exact BigInt stroop conservation audits, error codes 1..18, and mainnet write safety guard.
 */
export class OfflineSorobanLedger {
  constructor(options = {}) {
    this.network = options.network || "testnet";
    this.allowMainnetWrites = Boolean(options.allowMainnetWrites);
    this.contractId = options.contractId || DEFAULT_CONTRACT_ID;
    this.ledgerSequence = Number(options.initialLedger || 5_000_000);
    this.timestamp = BigInt(options.initialTimestamp ?? 1_766_589_000);
    this.nextEscrowId = 0;
    this.nextPoolId = 0;
    this.balances = new Map(); // key: `${token}:${address}` -> bigint
    this.totalMinted = new Map(); // key: token -> bigint
    this.escrows = new Map(); // id -> record
    this.pools = new Map(); // id -> record
    this.poolClaims = new Set(); // `${poolId}:${address}`
    this.transactions = new Map(); // txHash -> result
    this.events = [];
    this._txSeq = 0;
  }

  _balKey(token, address) {
    return `${token}:${address}`;
  }

  _fail(code, customMsg = undefined) {
    const info = ORBIT_ESCROW_ERRORS[code];
    throw new SorobanRpcError(
      "CONTRACT_ERROR",
      `Error(Contract, #${code}): ${customMsg || info.message}`,
      { code, errorName: info.name },
    );
  }

  _transfer(token, from, to, amountStroops) {
    if (amountStroops <= 0n) this._fail(1);
    const fromKey = this._balKey(token, from);
    const fromBal = this.balances.get(fromKey) ?? 0n;
    if (fromBal < amountStroops) {
      throw new SorobanRpcError(
        "INSUFFICIENT_BALANCE",
        `Insufficient balance for ${from}: has ${stroopsToAmount(fromBal, true)}, needs ${stroopsToAmount(amountStroops, true)}`,
      );
    }
    const toKey = this._balKey(token, to);
    const toBal = this.balances.get(toKey) ?? 0n;
    this.balances.set(fromKey, fromBal - amountStroops);
    this.balances.set(toKey, toBal + amountStroops);
  }

  mint(token, address, amountStroops) {
    const amt = BigInt(amountStroops);
    if (amt <= 0n) throw new SorobanRpcError("INVALID_INPUT", "Mint amount must be > 0");
    const key = this._balKey(token, address);
    this.balances.set(key, (this.balances.get(key) ?? 0n) + amt);
    this.totalMinted.set(token, (this.totalMinted.get(token) ?? 0n) + amt);
  }

  balanceOf(token, address) {
    return this.balances.get(this._balKey(token, address)) ?? 0n;
  }

  advanceTime(seconds) {
    const delta = BigInt(seconds);
    if (delta < 0n) throw new SorobanRpcError("INVALID_INPUT", "Cannot rewind ledger time");
    this.timestamp += delta;
    this.ledgerSequence += Math.max(1, Number(delta / 5n));
  }

  auditTokenConservation(token) {
    const minted = this.totalMinted.get(token) ?? 0n;
    let sum = 0n;
    const prefix = `${token}:`;
    for (const [key, val] of this.balances.entries()) {
      if (key.startsWith(prefix)) sum += val;
    }
    const delta = sum - minted;
    return {
      token,
      totalMintedStroops: minted,
      totalBalancesStroops: sum,
      deltaStroops: delta,
      deltaFormatted: formatSignedStroopsDelta(delta),
      conserved: delta === 0n,
    };
  }

  _executeInvocation(method, caller, params, mutate) {
    const now = this.timestamp;
    const execTransfer = (token, from, to, amt) => {
      if (mutate) this._transfer(token, from, to, amt);
      else {
        const bal = this.balanceOf(token, from);
        if (bal < amt) {
          throw new SorobanRpcError("INSUFFICIENT_BALANCE", `Insufficient balance for ${from}`);
        }
      }
    };

    switch (method) {
      case "create_escrow": {
        const { recipients, token, totalAmount, specHash, deadline } = params;
        const total = BigInt(totalAmount);
        const dl = BigInt(deadline);
        if (total <= 0n) this._fail(1);
        if (dl <= now) this._fail(2);
        if (!Array.isArray(recipients) || recipients.length === 0) this._fail(3);
        if (!isValidSha256Hex(specHash)) {
          throw new SorobanRpcError("INVALID_INPUT", "specHash must be 64-hex SHA-256");
        }

        let sum = 0n;
        const normalized = recipients.map((r) => {
          const amt = BigInt(r.amount);
          if (amt <= 0n) this._fail(1);
          sum += amt;
          return { address: r.address, amount: amt };
        });
        if (sum !== total) this._fail(4);

        execTransfer(token, caller, this.contractId, total);
        const id = this.nextEscrowId + 1;
        if (mutate) {
          this.nextEscrowId = id;
          this.escrows.set(id, {
            id,
            client: caller,
            token,
            totalAmount: total,
            recipients: normalized,
            specHash: specHash.toLowerCase(),
            deadline: dl,
            status: "Funded",
            committedBy: null,
            artifactSha256: null,
            encryptedEnvelopeCid: null,
          });
          this.events.push({ topic: ["esc_new", id], data: { client: caller, totalAmount: total.toString() } });
        }
        return id;
      }

      case "commit_deliverable": {
        const { escrowId, artifactSha256, encryptedEnvelopeCid } = params;
        const escrow = this.escrows.get(Number(escrowId));
        if (!escrow) this._fail(5);
        if (escrow.status !== "Funded") this._fail(6);
        if (now > escrow.deadline) this._fail(9);
        if (!escrow.recipients.some((r) => r.address === caller)) this._fail(7);
        if (typeof encryptedEnvelopeCid !== "string" || encryptedEnvelopeCid.length === 0) this._fail(8);
        if (!isValidSha256Hex(artifactSha256)) {
          throw new SorobanRpcError("INVALID_INPUT", "artifactSha256 must be 64-hex SHA-256");
        }
        if (mutate) {
          escrow.status = "Committed";
          escrow.committedBy = caller;
          escrow.artifactSha256 = artifactSha256.toLowerCase();
          escrow.encryptedEnvelopeCid = encryptedEnvelopeCid;
          this.events.push({
            topic: ["commit", escrow.id],
            data: { worker: caller, artifactSha256: artifactSha256.toLowerCase() },
          });
        }
        return true;
      }

      case "release_split": {
        const { escrowId } = params;
        const escrow = this.escrows.get(Number(escrowId));
        if (!escrow) this._fail(5);
        if (escrow.client !== caller) this._fail(7);
        if (escrow.status !== "Committed") this._fail(6);

        let sum = 0n;
        for (const r of escrow.recipients) {
          if (r.amount <= 0n) this._fail(1);
          sum += r.amount;
        }
        if (sum !== escrow.totalAmount) this._fail(4);

        if (mutate) {
          for (const r of escrow.recipients) {
            this._transfer(escrow.token, this.contractId, r.address, r.amount);
          }
          escrow.status = "Released";
          this.events.push({
            topic: ["release", escrow.id],
            data: { totalAmount: escrow.totalAmount.toString() },
          });
        }
        return true;
      }

      case "refund_expired": {
        const { escrowId } = params;
        const escrow = this.escrows.get(Number(escrowId));
        if (!escrow) this._fail(5);
        if (escrow.client !== caller) this._fail(7);
        if (escrow.status !== "Funded" && escrow.status !== "Committed") this._fail(6);
        if (now <= escrow.deadline) this._fail(10);

        if (mutate) {
          this._transfer(escrow.token, this.contractId, escrow.client, escrow.totalAmount);
          escrow.status = "Refunded";
          this.events.push({
            topic: ["refund", escrow.id],
            data: { client: caller, amount: escrow.totalAmount.toString() },
          });
        }
        return escrow.totalAmount;
      }

      case "create_envelope_pool": {
        const { token, totalAmount, totalClaims, durationSeconds, specHash } = params;
        const total = BigInt(totalAmount);
        const claims = Number(totalClaims);
        const duration = BigInt(durationSeconds);
        if (total <= 0n) this._fail(1);
        if (!Number.isInteger(claims) || claims <= 0) this._fail(11);
        if (duration <= 0n) this._fail(12);
        if (total / BigInt(claims) <= 0n) this._fail(1);
        if (!isValidSha256Hex(specHash)) {
          throw new SorobanRpcError("INVALID_INPUT", "specHash must be 64-hex SHA-256");
        }

        execTransfer(token, caller, this.contractId, total);
        const id = this.nextPoolId + 1;
        if (mutate) {
          this.nextPoolId = id;
          this.pools.set(id, {
            id,
            creator: caller,
            token,
            totalAmount: total,
            claimedAmount: 0n,
            totalClaims: claims,
            claimedCount: 0,
            expiresAt: now + duration,
            specHash: specHash.toLowerCase(),
            reclaimed: false,
          });
          this.events.push({
            topic: ["pool_new", id],
            data: { creator: caller, totalAmount: total.toString() },
          });
        }
        return id;
      }

      case "claim_envelope": {
        const { poolId } = params;
        const pool = this.pools.get(Number(poolId));
        if (!pool) this._fail(13);
        if (now > pool.expiresAt) this._fail(14);
        if (pool.claimedCount >= pool.totalClaims) this._fail(15);
        const claimKey = `${pool.id}:${caller}`;
        if (this.poolClaims.has(claimKey)) this._fail(16);

        const claimsBig = BigInt(pool.totalClaims);
        const base = pool.totalAmount / claimsBig;
        const remainder = pool.totalAmount % claimsBig;
        const payout = BigInt(pool.claimedCount) < remainder ? base + 1n : base;

        if (mutate) {
          pool.claimedCount += 1;
          pool.claimedAmount += payout;
          this.poolClaims.add(claimKey);
          this._transfer(pool.token, this.contractId, caller, payout);
          this.events.push({
            topic: ["claim", pool.id],
            data: { claimer: caller, payout: payout.toString() },
          });
        }
        return payout;
      }

      case "reclaim_envelope": {
        const { poolId } = params;
        const pool = this.pools.get(Number(poolId));
        if (!pool) this._fail(13);
        if (pool.creator !== caller) this._fail(7);
        if (now <= pool.expiresAt) this._fail(10);
        if (pool.reclaimed) this._fail(17);
        const remaining = pool.totalAmount - pool.claimedAmount;
        if (remaining <= 0n) this._fail(17);

        if (mutate) {
          pool.reclaimed = true;
          pool.claimedAmount = pool.totalAmount;
          this._transfer(pool.token, this.contractId, pool.creator, remaining);
          this.events.push({
            topic: ["reclaim", pool.id],
            data: { creator: caller, remaining: remaining.toString() },
          });
        }
        return remaining;
      }

      case "get_escrow": {
        const escrow = this.escrows.get(Number(params.escrowId));
        if (!escrow) this._fail(5);
        return structuredClone(escrow);
      }

      case "get_pool": {
        const pool = this.pools.get(Number(params.poolId));
        if (!pool) this._fail(13);
        return structuredClone(pool);
      }

      default:
        throw new SorobanRpcError("INVALID_INPUT", `Unknown contract method: ${method}`);
    }
  }

  /**
   * Simulates and (optionally) submits a contract call through JSON-RPC shaped responses.
   */
  invoke(method, caller, params, encodedArgs = []) {
    const readOnly = method === "get_escrow" || method === "get_pool";
    if (!readOnly && this.network === "mainnet" && !this.allowMainnetWrites) {
      throw new SorobanRpcError(
        "MAINNET_WRITE_BLOCKED",
        "OfflineSorobanLedger refuses mutating call on mainnet unless allowMainnetWrites: true",
      );
    }

    const txEnvelopeXdr = encodeContractInvocationEnvelope({
      networkPassphrase: this.network === "mainnet" ? DEFAULT_MAINNET_PASSPHRASE : DEFAULT_TESTNET_PASSPHRASE,
      contractId: this.contractId,
      method,
      caller,
      args: encodedArgs,
    });

    // Step 1: simulateTransaction (non-mutating dry run)
    const simResult = this._executeInvocation(method, caller, params, false);
    if (readOnly) {
      return {
        simulated: true,
        txHash: null,
        status: "SIMULATED",
        returnValue: simResult,
        transactionXdr: txEnvelopeXdr,
      };
    }

    // Step 2: sendTransaction (deterministic hash + commit)
    this._txSeq += 1;
    const txHash = crypto
      .createHash("sha256")
      .update(`${this.ledgerSequence}:${this._txSeq}:${txEnvelopeXdr}`)
      .digest("hex");

    const finalValue = this._executeInvocation(method, caller, params, true);
    this.ledgerSequence += 1;

    const record = {
      status: "SUCCESS",
      txHash,
      ledger: this.ledgerSequence,
      latestLedger: this.ledgerSequence,
      returnValue: finalValue,
      transactionXdr: txEnvelopeXdr,
    };
    this.transactions.set(txHash, record);
    return record;
  }

  getTransaction(txHash) {
    return this.transactions.get(txHash) ?? { status: "NOT_FOUND" };
  }
}
