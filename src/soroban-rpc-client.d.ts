export const STELLAR_DECIMALS: 7;
export const STROOPS_PER_UNIT: bigint;
export const MAX_U32: number;
export const DEFAULT_TESTNET_RPC_URL: string;
export const DEFAULT_TESTNET_PASSPHRASE: string;
export const DEFAULT_MAINNET_PASSPHRASE: string;
export const DEFAULT_CONTRACT_ID: string;
export const ORBIT_ESCROW_ERRORS: Readonly<Record<number, { name: string; message: string }>>;

export class SorobanRpcError extends Error {
  kind: string;
  code?: number;
  errorName?: string;
  txHash?: string;
  constructor(kind: string, message: string, extra?: { code?: number; errorName?: string; txHash?: string });
}

export function isValidContractId(id: string | null | undefined): id is string;
export function isValidAccountId(id: string | null | undefined): id is string;
export function isValidTxHash(hash: string | null | undefined): hash is string;
export function isValidSha256Hex(hex: string | null | undefined): hex is string;
export function explorerTxUrl(txHash: string, network?: "testnet" | "mainnet"): string;
export function explorerContractUrl(contractId: string, network?: "testnet" | "mainnet"): string;
export function amountToStroops(amount: string | number): bigint;
export function stroopsToAmount(stroops: bigint, trimTrailingZeros?: boolean): string;
export function formatSignedStroopsDelta(delta: bigint): string;

export const scVal: {
  address(value: string): { type: "scvAddress"; value: string };
  i128(value: bigint | number | string): { type: "scvI128"; value: string };
  u32(value: number): { type: "scvU32"; value: number };
  u64(value: bigint | number | string): { type: "scvU64"; value: string };
  bytes32(hex: string): { type: "scvBytes"; length: 32; value: string };
  string(value: string): { type: "scvString"; value: string };
  vec(items: unknown[]): { type: "scvVec"; value: unknown[] };
  recipientShare(address: string, amountStroops: bigint | number | string): { type: "scvMap"; value: unknown[] };
};

export function buildJsonRpcRequest(id: number, method: string, params?: unknown): { jsonrpc: "2.0"; id: number; method: string; params?: unknown };
export function encodeContractInvocationEnvelope(input: {
  networkPassphrase?: string;
  contractId: string;
  method: string;
  args?: unknown[];
  caller?: string;
}): string;
export function parseContractError(rawError: unknown): { code: number; name: string; message: string } | null;

export class SorobanRpcClient {
  network: "testnet" | "mainnet";
  allowMainnetWrites: boolean;
  rpcUrl: string;
  networkPassphrase: string;
  constructor(options?: {
    network?: "testnet" | "mainnet";
    allowMainnetWrites?: boolean;
    rpcUrl?: string;
    networkPassphrase?: string;
    fetchImpl?: typeof fetch;
    env?: Record<string, string | undefined>;
  });
  callRpc(method: string, params?: unknown): Promise<any>;
  getHealth(): Promise<any>;
  getLatestLedger(): Promise<any>;
  getAccount(address: string): Promise<any>;
  simulateTransaction(transactionXdr: string): Promise<any>;
  sendTransaction(transactionXdr: string): Promise<any>;
  getTransaction(hash: string): Promise<any>;
}

export interface ConservationAudit {
  token: string;
  totalMintedStroops: bigint;
  totalBalancesStroops: bigint;
  deltaStroops: bigint;
  deltaFormatted: string;
  conserved: boolean;
}

export class OfflineSorobanLedger {
  network: "testnet" | "mainnet";
  allowMainnetWrites: boolean;
  contractId: string;
  ledgerSequence: number;
  timestamp: bigint;
  events: Array<{ topic: unknown[]; data: Record<string, unknown> }>;
  constructor(options?: {
    network?: "testnet" | "mainnet";
    allowMainnetWrites?: boolean;
    contractId?: string;
    initialLedger?: number;
    initialTimestamp?: bigint | number;
  });
  mint(token: string, address: string, amountStroops: bigint | number): void;
  balanceOf(token: string, address: string): bigint;
  advanceTime(seconds: bigint | number): void;
  auditTokenConservation(token: string): ConservationAudit;
  invoke(
    method: string,
    caller: string,
    params: Record<string, unknown>,
    encodedArgs?: unknown[],
  ): {
    simulated?: boolean;
    status: string;
    txHash: string | null;
    ledger?: number;
    latestLedger?: number;
    returnValue: any;
    transactionXdr: string;
  };
  getTransaction(txHash: string): Record<string, unknown>;
}
