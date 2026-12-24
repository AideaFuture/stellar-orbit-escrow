export const BOX_PUBLIC_KEY_LENGTH: 32;
export const BOX_SECRET_KEY_LENGTH: 32;
export const BOX_SHARED_KEY_LENGTH: 32;
export const BOX_NONCE_LENGTH: 24;
export const BOX_OVERHEAD_LENGTH: 16;

export const E2EE_ALG: "x25519-xsalsa20-poly1305";
export const E2EE_ENVELOPE_VERSION: 1;
export const E2EE_STORAGE_PREFIX: "ping_e2ee_keypair_v1:";
export const MAX_ENCRYPTED_ENVELOPE_CHARS: 16384;
export const FALLBACK_UNLINKED: string;
export const FALLBACK_CORRUPTED: string;
export const FALLBACK_UNSUPPORTED: string;
export const FALLBACK_SIDEBAR: string;

export interface BoxKeyPair {
  publicKey: Uint8Array;
  secretKey: Uint8Array;
}

export interface StoredE2eeKeypair {
  publicKeyB64: string;
  secretKeyB64: string;
  createdAt: string;
}

export interface E2eeEnvelope {
  v: 1;
  alg: "x25519-xsalsa20-poly1305";
  nonce: string;
  ct: string;
  senderPub: string;
  recipientPub: string;
}

export interface DecryptResult {
  ok: boolean;
  display: string;
  reason?: "missing_key" | "corrupted" | "unsupported" | "auth_failed";
}

export interface ServerValidationResult {
  status: 200 | 400 | 413;
  error?: string;
  envelope?: E2eeEnvelope;
}

export interface NaclBoxFacade {
  (msg: Uint8Array, nonce24: Uint8Array, theirPublicKey: Uint8Array, mySecretKey: Uint8Array): Uint8Array;
  open: {
    (boxed: Uint8Array, nonce24: Uint8Array, theirPublicKey: Uint8Array, mySecretKey: Uint8Array): Uint8Array | null;
    after(boxed: Uint8Array, nonce24: Uint8Array, key32: Uint8Array): Uint8Array | null;
  };
  before(theirPublicKey: Uint8Array, mySecretKey: Uint8Array): Uint8Array;
  after(msg: Uint8Array, nonce24: Uint8Array, key32: Uint8Array): Uint8Array;
  keyPair: {
    (): BoxKeyPair;
    fromSecretKey(secretKey: Uint8Array): BoxKeyPair;
  };
  publicKeyLength: 32;
  secretKeyLength: 32;
  sharedKeyLength: 32;
  nonceLength: 24;
  overheadLength: 16;
}

export function scalarMult(scalar: Uint8Array, point: Uint8Array): Uint8Array;
export function scalarMultBase(secretKey: Uint8Array): Uint8Array;
export function hsalsa20(input16: Uint8Array, key32: Uint8Array): Uint8Array;
export function salsa20Block(blockInput16: Uint8Array, key32: Uint8Array): Uint8Array;
export function xsalsa20Xor(msg: Uint8Array, nonce24: Uint8Array, key32: Uint8Array): Uint8Array;
export function poly1305(msg: Uint8Array, key32: Uint8Array): Uint8Array;
export function timingSafeEqualBytes(a: Uint8Array, b: Uint8Array): boolean;
export function isAllZeroBytes(bytes: Uint8Array): boolean;
export function randomBytes(length: number): Uint8Array;
export function secretbox(msg: Uint8Array, nonce24: Uint8Array, key32: Uint8Array): Uint8Array;
export function secretboxOpen(boxed: Uint8Array, nonce24: Uint8Array, key32: Uint8Array): Uint8Array | null;
export function boxKeyPair(): BoxKeyPair;
export function boxKeyPairFromSecretKey(secretKey: Uint8Array): BoxKeyPair;
export function boxBefore(theirPublicKey: Uint8Array, mySecretKey: Uint8Array): Uint8Array;
export function box(msg: Uint8Array, nonce24: Uint8Array, theirPublicKey: Uint8Array, mySecretKey: Uint8Array): Uint8Array;
export function boxOpen(boxed: Uint8Array, nonce24: Uint8Array, theirPublicKey: Uint8Array, mySecretKey: Uint8Array): Uint8Array | null;

export const naclBox: NaclBoxFacade;
export const nacl: {
  box: NaclBoxFacade;
  secretbox: {
    (msg: Uint8Array, nonce24: Uint8Array, key32: Uint8Array): Uint8Array;
    open(boxed: Uint8Array, nonce24: Uint8Array, key32: Uint8Array): Uint8Array | null;
    keyLength: 32;
    nonceLength: 24;
    overheadLength: 16;
  };
  scalarMult: {
    (scalar: Uint8Array, point: Uint8Array): Uint8Array;
    base(secretKey: Uint8Array): Uint8Array;
    scalarLength: 32;
    groupElementLength: 32;
  };
  randomBytes(length: number): Uint8Array;
  verify(a: Uint8Array, b: Uint8Array): boolean;
};

export function bytesToBase64(bytes: Uint8Array): string;
export function base64ToBytes(b64: string): Uint8Array | null;
export function isValidX25519PublicKeyB64(b64: string | null | undefined): b64 is string;
export function isValidX25519SecretKeyB64(b64: string | null | undefined): b64 is string;
export function generateE2eeKeypair(boxImpl?: NaclBoxFacade): StoredE2eeKeypair;
export function parseE2eeEnvelope(rawText: string | null | undefined): E2eeEnvelope | null;
export function encryptDirectMessage(
  plaintext: string,
  senderKeypair: Pick<StoredE2eeKeypair, "publicKeyB64" | "secretKeyB64">,
  recipientPubB64: string,
  boxImpl?: NaclBoxFacade,
): string;
export function decryptDirectMessage(
  rawText: string | null | undefined,
  viewerUserId: number,
  senderUserId: number | null,
  localSecretKeyB64: string | null | undefined,
  boxImpl?: NaclBoxFacade,
): DecryptResult;
export function formatSidebarPreview(
  lastMessage:
    | {
        kind?: string;
        text?: string;
        amount?: string;
        asset?: string;
        senderId?: number | null;
        isEncrypted?: boolean;
      }
    | null
    | undefined,
  viewerUserId: number,
  localSecretKeyB64: string | null | undefined,
  chatIsEncrypted?: boolean,
  boxImpl?: NaclBoxFacade,
): string;
export function validateServerEncryptedPayload(
  chatKind: string,
  isEncrypted: boolean,
  rawText: string | null | undefined,
  expectedSenderPubB64?: string | null,
): ServerValidationResult;

export default nacl;
