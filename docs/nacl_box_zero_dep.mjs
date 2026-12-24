/**
 * Zero-dependency pure ESM implementation of NaCl Box (X25519 + HSalsa20 + XSalsa20-Poly1305)
 * and Ping #18 E2EE envelope helpers.
 *
 * Wire-format and byte-for-byte compatible with `tweetnacl` (`nacl.box`, `nacl.box.open`,
 * `nacl.box.before`, `nacl.box.after`, `nacl.box.open.after`, `nacl.secretbox`, `nacl.scalarMult`).
 *
 * Standards & specs:
 * - X25519: RFC 7748 (Curve25519 Montgomery ladder, clamping, MSB masking, low-order rejection)
 * - HSalsa20 / Salsa20/20 / XSalsa20: Daniel J. Bernstein NaCl / eSTREAM specifications
 * - Poly1305: RFC 8439 Section 2.5 (130-bit prime field MAC, identical to NaCl Poly1305)
 *
 * Security note:
 * - Runs with zero external npm dependencies in offline / locked CI environments (Node.js & browsers).
 * - Uses `globalThis.crypto.getRandomValues` as CSPRNG (throws if unavailable).
 * - Performs Poly1305 MAC verification in constant-time byte XOR loop before decrypting.
 * - Rejects low-order Curve25519 points whose X25519 shared secret is all-zero.
 * - Caveat: JavaScript `BigInt` arithmetic is not guaranteed strictly constant-time against
 *   local microarchitectural timing side channels in V8; for high-threat server HSM contexts,
 *   prefer native libsodium/OpenSSL bindings. For browser/client E2EE opt-in chat it matches
 *   the security boundary of pure-JS cryptography.
 */

export const BOX_PUBLIC_KEY_LENGTH = 32;
export const BOX_SECRET_KEY_LENGTH = 32;
export const BOX_SHARED_KEY_LENGTH = 32;
export const BOX_NONCE_LENGTH = 24;
export const BOX_OVERHEAD_LENGTH = 16; // Poly1305 tag bytes

export const E2EE_ALG = "x25519-xsalsa20-poly1305";
export const E2EE_ENVELOPE_VERSION = 1;
export const E2EE_STORAGE_PREFIX = "ping_e2ee_keypair_v1:";
export const MAX_ENCRYPTED_ENVELOPE_CHARS = 16384;
export const FALLBACK_UNLINKED = "Encrypted message — key unavailable on this device";
export const FALLBACK_CORRUPTED = "Encrypted message — corrupted payload";
export const FALLBACK_UNSUPPORTED = "Encrypted message — unsupported envelope";
export const FALLBACK_SIDEBAR = "Encrypted message";

const P25519 = (1n << 255n) - 19n;
const A24 = 121665n; // (486662 - 2) / 4
const P1305 = (1n << 130n) - 5n;
const MASK_128 = (1n << 128n) - 1n;

const BASEPOINT_U = new Uint8Array(32);
BASEPOINT_U[0] = 9;

// "expand 32-byte k" in little-endian u32 words
const SIGMA = new Uint32Array([0x61707865, 0x3320646e, 0x79622d32, 0x6b206574]);
const ZERO_16 = new Uint8Array(16);

const utf8Encoder = new TextEncoder();
const utf8Decoder = new TextDecoder("utf-8", { fatal: true });

function modP(x) {
  const r = x % P25519;
  return r >= 0n ? r : r + P25519;
}

function modPow(base, exp, mod) {
  let result = 1n;
  let b = ((base % mod) + mod) % mod;
  let e = exp;
  while (e > 0n) {
    if ((e & 1n) === 1n) result = (result * b) % mod;
    b = (b * b) % mod;
    e >>= 1n;
  }
  return result;
}

function leBytesToBigInt(bytes) {
  let n = 0n;
  for (let i = bytes.length - 1; i >= 0; i--) {
    n = (n << 8n) | BigInt(bytes[i]);
  }
  return n;
}

function bigIntToLeBytes(n, length) {
  const out = new Uint8Array(length);
  let v = n;
  for (let i = 0; i < length; i++) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

function clampScalar25519(k) {
  const c = new Uint8Array(32);
  c.set(k);
  c[0] &= 248;
  c[31] &= 127;
  c[31] |= 64;
  return c;
}

function decodeUCoordinate(u) {
  const c = new Uint8Array(32);
  c.set(u);
  // RFC 7748 Section 5: mask the most significant bit of the final byte
  c[31] &= 127;
  return leBytesToBigInt(c);
}

/**
 * RFC 7748 X25519 scalar multiplication: returns 32-byte little-endian u-coordinate.
 * Handles non-canonical u-coordinates (reduces mod 2^255 - 19 via field ops).
 *
 * @param {Uint8Array} scalar 32-byte secret scalar
 * @param {Uint8Array} point 32-byte u-coordinate
 * @returns {Uint8Array}
 */
export function scalarMult(scalar, point) {
  if (!(scalar instanceof Uint8Array) || !(point instanceof Uint8Array)) {
    throw new TypeError("X25519 expects Uint8Array arguments");
  }
  if (scalar.length !== 32 || point.length !== 32) {
    throw new Error("X25519 expects 32-byte scalar and 32-byte point");
  }
  const clamped = clampScalar25519(scalar);
  const k = leBytesToBigInt(clamped);
  clamped.fill(0);
  const x1 = decodeUCoordinate(point) % P25519;

  let x2 = 1n;
  let z2 = 0n;
  let x3 = x1;
  let z3 = 1n;
  let swap = 0n;

  for (let t = 254; t >= 0; t--) {
    const kt = (k >> BigInt(t)) & 1n;
    swap ^= kt;
    const mask = -swap;
    let dummy = mask & (x2 ^ x3);
    x2 ^= dummy;
    x3 ^= dummy;
    dummy = mask & (z2 ^ z3);
    z2 ^= dummy;
    z3 ^= dummy;
    swap = kt;

    const A = modP(x2 + z2);
    const AA = modP(A * A);
    const B = modP(x2 - z2);
    const BB = modP(B * B);
    const E = modP(AA - BB);
    const C = modP(x3 + z3);
    const D = modP(x3 - z3);
    const DA = modP(D * A);
    const CB = modP(C * B);
    const sum = modP(DA + CB);
    const diff = modP(DA - CB);

    x3 = modP(sum * sum);
    z3 = modP(x1 * modP(diff * diff));
    x2 = modP(AA * BB);
    z2 = modP(E * modP(AA + modP(A24 * E)));
  }

  const finalMask = -swap;
  let dummy = finalMask & (x2 ^ x3);
  x2 ^= dummy;
  x3 ^= dummy;
  dummy = finalMask & (z2 ^ z3);
  z2 ^= dummy;
  z3 ^= dummy;

  const out = modP(x2 * modPow(z2, P25519 - 2n, P25519));
  return bigIntToLeBytes(out, 32);
}

/**
 * Derive X25519 public key from 32-byte secret key using base point u = 9.
 * @param {Uint8Array} secretKey
 * @returns {Uint8Array}
 */
export function scalarMultBase(secretKey) {
  return scalarMult(secretKey, BASEPOINT_U);
}

function rotl32(v, c) {
  return ((v << c) | (v >>> (32 - c))) >>> 0;
}

function readU32LE(src, off) {
  return (src[off] | (src[off + 1] << 8) | (src[off + 2] << 16) | (src[off + 3] << 24)) >>> 0;
}

function writeU32LE(dst, off, val) {
  dst[off] = val & 0xff;
  dst[off + 1] = (val >>> 8) & 0xff;
  dst[off + 2] = (val >>> 16) & 0xff;
  dst[off + 3] = (val >>> 24) & 0xff;
}

function salsa20Rounds(x) {
  for (let i = 0; i < 10; i++) {
    // Column round
    x[4] ^= rotl32((x[0] + x[12]) >>> 0, 7);
    x[8] ^= rotl32((x[4] + x[0]) >>> 0, 9);
    x[12] ^= rotl32((x[8] + x[4]) >>> 0, 13);
    x[0] ^= rotl32((x[12] + x[8]) >>> 0, 18);

    x[9] ^= rotl32((x[5] + x[1]) >>> 0, 7);
    x[13] ^= rotl32((x[9] + x[5]) >>> 0, 9);
    x[1] ^= rotl32((x[13] + x[9]) >>> 0, 13);
    x[5] ^= rotl32((x[1] + x[13]) >>> 0, 18);

    x[14] ^= rotl32((x[10] + x[6]) >>> 0, 7);
    x[2] ^= rotl32((x[14] + x[10]) >>> 0, 9);
    x[6] ^= rotl32((x[2] + x[14]) >>> 0, 13);
    x[10] ^= rotl32((x[6] + x[2]) >>> 0, 18);

    x[3] ^= rotl32((x[15] + x[11]) >>> 0, 7);
    x[7] ^= rotl32((x[3] + x[15]) >>> 0, 9);
    x[11] ^= rotl32((x[7] + x[3]) >>> 0, 13);
    x[15] ^= rotl32((x[11] + x[7]) >>> 0, 18);

    // Row round
    x[1] ^= rotl32((x[0] + x[3]) >>> 0, 7);
    x[2] ^= rotl32((x[1] + x[0]) >>> 0, 9);
    x[3] ^= rotl32((x[2] + x[1]) >>> 0, 13);
    x[0] ^= rotl32((x[3] + x[2]) >>> 0, 18);

    x[6] ^= rotl32((x[5] + x[4]) >>> 0, 7);
    x[7] ^= rotl32((x[6] + x[5]) >>> 0, 9);
    x[4] ^= rotl32((x[7] + x[6]) >>> 0, 13);
    x[5] ^= rotl32((x[4] + x[7]) >>> 0, 18);

    x[11] ^= rotl32((x[10] + x[9]) >>> 0, 7);
    x[8] ^= rotl32((x[11] + x[10]) >>> 0, 9);
    x[9] ^= rotl32((x[8] + x[11]) >>> 0, 13);
    x[10] ^= rotl32((x[9] + x[8]) >>> 0, 18);

    x[12] ^= rotl32((x[15] + x[14]) >>> 0, 7);
    x[13] ^= rotl32((x[12] + x[15]) >>> 0, 9);
    x[14] ^= rotl32((x[13] + x[12]) >>> 0, 13);
    x[15] ^= rotl32((x[14] + x[13]) >>> 0, 18);
  }
}

function initSalsaState(input16, key32) {
  const s = new Uint32Array(16);
  s[0] = SIGMA[0];
  s[1] = readU32LE(key32, 0);
  s[2] = readU32LE(key32, 4);
  s[3] = readU32LE(key32, 8);
  s[4] = readU32LE(key32, 12);
  s[5] = SIGMA[1];
  s[6] = readU32LE(input16, 0);
  s[7] = readU32LE(input16, 4);
  s[8] = readU32LE(input16, 8);
  s[9] = readU32LE(input16, 12);
  s[10] = SIGMA[2];
  s[11] = readU32LE(key32, 16);
  s[12] = readU32LE(key32, 20);
  s[13] = readU32LE(key32, 24);
  s[14] = readU32LE(key32, 28);
  s[15] = SIGMA[3];
  return s;
}

/**
 * HSalsa20 core function (NaCl `crypto_core_hsalsa20`).
 * @param {Uint8Array} input16 16-byte nonce/input
 * @param {Uint8Array} key32 32-byte key
 * @returns {Uint8Array} 32-byte derived subkey
 */
export function hsalsa20(input16, key32) {
  if (input16.length !== 16 || key32.length !== 32) {
    throw new Error("HSalsa20 expects 16-byte input and 32-byte key");
  }
  const x = initSalsaState(input16, key32);
  salsa20Rounds(x);
  const out = new Uint8Array(32);
  const words = [x[0], x[5], x[10], x[15], x[6], x[7], x[8], x[9]];
  for (let i = 0; i < 8; i++) writeU32LE(out, i * 4, words[i]);
  x.fill(0);
  return out;
}

/**
 * Salsa20/20 block function (NaCl `crypto_core_salsa20` with feedforward add).
 * @param {Uint8Array} blockInput16 8-byte nonce || 8-byte LE block counter
 * @param {Uint8Array} key32 32-byte key
 * @returns {Uint8Array} 64-byte keystream block
 */
export function salsa20Block(blockInput16, key32) {
  if (blockInput16.length !== 16 || key32.length !== 32) {
    throw new Error("Salsa20 expects 16-byte block input and 32-byte key");
  }
  const initial = initSalsaState(blockInput16, key32);
  const x = new Uint32Array(initial);
  salsa20Rounds(x);
  const out = new Uint8Array(64);
  for (let i = 0; i < 16; i++) {
    writeU32LE(out, i * 4, (x[i] + initial[i]) >>> 0);
  }
  x.fill(0);
  initial.fill(0);
  return out;
}

/**
 * XSalsa20 XOR stream cipher (192-bit nonce, 256-bit key).
 * @param {Uint8Array} msg
 * @param {Uint8Array} nonce24
 * @param {Uint8Array} key32
 * @returns {Uint8Array}
 */
export function xsalsa20Xor(msg, nonce24, key32) {
  if (nonce24.length !== BOX_NONCE_LENGTH || key32.length !== BOX_SHARED_KEY_LENGTH) {
    throw new Error("XSalsa20 expects 24-byte nonce and 32-byte key");
  }
  const subkey = hsalsa20(nonce24.subarray(0, 16), key32);
  const blockInput = new Uint8Array(16);
  blockInput.set(nonce24.subarray(16, 24), 0);
  const out = new Uint8Array(msg.length);
  let counterLo = 0;
  let counterHi = 0;

  try {
    for (let off = 0; off < msg.length; off += 64) {
      writeU32LE(blockInput, 8, counterLo);
      writeU32LE(blockInput, 12, counterHi);
      const stream = salsa20Block(blockInput, subkey);
      const end = Math.min(off + 64, msg.length);
      for (let i = off; i < end; i++) {
        out[i] = msg[i] ^ stream[i - off];
      }
      stream.fill(0);
      counterLo = (counterLo + 1) >>> 0;
      if (counterLo === 0) counterHi = (counterHi + 1) >>> 0;
    }
  } finally {
    subkey.fill(0);
    blockInput.fill(0);
  }
  return out;
}

/**
 * Poly1305 one-time authenticator (RFC 8439 Section 2.5 / NaCl `crypto_onetimeauth_poly1305`).
 * @param {Uint8Array} msg
 * @param {Uint8Array} key32
 * @returns {Uint8Array} 16-byte authentication tag
 */
export function poly1305(msg, key32) {
  if (key32.length !== 32) {
    throw new Error("Poly1305 key must be 32 bytes");
  }
  const rBytes = new Uint8Array(key32.subarray(0, 16));
  rBytes[3] &= 15;
  rBytes[7] &= 15;
  rBytes[11] &= 15;
  rBytes[15] &= 15;
  rBytes[4] &= 252;
  rBytes[8] &= 252;
  rBytes[12] &= 252;

  const r = leBytesToBigInt(rBytes);
  const s = leBytesToBigInt(key32.subarray(16, 32));
  rBytes.fill(0);
  let acc = 0n;

  for (let off = 0; off < msg.length; off += 16) {
    const chunk = msg.subarray(off, Math.min(off + 16, msg.length));
    const n = leBytesToBigInt(chunk) | (1n << BigInt(8 * chunk.length));
    acc = ((acc + n) * r) % P1305;
  }

  return bigIntToLeBytes((acc + s) & MASK_128, 16);
}

/**
 * Constant-time byte array equality check (compatible with `nacl.verify`).
 * @param {Uint8Array} a
 * @param {Uint8Array} b
 * @returns {boolean}
 */
export function timingSafeEqualBytes(a, b) {
  if (!(a instanceof Uint8Array) || !(b instanceof Uint8Array)) return false;
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

/**
 * Returns true if every byte is zero (constant-time scan).
 * @param {Uint8Array} bytes
 * @returns {boolean}
 */
export function isAllZeroBytes(bytes) {
  let acc = 0;
  for (let i = 0; i < bytes.length; i++) acc |= bytes[i];
  return acc === 0;
}

/**
 * Cryptographically secure random bytes via Web Crypto API (`globalThis.crypto.getRandomValues`).
 * @param {number} length
 * @returns {Uint8Array}
 */
export function randomBytes(length) {
  if (!Number.isInteger(length) || length < 0) {
    throw new RangeError("length must be a non-negative integer");
  }
  const out = new Uint8Array(length);
  if (length === 0) return out;
  const g = globalThis;
  if (g.crypto && typeof g.crypto.getRandomValues === "function") {
    // Web Crypto caps each call at 65536 bytes
    for (let off = 0; off < length; off += 65536) {
      g.crypto.getRandomValues(out.subarray(off, Math.min(off + 65536, length)));
    }
    return out;
  }
  throw new Error("Secure CSPRNG (globalThis.crypto.getRandomValues) is unavailable");
}

/**
 * NaCl `crypto_secretbox` (XSalsa20-Poly1305): returns `tag(16) || ciphertext(len)`.
 * @param {Uint8Array} msg
 * @param {Uint8Array} nonce24
 * @param {Uint8Array} key32
 * @returns {Uint8Array}
 */
export function secretbox(msg, nonce24, key32) {
  if (nonce24.length !== BOX_NONCE_LENGTH) {
    throw new Error("Nonce must be 24 bytes");
  }
  if (key32.length !== BOX_SHARED_KEY_LENGTH) {
    throw new Error("Key must be 32 bytes");
  }
  const padded = new Uint8Array(32 + msg.length);
  padded.set(msg, 32);
  const enc = xsalsa20Xor(padded, nonce24, key32);
  const oneTimeKey = enc.subarray(0, 32);
  const ciphertext = enc.subarray(32);
  const tag = poly1305(ciphertext, oneTimeKey);
  const out = new Uint8Array(BOX_OVERHEAD_LENGTH + ciphertext.length);
  out.set(tag, 0);
  out.set(ciphertext, BOX_OVERHEAD_LENGTH);
  padded.fill(0);
  enc.fill(0);
  return out;
}

/**
 * NaCl `crypto_secretbox_open`: verifies Poly1305 tag in constant time before decrypting.
 * Returns `null` if authentication fails or ciphertext is shorter than 16 bytes.
 * @param {Uint8Array} boxed
 * @param {Uint8Array} nonce24
 * @param {Uint8Array} key32
 * @returns {Uint8Array | null}
 */
export function secretboxOpen(boxed, nonce24, key32) {
  if (nonce24.length !== BOX_NONCE_LENGTH || key32.length !== BOX_SHARED_KEY_LENGTH) {
    throw new Error("Invalid nonce or key length");
  }
  if (boxed.length < BOX_OVERHEAD_LENGTH) return null;
  const tag = boxed.subarray(0, BOX_OVERHEAD_LENGTH);
  const ciphertext = boxed.subarray(BOX_OVERHEAD_LENGTH);

  const zeroBlock = new Uint8Array(32);
  const oneTimeKey = xsalsa20Xor(zeroBlock, nonce24, key32);
  const expectedTag = poly1305(ciphertext, oneTimeKey);
  oneTimeKey.fill(0);

  if (!timingSafeEqualBytes(tag, expectedTag)) return null;

  const padded = new Uint8Array(32 + ciphertext.length);
  padded.set(ciphertext, 32);
  const dec = xsalsa20Xor(padded, nonce24, key32);
  const plaintext = dec.slice(32);
  padded.fill(0);
  dec.fill(0);
  return plaintext;
}

/**
 * NaCl `crypto_box_keypair`: generates random X25519 keypair.
 * @returns {{ publicKey: Uint8Array, secretKey: Uint8Array }}
 */
export function boxKeyPair() {
  const secretKey = randomBytes(BOX_SECRET_KEY_LENGTH);
  const publicKey = scalarMultBase(secretKey);
  return { publicKey, secretKey };
}

/**
 * Derive X25519 keypair from an existing 32-byte secret key (defensively copies secretKey).
 * @param {Uint8Array} secretKey
 * @returns {{ publicKey: Uint8Array, secretKey: Uint8Array }}
 */
export function boxKeyPairFromSecretKey(secretKey) {
  if (!(secretKey instanceof Uint8Array) || secretKey.length !== BOX_SECRET_KEY_LENGTH) {
    throw new Error("Secret key must be 32 bytes");
  }
  const sk = new Uint8Array(secretKey);
  return { publicKey: scalarMultBase(sk), secretKey: sk };
}

/**
 * NaCl `crypto_box_beforenm`: returns HSalsa20(0^16, X25519(mySecretKey, theirPublicKey)).
 * Rejects low-order Curve25519 public keys whose shared secret is all-zero.
 * @param {Uint8Array} theirPublicKey
 * @param {Uint8Array} mySecretKey
 * @returns {Uint8Array} 32-byte shared key
 */
export function boxBefore(theirPublicKey, mySecretKey) {
  if (theirPublicKey.length !== BOX_PUBLIC_KEY_LENGTH) {
    throw new Error("Public key must be 32 bytes");
  }
  if (mySecretKey.length !== BOX_SECRET_KEY_LENGTH) {
    throw new Error("Secret key must be 32 bytes");
  }
  const rawShared = scalarMult(mySecretKey, theirPublicKey);
  try {
    if (isAllZeroBytes(rawShared)) {
      throw new Error("Rejected low-order X25519 public key");
    }
    return hsalsa20(ZERO_16, rawShared);
  } finally {
    rawShared.fill(0);
  }
}

/**
 * NaCl `crypto_box`: authenticated public-key encryption.
 * @param {Uint8Array} msg
 * @param {Uint8Array} nonce24
 * @param {Uint8Array} theirPublicKey
 * @param {Uint8Array} mySecretKey
 * @returns {Uint8Array}
 */
export function box(msg, nonce24, theirPublicKey, mySecretKey) {
  const shared = boxBefore(theirPublicKey, mySecretKey);
  try {
    return secretbox(msg, nonce24, shared);
  } finally {
    shared.fill(0);
  }
}

/**
 * NaCl `crypto_box_open`: authenticated public-key decryption. Returns `null` on failure.
 * @param {Uint8Array} boxed
 * @param {Uint8Array} nonce24
 * @param {Uint8Array} theirPublicKey
 * @param {Uint8Array} mySecretKey
 * @returns {Uint8Array | null}
 */
export function boxOpen(boxed, nonce24, theirPublicKey, mySecretKey) {
  let shared;
  try {
    shared = boxBefore(theirPublicKey, mySecretKey);
  } catch {
    return null;
  }
  try {
    return secretboxOpen(boxed, nonce24, shared);
  } finally {
    shared.fill(0);
  }
}

/**
 * TweetNaCl drop-in `nacl.box` facade.
 */
export const naclBox = Object.assign(box, {
  open: Object.assign(boxOpen, { after: secretboxOpen }),
  before: boxBefore,
  after: secretbox,
  keyPair: Object.assign(boxKeyPair, { fromSecretKey: boxKeyPairFromSecretKey }),
  publicKeyLength: BOX_PUBLIC_KEY_LENGTH,
  secretKeyLength: BOX_SECRET_KEY_LENGTH,
  sharedKeyLength: BOX_SHARED_KEY_LENGTH,
  nonceLength: BOX_NONCE_LENGTH,
  overheadLength: BOX_OVERHEAD_LENGTH,
});

/**
 * Full TweetNaCl-compatible namespace facade (`nacl.box`, `nacl.secretbox`, `nacl.scalarMult`, ...).
 */
export const nacl = {
  box: naclBox,
  secretbox: Object.assign(secretbox, {
    open: secretboxOpen,
    keyLength: BOX_SHARED_KEY_LENGTH,
    nonceLength: BOX_NONCE_LENGTH,
    overheadLength: BOX_OVERHEAD_LENGTH,
  }),
  scalarMult: Object.assign(scalarMult, {
    base: scalarMultBase,
    scalarLength: BOX_SECRET_KEY_LENGTH,
    groupElementLength: BOX_PUBLIC_KEY_LENGTH,
  }),
  randomBytes,
  verify: timingSafeEqualBytes,
};

// --- Ping #18 Canonical Base64 & E2EE Envelope Helpers ---

export function bytesToBase64(bytes) {
  let binary = "";
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    const chunk = bytes.subarray(i, i + chunkSize);
    binary += String.fromCharCode(...chunk);
  }
  return btoa(binary);
}

export function base64ToBytes(b64) {
  if (typeof b64 !== "string" || !b64.length) return null;
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(b64) || b64.length % 4 !== 0) return null;
  try {
    const binary = atob(b64);
    const out = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
    // Reject non-canonical padding/encoding
    if (bytesToBase64(out) !== b64) return null;
    return out;
  } catch {
    return null;
  }
}

export function isValidX25519PublicKeyB64(b64) {
  if (typeof b64 !== "string") return false;
  const raw = base64ToBytes(b64);
  if (!raw || raw.length !== BOX_PUBLIC_KEY_LENGTH) return false;
  return !isAllZeroBytes(raw);
}

export function isValidX25519SecretKeyB64(b64) {
  if (typeof b64 !== "string") return false;
  const raw = base64ToBytes(b64);
  return Boolean(raw && raw.length === BOX_SECRET_KEY_LENGTH && !isAllZeroBytes(raw));
}

export function generateE2eeKeypair(boxImpl = naclBox) {
  const kp = boxImpl.keyPair();
  const out = {
    publicKeyB64: bytesToBase64(kp.publicKey),
    secretKeyB64: bytesToBase64(kp.secretKey),
    createdAt: new Date().toISOString(),
  };
  kp.secretKey.fill(0);
  return out;
}

export function parseE2eeEnvelope(rawText) {
  if (typeof rawText !== "string" || !rawText.startsWith("{")) return null;
  let parsed;
  try {
    parsed = JSON.parse(rawText);
  } catch {
    return null;
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return null;
  if (parsed.v !== E2EE_ENVELOPE_VERSION || parsed.alg !== E2EE_ALG) return null;
  if (
    typeof parsed.nonce !== "string" ||
    typeof parsed.ct !== "string" ||
    typeof parsed.senderPub !== "string" ||
    typeof parsed.recipientPub !== "string"
  ) {
    return null;
  }
  const nonce = base64ToBytes(parsed.nonce);
  const ct = base64ToBytes(parsed.ct);
  if (!nonce || nonce.length !== BOX_NONCE_LENGTH) return null;
  if (!ct || ct.length < BOX_OVERHEAD_LENGTH) return null;
  if (!isValidX25519PublicKeyB64(parsed.senderPub)) return null;
  if (!isValidX25519PublicKeyB64(parsed.recipientPub)) return null;

  return {
    v: E2EE_ENVELOPE_VERSION,
    alg: E2EE_ALG,
    nonce: parsed.nonce,
    ct: parsed.ct,
    senderPub: parsed.senderPub,
    recipientPub: parsed.recipientPub,
  };
}

/**
 * Encrypts a direct message into a versioned JSON envelope storing both senderPub & recipientPub
 * so both recipient AND sender (across history reloads) can decrypt deterministically.
 */
export function encryptDirectMessage(
  plaintext,
  senderKeypair,
  recipientPubB64,
  boxImpl = naclBox,
) {
  if (typeof plaintext !== "string") {
    throw new TypeError("Plaintext must be a string");
  }
  if (!senderKeypair || !isValidX25519PublicKeyB64(senderKeypair.publicKeyB64)) {
    throw new Error("Invalid local E2EE public key");
  }
  if (!isValidX25519SecretKeyB64(senderKeypair.secretKeyB64)) {
    throw new Error("Invalid local E2EE secret key");
  }
  if (!isValidX25519PublicKeyB64(recipientPubB64)) {
    throw new Error("Peer has not enabled E2EE on a device yet");
  }
  const senderSecret = base64ToBytes(senderKeypair.secretKeyB64);
  const recipientPub = base64ToBytes(recipientPubB64);
  const nonce = randomBytes(BOX_NONCE_LENGTH);
  let boxed;
  try {
    boxed = boxImpl(utf8Encoder.encode(plaintext), nonce, recipientPub, senderSecret);
  } finally {
    senderSecret.fill(0);
  }

  const envelope = {
    v: E2EE_ENVELOPE_VERSION,
    alg: E2EE_ALG,
    nonce: bytesToBase64(nonce),
    ct: bytesToBase64(boxed),
    senderPub: senderKeypair.publicKeyB64,
    recipientPub: recipientPubB64,
  };
  const serialized = JSON.stringify(envelope);
  if (serialized.length > MAX_ENCRYPTED_ENVELOPE_CHARS) {
    throw new Error(
      `Encrypted message exceeds maximum size (${serialized.length}/${MAX_ENCRYPTED_ENVELOPE_CHARS} chars)`,
    );
  }
  return serialized;
}

/**
 * Decrypts a direct chat envelope for either recipient OR sender reloading own message history.
 */
export function decryptDirectMessage(
  rawText,
  viewerUserId,
  senderUserId,
  localSecretKeyB64,
  boxImpl = naclBox,
) {
  if (!isValidX25519SecretKeyB64(localSecretKeyB64)) {
    return { ok: false, reason: "missing_key", display: FALLBACK_UNLINKED };
  }
  if (typeof rawText !== "string") {
    return { ok: false, reason: "corrupted", display: FALLBACK_CORRUPTED };
  }
  const env = parseE2eeEnvelope(rawText);
  if (!env) {
    try {
      const obj = JSON.parse(rawText);
      if (obj && typeof obj === "object" && "v" in obj && obj.v !== E2EE_ENVELOPE_VERSION) {
        return { ok: false, reason: "unsupported", display: FALLBACK_UNSUPPORTED };
      }
    } catch {
      return { ok: false, reason: "corrupted", display: FALLBACK_CORRUPTED };
    }
    return { ok: false, reason: "corrupted", display: FALLBACK_CORRUPTED };
  }

  // Bidirectional reload rule: sender decrypts against recipientPub; recipient against senderPub.
  const peerPubB64 = viewerUserId === senderUserId ? env.recipientPub : env.senderPub;
  const peerPub = base64ToBytes(peerPubB64);
  const nonce = base64ToBytes(env.nonce);
  const ct = base64ToBytes(env.ct);
  const mySecret = base64ToBytes(localSecretKeyB64);
  if (!peerPub || !nonce || !ct || !mySecret) {
    return { ok: false, reason: "corrupted", display: FALLBACK_CORRUPTED };
  }

  let opened;
  try {
    opened = boxImpl.open(ct, nonce, peerPub, mySecret);
  } finally {
    mySecret.fill(0);
  }
  if (!opened) {
    return { ok: false, reason: "auth_failed", display: FALLBACK_UNLINKED };
  }

  try {
    return { ok: true, display: utf8Decoder.decode(opened) };
  } catch {
    return { ok: false, reason: "corrupted", display: FALLBACK_CORRUPTED };
  }
}

export function formatSidebarPreview(
  lastMessage,
  viewerUserId,
  localSecretKeyB64,
  chatIsEncrypted = false,
  boxImpl = naclBox,
) {
  if (!lastMessage) return "Start chatting…";
  if (lastMessage.text) {
    const treatEncrypted =
      Boolean(chatIsEncrypted || lastMessage.isEncrypted) || Boolean(parseE2eeEnvelope(lastMessage.text));
    if (!treatEncrypted) return lastMessage.text;
    const res = decryptDirectMessage(
      lastMessage.text,
      viewerUserId,
      lastMessage.senderId ?? null,
      localSecretKeyB64,
      boxImpl,
    );
    return res.ok ? res.display : FALLBACK_SIDEBAR;
  }
  if (lastMessage.kind === "drop") return `Drop · ${lastMessage.amount} ${lastMessage.asset || "USDC"}`;
  if (lastMessage.kind === "envelope") return `Envelope · ${lastMessage.amount} ${lastMessage.asset || "USDC"}`;
  if (lastMessage.kind === "split") return `Split · ${lastMessage.amount} ${lastMessage.asset || "USDC"}`;
  return "Start chatting…";
}

/**
 * Server-side non-truncation & integrity guard matching ping#18 server.mjs requirements.
 */
export function validateServerEncryptedPayload(
  chatKind,
  isEncrypted,
  rawText,
  expectedSenderPubB64 = null,
) {
  if (!isEncrypted) return { status: 200 };
  if (chatKind !== "direct") {
    return { status: 400, error: "Client-side E2EE is only supported on direct chats" };
  }
  if (typeof rawText !== "string" || !rawText.trim()) {
    return { status: 400, error: "Encrypted payload required" };
  }
  if (rawText.length > MAX_ENCRYPTED_ENVELOPE_CHARS) {
    return { status: 413, error: "Encrypted envelope exceeds maximum size" };
  }
  const env = parseE2eeEnvelope(rawText);
  if (!env) {
    return { status: 400, error: "Invalid E2EE envelope or plaintext rejected on encrypted chat" };
  }
  if (expectedSenderPubB64 && env.senderPub !== expectedSenderPubB64) {
    return { status: 400, error: "Envelope senderPub does not match authenticated account key" };
  }
  return { status: 200, envelope: env };
}

export default nacl;
