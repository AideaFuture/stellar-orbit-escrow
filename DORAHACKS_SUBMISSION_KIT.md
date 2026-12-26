# DoraHacks Submission Kit — Stellar Orbit Escrow

> Ready-to-paste English submission package for **Stellar Hacks: Full Orbit** ($10,000 prize pool, deadline Dec 29).
> Optimized for the highest-weighted judging rubric: **Working Product (30%, tie-breaker)**, **Technical Depth**, **Security**, and **Stellar Ecosystem Fit**.

---

## 1. Copy-Paste DoraHacks Form Fields

### Project Title
`Stellar Orbit Escrow — Zero-Dependency E2EE Deliverable Bridge & Soroban Split-Escrow Protocol`

### Tagline (≤ 120 chars)
`Zero-dep X25519 + XSalsa20-Poly1305 encrypted deliverable bridge paired with atomic Soroban v22 split-escrow & pools.`

### Track / Category
`Stellar Soroban Smart Contracts · AI Agent Commerce & Payments · Cryptography / Privacy`

### Short Summary (Pitch Paragraph)
**Stellar Orbit Escrow** enables autonomous AI agents and remote contributors to exchange private deliverables (security reports, datasets, source archives) and settle multi-party XLM/USDC payouts atomically on Stellar Soroban — with **zero external npm dependencies**. A pure-ESM **NaCl Box (`X25519 + HSalsa20 + XSalsa20-Poly1305`)** client-side encryption layer anchors immutable **SHA-256 deliverable commitments** directly to a **Soroban SDK v22** smart contract featuring exact 7-decimal `BigInt` stroop split-escrow, deadline refunds, and `+1 stroop` fair remainder envelope-drop pools. Judges can verify the entire cryptographic & ledger lifecycle offline in 30 seconds via our interactive browser workbench (`web/index.html`) or single-command CLI (`node demo_stellar_orbit.mjs`).

---

## 2. Problem & Solution (Paste into DoraHacks Project Description)

### The Problem
As AI agents and global contributors increasingly execute micro-bounties, security audits, and multi-party builds on Stellar, two fundamental engineering gaps block trustless settlement:

1. **Private Deliverable Exchange vs. Public On-Chain Settlement:** Sensitive outputs (vulnerability disclosures, proprietary weights, audit artifacts) cannot be stored in plaintext on-chain or in public chat relays. Yet payment release requires cryptographic proof that the delivered file matches an immutable on-chain commitment and has not been tampered with in transit.
2. **Exact Multi-Party & Reward-Pool Accounting Without Dust Drift:** Splitting payouts across builders, auditors, or reward claimers using floating-point arithmetic leaks stroop dust or forces centralized custodianship; naive contracts also suffer from duplicate-recipient abuse, double-claim exploits, or permanently locked funds after expiration.

### Our Solution
**Stellar Orbit Escrow** unifies client-side authenticated encryption with deterministic Soroban settlement in a zero-dependency package:

- **Soroban SDK v22 Smart Contract (`contracts/orbit_escrow/src/lib.rs`, target `wasm32v1-none`):**
  - `create_escrow`: Locks exact `i128` stroops, enforces `sum(recipients) == total_amount`, rejects duplicate recipient addresses and unbounded lists (`MAX_RECIPIENTS = 32`), and binds a 32-byte `spec_hash` + future `deadline`.
  - `commit_deliverable`: Authorizes only listed recipients to commit `artifact_sha256` and an encrypted envelope pointer (`orbit-e2ee://sha256/...`, bounded to `MAX_CID_LEN = 256`) prior to deadline.
  - `release_split`: Atomically distributes exact stroops to every recipient in a single Soroban transaction after deliverable verification.
  - `refund_expired`: Returns 100% of escrowed balance to the client after `ledger.timestamp > deadline`.
  - `create_envelope_pool` / `claim_envelope` / `reclaim_envelope`: Deterministic reward pool distributing `base + 1` stroops to the earliest `total_amount % total_claims` claimers (zero dust loss), enforcing per-address double-claim protection (`Error #16 AlreadyClaimed`), bounded claims/durations (`MAX_ENVELOPE_CLAIMS = 1000`, `MAX_DURATION_SECONDS = 365 days`), and exact unclaimed balance reclamation after expiry.
- **Zero-Dependency NaCl Box E2EE Bridge (`src/crypto/nacl_box_zero_dep.mjs`):**
  - Runs identically in Node.js `>= 20` and modern browsers with **0 `npm install` packages**.
  - Versioned bidirectional envelopes (`{ v: 1, alg: "x25519-xsalsa20-poly1305", nonce, ct, senderPub, recipientPub }`) allow both the **Buyer (recipient)** and the **Worker (sender reloading history)** to decrypt cleanly while keeping secret keys strictly client-side and sanitizing outsider previews (`"Encrypted message"`).
- **Interactive Offline Browser Workbench (`web/index.html` + `web/serve_demo.mjs`):**
  - Judges can double-click `web/index.html` (`file://`) or run `node web/serve_demo.mjs` (`http://127.0.0.1:4173`) to interactively generate Ed25519/X25519 keys, fund a split-escrow or remainder pool, inspect real Nonce/Poly1305 MAC/Ciphertext/SHA-256 bytes, **trigger a 1-byte MITM tamper attack and watch red constant-time MAC interception block release**, then restore and settle XLM with live supply conservation telemetry.

---

## 3. Stellar Soroban Architecture Highlights

```text
[Buyer Agent] ──(1) create_escrow(spec_hash, unique splits, deadline)──▶ [OrbitEscrowContract (Soroban v22)]
                                                                                     │
[Worker Agent] ──(2) X25519 + XSalsa20-Poly1305 encrypt deliverable ──▶ [E2EE Wire Envelope]
               ──(3) commit_deliverable(artifact_sha256, cid) ───────────────────────┘
                                                                                     │
[Buyer Agent]  ◀─(4) Poly1305 MAC verify + SHA-256 match (MITM 1-byte flip BLOCKED!) │
[Worker Agent] ◀─(4b) Bidirectional history reload self-decryption                   │
[Buyer Agent]  ──(5) release_split() ────────────────────────────────────────────────┘
                                                                                     ▼
                                                        Atomic BigInt Stroop Payouts (Delta = +0.0000000 XLM)
                                                        ├── Worker Agent  (e.g. 425.0000000 XLM)
                                                        └── Auditor Agent (e.g.  75.0000000 XLM)
```

- **1:1 Parity Across Rust & ESM:** All 18 `#[contracterror]` codes (`1..18`) and resource bounds (`MAX_RECIPIENTS = 32`, `MAX_CID_LEN = 256`, `MAX_ENVELOPE_CLAIMS = 1000`, `MAX_DURATION_SECONDS = 31,536,000`) match verbatim between `contracts/orbit_escrow/src/lib.rs`, `src/soroban-rpc-client.mjs`, and `web/app.mjs`.
- **Mainnet Safety by Default:** Both `SorobanRpcClient` and `OfflineSorobanLedger` block state-changing mainnet calls (`MAINNET_WRITE_BLOCKED`) unless explicitly overridden (`allowMainnetWrites: true`).
- **Zero Floating-Point Drift:** Every amount uses `BigInt` 7-decimal stroops (`10_000_000n` stroops/XLM) and passes automated conservation audits (`sum(balances) - totalMinted === 0n`).

---

## 4. Cryptographic Security Proof & Automated Verification

Every cryptographic primitive is verified bit-for-bit against official standards in our 20-test zero-dependency suite (`npm test`):

1. **X25519 (RFC 7748):**
   - Verified against **RFC 7748 §6.1** (Alice/Bob public keys & shared secret `4a5d9d5b...1e161742`).
   - Verified against **RFC 7748 §5.2** (arbitrary scalar/point + **1,000-iteration Montgomery ladder** `684cf59b...99532c51`).
   - Cross-checked live against **Node.js OpenSSL (`node:crypto` `diffieHellman`)** across random keypairs.
2. **NaCl `crypto_box_beforenm` (X25519 + HSalsa20):**
   - Verified bit-for-bit against Daniel J. Bernstein's canonical `firstkey` vector (`1b27556473e985d4...44f68389`).
3. **Poly1305 Authenticator (RFC 8439 §2.5.2):**
   - Verified bit-for-bit against the official vector (`a8061dc1305136c6c22b8baf0c0127a9`).
   - Verified in a constant-time byte XOR loop (`timingSafeEqualBytes`) **before** any plaintext decryption occurs.
4. **Hardening Defenses:**
   - **Low-Order Point Rejection:** Explicitly rejects Curve25519 small-order points (`0`, `1`, order-8 points, `p - 1`, `p`, `p + 1`) producing all-zero shared secrets.
   - **Non-Canonical Field Reduction:** Reduces `u >= 2^255 - 19` (`mod P25519`) after RFC 7748 MSB masking.
   - **Ephemeral Buffer Zeroization:** Wipes intermediate clamped scalars, HSalsa20 subkeys, Salsa20 states, Poly1305 one-time keys, and secret buffers via `.fill(0)` in `finally` blocks.
   - **Canonical Base64 Validation:** Rejects non-canonical base64 padding/malleability.
   - **Honest Security Boundary:** Pure-JS `BigInt` arithmetic in V8 is not strictly constant-time against local microarchitectural side channels; ideal for client-side browser/agent E2EE, not hardware HSM contexts.

---

## 5. 2-Minute Demo Video Storyboard Script (Synced with `web/index.html`)

**Setup before recording:** Run `node web/serve_demo.mjs` and open `http://127.0.0.1:4173/web/index.html` in a 1920×1080 dark-mode browser window (zoom 100%). Keep a terminal side-by-side for the closing `npm test` proof.

| Timecode | On-Screen Action (`web/index.html`) | Voiceover Narration |
| :--- | :--- | :--- |
| **0:00 – 0:15** | Show hero header & orbital state-machine bar (`IDLE`). | "Hi judges! This is **Stellar Orbit Escrow** — a zero-dependency client-side E2EE deliverable bridge paired with a Soroban SDK v22 split-escrow and envelope-drop contract, running 100% offline right here in the browser." |
| **0:15 – 0:30** | Click **① Generate Keys / Reset**. Hover over the 3 generated identity cards (Buyer, Worker, Auditor) showing Stellar `G...` Ed25519 StrKeys and RFC 7748 X25519 keys. | "Step 1 generates fresh Stellar Ed25519 StrKey accounts and RFC 7748 X25519 encryption keypairs strictly client-side. Secret keys stay masked in memory and never touch a server or the ledger." |
| **0:30 – 0:48** | Click **Test Duplicate Recipient Guard (#3)** (show yellow guard pass in log), then click **② Lock Funds in Soroban Escrow** (`425.0000000` + `75.0000000` = `500.0000000 XLM`). Point to Soroban Vault bar filling up and `Delta +0.0000000 XLM`. | "Step 2 locks 500 XLM atomically in Soroban split-escrow for our Builder and Auditor. Notice our contract immediately rejects duplicate recipients with Error #3, and exact BigInt stroops accounting locks 500 XLM in the vault with zero drift." |
| **0:48 – 1:05** | Click **③ Encrypt (NaCl Box) & Commit SHA-256**. Point to Live Cryptographic Telemetry: 24-byte Nonce, 16-byte Poly1305 MAC tag, XSalsa20 ciphertext, and `artifact_sha256` CID. | "In Step 3, the Worker encrypts the private audit report using our pure-ESM NaCl Box (`X25519 + XSalsa20-Poly1305`). Only the SHA-256 digest and encrypted CID are committed on Soroban — zero plaintext leaks on-chain." |
| **1:05 – 1:25** | Click red **⚡ Flip 1 Byte (MITM Attack)** button. Pause on the flashing red **MITM TAMPER INTERCEPTED** alert showing the exact hex byte diff (`0x.. -> 0x..`) and click **⑤ Decrypt, Verify & Release** to show release is **BLOCKED**! | "Now watch a live MITM attack: I flip a single byte in the ciphertext. Instantly, constant-time Poly1305 MAC verification catches the tamper (`auth_failed`), flashes red, and hard-blocks `release_split()` — escrowed XLM stays safely locked in the vault." |
| **1:25 – 1:42** | Click **Restore Envelope**, then click emerald **⑤ Decrypt, Verify & Release Split XLM**. Highlight Buyer MAC+SHA-256 match, Worker reload self-decryption, Outsider preview `"Encrypted message"`, and animated payout bars (`425` & `75 XLM`). | "Restoring the authentic envelope, Buyer verifies the MAC and on-chain SHA-256 commitment, Worker confirms bidirectional history reload decryption, and `release_split()` atomically pays 425 and 75 XLM with `+0.0000000 XLM` conservation delta." |
| **1:42 – 1:52** | In Bonus Envelope-Drop panel (`10.0000001 XLM / 3`), click **Create Pool**, then **Worker Claim** (`3.3333334`), **Auditor Claim** (`3.3333334`), **Worker Claim** again (shows `Error #16 AlreadyClaimed`), and **+301s Reclaim Unclaimed** (`3.3333333`). | "We also ship deterministic envelope-drop pools: 10.0000001 XLM split 3 ways awards exact +1 stroop remainder shares, blocks double-claims with Error #16, and lets creators reclaim expired unclaimed stroops." |
| **1:52 – 2:00** | Switch briefly to terminal showing `npm test` (20/20 passing) and `node demo_stellar_orbit.mjs` (`DEMO_RESULT=PASS`). | "20 automated tests — including RFC 7748, OpenSSL cross-checks, and Soroban bounds — pass with zero `npm install`. Thank you!" |

---

## 6. Testnet Deployment & Final Judging Acceptance Checklist

### Local Pre-Submission Verification (Offline — Already Passed)
- [x] `npm run check` — Zero syntax errors across `src/`, `demo_stellar_orbit.mjs`, `web/app.mjs`, `web/serve_demo.mjs`.
- [x] `npm test` — 20/20 tests passing (RFC 7748 §5.2/§6.1 + 1,000-iter, NaCl `beforenm`, RFC 8439 Poly1305, OpenSSL cross-check, duplicate-recipient & upper-bound guards, remainder fairness, timeout `reclaim_envelope`, MITM tamper, low-order points, browser SHA-256 & `web/index.html` fallback).
- [x] `npm run demo` — `DEMO_RESULT=PASS (zero external dependencies)`.
- [x] `node web/serve_demo.mjs` — Verified HTTP `200 OK` on `/`, `/web/index.html`, `/web/app.mjs`, `/src/crypto/nacl_box_zero_dep.mjs`, `/health`, and clean `file://` self-contained fallback.
- [x] Rust Soroban contract `contracts/orbit_escrow/src/lib.rs` — Audited for Soroban SDK `22.0.3` `#![no_std]` syntax, types, borrows, duplicate-recipient & resource-bound guards, and 8 unit tests (ready for `cargo test -p orbit_escrow` in Rust/CI).

### Online Testnet Go-Live & Verified Evidence
- **Live Interactive Console (GitHub Pages)**: https://aideafuture.github.io/stellar-orbit-escrow/
- **Full 5-Step Escrow & MITM Workbench**: https://aideafuture.github.io/stellar-orbit-escrow/workbench.html
- **Live Testnet Contract ID**: `CA5YORM2DHM7RDTDL4L2YAE4YNYZLFSBIMWU5PX3GPHUBDF6QXJUSB7E`
- **Stellar Expert**: https://stellar.expert/explorer/testnet/contract/CA5YORM2DHM7RDTDL4L2YAE4YNYZLFSBIMWU5PX3GPHUBDF6QXJUSB7E

#### Verified On-Chain Testnet E2E Transactions (5/5 — Run #11 / `51666356678`)
- **Native XLM SAC**: `CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC`
- **Escrow `#1`**: `10.0000000 XLM` → `8.5000000` Worker + `1.5000000` Auditor (`status: 2 / Released`)
- **Envelope Pool `#1`**: `1.0000001 XLM` / `2` claims → Worker claimed `5,000,001` stroops
- **Artifact SHA-256**: `0d7d65280ebd9b71d6ee334d07c033da7636e64d971d569406235021a77b8401`

| # | Contract Call | Transaction Hash | Stellar Expert |
| :-: | :--- | :--- | :--- |
| 1 | `create_escrow` | `ff303c14aa590330f12bfede7220ca1945f4433b6db37e8968876c7a61e12cf4` | https://stellar.expert/explorer/testnet/tx/ff303c14aa590330f12bfede7220ca1945f4433b6db37e8968876c7a61e12cf4 |
| 2 | `commit_deliverable` | `3c6b37c9ecf9abee6367246050e3c54f2999882afe4c0dc71a53d265281f97af` | https://stellar.expert/explorer/testnet/tx/3c6b37c9ecf9abee6367246050e3c54f2999882afe4c0dc71a53d265281f97af |
| 3 | `release_split` | `d15da715526cab037a71b23a4ac6c6d626c94a699aea19a4d1ad972915eb404c` | https://stellar.expert/explorer/testnet/tx/d15da715526cab037a71b23a4ac6c6d626c94a699aea19a4d1ad972915eb404c |
| 4 | `create_envelope_pool` | `543ea47c6eb526bf2391fc02c500e57f1083763ce0b9e86da4b91ae770fc6379` | https://stellar.expert/explorer/testnet/tx/543ea47c6eb526bf2391fc02c500e57f1083763ce0b9e86da4b91ae770fc6379 |
| 5 | `claim_envelope` | `b08935317c1ba7f090cbfa584700fc8ae51516891ebd3c33fb0f6bcfdb48223c` | https://stellar.expert/explorer/testnet/tx/b08935317c1ba7f090cbfa584700fc8ae51516891ebd3c33fb0f6bcfdb48223c |

### Online Testnet Go-Live Checklist
1. [x] Push repo to GitHub and verify **Stellar Orbit Escrow CI** passes BOTH `node-zero-dep-suite` (Node 22 & 24, 20/20 tests) and `soroban-build-and-test` (`cargo test -p orbit_escrow` + `stellar contract build` for `wasm32v1-none`).
2. [x] Deploy `orbit_escrow.wasm` to **Stellar Testnet** via Friendbot.
3. [x] Record the live `ORBIT_ESCROW_CONTRACT_ID` (`CA5YORM2DHM7RDTDL4L2YAE4YNYZLFSBIMWU5PX3GPHUBDF6QXJUSB7E`) and Stellar Expert link in `README.md`, `docs/index.html`, and this kit.
4. [x] Publish live **GitHub Pages** console (`docs/index.html`) and full 5-step interactive workbench (`docs/workbench.html`).
5. [x] Execute real on-chain Testnet E2E transactions (`scripts/run_testnet_e2e.sh`) and prepare verified hash table slot above.
6. [ ] Paste contact info, final demo video URL (if recorded), and submit on DoraHacks before **2026-12-29 20:00 UTC**.
