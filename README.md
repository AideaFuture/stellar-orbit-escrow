# Stellar Orbit Escrow

> **Zero-Dependency Client-Side E2EE (`X25519 + XSalsa20-Poly1305`) Deliverable Bridge + Soroban SDK v22 Split-Escrow & Envelope-Drop Protocol**
> Built for **Stellar Hacks: Full Orbit** (MIT Licensed · Zero npm Dependencies · One-Command Reproducible Demo).

![Node](https://img.shields.io/badge/node-%3E%3D20.0.0-brightgreen)
![Dependencies](https://img.shields.io/badge/npm%20deps-0-blue)
![Soroban](https://img.shields.io/badge/soroban--sdk-v22.0.3-purple)
![License](https://img.shields.io/badge/license-MIT-yellow)

> [!NOTE]
> ### Live Stellar Testnet Deployment & On-Chain E2E Verification
> - **Network**: Stellar Testnet (`Test SDF Network ; September 2015`)
> - **Contract ID**: `CA5YORM2DHM7RDTDL4L2YAE4YNYZLFSBIMWU5PX3GPHUBDF6QXJUSB7E`
> - **Deployer Address**: `GCEEKZAO3NOVE3JVRNWTFIBN4W4Q6DOD5WYZXIJZCRWUBKMAFHYY7RJF`
> - **Stellar Expert Explorer**: https://stellar.expert/explorer/testnet/contract/CA5YORM2DHM7RDTDL4L2YAE4YNYZLFSBIMWU5PX3GPHUBDF6QXJUSB7E
> - **Live Interactive Console (GitHub Pages)**: https://aideafuture.github.io/stellar-orbit-escrow/
> - **CI Deploy Run**: https://github.com/AideaFuture/stellar-orbit-escrow/actions/runs/51618764504
> - **Live On-Chain E2E Run**: https://github.com/AideaFuture/stellar-orbit-escrow/actions/runs/51666356678
>
> | On-Chain Step | Verified Testnet Tx Hash | Stellar Expert |
> | :--- | :--- | :--- |
> | `create_escrow` (10 XLM: 8.5 Worker + 1.5 Auditor) | `ff303c14aa590330f12bfede7220ca1945f4433b6db37e8968876c7a61e12cf4` | [View Tx](https://stellar.expert/explorer/testnet/tx/ff303c14aa590330f12bfede7220ca1945f4433b6db37e8968876c7a61e12cf4) |
> | `commit_deliverable` (SHA-256 + `orbit-e2ee://`) | `3c6b37c9ecf9abee6367246050e3c54f2999882afe4c0dc71a53d265281f97af` | [View Tx](https://stellar.expert/explorer/testnet/tx/3c6b37c9ecf9abee6367246050e3c54f2999882afe4c0dc71a53d265281f97af) |
> | `release_split` (atomic 8.5 + 1.5 XLM payout) | `d15da715526cab037a71b23a4ac6c6d626c94a699aea19a4d1ad972915eb404c` | [View Tx](https://stellar.expert/explorer/testnet/tx/d15da715526cab037a71b23a4ac6c6d626c94a699aea19a4d1ad972915eb404c) |
> | `create_envelope_pool` (1.0000001 XLM / 2 shares) | `543ea47c6eb526bf2391fc02c500e57f1083763ce0b9e86da4b91ae770fc6379` | [View Tx](https://stellar.expert/explorer/testnet/tx/543ea47c6eb526bf2391fc02c500e57f1083763ce0b9e86da4b91ae770fc6379) |
> | `claim_envelope` (5,000,001 stroops claimed) | `b08935317c1ba7f090cbfa584700fc8ae51516891ebd3c33fb0f6bcfdb48223c` | [View Tx](https://stellar.expert/explorer/testnet/tx/b08935317c1ba7f090cbfa584700fc8ae51516891ebd3c33fb0f6bcfdb48223c) |

## Problem & Why Stellar

Autonomous AI agents and remote contractors increasingly settle micro-bounties, audits, and multi-party deliverables on-chain. Two gaps block real adoption:

1. **Private deliverable exchange vs. public verifiability**: Task outputs (security reports, private datasets, source archives) cannot be posted in plaintext on-chain or in relay chats, yet settlement needs an immutable cryptographic commitment.
2. **Exact multi-party & pool payouts without floating-point drift**: Splitting payouts across builders, auditors, or reward pools often leaks dust stroops or trusts centralized custodians.

**Stellar Orbit Escrow** solves both with:
- A **Soroban SDK v22 smart contract** (`contracts/orbit_escrow/src/lib.rs`) supporting **multi-recipient atomic split-escrow** with SHA-256 deliverable commitment, **deadline refunds**, and **deterministic envelope-drop pools** with exact remainder stroop conservation and double-claim protection.
- A **zero-dependency pure ESM NaCl Box E2EE bridge** (`src/crypto/nacl_box_zero_dep.mjs`) verified byte-for-byte against RFC 7748, NaCl `crypto_box_beforenm`, and RFC 8439 §2.5.2 Poly1305 vectors — enabling encrypted deliverables and encrypted settlement receipts directly in Node.js or browsers with zero `npm install`.

---

## Architecture

```mermaid
flowchart LR
    B["Buyer Agent (X25519)"] -->|"1. create_escrow(spec_hash, splits)"| C["OrbitEscrowContract (Soroban)"]
    W["Worker Agent (X25519)"] -->|"2. nacl.box encrypt deliverable"| E["E2EE Envelope (orbit-e2ee://sha256/...)"]
    W -->|"3. commit_deliverable(artifact_sha256, cid)"| C
    E -->|"4. decrypt + verify SHA-256"| B
    E -->|"4b. history reload self-decrypt"| W
    B -->|"5. release_split()"| C
    C -->|"6. atomic BigInt stroops payout"| W
    C -->|"6. atomic BigInt stroops payout"| A["Auditor Agent"]
```

---

## Quick Start (One Command, Zero `npm install`)

Requires only **Node.js >= 20** (no dependencies, no API keys, no network needed):

```bash
# Option A: Interactive Deep-Space Browser Workbench (http://127.0.0.1:4173/ or double-click web/index.html)
npm run serve

# Option B: Single-command CLI end-to-end demo
node demo_stellar_orbit.mjs
```

Run the full test suite (20 tests: RFC 7748 + 1,000-iter ladder, NaCl `beforenm`, Poly1305, OpenSSL cross-check, E2EE tamper/nonce/low-order rejection, duplicate-recipient & upper-bound guards, split-escrow conservation, envelope-drop remainder fairness, expiry refunds & `reclaim_envelope`, browser workbench verification, JSON-RPC mock, mainnet write guard):

```bash
npm test
```

Run syntax checks across all ESM modules:

```bash
npm run check
```

### Optional Live Stellar Testnet RPC Probe

```bash
STELLAR_NETWORK=testnet SOROBAN_LIVE_PING=1 node demo_stellar_orbit.mjs
```

> Mainnet Safety: Both `SorobanRpcClient` and `OfflineSorobanLedger` **block state-changing transactions on `mainnet` by default** (`MAINNET_WRITE_BLOCKED`) unless `allowMainnetWrites: true` is explicitly configured.

---

## Soroban Contract Interface (`contracts/orbit_escrow/src/lib.rs`)

Target: **`wasm32v1-none`** (`soroban-sdk = "22.0.3"`).

| Function | Description |
| :--- | :--- |
| `create_escrow(client, recipients, token, total_amount, spec_hash, deadline)` | Locks `total_amount` into Soroban escrow; enforces `sum(recipients.amount) == total_amount` and future deadline. |
| `commit_deliverable(worker, escrow_id, artifact_sha256, encrypted_envelope_cid)` | Recipient commits deliverable SHA-256 digest and encrypted NaCl Box envelope pointer prior to deadline. |
| `release_split(client, escrow_id)` | Client atomically distributes exact stroops to every recipient once deliverable is committed. |
| `refund_expired(client, escrow_id)` | Returns full escrowed balance to client after `ledger.timestamp > deadline`. |
| `create_envelope_pool(creator, token, total_amount, total_claims, duration_seconds, spec_hash)` | Creates a fixed-share reward pool using relative `duration_seconds`. |
| `claim_envelope(claimer, pool_id)` | Deterministic claim with `+1` stroop fairness on remainder and strict double-claim rejection (`Error #16`). |
| `reclaim_envelope(creator, pool_id)` | Reclaims exact unclaimed balance after expiration. |
| `get_escrow(escrow_id)` / `get_pool(pool_id)` | Read-only state queries. |

All 18 contract error codes (`1..18`) match verbatim between `lib.rs` and `src/soroban-rpc-client.mjs` (`ORBIT_ESCROW_ERRORS`).

### Build, Test & Deploy to Stellar Testnet

```bash
# Run Soroban SDK v22 unit tests
cargo test -p orbit_escrow

# One-click build + Friendbot fund + Testnet deploy (requires stellar-cli)
chmod +x scripts/deploy_testnet.sh
./scripts/deploy_testnet.sh
```

Or trigger the **`Soroban SDK v22 Test & WASM Build`** workflow manually in GitHub Actions (`workflow_dispatch` with `deploy_testnet: true`) using `stellar/stellar-cli@v23.0.1` to build `target/wasm32v1-none/release/orbit_escrow.wasm` and publish a live Testnet Contract ID.

### Live Deployment Verification
- Network: **Stellar Testnet** (`Test SDF Network ; September 2015`)
- **Live Contract ID**: **`CA5YORM2DHM7RDTDL4L2YAE4YNYZLFSBIMWU5PX3GPHUBDF6QXJUSB7E`**
- **Stellar Expert**: https://stellar.expert/explorer/testnet/contract/CA5YORM2DHM7RDTDL4L2YAE4YNYZLFSBIMWU5PX3GPHUBDF6QXJUSB7E
- **Live Interactive Console (GitHub Pages)**: https://aideafuture.github.io/stellar-orbit-escrow/
- **On-Chain E2E Script**: `scripts/run_testnet_e2e.sh` (verified in [Actions Run #11](https://github.com/AideaFuture/stellar-orbit-escrow/actions/runs/51666356678)) executed real `create_escrow` (`ff303c14aa590330f12bfede7220ca1945f4433b6db37e8968876c7a61e12cf4`) -> `commit_deliverable` (`3c6b37c9ecf9abee6367246050e3c54f2999882afe4c0dc71a53d265281f97af`) -> `release_split` (`d15da715526cab037a71b23a4ac6c6d626c94a699aea19a4d1ad972915eb404c`) and `create_envelope_pool` (`543ea47c6eb526bf2391fc02c500e57f1083763ce0b9e86da4b91ae770fc6379`) -> `claim_envelope` (`b08935317c1ba7f090cbfa584700fc8ae51516891ebd3c33fb0f6bcfdb48223c`) against the live contract using Friendbot-funded Testnet accounts.

---

## Security & Cryptographic Verification

- **X25519**: Verified against **RFC 7748 §6.1** (Alice/Bob), **§5.2** (arbitrary vector + 1 & 1,000 iterations), and live **Node.js `node:crypto` OpenSSL** cross-checks.
- **NaCl `crypto_box_beforenm` (X25519 + HSalsa20)**: Verified bit-for-bit against Daniel J. Bernstein's official `firstkey` vector (`1b275564...44f68389`).
- **Poly1305**: Verified against **RFC 8439 §2.5.2** (`a8061dc1305136c6c22b8baf0c0127a9`).
- **Low-order point rejection**: Rejects all-zero X25519 shared secrets (including `0`, `1`, `p`, `p+1`, and small-order Curve25519 points) and reduces non-canonical `u >= 2^255 - 19`.
- **Bidirectional reload decryption**: Envelopes store `{ v, alg, nonce, ct, senderPub, recipientPub }` so both recipient and sender reloading message history decrypt cleanly without leaking plaintext or ciphertext previews.
- **Caveat**: Pure-JS `BigInt` modular arithmetic in V8 is not guaranteed strictly constant-time against local microarchitectural timing side channels; suitable for opt-in client-side E2EE, not hardware HSM contexts.

---

## Repository Layout

```text
stellar-orbit-escrow/
├── Cargo.toml                         # Rust workspace + Soroban release profile
├── contracts/orbit_escrow/
│   ├── Cargo.toml                     # soroban-sdk 22.0.3
│   └── src/lib.rs                     # Split-escrow + envelope-drop contract + tests
├── src/
│   ├── crypto/
│   │   ├── nacl_box_zero_dep.mjs      # Zero-dep X25519 + HSalsa20 + XSalsa20-Poly1305
│   │   └── nacl_box_zero_dep.d.ts
│   ├── soroban-rpc-client.mjs         # JSON-RPC 2.0 client + OfflineSorobanLedger
│   ├── soroban-rpc-client.d.ts
│   ├── encrypted-escrow-flow.mjs      # E2EE deliverable & settlement orchestrator
│   ├── encrypted-escrow-flow.d.ts
│   └── index.mjs
├── test/orbit-escrow.test.mjs         # 20 zero-dep node:test checks
├── docs/
│   ├── index.html                     # Live GitHub Pages Testnet Console & E2EE Lab
│   └── nacl_box_zero_dep.mjs          # Zero-dep browser crypto module
├── scripts/
│   ├── deploy_testnet.sh              # One-click Testnet build & deploy script
│   └── run_testnet_e2e.sh             # Live Testnet on-chain E2E invoke script
├── .github/workflows/ci.yml           # Node 22/24 tests + Soroban WASM build & deploy
├── demo_stellar_orbit.mjs             # Single-command end-to-end demo
├── AGENTS.md                          # Machine-readable judge/agent guide
├── package.json
├── tsconfig.json
└── LICENSE                            # MIT
```

---

## License

[MIT](./LICENSE) © 2026 AideaFuture
