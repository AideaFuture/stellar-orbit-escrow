# AGENTS.md — Stellar Orbit Escrow

Deterministic setup and verification guide for judges, automated reviewers, and AI agents evaluating this **Stellar Hacks: Full Orbit** submission.

## 1. Prerequisites
- **JS Demo & Tests**: Node.js `>= 20.0.0` (zero npm packages, zero network access required).
- **Soroban Contract Tests & Build** *(optional, runs automatically in GitHub Actions)*: Rust stable with target `wasm32v1-none` and `stellar-cli` (`>= v23.0.1`).

## 2. Single-Command Demo
```bash
node demo_stellar_orbit.mjs
```
Expected exit code: `0`, ending with:
`DEMO_RESULT=PASS (zero external dependencies)`

Verifies:
1. Encrypted multi-recipient split-escrow (`425.0000000 + 75.0000000 = 500.0000000 USDC`) with NaCl Box (`X25519 + XSalsa20-Poly1305`) deliverable encryption and SHA-256 `artifactSha256` commitment.
2. Bidirectional decryption (Buyer decrypts + Worker history reload self-decrypts) and outsider sidebar preview sanitization (`"Encrypted message"`).
3. Tampered Poly1305 tag rejection (`auth_failed`).
4. Envelope-drop pool odd-stroop remainder distribution (`10.0000001 / 3` -> `3.3333334 + 3.3333334 + 3.3333333`) and double-claim prevention (`Error #16 AlreadyClaimed`).
5. Expired escrow refund after ledger timestamp advance.
6. Exact `BigInt` supply conservation (`Delta Total Supply: +0.0000000 USDC`).

## 3. Automated Test Commands
```bash
npm run check   # Syntax-check all pure ESM modules
npm test        # Run 14 node:test assertions (RFC 7748, Poly1305, E2EE, Soroban state machine, RPC mocks)
cargo test -p orbit_escrow   # Run Rust Soroban SDK v22 contract tests (in Rust/CI environment)
```

## 4. Environment Variables (No Secrets Committed)
| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `STELLAR_NETWORK` | `testnet` | Target network (`testnet` or `mainnet`). Mainnet writes are blocked unless overridden in code. |
| `SOROBAN_RPC_URL` | `https://soroban-testnet.stellar.org` | Soroban JSON-RPC 2.0 endpoint (required if `STELLAR_NETWORK=mainnet`). |
| `SOROBAN_LIVE_PING` | unset | Set to `1` with `STELLAR_NETWORK=testnet` to probe `getHealth` and `getLatestLedger` in `demo_stellar_orbit.mjs`. |
| `STELLAR_SOURCE_IDENTITY` | `orbit-deployer` | Local `stellar keys` identity used by `scripts/deploy_testnet.sh`. |
| `ALLOW_MAINNET_DEPLOY` | `0` | Must be explicitly `1` for `scripts/deploy_testnet.sh` to permit `mainnet`. |

## 5. One-Click Testnet Deployment
```bash
chmod +x scripts/deploy_testnet.sh
./scripts/deploy_testnet.sh
```
Or run GitHub Actions workflow **`Stellar Orbit Escrow CI`** via `workflow_dispatch` with `deploy_testnet: true`.

## 6. Safety Guardrails
- Private X25519 secret keys stay strictly client-side and are never logged or transmitted.
- Never silently truncate encrypted JSON envelopes.
- All token amounts use strict `BigInt` 7-decimal stroops (`10_000_000n` per unit); floating-point math is forbidden.
- Mainnet writes are disabled by default (`MAINNET_WRITE_BLOCKED`).
