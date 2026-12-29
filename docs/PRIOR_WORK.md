# Project history and hackathon disclosure

Moved from the README. It records what was built when, for the hackathons ProofPass has entered.

## Stellar Buildathon 2026

- **Prior Work (June – Nov 11, 2026):** Core ProofPass concept and initial SP1 zkVM prototype created for *Stellar Hacks: Real-World ZK (June 2026)*. Updated on Nov 11, 2026 (`4e097ce`–`fc6e2ee`) with SP1 v6 5-signal BN254 pairing verification live on Stellar Testnet Protocol 26 (v1 contract `CB5MZK...`), host-side PDF/CMS utilities (`pdf_utils.rs`), and an initial Freighter wallet verification UI (`frontend/`).
- **Build Week Scope (Nov 25 – Nov 30, 2026):**
  - **In-guest ZK cryptographic hardening (`sp1-zk-accredited-investor/`):** Full `/ByteRange` SHA-256 + RSA PKCS#1 v1.5 signature + X.509 chain verification (including signing-date validity windows, CA `BasicConstraints`/`KeyUsage`, and `SubjectKeyIdentifier` lookup) inside the SP1 guest (using SP1 precompile patches), non-malleable nullifier derived from the deterministic RSA signature value, signed PKCS#7 `signingTime` (`doc_timestamp`) extraction, affirmative full-sentence policy checks (rejecting negated phrasing), signer identity commitment (`issuer_hash`), and multi-policy `policy_id` support.
  - **Multi-policy `ZkInvestorGate` v2 (`soroban-zk-investor-gate/`):** Atomic deploy-time `__constructor`, admin `update_program_vkey`, privacy-minimized storage (`(wallet, policy_id) -> { expires_at, revoked }`), approved issuer allowlists per `policy_id`, document-date-anchored expiry (`doc_timestamp + validity_secs`), `require_auth()` wallet binding, multi-asset policy registry with single-policy asset ownership, sticky `AUTH_REVOCABLE` revocation + `reinstate_credential`, safe `G...` account missing-trustline handling, permissionless `sync_authorization` to sweep expired trustlines, and 18/18 automated CI unit tests.
  - **Three Live Gated Market Contracts (`soroban-gated-markets/`):** Reusable `GatedRwaVault` (powering Markets 1 & 2) and `GatedMedicalCheckout` (powering Market 3), verified by 6/6 automated tests including a full 5-phase 3-market cross-contract E2E test against the real `ZkInvestorGate`.
  - **Multi-Pass Frontend, `/docs/` Site & Testnet Deployment (`frontend/`, `scripts/`):** Refreshed landing page, searchable `/docs/` developer portal, `/app` console supporting Varial (formerly Freighter) desktop extension + Mobile WalletConnect v2 (QR/deep link) + full stateful Demo Mode, Pass #1 & Pass #2 cards, 1-click trustline setup, replay-attack demo, all 3 interactive markets, compliance revoke/reinstate/sync controls, and automated Testnet deployment (`scripts/deploy-testnet.sh` + `scripts/vk_to_soroban_json.py`).

## MetaEarth Hackathon 2026: HARBOR

ProofPass was brought to ME Network for HARBOR in December 2026, in a separate repository: [ProofPass-me](https://github.com/Olalolo22/ProofPass-me). It reuses the prover from this repository unchanged, at commit `0057d2f`. The Stellar contracts and app were not part of that entry. Its own [disclosure](https://github.com/Olalolo22/ProofPass-me/blob/main/PRIOR_WORK.md) lists what was new.
