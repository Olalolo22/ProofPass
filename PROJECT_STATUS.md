# ProofPass — Project Status & Architecture Summary

**Project:** SP1 v6 Groth16 Proof → Soroban `ZkInvestorGate` → Stellar RWA SAC Authorization  
**Branch:** `main`  
**Last Updated:** 2026-12-03  
**Status:** v2 SP1 proofs generated & verified ✅ | Clean-slate v2 Gate & 3 Gated Markets live on Testnet ✅ | Multi-pass frontend & `/docs/` wired ✅

---

## 1. Overview & Milestones Achieved
1. **SP1 v6 Groth16 multi-policy prover (`sp1-zk-accredited-investor/`):** Full in-guest verification of PDF `/ByteRange`, CMS `messageDigest`, signed PKCS#7 `signingTime`, RSA PKCS#1 v1.5 signature, X.509 certificate chain to policy-scoped roots, full affirmative policy sentence match, wallet binding, and non-malleable nullifier (`sha256(signer_info.signature)`). One frozen guest binary covers both Policy 1 (Accredited Investor) and Policy 2 (Licensed Pharmacist).
2. **Hardened `ZkInvestorGate` v2 (`soroban-zk-investor-gate/`):**
   - Atomic deploy-time `__constructor(admin, vk, program_vkey_hash)` + admin `update_program_vkey`.
   - Verifies SP1 v6 Groth16 proofs on-chain using Protocol 26 native BN254 host functions.
   - Enforces wallet binding, per-policy issuer allowlist, one-time nullifiers, and document-date-anchored expiry (`doc_timestamp + validity_secs`, 365 days on Testnet — replaces the v1 90-day / 5-year model).
   - Privacy-minimized on-chain `Credential { expires_at, revoked }` storage and events, sticky revocation (`revoke_credential` / `reinstate_credential`), permissionless `sync_authorization`, and safe G-account trustline handling.
3. **Three Live Gated Markets (`soroban-gated-markets/`):**
   - **Market 1 (`sTBILL` Treasury Vault):** Policy 1 + `AUTH_REQUIRED`/`AUTH_REVOCABLE` `sTBILL` shares.
   - **Market 2 (`sYIELD` Cross-Border Yield Vault, 8.4% APY):** Policy 1 ("Same Pass, Second Protocol") with safe principal `redeem`.
   - **Market 3 (Regulated Medical Supply B2B Checkout):** Policy 2 ("Strict Policy Isolation").
4. **Live Varial (formerly Freighter) + Mobile WalletConnect Frontend & `/docs/` (`frontend/`):**
   - Wired directly to the live v2 Testnet Gate + 3 Markets (`USE_MOCK: false` in `frontend/proofpass-api.js`) with desktop Varial, Mobile WalletConnect v2, 13-page searchable developer `/docs/` portal, and full stateful Demo Mode fallback.

---

## 2. Live Deployments & On-Chain Verification (Stellar Testnet — Protocol 26)

| Component | Testnet Identifier | Explorer Link |
|---|---|---|
| **`ZkInvestorGate` v2** | `CA5ZMY3HBFWMI2ZB6LNZ5OOIRPXU3ZUV62ASXVGUZXG2RQKEVVWGFRT4` | [View Contract](https://stellar.expert/explorer/testnet/contract/CA5ZMY3HBFWMI2ZB6LNZ5OOIRPXU3ZUV62ASXVGUZXG2RQKEVVWGFRT4) |
| **Testnet USDC SAC** | `CCZ7OZ4IVSPIYEM4IBE2GF36HWZIZBLJCGLFK3WUUYUQL66EKGWEGUYQ` | [View Asset Contract](https://stellar.expert/explorer/testnet/contract/CCZ7OZ4IVSPIYEM4IBE2GF36HWZIZBLJCGLFK3WUUYUQL66EKGWEGUYQ) |
| **`sTBILL` SAC (`AUTH_REQUIRED` + `AUTH_REVOCABLE`)** | `CD3PGJJAGUGWNTYXCLCSI6GKOE6B77WXQVFAGUU4GDIVIU2THHNODGLW` | [View Asset Contract](https://stellar.expert/explorer/testnet/contract/CD3PGJJAGUGWNTYXCLCSI6GKOE6B77WXQVFAGUU4GDIVIU2THHNODGLW) |
| **Market 1 (`sTBILL` Treasury Vault)** | `CAKBYHAVLR2BHNTVQQZ72JNLWACDYW2NHJCWM7URSZHD6CZTQMTR5NB3` | [View Contract](https://stellar.expert/explorer/testnet/contract/CAKBYHAVLR2BHNTVQQZ72JNLWACDYW2NHJCWM7URSZHD6CZTQMTR5NB3) |
| **Market 2 (`sYIELD` Cross-Border Yield Vault)** | `CA4OXV2G7XGVVHYY4SM74K77HYUUD7PPFCLGNT6CYCF7JHBKSBVJN7J4` | [View Contract](https://stellar.expert/explorer/testnet/contract/CA4OXV2G7XGVVHYY4SM74K77HYUUD7PPFCLGNT6CYCF7JHBKSBVJN7J4) |
| **Market 3 (Regulated Medical Supply Checkout)** | `CB3CBGOC2YFTB6JR2ICWUY6NPJW2RDUAC5GPDGMXLRLIBVVHKLZEI7XT` | [View Contract](https://stellar.expert/explorer/testnet/contract/CB3CBGOC2YFTB6JR2ICWUY6NPJW2RDUAC5GPDGMXLRLIBVVHKLZEI7XT) |

*(Full 10/10 live Testnet end-to-end transaction trail is linked in [README.md](README.md#live-end-to-end-testnet-verification-trail-recorded-live-in-demo-video--nov-30-2026).)*

### Verified SP1 v6 Artifacts (v2 Frozen Guest)
- **Program VK Hash (v2, covers Policy 1 & Policy 2):** `0x00ab001bab34c8d8f24efa0a05d6d633db29310ef8a6888cc24123ceb5c72a66`
- **SP1 v6 `vk_root`:** `0x002f850ee998974d6cc00e50cd0814b098c05bfade466d28573240d057f25352`
- **Groth16 VK binary:** `groth16_vk.bin` (repo root)
- **Allowlisted Issuer Hashes:**
  - Policy 1 (DocuSign AATL Testnet stand-in): `3da288f764431cb9c5898ccf3028f5f295bfb5f1ee7045a1f42c7cecdcf09600`
  - Policy 2 (Testnet Mock Pharmacy Board): `2bb2c46d57721e78fa8d87d74e7ce47b0a828753de6c17ae00b4b9b81491b6cc`

---

## 3. Component Verification Matrix

| Component | Path | Status | Notes |
|---|---|---|---|
| **Soroban Gate Contract v2** | `soroban-zk-investor-gate/src/lib.rs` | ✅ Live & tested | Protocol 26 BN254 pairing, multi-pass isolation, 365-day document-date expiry, sticky revocation, permissionless sync |
| **Gate Unit Tests** | `soroban-zk-investor-gate/src/test.rs` | ✅ 18/18 tests | Includes real SP1 v6 BN254 pairing check, real G-account missing-trustline revocation/sync, multi-asset revocation, single-policy asset guard |
| **Gated Market Contracts** | `soroban-gated-markets/` | ✅ Live & tested (6/6) | `GatedRwaVault` + `GatedMedicalCheckout`, including 5-phase 3-market E2E against real `ZkInvestorGate` |
| **SP1 zkVM Guest & Core** | `sp1-zk-accredited-investor/` | ✅ Builds & proves (16/16) | Full in-guest PDF/CMS/RSA/X.509 verification; fresh v2 Groth16 proofs generated & independently verified on-chain |
| **Web Landing, `/docs/` & Multi-Pass App** | `frontend/` | ✅ Live Testnet wired | Varial (formerly Freighter) desktop + Mobile WalletConnect v2 + Demo Mode, 13-page `/docs/`, 2 Pass cards, replay-attack demo, 3 live gated markets, admin revoke/reinstate/sync drawer |

---

## 4. Known Testnet Boundaries & Mainnet Roadmap

The current Testnet deployment proves end-to-end in-guest SP1 v6 Groth16 → Soroban Protocol 26 BN254 → SAC authorization across 2 isolated Passes and 3 live markets. Before Mainnet launch, the planned hardening milestones are:

1. **Fast client-side proving (Milestone #1):** Move beyond local CLI proving toward fast in-browser / background client-side proving so end users can mint a Pass in seconds on consumer devices.
2. **Drop-in B2B developer SDK & policy templates (Milestone #2):** Package TypeScript + Soroban integration helpers, per-policy admin / multisig controls, and issuer onboarding templates.
3. **Production issuers & PKI roots:** Replace Testnet stand-ins (DocuSign generic seal for Policy 1, labeled mock Pharmacy Board CA for Policy 2) with verified CPA firm certificates, national PKI roots (e.g., Nigeria NIMC Act 2026), and 90-day SEC Rule 506(c) expiry where required.
4. **Privacy hardening & external audit:** Add blinded issuer-unlinkable nullifiers, in-guest Merkle issuer allowlist checks, independent smart-contract + prover security audit, and Blend / Soroswap integrations.

---

## 5. Key Commands

### Run Soroban Contract Tests
```bash
cd soroban-zk-investor-gate
cargo test
```

### Build Soroban WASM Contract
```bash
cd soroban-zk-investor-gate
stellar contract build
```

### Build SP1 Guest ELF & Generate Groth16 Proof
```bash
cd sp1-zk-accredited-investor/program
cargo prove build

cd ../script
RUST_LOG=info cargo run --release --bin prove --features sp1
```

