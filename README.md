# ProofPass

**A zero-knowledge compliance layer and developer stack on Stellar Soroban — turning digitally signed real-world credentials into reusable on-chain Passes without storing sensitive documents.**

On-chain apps can settle USDC and tokenized assets in seconds — until a real-world eligibility rule shows up. Smart contracts cannot read signed paperwork, so any regulated vault, payment app, or gated B2B marketplace has to make users re-upload raw PDFs, wait through manual checks, and trust yet another centralized database with sensitive files.

Most ZK compliance demos only prove that a user clicked a self-reported checkbox. **ProofPass proves something stronger:** that a real, cryptographically signed PDF — issued by a trusted authority and chained back to a recognized certificate root — contains the required statutory credential language, is within its validity window, and is bound to the submitting Stellar wallet. The document never leaves the user's device, and any Soroban contract can check the resulting Pass in a single call.

- 🎬 **Demo Video (2m 49s, Live Stellar Testnet):** [Watch on YouTube](https://youtu.be/hF7x0rEffBM)
- 🌐 **Live App (Testnet + Demo Mode):** [proof-pass-roan.vercel.app](https://proof-pass-roan.vercel.app) ([`/app`](https://proof-pass-roan.vercel.app/app) interactive multi-pass & 3-market console)
- 📚 **Documentation Site:** [proof-pass-roan.vercel.app/docs](https://proof-pass-roan.vercel.app/docs/) (API reference, trust model, security limits & developer guides)
- 📋 **Detailed Status & Architecture:** [PROJECT_STATUS.md](PROJECT_STATUS.md)
- ⚡ **Proving Guide (GPU & CPU):** [PROOF_GENERATION.md](PROOF_GENERATION.md)
- 📄 **Whitepaper (v1 foundation):** [ProofPass White Paper.pdf](https://github.com/Olalolo22/ProofPass/raw/main/ProofPass%20White%20Paper.pdf)

---

## Built as a Shared Compliance & Developer Stack

ProofPass is not another wallet or off-ramp — it is the **reusable compliance layer** that any RWA platform, payment app, or regulated B2B marketplace on Stellar can plug into with one contract call. On Testnet today, the exact same gate powers both cross-border investment vaults and emerging-market licensed B2B commerce:

1. **RWA & Cross-Border Yield Platforms:** Tokenized US T-bills, global equities, and yield apps — letting one verified Investor Pass unlock multiple protocols while enforcing native Stellar asset-level authorization and instant revocation, without platforms storing customer net-worth letters.
2. **Regulated B2B Commerce (Emerging Markets — e.g., Nigeria & Ghana):** Wholesale distributors and licensed businesses (modeled on Pharmacy Council of Nigeria and Pharmacy Council of Ghana licensing workflows) settling controlled stock in USDC using verifiable, revocable on-chain credentials instead of manual PDF email reviews and forgery risk.
3. **Developers, Issuers & Compliance Admins:** Teams shipping gated Soroban contracts without building custom KYC backends, plus issuers and regulators who need document-date-anchored expiry, one-time replay protection, and instant on-chain revocation across every connected market.

Supporting a new country or licensing body (Pharmacy Council of Nigeria, Pharmacy Council of Ghana, SEC Nigeria, CAC) keeps the **same deployed gate contract** (adding a policy ID and approved issuer certificate hash); if the new authority uses different license wording, that ships as a proof program update via `update_program_vkey`.

---

## Three Live Gated Markets on Stellar Testnet

Every market calls `ZkInvestorGate::is_authorized(wallet, policy_id)` **live on every gated action**:

| Market | Required Pass | What It Demonstrates | Live Testnet Contract |
|---|---|---|---|
| **Market 1 — `sTBILL` Treasury Vault** | **Pass #1** (`ACCREDITED_INVESTOR`) | Deposit USDC and receive 1:1 `AUTH_REQUIRED` / `AUTH_REVOCABLE` `sTBILL` shares whose trustline is authorized and revoked automatically by the gate | [`CAKBYH...R5NB3`](https://stellar.expert/explorer/testnet/contract/CAKBYHAVLR2BHNTVQQZ72JNLWACDYW2NHJCWM7URSZHD6CZTQMTR5NB3) |
| **Market 2 — Cross-Border Yield Vault (`sYIELD`, 8.4% illustrative APY)** | **Pass #1** (`ACCREDITED_INVESTOR`) | **Same Pass, Second Protocol:** one verified Pass unlocks a second independent vault; principal `redeem` remains safe even after expiry or revocation | [`CA4OXV...JN7J4`](https://stellar.expert/explorer/testnet/contract/CA4OXV2G7XGVVHYY4SM74K77HYUUD7PPFCLGNT6CYCF7JHBKSBVJN7J4) |
| **Market 3 — Regulated Medical Supply B2B Checkout** | **Pass #2** (`LICENSED_PHARMACIST`) | **Strict Policy Isolation:** wholesale cold-chain insulin & antimalarial USDC checkout — stays **locked** even for Pass #1 holders and unlocks only with a valid Pharmacist Pass | [`CB3CBG...EI7XT`](https://stellar.expert/explorer/testnet/contract/CB3CBGOC2YFTB6JR2ICWUY6NPJW2RDUAC5GPDGMXLRLIBVVHKLZEI7XT) |

---

## Live Deployments (Stellar Testnet — Protocol 26)

| Component | Stellar Testnet Identifier | Details |
|---|---|---|
| **`ZkInvestorGate` v2** | [`CA5ZMY3HBFWMI2ZB6LNZ5OOIRPXU3ZUV62ASXVGUZXG2RQKEVVWGFRT4`](https://stellar.expert/explorer/testnet/contract/CA5ZMY3HBFWMI2ZB6LNZ5OOIRPXU3ZUV62ASXVGUZXG2RQKEVVWGFRT4) | Atomic constructor (frozen v2 program hash `0x00ab001b...72a66`), SP1 v6 BN254 pairing verifier, Policies 1 & 2 active, privacy-minimized storage, sticky revocation, permissionless sync |
| **Testnet USDC SAC** | [`CCZ7OZ4IVSPIYEM4IBE2GF36HWZIZBLJCGLFK3WUUYUQL66EKGWEGUYQ`](https://stellar.expert/explorer/testnet/contract/CCZ7OZ4IVSPIYEM4IBE2GF36HWZIZBLJCGLFK3WUUYUQL66EKGWEGUYQ) | Deposit & B2B settlement asset across all 3 markets |
| **`sTBILL` SAC (`AUTH_REQUIRED` + `AUTH_REVOCABLE`)** | [`CD3PGJJAGUGWNTYXCLCSI6GKOE6B77WXQVFAGUU4GDIVIU2THHNODGLW`](https://stellar.expert/explorer/testnet/contract/CD3PGJJAGUGWNTYXCLCSI6GKOE6B77WXQVFAGUU4GDIVIU2THHNODGLW) | Administered by `ZkInvestorGate` v2 for automatic trustline authorization & revocation |

### Live End-to-End Testnet Verification Trail (Recorded Live in [Demo Video](https://youtu.be/hF7x0rEffBM) — Nov 30, 2026)

Every step below ran live on Stellar Testnet from `/app` using real offline-generated SP1 v6 Groth16 proofs bound to wallet `GBRX...DXYW`:

| Step | Action Verified On-Chain | Stellar Expert Tx |
|---|---|---|
| **1. Pass #2 Verify** | Real SP1 v6 Licensed Pharmacist proof verified on Protocol 26 → expires `25 Nov 2027` | [`f3ad23c6...589c7ebb`](https://stellar.expert/explorer/testnet/tx/f3ad23c65765d72b0ed32649d8ea5013e108bc8efbcf07cc046bc2c2589c7ebb) |
| **2. Market 3 Order #1** | Purchased Cold-Chain Insulin Pen Pack in Testnet USDC while Markets 1 & 2 stayed **locked** | [`101776e0...25629155`](https://stellar.expert/explorer/testnet/tx/101776e0a00d20de43b6b5687d5ac8e14d604185c0f4826c041c283c25629155) |
| **3. Open `sTBILL` Trustline** | Opened `AUTH_REQUIRED` / `AUTH_REVOCABLE` `sTBILL` trustline from `/app` | [`107df128...bc31af4f`](https://stellar.expert/explorer/testnet/tx/107df1283d4e692a9a1c914b9e64c9a8f0ef085b89c51b232e25eb77bc31af4f) |
| **4. Pass #1 Verify** | Real DocuSign CPA proof verified on Protocol 26 → expires `26 Jun 2027` + auto-authorized `sTBILL` trustline | [`7dfd0cdd...3e2d4fcd`](https://stellar.expert/explorer/testnet/tx/7dfd0cdd61a77681ffd6d8115eb4252cd8972f437174e8403d2ec0403e2d4fcd) |
| **5. Market 1 Deposit** | Deposited Testnet USDC into `sTBILL` Treasury Vault → received `sTBILL` shares 1:1 | [`041086ec...0b6bd8cd`](https://stellar.expert/explorer/testnet/tx/041086ecc024c4e64ef1962cb59c91058a8015d9d12431bc09d9dd150b6bd8cd) |
| **6. Market 2 Deposit** | Deposited Testnet USDC into Cross-Border Yield Vault using the **same Pass #1** (no second KYC) | [`2830ad0c...763a7795`](https://stellar.expert/explorer/testnet/tx/2830ad0c1e442c8aeed183c11122707e3f153392626e5c3edc74b295763a7795) |
| **7. Market 2 Yield Claim** | Claimed live on-chain accrued yield from funded reserve | [`ec2b4f35...e2b357b5`](https://stellar.expert/explorer/testnet/tx/ec2b4f35c08ea89f67096c214db20a9151b6870788bc917766f41ef1e2b357b5) |
| **8. Replay Attack** | Re-submitted `proof_investor.json` → **blocked on-chain** with `#1 NullifierAlreadyUsed` | Rejected pre-submission |
| **9. Admin Revoke Pass #1** | Revoked Policy 1 → froze `sTBILL` trustline (`is_authorized = false`) & locked Markets 1 & 2 | [`0b3004b3...678e76b4`](https://stellar.expert/explorer/testnet/tx/0b3004b34bcc9fee6053d04066d83e9bdb0010bc933c3219647f0a3e678e76b4) |
| **10. Market 2 Safe Exit** | Redeemed full principal **while Pass #1 revoked** (funds never trapped) | [`e758ded8...060d14f8`](https://stellar.expert/explorer/testnet/tx/e758ded895711e505c295e993edc3ce728477159dc76913598263e10060d14f8) |
| **11. Market 3 Order #2** | Placed a second wholesale order **while Pass #1 revoked** (strict policy isolation) | [`52e6d59b...4bd57d1e`](https://stellar.expert/explorer/testnet/tx/52e6d59b9a31926d0517864f1454a537cdca11570caa9ef6854115cf4bd57d1e) |

---

## Stellar Hacks: Full Orbit (Dec 14–29, 2026) — Prior Work

ProofPass existed before Full Orbit. Everything built before the window, and what we are adding during it, is listed in [FULL_ORBIT_PRIOR_WORK.md](FULL_ORBIT_PRIOR_WORK.md).

---

## Stellar Buildathon 2026 — Prior Work & Build Week Disclosure

For full transparency with judges and reviewers:

- **Prior Work (June – Nov 11, 2026):** Core ProofPass concept and initial SP1 zkVM prototype created for *Stellar Hacks: Real-World ZK (June 2026)*. Updated on Nov 11, 2026 (`4e097ce`–`fc6e2ee`) with SP1 v6 5-signal BN254 pairing verification live on Stellar Testnet Protocol 26 (v1 contract `CB5MZK...`), host-side PDF/CMS utilities (`pdf_utils.rs`), and an initial Freighter wallet verification UI (`frontend/`).
- **Build Week Scope (Nov 25 – Nov 30, 2026):**
  - **In-guest ZK cryptographic hardening (`sp1-zk-accredited-investor/`):** Full `/ByteRange` SHA-256 + RSA PKCS#1 v1.5 signature + X.509 chain verification (including signing-date validity windows, CA `BasicConstraints`/`KeyUsage`, and `SubjectKeyIdentifier` lookup) inside the SP1 guest (using SP1 precompile patches), non-malleable nullifier derived from the deterministic RSA signature value, signed PKCS#7 `signingTime` (`doc_timestamp`) extraction, affirmative full-sentence policy checks (rejecting negated phrasing), signer identity commitment (`issuer_hash`), and multi-policy `policy_id` support.
  - **Multi-policy `ZkInvestorGate` v2 (`soroban-zk-investor-gate/`):** Atomic deploy-time `__constructor`, admin `update_program_vkey`, privacy-minimized storage (`(wallet, policy_id) -> { expires_at, revoked }`), approved issuer allowlists per `policy_id`, document-date-anchored expiry (`doc_timestamp + validity_secs`), `require_auth()` wallet binding, multi-asset policy registry with single-policy asset ownership, sticky `AUTH_REVOCABLE` revocation + `reinstate_credential`, safe `G...` account missing-trustline handling, permissionless `sync_authorization` to sweep expired trustlines, and 18/18 automated CI unit tests.
  - **Three Live Gated Market Contracts (`soroban-gated-markets/`):** Reusable `GatedRwaVault` (powering Markets 1 & 2) and `GatedMedicalCheckout` (powering Market 3), verified by 6/6 automated tests including a full 5-phase 3-market cross-contract E2E test against the real `ZkInvestorGate`.
  - **Multi-Pass Frontend, `/docs/` Site & Testnet Deployment (`frontend/`, `scripts/`):** Refreshed landing page, searchable `/docs/` developer portal, `/app` console supporting Varial (formerly Freighter) desktop extension + Mobile WalletConnect v2 (QR/deep link) + full stateful Demo Mode, Pass #1 & Pass #2 cards, 1-click trustline setup, replay-attack demo, all 3 interactive markets, compliance revoke/reinstate/sync controls, and automated Testnet deployment (`scripts/deploy-testnet.sh` + `scripts/vk_to_soroban_json.py`).

### Testnet vs. Production Issuer Trust Model & Known Limits
- **Testnet stand-ins:** Policy 1 (`ACCREDITED_INVESTOR`) trusts DocuSign's real AATL seal (`CN=DocuSign, Inc.` under DigiCert Trusted Root G4) so anyone can test with real DocuSign-signed documents today. Policy 2 (`LICENSED_PHARMACIST`) uses a clearly labeled Testnet mock Pharmacy Board CA (`certs/testnet_mock_pharmacy_root.der`).
- **Production path:** Each policy allowlists specific licensed issuers' certificates — e.g., a CPA firm, VerifyInvestor, Pharmacy Council of Nigeria, or Pharmacy Council of Ghana — under standard AATL/national PKI roots; the gate contract stays the same, and any new license wording ships as a proof program update (`update_program_vkey`).
- **Privacy scope (accurate disclosure):** Zero personal PII or PDFs ever leave the user's device, and `Credential` storage/events persist only `expires_at` and `revoked`. Note two current privacy limits: (1) the `verify_and_authorize` transaction arguments (`issuer_hash`, `doc_timestamp`, `nullifier`) remain publicly visible on block explorers; and (2) because `nullifier` is derived as `sha256(rsa_signature)`, anyone who holds the signed PDF — including the issuing CPA firm or pharmacy council — can compute the same nullifier, locate the transaction on-chain, and link that wallet to that person. Checking issuers against a Merkle root inside the guest and blinding issuer-linkable nullifiers are on the post-buildathon roadmap.
- **Known guest prototype limits:** (1) affirmative sentence matching uses whitespace-normalized substring matching (extra qualifying clauses appended *after* the full sentence are not parsed semantically), and (2) leaf certificate Extended Key Usage (`id-kp-documentSigning`) is not separately enforced in-guest beyond the per-policy `issuer_hash` allowlist.

### Road to Mainnet
- **Faster, lighter client-side proving:** Moving beyond local CLI proving toward fast browser or background client-side proving so end users can generate a Pass in seconds on consumer devices.
- **Turnkey developer & B2B stack:** Packaging drop-in SDKs, policy templates, and gated-contract starters so any Stellar app, vault, or B2B marketplace can require a ProofPass with minimal integration effort.
- **Production issuers & live partner markets:** Onboarding real licensing bodies and verification issuers alongside live mainnet RWA vaults, DeFi pools, and cross-border B2B platforms.

---

## How It Works

1. **Signed credential:** User holds a digitally signed PDF from a trusted issuer (e.g., a signed Pharmacy license or CPA attestation letter) carrying a PKCS#7/CMS signature chained to a recognized root CA.
2. **Local ZK proof (SP1 zkVM):** The guest program verifies the PDF `/ByteRange` hash, RSA signature, full X.509 certificate chain, signing-date validity, affirmative policy wording, and wallet binding (`sha256(investor.to_xdr())`), outputting a non-malleable nullifier (`sha256(rsa_signature)`) and `doc_timestamp`.
3. **Groth16 BN254 compression:** The STARK proof is wrapped into a ~256-byte Groth16 BN254 proof so Stellar Protocol 26's native pairing host functions can verify it on-chain cheaply.
4. **On-chain verification (`ZkInvestorGate` v2):** User submits the proof via Varial (desktop extension or mobile WalletConnect). The contract verifies the BN254 pairing, checks wallet auth, approved issuer, and document-date expiry (`doc_timestamp + 365 days`), burns the one-time nullifier, records `{ expires_at, revoked }`, and authorizes registered policy trustlines (`sTBILL`).
5. **Live market gating & compliance controls:** Markets 1, 2, and 3 call `gate.is_authorized(wallet, policy_id)` on every action. Admins can instantly `revoke_credential` (locking trustlines and blocking future actions while keeping safe principal redemption open) or `reinstate_credential`; anyone can call `sync_authorization` to lock expired trustlines.

---

## Stack

- **SP1 zkVM (Succinct v6.3.1)** — RISC-V guest with patched SHA-256 / RSA / BigInt precompiles verifying real PDF/CMS/X.509 signatures offline
- **Groth16 BN254 + Stellar Protocol 26** — native on-chain BN254 pairing host functions (`ic.len() == 6` for SP1 v6 5-signal circuits)
- **Soroban SDK 25** — `ZkInvestorGate` v2 + `GatedRwaVault` + `GatedMedicalCheckout` + Stellar Asset Contract (`AUTH_REQUIRED` / `AUTH_REVOCABLE`)
- **Frontend & Docs (`frontend/`)** — zero-build static web app + searchable `/docs/` portal wired to Varial (formerly Freighter) desktop extension, Mobile WalletConnect v2, Soroban Testnet RPC, and full stateful Demo Mode

---

## Project Layout

```text
ProofPass/
├── sp1-zk-accredited-investor/     # SP1 v6 zkVM guest, shared crypto verifier & host CLI
│   ├── core/                       # proofpass-core: PDF/CMS/RSA/X.509 verifier (13 tests)
│   ├── program/                    # Frozen SP1 zkVM guest binary (#![no_main])
│   ├── script/                     # Host prover CLI (GPU & CPU) + mock pharmacist fixtures
│   └── Cargo.toml
├── soroban-zk-investor-gate/       # Multi-policy Soroban BN254 verifier & compliance gate
│   ├── src/lib.rs
│   ├── src/test.rs                 # 18/18 unit tests (real BN254 pairing, G-account sync, revoke)
│   └── Cargo.toml
├── soroban-gated-markets/          # Three live gated Testnet market contracts
│   ├── rwa-vault/                  # Market 1 (sTBILL Treasury) & Market 2 (sYIELD Vault)
│   ├── medical-checkout/           # Market 3 (Licensed Pharmacist B2B Checkout + 3-market E2E)
│   └── Cargo.toml
├── frontend/                       # Landing page + live multi-pass /app console (Vercel)
│   ├── ProofPass.dc.html
│   ├── ProofPassApp.dc.html
│   ├── proofpass-api.js            # Wired to live v2 Testnet contracts + stateful Demo Mode
│   ├── test-demo.mjs               # Automated Demo Mode lifecycle verification
│   └── vercel.json
├── scripts/
│   ├── deploy-testnet.sh           # One-shot Stellar Testnet v2 deploy & setup script
│   └── vk_to_soroban_json.py       # gnark groth16_vk.bin → Soroban BN254 JSON converter
├── groth16_vk.bin                  # SP1 v6 Groth16 verification key binary
├── PROJECT_STATUS.md
├── PROOF_GENERATION.md
└── README.md
```

---

## Quick Start & Testing

```bash
# 1. Run all automated tests (contracts + in-guest crypto + frontend demo lifecycle)
cargo test --manifest-path soroban-zk-investor-gate/Cargo.toml
cargo test --manifest-path soroban-gated-markets/Cargo.toml
cargo test --manifest-path sp1-zk-accredited-investor/core/Cargo.toml
node frontend/test-demo.mjs

# 2. Generate real Groth16 proofs for your Freighter wallet (see PROOF_GENERATION.md)
cd sp1-zk-accredited-investor/program && cargo prove build
cd ../script
cargo run --release --bin prove --features sp1 -- \
  --pdf pharmacist_license_mock.pdf --policy-id 2 --wallet G... --out proof_pharmacist.json

# 3. Deploy a fresh Testnet stack (Gate + USDC + sTBILL + all 3 Markets)
stellar keys generate pp-admin --network testnet --fund
ADMIN=pp-admin TEST_WALLET=G... ./scripts/deploy-testnet.sh
```

## References

- [SP1 zkVM (Succinct)](https://docs.succinct.xyz/)
- [stellar/soroban-examples `groth16_verifier`](https://github.com/stellar/soroban-examples)
- [NethermindEth/stellar-risc0-verifier](https://github.com/NethermindEth/stellar-risc0-verifier)
- Stellar ZK docs + CAP-0074 (Protocol 25/26 BN254 host functions)
