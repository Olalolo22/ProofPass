# ProofPass

**A zero-knowledge compliance layer and developer stack on Stellar Soroban — turning digitally signed real-world credentials into reusable on-chain Passes without storing sensitive documents.**

On-chain apps can settle USDC and tokenized assets in seconds — until a real-world eligibility rule shows up. Smart contracts cannot read signed paperwork, so any regulated vault, payment app, or gated B2B marketplace has to make users re-upload raw PDFs, wait through manual checks, and trust yet another centralized database with sensitive files.

Most ZK compliance demos only prove that a user clicked a self-reported checkbox. **ProofPass proves something stronger:** that a real, cryptographically signed PDF — issued by a trusted authority and chained back to a recognized certificate root — contains the required statutory credential language, is within its validity window, and is bound to the submitting Stellar wallet. The document never leaves the user's device, and any Soroban contract can check the resulting Pass in a single call.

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
| **Market 1 — `sTBILL` Treasury Vault** | **Pass #1** (`ACCREDITED_INVESTOR`) | Deposit USDC and receive 1:1 `AUTH_REQUIRED` / `AUTH_REVOCABLE` `sTBILL` shares whose trustline is authorized and revoked automatically by the gate | [`CARQIV...D6S37`](https://stellar.expert/explorer/testnet/contract/CARQIVAXOS4RA2YIBHT6DPVECNZTXMJ7ZVFRUT2SYX2QB4VXVB5D6S37) |
| **Market 2 — Cross-Border Yield Vault (`sYIELD`, 8.4% illustrative APY)** | **Pass #1** (`ACCREDITED_INVESTOR`) | **Same Pass, Second Protocol:** one verified Pass unlocks a second independent vault; principal `redeem` remains safe even after expiry or revocation | [`CBH2KI...XNJX`](https://stellar.expert/explorer/testnet/contract/CBH2KI7D7SP3YTRGF4LJFOFF7ASZSCXZECVE4PVESBMGSCGUTET6XNJX) |
| **Market 3 — Regulated Medical Supply B2B Checkout** | **Pass #2** (`LICENSED_PHARMACIST`) | **Strict Policy Isolation:** wholesale cold-chain insulin & antimalarial USDC checkout — stays **locked** even for Pass #1 holders and unlocks only with a valid Pharmacist Pass | [`CCDFM4...NPHN`](https://stellar.expert/explorer/testnet/contract/CCDFM4P5CS56BAVXUFBPD6AC4B7IVMI7MX5SEXMWSZVAK2KOAZERNPHN) |

---

## Live Deployments (Stellar Testnet — Protocol 26)

| Component | Stellar Testnet Identifier | Details |
|---|---|---|
| **`ZkInvestorGate` v2** | [`CA2EX2NHHNZYLHCRYL5N7LLDMCPJGB2ERJ3XFTGVJNTACLLQ2GBXLSRS`](https://stellar.expert/explorer/testnet/contract/CA2EX2NHHNZYLHCRYL5N7LLDMCPJGB2ERJ3XFTGVJNTACLLQ2GBXLSRS) | Atomic constructor, SP1 v6 BN254 pairing verifier, Policies 1 & 2 active, privacy-minimized storage, sticky revocation, permissionless sync |
| **Testnet USDC SAC** | [`CCZ7OZ4IVSPIYEM4IBE2GF36HWZIZBLJCGLFK3WUUYUQL66EKGWEGUYQ`](https://stellar.expert/explorer/testnet/contract/CCZ7OZ4IVSPIYEM4IBE2GF36HWZIZBLJCGLFK3WUUYUQL66EKGWEGUYQ) | Deposit & B2B settlement asset across all 3 markets |
| **`sTBILL` SAC (`AUTH_REQUIRED` + `AUTH_REVOCABLE`)** | [`CAABDRDLOY6QFON2D5HE3EN6WEM5TCTHVYGLEXIM7OC7H52DWF6B3MK5`](https://stellar.expert/explorer/testnet/contract/CAABDRDLOY6QFON2D5HE3EN6WEM5TCTHVYGLEXIM7OC7H52DWF6B3MK5) | Administered by `ZkInvestorGate` v2 for automatic trustline authorization & revocation |
| **v2 Program VKey Update Tx** | [`a27396f86c06c741...6cb091a5a`](https://stellar.expert/explorer/testnet/tx/a27396f86c06c741764721dc80afff5e3dbbea285cc06132490c86d6cb091a5a) | Locks the frozen v2 multi-policy SP1 guest (`0x00ab001b...72a66`) on-chain |

### Live End-to-End Testnet Verification Trail (Nov 29, 2026 — 10/10 Confirmed)

Every step below ran live on Stellar Testnet from `/app` using real offline-generated SP1 v6 Groth16 proofs bound to wallet `GBRX...DXYW`:

| Step | Action Verified On-Chain | Stellar Expert Tx |
|---|---|---|
| **1. Pass #2 Verify** | Real SP1 v6 Licensed Pharmacist proof verified on Protocol 26 → expires `25 Nov 2027` | [`574f9b6d...2465fd62`](https://stellar.expert/explorer/testnet/tx/574f9b6d8aebeda7a4742c12228220d11d4e3aa44bd806166cf78db12455fd62) |
| **2. Market 3 Order #1** | Purchased 1 × Cold-Chain Insulin Pen Pack (`120 USDC`) while Markets 1 & 2 stayed **locked** | [`cff22771...051c65c1`](https://stellar.expert/explorer/testnet/tx/cff22771b76707d1a9ebd057a158e77347bfb21d04c23979546e2791051c65c1) |
| **3. Pass #1 Verify** | Real DocuSign CPA proof verified on Protocol 26 → expires `26 Jun 2027` + auto-authorized `sTBILL` trustline | [`781f358c...d7b775d99`](https://stellar.expert/explorer/testnet/tx/781f358cab4a8294dbf15b668a69e01cff9c75531b971dba6eb5125d7b775d99) |
| **4. Market 1 Deposit** | Deposited `500 USDC` into `sTBILL` Treasury Vault → received `500 sTBILL` shares 1:1 | [`ee8474c9...c468c838`](https://stellar.expert/explorer/testnet/tx/ee8474c9b4021bec6960d0089322091ade6c7b284d8fe76773bc74b7c468c838) |
| **5. Market 2 Deposit** | Deposited `1,000 USDC` into Cross-Border Yield Vault using the **same Pass #1** | [`3af71384...62162dc7`](https://stellar.expert/explorer/testnet/tx/3af71384c2dc00464ebf8bc675867d3e8ce46b24e6d3e6a4e000b68f62162dc7) |
| **6. Market 2 Yield Claim** | Claimed live on-chain accrued yield from funded reserve | [`ddf13944...47110459`](https://stellar.expert/explorer/testnet/tx/ddf139445953d1687a0c1c3b00b5ec437d8e40e46054c4778783b0fb47110459) |
| **7. Replay Attack** | Re-submitted `proof_investor.json` → **blocked on-chain** with `#1 NullifierAlreadyUsed` | Rejected pre-submission |
| **8. Market 1 Redeem** | Redeemed `100 sTBILL` → `100 USDC` while trustline authorized | [`5ec66783...b3abfbf5`](https://stellar.expert/explorer/testnet/tx/5ec66783d2eb8e3fedc41926ec874499c540d9000dd92c5babbd9806b3abfbf5) |
| **9. Admin Revoke Pass #1** | Revoked Policy 1 → froze `sTBILL` trustline (`is_authorized = false`) & locked Markets 1 & 2 | [`0daba618...2d9b2aa`](https://stellar.expert/explorer/testnet/tx/0daba61892b167ab7807cccbc4013c2bd49f51469dd5cb5c675d9c52a2d9b2aa) |
| **10. Market 3 Order #2** | Purchased 1 × Artemether-Lumefantrine Case (`85 USDC`) **while Pass #1 revoked** (policy isolation) | [`f1e3ac0f...5917d6e0f`](https://stellar.expert/explorer/testnet/tx/f1e3ac0fc959f2117542d525f828c4ad224c37ec44b62d0791520505917d6e0f) |
| **11. Market 2 Safe Exit** | Redeemed full `1,000 USDC` principal **while Pass #1 revoked** (funds never trapped) | [`288ac3bb...1a9a31620`](https://stellar.expert/explorer/testnet/tx/288ac3bb8ed788a62893ddb1bcedd15d0d8ba51d756d76e6f2ae9cb1a9a31620) |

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
