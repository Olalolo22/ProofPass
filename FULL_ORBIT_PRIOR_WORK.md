# Stellar Hacks: Full Orbit — Prior Work Disclosure

ProofPass is an existing project. The Full Orbit organizers confirmed that existing products can enter, as long as only work done during the hackathon is judged and all prior work is called out. This file is that call-out.

**Hackathon window:** submissions open December 14, 2026 and close December 29, 2026.

**Baseline:** everything up to the `pre-full-orbit` tag existed before Full Orbit. We will create that tag on `main` just before the window opens. Anything after it, plus anything listed under "Built during Full Orbit" below, is new work.

---

## 1. What already existed before Full Orbit

**June 2026 — Stellar Hacks: Real-World ZK**
- The original ProofPass idea and a first prototype of the proving program.

**November 11, 2026**
- First version of the on-chain gate live on Stellar testnet, checking proofs with the Protocol 26 tools.
- Early document-reading helpers and a first wallet screen.

**November 25–30, 2026 — Stellar Buildathon build week**
- The full proving program. It checks the signed PDF, its signature, the certificate chain, the signing date and the exact credential wording, all on the user's own device.
- Version 2 of the gate contract: multiple Pass types, issuer allowlists, one-time use per document, expiry tied to the document date, and revoke/reinstate.
- Three demo markets on testnet: a T-bill vault, a yield vault and a pharmacy supply checkout.
- The web app, the docs site, wallet support (desktop and mobile) and the testnet deploy scripts.
- Full details are in the "Stellar Buildathon 2026 — Prior Work & Build Week Disclosure" section of the [README](README.md).

**December 3–8, 2026**
- Status docs synced with the live testnet deployment, and the license changed to All Rights Reserved.
- First timing work on proving speed (branch `perf/stellar-proving-baseline`, commit `599b126`, Dec 8). It measures setup time and proving time separately. It doesn't make proving faster yet.

**December 9, 2026**
- A "[Pre-SEP] Eligibility Passes" discussion opened on the Stellar protocol GitHub, proposing ProofPass Passes as a Stellar standard.

Anything else committed to any branch before the `pre-full-orbit` tag also counts as prior work.

---

## 2. Built during Full Orbit (Dec 14–29)

*We fill this in as we ship, with commit links for each item. Planned scope:*

1. **Rebuild on Protocol 30.** Move the contracts to the current Stellar tools that mainnet and testnet now run.
2. **Faster proving.** Bring Pass creation down from about 15 minutes on a laptop toward 3 minutes, without the document ever leaving the user's device.
3. **Borrowing against tokenized funds, gated by a Pass.** Connect a Pass to an existing Stellar lending market so only eligible investors can borrow against tokenized fund shares.
4. **Mainnet.** Deploy the gate and at least one gated market to Stellar mainnet.

---

## 3. How to check our work

- Compare the `pre-full-orbit` tag with the final submission commit to see exactly what changed during the hackathon.
- Each item in section 2 will link to its pull requests.
