# ProofPass

[![CI](https://github.com/Olalolo22/ProofPass/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Olalolo22/ProofPass/actions/workflows/ci.yml)

ProofPass lets someone prove they meet an eligibility rule without handing over the document that proves it. They prove it once, from a digitally signed PDF, on their own computer. Their wallet then holds a Pass, and any Stellar contract can check that Pass with one call.

**Status:** live on Stellar testnet with test assets only. Not audited. Not ready for real funds: read [Security status](#security-status) first.

- App: https://proof-pass-roan.vercel.app/app
- Docs: https://proof-pass-roan.vercel.app/docs/
- Demo video (2m 49s): https://youtu.be/hF7x0rEffBM
- Standard proposal: [[Pre-SEP] Eligibility Passes](https://github.com/orgs/stellar/discussions/2080)

## The problem

A tokenized fund may only accept accredited investors. A medical wholesaler may only sell to licensed pharmacists. Contracts can't read the paperwork that shows who qualifies, so each platform collects it, checks it and stores it. The user repeats the process on every platform, and every platform ends up holding sensitive files.

ProofPass separates the check from the document. The platform gets a yes or no it can verify. The document stays with its owner.

## How it works

```mermaid
graph TD
  Issuer["Issuer signs a PDF<br/>e.g. an accountant or licensing body"] --> Doc["Signed PDF<br/>stays on the user's computer"]
  Doc --> Prover["Prover<br/>checks signature, issuer, date and wording"]
  Prover --> Proof["Proof<br/>does not contain the document"]
  Proof --> Gate["Gate contract<br/>verifies it and records a Pass"]
  App["Any Stellar contract"] -->|"does this wallet hold a valid Pass?"| Gate
  Gate -->|"yes or no"| App
```

1. The user runs the prover on a signed PDF. It checks that the signature is valid, that the signer traces back to a trusted certificate authority, and that the document contains the exact statement the policy requires.
2. The user sends the proof from their own wallet. The proof only works for that wallet, and each document can be used once.
3. The gate verifies the proof, checks that the policy accepts that issuer, and records a Pass. The Pass expires a set time after the document was signed.
4. Other contracts ask the gate before each restricted action. An expired or revoked Pass stops working at the next check.

The gate can also control who may hold a regulated Stellar asset, so permission to hold the asset follows the Pass.

## Checking a Pass

```rust
use soroban_sdk::{contractclient, Address, Env};

#[contractclient(name = "ProofPassGateClient")]
pub trait ProofPassGateInterface {
    fn is_authorized(env: Env, investor: Address, policy_id: u32) -> bool;
}
```

Call it on every restricted action, along with `require_auth()` on the user. The [integration guide](https://proof-pass-roan.vercel.app/docs/build/gate-your-contract/) has the full pattern, including how to let people withdraw after a Pass expires.

## The proposed standard

We have proposed the read interface and events as a Stellar Ecosystem Proposal, so that a contract can accept Passes from any provider. This repository is the reference implementation. The proposal is at the Pre-SEP discussion stage and is not an accepted standard.

Reviewers in the discussion have already changed the design. **The contract in this repository does not include these changes yet:**

| Topic | Contract today | Direction from the discussion |
|---|---|---|
| Removing an issuer | Stops new Passes. Existing ones stay valid until they expire or are revoked one by one | Removal permanently ends every Pass the issuer backed. Suspension pauses them |
| Switching off a policy | Stops new Passes only | Retiring ends its Passes. Pausing suspends them |
| Finding affected wallets | Events don't identify the issuer | Issue and removal events carry the same issuer reference |
| Signing time | Public, exact to the second | Rounded inside the proof, to an interval each policy publishes |
| Read functions | `is_authorized`, `get_credential`, `get_policy` | `is_authorized`, `pass_info`, `policies` |

Still being discussed: how to treat a document signed before its issuer was removed but not used until later, and how to choose the rounding interval when an issuer signs few documents.

## Security status

- **The proof system needs to change before mainnet.** On 6 December 2026 the Ethereum Foundation [advised treating the BN254 curve as insecure](https://blog.ethereum.org/2026/12/06/bn254-security-warning). The gate verifies proofs on BN254. SP1, the proving system we use, [is moving to BLS12-381](https://blog.succinct.xyz/sp1-bn254/). The gate's verifier is specific to BN254 and its key is fixed at deployment, so the move needs a new gate contract.
- **No external audit** has been done.
- **One admin key** controls policies, issuers, revocation and program updates. Production needs shared control.
- **The issuers are test stand-ins.** The investor policy accepts DocuSign's own signing certificate, so it shows that DocuSign sealed the letter, not that a real accountant wrote it. The letter in this repository is a sample. The pharmacist policy uses a mock licensing board.
- **A Pass belongs to a wallet, not a named person.** Whoever proves a document first gets the Pass.
- **The document is private, but the Pass is public.** The proof's public values (issuer fingerprint, signing time and one-time document tag) are visible in the transaction. Anyone who has the PDF, including the issuer, can link it to the wallet.
- **Wording checks are literal.** The prover looks for the required sentence. It does not interpret clauses added after it.
- **Proving is slow and heavy:** about 12 to 13 minutes on an 8-core CPU, with about 40 GB of memory. Most laptops can't do it yet.

More detail: [trust model](https://proof-pass-roan.vercel.app/docs/trust-model/) and [security and limits](https://proof-pass-roan.vercel.app/docs/reference/security/). To report a problem, open an issue marked as security-related and leave out exploit details.

## Testnet deployment

| Contract | What it does | Address |
|---|---|---|
| Gate | Verifies proofs, issues and revokes Passes | [`CA5ZMY3H…WGFRT4`](https://stellar.expert/explorer/testnet/contract/CA5ZMY3HBFWMI2ZB6LNZ5OOIRPXU3ZUV62ASXVGUZXG2RQKEVVWGFRT4) |
| Treasury vault | Example fund, investor Pass required | [`CAKBYHAV…TR5NB3`](https://stellar.expert/explorer/testnet/contract/CAKBYHAVLR2BHNTVQQZ72JNLWACDYW2NHJCWM7URSZHD6CZTQMTR5NB3) |
| Yield vault | Second example fund, opened by the same Pass | [`CA4OXV2G…BVJN7J4`](https://stellar.expert/explorer/testnet/contract/CA4OXV2G7XGVVHYY4SM74K77HYUUD7PPFCLGNT6CYCF7JHBKSBVJN7J4) |
| Medical checkout | Example wholesaler, pharmacist Pass required | [`CB3CBGOC…LZEI7XT`](https://stellar.expert/explorer/testnet/contract/CB3CBGOC2YFTB6JR2ICWUY6NPJW2RDUAC5GPDGMXLRLIBVVHKLZEI7XT) |

The full sequence has run on testnet: issue, use, revoke, and withdraw while revoked. Every transaction is linked in [docs/TESTNET_EVIDENCE.md](docs/TESTNET_EVIDENCE.md).

## ProofPass on ME Network

[ProofPass-me](https://github.com/Olalolo22/ProofPass-me) is a separate version for ME Network, live on its testnet. It uses the same prover, so the same kind of signed document works on both networks. The difference is who holds the Pass: here it belongs to a wallet, and there it belongs to a verified ME ID.

It has its own contracts and is not part of the Stellar proposal. It checks the same type of proof, so the BN254 point under [Security status](#security-status) applies to it too.

## Repository layout

| Path | What it is |
|---|---|
| `soroban-zk-investor-gate/` | The gate contract |
| `soroban-gated-markets/` | The example vault and checkout contracts |
| `sp1-zk-accredited-investor/` | The prover: document checks (`core/`), the proven program (`program/`) and the command-line tool (`script/`) |
| `frontend/` | The app, landing page and docs site |
| `scripts/` | Testnet deployment and key conversion |
| `docs/` | Testnet evidence and project history |

## Run the tests

```bash
cargo test --manifest-path soroban-zk-investor-gate/Cargo.toml              # gate, 18 tests
cargo test --manifest-path soroban-gated-markets/Cargo.toml --workspace     # example contracts, 6 tests
cargo test --manifest-path sp1-zk-accredited-investor/core/Cargo.toml       # document checks, 13 tests
node frontend/test-demo.mjs                                                 # app demo flow
```

The gate tests verify a real proof, and the example contracts are tested against the real gate. The Rust suites run in CI on every pull request to `main`.

To make your own proof, see [PROOF_GENERATION.md](PROOF_GENERATION.md). To deploy your own copy to testnet, see [`scripts/deploy-testnet.sh`](scripts/deploy-testnet.sh).

## Before mainnet

1. Move to a proof system that does not rely on BN254, with a new gate contract.
2. Add the issuer, policy and privacy changes from the Pre-SEP discussion.
3. Replace the test stand-ins with real issuers, approved one by one for each policy.
4. Put admin powers under shared control.
5. Complete an external audit of the contracts and the prover.

Faster proving on ordinary computers is being worked on alongside these.

## Further reading

- [Project status](PROJECT_STATUS.md)
- [Whitepaper](ProofPass%20White%20Paper.pdf) (covers the first version)
- [Project history and hackathon disclosure](docs/PRIOR_WORK.md)

## Authors and licence

Built by Suleiman Muhammed ([@Olalolo22](https://github.com/Olalolo22)) and Jay ([@Jaydearcadian](https://github.com/Jaydearcadian)).

All rights reserved. The source is public for review only. See [LICENSE](LICENSE).
