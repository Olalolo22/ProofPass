# Testnet evidence

One full run on Stellar testnet, recorded on 30 November 2026 from the live app with wallet `GBRX...DXYW`. It is also shown in the [demo video](https://youtu.be/hF7x0rEffBM). All assets are test assets with no value. `sTBILL` is a test token, not a real Treasury product, and the yield rate is illustrative.

## The run

| Step | What happened | Stellar Expert Tx |
|---|---|---|
| **1. Pass #2 Verify** | Proof from a mock pharmacist licence verified → expires `25 Nov 2027` | [`f3ad23c6...589c7ebb`](https://stellar.expert/explorer/testnet/tx/f3ad23c65765d72b0ed32649d8ea5013e108bc8efbcf07cc046bc2c2589c7ebb) |
| **2. Market 3 Order #1** | Purchased Cold-Chain Insulin Pen Pack in Testnet USDC while Markets 1 & 2 stayed **locked** | [`101776e0...25629155`](https://stellar.expert/explorer/testnet/tx/101776e0a00d20de43b6b5687d5ac8e14d604185c0f4826c041c283c25629155) |
| **3. Open `sTBILL` Trustline** | Opened `AUTH_REQUIRED` / `AUTH_REVOCABLE` `sTBILL` trustline from `/app` | [`107df128...bc31af4f`](https://stellar.expert/explorer/testnet/tx/107df1283d4e692a9a1c914b9e64c9a8f0ef085b89c51b232e25eb77bc31af4f) |
| **4. Pass #1 Verify** | Proof from a sample investor letter, signed through DocuSign, verified → expires `26 Jun 2027` + auto-authorized `sTBILL` trustline | [`7dfd0cdd...3e2d4fcd`](https://stellar.expert/explorer/testnet/tx/7dfd0cdd61a77681ffd6d8115eb4252cd8972f437174e8403d2ec0403e2d4fcd) |
| **5. Market 1 Deposit** | Deposited Testnet USDC into `sTBILL` Treasury Vault → received `sTBILL` shares 1:1 | [`041086ec...0b6bd8cd`](https://stellar.expert/explorer/testnet/tx/041086ecc024c4e64ef1962cb59c91058a8015d9d12431bc09d9dd150b6bd8cd) |
| **6. Market 2 Deposit** | Deposited Testnet USDC into Cross-Border Yield Vault using the **same Pass #1**  | [`2830ad0c...763a7795`](https://stellar.expert/explorer/testnet/tx/2830ad0c1e442c8aeed183c11122707e3f153392626e5c3edc74b295763a7795) |
| **7. Market 2 Yield Claim** | Claimed live on-chain accrued yield from funded reserve | [`ec2b4f35...e2b357b5`](https://stellar.expert/explorer/testnet/tx/ec2b4f35c08ea89f67096c214db20a9151b6870788bc917766f41ef1e2b357b5) |
| **8. Replay Attack** | Sent the same proof again. Refused with `#1 NullifierAlreadyUsed` | Refused before submission, so there is no transaction |
| **9. Admin Revoke Pass #1** | Revoked Policy 1 → froze `sTBILL` trustline (`is_authorized = false`) & locked Markets 1 & 2 | [`0b3004b3...678e76b4`](https://stellar.expert/explorer/testnet/tx/0b3004b34bcc9fee6053d04066d83e9bdb0010bc933c3219647f0a3e678e76b4) |
| **10. Market 2 Safe Exit** | Redeemed full principal **while Pass #1 revoked** (funds never trapped) | [`e758ded8...060d14f8`](https://stellar.expert/explorer/testnet/tx/e758ded895711e505c295e993edc3ce728477159dc76913598263e10060d14f8) |
| **11. Market 3 Order #2** | Placed a second wholesale order **while Pass #1 revoked** (strict policy isolation) | [`52e6d59b...4bd57d1e`](https://stellar.expert/explorer/testnet/tx/52e6d59b9a31926d0517864f1454a537cdca11570caa9ef6854115cf4bd57d1e) |

The ten linked transactions were re-checked against the testnet API on 29 December 2026. All ten are present and none is recorded as failed.

## Contracts and assets

| Component | Stellar Testnet Identifier | Details |
|---|---|---|
| **`ZkInvestorGate` v2** | [`CA5ZMY3HBFWMI2ZB6LNZ5OOIRPXU3ZUV62ASXVGUZXG2RQKEVVWGFRT4`](https://stellar.expert/explorer/testnet/contract/CA5ZMY3HBFWMI2ZB6LNZ5OOIRPXU3ZUV62ASXVGUZXG2RQKEVVWGFRT4) | Atomic constructor (frozen v2 program hash `0x00ab001b...72a66`), SP1 v6 BN254 pairing verifier, Policies 1 & 2 active, privacy-minimized storage, sticky revocation, permissionless sync |
| **Testnet USDC SAC** | [`CCZ7OZ4IVSPIYEM4IBE2GF36HWZIZBLJCGLFK3WUUYUQL66EKGWEGUYQ`](https://stellar.expert/explorer/testnet/contract/CCZ7OZ4IVSPIYEM4IBE2GF36HWZIZBLJCGLFK3WUUYUQL66EKGWEGUYQ) | Deposit & B2B settlement asset across all 3 markets |
| **`sTBILL` SAC (`AUTH_REQUIRED` + `AUTH_REVOCABLE`)** | [`CD3PGJJAGUGWNTYXCLCSI6GKOE6B77WXQVFAGUU4GDIVIU2THHNODGLW`](https://stellar.expert/explorer/testnet/contract/CD3PGJJAGUGWNTYXCLCSI6GKOE6B77WXQVFAGUU4GDIVIU2THHNODGLW) | Administered by `ZkInvestorGate` v2 for automatic trustline authorization & revocation |
