# ONE Wallet & Atomic Transfer Reference Implementation

**Status:** Reference implementation integrated with the Treasury Ledger event path; production activation pending ONE ID registry and validator deployment configuration.

## Components

- `node/src/ocw_node/one_wallet.py`: Ed25519 authorization policy, ONE ID ownership binding, fee calculation, transfer preparation, BFT submission adapter and balance query.
- `node/src/ocw_node/treasury_ledger.py`: dynamic wallet subaccounts, atomic double-entry transfer postings, Treasury fee share and Reward Reserve control-account credit.
- `node/src/ocw_node/treasury_snapshot.py`: snapshots preserve wallet subaccounts; legacy snapshots without the Reward Reserve account remain readable with a zero opening balance.
- `node/tests/test_one_wallet.py`: deterministic fee, authorization, replay, conservation, insufficient-funds, snapshot and pre-finality tests.

## Fee calculation

All amounts are integer atomic units:

`percentage = ceil(amount_atomic * 50 / 10000)`  
`total_fee = 1 + percentage`  
`reward_reserve = floor(total_fee / 2)`  
`treasury = total_fee - reward_reserve`

For a 100 ONE transfer (10,000 atomic units), fee = 51 atomic units (0.51 ONE): Treasury receives 26 units and Reward Reserve 25 units. Every atomic unit is routed exactly once.

## Atomic postings

A finalized transfer is one append-only Ledger event:
- sender wallet account: CREDIT amount + fee;
- recipient wallet account: DEBIT transfer amount;
- `TREASURY_AVAILABLE`: DEBIT Treasury fee share;
- `REWARD_RESERVE_AVAILABLE`: DEBIT Reward Reserve share.

The double-entry transaction balances exactly. Wallet accounts are deterministic SHA-256-derived account IDs, not user-controlled account strings. Wallet balances and fee destinations share one durable event journal so a failed commit cannot partially charge a wallet or credit only one destination. Reward Reserve remains a distinct restricted control account; its payout engine is not implemented here.

## Identity and authorization

`WalletAuthorizationPolicy` resolves both wallet IDs through the configured ONE ID registry. It requires the resolved ONE IDs to match the transfer claims and verifies the sender's Ed25519 signature over the canonical transaction ID, wallet IDs, ONE IDs, amount, nonce and fee parameter version. The recipient does not need to sign an incoming payment.

Validators must configure the same trusted registry view and authorization policy before replaying the durable Ledger or validating BFT application commands. Private keys never enter this module. The identity resolver is a deployment integration boundary; no production ONE ID registry/key recovery service is claimed.

## BFT flow

`ONEWalletEngine.submit_transfer` prepares the event and calls `P2PNode.submit_treasury_event` (or an equivalent submitter). It does not mutate balances at proposal time. The existing BFT command path validates and applies `economy.wallet.transfer.settled.v1` only after finality. The same Ledger event handler is used for replay and observer synchronization. The convenience application methods require the caller to supply the committed BFT epoch/height and are intended only after the P2P layer has verified the commit certificate.

The current P2P integration continues to require the node's Treasury integrity monitor and bootstrap readiness. Each validator must have the wallet authorization verifier configured before accepting the event.

## Limits

- This is not a production wallet UI, seed-phrase/key recovery system, bridge, fiat gateway, or external payment processor.
- Initial wallet funding/distribution requires a separately approved and verifiable genesis allocation or settlement/deposit proof. No wallet minting or unverified credit API is introduced.
- Reward Reserve accounting is recorded as a separate control account in the unified append-only event journal for atomic routing; reward award/payout logic remains separate.
- The autonomous allocation algorithm's proposed scoring weights, threshold, caps, epoch duration, liquidity reserve and evidence standards remain unapproved. This implementation does not invent or activate them.
- No production validator registry, external HSM/KMS, key rotation, custody threshold or full multi-host security certification is supplied.
