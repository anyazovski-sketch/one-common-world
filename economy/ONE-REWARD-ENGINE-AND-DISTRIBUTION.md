# ONE Reward Engine & Reward Reserve Distribution

**Version:** 0.1.0  
**Status:** Python reference implementation with BFT creator-proof verification; production identity providers, reserve funding and Mainnet activation remain external requirements.

## 1. Scope and binding reward amounts

The Reward Engine distributes existing ONE held in `REWARD_RESERVE_AVAILABLE`. It does not mint tokens, borrow from the ONE Treasury, or alter the accepted transaction-fee split.

| Trigger | Amount | Recipient rule |
|---|---:|---|
| One confirmed vote in one referendum | 1 ONE (100 atomic units) | The ONE ID that cast the confirmed vote; at most once per ONE ID per referendum |
| One accepted initiative | 100 ONE (10,000 atomic units) | The original author recorded at initiative submission |
| BFT-finalized Mainnet activation | 100,000,000,000 ONE (10,000,000,000,000 atomic units) | The original creator bound in the network Genesis; once per network |

Amounts are integer atomic units. Floating-point arithmetic is not used.

## 2. Claim lifecycle

1. The governance integration produces a verifiable proof that the vote is confirmed in the specified referendum, or that the specified initiative was accepted and the beneficiary was its original registered author.
2. The ONE ID integration produces a proof digest binding the beneficiary ONE ID to the destination wallet.
3. `ONERewardEngine` builds a deterministic claim ID from reward type, source ID and beneficiary ONE ID. It verifies the supplied proof through the configured `RewardEligibilityPolicy`.
4. The claim is submitted as `economy.reward.claimed.v1` through the existing P2P Treasury BFT command path.
5. Every validator must run the same trusted eligibility verifier. BFT validation checks the proof and available Reward Reserve balance before PREPARE/commit.
6. Only after BFT finality does the Ledger atomically debit `REWARD_RESERVE_AVAILABLE` and credit the beneficiary wallet subaccount.
7. The immutable journal records the claim, beneficiary, source, proof digests, amount and consensus position.

A failed proof, missing verifier, insufficient Reward Reserve balance, invalid amount, duplicate claim, or missing BFT finality fails closed. No partial wallet credit is possible.

## 3. Duplicate prevention

The unique reward scope is the tuple:

- reward type;
- referendum ID or initiative ID;
- beneficiary ONE ID.

A deterministic SHA-256 claim ID and a separate scope fingerprint prevent repeat payment if a caller changes its request ID or resubmits at a later BFT height. The derived claim guard is included in Treasury snapshots and reconstructed from the durable journal during recovery.

For vote rewards, a different referendum creates a different reward scope. A different ONE ID voting in the same referendum has its own independent reward scope. The creator reward is the exception: its scope is network-global and deliberately excludes the beneficiary ONE ID, so changing the claimant cannot create another entitlement.

## 4. Initiative co-authors

The adopted rule identifies the original author and permits co-authors only when they were explicitly registered at submission. The exact division of the 100 ONE among multiple registered authors has not yet been adopted.

Therefore, the reference implementation rejects an initiative claim when the submission-time proof reports registered co-authors, using `INITIATIVE_COAUTHOR_ALLOCATION_POLICY_REQUIRED`. It does not silently pay the full amount to the original author or invent equal/proportional shares. Once the network adopts a deterministic split rule, a versioned implementation and migration can enable those claims.

## 5. Separate creator reward

The project has adopted a separate creator reward of **100,000,000,000 ONE**, payable exclusively to the original creator of ONE COMMON WORLD. The beneficiary must be bound to the original creator's ONE ID by an auditable genesis decision record. This reward is not shared with later developers or a development team.

The approved trigger is successful ONE COMMON WORLD Mainnet launch, evidenced by a BFT-finalized `network.mainnet.activated` record bound to the network genesis and validator epoch. The reference `ONERewardEngine` now supports the `ORIGINAL_CREATOR_MAINNET` claim, fixed at 10,000,000,000,000 atomic units. The one-time payment must go to the creator's genesis-bound ONE ID and debit only explicitly funded existing Reward Reserve funds. Genesis reserve funding/custody and production launch configuration remain deployment requirements. See [ONE Creator Reward Decision](ONE-CREATOR-REWARD-DECISION.md).

## 6. Trust boundaries and production requirements

The Python module `node/src/ocw_node/reward_engine.py` provides:

- `RewardEligibilityPolicy`: adapter for an independently trusted verifier;
- `ONERewardEngine.prepare_vote_reward(...)`;
- `ONERewardEngine.prepare_initiative_reward(...)`;
- `ONERewardEngine.prepare_creator_reward(...)` for the one-time 100,000,000,000 ONE Mainnet creator award.
- `ONERewardEngine.submit_claim(...)`;
- `ONERewardEngine.apply_bft_committed_claim(...)`.

The Treasury Ledger requires `reward_eligibility_validator` to be configured before recovery and before accepting BFT commands. Every validator must use a consistent, independently trusted governance/ONE ID data view. The verifier must check the finality and semantics of the governance proof, the submission-time author/co-author snapshot, and the ONE ID-to-wallet binding; merely checking that a digest is syntactically valid is insufficient.

The creator reward uses the same BFT Treasury event path as other reward claims, with reward type `ORIGINAL_CREATOR_MAINNET`. Its deterministic scope is network-global (not beneficiary-specific), so a replay or a second claimant cannot create another entitlement. `MainnetCreatorRewardVerifier` is implemented in `node/src/ocw_node/creator_reward_verifier.py`. It verifies the pinned `network.genesis` command and the unique BFT-finalized `network.mainnet.activated` command against certificates in the local archive and the anchored historical validator set for each certificate's epoch. The validator rejects malformed, mismatched, duplicate, or unverifiable activation evidence. The ordinary wallet-binding verifier must also accept the creator's wallet binding.

The reference repository does not yet include production ONE ID/wallet key custody, independent operator deployment, or a production Reward Reserve funding/genesis allocation service. The trusted genesis manifest must be pinned out of band and supplied, together with the local certificate archive and epoch store, when constructing the Governance bridge before Treasury journal recovery. Test fixtures seed the reserve by an internal accounting reclassification only to test payouts; that helper is not a production funding interface.

Reward claims are a separate subsystem from OAAA Treasury allocations. They cannot debit `TREASURY_AVAILABLE` or create autonomous Treasury reservations.


## Creator reward verifier wiring

Construct `GovernanceRewardBridge` with the validator's pinned genesis
manifest, `CommitCertificateStore`, and `EpochTransitionStore` before
constructing/recovering the Treasury Ledger. The bridge creates
`MainnetCreatorRewardVerifier` automatically. The verifier resolves the
genesis and activation command hashes from the local certificate archive and
checks each BFT certificate against the anchored historical validator set for
its epoch. It does not trust a peer-supplied boolean or an unverified callback.

The bridge can prepare and submit the claim with
`await bridge.submit_creator_reward(height)`. Every validator still checks
the claim through the configured Treasury eligibility validator before
accepting the BFT command. The reward remains payable only after the activation
certificate is finalized and archived and only from available Reward Reserve.
