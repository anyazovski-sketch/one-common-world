# ONE Governance-to-Reward Integration

**Version:** 0.1.0  
**Status:** Integrated reference workflow; wallet registry proof providers and production deployment configuration remain external requirements.

## 1. Purpose

This integration connects the existing signed Governance Store, Constitutional Decision Ledger, BFT commit-certificate archive, ONE Reward Engine, and Treasury Ledger.

The workflow is automatic after a Governance proposal is closed locally:

1. The P2P background worker detects a closed `accepted` or `rejected` decision.
2. It submits the exact signed proposal bundle to the existing BFT leader as `governance.decision`.
3. Every validator independently verifies the proposal, frozen electorate, signed ballots, census evidence (when configured), and deterministic tally before PREPARE.
4. After BFT finality, each validator stores the commit certificate and applies the decision to its Constitutional Decision Ledger.
5. The reward bridge scans only BFT-finalized decisions and creates deterministic reward outbox entries.
6. A validator selected as BFT leader submits each reward through the existing `treasury.ledger_event` application path.
7. Every validator checks the finalized Governance evidence and the ONE ID-to-wallet binding before PREPARE. After BFT commit, the Treasury Ledger pays from `REWARD_RESERVE_AVAILABLE`.
8. The persistent outbox retries pending work after restart; deterministic claim IDs and Ledger idempotency prevent double payment.

No local tally, unsigned event, or unfinalized ballot can directly cause a payout.

## 2. Explicit Governance proposal kinds

Two explicit kinds are supported:

- `referendum`: every signed ballot included in the BFT-finalized decision receives 1 ONE, including yes/no/abstain ballots. A ONE ID can receive at most one reward for that referendum.
- `initiative`: when the BFT-finalized decision is `accepted`, 100 ONE is awarded to the original author, i.e. the ONE ID that signed the initiative at submission.

The initiative proposal stores `registered_coauthor_one_ids` in its signed submission payload. Each listed ONE ID must already be registered, unique, sorted, and different from the original author. This record cannot be added retroactively during reward processing.

If one or more co-authors were registered at submission, automatic payout is blocked with `INITIATIVE_COAUTHOR_ALLOCATION_POLICY_REQUIRED`. No equal or discretionary split is invented. A deterministic co-author allocation rule must be adopted before these claims can be paid.

Other proposal kinds (including `general`, `constitution_amendment`, and `validator_set`) do not create vote rewards. They still use the same automatic closed-decision BFT submission path.

## 3. Proof and security model

The bridge verifies:

- the proposal and decision are present in the local BFT-finalized Decision Ledger;
- the corresponding archived BFT commit certificate verifies against the validator set for its epoch;
- the certificate command is exactly the stored `governance.decision` bundle;
- a referendum reward matches exactly one signed ballot for the beneficiary ONE ID;
- an initiative reward is for an accepted initiative and its submission-time original author;
- the submitted eligibility digest matches the exact finalized proposal bundle and ballot;
- the destination wallet, ONE ID, identity-binding digest, and authorization proof pass the configured wallet-binding verifier.

The same proof verifier must be configured on every validator. The wallet-binding provider must return a stable, network-verifiable binding for a given ONE ID. A local lookup or syntactically valid hash is not sufficient.

## 4. Deployment wiring

The bridge must be constructed before the Treasury Ledger so its verifier is available during durable journal recovery. The Decision Ledger and BFT certificate archive are injected into the bridge before the Ledger is opened.

Illustrative setup:

```python
from ocw_node.commit_sync import CommitCertificateStore
from ocw_node.decision_ledger import ConstitutionalDecisionLedger
from ocw_node.governance_reward_bridge import GovernanceRewardBridge
from ocw_node.treasury_ledger import TreasuryLedger
from ocw_node.p2p import P2PNode

decision_ledger = ConstitutionalDecisionLedger(
    "node.decision-ledger.sqlite3", governance_store
)
certificate_store = CommitCertificateStore(
    "node.certificates.sqlite3", bft_engine, registry
)

bridge = GovernanceRewardBridge(
    "node.governance-reward-outbox.sqlite3",
    wallet_binding_provider=trusted_wallet_binding_provider,
    wallet_binding_verifier=verify_wallet_binding_proof,
    decision_ledger=decision_ledger,
    certificate_store=certificate_store,
    validator_set_resolver=verified_validator_set_for_epoch,
)

treasury = TreasuryLedger(
    storage_path="node.treasury.jsonl",
    reward_eligibility_validator=bridge.verify_payload,
)

node = P2PNode(
    private_key, trusted_peers, registry, "node.p2p.sqlite3",
    consensus_engine=bft_engine,
    consensus_peers=consensus_peers,
    governance_store=governance_store,
    decision_ledger=decision_ledger,
    certificate_store=certificate_store,
    treasury_ledger=treasury,
    governance_reward_bridge=bridge,
)
await node.start()
```

The example callbacks `trusted_wallet_binding_provider`, `verify_wallet_binding_proof`, and `verified_validator_set_for_epoch` are deployment-provided integrations; they are not implemented by this reference module. The supplied certificate archive and Decision Ledger must be the same stores used by the P2P node.

For recovery of a journal containing past reward claims, the corresponding finalized Governance decision records and BFT certificates must already be available to the verifier. Missing proof data causes fail-closed recovery, not an unverified payout.

## 5. Runtime behavior

The worker starts with `P2PNode.start()` and stops with `P2PNode.close()`. It runs on each validator, but only the designated BFT leader submits the next reward command. A pending closed decision is automatically submitted to the current leader. The worker polls durable Governance decisions and the reward outbox; it does not depend on a user's browser session.

The existing BFT engine remains the only consensus protocol. The bridge does not create a second validator vote, payment authority, or consensus mechanism.

## 6. Remaining limitations

- The live ONE ID wallet registry, wallet binding proof format, provider and verifier are deployment integration points.
- The project still needs production HSM/KMS key custody and rotation.
- BFT view-change/timeouts and P2P retransmission remain broader consensus liveness limitations.
- The co-author allocation rule is not adopted; co-authored initiative payouts remain blocked.
- The separate creator reward is fixed at 100,000,000,000 ONE for the original creator of ONE COMMON WORLD only. Its approved trigger is successful Mainnet launch, evidenced by a BFT-finalized `network.mainnet.activated` record bound to the network genesis and validator epoch. Payment is one-time and may occur only after that finality, to the creator's genesis-bound ONE ID, from explicitly funded existing Reward Reserve funds. This bridge does not yet implement or issue the creator claim; see [ONE Creator Reward Decision](ONE-CREATOR-REWARD-DECISION.md).
- This is an advanced reference integration, not a production-certified public network deployment.
