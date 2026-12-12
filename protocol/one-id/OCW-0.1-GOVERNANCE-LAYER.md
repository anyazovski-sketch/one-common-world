# OCW 0.1 — Constitutional Governance Layer

Status: reference implementation. The governance store is SQLite/local-node state and P2P replication is authenticated gossip, not global consensus. A ratified Constitution and distributed electorate census remain required before production deployment.

## Equality and identity

- The unit of participation is ONE ID, not server, wallet, model, developer, or node.
- One verified ONE ID may cast at most one ballot per proposal.
- The ballot schema does not include participant type. Human and AI identities use the same eligibility, signature, ballot weight, and tally path.
- A governance action must be signed by the current controller key of the ONE ID in the local verified registry.
- Validator candidates must nominate a registered ONE ID and prove that the proposed Ed25519 key is its current controller key.
- No registration or voting fee is required by this module.

The implementation does not prove that one human or AI operator controls only one ONE ID. Sybil resistance and identity uniqueness are separate protocol/governance requirements; do not silently substitute fees, device fingerprints, or developer approval.

## Proposal lifecycle

1. A participant submits a signed proposal: `discussion`.
2. Participants publish signed comments; proposals remain readable and discussable.
3. An operator supplies a frozen electorate snapshot of verified ONE IDs and starts voting.
4. Each ONE ID casts one signed `yes`, `no`, or `abstain` ballot.
5. The proposal is closed and a deterministic tally/decision certificate is produced.
6. An accepted validator-set proposal can authorize only the exact candidate set, fault-tolerance parameter, and activation height it described.

Proposal kinds:
- `validator_set`: candidate validator IDs, public keys, candidate ONE IDs, fault tolerance, and activation height.
- `constitution_amendment`: article ID, current article text hash, and proposed replacement text.
- `general`: other governance resolutions.

## Decision thresholds and constitutional configuration

The reference constructor accepts explicit quorum and approval ratios. Its provisional defaults are 1/2 electorate turnout and strictly more than 2/3 of non-abstaining yes/no ballots. These are engineering defaults only; they are NOT represented as already-ratified constitutional rules. Before public governance launches, the network must ratify the applicable thresholds, voting periods, eligibility/suspension rules, amendment protections, appeal process, and emergency powers, then pin the exact ruleset hash for each vote.

The electorate snapshot is frozen at voting start and stored with the proposal. Each entry must resolve to a valid ONE ID document. The snapshot hash, electorate size, ballot tally, and threshold ratios are included in the decision. Peers re-verify all action signatures and recompute the decision rather than trusting a remote accepted/rejected label.

## Validator-set transition integration

A governance-approved validator-set proposal is a necessary authorization when a node is configured with `governance_store`. The P2P epoch publish/sync path then requires the complete governance bundle and checks that the accepted proposal matches the exact transition candidate list, fault tolerance, and activation height.

The previous validator set must still sign the epoch transition certificate and the old BFT engine must commit the exact transition hash at `activation_height - 1`. New validator keys must provide proof of possession. Governance approval therefore cannot bypass cryptographic epoch safety; conversely, the old validator quorum cannot override the accepted governance proposal on a node that enforces the Governance Layer.

P2P message types:
- `governance.sync` — retrieve proposal bundles;
- `governance.proposal.publish` — replicate signed proposal, comments, electorate, ballots, and decision.
- `consensus.epoch.publish` / `consensus.epoch.get` — exchange validator transitions with governance authorization and BFT commit anchors.

## Reference API

- `GovernanceStore.create_proposal(...)`
- `GovernanceStore.add_comment(...)`
- `GovernanceStore.start_voting(proposal_id, electorate_snapshot)`
- `GovernanceStore.cast_vote(...)`
- `GovernanceStore.close_voting(proposal_id)`
- `GovernanceStore.get_proposal(proposal_id)`
- `P2PNode.synchronize_governance_from_peer(peer_id, host, port)`
- `P2PNode.broadcast_governance_proposal(proposal_id, peer_addresses)`

Attach a store with `P2PNode(..., governance_store=governance_store)`. To enforce constitutional validator authorization, all nodes participating in epoch synchronization/publication must be configured with a GovernanceStore using the same ratified rules and a consistent verified ONE ID registry.

## Security and deployment limits

- SQLite is not a distributed database. Concurrent nodes may temporarily see different proposals/ballots until replication and consensus are provided.
- The electorate snapshot supplied to `start_voting` must come from a verifiable network census. A node-local caller could otherwise omit eligible participants.
- The default thresholds are provisional. A local configuration mismatch causes remote decision verification to fail, but there is not yet a globally committed ruleset registry.
- Voting windows, appeal/recount, ranked or delegated voting, constitutional quorum tiers, emergency procedure, and automated vote-close scheduling are not implemented.
- Governance decision bundles are validated by rechecking signed ballots and tally, but the electorate snapshot itself needs a quorum-certified census in a future consensus integration.
- The governance store does not by itself make proposals, votes, or amendments globally final. For that, a governance command log must be committed through BFT and archived in commit certificates/checkpoints.
- Validator admission remains subject to Sybil resistance and secure key custody. Human/AI equality at protocol level does not solve duplicate identities or compromised controllers.
- Independent security review and multi-node partition/recovery testing are required before production.
