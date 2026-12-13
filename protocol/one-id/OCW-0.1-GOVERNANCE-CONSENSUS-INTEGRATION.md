# ONE Governance Consensus Integration

**Implementation status:** BFT application commands, logical deadline checks and certified ballot-set closure are wired into the node reference implementation. The feature is opt-in: each validator must construct the same integration with the same verified epoch-offset table and approved policy provider/verifier, then pass it to GovernanceLifecycleScheduler.

## 1. Configuration contract

Construct `GovernanceConsensusIntegration` with:
- the node's exact GovernanceStore instance;
- `epoch_offsets`, derived from the verified validator-epoch transition chain;
- a policy provider returning `discussion_duration_ticks`, `vote_duration_ticks`, and the required certified Census attachments/electorate;
- a policy verifier that validates the policy proof and its constitutional authorization.

The scheduler receives this instance as `consensus_integration`. P2PNode must receive that scheduler. A validator missing this integration rejects the new proposal, ballot and lifecycle BFT commands. Unknown epochs fail closed.

All validators must use byte-for-byte equivalent epoch-offset semantics and the same ratified policy version. Do not copy offsets from an unauthenticated peer or derive them from UTC timestamps.

## 2. Proposal submission

The application creates a signed proposal using GovernanceStore, then submits it with:

`await node.submit_governance_proposal(proposal, height)`

The BFT value contains the signed proposal and approved discussion policy. Validators verify the proposal signature, proposal type, policy proof and positive logical discussion duration before PREPARE. Only after BFT commit is the proposal imported/admitted and its creation position `(epoch,height)` anchored. The deadline is computed from the committed position, not `proposal.created_at`.

The old local proposal-creation method remains available for compatibility/draft preparation; a proposal without a BFT creation anchor is ignored by the consensus lifecycle scheduler.

## 3. Ballot preparation and submission

Prepare a ballot without inserting it into the local accepted ballot table:

`ballot = governance_store.prepare_consensus_vote(proposal_id, one_id, private_key, choice)`

Then submit it:

`await node.submit_governance_ballot(ballot, height)`

Validators verify the signed ONE ID action, frozen electorate eligibility, optional certified Census membership proof, and that the BFT position lies inside the logical voting interval. The ballot is inserted into the certified ballot table only after BFT finality. A second ballot for the same ONE ID is rejected; replay of the exact committed ballot is idempotent.

The legacy `cast_vote(...)` default remains local persistence for compatibility. Applications using consensus mode must use `prepare_consensus_vote` and submit the result through P2P; local-only ballots are not included in the certified closure root.

## 4. Logical lifecycle

The scheduler reads the next missing BFT height and maps it through the verified epoch offsets. It does not read local time when consensus integration is enabled.

- Discussion closes when the candidate BFT position reaches the BFT-anchored discussion deadline.
- Voting opens only after the `discussion_to_voting` command commits. The command carries approved policy and certified electorate evidence.
- Voting deadline is anchored to the committed voting-start position plus the ratified `vote_duration_ticks`.
- Ballots at or after the deadline are rejected by BFT value validation.
- Closing references the order-independent ballot root and count computed only from BFT-finalized ballots.
- Each validator independently recomputes that root/count before PREPARE. Missing or divergent ballot data causes fail-closed rejection.

## 5. Decision and reward handoff

After the lifecycle close command commits, GovernanceStore computes the decision from the certified ballot set. The existing GovernanceRewardBridge observes the closed bundle, submits it to the Constitutional Decision Ledger through BFT, verifies its commit certificate and then queues eligible Treasury reward events. A local tally alone remains ineligible for rewards.

## 6. Important boundaries

- Logical ticks advance with finalized BFT heights, not elapsed wall-clock seconds. A stalled chain means stalled governance deadlines. This protocol does not claim real-time liveness.
- The epoch-offset map must be authenticated by the epoch-transition chain and configured identically on every validator. The implementation accepts the verified map as configuration; it does not yet auto-derive the map from every historical EpochStore format.
- Ratified durations must be expressed in logical ticks. Existing `vote_duration_seconds` configuration is not automatically converted.
- The P2P application methods provide proposal/ballot submission; user-facing application/API routes still need to call them. Legacy local methods remain for compatibility and must not be used by a production consensus-mode client.
- The automatic Reward Bridge worker remains responsible for decision submission and reward processing after closure. Its retry and deployment configuration requirements still apply.
- Multi-validator network testing, crash/rejoin ballot anti-entropy, epoch rotation integration and a full multi-validator governance-to-reward E2E test remain required before production rollout.


## Multi-validator recovery and anti-entropy

`GovernanceConsensusRecovery` provides a deterministic commitment over Governance proposal state, BFT creation/lifecycle anchors, and BFT-finalized ballots. A peer can expose this commitment through `governance.consensus.state.get`; the response includes the active validator epoch and certified BFT tip.

A node synchronizes using `P2PNode.synchronize_governance_from_peer(peer_id, host, port)`. It requests the next missing contiguous BFT certificate range using the existing consensus sync protocol. The certificate archive verifies quorum proofs against the configured validator set; only then does `CommitCertificateStore.import_and_apply` replay governance proposal submissions, ballot submissions, lifecycle transitions, decisions, and other supported application commands. Exact replays remain idempotent.

After replay reaches the peer's certified tip, the receiver compares deterministic Governance state roots. A mismatch is recorded in `governance_recovery_quarantine` and the synchronization attempt fails closed. A peer's authenticated identity or claimed state root is never sufficient to overwrite local records. The existing pinned-peer trust configuration authenticates transport only.

The current implementation synchronizes the active validator epoch. Historical epoch recovery still requires the separately verified epoch-transition history and historical validator-set resolver. It does not yet provide automatic background peer selection/retry, crash/rejoin multi-validator integration tests, or an operator-independent infrastructure attestation. Legacy `governance.sync` proposal-bundle exchange remains available for bootstrap/compatibility and must not be treated as BFT-finality evidence.


## Network partition and crash-recovery test coverage

The reference test suite now includes:
- a 2/2 partition in a four-validator committee with f=1, where neither side reaches the commit quorum;
- a 3/1 partition, where the quorum side finalizes while the isolated validator remains uncommitted;
- rejoining by pulling the missing contiguous commit certificate over authenticated P2P transport, verifying it, and replaying the state transition;
- process restart after certificate import, reopening the durable BFT log, certificate archive and application registry;
- observer recovery replaying proposal, ballot, lifecycle, decision, ruleset activation and Treasury event commands in height order, with duplicate replay remaining idempotent.

These are deterministic in-process integration tests using separate SQLite databases and real BFT signatures/certificates. They are not a physical multi-host deployment, network-chaos campaign, disk power-loss test, or proof of independent validator operators. Historical validator-epoch recovery and automatic background peer retry remain outside this stage.


## Automatic peer recovery and synchronization

When a node is configured with a BFT Governance integration, a certificate archive, and consensus_peers, P2PNode creates a GovernancePeerRecoveryScheduler. P2PNode.start() starts its background worker and P2PNode.close() stops it. The default probe/retry interval is 15 seconds and can be changed with governance_peer_recovery_interval (minimum one second).

The scheduler:
1. considers only validator IDs in the active validator set;
2. derives each peer ID from that validator's public key and requires the peer to be explicitly present in the local P2P trust pinset;
3. queries available peers for their Governance commitment, active epoch and certified tip;
4. prefers the highest reported tip, with deterministic validator-ID tie breaking;
5. downloads contiguous certificate batches and verifies every BFT quorum proof locally before replaying commands;
6. retries another eligible peer after transient connection or synchronization failures, then repeats on the next interval.

A quorum of active validators reporting the same (epoch, tip, state_root) permits a final state-root comparison after replay. If no such quorum is available, a single peer can still be used as a certificate source, but its claimed state root is not treated as authoritative and the report marks state_root_verified=false. A peer can never cause unverified commands to be applied.

The worker does not add discovered peers to the trust pinset. Addresses in consensus_peers are not sufficient by themselves: the corresponding active validator public key must already be pinned. Historical epochs still require the verified epoch resolver. The legacy governance.sync bundle endpoint is retained only for compatibility/bootstrap and is no longer the implementation of synchronize_governance_from_peer.


## Historical validator-epoch recovery

When an EpochTransitionStore is supplied to GovernanceConsensusRecovery, peer synchronization first requests the peer's anchored transition chain through the consensus.epoch.get endpoint. Each transition is appended only after verification against the locally trusted genesis validator set and the previous transition. Its BFT anchor is checked with the source epoch's validator set; the constitutional governance authorization is checked when Governance is configured. Missing, skipped, conflicting, or unauthorized transitions fail closed.

After the chain reaches the local active BFT epoch, the receiver downloads each completed historical epoch in contiguous pages through treasury.recovery.history.get. Every certificate is independently verified against the validator set resolved for that exact epoch and archived as historical evidence. Historical Governance application commands are replayed through the configured application handler; identity/registry commands use historical replay mode. Historical certificates are not installed as the active BFT engine's current-epoch state.

The current epoch is then synchronized through the existing active-epoch certificate path. The peer remains only a transport/data source; its asserted epoch list, state root, or validator keys are never accepted without the locally verifiable transition and BFT proofs.

Coverage added in this stage: sequential epoch transition import, historical certificate verification under the old set, and rejection of a tampered historical quorum proof. The reference tests do not establish physical multi-host reliability, automatic recovery of unavailable genesis trust anchors, or production liveness. Nodes must still be provisioned with the same trusted genesis validator set and compatible constitutional Governance verification configuration.


## Verified BFT epoch rotation and validator rejoin

P2PNode now exposes activate_verified_validator_epoch(), which accepts only a validator set resolvable from the local EpochTransitionStore with all required BFT commit anchors. It advances the attached BFT engine one epoch at a time. A local signing key that remains in the new set is rebound to its new validator ID; a key removed from the set is immediately demoted and cannot propose or vote. Nodes with a configured epoch_validator_key_provider may supply an epoch-specific (validator_id, Ed25519PrivateKey) pair; the returned key is checked against the verified set before activation. Nodes without a matching key remain verification-only/inactive for consensus signing.

Historical rejoin validates each transition's source-epoch BFT anchor and exact transition hash before persisting the transition, preventing an invalid anchor from leaving an unanchored transition in the local epoch chain. It then rotates the BFT engine sequentially across each missed epoch, archives old-epoch certificates against their historical validator sets, and continues synchronization in the active epoch. The provider is responsible for secure key custody and must never return a key that is not authorized by the verified epoch set.

Tests cover BFT demotion when a validator is removed, reactivation when its key is admitted in a later epoch, and rejection of skipped/replayed epoch rotations. This remains a reference implementation: key-provider/HSM integration, crash-safe atomic handoff across the BFT engine and application stores, long-running multi-host epoch rotation, and operational key distribution are not yet production-validated.


## Multi-node epoch rotation, partition, and crash-recovery tests

The deterministic network test suite now exercises a four-validator epoch transition with explicit message delivery between simulated nodes:

- A 3/1 partition lets the three-validator quorum finalize the old-epoch transition while the isolated validator remains without a commit.
- The online validators activate the next set only after the transition certificate and old-set BFT commit anchor are verified. Removed validators are unable to propose in the new epoch.
- The isolated validator imports the missing commit certificate through the normal verify/archive/apply path, reconstructs the committed anchor, and then applies the same verified transition as an inactive observer.
- A newly admitted validator can activate with a private key whose public key is present in the new validator set.
- A 2/2 partition cannot finalize a transition; likewise, a 2/2 partition in the new epoch cannot finalize an application command.
- A message signed in the previous epoch is rejected by a node configured for the new epoch.
- A process restart after the old-epoch transition commit but before activation can reopen the durable BFT state and complete the verified activation.

The tests are committed in node/tests/test_governance_epoch_rotation_network.py. GitHub Actions run 49080247459 completed successfully for commit 86d13d4017d817aff1a131a96d95164d18074012: 259 tests passed in 11.13 seconds.

These are deterministic in-process network/fault-injection tests. They do not prove physical multi-host behavior, real packet loss/latency resilience, independent validator operators, production HSM/KMS custody, or atomic crash recovery across every runtime component. The tests also do not replace a deployed network-chaos campaign or a production security audit.


## Production-readiness controls for validator epoch rotation

The node now accepts an external Ed25519 signer through the `Ed25519Signer` contract (`public_key()` and `sign(bytes)`). `CallbackEd25519Signer` adapts a remote signing service, PKCS#11 module, or cloud KMS callback. The private key can remain outside the node process; each returned signature is verified against the configured public key before it is returned to BFT. This is an integration adapter, not a bundled HSM/KMS client. Deployments must implement authentication, authorization, rate limits, audit logging, key rotation, availability, and vendor-specific signing semantics in their adapter.

For production-mode epoch activation, configure `require_validator_operator_attestations=True` and provide `validator_operator_attestation_provider(epoch, validator_set)`. It must return a tuple of (validator attestations, trusted operator public keys, signatures). Every validator must have a signed declaration with a unique operator identity, declared failure domain, hardware-backed custody backend, and unique key-handle identifier. Activation is rejected when an operator identity, failure domain, or key handle is shared, when a signature is invalid, or when a declaration is missing.

These attestations prove that trusted keys signed distinct operational declarations. They do **not** prove distinct beneficial ownership, independent cloud accounts, separate physical sites, absence of common administrators, or resistance to correlated outages. A separate independent infrastructure audit and ongoing evidence collection remain mandatory before describing validators as operationally independent.

A durable `validator_epoch_activation` journal is stored beside the node state database. The node records `PREPARED` before changing the BFT engine and dependent certificate/checkpoint references, then records `ACTIVE` only after those references have been rebound. A crash that leaves `PREPARED` is visible as an incomplete activation and must be reconciled before the node is admitted for signing. The journal is a recovery marker, not a distributed atomic transaction; operators must quarantine a node with a pending activation until the verified epoch and runtime component references have been reconciled.

New tests cover external signer signature verification, rejection of malformed signer output, signed operator-topology declarations, shared-operator rejection, hardware-custody declaration checks, and durable PREPARED/ACTIVE journal behavior. These tests are software contract tests. They do not execute a physical HSM, a real cloud KMS, or an external infrastructure audit.

### Production deployment checklist

- Provision a separate signing key per validator using an independently administered HSM/PKCS#11 device or cloud KMS key.
- Ensure the node process receives only a constrained signing interface; do not export private key material into configuration files, environment variables, logs, backups, or crash dumps.
- Pin trusted operator attestation keys out-of-band and independently validate ownership, administration, region, network, power, and cloud-account separation.
- Enable `require_validator_operator_attestations` on every production validator and use identical trust policy across the epoch.
- Back up and monitor the activation journal together with the BFT database; quarantine any node whose latest epoch marker is `PREPARED`.
- Test signer outage, timeout, invalid signature, key revocation, key rotation, KMS failover, database restore, and crash points on physical staging infrastructure.
- Do not activate a validator set until all validators have verified the same transition chain, BFT anchor, operator attestations, and key-public-key binding.


The recovery API `P2PNode.recover_pending_validator_epoch_activation()` exposes operator-controlled reconciliation of a durable `PREPARED` marker. It resolves every intermediate validator set from the locally verified epoch chain, re-runs the configured key and operator-attestation checks, rebinds the BFT engine and dependent references, and clears the pending marker only after activation completes. Until this method succeeds, the BFT admission gate rejects proposal, receive, PREPARE, COMMIT, and view-change operations. This is fail-closed recovery, not an automatic distributed transaction; startup orchestration must call the recovery API and keep the node quarantined if it fails.
