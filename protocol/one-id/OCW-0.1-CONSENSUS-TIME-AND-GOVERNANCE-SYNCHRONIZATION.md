# ONE Consensus Time & Governance Synchronization Protocol

**Status:** Protocol primitives implemented; end-to-end lifecycle cutover is not yet enabled.

## 1. Objectives

The protocol removes validator-local wall-clock decisions from governance lifecycle consensus and makes ballot/state synchronization verifiable. It uses the finalized BFT log as the ordering authority. A node's operating-system clock, timezone, NTP state, and polling jitter must never decide whether a proposal may enter voting or close.

## 2. Consensus time

### 2.1 Logical time, not UTC

A consensus time position is a finalized BFT position:

`(validator_epoch, height)`

The protocol maps it to a monotonic logical tick:

`tick = epoch_offset[epoch] + height`

The epoch-offset table is derived from the verified, BFT-anchored validator-epoch transition chain. It is not accepted from an arbitrary peer and is not inferred from timestamps. The offset mapping must be deterministic and identical for all nodes. Unknown epochs fail closed.

A lifecycle duration is an integer number of logical ticks. Its deadline is:

`deadline_tick = start_tick + duration_ticks`

A transition is due only when a finalized BFT position maps to a tick greater than or equal to that deadline. No `time.time()`, UTC timestamp, monotonic OS clock, or local not-before comparison participates in validation.

This design deliberately does not promise that N logical ticks equal N seconds. BFT height advances when the network finalizes values; it is a logical ordering clock, not a wall-clock service. If the network is idle, logical time does not advance. This avoids inventing a time cadence or relying on unsynchronized clocks.

### 2.2 Ratified policy inputs

The following values must be supplied by an approved, versioned governance ruleset before production activation:
- discussion duration in logical ticks;
- voting duration in logical ticks;
- epoch-offset derivation and transition-boundary convention;
- whether a future periodic heartbeat/slot mechanism is desired to approximate real elapsed time.

No duration or tick-to-second conversion is hard-coded by this implementation. Missing or unknown policy must block automatic lifecycle transitions.

## 3. Ballot synchronization

Every ballot remains an individually signed governance action bound to the signer's current ONE ID controller key. Validators must validate signature, current identity revision, census inclusion, proposal ID, eligibility and one-ballot-per-ONE-ID rules before accepting it.

A ballot-set commitment is deterministic and independent of delivery order:
- validate each ballot object and its `signer_one_id`;
- reject duplicate signer ONE IDs;
- sort ballots by `signer_one_id`;
- compute a canonical JSON SHA-256 digest over protocol version, proposal ID, count and the complete normalized ballot list.

A close-vote command must bind the proposal ID, the certified logical deadline, ballot count and ballot root. A validator must not close from a partial local ballot set. It must possess the exact set matching the committed root or obtain and verify the missing ballots. If it cannot reconstruct the committed set, it remains behind/quarantined for that proposal and does not apply the close transition or create a reward-eligible decision.

## 4. Governance state synchronization

A full Governance snapshot is canonicalized by sorting proposal bundles by proposal ID. Its commitment includes the proposal count and a SHA-256 root over all complete bundles, including ballots and lifecycle/decision state.

Pagination is transport only; page boundaries are not consensus. A receiver must:
1. pin the peer's advertised snapshot commitment for the entire transfer;
2. reject duplicate proposal IDs, gaps, count mismatch or a changed commitment;
3. reconstruct the complete state and recompute the root;
4. verify every signed proposal, comment and ballot with the owning Governance validators;
5. verify lifecycle/decision BFT certificates against the correct historical validator epoch;
6. atomically admit the reconstructed state only after all checks pass.

A page response or peer signature alone is not finality. The BFT certificate and the recomputed full-state commitment are authoritative.

## 5. Lifecycle integration contract

The intended lifecycle sequence is:
1. Proposal submission is committed in BFT and records its creation position.
2. Discussion deadline is computed from that committed position and the ratified logical duration.
3. At/after the deadline, a deterministic `discussion_to_voting` command is proposed. All validators independently calculate the same due condition from the same finalized BFT position and policy hash.
4. The electorate/Census snapshot is frozen and referenced by its certified root.
5. Every accepted ballot is synchronized as a validated, consensus-ordered record. Duplicate or conflicting ballots are rejected.
6. At/after the voting deadline, the close command references the exact ballot-set root and count. A validator with missing ballots cannot vote to finalize an inconsistent close.
7. Only BFT-finalized closure feeds the existing Decision Ledger and Governance-to-Reward Bridge.

The existing automatic lifecycle scheduler still uses its legacy UTC timestamp fields and local wall-clock polling in this commit. The new primitives do not silently reinterpret those fields. A subsequent schema and integration migration must anchor proposal creation/voting start to BFT positions, add consensus-ordered ballot admission, and switch the scheduler to logical ticks before the old clock guard can be removed. Until that migration is complete, this protocol is not active for live lifecycle transitions.

## 6. Implemented reference primitives

`node/src/ocw_node/consensus_time.py` currently provides:
- validated logical tick mapping from a verified epoch-offset table;
- deterministic logical deadline and due checks;
- order-independent ballot-set commitments with duplicate signer rejection;
- canonical full-Governance snapshot commitments and verification.

The accompanying tests cover epoch rollover, unknown epochs, invalid durations, ballot order independence, duplicate ballots and incomplete/changed Governance snapshots.

## 7. Safety boundaries

- Logical time advances only with finalized BFT height; it does not guarantee real-time liveness while the network is idle.
- Epoch offsets must be sourced from the cryptographically verified epoch transition chain. A manually supplied or peer-advertised offset map is not trusted.
- A state root detects missing/changed data but does not itself authenticate signatures or establish BFT finality.
- The current P2P `governance.proposal.publish` path replicates bundles but is not yet a BFT ballot-admission log. The future integration must make ballots consensus ordered or require a quorum-certified ballot checkpoint before closure.
- The current close command still references the exact local ballot-list digest. The new canonical ballot root is a prerequisite for replacing this with verifiable synchronization.
- The existing scheduler still depends on UTC timestamps until the migration in section 5 is completed.
- This is reference protocol code, not production certification. Multi-validator network tests, epoch-transition integration, restart/rejoin anti-entropy and reward-bridge end-to-end tests are required before rollout.
