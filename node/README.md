# Node

Reference node implementation area. The initial stage will define the HTTP API, peer discovery, event validation, replication, storage, and node capability reporting.

## Automated tests

GitHub Actions runs the Python test suite for changes under `node/`, `protocol/schemas/`, and `tests/vectors/`.

## ONE ID Core

The identity module is in `src/ocw_node/one_id.py`. It supports:

- `create_one_id(...)` — create a stable random ONE ID and its initial signed document.
- `verify_one_id(document)` — validate a document's self-signature and basic structure.
- `rotate_controller_key(...)` and `verify_one_id_transition(...)` — key rotation and adjacent revision verification.
- `create_recovery_approvals(...)` and `recover_one_id(...)` — threshold-based key recovery.
- `encrypt_private_key(...)` and `decrypt_private_key(...)` — password-encrypted PKCS#8 private-key serialization.

See `../protocol/one-id/OCW-0.1-ONE-ID-CORE.md`.

## Distributed ONE ID infrastructure

The first reference components are in `src/ocw_node/distributed_one_id.py`:

- `GuardianNode` validates a recovery request, checks its pinned guardian membership, and signs an approval.
- `sign_recovery_request(...)` creates proof of possession from the proposed replacement controller key.
- `SQLiteRegistry` atomically registers genesis documents, advances adjacent revisions, stores history, and durably consumes recovery request IDs to prevent replay.
- `validate_recovery_request(...)` enforces protocol version, request ID shape, signature, clock skew, and fixed one-hour validity.

Example storage is SQLite and is intentionally a single-node reference adapter. It is not a distributed consensus implementation. Production nodes require replicated state, quorum finality, fork quarantine/resolution, peer authentication, and independent security review.

See `../protocol/one-id/OCW-0.1-DISTRIBUTED-INFRASTRUCTURE.md` for the protocol and security requirements.

## ONE ID P2P Network Layer

The asynchronous transport is implemented in `src/ocw_node/p2p.py`:

- `P2PNode` serves and sends length-prefixed TCP messages.
- Ed25519-signed envelopes identify each node and authenticate every message.
- Peer keys must be explicitly pinned by the operator; discovery never silently establishes trust.
- Durable per-sender message IDs prevent transport replay after restart.
- Supported messages: ping, identity.publish, identity.get, recovery.request, recovery.approval, consensus.message, and consensus.propose.
- When a BFT engine is configured, direct `identity.publish` is disabled to prevent bypassing consensus.
- Consensus messages are broadcast to explicitly configured validator peers and remain protected by both P2P envelope signatures and BFT validator signatures.

The reference accepts separate server-side and client-side TLS contexts. Without TLS it is suitable only for local tests/development. Configure `P2PNode(..., consensus_engine=engine, consensus_peers={peer_id: (host, port)})` on validator nodes. The peer map must contain authenticated validator peers; it is not discovered automatically.

See `../protocol/one-id/OCW-0.1-P2P-NETWORK-LAYER.md`.


## ONE ID BFT state machine and P2P integration

The BFT state machine is implemented in `src/ocw_node/bft.py` on top of the vote primitives in `consensus.py`:

- Signed PROPOSE, PREPARE, COMMIT, VIEW_CHANGE, and NEW_VIEW messages.
- Deterministic round-robin leader selection within a fixed validator epoch.
- PREPARE and COMMIT certificates require `2f + 1` distinct Ed25519 validator votes.
- A prepared lock includes the value and its PREPARE quorum proof. A new leader must collect `2f + 1` VIEW_CHANGE messages and carry forward the highest prepared value.
- Vote locks, received messages, view, prepared state, and committed state are persisted in SQLite.
- COMMIT messages may arrive before the local PREPARE quorum; they are retained and evaluated once the local prepared lock is established.
- The `commit_handler(height, value, digest)` callback runs only after a COMMIT quorum has been verified.
- Constructing a `P2PNode` with this engine binds finality to `SQLiteRegistry.apply_consensus_command(...)`; identity commands are applied atomically and idempotently.

P2P integration uses `consensus.propose` to submit a value to the current leader and `consensus.message` to relay signed BFT messages. The configured `consensus_peers` map controls message fan-out. Direct `identity.publish` is rejected whenever a BFT engine is configured, so a caller cannot silently bypass consensus.

Consensus command format:
- Genesis: `{"operation":"identity.genesis","document":<ONE ID revision-1 document>}`
- Transition: `{"operation":"identity.transition","document":<next revision>}`; threshold recovery additionally carries `request_id`.

The Registry stores an applied-command ledger keyed by (epoch, height). It atomically applies the identity change and ledger entry in one SQLite transaction, returns an idempotent no-op for the exact same command, and rejects a different command at an already occupied consensus height. The applier rechecks command digest, genesis/transition signatures, adjacent revision, prior-document link, and recovery request replay rules.

This remains a reference implementation, not a production-ready public-chain consensus service. The Registry applier is deterministic and idempotent for a fixed committed command, but consensus certificate archival, rollback-resistant storage, automatic view timeouts, retransmission, anti-entropy, checkpoint/snapshot transfer, multi-process partition testing, and production key custody remain outstanding. It still needs independent protocol review, crash/rollback hardening, timeout scheduling, retransmission and anti-entropy, checkpoint/snapshot transfer, multi-process partition testing, and production key custody. Membership remains permissioned per epoch and is not Sybil-resistant open validator admission. See `../protocol/one-id/OCW-0.1-DISTRIBUTED-CONSENSUS.md`.


## Commit certificate storage and anti-entropy

`src/ocw_node/commit_sync.py` provides a durable SQLite archive of verified
PREPARE+COMMIT quorum certificates. Every certificate binds epoch, height, view,
full command, and canonical command hash; both QCs require 2f+1 distinct validator
signatures from the locally pinned epoch membership.

A BFT-enabled `P2PNode` archives the certificate before applying local finality.
It serves bounded `consensus.sync.request` ranges and exposes:

```python
applied = await node.synchronize_from_peer(peer_id, host, port)
```

The caller must use an explicitly pinned peer and the same configured validator
epoch. Imported records are verified before Registry application, exact repeats are
idempotent, gaps are rejected, and conflicting certified values are quarantined.
Historical recovery approvals are rechecked cryptographically without reapplying
their original short freshness window.

This is a prototype anti-entropy mechanism, not a complete trustless bootstrap:
trusted genesis/checkpoint selection, validator-set epoch transitions, state-root
proofs, automatic periodic sync, snapshot transfer, and production rollback
protection remain future work.


## State checkpoints and snapshot verification

`src/ocw_node/state_checkpoint.py` creates a deterministic Merkle state root over
the Registry, obtains a 2f+1 quorum certificate, and verifies snapshots before
installing them. Validator votes are locked durably per epoch/height. A validator
must verify the full commit-certificate prefix (or a previously certified checkpoint
plus every later certificate) before signing.

Example API:

```python
vote = node.create_checkpoint_vote(height=500)
certificate = node.assemble_checkpoint_certificate(votes_from_validators)
package = node.export_checkpoint_package(certificate)
node.import_checkpoint_package(package)  # target Registry must be empty
await node.synchronize_checkpoint_from_peer(peer_id, host, port, epoch, height)
```

A snapshot package contains the quorum checkpoint certificate, Registry snapshot,
and the final commit certificate at the checkpoint height. After installation,
ordinary anti-entropy resumes at the next height. P2P serves packages through
`consensus.checkpoint.get`.

This is a permissioned-epoch bootstrap mechanism, not a trustless proof of validator
membership or a zero-knowledge/partial-state proof. Snapshot streaming/chunking,
validator-set transition certificates, automatic checkpoint scheduling, and
rollback-resistant storage remain future work.


Checkpoint certificates also commit to a hash of the exact sorted validator IDs and
public keys, not only the numeric epoch. Snapshot import independently validates
ONE ID genesis documents, every adjacent transition and document hash, current
identity heads, recovery-request bindings, and the contiguous consensus ledger
before installation. Node-local audit timestamps are normalized and are not treated
as consensus state. The current unchunked P2P checkpoint package is capped at
900,000 canonical JSON bytes; larger registries require chunked/resumable transfer.


## Validator epoch transitions and governance boundary

`src/ocw_node/epoch_transition.py` stores a sequential validator-set history rooted in a locally trusted genesis set. Each transition requires a 2f+1 approval quorum from the previous set and proof-of-possession signatures from every new validator key.

Epoch changes are integrated with BFT and P2P:
- The old epoch must commit `{"operation":"validator.epoch_transition","transition_hash":"..."}` at `activation_height - 1`.
- Its PREPARE+COMMIT certificate is archived and independently verified against the old validator set.
- `consensus.epoch.get` and `consensus.epoch.publish` exchange transition certificates and BFT anchors between explicitly pinned peers.
- `await node.synchronize_epoch_from_peer(peer_id, host, port)` imports anchored transitions and their old-epoch commit proofs. Existing validators advance one epoch at a time; a new node without a BFT engine can verify the available chain first.
- `node.activate_validator_epoch(activation_height)` switches the local BFT engine only at the exact boundary, only when the old BFT log contains the matching committed anchor, and only when the new set hash matches the authorized transition.
- A newly admitted validator creates its BFT engine from `epoch_store.validator_set_for(height)` after synchronization, then calls `node.attach_consensus_engine(engine, at_height=height)` to verify its membership and attach certificate/checkpoint storage.

Example initialization:

```python
from ocw_node.epoch_transition import EpochTransitionStore

epoch_store = EpochTransitionStore("epochs.sqlite3", trusted_genesis_validator_set)
node = P2PNode(
    private_key, trusted_peer_keys, registry, "node.sqlite3",
    consensus_engine=bft_engine, consensus_peers=validator_peer_addresses,
    epoch_store=epoch_store,
)
```

Validator-set quorum authorization is not a democratic selection process. The genesis set is a local trust anchor, peer keys must be pinned, and constitutional participant governance/open validator admission remain separate work. See `../protocol/one-id/OCW-0.1-VALIDATOR-EPOCH-TRANSITIONS.md`.


## Constitutional Governance Layer

The reference implementation is in `src/ocw_node/governance.py`. It provides signed proposals, signed discussion comments, a frozen verified ONE ID electorate, one signed ballot per ONE ID, deterministic tally/decision records, and authenticated P2P proposal replication.

Human and AI identities share exactly the same ballot schema and weight. The participant type is not consulted during eligibility or tally. Validator candidates must nominate a registered ONE ID and use the Ed25519 controller key currently bound to that identity.

Example:

```python
from ocw_node.governance import GovernanceStore

governance = GovernanceStore(
    "governance.sqlite3", registry,
    quorum_numerator=1, quorum_denominator=2,
    approval_numerator=2, approval_denominator=3,
)
proposal = governance.create_proposal(
    participant_one_id, participant_private_key,
    "general", "Network proposal", "Rationale",
    {"resolution": "example"},
)
governance.add_comment(proposal["proposal_id"], participant_one_id,
                       participant_private_key, "Discussion comment")
governance.start_voting(proposal["proposal_id"], verified_electorate_one_ids)
governance.cast_vote(proposal["proposal_id"], participant_one_id,
                     participant_private_key, "yes")
decision = governance.close_voting(proposal["proposal_id"])
```

For validator changes, submit a `validator_set` proposal whose candidates identify their ONE IDs and controller public keys. Once accepted, `create_validator_transition(...)` builds a transition certificate that binds the exact ratified candidate set. Nodes configured with `governance_store` require the governance bundle when publishing or synchronizing validator epoch transitions.

P2P APIs:
- `await node.synchronize_governance_from_peer(peer_id, host, port)`
- `await node.broadcast_governance_proposal(proposal_id, peer_addresses)`
- `await node.broadcast_epoch_transition(transition_certificate, commit_certificate, governance_bundle)`

The default quorum/approval ratios are provisional engineering parameters, not ratified constitutional rules. The electorate snapshot must come from a verifiable network census; a local SQLite store and authenticated gossip are not global governance consensus. See `../protocol/one-id/OCW-0.1-GOVERNANCE-LAYER.md`.


## Constitutional Decision Ledger (BFT finality)

The decision ledger in `src/ocw_node/decision_ledger.py` turns a local governance tally into a network-finalized decision only after BFT commit. Every validator independently verifies the full signed proposal bundle, frozen electorate, ballots, and recomputed tally before PREPARE.

Configure `P2PNode(..., governance_store=governance_store, consensus_engine=engine)` on every validator. The node wires:
- governance decision validation into the BFT pre-PREPARE application-value check;
- BFT finality into the decision ledger;
- Commit Certificate archiving and restart recovery;
- P2P anti-entropy for missed decisions.

Submit a closed proposal decision through the current validator leader:

```python
result = await node.submit_governance_decision(proposal_id, height=next_height)
```

A peer can retrieve one finalized decision and its Commit Certificate:

```python
proof = await node.fetch_finalized_decision_from_peer(
    peer_id, host, port, proposal_id
)
```

Or recover a bounded sequence of missed BFT decisions:

```python
applied = await node.synchronize_decision_ledger_from_peer(
    peer_id, host, port, start_height=next_missing_height, limit=100
)
```

The receiver checks the certificate against its trusted active validator set and verifies that the committed BFT command exactly matches the requested governance bundle before applying it. Startup recovery replays archived governance commands idempotently.

See `../protocol/one-id/OCW-0.1-CONSTITUTIONAL-DECISION-LEDGER.md` for the protocol and security limitations. In particular, BFT finality does not prove that the electorate snapshot is globally complete; a quorum-certified participant census and a ratified constitutional ruleset remain future work.


## Constitutional Identity Census (CIC)

The reference implementation is in `src/ocw_node/constitutional_census.py`.
It derives the electorate from the complete identity table in a quorum-certified
state checkpoint, rather than accepting a proposer-supplied list. Only Registry
identities with status `active` and a fully verified current document/transition
history are included. Human and AI identities are treated identically.

Each validator independently calls `build_vote(checkpoint_certificate, snapshot,
ruleset_hash)`. Validators exchange the resulting signed votes; a certificate is
assembled with `assemble_certificate(votes)` and the derived entries are stored
with `store(certificate, entries, checkpoint_certificate)`. A participant proof
can then be obtained with `proof_for(census_id, one_id)` and checked using
`verify_member(entry, proof, certificate, checkpoint_certificate)`.

The census binds the checkpoint epoch, height, state root, validator-set hash,
ruleset hash, total entry count, and Merkle root. The persistent local vote lock
prevents one validator from signing conflicting census roots for the same
epoch/height/ruleset. Inclusion proofs are independently verifiable.

**Integration status:** Census is wired into GovernanceStore ballot admission, signed ballot proofs, decision verification and P2P governance bundle synchronization. The ruleset binding is enforced when the production Rules Engine is configured.
The caller-supplied electorate path is disabled by default; it is retained only for explicit migration/test compatibility. Production deployments must also configure the Constitutional Rules Engine as described below. See
`../protocol/one-id/OCW-0.1-CONSTITUTIONAL-IDENTITY-CENSUS.md`.


## Governance voting with mandatory Constitutional Identity Census and Rules Engine

Production voting is census-gated by default. Configure every GovernanceStore with
a local `ConstitutionalIdentityCensus` instance backed by that node's verified
`StateCheckpointManager`:

```python
from ocw_node.constitutional_census import ConstitutionalIdentityCensus
from ocw_node.governance import GovernanceStore

census = ConstitutionalIdentityCensus("census.sqlite3", checkpoint_manager)
governance = GovernanceStore(
    "governance.sqlite3", registry,
    quorum_numerator=1, quorum_denominator=2,
    approval_numerator=2, approval_denominator=3,
    census_manager=census,
)
```

Before voting, each node must have independently derived and stored the same
Census certificate and canonical roster using
`census.build_vote(checkpoint_certificate, snapshot, ratified_ruleset_hash)`,
`census.assemble_certificate(validator_votes)`, and
`census.store(certificate, entries, checkpoint_certificate)`.
Start voting only with the quorum-certified certificate and its checkpoint:

```python
governance.start_voting(
    proposal_id,
    census_certificate=certificate,
    checkpoint_certificate=checkpoint_certificate,
)
```

The GovernanceStore freezes the census roster, binds the proposal and final
tally to the census ID/root/epoch/height/ruleset, and embeds an inclusion proof
in every signed ballot. Bundle import, governance P2P synchronization, and
BFT Constitutional Decision Ledger verification validate the attached census
certificate and each ballot's membership proof. Human and AI ONE IDs are
counted by the same rule and have identical voting weight.

The old caller-supplied `start_voting(proposal_id, electorate_snapshot)` path
is disabled by default. It is available only when an application explicitly
sets `allow_legacy_electorate=True`; this is for compatibility tests and
migration only, and MUST NOT be enabled on production governance nodes.


## Constitutional Rules Engine (CRE) — integrated production configuration

The reference engine lives in `src/ocw_node/constitutional_rules.py`. It stores an
append-only, hash-linked sequence of deterministic rulesets. Each validator must
be initialized with the same trusted revision-1 genesis ruleset. The current
`default_ruleset()` is a provisional engineering baseline, not a claim that the
Constitution has already ratified those values.

Production wiring MUST use one shared Rules Engine instance for Census,
Governance and P2P/BFT:

```python
from ocw_node.constitutional_rules import ConstitutionalRulesEngine, default_ruleset
from ocw_node.constitutional_census import ConstitutionalIdentityCensus
from ocw_node.governance import GovernanceStore
from ocw_node.decision_ledger import ConstitutionalDecisionLedger

verification = {}
rules = ConstitutionalRulesEngine(
    "constitutional-rules.sqlite3",
    default_ruleset(),
    lambda bundle: verification["ledger"].verify_command({
        "operation": "governance.decision",
        "proposal_bundle": bundle,
    }),
)
census = ConstitutionalIdentityCensus(
    "census.sqlite3", checkpoint_manager, rules_engine=rules
)
active = rules.active()["rules"]["governance"]
governance = GovernanceStore(
    "governance.sqlite3", registry,
    quorum_numerator=active["quorum"]["numerator"],
    quorum_denominator=active["quorum"]["denominator"],
    approval_numerator=active["approval"]["numerator"],
    approval_denominator=active["approval"]["denominator"],
    census_manager=census, rules_engine=rules,
)
ledger = ConstitutionalDecisionLedger("decision-ledger.sqlite3", governance)
verification["ledger"] = ledger
```

Pass the same `rules` instance and `governance` store to the production
`P2PNode(..., governance_store=governance, rules_engine=rules)`. BFT governance
nodes reject startup without the Rules Engine unless the explicit
`allow_legacy_rules=True` migration/test escape hatch is enabled. Governance
with a Census manager also requires the Rules Engine by default.

When a validator builds a Census vote, it obtains the ruleset hash from the
Rules Engine at the certified checkpoint height. A caller-supplied hash that
differs from that historical active hash is rejected. The Census certificate
is bound to the ruleset hash, and Governance rejects a stale census for starting
a new vote. Tally verification loads the exact ruleset pinned by the census;
constitutional amendments use the amendment supermajority and configured
voting duration. Every node validates a ruleset activation command before BFT
PREPARE. Activation is applied only through finalized BFT commands, and
certificate synchronization/restart recovery replays the ruleset history.

The legacy `allow_legacy_rules=True` and `allow_legacy_electorate=True` flags
are for tests/migration only and MUST NOT be enabled on production nodes.

A ruleset change requires an accepted `constitution_amendment` proposal with
an allow-listed machine-readable `payload.rules_patch`. Build the activation
command with `rules.activation_command(accepted_bundle)`, then submit that
command to the BFT leader. The engine rejects unknown rule paths, unratified
bundles, stale parent hashes, skipped revisions and conflicting activations.

**Remaining limitations:** the genesis ruleset is still an operator-pinned
provisional trust anchor; executable rule paths are a closed OCW 0.1 allow-list;
the application still needs an agreed constitutional genesis ratification.
Census roster transfer is not privacy-preserving, storage is split across
SQLite databases, and checkpoint bootstrap must include the same ruleset
activation history. Independent multi-node adversarial testing and security
review are required before production.


### Ruleset History Bootstrap & Verification

A joining node must not accept a peer's current ruleset as a trust anchor. Its
operator first pins the same revision-1 constitutional genesis ruleset and
synchronizes the validator epoch chain, including old-set BFT commit anchors and
the required constitutional validator-set authorizations. It must also restore
the ONE ID checkpoint/registry and the governance/Census evidence needed to
verify historical amendment bundles.

Then call:

```python
imported = await node.synchronize_ruleset_history_from_peer(
    trusted_peer_id, peer_host, peer_port
)
```

The peer serves bounded pages through `ruleset.history.get`. Before importing,
the joining node queries its configured active validator peers and requires
matching `head_revision`/`head_hash` reports from at least 2f+1 distinct
validators. For this bootstrap path, each validator's pinned P2P identity key
must be the same Ed25519 key as its validator key, and
`consensus_peers` must map validator IDs to reachable addresses. A response
from a different pinned peer than the requested destination is rejected.
Each activation entry includes the original BFT commit certificate, not merely
a ruleset hash.
The receiving node checks:
- exact local genesis hash and contiguous revision numbers;
- strictly increasing activation epoch/height and previous-ruleset hash;
- historical validator set for the certificate epoch, including the old-set
  BFT anchor for every validator-set transition;
- the PREPARE and COMMIT quorum signatures over the exact activation command;
- the accepted constitutional amendment bundle under the preceding ruleset;
- deterministic reconstruction of the new ruleset and its hash.

Pages are imported in order, each page is bound to the quorum-agreed history
head, and the final local revision/hash must exactly equal that head. Repeated
synchronization is idempotent. Unknown
validator epochs, missing certificates, missing governance authorizations,
unavailable amendment/Census evidence, wrong genesis, gaps, reordered revisions,
and conflicting local history fail closed. The node must not enable governance
voting or validator duties until synchronization completes successfully.

The history endpoint is limited to 25 activations per page and one signed P2P
frame per response. This avoids oversized transfers; the client loops through
pages. The implementation still relies on the operator-pinned genesis validator
set and genesis ruleset, and it does not provide a succinct cryptographic proof
of the entire history. Every historical BFT certificate is verified directly.


**Bootstrap readiness is enforced, not advisory.** A Rules Engine instance starts
with its readiness assertion cleared. GovernanceStore refuses to start voting,
accept ballots or close a vote until the current ruleset head has been confirmed
by the active validator quorum. New Census votes and BFT governance/ruleset
proposals are gated the same way. A successful
`synchronize_ruleset_history_from_peer(...)` marks the exact quorum-agreed
revision/hash as ready. On process restart the assertion is cleared and the
node must re-confirm the head before resuming governance. A locally finalized
ruleset activation advances the readiness marker only if the previous head
was already verified.


## Unified Node Bootstrap Protocol

The fail-closed admission coordinator is implemented in
`ocw_node.bootstrap.UnifiedNodeBootstrap`. Production P2P nodes MUST be
constructed with `require_bootstrap=True`; until bootstrap completes, the node
is quarantined and cannot propose/receive BFT participation messages, create
Census/checkpoint votes, or create/comment/vote in Governance.

Configure a joining node with:
- an operator-pinned revision-1 Rules Engine and genesis ValidatorSet;
- pinned P2P identities and `consensus_peers` addresses;
- an empty Registry and a fresh BFT database;
- Rules Engine, Census and Governance instances sharing the same exact
  Registry/Rules Engine objects;
- an `EpochTransitionStore` rooted in the pinned genesis ValidatorSet.

The P2P node itself must be constructed with `require_bootstrap=True` and
TLS client/server contexts. The coordinator's `require_tls` option defaults
to true; disabling it is only suitable for isolated tests.

The Census manager may initially have no checkpoint manager; the coordinator
attaches the newly created historical-epoch-aware checkpoint manager after it
creates a fresh BFT engine for the checkpoint epoch.

```python
from ocw_node.bootstrap import UnifiedNodeBootstrap

bootstrap = UnifiedNodeBootstrap(
    node,
    peer_id=trusted_validator_peer_id,
    host=validator_host,
    port=validator_port,
    checkpoint_epoch=trusted_checkpoint_epoch,
    checkpoint_height=trusted_checkpoint_height,
    # Omit engine_factory for the default non-validator observer role.
    expected_genesis_validator_set_hash=PINNED_GENESIS_VALIDATOR_SET_HASH,
    expected_genesis_ruleset_hash=PINNED_GENESIS_RULESET_HASH,
)
report = await bootstrap.run()
assert report.status == "admitted"
assert report.node_role == "observer"
assert node.bootstrap_ready
```

Construct the P2P node with `require_bootstrap=True` from the moment it is
created and before its server is exposed. The constructor defaults to
compatibility mode (`False`) for existing tests/development nodes.

The coordinator executes, in order: genesis trust checks; validator epoch
chain; fresh BFT engine; quorum checkpoint; ONE ID Registry; Ruleset History;
Census attachments; Governance bundles; post-checkpoint BFT anti-entropy and
historical decision finality; final cross-checks. Any error leaves
`node.bootstrap_ready=False` and `node.bootstrap_stage="quarantined"`.

By default, the joining node is a non-validator observer: it verifies BFT
certificates and may forward Governance decisions to the active leader without
holding a validator signing key. An already elected validator may provide an
`engine_factory` to join with validator privileges.

Governance synchronization uses offset pagination with stable total-count
and full-state-hash checks. The joining node recomputes the imported local
Governance state hash and requires an exact match with the peer commitment.
This detects page-to-page changes and altered/incomplete imported bundles, but
is not a quorum-certified global index of unfinalized discussion proposals;
only BFT-finalized decisions are network-finalized. Historical checkpoint and Census certificates are verified against the
ValidatorSet for their own anchored epoch, not blindly against today's set.
Closed historical Governance decisions are restored only with their matching
BFT commit certificate. Validator-set transition authorizations are checked
after historical Ruleset, Census and Governance data are available.

See `protocol/one-id/OCW-0.1-UNIFIED-NODE-BOOTSTRAP.md` for the protocol,
failure behavior, assumptions and current limitations. The genesis trust
anchor, BFT < 1/3 Byzantine assumption, permissioned validator membership,
P2P-key/validator-key matching requirement, size limits and lack of
cross-database atomic transactions remain explicit limitations.


## Network Recovery & Rejoin Protocol

Previously admitted nodes are not trusted indefinitely. After long offline
periods, local data loss, validator-set changes, history conflicts, or
checkpoint rollback, use `ocw_node.network_recovery.NetworkRecoveryCoordinator`.
It quarantines the active node first, creates a separate fresh replacement,
runs the complete `UnifiedNodeBootstrap` verification sequence, and invokes
the deployment's promotion callback only after the replacement is admitted.
The former node remains quarantined.

The replacement factory MUST create a P2P node with `require_bootstrap=True`,
fresh Registry/BFT/Rules/Census/Governance stores, pinned genesis trust anchors,
trusted peer identities and production TLS. The bootstrap factory MUST return
a fully configured `UnifiedNodeBootstrap`. The promotion callback must perform
an atomic service/process handoff; the reference library cannot provide
atomicity across external processes or infrastructure.

`RecoveryJournal` persists recovery IDs, incident classes, ordered stage
events, bootstrap summary and failures in SQLite. Journal records are audit
metadata, not consensus certificates. A restart MUST default to quarantine
until runtime admission is re-verified.

See `protocol/one-id/OCW-0.1-NETWORK-RECOVERY-AND-REJOIN.md` for the
normative workflow, assumptions and limitations.


## Multi-Source Network State Verification

Before recovery material is accepted, deployments can require independent signed
state attestations from a quorum of distinct active validators:

```python
from ocw_node.multi_source_verification import MultiSourceStateVerifier

verifier = MultiSourceStateVerifier(
    validator_set=historical_validator_set,
    # Each pinned peer ID maps to exactly one validator ID.
    peer_to_validator=validator_peer_map,
    fetch_attestation=fetch_signed_attestation,
    verify_checkpoint_certificate=checkpoint_manager.verify_certificate,
    # Optional: independently verify downloaded evidence with the existing
    # epoch, Ruleset, Census, Governance and snapshot subsystems.
    verify_evidence=verify_recovery_evidence,  # mandatory; must return exactly True
)
report = await verifier.verify(
    expected_epoch=checkpoint_epoch,
    expected_height=checkpoint_height,
    checkpoint_certificate=checkpoint_certificate,
    evidence=recovery_evidence,
)
assert report["status"] == "verified"
```

The verifier binds each attestation to the pinned peer/validator identity,
checkpoint certificate hash, epoch/height and six state commitments
(Registry, Ruleset history, validator history, Census and Governance).
It requires the ValidatorSet's distinct-signer quorum and fails closed if
there is no unique matching state. A single neighbor can relay bulk data, but
cannot establish the authoritative state alone.

This reference module is mandatory in `UnifiedNodeBootstrap.run()` before
admission and therefore also gates `NetworkRecoveryCoordinator`. Its local
evidence verifier is mandatory and must compare the complete imported state to
the signed commitments. P2P validators may expose `state.attestation.get` via
`P2PNode(state_attestation_provider=...)`; the provider must derive claims from
local verified stores. See
`../protocol/one-id/OCW-0.1-MULTI-SOURCE-STATE-VERIFICATION.md`.


## Validator State Attestation Service (VSAS)

Every configured BFT validator now creates a local
`ValidatorStateAttestationService` automatically when P2P, the Rules Engine,
EpochTransitionStore, Census and Governance share their verified stores. No
application-supplied commitment dictionary or manual signing callback is
required.

The service derives the six Multi-Source commitments itself:

- checkpoint certificate hash, after verifying the stored quorum certificate;
- Registry state root, recomputed from the local Registry and compared with the
  certified checkpoint snapshot;
- Ruleset history head, after validating the hash-linked history and the
  ruleset active at the checkpoint;
- validator history head, from anchored validator transitions and the active
  validator-set hash;
- Census state hash, after re-verifying each stored certificate against its
  checkpoint and checking the canonical roster/Merkle root;
- Governance state hash, from the shared GovernanceStore export.

A persistent `(epoch, height)` signing lock prevents a validator from
publishing two different statements for the same checkpoint. Repeated requests
return the identical signed attestation. If any local evidence is missing,
inconsistent, or fails verification, no attestation is emitted.

On P2P server start, an asynchronous refresh loop checks for the newest
locally certified checkpoint in the active epoch and automatically computes
and persists its attestation. Authenticated peers retrieve an exact checkpoint
attestation through `state.attestation.get`; the response is signed by the
validator's Ed25519 key and is then checked by
`MultiSourceStateVerifier`. The scheduler stops cleanly when the P2P node
closes.

This is automatic local attestation publication, not a substitute for BFT
finality or independent evidence verification. Validator membership remains
permissioned; distinct keys do not prove distinct operators or hosting
independence. GovernanceStore currently commits its locally exported proposal
state, including discussion state, and therefore deployments must synchronize
that state consistently. The service does not yet provide hardware-backed key
custody, remote attestation of the execution environment, chunked snapshots,
or protection against a validator whose operator controls its signing key and
all local stores. Independent adversarial multi-node testing and a security
audit remain required before production.


## Validator Independence & Anti-Collusion Protocol

The reference implementation in `src/ocw_node/validator_independence.py`
adds an independence gate after the Multi-Source verifier has found a unique
matching 2f+1 state-attestation quorum.

- Validators publish Ed25519-signed, epoch-bound profiles covering opaque
  control, organization and key-custody domains, plus provider, region, ASN,
  network and software-build claims.
- The verifier requires external callbacks to validate control/operator
  credentials, infrastructure evidence and independent coordination telemetry.
  A validator signature alone is not proof of distinct ownership.
- Validators sharing one verified control domain count as one independent
  controller. The default minimum is the BFT quorum size.
- Infrastructure concentration is checked across provider, region, ASN,
  network and combined failure domains.
- Independently authenticated coordination signals can flag synchronized view
  changes, identical message timing, correlated outages and shared control
  planes. Signals are evidence for review, not proof of guilt.
- Missing profiles, failed evidence verification, insufficient independent
  controllers, excessive infrastructure concentration or suspicious
  coordination fail closed.

The P2P endpoint `validator.independence.get` exposes signed profiles and
observer signals through a configured
`independence_evidence_provider(epoch, height, validator_ids)`. The
`MultiSourceStateVerifier` now requires a `ValidatorIndependenceAssessor`,
and `UnifiedNodeBootstrap` requires an explicit independent result before
admission. Network Recovery inherits the same gate.

Production configuration must provide governance-approved credential issuers,
revocation checking, independent infrastructure evidence and genuinely
independent telemetry observers. The included callbacks are integration
boundaries, not automatic proof providers. Opaque identifiers and evidence
references should be used instead of publishing personal data or raw IP
addresses. See
`../protocol/one-id/OCW-0.1-VALIDATOR-INDEPENDENCE-AND-ANTI-COLLUSION.md`.


## ONE Treasury Ledger Persistence & Recovery

The reference Ledger supports an optional durable append-only JSONL journal:

```python
from ocw_node.treasury_ledger import TreasuryLedger

ledger = TreasuryLedger(
    ledger_id="ocw:treasury:one",
    storage_path="./data/treasury-ledger.jsonl",
)
```

Every accepted journal event is serialized with RFC 8785 canonical JSON and
appended to the journal. The writer flushes the record with `fsync` before
updating in-memory balances. On startup, the Ledger replays the complete journal
from the genesis event, revalidates double-entry postings, account balances,
reservation/payment transitions, sequence numbers and the SHA-256 hash chain.
Reservations, releases and settled-payment state are reconstructed from the
journal; no separate balance snapshot is trusted.

Startup fails closed with `PersistenceError` if the journal is truncated,
malformed, belongs to another ledger ID, violates a financial invariant, or
contains a broken hash link. A caller must quarantine the affected Ledger and
restore from a trusted backup; it must not skip or silently repair records.

The persistence adapter is a single-process reference implementation. Its
thread lock protects concurrent threads in one process, but it does not yet
provide multi-process file locking, replicated consensus storage, encrypted
backups, compaction/checkpoints, or rollback-resistant hardware anchoring.
Keep the journal on a filesystem with reliable append and fsync semantics and
restrict file permissions. Do not treat this adapter as production custody.

Tests cover restart recovery, restored reservation and settled-payment state,
tampered records, truncated tails, ledger identity mismatch, and write failures.


## ONE Treasury Ledger Snapshot & Disaster Recovery

The Ledger can create a checkpoint and recover from that checkpoint plus the
journal suffix:

```python
from ocw_node.treasury_ledger import TreasuryLedger

ledger = TreasuryLedger(
    ledger_id="ocw:treasury:one",
    storage_path="./data/treasury-ledger.jsonl",
)
# The certificate must be issued by the network's validator quorum.
ledger.create_snapshot(
    "./data/treasury-ledger.snapshot.json",
    certificate=quorum_certificate,
)

recovered = TreasuryLedger(
    ledger_id="ocw:treasury:one",
    storage_path="./data/treasury-ledger.jsonl",
    snapshot_path="./data/treasury-ledger.snapshot.json",
    snapshot_verifier=verify_snapshot_quorum_certificate,
)
```

The snapshot stores balances, reservations, payment states and the
idempotency index. It is RFC 8785 canonicalized and written using a temporary
file, file fsync, atomic rename and directory fsync. Recovery requires a
certificate-verifier callback that returns literal `True`, checks the journal
hash chain through the snapshot anchor, restores checkpoint state, and replays
only the suffix after the checkpoint. Without a snapshot, the Ledger performs
full journal replay.

Payment authorization is now a hash-chained metadata event, so an authorization
survives restart and cannot silently disappear between authorization and
settlement. It carries no monetary postings and does not change account
balances.

**Important:** a snapshot hash is not a consensus certificate. The callback
must verify real quorum signatures, the correct validator epoch, and the
certificate's binding to the exact ledger/checkpoint/hash. Certifying validators
must independently validate snapshot state against the journal prefix. The
reference library does not implement BFT certificate production, replicated
storage, anti-rollback hardware anchoring or automated peer repair. If a
certificate or journal anchor cannot be verified, recovery fails closed and
the node must remain quarantined.

See `../economy/ONE-TREASURY-SNAPSHOT-DISASTER-RECOVERY.md` for the normative
protocol and disaster-handling requirements.


## ONE Treasury Distributed Replication & BFT Consensus

Treasury operations can be submitted as application commands through the
existing OCW BFT engine. Each validator checks the proposed operation against
its local Ledger state before PREPARE. Only a quorum-finalized command is
applied to the durable local Treasury journal.

\`\`\`python
result = await p2p_node.submit_treasury_event(
    event_type="treasury.reservation.created.v1",
    payload={
        "reservation_id": "reserve-001",
        "award_id": "award-001",
        "beneficiary_one_id": "oneid-recipient",
        "destination_wallet": "wallet-recipient",
        "amount_atomic": "2500",
    },
    idempotency_key="allocation-001",
    height=next_bft_height,
)
\`\`\`

The BFT position is bound into the Ledger event ID as
\`bft:<epoch>:<height>\`. Treasury event positions must advance monotonically
within each validator epoch. The existing BFT engine provides 2f+1 commit
certificates; the Treasury does not introduce a separate consensus protocol.

Observers can use `await p2p_node.synchronize_from_peer(...)\` to import a
contiguous range of quorum-certified commands without voting. Every certificate
is verified against the trusted validator set for its epoch before the
corresponding Treasury event is applied.

### Quorum-certified Treasury snapshots

A snapshot can be certified against the exact current Treasury state:

\`\`\`python
report = ledger.create_snapshot(
    "./data/treasury.snapshot.json",
    certificate={"pending": True},
)
certificate = await p2p_node.submit_treasury_snapshot_checkpoint(
    report, height=next_bft_height
)
ledger.create_snapshot(
    "./data/treasury.snapshot.json",
    certificate=certificate,
)
\`\`\`

Recovery can use
\`snapshot_verifier=p2p_node.verify_treasury_snapshot_certificate\`.
The P2P node must be configured with
\`treasury_snapshot_anchor_verifier\`, an external rollback-resistant anchor
callback that returns literal \`True\` only when the checkpoint is the latest
trusted state for that ledger. Without this callback, the snapshot verifier
fails closed. A valid old BFT certificate alone does not prevent rollback.

See `../economy/ONE-TREASURY-DISTRIBUTED-REPLICATION-CONSENSUS.md\` for the
protocol, recovery rules, trust assumptions and production limitations.


## ONE Treasury Multi-Node Fault Injection & Recovery Harness

`tests/test_treasury_fault_injection.py` adds deterministic fault simulations
for the Treasury consensus boundary:

- a 2-of-4 network partition cannot commit without the configured 3-of-4 quorum;
- forged validator signatures are rejected before Treasury state changes;
- duplicate and reverse-ordered finalized messages do not double-apply events;
- a quorum certificate archived immediately before an application crash is
  replayed after restart, exactly once;
- a torn JSONL journal causes fail-closed recovery.

Run with `python -m pytest -q` from this directory. The scenarios are
in-process reference tests, not physical network or production chaos tests.
The separate certificate archive and Treasury journal are not one atomic
cross-database transaction. See
`../economy/ONE-TREASURY-FAULT-INJECTION-RECOVERY.md` for scope and limits.


## ONE Treasury Production Readiness & Security Layer

`src/ocw_node/treasury_security.py` provides reference primitives for:
- external Ed25519 signing callbacks, with local verification of returned signatures;
- nonce-bound replica attestations covering the full exported Treasury state;
- quorum audit against the pinned validator set, failing closed on any valid
  divergent state;
- no-overwrite, fsync-backed journal backup copies and signed manifests;
- backup verification against a trusted signer and a mandatory external
  rollback-anchor callback.

P2P exposes `treasury.replica.attestation.get` for fresh nonce-bound signed
validator reports. Unified Node Bootstrap collects reports from the active
validator set, verifies distinct signatures and a matching quorum, and compares
the local Ledger commitment with the quorum commitment before admission.
Insufficient quorum, valid divergence, unavailable local Treasury state, or a
local/quorum mismatch keeps the node quarantined. Observer nodes do not need a
validator signing key; they collect reports from configured, pinned validator
peers. Validator deployments must configure
`treasury_replica_attestation_provider(epoch, height, nonce)` using an
external signer.

These are integration primitives, not an HSM, off-site backup service, or
rollback-resistant anchor. The audit is an admission-time check, not continuous
monitoring. See
`../economy/ONE-TREASURY-PRODUCTION-READINESS-SECURITY.md`.


### Continuous Treasury integrity monitoring

When a node is configured with a Treasury Ledger and an external
`treasury_replica_attestation_provider`, P2P automatically creates a
`TreasuryIntegrityMonitor` and starts it with the node server. The default
interval is 30 seconds and can be changed with `treasury_integrity_interval`.
The monitor checks the in-memory hash chain and re-reads the complete durable journal (including any snapshotted prefix) to validate sequence, hash links and final commitment, then collects fresh
nonce-bound signed attestations from the active validator set at the latest
locally finalized BFT height. It requires a consistent validator quorum and an
exact local match for Ledger sequence, last event hash and exported-state hash.

The monitor starts in `unverified` state. Until its first successful audit,
and immediately after any failed audit, Treasury proposal, event submission,
and Treasury checkpoint operations are blocked. A subsequent successful audit
restores Treasury-operation eligibility. General P2P, reads, identity and
other non-Treasury functions remain available. No history or balances are
repaired automatically. This is periodic monitoring, not instantaneous
detection; the detection window is bounded by the configured interval plus
network/audit timeout. Production deployments must configure validator peer
addresses, pinned identities and external signing providers. Nodes without
the provider do not enable continuous monitoring and must not be treated as
production-ready Treasury participants.


## ONE Treasury Byzantine Recovery & Safe Resynchronization

`src/ocw_node/treasury_recovery.py` adds an explicit fail-closed recovery
primitive. It verifies a complete contiguous BFT commit-certificate history
against the ValidatorSet for each historical epoch, checks the exact final tip
with an external rollback-anchor verifier, and replays certified Treasury
commands into a new staging journal. The damaged source is preserved in a
no-overwrite evidence file before the validated journal is atomically published.
The published journal is then reopened through the ordinary Ledger recovery
path and checked against the staged state.

Example and required deployment assumptions are documented in
`../economy/ONE-TREASURY-BYZANTINE-RECOVERY-SAFE-RESYNCHRONIZATION.md`.

This first version intentionally replays the full BFT history from genesis;
it does not trust a local snapshot or damaged journal prefix. The caller must
keep Treasury writes disabled and run the independent
`TreasuryIntegrityMonitor.run_once()` audit after publication. The module does
not automatically clear quarantine. Historical ValidatorSets and a real
rollback-resistant anchor are external deployment inputs; mock anchor callbacks
are test-only. Cross-process writer exclusion and automatic peer history
download are not implemented.


### Treasury recovery over P2P

The P2P transport supports `treasury.recovery.history.get` for bounded,
historical-epoch certificate pages. A serving peer verifies every exported
certificate against the locally verified ValidatorSet for that epoch and
advertises its archived tip. `P2PNode.recover_treasury_from_network(...)`
requires at least two distinct pinned peers to provide the same complete
ordered certified history, validates every BFT certificate locally, requires
an external rollback anchor, rebuilds the journal through the fail-closed
recovery primitive, reopens the Ledger from disk, and runs a fresh independent
Treasury integrity audit before quarantine can clear.

This is an explicit operator-invoked operation. The continuous monitor must
already be configured, the node must be quarantined, and Treasury writes must
remain disabled. Historical ValidatorSets must already be locally trusted.
Mock anchor/audit callbacks in tests are not production security services.
See `../economy/ONE-TREASURY-BYZANTINE-RECOVERY-SAFE-RESYNCHRONIZATION.md`.


### ONE Treasury Snapshot-Based Fast Recovery

The Ledger now supports a compacted journal suffix after a certified snapshot.
A snapshot restores the full derived Treasury state and establishes the base
sequence/hash; only BFT-certified commands after its checkpoint are replayed.
A compacted suffix without its snapshot is rejected. Legacy full journals are
still supported.

`src/ocw_node/treasury_fast_recovery.py` implements staged recovery from a
snapshot plus a contiguous certified BFT suffix. It verifies the snapshot
content hashes, the embedded BFT checkpoint certificate and exact command
binding, every suffix certificate against its historical ValidatorSet, and an
external rollback anchor for the final BFT tip. The old journal and old
snapshot are preserved as no-overwrite evidence files. The staged snapshot and
suffix are atomically renamed into place, then the Ledger is reopened and
checked through the ordinary loader.

P2P exposes bounded chunk transfer through `treasury.snapshot.get` and the
explicit recovery method
`P2PNode.recover_treasury_from_snapshot_network(...)`. At least two pinned
peers must return the same snapshot commitment and the same complete BFT
suffix. After publication, the node imports the checkpoint/suffix certificates
and runs a fresh independent Treasury replica audit. Quarantine clears only
after that audit succeeds.

Configure source and recovering nodes with
`treasury_snapshot_path`. The recovering node also needs
`treasury_snapshot_anchor_verifier` for subsequent snapshot loading and a
separate `rollback_anchor_verifier` when invoking network recovery. The source
must have a healthy continuous integrity monitor before it will serve a
snapshot. Transfer is chunked at up to 512 KiB per frame and limited to 256 MiB
per snapshot.

The pre-snapshot journal prefix is not downloaded by the recovering node;
validators must independently validate that prefix and the complete snapshot
state before signing the BFT checkpoint. The final suffix tip is separately
checked against the external monotonic anchor. The reference code does not
supply a real anchor service, HSM/KMS, automatic snapshot scheduler,
multi-process journal lock or cross-file atomic transaction. A production
deployment must provide these services and keep Treasury writes stopped during
recovery. See
`../economy/ONE-TREASURY-SNAPSHOT-DISASTER-RECOVERY.md`.


A compacted journal is paired with `<journal>.snapshot-anchor`, a canonical
manifest binding the Ledger ID, snapshot sequence, event hash and snapshot
hash. The loader requires and verifies this manifest for compacted journals;
missing or mismatched snapshot material fails closed. The manifest is
published last during the multi-file handoff.


## ONE Treasury Snapshot Lifecycle & Automatic Checkpoint Scheduler

The optional `TreasurySnapshotScheduler` in
`src/ocw_node/treasury_snapshot_scheduler.py` automates snapshot freshness
checks, staged snapshot creation, exact BFT checkpoint certification,
certificate verification, distribution callback, no-overwrite history
retention and atomic publication. It starts and stops with `P2PNode` when
passed as `treasury_snapshot_scheduler`.

All policy values are explicit: `interval_seconds`, `max_age_seconds`,
`max_events_since_snapshot` and `retention_count`. No project-wide cadence
or retention number is silently assumed. The scheduler requires callbacks for
the next BFT checkpoint height, BFT certification, quorum certificate
verification and distribution. The certificate verifier must check real
quorum signatures and the trusted validator epoch; a hash-only check is not
sufficient.

Deployment wiring pattern:

```python
from ocw_node.treasury_snapshot_scheduler import TreasurySnapshotScheduler

async def certify_snapshot(report, height):
    return await node.submit_treasury_snapshot_checkpoint(report, height)

scheduler = TreasurySnapshotScheduler(
    ledger, snapshot_path,
    checkpoint_height_provider=lambda: node.certificate_store.next_missing_height(),
    certify_snapshot=certify_snapshot,
    certificate_verifier=node.verify_treasury_snapshot_certificate,
    distributor=deployment_snapshot_distributor,
    interval_seconds=deployment_interval,
    max_age_seconds=deployment_max_age,
    max_events_since_snapshot=deployment_max_sequence_drift,
    retention_count=deployment_retention,
    integrity_monitor=node.treasury_integrity_monitor,
)
node.treasury_snapshot_scheduler = scheduler
await node.start()
```

The distribution callback is a deployment integration boundary: it must
disseminate the certified bytes through authenticated pinned peers or a
content-addressed store and must not report success before its configured
delivery policy is met. Failed certification or distribution leaves the
current snapshot untouched and does not rotate history. See
`../economy/ONE-TREASURY-SNAPSHOT-LIFECYCLE-SCHEDULER.md` for the protocol
and trust assumptions.


## ONE Wallet & Atomic Fee Routing

The reference implementation is in `src/ocw_node/one_wallet.py`. Configure a
trusted ONE ID wallet-record resolver through
`WalletAuthorizationPolicy`, then provide
`policy.verify_payload` to `TreasuryLedger` as
`wallet_transfer_validator` **before** journal recovery and before accepting
BFT application commands. Every validator must use an independently trusted,
consistent registry view.

`ONEWalletEngine.prepare_transfer` creates a signed transfer event.
`submit_transfer` can use `P2PNode.submit_treasury_event`; proposal does not
change balances. After BFT finality, the existing Treasury Ledger event handler
applies the transfer atomically. Sender, recipient, Treasury and Reward Reserve
postings share one durable event. Fee values are integer atomic units:
1 atomic unit fixed + 50 bps rounded upward; Reward Reserve receives floor
half and Treasury receives the remainder.

Wallet deposits use `economy.wallet.deposit.settled.v1` and require a
`wallet_deposit_validator` callback that verifies a real finalized external
settlement/lock proof and ONE ID binding. The callback is mandatory on every
validator and during journal recovery. The included tests use a test-only
proof stub; it is not suitable for production.

## Autonomous Treasury Allocation Gateway

`src/ocw_node/treasury_allocation_gateway.py` accepts a proof-bearing OAAA
allocation decision and prepares
`treasury.autonomous.reservation.created.v1`. Configure the adopted policy
proof verifier as `allocation_authorization_validator` on each
`TreasuryLedger` **before** recovery and BFT validation. The gateway does not
invent or compute unapproved OAAA scoring weights, thresholds, caps, epochs or
liquidity reserves. BFT validators verify the proof before a reservation moves
funds from `TREASURY_AVAILABLE` to `TREASURY_RESERVED`.

See `../economy/ONE-WALLET-ATOMIC-TRANSFER-IMPLEMENTATION.md` and
`../economy/ONE-AUTONOMOUS-ALLOCATION-GATEWAY.md` for trust boundaries,
deployment configuration and remaining production requirements.


## ONE Reward Engine & Reward Reserve Distribution

`src/ocw_node/reward_engine.py` prepares proof-gated reward claims. The
Ledger accepts `economy.reward.claimed.v1` only with a configured
`reward_eligibility_validator`, exact policy amount, deterministic claim ID,
and BFT event position. Settlement atomically debits
`REWARD_RESERVE_AVAILABLE` and credits the beneficiary wallet.

Configure `RewardEligibilityPolicy` against a trusted governance/ONE ID proof
provider on every validator before Ledger recovery and before accepting BFT
commands. The verifier must confirm vote finality or initiative acceptance,
the submission-time author/co-author record, and wallet-to-ONE-ID binding.
The reference module does not include that production provider.

Vote rewards are 1 ONE per confirmed vote per ONE ID per referendum.
Accepted-initiative rewards are 100 ONE for the original registered author.
Claims with registered initiative co-authors are blocked until the network
adopts a deterministic allocation rule; no equal or discretionary split is
assumed. Reward claim fingerprints are preserved in snapshots and rebuilt
during journal recovery. See
`../economy/ONE-REWARD-ENGINE-AND-DISTRIBUTION.md`.


## Automatic Governance-to-Reward integration

`src/ocw_node/governance_reward_bridge.py` connects closed Governance
proposals to BFT-finalized decisions and the ONE Reward Engine. The background
worker starts with `P2PNode.start()` and stops with `P2PNode.close()`. It
automatically submits closed decisions through the existing BFT leader, scans
only BFT-finalized decision records, and queues 1 ONE per referendum ballot or
100 ONE for an accepted initiative's original author. Treasury claims are
submitted through the existing BFT Treasury event path and paid only from
`REWARD_RESERVE_AVAILABLE`.

Use explicit Governance kinds `referendum` and `initiative`. Initiative
co-authors are captured in the signed submission payload; claims with
submission-time co-authors remain blocked until an adopted deterministic split
rule exists.

Construct `GovernanceRewardBridge` with the same `ConstitutionalDecisionLedger`
and `CommitCertificateStore` that will be injected into `P2PNode`. Construct
the `TreasuryLedger` with `reward_eligibility_validator=bridge.verify_payload`
before opening its durable journal. All validators must configure equivalent
trusted wallet-binding provider/verifier integrations. The bridge fails closed
if decision certificates or wallet-binding evidence cannot be verified.
See `../economy/ONE-GOVERNANCE-TO-REWARD-INTEGRATION.md`.


## Original creator Mainnet reward

The Reward Engine supports the one-time `ORIGINAL_CREATOR_MAINNET` claim for
100,000,000,000 ONE. It is submitted as `economy.reward.claimed.v1` through the
existing Treasury BFT command path and paid only from
`REWARD_RESERVE_AVAILABLE`. The claim scope is global to the network's
creator entitlement, rather than keyed by beneficiary, preventing a second
ONE ID or replayed activation from creating another payout.

Every validator must configure a creator eligibility verifier that checks the
BFT-finalized Mainnet activation certificate, network genesis binding, and
genesis-registered original creator ONE ID, plus the trusted wallet-binding
verifier. Without this verifier the claim is rejected. This reference
implementation does not mean Mainnet has launched or that the deployment
verifier, creator genesis binding, or reserve funding is already configured.


## Mainnet creator reward verifier

For validators that support the original creator reward, construct the
`GovernanceRewardBridge` with the same local `CommitCertificateStore` and
`EpochTransitionStore` used by the P2P node, plus a locally pinned
`trusted_genesis` manifest. The manifest contains `network_id`,
`genesis_hash`, `original_creator_one_id`, and
`genesis_command_digest`. This configuration must be loaded before
Treasury journal recovery so historical reward events are checked with the
same verifier.

The validator accepts `network.genesis` only at genesis epoch/height zero and
accepts `network.mainnet.activated` only when it matches the pinned genesis
and no activation event has already been archived. Both records are BFT
certificates, verified against the validator set for their own epoch. The
creator claim can then be prepared and submitted through
`bridge.submit_creator_reward(height)`; the existing Treasury path enforces
the one-time claim and available Reward Reserve.

The genesis manifest is a trust configuration that must be distributed and
pinned independently by all validators. This code does not generate or attest
the actual network Genesis, deploy Mainnet, or supply production validator
keys.

## Autonomous AI-agent verification client

The reference client is implemented in `ocw_node.ai_agent_client` and exposed as `ocw-agent-verify`. Its in-memory `AgentVerificationClient` creates an ephemeral session key, signs the session binding, validates the verifier's challenge signature, executes the bounded transformation/state/mock-tool/error-recovery tasks, signs the response, submits it through a supplied transport adapter, and verifies the returned credential. The `run(transport)` API requires a transport implementing `request_challenge(binding)` and `submit_response(challenge, response)`; a production network transport/server API is not yet implemented.

For offline interoperability, the CLI supports `prepare` (create an encrypted ephemeral session key and binding file) and `respond` (process a received challenge file and write a signed response). The CLI prompts to unlock encrypted keys; unattended deployments should provide keys to the in-memory client through an agent-controlled secure key manager rather than storing passphrases in scripts or environment variables.

This client demonstrates autonomous protocol execution, not proof that no human assisted the agent. Its mock tool is deliberately local and deterministic; it does not execute arbitrary shell commands or access the network.
 
## Dynamic AI-agent ONE ID verification

The protocol is documented in [Dynamic AI Agent Verification](../protocol/one-id/OCW-0.1-AI-AGENT-DYNAMIC-VERIFICATION.md). A first local Python reference layer is implemented in `ocw_node.ai_agent_verification`: controller-bound ephemeral session keys, verifier-signed fresh challenges, deterministic machine-readable tasks, signed responses, SQLite single-use challenge tracking, and time-limited signed credentials. It is not yet integrated into P2P admission or distributed verifier consensus, and it does not claim that a human can never operate an agent client.

## Local human ONE ID provisioning

Install the package in a trusted local environment, then create a vault outside
the repository:

```bash
python -m pip install -e ".[test]"
ocw-one-id create --directory "$HOME/ocw-founder-vault" --display-name "Founder"
```

The command creates a signed human ONE ID document, an encrypted controller
private key, three separately encrypted guardian private keys (2-of-3 recovery
by default), and a local vault manifest. Each key gets its own passphrase
prompt; passphrases are never echoed or written to disk. Files are created
without overwrite and private files/directories are restricted to owner access
where supported.

**Do not run this command inside the Git checkout or upload the vault to GitHub.**
Keep an offline backup of the controller key and distribute guardian key files
and their passphrases to independent trusted custodians. If all guardians and
passphrases remain under one person's control on one device, the configured
threshold does not provide independent recovery security.

This provisions a cryptographic identity locally. It does not yet register the
identity in a distributed network, bind it to a finalized network Genesis,
establish real-world uniqueness, or create a production login session. Those
steps require the production validator set and Genesis ceremony.

## Preparing a real Genesis proposal

After creating and independently backing up the creator's human ONE ID, prepare
an initial-validator public-key file (no private keys) and run:

```bash
ocw-genesis prepare \
  --identity "$HOME/ocw-founder-vault/one-id.json" \
  --validators ./initial-validators.json \
  --network-id one-common-world-mainnet \
  --ruleset-hash <reviewed-64-character-sha256> \
  --fault-tolerance 1 \
  --output "$HOME/ocw-genesis-proposal"
```

The validator file has this shape:

```json
{
  "validators": [
    {"validator_id": "validator-a", "public_key": "<base64url-ed25519-public-key>"},
    {"validator_id": "validator-b", "public_key": "<base64url-ed25519-public-key>"},
    {"validator_id": "validator-c", "public_key": "<base64url-ed25519-public-key>"},
    {"validator_id": "validator-d", "public_key": "<base64url-ed25519-public-key>"}
  ]
}
```

For fault tolerance `f=1`, at least four distinct validator public keys are
required. The tool verifies the creator document, key encodings, unique
validator IDs/keys, and computes the canonical validator-set and Genesis hashes.
It creates an unsigned proposal only. It does not generate validator keys,
collect signatures, finalize BFT height zero, or deploy Mainnet.

## Four-host Genesis Operator qualification

Before any real Genesis Ceremony, follow the [four-independent-computer qualification runbook](../protocol/one-id/OCW-0.1-GENESIS-OPERATOR-FOUR-HOST-QUALIFICATION.md). It uses disposable test keys and a test-only proposal, includes positive and negative checks, and explicitly does not create or finalize Mainnet Genesis.

## Independent Genesis validator operator workflow

Each of the four initial operators must create a key vault on their own
machine, outside any Git checkout:

```bash
ocw-genesis-operator keygen --validator-id validator-a --directory "$HOME/ocw-validator-a"
```

The operator shares only `validator-public.json` with the Genesis coordinator.
The encrypted private key and its passphrase stay with that operator. Repeat
with unique IDs for validators b, c and d. The coordinator builds the public
`initial-validators.json` inventory and prepares one Genesis proposal.

Each operator independently checks the proposal and signs it locally:

```bash
ocw-genesis-operator sign \
  --proposal ./genesis-proposal.json \
  --validator-id validator-a \
  --key "$HOME/ocw-validator-a/validator.pk8.pem.enc" \
  --output ./validator-a-approval.json
```

Only the approval JSON is returned to the coordinator. Once all four distinct
approvals have been collected, assemble and verify:

```bash
ocw-genesis-operator assemble \
  --proposal ./genesis-proposal.json \
  --approval ./validator-a-approval.json \
  --approval ./validator-b-approval.json \
  --approval ./validator-c-approval.json \
  --approval ./validator-d-approval.json \
  --output ./genesis-certificate.json

ocw-genesis-operator verify --certificate ./genesis-certificate.json \
  --expected-digest <digest-pinned-independently-by-all-four-operators>
```

The ceremony tool rejects a missing, duplicate, extra, malformed, or
wrong-proposal approval. The certificate is still only an offline unanimous
Genesis Ceremony artifact; BFT finalization and deployment are separate steps.


## ONE Agent Verification Network Layer

A TLS-only verifier service and distributed quorum credential layer are implemented in
`ocw_node.agent_verification_network`.

### Network behavior

- `POST /v1/challenges`: accepts a signed AI-agent ONE ID and controller-authorized ephemeral session binding; returns a verifier-signed, expiring challenge.
- `POST /v1/responses`: independently verifies the agent response locally, requests attestations from configured HTTPS peers, and issues a credential only after the configured quorum is met.
- `POST /v1/attestations`: peer endpoint. Each verifier checks the leader-signed challenge, ONE ID and session response using its own replay database, then signs an independent attestation.
- `POST /v1/revocations`: accepts a revocation signed by the ONE ID controller and propagates it to configured peers.
- `GET /v1/credentials/{one_id}`: returns current credential status without exposing the credential itself.

The four-initial-verifier configuration uses quorum 3-of-4. The service enforces a minimum quorum of `floor(2N/3)+1`; verifier public keys must be pinned independently and every verifier must use its own private key, database, operator and host. Each verifier stores consumed challenge IDs durably. A credential is signed by the coordinator and contains the distinct peer attestations, verifier-set identity, quorum and revision.

Credential renewal is a fresh challenge/response round. The revision increments. Revocation is signed by the ONE ID controller and targets one credential ID (the challenge ID), not the ONE ID itself; a revoked agent can later complete a fresh verification and receive a new credential. Revocation nonces are single-use. The ONE ID remains intact.

### Start a verifier node

Install the package in a trusted environment:

```bash
python -m pip install -e ".[test]"
```

Generate one encrypted Ed25519 verifier key vault per independent operator, outside the Git checkout:

```bash
ocw-genesis-operator keygen --validator-id validator-a --directory "$HOME/ocw-validator-a"
```

Use the resulting public key in the pinned verifier inventory. Repeat independently for validators b, c and d. Configure each node with a JSON file containing no private key material:

```json
{
  "verifier_id": "validator-a",
  "coordinator_id": "validator-a",
  "encrypted_private_key": "/secure/validator-a/validator.pk8.pem.enc",
  "database": "/var/lib/ocw/agent-verifier.sqlite",
  "trusted_verifiers": {
    "validator-a": "BASE64URL_PUBLIC_KEY_A",
    "validator-b": "BASE64URL_PUBLIC_KEY_B",
    "validator-c": "BASE64URL_PUBLIC_KEY_C",
    "validator-d": "BASE64URL_PUBLIC_KEY_D"
  },
  "quorum": 3,
  "host": "0.0.0.0",
  "port": 9443,
  "tls_certificate": "/etc/ocw/tls/fullchain.pem",
  "tls_private_key": "/etc/ocw/tls/private-key.pem",
  "ca_file": "/etc/ocw/tls/ocw-verifier-ca.pem",
  "peers": [
    {"verifier_id": "validator-b", "url": "https://validator-b.example:9443"},
    {"verifier_id": "validator-c", "url": "https://validator-c.example:9443"},
    {"verifier_id": "validator-d", "url": "https://validator-d.example:9443"}
  ]
}
```

Each operator must substitute its own key path, database path, TLS certificate/key, address and the other three peer URLs. All nodes must pin exactly the same four-member verifier inventory, quorum and coordinator ID. Only the designated coordinator may issue challenges or finalize credentials; the other nodes act as independent attestors and replicate verified credentials. Changing the coordinator requires a coordinated trust-configuration change on every node. TLS certificates must be valid for the configured peer hostnames; for a private verifier CA, distribute the CA certificate independently. The server refuses plaintext HTTP and the client validates TLS certificates and hostnames.

Start the node:

```bash
ocw-agent-verifier-node --config /etc/ocw/validator-a.json
```

The service prompts locally to unlock its encrypted verifier key. Do not put passphrases or private keys in the JSON configuration, Git, environment variables, or chat. Run each verifier under a separate OS account with a restricted database/key-vault directory and independent administration.

### Connect a compatible AI agent

An agent runtime that has unlocked its own controller key can connect without operator interaction during the challenge exchange:

```python
from ocw_node.agent_verification_network import connect_agent_to_network

credential = connect_agent_to_network(
    identity_document,
    controller_private_key,
    pinned_verifier_public_keys,
    quorum=3,
    coordinator_id="validator-a",
    base_url="https://validator-a.example:9443",
    ca_file="/etc/ocw/tls/ocw-verifier-ca.pem",
)
```

The helper performs challenge retrieval, task execution, response signing, HTTPS submission and local quorum-credential verification. The agent's runtime is responsible for secure key custody and selecting a coordinator from its independently pinned verifier set.

To revoke only the current credential, the agent signs a request with its own controller key using `make_revocation_request(identity_document, controller_private_key, credential_id)` and submits it to `POST /v1/revocations`. A later verification round renews the credential with a higher revision.

### Current security boundary

This is a deployable reference implementation, not a claim that a production network is already running. No verifier hosts, DNS names, TLS certificates, independent operator keys, public endpoints or production trust inventory have been provisioned by this repository change. The peer quorum is cryptographic multi-verifier attestation, not yet a BFT-finalized registry event; network-wide status can be temporarily inconsistent while a peer is offline, and the revocation response reports peers still pending propagation. A production rollout still requires independent host qualification, audited key custody, firewall/rate-limit/monitoring policy, certificate rotation, durable revocation anti-entropy and integration of credential admission into the P2P node. Offline signature verification proves a credential was issued by a quorum; consumers should also query a trusted verifier's status endpoint to detect later revocation.


## Independent operator deployment and monitoring

`src/ocw_node/operator_control.py` provides `ocw-operator-check` for per-host configuration validation, owner-only private-key permission checks, Genesis-pinned peer roster validation, and bounded TCP reachability monitoring. Four-validator profiles require three distinct peer pins. `--watch` emits JSON reports suitable for journald. TCP reachability is explicitly not cryptographic peer authentication or BFT health.

The Public Join Gateway exposes `GET /healthz` for a minimal TLS-protected listener and SQLite availability check. See `../protocol/OCW-0.1-PUBLIC-NETWORK-DEPLOYMENT-OPERATOR-CONTROL.md` and `../ops/systemd/ocw-operator-monitor.service` for the operator runbook and hardened monitor unit. The current local multi-process runtime remains loopback-only qualification tooling; these artifacts do not turn it into a public validator launcher.


## Browser API and ONE ID operations backed by the running P2P node

Set `OCW_WEB_API_PORT=8765` before starting a configured `P2PNode` to start
the browser HTTP API in the same asyncio process. By default it binds to
`127.0.0.1`; keep it behind a TLS reverse proxy for public browser access.
Set `OCW_WEB_API_ALLOWED_ORIGINS` to a comma-separated exact origin allowlist,
for example `https://anyazovski-sketch.github.io`. Optional settings:
`OCW_WEB_API_HOST` and `OCW_WEB_API_REFRESH_SECONDS` (minimum one second).

`GET /health` reports process health only. `GET /v1/network/status` is
refreshed from `P2PNode.require_fresh_bft_state()`: the local finalized commit
certificate and validator epoch history are checked against authenticated
validator peers, and the node reports `quorum_verified` only when matching
validator tips reach the active quorum. Loss of quorum or any verification
error fails closed to `unavailable`. This is a verified freshness view of
the configured validator set, not proof that the project has a deployed
public production network or a complete network-wide consensus state machine.


### ONE ID threshold recovery API

The P2P node exposes `POST /v1/identity/recovery` only when
`submit_one_id_transition` is available. The request contains a new signed
ONE ID document and its `request_id`. The API accepts only a
`threshold_recovery` transition whose nonce equals that request ID. Before
BFT proposal, the node checks fresh validator quorum, the current registry
revision, the previous-document hash, and the 2-of-3 (or configured threshold)
guardian signatures. The registry consumes the request ID atomically with
the finalized transition, preventing reuse. The endpoint returns success only
after the new document and matching BFT commit certificate are observed.

The browser recovery flow decrypts guardian custody files locally, creates
guardian approvals and a replacement controller key locally, then sends only
the new public signed document and approvals to the node. Guardian passphrases
and private keys are never uploaded. Recovery still depends on a running,
fresh-quorum P2P node; it is not available from the standalone health API.

### ONE ID browser login API

When the browser API is started as part of a P2PNode, it also exposes challenge-response authentication against that node's current ONE ID registry:

- POST /v1/identity/login/challenge with {"one_id":"one:..."} returns a one-time, 120-second challenge only for a valid identity currently present in the local registry.
- The controller key must sign OCW-ONE-ID-LOGIN-V1 followed by the RFC 8785 canonical JSON bytes of the returned challenge object.
- POST /v1/identity/login/verify with the challenge_id and base64url signature verifies controller-key possession and returns a 15-minute Bearer token.
- GET /v1/identity/me validates that token and returns the authenticated ONE ID.

Challenge identifiers are one-use; malformed proofs are rejected. After controller-key proof, the node creates a 15-minute session by proposing `identity.session.create` to the active BFT leader. The replicated command contains only the SHA-256 hash of the bearer token, ONE ID, issuance/expiry timestamps and a unique command ID; the plaintext bearer token is returned only to the browser after the matching commit certificate is finalized. Each validator applies the command to its own SQLite materialized view. These local databases are not shared and are not authoritative independently of the BFT commit log. `identity.session.revoke` propagates logout through the same BFT commit stream. Signed-request nonce consumption uses `identity.session.nonce.consume`, so replay markers are ordered and materialized on all validators. Duplicate nonce commands have a deterministic `rejected_replay` outcome on every replica. Session creation, revocation and nonce consumption fail closed if the node cannot establish a fresh authenticated validator quorum or observe finality. Any node can validate a token only after it has synchronized the corresponding certified command and has a fresh BFT view. The API does not fall back to process-local or standalone SQLite session authority. POST /v1/identity/register accepts only a public signed revision-1 identity document, submits identity.genesis to the active BFT leader, and returns success only after the exact document is present in the registry with its matching archived commit certificate. Browser-side controller keys are encrypted locally with PBKDF2-SHA-256 and AES-256-GCM; they are decrypted only in the browser and imported as non-extractable Ed25519 CryptoKeys. The browser never uploads a private key or passphrase.

BFT application operations are `identity.session.create`, `identity.session.revoke`, and `identity.session.nonce.consume`. All are checked before voting, applied only after a verified commit, and replayed through the verified certificate anti-entropy path. The validator set's configured quorum determines finality; the intended network configuration remains four validators with a 3/4 quorum. This implementation is a BFT-backed session state machine, not evidence that four independent production validators are currently deployed.

Authenticated browser requests can use POST /v1/identity/request/verify. The request must carry a valid Bearer token and the X-OCW-Request-Method, X-OCW-Request-Path, X-OCW-Request-Timestamp, X-OCW-Request-Nonce and X-OCW-Request-Signature headers. The signature covers ONE ID, method, exact path, SHA-256 of RFC 8785 canonical JSON body, timestamp and nonce under domain OCW-ONE-ID-REQUEST-V1. The node checks the current registry document, fresh BFT state, a 60-second timestamp window and one-use nonce replay protection. Nonce consumption is committed through `identity.session.nonce.consume` and replayed from verified BFT commit certificates; each node's local SQLite state is only a materialized view. This endpoint verifies the signed-request contract; future write endpoints must invoke IdentityLoginService.verify_signed_request before performing their state changes.

The browser vault uses a browser-specific encrypted PKCS#8 envelope and is not yet interoperable with the CLI encrypted PEM vault. Browser storage is not an HSM and has not undergone an independent security audit. Production still requires deployment and qualification of four independent validator operators, verified cross-node session/revocation tests under partitions and failover, TLS edge abuse controls, XSS/extension/device threat mitigation and independent security review.
