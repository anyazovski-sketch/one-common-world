# OCW 0.1 — Constitutional Rules Engine

Status: reference implementation; proposed protocol specification, not production-ready.

## Purpose

The Constitutional Rules Engine (CRE) turns the machine-readable parts of ratified
constitutional amendments into a deterministic, versioned ruleset. Every node
must derive the same ruleset hash and activation sequence. Unknown rule paths,
unverified decisions, stale parent hashes, and skipped revisions fail closed.

## Trust anchor and canonicalization

Each node is initialized with an explicitly trusted revision-1 genesis ruleset.
The ruleset is normalized and hashed as:

`SHA-256("OCW-CONSTITUTIONAL-RULESET-V1\\n" || RFC8785_JCS(ruleset))`.

The genesis ruleset is provisional until adopted through the project's constitutional
process. A locally supplied genesis ruleset is a trust anchor, not proof of a
network-wide ratification.

## Amendment activation

A constitutional amendment may carry a `rules_patch` object in its signed proposal
payload. A ruleset activation command is derived only from a closed, accepted
amendment bundle that passes the configured independent Governance verifier.
The command binds the complete proposal bundle, previous active ruleset hash,
complete resulting ruleset, and resulting hash.

Activation is an application command and MUST be committed by BFT. Nodes apply
only the next contiguous revision whose parent hash equals their current active
hash. Exact replay is idempotent; conflicting or stale activations are rejected.
An accepted amendment without a machine-readable `rules_patch` remains a
constitutional text decision and does not silently alter executable parameters.

## Rule surface in OCW 0.1

The initial closed rule surface includes:
- governance participation quorum;
- ordinary proposal approval threshold;
- constitutional amendment supermajority;
- voting duration;
- Census eligibility statuses and one-vote-per-ONE-ID invariant;
- validator minimum count, ONE ID control, proof-of-possession, sequential epoch
  transition and 2f+1 old-set authorization invariants.

The engine deliberately prevents patches from weakening validator safety
invariants. Future protocol versions may extend the closed allow-list through a
separately ratified protocol upgrade.

## Integration contract

Applications must:
1. configure the same trusted genesis ruleset and governance bundle verifier;
2. verify the active ruleset at the relevant checkpoint height;
3. bind its hash into the Constitutional Identity Census statement;
4. use its governance thresholds when tallying and independently rechecking decisions;
5. require validators to verify ruleset activation commands before PREPARE;
6. persist and synchronize the append-only ruleset history with BFT commit certificates.

The reference implementation now wires the Rules Engine into GovernanceStore,
Constitutional Identity Census, BFT pre-PREPARE validation, Commit Certificate
application, P2P synchronization and startup recovery for ruleset activation
commands. Production Governance and Census instances must share one Rules Engine;
production BFT governance nodes reject construction without it unless the
explicit legacy compatibility flag is enabled. A Census vote resolves its ruleset
from the engine at the certified checkpoint height, not from caller input.
Governance pins thresholds and voting duration to the ruleset hash certified by
that Census. A new vote is rejected when its Census uses a superseded ruleset.

## Security limitations

The verifier callback must independently validate proposal signatures, the
quorum-certified Census attachment, every ballot and the deterministic tally.
The engine does not make a local verifier trustworthy by itself. BFT validator
membership remains permissioned and its genesis set must be pinned. The revision-1
genesis ruleset remains an operator-pinned provisional trust anchor until a
network-wide constitutional genesis ratification procedure is finalized. The
closed executable rule surface does not yet cover every constitutional article
or all validator epoch-transition policy. Cross-database atomicity,
privacy-preserving Census proofs, rollback-resistant storage, and adversarial
multi-node testing remain open work. Checkpoint bootstrap must also restore the
same ruleset activation history; a checkpoint snapshot alone does not establish
the missing ruleset chain.


## Certified history bootstrap (OCW 0.1 reference extension)

A node MUST pin the same revision-1 genesis ruleset hash. A peer response is
never accepted as a new trust anchor. The P2P message
`ruleset.history.get` returns bounded pages. Every non-genesis revision is
represented by its activation epoch/height and the original BFT commit
certificate containing the exact `governance.ruleset.activate` command.

The receiver verifies each certificate against the validator set for its
historical epoch. That validator set is accepted only when the sequential epoch
chain has its old-set BFT commit anchor; production Governance deployments also
re-verify each stored constitutional validator-set authorization. The receiver
then checks contiguous revision numbers, previous-ruleset hashes, strictly
increasing activation positions, the exact certified command, the accepted
amendment bundle under the preceding ruleset, and deterministic ruleset
reconstruction. The Rules Engine persists the original activation command with
the ruleset record. Exact repeat imports are idempotent; conflicting history
fails closed.

Before ruleset bootstrap, a joining node MUST restore the trusted validator
epoch chain and the Registry/checkpoint plus Governance/Census evidence required
to verify historical amendment bundles. Missing dependencies are a hard error,
not a reason to trust the peer. The bootstrap API is
`await node.synchronize_ruleset_history_from_peer(peer_id, host, port)`.

History pages contain at most 25 activations and are limited by the P2P frame
size. This is direct certificate verification, not a succinct proof. Trust in
the genesis ruleset and genesis validator set remains an explicit operator
trust anchor. The procedure does not protect against a maliciously configured
genesis anchor or a quorum that colludes to certify invalid constitutional
decisions.


### Current-head agreement requirement

A joining node MUST NOT treat one peer's `has_more=false` response as proof
that the history is current. The P2P bootstrap implementation queries configured
active validator peers and requires at least 2f+1 matching reports of the
current `head_revision` and `head_hash` before importing. The history pages
are bound to that agreed head; completion requires the local head to match it
exactly. A response envelope must be signed by the exact requested peer.

For this implementation, validator P2P identity keys are pinned to the same
Ed25519 public keys as the validator-set keys, and `consensus_peers` maps
validator IDs to peer addresses. If the node cannot reach a matching validator
quorum, it fails closed and does not complete bootstrap. This is a quorum
agreement on the head, not a proof against a Byzantine quorum: the protocol
retains the standard BFT assumption that fewer than one third of validators
are Byzantine.


### Governance readiness gate

Ruleset bootstrap completion is a persistent state, not an operator convention.
A newly constructed Rules Engine clears its previous readiness assertion.
GovernanceStore MUST refuse to start voting, accept ballots, or close voting
until the active revision/hash has been confirmed against the active validator
quorum. New Census votes and BFT governance/ruleset proposals are gated too.
Successful quorum bootstrap marks only the exact agreed head as ready. A
finalized activation advances readiness only when the prior head was already
verified. After process restart, the node must re-confirm the current head
before participating in constitutional governance.
