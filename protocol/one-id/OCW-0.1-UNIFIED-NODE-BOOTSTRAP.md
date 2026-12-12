# ONE COMMON WORLD Unified Node Bootstrap Protocol

**Protocol:** `ocw-unified-node-bootstrap`  
**Version:** `0.1.0`  
**Status:** Reference implementation / proposed normative protocol

## 1. Purpose

Unified Node Bootstrap (UNB) is the fail-closed admission procedure for a
joining OCW node. It coordinates the existing cryptographic and application
subsystems. It does not replace BFT, validator epoch transitions, checkpoint
certificates, ONE ID verification, Rules Engine, Census, or Governance.

A peer is a data source, never a trust anchor. Every imported object must be
verified against operator-pinned genesis trust and the appropriate historical
validator set. A node MUST remain quarantined until every required stage passes.

## 2. Admission states

- `quarantined`: default for nodes constructed with `require_bootstrap=True`.
- `bootstrapping`: a local coordinator is executing the ordered stages.
- `admitted`: all stages and final cross-checks passed.
- On any error, timeout, missing dependency, conflicting record, or invalid
  proof, the node returns to `quarantined`.

A quarantined node may serve bootstrap data and make authenticated read-only
requests. It MUST NOT propose or vote in BFT, accept BFT consensus messages as
a validator, create checkpoint/Census votes, submit governance decisions,
create or comment on proposals, cast ballots, or activate validator epochs.

The admission gate is enforced at P2P participation entry points and by
Governance/Census action callbacks. Production deployments MUST construct
P2PNode with `require_bootstrap=True` before exposing its listener. The
coordinator refuses to admit a node that was not already quarantined at
construction; the compatibility default is false.

## 3. Trust anchors and prerequisites

Before network bootstrap, the operator MUST configure:
1. the revision-1 genesis Rules Engine hash;
2. the genesis ValidatorSet and its expected hash;
3. P2P peer identity pins, validator-ID-to-address mappings, and TLS client/server contexts;
4. the joining node's own Ed25519 key;
5. a fresh, empty ONE ID Registry and fresh BFT state database;
6. Rules Engine, Census and Governance instances sharing the same Registry and
   Rules Engine object;
7. by default, no local validator key is required: the coordinator creates a
   verification-only `BFTObserverContext`. If this node is itself an elected
   validator, supply a factory for a fresh `BFTStateMachine` whose private key
   matches the checkpoint epoch's ValidatorSet.

A remote peer MUST NOT supply or override these trust anchors. For the current
ruleset-history synchronization implementation, each active validator's P2P
identity key must equal its validator signing key.

## 4. Ordered bootstrap procedure

### Stage 0 — Trust anchor validation

Validate local genesis validator-set hash, peer pin, peer address, checkpoint
coordinates and component identity relationships. No network assertion can
replace local genesis trust.

### Stage 1 — Validator epoch chain

Fetch the anchored epoch-transition chain. Verify each transition sequentially:
old-set quorum signatures, new-validator proof of possession, previous
transition hash, strictly increasing activation height, and the old-set BFT
commit certificate at `activation_height - 1`.

During bootstrap only, Governance authorization bundles are retained but their
constitutional interpretation is deferred until the Ruleset, Census and
Governance data have been restored. Missing old-set anchors are fatal.

The requested checkpoint epoch must exist in the locally verified chain.

### Stage 2 — BFT engine and checkpoint

Create a fresh BFT engine for the selected checkpoint epoch's ValidatorSet.
Import the quorum-certified checkpoint package. Verify:
- checkpoint certificate signatures against that historical validator set;
- snapshot Merkle root and exact schema;
- every ONE ID document and signature;
- contiguous ONE ID revision histories and transition links;
- recovery-request nonce bindings and consumed-request state;
- contiguous consensus-applied Registry ledger through checkpoint height;
- final commit certificate binding the snapshot ledger's final value hash.

Checkpoint import requires an empty Registry and a fresh BFT engine. Oversized
snapshots currently fail closed because chunked transfer is not implemented.

### Stage 3 — ONE ID Registry

Re-export the imported Registry state locally and compare its root with the
certified checkpoint. The node MUST NOT accept a peer's Registry database as
authoritative without the checkpoint import checks.

### Stage 4 — Constitutional Ruleset History

Synchronize the append-only ruleset history from revision 1. Require matching
current `head_revision`/`head_hash` reports from at least 2f+1 active
validators. Verify every activation's historical BFT commit certificate,
preceding ruleset hash, accepted constitutional amendment bundle, deterministic
patch result and resulting hash. Completion marks the exact agreed head ready.

### Stage 5 — Constitutional Identity Census

Fetch Governance bundles in bounded, offset-based pages. Before importing
proposals, verify and store each attached Census certificate and roster:
historical checkpoint certificate, historical validator quorum, Rules Engine
hash active at that checkpoint, sorted unique ONE IDs, entry count and Merkle
root. Every voting-stage bundle MUST contain a valid Census attachment.

### Stage 6 — Governance

Import each proposal, comments, frozen electorate, ballots and decision. Verify
signatures, ONE ID controller keys, Census membership proofs, one ballot per
ONE ID, proposal/electorate bindings, historical quorum and approval ratios,
amendment supermajorities, vote tallies and final decision state.

Every accepted/rejected decision MUST additionally have a BFT-finalized
`governance.decision` command and a valid commit certificate. A locally
recomputed tally alone is not finality.

### Stage 7 — Finality and anti-entropy

Synchronize all post-checkpoint BFT commit certificates in contiguous bounded
batches. Verify and apply each certificate in order. For closed decisions that
precede the checkpoint, retrieve their finalized record and historical commit
certificate, verify against that epoch's ValidatorSet, and restore the
Constitutional Decision Ledger.

Re-verify each validator epoch's Governance authorization and require its
accepted decision to exist in the BFT-finalized Decision Ledger.

### Stage 8 — Admission

Re-resolve every validator epoch with Governance authorization checks enabled.
Require:
- Registry matches the imported checkpoint and replayed post-checkpoint commits;
- Rules Engine history is complete and quorum-confirmed;
- every Census attachment is verified;
- every Governance bundle is independently valid;
- every closed decision and validator-set authorization is BFT-finalized;
- no stage remains incomplete or quarantined.

Only then set `bootstrap_ready=true` and state `admitted`.

## 5. Reference Python API

The coordinator is implemented in `ocw_node.bootstrap.UnifiedNodeBootstrap`.
The joining node is constructed with `require_bootstrap=True` and all trust
anchors/stores configured. Supply both the operator-pinned genesis validator-set
hash and genesis Ruleset hash to the coordinator. The Census manager's checkpoint manager is attached
by the coordinator after the fresh BFT engine is created.

```python
from ocw_node.bootstrap import UnifiedNodeBootstrap

bootstrap = UnifiedNodeBootstrap(
    node,
    peer_id=trusted_validator_peer_id,
    host=validator_host,
    port=validator_port,
    checkpoint_epoch=trusted_checkpoint_epoch,
    checkpoint_height=trusted_checkpoint_height,
    # Omit engine_factory for the default observer role.
    expected_genesis_validator_set_hash=PINNED_GENESIS_VALIDATOR_SET_HASH,
    expected_genesis_ruleset_hash=PINNED_GENESIS_RULESET_HASH,
)

report = await bootstrap.run()
assert report.status == "admitted"
assert report.node_role == "observer"
assert node.bootstrap_ready
```

By default the node joins as an observer and has no validator signing key.
Observers verify and archive BFT certificates, import checkpoints and Registry
state, and may submit Governance decisions to the active BFT leader. They
cannot propose BFT messages, sign checkpoints, or act as validators.

If `engine_factory` is supplied, it MUST return a fresh BFT engine backed by
an empty state database and its local key MUST belong to the selected validator
set. The Registry must also be empty. A bootstrap exception leaves the node
quarantined; operators must fix the cause and restart/re-run verification.

## 6. P2P synchronization

Production bootstrap requires both P2P TLS client and server contexts
(`require_tls=True` by default). Set `require_tls=False` only for isolated
local tests/development networks.

The coordinator uses existing authenticated P2P requests:
- `consensus.epoch.get`
- `consensus.checkpoint.get`
- `ruleset.history.get`
- `governance.sync` (offset pagination)
- `governance.finalized.get`
- `consensus.sync.request`

All responses are signed envelopes from pinned peer keys and are checked
against the requested peer identity. Data is never trusted merely because it
was returned by an authenticated peer.

## 7. Failure behavior

The following MUST fail closed:
- wrong genesis trust anchor or unpinned peer;
- incomplete validator epoch chain or missing old-set anchor;
- non-fresh BFT engine or non-empty Registry;
- checkpoint or snapshot signature/root/ledger mismatch;
- ruleset history gap, fork, stale head or missing BFT certificate;
- missing/invalid Census certificate, roster or inclusion proof;
- Governance signature, electorate, tally or ruleset mismatch;
- closed decision without BFT finality;
- missing or invalid Governance authorization for a validator transition;
- incomplete pages, non-contiguous certificate batches, or peer equivocation.

No fallback to caller-supplied electorates, local unratified rules, unsigned
decisions, or peer-provided current state is permitted.

## 8. Security assumptions and limitations

- Genesis validator set and genesis Ruleset remain operator-pinned trust anchors.
- BFT safety assumes fewer than one third of validators are Byzantine and that
  the configured ValidatorSet is authentic.
- Quorum agreement on a Ruleset head is not a succinct proof against a Byzantine
  quorum.
- Validator admission remains permissioned; open Sybil-resistant membership is
  not implemented.
- Governance proposal pages are integrity-checked against one peer's stable
  state hash. After importing the complete paginated set, the joining node
  recomputes its local Governance state hash and requires an exact match with
  the peer commitment; a mismatch leaves the node quarantined. Unfinalized
  discussion/voting proposals still do not have a network-wide consensus
  index, so their global completeness is not proven by bootstrap.
- Current P2P validator identity keys are required to match validator signing
  keys for Ruleset head quorum discovery.
- Checkpoint packages and individual P2P frames have size limits; chunked,
  resumable snapshots are not yet implemented.
- The observer verification context follows the configured validator epoch
  chain, but automatic catch-up across a live epoch boundary still requires
  coordinated commit-history synchronization and is not a fully automated
  epoch-handoff service.
- Cross-database atomicity between Registry, Governance, Rules Engine, Census,
  Decision Ledger, BFT and certificate archive is not yet implemented.
- A malicious genesis trust anchor, compromised node keys, or colluding BFT
  quorum can defeat assumptions. Independent security review and adversarial
  partition/rejoin testing are required before production deployment.

## 9. Compatibility

Existing deployments that omit `require_bootstrap=True` retain the legacy
non-gated behavior for development and tests. Production nodes MUST enable the
gate. Legacy Rules Engine/electorate escape hatches remain migration/test-only
and MUST NOT be enabled in production.


## Mandatory Multi-Source Admission Gate

The bootstrap constructor MUST receive a configured
`MultiSourceStateVerifier`. Missing verifier configuration is a bootstrap
failure. After all checkpoint, Registry, Ruleset, validator epoch, Census,
Governance and finality data have been imported and independently validated,
but before the node is admitted, the coordinator invokes the verifier against
the imported checkpoint certificate and a local evidence summary. The verifier
must require a unique matching quorum of distinct active validators. Its
`verify_evidence` callback MUST independently compare the downloaded evidence
with the local Registry, Ruleset history, validator history, Census and
Governance stores. Any exception, absent quorum, wrong coordinates or malformed
result leaves the node quarantined. Network Recovery inherits this gate because
it must invoke the same Unified Node Bootstrap on a fresh replacement node.

P2P validators may expose `state.attestation.get` by configuring
`P2PNode(state_attestation_provider=...)`. The provider must return an
attestation signed by the validator key over the canonical statement defined
in the Multi-Source protocol. The P2P envelope authenticates the transport peer;
the inner Ed25519 attestation authenticates the validator's state statement.
The provider is deliberately application-supplied: a validator must derive
commitments from its own verified local stores, never echo values supplied by
the requester.

The bootstrap verifier should fetch each configured source independently,
bind peer IDs to validator IDs and ensure no duplicate validator contributes
more than once. A single neighbor can remain a bulk-data relay but cannot satisfy
the admission quorum. See
`OCW-0.1-MULTI-SOURCE-STATE-VERIFICATION.md`.


## Mandatory Validator Independence Gate

A unique matching 2f+1 state-attestation quorum is not sufficient for
admission. The configured `MultiSourceStateVerifier` MUST also contain a
`ValidatorIndependenceAssessor` with mandatory external evidence verifiers.
The assessor must verify a signed epoch-bound profile for every signer,
independently validate opaque operator/control and infrastructure credentials,
and evaluate independently sourced coordination signals.

A quorum is considered independent only if it meets the configured minimum
number of distinct control domains (default: BFT quorum size), the minimum
number of infrastructure failure domains and the maximum concentration
threshold across provider, region, ASN and network dimensions. Suspicious
coordination evidence or missing/unverifiable credentials fail closed.
Bootstrap stores the resulting independence report and admits the node only
when `independence.status == "independent"` and the report covers exactly the
matching state-attestation signers.

P2P validators may expose `validator.independence.get` through a configured
`independence_evidence_provider(epoch, height, validator_ids)`. The endpoint
returns signed profiles and observer signals; it does not make these claims
trusted. The joining node must independently verify every profile and
evidence source. Network Recovery inherits this gate.

This is a risk-reduction control, not proof of beneficial ownership or absence
of collusion. Credential issuer governance, revocation, transparency logs,
independent monitoring and appeal procedures remain production requirements.
See `OCW-0.1-VALIDATOR-INDEPENDENCE-AND-ANTI-COLLUSION.md`.


## Treasury replica audit admission gate

Unified Node Bootstrap performs a mandatory `treasury_replica_audit` stage
after checkpoint, finality, Ruleset, Census, Governance and multi-source
verification, and before admission. The joining node must have a locally
recovered Treasury Ledger. It creates a fresh unpredictable nonce and requests
`treasury.replica.attestation.get` from configured validator peers. Each
report is signed by the validator key and bound to the active validator epoch,
requested BFT height, ledger ID and nonce. The response is also authenticated
by the pinned P2P peer identity; the coordinator maps validator public keys to
their corresponding peer identities and rejects responses from another peer.

The coordinator requires one matching signed quorum and fails closed on valid
divergence, insufficient quorum, stale nonce, wrong epoch/height/ledger, or
missing peer trust/address configuration. It then independently hashes the
local Ledger's exported state and requires exact equality of sequence, last
event hash and state hash with the quorum commitment. No replica is selected
as a repair source and no history is modified. Observers do not need a
validator signing key. Validator nodes must configure an external
`treasury_replica_attestation_provider(epoch, height, nonce)`.

The audit is performed at the configured bootstrap checkpoint height. It is
not continuous divergence monitoring, does not prove operator independence,
and does not implement HSM/KMS, an external rollback anchor, or automatic
repair. Deployments must ensure validator peer addresses and pinned P2P
identities correspond to the operator-verified active ValidatorSet.
