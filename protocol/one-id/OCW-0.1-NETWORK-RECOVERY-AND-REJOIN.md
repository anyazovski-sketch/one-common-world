# ONE COMMON WORLD — Network Recovery & Rejoin Protocol

- Protocol: `ocw-network-recovery-rejoin`
- Version: `0.1.0`
- Status: proposed reference implementation

## 1. Purpose

This protocol governs the return of a previously admitted node after a long
offline period, local database loss/corruption, validator-set change, detected
history conflict, checkpoint rollback, or operator-requested resynchronization.

A node is not trusted merely because it was admitted before. Previous admission
is not a permanent authorization and local state is never accepted as proof of
current network state.

## 2. Security invariant

**Fail closed:** the active node is quarantined before recovery begins. It may
not propose or receive BFT participation traffic, cast Census/checkpoint votes,
or create, comment on, or vote in Governance while recovery is pending.

Recovery MUST NOT repair a potentially divergent live database in place. It
creates a separate replacement node with fresh state stores and
`require_bootstrap=True`, then runs the complete
`UnifiedNodeBootstrap` protocol. Only a replacement whose full bootstrap
report is `admitted` may be promoted.

The old node remains quarantined after promotion. No automatic fallback to its
old databases is permitted.

## 3. Incident classes

The reference implementation recognizes:

- `long_offline`: node has missed one or more validator epochs or committed
  state updates;
- `local_data_loss`: Registry, BFT, checkpoint, Rules Engine, Census or
  Governance storage is missing or unreadable;
- `validator_set_changed`: local validator epoch is behind or inconsistent;
- `history_conflict`: conflicting commit certificates, ruleset history,
  checkpoint roots, or Governance state are detected;
- `checkpoint_rollback`: local checkpoint is older than or conflicts with the
  trusted network checkpoint;
- `operator_requested`: controlled maintenance or security rejoin.

An incident label is diagnostic input, not evidence that recovery is safe.
Evidence supplied by the operator is recorded but never overrides cryptographic
verification.

## 4. Recovery sequence

1. **Quarantine:** set `bootstrap_required=true`,
   `bootstrap_ready=false`, and stage `quarantined`; retain the admission gate.
2. **Journal:** persist a unique recovery ID, incident, start time, evidence,
   and append-only stage events.
3. **Isolated replacement:** create a different node instance with fresh
   Registry and BFT databases, pinned P2P trust, TLS, operator-pinned genesis
   ValidatorSet and Ruleset, and no pre-attached consensus engine.
4. **Full verified bootstrap:** execute the entire Unified Node Bootstrap:
   validator epoch chain, quorum checkpoint, ONE ID Registry, Ruleset History,
   Census, Governance, commit-certificate finality, and cross-checks.
5. **Promotion:** invoke the deployment-provided atomic service/process swap
   only after bootstrap reports `admitted` and the replacement's admission
   gate is open.
6. **Retirement:** keep the former node quarantined; preserve its data for
   offline forensic analysis, not as a source of consensus truth.

Any exception, incomplete stage, missing trust anchor, mismatch, or failed
certificate verification leaves the active and replacement nodes quarantined.
The recovery journal records the failure.

## 5. Validator changes and history conflicts

The replacement starts from the operator-pinned genesis validator set and
verifies the sequential, old-set-authorized epoch transition chain, including
new-validator proof-of-possession and BFT commit anchors. It does not accept a
peer-provided validator set as a trust anchor.

Checkpoint certificates and commit certificates are verified against the
validator set for their own epoch. Ruleset activations, Census certificates,
Governance bundles, and finalized decisions are checked by the existing
subsystems during Unified Node Bootstrap.

A conflict is not resolved by choosing the newest timestamp, the largest
height, or the most popular peer. It is a hard quarantine condition requiring
a valid certificate chain from the pinned trust anchors or an explicitly
governed network recovery procedure.

## 6. Recovery journal

`RecoveryJournal` persists:
- recovery ID and incident class;
- current status and timestamps;
- operator-supplied diagnostic evidence;
- ordered recovery stage events;
- bootstrap checkpoint, Ruleset hash, and Registry state-root summary;
- failure details.

Journal records are operational audit data, not consensus certificates. A
journal entry marked admitted cannot independently authorize a node to join.
After process restart, a node MUST default to quarantine until it verifies its
runtime admission state again.

## 7. API

Reference implementation: `node/src/ocw_node/network_recovery.py`.

`NetworkRecoveryCoordinator` accepts:
- `active_node`: currently running node to quarantine;
- `journal`: durable `RecoveryJournal`;
- `replacement_factory`: creates an isolated, fresh node;
- `bootstrap_factory`: returns a configured `UnifiedNodeBootstrap`;
- `promote_replacement`: deployment-specific atomic service/process swap.

The promotion callback may be synchronous or asynchronous. It is called only
after successful full bootstrap. Deployments must implement it as an atomic
routing/process handoff; the library cannot make an external service manager,
load balancer, or multiple processes transactionally atomic.

## 8. Operational requirements

- Back up old databases before forensic inspection; never copy them into the
  replacement's live consensus state.
- Keep genesis trust hashes and trusted peer keys out-of-band and independently
  authenticated.
- Require TLS for production P2P connections.
- Do not use legacy Ruleset or electorate bypass flags in production.
- Keep validator private keys in protected custody. A node returning as an
  observer does not gain validator rights merely by recovering.
- Rate-limit recovery attempts and protect the journal/database from local
  tampering.
- Run partition, restart, crash-during-promotion, malicious-peer, and conflicting
  history tests before production deployment.

## 9. Limitations

This reference layer orchestrates recovery; it does not itself create a new
consensus protocol or cryptographic quorum. It relies on Unified Node Bootstrap,
the existing BFT/checkpoint/epoch/Ruleset/Census/Governance verifiers, pinned
genesis trust anchors, and the BFT assumption that fewer than one third of
validators are Byzantine.

The deployment must provide a genuinely atomic promotion mechanism. The
SQLite journal is not replicated consensus state and is not tamper-proof
against a privileged local attacker. Automatic chunked state transfer,
peer diversity/quorum source selection, automated forensic conflict resolution,
and live multi-process handoff are future work.
