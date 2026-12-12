# OCW 0.1 — Constitutional Decision Ledger

Status: reference implementation. A decision is globally final only after a BFT commit certificate is verified and archived. The current implementation is permissioned-validator consensus and depends on a locally configured, trusted validator set for the active epoch.

## Finality model

A local GovernanceStore tally is provisional. The decision becomes a network-finalized record only after the following sequence:

1. A proposal reaches a closed `accepted` or `rejected` state.
2. The submitting node constructs a `governance.decision` command containing the complete signed proposal bundle, frozen electorate, signed ballots, and computed decision.
3. The current BFT leader proposes that exact command.
4. Every validator independently verifies the proposal signature, every participant identity and signature, the frozen electorate, one-ballot-per-ONE-ID constraint, decision thresholds, and recomputed tally before it sends PREPARE.
5. The BFT protocol commits the command with its PREPARE and COMMIT quorum certificates.
6. Each node archives the Commit Certificate and applies the command to its local Constitutional Decision Ledger.
7. Peers can retrieve the finalized bundle and certificate, or recover the ordered certificate range through anti-entropy.

A proposal, local vote count, P2P acknowledgement, or leader announcement is not finality evidence.

## Consensus command

The application command is:

```json
{
  "operation": "governance.decision",
  "proposal_bundle": {
    "proposal": {},
    "state": "accepted",
    "comments": [],
    "electorate_snapshot": [],
    "ballots": [],
    "decision": {}
  }
}
```

The BFT value hash commits to the complete canonical command. Changing any proposal field, electorate member, ballot, threshold, tally, or decision changes the committed hash.

Only closed accepted/rejected decisions are eligible. The verifier uses the configured GovernanceStore quorum and approval ratios and independently recomputes the result. A validator without the Governance Layer configured rejects this command before PREPARE.

## Ledger persistence and replay protection

`ConstitutionalDecisionLedger` stores:
- proposal ID (unique);
- BFT epoch and height (unique slot);
- BFT command hash;
- decision hash;
- complete canonical proposal bundle.

The same command at the same slot is idempotent. A second decision for the same proposal, or a different decision in an occupied ledger slot, is rejected. BFT commit certificates are stored separately by `CommitCertificateStore`; the ledger record is not a replacement for the certificate.

## APIs

- `ConstitutionalDecisionLedger.command_for(bundle)`
- `ConstitutionalDecisionLedger.command_for_proposal(proposal_id)`
- `ConstitutionalDecisionLedger.verify_command(command)`
- `ConstitutionalDecisionLedger.apply_consensus_command(epoch, height, command, command_hash)`
- `P2PNode.submit_governance_decision(proposal_id, height)`
- `P2PNode.fetch_finalized_decision_from_peer(peer_id, host, port, proposal_id)`
- `P2PNode.synchronize_decision_ledger_from_peer(peer_id, host, port, start_height, limit)`

P2P methods:
- `governance.finalized.get` returns the finalized record and its archived Commit Certificate;
- `consensus.sync.request` returns a bounded range of archived commit certificates.

The receiver verifies the certificate against its locally trusted validator set, checks that the certified BFT command exactly matches the requested governance bundle, and only then applies it.

## Crash recovery

The Commit Certificate archive's startup recovery path replays certified commands. Governance commands are routed to the Constitutional Decision Ledger through its application handler. Reapplication is idempotent. A node that missed a decision can use the existing BFT anti-entropy synchronization path to retrieve and apply the missing certificates in height order.

## Equality and constitutional safeguards

- Human and AI participants use the same ONE ID signature, electorate eligibility, ballot schema, and vote weight.
- The decision command contains no participant-type weighting.
- A BFT validator cannot finalize a modified tally: each validator independently recomputes it before PREPARE.
- A local governance database cannot finalize a decision on its own.
- A peer's claim that a decision was accepted is not trusted without a matching BFT Commit Certificate.

## Known limitations

- The electorate snapshot is currently supplied to GovernanceStore at voting start. It is not yet a quorum-certified global census. BFT finality proves that validators committed a decision over the supplied snapshot; it does not prove that the snapshot included every eligible ONE ID.
- The decision ledger and GovernanceStore use local SQLite databases. BFT commit certificates provide the network finality proof, but atomic transactions across the governance database, decision ledger, BFT database, and certificate archive are not yet a single storage transaction. Startup recovery and idempotent application reduce crash risk; full cross-database write-ahead coordination remains future work.
- The implementation assumes the active epoch's validator set is already trusted. It does not create permissionless validator admission or solve Sybil resistance.
- Governance thresholds are configurable engineering parameters, not automatically ratified constitutional law. All validators must use the same ratified ruleset and thresholds.
- Validator epoch transition and historical certificate verification must be coordinated with the existing epoch-chain implementation when syncing across epoch boundaries.
- Appeal/recount, amendment-specific supermajorities, time locks, emergency powers, and constitutional ruleset activation are not implemented here.
- Independent security review, adversarial multi-node testing, partition/rejoin testing, and production key custody remain required.

This is a protocol reference implementation, not a production-ready public governance system.
