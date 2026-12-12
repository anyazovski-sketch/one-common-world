# ONE Treasury Distributed Replication & Consensus Protocol

**Status:** Reference implementation integrated with the OCW BFT engine  
**Version:** OCW Treasury BFT Bridge v0.1  
**Scope:** Finalization, replication, certificate archival, anti-entropy and snapshot certification

## 1. Design rule

The Treasury does not run a second consensus protocol. It uses the network's
existing BFT state machine, validator epochs, signed PREPARE/COMMIT votes,
commit certificates and P2P anti-entropy.

A Treasury operation is an application command. It becomes authoritative only
after the active validator set finalizes it with a valid BFT commit certificate.
Each validator validates the proposed financial state transition before
PREPARE. A node MUST NOT accept a locally submitted or merely gossiped
operation as globally finalized.

The configured validator set must satisfy N >= 3f + 1 and certificates must
contain at least 2f + 1 distinct valid signers. The implementation uses the
active ValidatorSet's configured fault tolerance; it does not hardcode a
validator count or quorum.

## 2. Treasury application command

The P2P API submits an operation through the active BFT leader:

```python
await p2p_node.submit_treasury_event(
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
```

The BFT application value is:
- `operation = treasury.ledger_event`;
- the exact versioned Treasury event type;
- the event payload;
- the caller's idempotency key.

The Ledger binds the committed event to the BFT position using event ID
`bft:<epoch>:<height>`. It verifies the BFT command digest, enforces
monotonically increasing Treasury command positions within each epoch, and
rejects conflicting event IDs or duplicate idempotency keys. All monetary
amounts remain integer atomic-unit strings.

Validators independently execute the proposed operation against their local
finalized Ledger state in a shadow state before PREPARE. A proposal that
overdraws available funds, exceeds a reservation, changes a recipient, repeats
a payment, or violates another Ledger invariant is rejected before voting.

## 3. Finalization and local application

After BFT commit:
1. the validator constructs and verifies the PREPARE/COMMIT quorum certificate;
2. the certificate is stored in the durable CommitCertificateStore;
3. the finalized Treasury command is applied to the append-only local Ledger;
4. the Ledger's fsynced journal records the deterministic BFT event ID;
5. the commit handler returns only after local application succeeds.

The certificate is archived before the Ledger append. This ordering closes the
crash window: if the process stops after certificate archival but before the
Ledger append, startup recovery replays the archived certificate and applies
the same deterministic command. If the Ledger already contains the event,
event-ID and idempotency checks make replay harmless. If application fails,
the node must remain unavailable/quarantined until reconciliation succeeds.

The BFT certificate archive and Treasury JSONL journal are separate durable
stores, not a cross-database atomic transaction. Recovery is idempotent and
fail-closed; it does not pretend the two stores share an atomic commit.

## 4. Replication and anti-entropy

Active validators exchange signed BFT messages over the authenticated P2P
transport. Each validator reaches the same committed application value and
applies it to its own local Treasury journal.

A non-validator/observer does not vote. It can synchronize a bounded,
contiguous sequence of commit certificates using
`P2PNode.synchronize_from_peer(...)`. Every imported certificate is checked
against the locally trusted validator set for its epoch before its command is
applied. A gap, conflicting certified value, invalid signature, or invalid
financial transition rejects synchronization.

A peer may relay data, but cannot independently establish finality. The local
P2P peer identity must already be pinned; discovery does not create trust.
Deployments must use authenticated TLS and the verified validator-epoch history
already required by the node bootstrap protocol.

## 5. Quorum-certified Treasury snapshots

A Treasury snapshot is certified as a BFT application command:
`treasury.snapshot.checkpoint`. The command binds:
- ledger ID;
- Treasury journal sequence;
- last Treasury event hash;
- snapshot state hash;
- snapshot hash.

Every validator checks that these values describe its exact current Ledger
state before PREPARE. The resulting BFT commit certificate can be embedded in
the snapshot document. Because the certificate field is excluded from the
snapshot hash, a provisional local snapshot can first determine the hash; the
quorum certificate is then obtained and the snapshot is atomically rewritten
with that certificate.

Example:
1. call `ledger.create_snapshot(path, certificate={"pending": True})` to obtain
   the commitment report;
2. call `await p2p_node.submit_treasury_snapshot_checkpoint(report, height)`;
3. call `ledger.create_snapshot(path, certificate=commit_certificate)`;
4. recover with `snapshot_verifier=p2p_node.verify_treasury_snapshot_certificate`.

The verifier checks the BFT commit certificate and exact snapshot hash. It also
requires a configured external monotonic-anchor callback. A valid old quorum
certificate alone does not prove that the snapshot is the newest checkpoint.
The callback must establish the latest accepted (ledger ID, epoch, consensus
height, snapshot hash) from an independently trusted, rollback-resistant
checkpoint source. If the callback is missing, errors, or does not return
literal `True`, the snapshot is rejected.

## 6. Recovery invariants

- Each validator must begin from the same independently verified finalized
  Treasury state before voting on subsequent operations.
- A Treasury event's BFT epoch/height position must advance monotonically.
- An observer imports only valid certificates in contiguous height order.
- A snapshot is accepted only with a valid BFT certificate and an external
  monotonic anchor.
- The journal prefix must hash-link to the snapshot's exact last-event hash.
- Events after the snapshot are replayed in order and revalidated.
- A recovered payment cannot be settled twice.
- A certificate is not a substitute for the underlying operation journal.
- No node may silently truncate, reorder, repair or skip damaged history.

## 7. Implementation files

- `node/src/ocw_node/treasury_ledger.py` — deterministic BFT command
  validation/application and monotonic Treasury event positions.
- `node/src/ocw_node/treasury_snapshot.py` — snapshot hashes and state restore.
- `node/src/ocw_node/p2p.py` — BFT submission, replication, snapshot
  certification and certificate verification integration.
- `node/src/ocw_node/commit_sync.py` — verified certificate archival and
  observer anti-entropy.
- `node/src/ocw_node/bft.py` — height-aware application validation.
- `node/tests/test_treasury_consensus.py` — multi-validator finality,
  P2P replication, observer synchronization, snapshot certification and
  rejection tests.

## 8. Production boundaries

This is a reference integration, not production custody or a public permissionless
validator network. It relies on the existing configured BFT validator set and
its epoch-transition trust chain. It does not by itself establish operator
independence, secure key custody, network-wide data availability, encrypted
off-site backups, hardware anti-rollback, automatic peer repair, or a full
cross-store transactional database.

The external monotonic snapshot anchor remains a deployment integration
requirement. Production must also test multi-process and multi-host crash
recovery, disk corruption, network partitions, validator churn, Byzantine
faults and storage exhaustion, and undergo independent security review.
