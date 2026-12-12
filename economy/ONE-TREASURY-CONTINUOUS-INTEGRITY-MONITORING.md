# ONE Treasury Continuous Integrity Monitoring

**Status:** Reference implementation integrated into P2P. Deployment must configure validator peers and external signing providers.

## Purpose

Treasury replica auditing at Unified Node Bootstrap proves that a joining node
matches a signed validator quorum at admission time. Continuous monitoring
repeats this check while the node is running so later local corruption,
unexpected state divergence, stale finality, or unavailable quorum blocks new
Treasury activity.

## Monitoring cycle

The P2P node creates a `TreasuryIntegrityMonitor` when both a Treasury Ledger
and an external `treasury_replica_attestation_provider` are configured. The
default interval is 30 seconds; deployments may set
`treasury_integrity_interval`.

Each cycle:

1. Verify the local append-only Ledger hash chain and re-read the complete durable journal, including any snapshotted prefix, to validate sequence, hash links and final commitment.
2. Resolve the active BFT validator set and latest locally finalized height.
3. Generate a fresh unpredictable nonce.
4. Collect signed replica attestations from distinct active validators over
   authenticated, pinned P2P connections.
5. Verify signatures, validator membership, nonce, epoch, height and Ledger ID.
6. Require a consistent signed quorum; any valid divergent state fails closed.
7. Compare local sequence, last event hash and canonical exported-state hash
   with the quorum commitment.

## State machine

- `unverified`: monitor has not completed a successful audit; Treasury
  operations are blocked.
- `checking`: an audit is in progress; Treasury operations remain blocked.
- `healthy`: latest full audit succeeded; Treasury operations may proceed.
- `quarantined`: local integrity, quorum, freshness or state comparison failed;
  Treasury operations are blocked until a later full audit succeeds.

A failure does not permanently ban a node. Recovery requires a fresh audit that
passes every check. The monitor records the last report and error in process
state; durable security incident history and external alerting remain future
deployment work.

## Quarantine scope

While unverified or quarantined, the P2P application blocks new Treasury event
proposals and Treasury snapshot checkpoints. The BFT application validator
also rejects new Treasury commands before they enter the prepare/commit path.

The node continues ordinary P2P service, identity reads, non-Treasury
communications and non-Treasury consensus work. Already-finalized Treasury
commands must still be replayed/applied during certificate synchronization and
recovery; quarantine must never skip committed history or leave the local
Ledger behind the BFT log.

## Safety properties

- Every audit uses a fresh nonce and the active validator epoch.
- Distinct validator IDs and Ed25519 signatures are required.
- P2P peer identity must be pinned and match the validator public key.
- No local repair, snapshot selection, history rewrite or balance adjustment is
  performed by the monitor.
- A local journal hash-chain failure quarantines before network evidence is
  considered.
- A failed audit cannot be cleared by a timeout or manual status toggle; only a
  successful subsequent audit restores the healthy state.
- The monitor starts as `unverified`, including after process restart.

## Limitations and production requirements

- Monitoring is periodic, not instantaneous. Detection latency is bounded by
  the configured interval plus network/audit timeout.
- A configured `treasury_replica_attestation_provider` is required to enable
  the monitor. It must use an external protected signer; this implementation
  does not provision HSM/KMS keys.
- Validator peer addresses and pinned P2P identities must be configured and
  checked against the active ValidatorSet.
- The monitor does not independently prove operator or infrastructure
  independence; it relies on the existing validator-set and independence
  governance controls.
- No external alerting, durable incident log, automatic repair, rollback
  anchor or off-site evidence store is implemented here.
- If the provider is omitted, continuous monitoring is not enabled. Such a
  node must not be represented as production-ready for Treasury operations.

## Test coverage

The reference tests cover initial unverified state, successful audit, failed
quorum/divergence quarantine, recovery after a later successful audit, local
hash-chain corruption, local-vs-quorum mismatch and P2P operation gating.
