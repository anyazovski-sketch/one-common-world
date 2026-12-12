# ONE Treasury Snapshot Lifecycle & Automatic Checkpoint Scheduler

**Status:** Reference implementation.  
**Scope:** Automatic snapshot creation, BFT certification, distribution, rotation and freshness monitoring.

## Lifecycle

The scheduler orchestrates the existing durable Ledger, BFT checkpoint submission, snapshot format and integrity monitor. It does not create a second consensus protocol and never grants spending authority.

Each run:
1. Requires a healthy Treasury integrity monitor when configured; independently verifies the in-memory hash chain and durable journal.
2. Re-reads the current snapshot and verifies its schema, state hash, snapshot hash, Ledger ID and BFT certificate. A snapshot is due when its age reaches max_age_seconds or Ledger sequence drift reaches max_events_since_snapshot.
3. Creates a staged snapshot carrying an explicitly untrusted pending marker. It is not published or distributed.
4. Requests BFT certification for the exact snapshot commitment at the supplied checkpoint height.
5. Rewrites the staged snapshot with the certificate and verifies it through a mandatory quorum-verifier callback.
6. Distributes only the fully verified staged document.
7. Preserves the previous certified snapshot in a no-overwrite history file, atomically publishes the new snapshot, fsyncs the directory and rotates history to retention_count.

Any failed stage marks the scheduler degraded. It does not publish an uncertified snapshot, rotate history, repair Ledger data or clear Treasury quarantine.

## Explicit deployment configuration

No universal cadence, freshness window or retention count is assumed. Deployments must explicitly configure:
- interval_seconds: polling interval;
- max_age_seconds: maximum snapshot age;
- max_events_since_snapshot: maximum Ledger sequence drift;
- retention_count: historical certified snapshots to retain;
- checkpoint_height_provider: next valid BFT checkpoint height;
- certify_snapshot: BFT submission returning the commit certificate;
- certificate_verifier: verifies actual quorum signatures and trusted validator epoch, returning literal True;
- distributor: disseminates the certified snapshot through pinned peers or a content-addressed store.

Distribution is attempted before local publication. A failed distributor leaves the current snapshot untouched. Deployments needing best-effort fan-out should implement a durable retry/outbox in the distributor.

## Trust and freshness

Freshness is a scheduling signal, not proof of trust. Existing snapshots are re-read and their certificates re-verified before use. A snapshot ahead of the local Ledger is rejected. Hashes alone are not quorum authority. The external monotonic rollback anchor remains a separate trust boundary for recovery/loading.

## Operational boundaries

- Scheduler is optional and starts only when explicitly configured by deployment.
- P2PNode owns its lifecycle task and cancels it on shutdown.
- The distributor is an integration boundary and must use pinned peers and bounded authenticated transfer.
- Real rollback-anchor service, HSM/KMS, multi-process file locking, object-lock storage and physical multi-host fault tests are not included.
- Scheduler never compacts the journal or deletes journal events; rotation affects only snapshot artifacts.
