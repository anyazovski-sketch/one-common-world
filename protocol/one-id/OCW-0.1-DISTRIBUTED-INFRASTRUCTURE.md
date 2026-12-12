# OCW 0.1 — ONE ID Distributed Infrastructure

Status: proposed implementation baseline. This document defines the first interoperable design for Guardian Nodes, the ONE ID Registry, and the Recovery Protocol. It is not a claim of production readiness or a completed Byzantine-fault-tolerant consensus implementation.

## 1. Design goals

- No single server, developer, or network operator can unilaterally change an identity.
- Recovery authority is distributed across independently operated Guardian Nodes.
- Every identity has one accepted current revision within a registry consistency domain.
- Recovery approvals are bound to one identity, one prior document hash, one next revision, one replacement controller key, one request identifier, and one validity interval.
- A successful request identifier is consumed exactly once.
- Nodes can independently verify every signed object and audit the transition history.
- Human and AI-agent identities use the same protocol and authorization rules.

## 2. Trust and failure model

Guardian operators SHOULD be administratively, geographically, and infrastructure independent. A guardian is identified by a stable guardian_id and an Ed25519 public key. The identity document's recovery policy pins the guardian set and threshold for that revision.

A threshold of t approvals from n guardians authorizes recovery. The security assumption is that fewer than t guardians are compromised or collude. The protocol cannot guarantee independence if one organization controls the guardian keys, hosting, or execution environments.

The Registry is a replicated state machine, not a trusted central authority. This first reference implementation specifies validation and atomic local state transitions. Production deployments MUST add a consensus/finality layer across independent registry operators before claiming global uniqueness or fork-free operation.

## 3. Guardian Node

A Guardian Node:
1. Publishes a signed node descriptor containing guardian_id, signing key, protocol version, endpoint(s), and supported capabilities.
2. Proves possession of its signing key during enrollment.
3. Accepts recovery requests only for identities that explicitly list its guardian_id and public key in the applicable recovery policy.
4. Verifies request signatures/fields, prior identity document signature, prior revision/hash, target key, expiry, and request freshness.
5. Signs at most one approval for a given request_id and statement hash.
6. Maintains a durable local decision log and rejects a conflicting second decision for the same request_id.
7. Supports explicit key rotation with a signed old-key-to-new-key transition and an overlap period.
8. Does not disclose private keys or sign requests that are not authorized by its local policy.

Guardian approval is a statement of authorization, not a claim that the guardian stores the participant's private key. Guardians MUST NOT be able to impersonate the participant merely by being guardians.

## 4. Recovery request format

A request contains:
- protocol = ocw, protocol_version = 0.1.0
- request_id: cryptographically random, at least 128 bits of entropy, encoded as unpadded base64url
- one_id
- previous_revision
- previous_document_hash: SHA-256 over RFC 8785 canonical JSON of the complete prior signed document
- new_controller_public_key
- issued_at and expires_at in RFC 3339 UTC
- requester_signature: Ed25519 signature over the request domain and canonical request without requester_signature

Domain separator: `OCW-ONE-ID-RECOVERY-REQUEST-V1\n`.

All guardian approvals sign the same canonical recovery statement, including request_id and expires_at. A guardian MUST reject expired requests, requests issued too far in the future, malformed timestamps, a mismatch with the pinned identity policy, or a request whose prior revision is not the latest revision it can verify.

The existing ONE ID Core nonce field is retained for compatibility; distributed recovery uses request_id as the globally unique replay key. The 0.1 reference implementation fixes the validity interval at exactly one hour; the proposed controller signs the complete request to prove possession of the replacement key, and guardians validate that signature before approving. Implementations MUST NOT treat a nonce's mere presence as replay protection.

## 5. Registry state and transition rules

For each one_id, the registry stores:
- current_revision
- current_document_hash
- current signed document
- append-only transition/event history
- consumed request_id values and their statement hashes
- observed conflicting candidates for audit/quarantine

Genesis registration:
- Verify the ONE ID document signature and schema.
- Require revision 1 and no transition proof.
- Atomically create the identity only if one_id is not already registered.
- A second different genesis document for the same one_id is a conflict, never an overwrite.

Transition commit:
1. Begin a serializable/atomic transaction.
2. Load the current registry revision and document.
3. Require candidate revision = current revision + 1.
4. Require candidate previous_document_hash = current document hash.
5. Verify the candidate document and transition using ONE ID Core rules.
6. For threshold recovery, require request_id not previously consumed and ensure the request statement matches the candidate transition and its approvals.
7. Record candidate, transition, and consumed request_id atomically.
8. Commit only if all checks succeed.

A stale revision, skipped revision, reused request_id, invalid quorum, mismatched previous hash, or competing candidate MUST be rejected or quarantined. Never use last-write-wins for identity state.

## 6. Fork handling and distributed consistency

Two valid candidates for the same one_id and same previous revision constitute a fork, even if each has a valid signature. Nodes MUST:
- retain both candidates as evidence;
- stop automatic advancement for that identity;
- request independent registry-peer reconciliation;
- apply the network's separately specified consensus/finality rule;
- never silently select the candidate with the latest timestamp.

A production Registry SHOULD use a deterministic replicated state machine with quorum-based finality, authenticated peer replication, anti-entropy synchronization, and a public audit log. The consensus protocol, validator membership, network partition behavior, and finality thresholds are deliberately not fixed by this 0.1 baseline.

## 7. Replay protection

Replay protection is stateful and durable:
- request_id uniqueness is enforced by a persistent unique constraint;
- request_id consumption and identity revision advancement occur in one atomic transaction;
- approvals are bound to request_id, previous hash/revision, replacement key, and expiry;
- duplicate guardian_id approvals are invalid;
- approval signatures cannot be transplanted to another identity or recovery request;
- registries retain consumed request identifiers for at least the lifetime of the identity and its audit history.

A stateless signature verifier alone cannot prevent replay.

## 8. Suggested HTTP API (informative)

- `POST /v1/guardians/enroll`
- `GET /v1/guardians/{guardian_id}`
- `POST /v1/one-ids` — register genesis document
- `GET /v1/one-ids/{one_id}` — fetch current document and revision
- `GET /v1/one-ids/{one_id}/history`
- `POST /v1/one-ids/{one_id}/recovery-requests`
- `POST /v1/one-ids/{one_id}/recovery-approvals`
- `POST /v1/one-ids/{one_id}/transitions`
- `GET /v1/recovery-requests/{request_id}`

Transport authentication does not replace object-level signatures. Implementations MUST validate signed payloads regardless of transport.

## 9. Storage and privacy

Private controller and guardian keys MUST remain under their respective owners' control and MUST NOT be stored in the public registry. Public identity documents, guardian approvals, and transition proofs may be replicated. Implementations SHOULD minimize personal data in public documents and SHOULD support encrypted off-chain profile data referenced by integrity hashes.

Registry writes require durable transactions. A SQLite reference adapter is suitable for tests and a single-node prototype only; it is not distributed consensus.

## 10. Required conformance tests

- duplicate genesis registration;
- stale and skipped revisions;
- invalid previous document hash;
- invalid guardian key or signature;
- duplicate guardian approvals;
- below-threshold approvals;
- expired and future-dated requests;
- request_id replay after restart;
- concurrent attempts to consume one request_id;
- two competing valid candidates and fork quarantine;
- guardian key rotation and retired-key rejection.

## 11. Security status and next work

This specification is a proposed 0.1 baseline. Before production use, complete: formal request schema and canonical test vectors; authenticated peer protocol; consensus/finality and fork resolution; guardian enrollment/rotation/revocation; durable distributed nonce registry; rate limiting and denial-of-service controls; key custody review; independent cryptographic and protocol audit; privacy review; and multi-implementation interoperability tests.
