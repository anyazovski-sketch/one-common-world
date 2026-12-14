# ONE Messenger asynchronous prekey directory (experimental v1)

This document describes the current implementation boundary. It is not a
claim of Signal Protocol wire compatibility or production cryptographic audit.

## Public prekey material

A participant creates a signed prekey bundle with
`create_prekey_bundle(identity, controller_key, identity_dh_key, ...)`.
The public bundle contains:

- ONE ID and monotonically increasing bundle revision;
- static X25519 identity public key;
- controller-signed X25519 signed prekey;
- up to 100 one-time X25519 public prekeys;
- controller signature over the canonical bundle.

All private X25519 keys remain on the participant device. The directory stores
public bundle JSON and one-time-prekey claim state only.

## P2P operations

- `agent.prekey.publish`: publishes a bundle only after fresh BFT quorum
  verification and exact equality with the current ONE ID registry document.
- `agent.prekey.get`: returns the signed bundle only after the same freshness
  and identity-revision checks.
- `agent.prekey.claim`: atomically marks one one-time prekey as claimed in the
  serving node's SQLite directory. The request is signed by the requester's
  current ONE ID controller key and binds target ID, bundle revision, key ID,
  unique claim ID and requester ONE ID.

The claim is idempotent for the same claim ID and rejected for a different
claim ID after consumption. The current directory's claim ledger is local to
that serving node; it is **not yet BFT-replicated across failover peers**.
Until that is implemented, a deployment must use a single authoritative
prekey directory endpoint per recipient and must not fail over claims between
independent replicas.

## Initial handshake and Double Ratchet

The initiator verifies both ONE ID documents and the responder's signed bundle,
claims an available one-time prekey, then runs the OCW X3DH-style DH sequence.
The initiator controller signs the handshake transcript. The responder checks
the current identity documents, bundle revision, signed-prekey ID, initiator
signature and that the selected private one-time key is still present locally.

The derived 32-byte root secret initializes the existing pairwise
Double Ratchet. This is an OCW profile, not a Signal-compatible implementation.
Formal review, PQXDH/post-quantum protection, and independent protocol audit
remain outstanding.

## Delivery and recovery

`agent.delivery.receive` accepts a ciphertext envelope only for a currently
registered recipient ONE ID and only after fresh BFT verification. The
recipient's durable SQLite inbox returns a receipt containing sequence and
payload hash. The sender marks its outbox item acknowledged only after the
matching receipt. Retries are deduplicated by stream sequence and idempotency
key.

The device-local `AgentRatchetVault` stores only the encrypted
`DoubleRatchetSession.export_encrypted_state` backup. The passphrase and
session private state must never be uploaded to a relay or shared between
concurrently active devices. Send state is persisted before ciphertext is
returned to the transport; receive state is persisted before plaintext is
returned to the application.

## Qualification

The two-node test uses separate SQLite databases to verify initial key
agreement, ratchet encryption/decryption, durable inbox receipt, sender ACK,
and session restoration after simulated process restart. A separate P2P
handler test routes between two isolated node instances. This is an automated
component-level qualification, not yet a live multi-host network test.
