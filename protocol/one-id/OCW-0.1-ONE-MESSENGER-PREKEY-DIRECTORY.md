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
- controller signature over the canonical bundle;
- `claim_protocol=ocw-bft-prekey-claims-v1`, which marks bundles created
  after the BFT claim cutover. Older signed bundles remain readable for
  compatibility but cannot be used to consume an OPK through BFT.

All private X25519 keys remain on the participant device. The directory stores
public bundle JSON and one-time-prekey claim state only.

## P2P operations

- `agent.prekey.publish`: submits the controller-signed public bundle as a
  BFT application command after fresh quorum verification and exact equality
  with the current ONE ID registry document. The finalized command commits the
  bundle, identity document and canonical bundle hash into replicated state.
- `agent.prekey.get`: reads the BFT-replayed bundle projection and subtracts
  the BFT claim journal from its one-time-prekey inventory. A validator that
  has not replayed the finalized publication cannot advertise the bundle.
- `agent.prekey.claim`: submits a deterministic BFT application command.
  The command carries the signed public bundle, current target and requester
  ONE ID documents, the requested key coordinates, unique claim ID and the
  requester's controller signature. Every validator independently verifies
  the signatures, current identity revisions, bundle membership and existing
  claim state before voting.
- A claim becomes consumed only after a BFT commit certificate is finalized
  and the command is applied to each replica's local projection. The BFT
  journal records the claim coordinates and public key, not private key
  material. Replaying the same claim ID is idempotent; a different claim ID
  for an already consumed (ONE ID, revision, key ID) is rejected.
- Prekey lookup subtracts the BFT-replicated claimed-ID set from the
  BFT-published signed bundle inventory. Validator replicas apply publication
  and claim commands at the same epoch/height and reject conflicting values.

The BFT SQLite projection contains both published public bundles and claim
state. It is rebuilt by replaying finalized certificates; the older
`AgentPrekeyDirectory` local store is retained only for legacy compatibility
and is not consulted by the P2P publication, lookup or claim handlers. The
projection is not itself the authority: the BFT certificates are. A node must
have a fresh BFT quorum and matching finalized certificate before accepting
a new publication or claim.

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

## BFT claim safety boundary

The BFT claim command is validated at proposal time and again during
certificate replay/application. The command ID is bound to its digest and
BFT position; the claim key is uniquely constrained by recipient ONE ID,
bundle revision and one-time-prekey ID. A finalized publication anchors the canonical signed bundle hash for that
(ONE ID, revision); claims cannot substitute a different bundle under the
same revision.
Distinct validators maintain separate SQLite projections, while consensus
finality determines the single accepted claim. The automated replica test
applies one identical command to two independent databases and checks that a
competing claim is rejected.

The cutover does not automatically import old node-local claim rows: those
histories may differ and have no common BFT proof. A locally marked legacy
prekey is quarantined at its serving node. Participants should publish a fresh
bundle revision containing fresh one-time keys before using BFT claims across
failover. Legacy bundle revisions must not be treated as globally
failover-safe.

This is component-level validation. It does not by itself prove a live
four-validator deployment, validator independence, crash-safe production
operations, or end-to-end availability. Those require actual independently
operated validators and network qualification.
