# OCW Browser Messenger Integration

Status: the authenticated server API and the first browser discovery/conversation UI slice are
implemented. The browser UI can call exact ONE ID search and conversation-open endpoints when
a live API is configured and a ONE ID session is active. Message encryption and sending from
the browser remain disabled; this is not a production deployment.

## Implemented API surface

Every endpoint below is POST and requires:
- a valid ONE ID bearer session;
- OCWIdentity signed request proof binding method, exact path, body hash, timestamp and nonce;
- a fresh BFT quorum check before registry reads or side effects.

### Participant lookup

- `/v1/messaging/participants/search`
- Accepts an exact ONE ID only; it does not enumerate the registry or perform fuzzy name search.
- Returns the current signed public identity document from the BFT identity registry.

### Conversation opening

- `/v1/messaging/conversations/open`
  - Requires the authenticated sender and an exact recipient ONE ID.
  - Verifies both current identities against the BFT identity registry.
  - Returns a deterministic conversation identifier and the recipient's current
    BFT-published signed prekey bundle.
  - Does not persist a separate conversation database or create a plaintext server-side chat.

### Messaging keys

- `/v1/messaging/keys/publish`
  - Authenticated ONE ID may publish only its own signed X3DH prekey bundle.
  - The node obtains the current identity document from its BFT registry and submits the
    publication through the existing BFT prekey claim registry.
  - Publication is accepted only after matching BFT-finalized state is visible.
- `/v1/messaging/keys/get`
  - Retrieves the current BFT-published signed bundle and available one-time prekey IDs.
- `/v1/messaging/devices/list`
  - Returns public credentials for active devices from the current BFT device-registry projection.
  - The caller must name an exact ONE ID; no global device enumeration is exposed.
- `/v1/messaging/keys/claim`
  - Claims a one-time prekey through the existing BFT claim protocol, bound to the authenticated
    requester identity and the caller's claim signature.

The local `AgentMessagingKeyDirectory` is not used by these browser endpoints. The BFT
prekey registry is the source of truth.

### Encrypted messages

- `/v1/messaging/messages/send`
  - Requires an authenticated sender and a complete OCW Double Ratchet envelope.
  - Verifies current sender and recipient ONE IDs, active BFT device credentials and the sender
    device's Ed25519 envelope signature.
  - Rejects plaintext, mismatched device IDs, malformed binary fields and oversized ciphertext.
  - Persists the opaque envelope in the existing reliable delivery outbox.
  - Replicates it to at least two explicitly trusted P2P peers before returning accepted.
  - If quorum replication fails, the local durable outbox copy is retained and the API fails closed.
- `/v1/messaging/messages/sync`
  - Recipient-only access to unprocessed durable inbox entries for a sender/session/origin-node stream.
  - Recovers the stream from trusted P2P replicas before reading the local inbox.
  - Returns ciphertext envelopes, sequence numbers and hashes; it never decrypts messages.
- `/v1/messaging/messages/ack`
  - Requires a recipient-authenticated signed request and matching durable inbox sequence/hash.
  - Marks the inbox item processed idempotently on the serving replica after the client reports successful local handling.
  - Cross-node duplicate safety is additionally enforced by the existing device-local Ratchet receive marker; replication of processing acknowledgements across validators remains a follow-up.

Stream identifiers include the origin node to avoid multi-writer sequence collisions between
independent sending nodes. The recipient must retain the origin node identifier returned by
`messages/send` when syncing and acknowledging that stream.

## Architecture and security boundaries

- ONE ID identity and device status are read from the node's BFT-backed registries.
- Key publication and one-time prekey claims use the existing BFT prekey operations.
- Message delivery uses the existing P2P reliable delivery store and trusted validator peers.
- Server storage contains public signed prekeys and opaque ciphertext only.
- Private identity/device/X3DH/Ratchet keys and plaintext remain on the participant device.
- The API does not introduce a separate authoritative chat database.
- Fresh BFT state, current identities, active devices, signatures and replica quorum are
  mandatory; failures do not silently downgrade to local-only delivery.

## Not yet implemented / qualified

- The browser UI now calls the participant search and conversation-open endpoints using the
  existing ONE ID signed-request session. It keeps opened conversation metadata in tab memory
  only; it does not persist chat history.
- The Messenger composer remains disabled until browser-side X3DH/Double Ratchet encoding,
  device enrollment, and an encrypted local Ratchet vault are implemented and tested against
  the node protocol. No plaintext message is submitted by this UI.
- The sidebar currently lists conversations opened in the current tab only; durable conversation
  discovery/history and recipient-side automatic retrieval orchestration remain.
- The current sync endpoint reads the local node's durable replica inbox; automatic retrieval
  from another validator after a browser reconnect still needs end-to-end testing.
- No public production API endpoint, production TLS/DNS, or independent production validator
  deployment is available yet.
- These API changes do not constitute an independent cryptographic security audit.

## Browser discovery slice

The current UI provides:
- exact ONE ID lookup only; no global participant enumeration or fuzzy search;
- current signed identity display from the BFT registry;
- conversation opening that verifies both current identities and retrieves the recipient's
  BFT-published signed prekey bundle and active BFT device credentials;
- tab-memory-only conversation metadata;
- fail-closed behavior: message composer stays disabled until browser E2EE is qualified.

The static site still has apiBaseUrl unset by default. This UI does not create a public API
endpoint or make GitHub Pages a messaging server.

## Browser device enrollment

The browser identity vault now supports a distinct Ed25519 device signing key:
- generated locally in the secure browser context;
- signed by the active ONE ID controller under
  `OCW-ONE-ID-DEVICE-CREDENTIAL-V1\n`;
- private PKCS#8 material encrypted with PBKDF2-SHA-256 (310,000 iterations) and
  AES-256-GCM in the browser's IndexedDB device store;
- unlocked only into a non-extractable in-memory CryptoKey after the user re-enters
  the device-vault password;
- used to sign and verify the existing Ratchet envelope domain.

The authenticated endpoint `POST /v1/messaging/devices/enroll` verifies the controller
signature against the current BFT identity and submits `identity.device.enroll` to the
existing BFT consensus path. The API reports success only after the exact credential is
visible in the BFT device projection and fresh BFT quorum is re-confirmed. It does not
write a separate authoritative device database.

This device-signing foundation does not yet implement browser X3DH, X25519 prekey private-key
custody, the Double Ratchet state machine, or ChaCha20-Poly1305 interoperability. The
message composer therefore remains disabled. WebCrypto's Ed25519 support is not a substitute
for the complete messaging cryptographic suite.

## Required acceptance tests

1. Alice and Bob register distinct ONE IDs and sign in from separate browser contexts.
2. Alice publishes a signed prekey bundle; BFT replicas finalize and expose the same revision.
3. Alice retrieves Bob's bundle and claims one one-time prekey exactly once through BFT.
4. Alice sends a signed Double Ratchet ciphertext envelope; two trusted P2P peers durably
   replicate it before acceptance.
5. Bob syncs the matching stream, decrypts locally, and acknowledges the exact sequence/hash.
6. Repeated send and acknowledgement are idempotent; conflicting payload reuse is rejected.
7. Revoked devices, stale BFT state, invalid signatures and insufficient P2P quorum fail closed.
8. Browser reload restores encrypted Ratchet state and pending outbox without plaintext leakage.

## Deployment qualification

GitHub Pages is static and cannot host API routes, P2P delivery or BFT validators. Browser
integration can be tested locally against a configured HTTPS node. Real network use requires
operator-run node APIs, valid TLS/CORS, independent validators and end-to-end qualification.
No paid cloud resource is assumed.
