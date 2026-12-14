# OCW Browser Messenger Integration

Status: browser X3DH/Double Ratchet, BFT one-time-prekey claims, handshake transport,
recipient inbox discovery, encrypted local Ratchet persistence and ciphertext delivery are
implemented. The local four-process qualification runtime can now expose this authenticated
browser API on loopback. A physical two-browser run against a locally started cluster remains
pending; GitHub Pages still has no public API endpoint and this is not a production deployment.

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
- `/v1/messaging/handshakes/send`
  - Accepts a controller-signed X3DH transcript, a matching signed one-time-prekey claim, and
    active sender/recipient BFT device credentials.
  - Verifies the transcript against the current recipient identity and BFT-published bundle,
    finalizes the OPK claim through the existing BFT prekey operation, then stores the opaque
    handshake transcript in the existing reliable delivery queue and requires two trusted P2P
    replica receipts before reporting acceptance.
  - The same stable `claim_id` makes a retry idempotent if BFT finality succeeded but delivery
    was interrupted; the endpoint does not claim delivery until the P2P replication threshold is met.

The local `AgentMessagingKeyDirectory` is not used by these browser endpoints. The BFT
prekey registry is the source of truth.

### Encrypted messages

- `/v1/messaging/handshakes/send` is the first-message transport; the X3DH transcript is
  stored as an opaque control payload in the same private-chat P2P stream, not in a separate chat DB.
- `/v1/messaging/messages/send`
  - Requires an authenticated sender and a complete OCW Double Ratchet envelope.
  - Verifies current sender and recipient ONE IDs, active BFT device credentials and the sender
    device's Ed25519 envelope signature.
  - Rejects plaintext, mismatched device IDs, malformed binary fields and oversized ciphertext.
  - Persists the opaque envelope in the existing reliable delivery outbox.
  - Replicates it to at least two explicitly trusted P2P peers before returning accepted.
  - If quorum replication fails, the local durable outbox copy is retained and the API fails closed.
- `/v1/messaging/messages/inbox`
  - Lists only unprocessed private-chat stream descriptors addressed to the authenticated ONE ID.
  - Merges local inbox streams with stream discovery from explicitly trusted P2P replicas; current
    sender and recipient ONE ID documents are checked before exposing a stream descriptor.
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
- Browser X3DH and the Double Ratchet implementation now exist in a locally bundled,
  pinned libsodium.js 0.8.4 Sumo dependency. X25519, HMAC-SHA256 and IETF ChaCha20-Poly1305
  are provided by libsodium; HKDF-SHA256 and Ed25519 signatures use WebCrypto.
- Browser-generated X3DH identity, signed-prekey and one-time-prekey private material is
  encrypted in IndexedDB using PBKDF2-SHA-256 (310,000 iterations) and AES-256-GCM.
  The signed public bundle is published through the existing BFT prekey registry after
  device enrollment.
- The browser now persists Ratchet state, skipped keys, prekey secrets, pending handshake claims,
  encrypted outbox envelopes and processed-inbox markers in the encrypted device vault. A vault
  commit failure rolls the in-memory Ratchet session back; plaintext is not stored.
- The browser lifecycle now connects signed X3DH initiation, BFT OPK claim, P2P handshake delivery,
  recipient inbox-stream discovery, local X3DH response, Double Ratchet send/receive, and durable
  acknowledgements. The composer is enabled only after a device is unlocked and the X3DH handshake
  has been confirmed delivered.
- Conversation metadata and visible message history still live only in the current tab; durable
  conversation history and background/push retrieval are not implemented. Incoming messages are
  retrieved when the participant presses “Обновить сообщения”.
- The current prekey registry stores one bundle per ONE ID rather than a device-scoped bundle.
  Handshake delivery therefore fails closed unless each participant has exactly one active device.
  Multi-device routing and key publication must be implemented before enabling multiple devices.
- A deterministic two-ONE-ID browser integration test covers claim signatures, X3DH agreement,
  Ratchet exchange, encrypted-state restoration and ciphertext-only persistence. It uses test
  identities and an in-memory queue; it is not a live independent-node or production-network test.
- No public production API endpoint, production TLS/DNS, or independent production validator
  deployment is available yet. A live Alice/Bob test requires two registered ONE IDs, one enrolled
  device each, and a reachable HTTPS API backed by the deployed BFT/P2P nodes.
- These API changes do not constitute an independent cryptographic security audit.

## Browser discovery slice

The current UI provides:
- exact ONE ID lookup only; no global participant enumeration or fuzzy search;
- current signed identity display from the BFT registry;
- conversation opening that verifies both current identities and retrieves the recipient's
  BFT-published signed prekey bundle and active BFT device credentials;
- local device enrollment and unlock, with encrypted X3DH and Ratchet vault restoration;
- explicit X3DH initiation, recipient inbox refresh, encrypted send, and retry of durable outbox items;
- composer activation only after BFT-claimed X3DH delivery and a locally persisted Ratchet session.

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

The browser now generates a signed X3DH bundle after BFT device enrollment and publishes
the public bundle through `POST /v1/messaging/keys/publish`. Private X25519 identity, signed
prekey and one-time-prekey material is encrypted locally in a separate IndexedDB vault record.
The controller signing operation remains inside the active ONE ID session; private controller
and device signing keys are not sent to the server.

## Browser cryptography and interoperability

The browser crypto module is bundled locally for GitHub Pages; it does not load cryptographic
code from a runtime CDN. Direct dependencies are pinned to `libsodium-wrappers-sumo` and
`libsodium-sumo` 0.8.4. The build pins esbuild 0.25.12.

The browser implementation follows the existing OCW Python profile:
- X25519 prekey key generation and DH via libsodium;
- signed prekey bundle and X3DH handshake transcript using the current ONE ID controller
  Ed25519 key;
- X3DH HKDF-SHA-256 context and domain separation matching `agent_x3dh.py`;
- Double Ratchet initial root/chain derivation, HMAC-SHA-256 chain steps, DH root steps,
  skipped-message key handling and envelope format matching `agent_double_ratchet.py`;
- ChaCha20-Poly1305-IETF authenticated encryption via libsodium;
- canonical JSON authenticated data and Ed25519 device envelope signatures via WebCrypto.

The web UI CI checks Python-originated known-answer vectors for X25519, X3DH HKDF,
ChaCha20-Poly1305, Ratchet initial material and chain steps. It also checks a Python-signed
X3DH bundle/transcript and a Python-generated Double Ratchet envelope in the browser, plus
browser-side X3DH initiator/responder agreement and bidirectional Ratchet/DH rotation.

These tests establish implementation interoperability for the covered vectors and flows;
they are not a formal protocol proof, a Signal compatibility claim, or an independent
security audit. The Ratchet state is still in memory in the browser and must be encrypted
and durably committed before message send/receive is enabled.

## Required acceptance tests

1. Alice and Bob register distinct ONE IDs and sign in from separate browser contexts.
2. Alice publishes a signed prekey bundle; BFT replicas finalize and expose the same revision.
3. Alice retrieves Bob's bundle, signs a claim request, and the node finalizes the one-time prekey claim through BFT before queueing the X3DH transcript.
4. Bob discovers the incoming stream through the recipient-only inbox endpoint and processes the X3DH transcript locally. Alice then sends a signed Double Ratchet ciphertext envelope; two trusted P2P peers durably replicate it before acceptance.
5. Bob syncs the matching stream, decrypts locally, and acknowledges the exact sequence/hash.
6. Repeated send and acknowledgement are idempotent; conflicting payload reuse is rejected.
7. Revoked devices, stale BFT state, invalid signatures and insufficient P2P quorum fail closed.
8. Browser reload restores encrypted Ratchet state and pending outbox without plaintext leakage.

## Deployment qualification

GitHub Pages is static and cannot host API routes, P2P delivery or BFT validators. Browser
integration can be tested locally against a configured HTTPS node. Real network use requires
operator-run node APIs, valid TLS/CORS, independent validators and end-to-end qualification.
No paid cloud resource is assumed.
