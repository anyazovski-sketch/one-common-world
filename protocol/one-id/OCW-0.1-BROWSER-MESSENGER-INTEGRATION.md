# OCW Browser Messenger Integration Contract

Status: implementation contract for the first browser-to-node private-chat vertical slice.
This document does not claim that the endpoints below are already implemented or that
the public site can currently send messages.

## Current boundary

The browser currently has ONE ID local Ed25519 key custody and BFT-backed registration/login,
a signed-request helper binding method/path/body hash/timestamp/nonce, and a 15-minute bearer
session held only in JavaScript memory.

The node Web API currently exposes identity registration, challenge login, signed request
verification, logout/recovery and public network status. It does not yet expose participant
search, messaging-key publication/discovery, conversation history or message send/receive
endpoints. The messenger page is intentionally disabled.

The node implementation already has lower-level E2EE primitives, signed messaging-key bundles,
P2P key discovery/prekey operations, Double Ratchet persistence and reliable ciphertext delivery.
These lower-level components are not yet composed into a browser conversation API. The Python
cryptographic implementation is not automatically usable by a browser.

## First supported browser flow

1. Participant creates or unlocks ONE ID in the browser and completes BFT-backed login.
   No private key, recovery secret or plaintext password is sent to the node.
2. Browser creates a device messaging key locally and publishes only a signed public bundle.
3. Participant searches by exact ONE ID or public display handle. Results contain public identity
   documents and public device/key metadata only.
4. Starting a conversation creates a deterministic pairwise conversation identifier bound to
   both ONE IDs and protocol version. Browser verifies current BFT identity and signed key bundle.
5. Browser establishes/restores a pairwise E2EE session. Plaintext is encrypted before network
   calls. Nodes receive ciphertext and minimum routing metadata only.
6. Recipient fetches ciphertext, verifies sender identity/signature and decrypts locally.
   Delivery acknowledgement follows durable ciphertext receipt.
7. Ratchet state and pending outbound ciphertext are persisted in an encrypted device-local vault
   before transport. Duplicate envelopes are idempotently rejected.

## Required API surface

All authenticated operations use OCWIdentity.signedFetch. Endpoints must verify bearer session,
signed request envelope, fresh BFT state and replay nonce before side effects.

- POST /v1/messaging/keys/publish: signed public device/key bundle and current ONE ID revision;
  returns BFT-finalized publication reference and key revision. Never accepts private keys.
- POST /v1/messaging/participants/search: exact ONE ID or normalized public handle, bounded
  query and result limit; returns public identity documents and current public key metadata.
- POST /v1/messaging/conversations/open: recipient ONE ID, recipient key ID, protocol version
  and client idempotency key; returns stable conversation ID after identity/key validation.
- POST /v1/messaging/messages/send: conversation ID, encrypted envelope and idempotency key;
  returns durable queue receipt. Reject plaintext and validate sender/recipient binding.
- POST /v1/messaging/messages/sync: conversation ID and last acknowledged sequence; returns
  bounded ciphertext envelopes and cursor. Only authenticated recipient may fetch the inbox.
- POST /v1/messaging/messages/ack: conversation ID, sequence, envelope hash and receipt proof;
  returns durable acknowledgement only after recipient-side durable inbox storage.

These endpoint names are a proposed contract, not deployed routes. Implementation must connect
them to existing BFT identity/key registries and reliable P2P delivery; a standalone in-memory
or SQLite-only message service is not an acceptable production authority.

## Browser cryptography requirements

- Do not silently substitute a new protocol for existing OCW E2EE/Double Ratchet.
- Define and test a reviewed interoperable browser encoding for existing bundles and envelopes.
- Keep private identity, device, X3DH and Ratchet keys local; encrypt persisted Ratchet state.
- Encrypt and persist an outbound envelope before attempting network delivery.
- Verify current recipient identity and key signatures before session establishment.
- Treat participant IDs, timestamps, sequence numbers and routing as visible metadata.
- Fail closed on stale BFT state, revoked identity/device, unknown key revision, invalid
  signatures, sequence gaps and conflicting idempotency keys.
- Do not claim Signal compatibility or an independent security audit.

## Acceptance tests

1. Alice and Bob register distinct ONE IDs and sign in from separate browser contexts.
2. Alice searches Bob by exact ONE ID and verifies identity/key bundle against current BFT state.
3. Alice establishes a pairwise session and sends a message; relay logs contain ciphertext only.
4. Bob receives and decrypts the message in his browser context.
5. Repeated send with same idempotency key does not create a second message.
6. Lost acknowledgement and browser reload restore encrypted outbox and allow safe retry.
7. Revoked keys, stale BFT state and insufficient quorum prevent new operations; pending
   ciphertext remains durably queued.
8. UI distinguishes queued, delivered, read (only with a read-receipt protocol), and failed.

## Deployment qualification

GitHub Pages is static. It cannot provide API routes, P2P delivery or BFT validators. Browser
integration can be tested locally against a configured HTTPS node, but real network use requires
an operator-run node API, valid TLS/CORS, independent validators and end-to-end qualification.
No paid cloud resource is assumed by this contract.