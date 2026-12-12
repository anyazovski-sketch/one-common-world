# OCW 0.1 — ONE ID P2P Network Layer

Status: proposed reference transport specification. This layer provides authenticated node-to-node transport and message handling. It does NOT implement global consensus, peer discovery trust, or Byzantine fault tolerance.

## 1. Scope

The P2P layer connects independently operated Guardian Nodes and Registry replicas. It transports signed, bounded messages and delegates identity validation and state changes to ONE ID Core and the distributed Registry adapter.

The initial Python implementation uses asyncio TCP with length-prefixed JSON frames. TLS is configurable. Production deployments MUST use TLS with certificate validation or an equivalent authenticated encrypted transport. Application-level Ed25519 signatures remain mandatory even when TLS is enabled.

## 2. Node identity and trust

Each node has an Ed25519 keypair. Its stable node identifier is:

`ocw-node:` + lowercase unpadded Base32(SHA-256(raw Ed25519 public key)).

A peer is trusted only when its node_id and public key are present in the local operator-managed trust pinset. Receiving a peer descriptor, address, or discovery announcement MUST NOT automatically establish trust. Trust onboarding and key rotation require an independently authenticated process.

The transport is permissionless at the discovery layer but authenticated at the message layer: any node may announce an endpoint, but only pinned peers may submit accepted messages.

## 3. Wire framing

Each TCP frame is:

- 4-byte unsigned big-endian payload length;
- exactly that many UTF-8 JSON bytes.

Maximum frame size: 1 MiB. Zero-length and oversized frames MUST be rejected. Implementations MUST reject malformed JSON, duplicate object member names, non-JSON numeric constants, and integers outside the interoperable safe-integer range.

## 4. Signed envelope

Every message contains exactly:

- protocol: `ocw-p2p`
- protocol_version: `0.1.0`
- message_id: random unpadded base64url identifier with at least 128 bits entropy
- sender: stable node identifier
- sender_public_key: raw Ed25519 public key, base64url without padding
- sent_at: RFC 3339 UTC timestamp
- message_type: supported message name
- payload: JSON object
- signature: Ed25519 signature, base64url without padding

Signature preimage:

`UTF8("OCW-P2P-ENVELOPE-V1\n") || RFC8785_JCS(envelope_without_signature)`.

Receivers MUST verify the sender key derives the sender node_id, matches the locally pinned key, and verifies the signature. Messages outside the allowed clock window (180 seconds in the reference implementation) MUST be rejected. Message IDs MUST be durably unique per sender; replay state must survive process restart.

## 5. Initial message types

- `ping`: liveness and protocol version.
- `identity.publish`: submit a signed ONE ID document or adjacent transition to a Registry peer.
- `identity.get`: retrieve the current locally accepted document for a ONE ID.
- `recovery.request`: ask a configured Guardian Node to validate and sign a recovery request.
- `recovery.approval`: relay a guardian approval to another peer; relaying is not quorum validation.

Unknown message types MUST be rejected. Payloads are validated by the relevant application component, not merely by transport signature.

## 6. Request/response behavior

The reference transport uses one request and one signed response per TCP connection. The response is itself a signed envelope with message_type ping and payload fields:
- in_reply_to: original message_id on success;
- ok: boolean;
- result: operation result on success;
- error and bounded message: failure information.

Clients MUST verify the response signature and ensure in_reply_to matches the request. A peer response cannot override local Registry validation.

## 7. Replication and conflict behavior

P2P transport can relay candidate documents and retrieve a peer's current document. It does not declare a candidate globally final.

A Registry MUST apply the transition rules in OCW-0.1-DISTRIBUTED-INFRASTRUCTURE:
- only adjacent revisions;
- verify previous document hash and transition proof;
- atomically consume recovery request IDs;
- reject stale, skipped, or replayed transitions;
- quarantine competing valid candidates rather than use last-write-wins.

The current reference adapter is SQLite and single-node. A multi-node deployment MUST add a separately specified consensus/finality protocol, quorum rules, membership governance, partition behavior, and fork resolution before claiming one globally agreed current revision.

## 8. Discovery and topology

The first implementation uses manually configured seed peers and a local trust pinset. Future discovery may use signed peer advertisements, DNS seeds, or DHT-like lookup, but discovery results are untrusted hints only.

Nodes SHOULD maintain multiple independent peers and SHOULD avoid a topology where one operator or network provider can isolate the entire registry. Implementations SHOULD use bounded connection pools, exponential backoff, rate limits, and per-peer quotas.

## 9. Security requirements

- Keep private node and guardian keys under operator control.
- Use TLS in production; do not expose plaintext TCP to untrusted networks.
- Pin peer keys; never trust a public key merely because it arrived in a signed self-description.
- Enforce frame limits, timeouts, message type allowlists, and durable replay protection.
- Do not leak stack traces, private keys, or sensitive profile data in error responses.
- Treat all peer payloads as untrusted until application-level validation succeeds.
- Do not interpret transport authentication as proof of a human or AI participant's real-world identity.
- A compromised trusted peer can still submit malformed or abusive traffic; rate limiting and operational monitoring remain necessary.

## 10. Reference implementation

File: `node/src/ocw_node/p2p.py`.

The implementation provides signed envelopes, deterministic node IDs, pinned peer verification, bounded length-prefixed TCP framing, persistent per-sender message replay protection, async request/response, basic identity publish/get, guardian recovery request forwarding, and broadcast helper.

The reference uses an operator-supplied SSL context. If none is provided, the transport is plaintext and suitable only for local tests or trusted development networks. It is not production-ready without TLS, key provisioning, peer discovery, consensus, monitoring, and independent security review.

## 11. Conformance tests and next work

Tests cover signature verification, tampering, untrusted peer rejection, two-node ping, identity document replication, and durable replay rejection.

Next:
1. signed peer descriptors and authenticated peer enrollment/rotation;
2. TLS certificate provisioning and mutual-auth deployment profile;
3. peer discovery and health monitoring;
4. replication anti-entropy and bounded gossip;
5. consensus/finality and fork-resolution protocol;
6. integration tests across independent implementations and network partitions.
