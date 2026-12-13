# OCW 0.1 — Native AI-Agent P2P Handshake and BFT Freshness

Status: implementation and automated integration tests; not a deployed Mainnet.

## Native handshake

AI agents connect to a node without being pre-pinned as ordinary infrastructure
peers. The agent sends a controller-signed handshake containing:
- its signed AI-agent ONE ID document and revision;
- target node ID (prevents cross-node relay);
- random 256-bit nonce and unique message ID;
- UTC issue timestamp (60-second acceptance window).

The node validates the ONE ID signature, participant type, controller signature,
target binding, timestamp, and durable single-use nonce. A human ONE ID cannot
use the AI-agent handshake endpoint. The node's signed response is checked by
the client against the node's pinned Ed25519 public key. Configure TLS for
network deployments.

## Admission checks

Before confirming the connection, the node:
1. Confirms the presented ONE ID is exactly the current BFT-registered document.
2. Confirms the BFT admission registry says the AI agent is active and its
   verifier credential remains valid.
3. Reads its own latest archived BFT commit certificate.
4. Queries the configured validator peers over authenticated P2P.
5. Requires its own (epoch, height, value_hash) to match at least the active
   validator quorum's reported tip. With the four-validator / f=1 configuration,
   this means at least three matching validator reports.

If the local node is behind, cannot reach a quorum, lacks a verified local tip,
or sees inconsistent state, it fails closed and refuses the handshake. The node
does not trust an unauthenticated height claim: peer reports arrive in signed
P2P envelopes from pinned validator keys and include the actual commit
certificate. Each certificate's PREPARE and COMMIT quorum signatures are
verified against the active validator set, and the reported tip must exactly
match the certified epoch, height, and value hash.

## P2P endpoints and helpers

- consensus.tip.get: returns the peer's latest locally archived certified tip.
- P2PNode.require_fresh_bft_state(): verifies quorum agreement with local tip.
- P2PNode.authenticate_agent_connection(identity_document): enforces current
  identity, active BFT admission, and fresh state.
- create_agent_handshake_request(...): constructs controller-signed request.
- verify_agent_handshake_request(...): verifies target, timestamp and signature.
- connect_ai_agent(...): client-side TCP/TLS handshake helper.

The signed response contains admitted, ONE ID/revision, admission evidence,
and the matching BFT epoch/height/hash plus validator quorum.

## Scope and limitations

Freshness is checked at handshake time. Applications must still call their
session authorization gate for subsequent privileged actions, and should
revalidate after reconnects, credential expiry, validator epoch changes, or
revocation events. The handshake does not create an always-on global session
revocation channel.

Cross-epoch continuity is checked against the trusted genesis validator set.
For every rotation, the node verifies the sequential transition certificate and
the old-set BFT commit anchor, confirms that the active validator set is exactly
the latest fully anchored set, and compares a canonical hash of the complete
anchored history with each responding validator. Missing transitions, anchors,
or a divergent epoch history cause admission to fail closed. A validator peer
that is offline can make admission unavailable if fewer than quorum responses
remain.

## Live session authorization and revocation

A successful native handshake is an authentication result, not a permanent
authorization grant. Applications must call
await P2PNode.authorize_agent_action(one_id, expected_credential_revision)
before each privileged action. This rechecks fresh BFT quorum state and the
current local BFT admission projection. Once a revocation command is BFT
committed and applied locally, subsequent authorization checks reject the
agent; an updated credential revision requires a new session authorization.
This is action-boundary revalidation, not an unsolicited push disconnect: an
application that does not invoke the guard must not treat a prior handshake
as indefinite authorization.

The code and CI integration fixture do not prove four independent operators,
hosts, networks, or hardware security boundaries. TLS certificates, production
validator keys, rate limiting, operational monitoring, and an external security
audit remain deployment requirements. No Mainnet node is started by these
changes.
