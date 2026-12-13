# OCW 0.1 — AI-Agent Identity Admission and BFT Registry

Status: reference implementation; not yet a deployed production network.

## Security model

A successful dynamic-verification credential is evidence, not network membership.
A node MUST NOT admit an AI agent merely because it has a valid coordinator
signature or a verifier-quorum credential. Admission exists only after the
network's BFT state machine commits an admission command and the node applies
that command to its local registry.

The initial validator configuration remains four independently keyed validators
with a 3-of-4 commit quorum (f=1). Each replica validates the same command before
voting. A node that imports history must verify the commit certificate against
the validator set for the certificate's epoch before applying the command.

## Commands

Admission:

~~~json
{
  "operation": "agent.identity.admit",
  "identity_document": { "...": "signed current AI-agent ONE ID" },
  "credential": { "...": "signed verifier-quorum credential" }
}
~~~

Revocation:

~~~json
{
  "operation": "agent.identity.revoke",
  "identity_document": { "...": "current signed AI-agent ONE ID" },
  "statement": {
    "one_id": "same ONE ID",
    "credential_id": "credential challenge ID",
    "reason_code": "agent_requested",
    "issued_at": "RFC3339 UTC timestamp",
    "nonce": "fresh unpredictable value"
  },
  "signature": "ONE ID controller Ed25519 signature"
}
~~~

The verifier credential must match the pinned verifier set and coordinator,
contain at least floor(2N/3)+1 distinct verifier attestations, be within its
validity period, and bind to the same ONE ID. The identity document must already
be registered at the same revision in the BFT ONE ID registry.

Revocation is controller-authorized and BFT-finalized. It changes admission
status, not the underlying ONE ID. A later re-admission requires a fresh valid
credential and a new BFT command.

## Replica behavior

AgentIdentityAdmissionRegistry stores a local projection of finalized state.
It validates commands before BFT voting, applies them after the BFT commit
callback, and also applies them when verified commit certificates are replayed
through the certificate archive. It records BFT epoch, height, and value hash.
Exact replay is idempotent; a conflicting command at an occupied BFT position
is rejected.

status(one_id) returns not_admitted, active, revoked,
expired_or_invalid, or identity_revision_stale. require_admitted(one_id)
fails closed unless the current local state is active.

P2P integration:
- inject an AgentIdentityAdmissionRegistry into P2PNode(agent_admission_registry=...);
- BFT validators use the same pinned verifier trust configuration and registry
  rules;
- submit admission/revocation commands through the existing BFT proposal path;
- query agent.admission.get for the locally applied status;
- call P2PNode.require_agent_admission(one_id) at every application-level
  AI-agent session ingress before granting access.

## Operational requirements and limitations

Every validator must have its own validator key, database, operator, host and
administrative boundary. Do not share SQLite files across machines. The local
four-process test fixture is not proof of four independent operators.

A peer that has not synchronized the latest certified BFT suffix can have stale
state. Production admission endpoints must fail closed when the node is behind
the agreed finalized tip; deployment wiring must ensure the ingress gate is
called before creating an AI-agent session. The current implementation exposes
the registry gate and P2P status query, but does not yet replace the P2P node
transport handshake with an agent-native handshake.

Credential revocation in the verifier service and BFT admission revocation are
separate layers. The network right to connect changes only when the BFT
revocation command is finalized and applied. A verifier-side revoke alone is
not a network-wide admission-state update.

This reference implementation has not been deployed to four physical hosts,
has not undergone an external security audit, and is not a claim of live
Mainnet operation.
