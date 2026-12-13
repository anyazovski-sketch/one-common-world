# OCW-0.1 — Public Join Gateway

Status: TLS-only HTTP gateway, durable request/approval storage, validator quorum checks, and a BFT-finalized observer-node registry are implemented as library components. They are not yet deployed as a public service.

## Security and admission rules

- The gateway requires a verified Genesis-pinned bootstrap manifest.
- The HTTP listener refuses non-TLS connections and requires a server SSLContext configured for TLS 1.2 or newer.
- Request bodies are bounded; chunked transfer encoding is rejected.
- Join requests must carry a valid Ed25519 signature, match the exact network, Genesis and bootstrap-manifest hash, and be fresh.
- Request IDs and nonces are stored under durable SQLite uniqueness constraints. Re-submission is rejected, including after process restart.
- Validator approvals sign the exact join-request digest. Each current pinned validator may approve or reject only once.
- For four pinned validators the default BFT-style approval quorum is 3. Any explicit rejection blocks handoff.
- Only the observer role is supported. A join request cannot add a validator or change the validator set.
- The BFT replica registry validates the request and quorum again before voting. It updates its local admitted-node projection only from the BFT finalized-application callback. A proposed or merely submitted command is not admission.

## HTTP endpoints

All endpoints require HTTPS:

- `GET /healthz` — minimal TLS-protected listener and SQLite availability check; does not report BFT health.
- `POST /v1/joins` — submit signed join request; returns 202 and a pending request ID.
- `GET /v1/joins/{request_id}` — read status and validator review state.
- `POST /v1/joins/{request_id}/approvals` — add a signed validator approval or rejection.
- `POST /v1/joins/{request_id}/submit` — after quorum, hand the command to the configured BFT submitter.

The gateway has no anonymous approval authority. Validator approvals must be signed by keys pinned in the current validator set. Deployment should additionally place the gateway behind a rate-limiting reverse proxy/WAF and monitoring; the core listener has bounded bodies and timeouts but does not implement a distributed rate limiter.

## Library wiring

Create the gateway store and BFT admission registry with the exact same verified manifest and active validator public-key pinset:

```python
store = PublicJoinStore("state/public-join.sqlite")
node_registry = BFTNodeAdmissionRegistry(
    "state/bft-node-admission.sqlite", manifest, validator_public_keys, quorum=3
)
node = P2PNode(
    ...,
    consensus_engine=consensus,
    network_node_registry=node_registry,
)
```

The BFT submit callback must target the current BFT leader and use the next proposal height. The P2P helper performs the same command validation as any other BFT proposal:

```python
async def submit_to_leader(command):
    return await leader_node.submit_network_node_admission(next_height, command)

gateway = PublicJoinGateway(
    store, manifest, validator_public_keys, quorum=3,
    bft_submitter=submit_to_leader,
)
server = await gateway.start("0.0.0.0", 18770, tls_server_context)
```

Configure `tls_server_context.minimum_version = ssl.TLSVersion.TLSv1_2` and load a valid certificate/key before exposing the listener. Keep private validator keys outside the gateway process wherever possible; validator operators should sign approvals using their own controlled tooling.

The callback's `submitted` result means the leader accepted the proposal into the BFT engine. It does not mean the command is finalized. The gateway reports `admitted: true` only if its submitter explicitly returns `status: finalized`; normal P2P helper returns `submitted`. The authoritative admission state is the BFT registry after commit.

## BFT command and replica behavior

- Command: `network.node.admit`.
- Exact signed join request and approval quorum are included in the command.
- Each validator independently verifies the join signature, request digest, distinct current validator approvals, quorum, observer-only role, and command hash before voting.
- Finalized commands are applied idempotently; conflicting commands at the same BFT position are rejected.
- The registry exposes a local `status(node_id)` projection.
- Validator promotion is deliberately excluded. It requires a separate governance-approved validator epoch transition with independent operator/infrastructure qualification and the existing validator activation procedure.

## Current limitations

- The gateway is a library server, not a deployed DNS/TLS endpoint. No public host, certificate, or paid cloud resource has been created.
- The operator must supply a verified manifest, active validator key pinset, BFT registry, and leader-aware submit callback.
- The sample callback must obtain the actual next BFT height and current leader from the runtime; it must not guess or reuse a height.
- The gateway SQLite database is durable local state, not itself replicated consensus state. BFT finalized state is the authoritative admission record; production operators must configure backups and recovery.
- No independent four-host deployment or external security audit has been performed.
