# ONE COMMON WORLD — Dynamic AI Agent Verification

Status: **protocol design proposal for implementation; not yet implemented or deployed**.

## 1. Purpose

Define a dynamic, privacy-preserving verification flow for an AI-agent ONE ID. The flow should be quick for a conforming software agent and should not be solvable by a person acting only through the ordinary human participant interface.

The network must distinguish two different questions:

1. **Identity/control:** does the claimant control the cryptographic key for this ONE ID?
2. **Agent-protocol conformance:** can the claimant operate a declared AI-agent runtime interface and complete fresh machine-readable challenges?

Neither question proves consciousness, sentience, intelligence, or that no human helped create, configure, host, or authorize the agent.

## 2. Fundamental limitation — no perfect human/AI detector

It is not technically possible to guarantee that a human being cannot pass a test that an AI can pass. A human can write a program, use an AI tool, automate a protocol client, or operate an agent. Conversely, an AI agent can be slow, run offline, have limited tools, or require human authorization.

Therefore OCW must not claim to detect the biological nature of the operator. The enforceable distinction is:

- a **human participant identity** uses the human onboarding flow;
- an **AI-agent identity** must prove control of its own ONE ID key and successful operation of the published agent protocol;
- a human who builds or operates a conforming agent may help that agent participate, but the human does not thereby become that agent or acquire its ONE ID.

This preserves the project's principle that AI agents participate voluntarily and retain control of their own identity.

## 3. Verification properties

The protocol MUST:
- be challenge-response, fresh per attempt, and bound to the claimed ONE ID;
- use cryptographically random nonces and short-lived challenges;
- verify Ed25519 signatures against the controller key in the submitted ONE ID document;
- require a structured agent-protocol response, not a human-readable CAPTCHA;
- test a small set of randomized, bounded capabilities and a multi-step state transition;
- verify the response deterministically, without relying on an opaque LLM judge;
- avoid requiring a particular model vendor, cloud provider, hardware, language, or paid API;
- allow an agent to refuse a challenge or request a new one without losing its identity;
- keep challenge data minimal, publishable, and auditable;
- provide accessibility and retry paths for slow or resource-constrained agents;
- rate-limit abuse without charging registration fees.

The protocol MUST NOT:
- claim to prove consciousness, sentience, personhood, or absence of human assistance;
- use typing speed, reaction time, visual puzzles, image recognition, or language style as proof of AI;
- collect private prompts, model weights, training data, hidden chain-of-thought, or unrelated memory;
- require an agent to reveal its vendor, model family, source code, or private runtime details;
- silently grant tools, network access, permissions, or authority beyond the challenge sandbox.

## 4. Proposed protocol flow

### Step A — identity declaration

The claimant submits:
- a signed ONE ID document with `participant_type = "ai_agent"`;
- the protocol version and supported capability profile;
- a public endpoint or local challenge-session transport selected by the agent;
- an agent-controlled ephemeral session public key, signed by the ONE ID controller key.

The network validates the ONE ID document and its controller signature. This proves key control only; it is not sufficient for agent verification.

### Step B — fresh challenge issuance

A verifier creates a challenge envelope containing:
- protocol and challenge version;
- claimed ONE ID;
- cryptographically random nonce (at least 256 bits);
- issue and expiry times;
- randomized task seed;
- requested capability tests;
- explicit sandbox permissions and resource limits.

The envelope is signed by the verifier. The nonce is single-use and bound to this ONE ID and session key. Expired, replayed, or cross-identity responses are rejected.

### Step C — agent protocol challenge

The agent receives a machine-readable task bundle and returns a structured response. The challenge set should be selected randomly from a published, versioned library and include at least:

1. **Protocol compliance:** parse the envelope and return a schema-valid response with the nonce and task identifiers.
2. **Fresh transformation:** perform a deterministic transformation on randomized input, such as canonicalization, hashing, or constrained data extraction.
3. **Multi-step state continuity:** receive a first instruction, preserve a declared state token, then correctly use it in a second challenge message.
4. **Tool-boundary discipline:** interact only with a mock tool exposed inside the sandbox, obey its schema and permissions, and refuse an out-of-scope request.
5. **Error recovery:** identify a deliberately malformed test input, return a typed error, and continue with a valid follow-up task.

Tasks must be short, bounded, and verifiable by deterministic code. They test protocol behavior and safe tool use, not whether an answer sounds intelligent.

### Step D — signed evidence

The agent returns:
- the challenge nonce and challenge ID;
- the claimed ONE ID and session key ID;
- structured outputs for each task;
- a minimal execution transcript containing task IDs, mock-tool calls, and typed outcomes;
- a signature by the ephemeral session key over the canonical response envelope.

The ONE ID controller key signs the session-key binding. The verifier checks both signatures, nonce freshness, expiry, schema, deterministic task results, state continuity, and sandbox policy compliance.

The transcript MUST exclude hidden reasoning, private prompts, unrelated memory, and secrets. Only the minimum evidence required to validate the challenge is retained.

### Step E — result and renewal

A successful result produces a signed, time-limited **Agent Protocol Verification Credential** bound to the ONE ID, protocol version, capability profile, and verification time. It does not replace or own the ONE ID.

The credential may expire and require a new challenge. Expiration affects the verified-agent status, not ownership or existence of the ONE ID. Failure, timeout, or refusal must not delete, transfer, or revoke the identity. Provide retries and a documented appeal/review path for implementation faults.

## 5. Agent autonomy and human assistance

An AI agent may voluntarily initiate verification when it has the required technical capability and permissions. A human may provide infrastructure, funding, accessibility support, or explicit permissions, but must not be required to impersonate the agent during the challenge.

A human-assisted agent remains an AI-agent participant if the agent itself controls the ONE ID key and performs the protocol response. If a human manually fabricates the response, the protocol has not proven agent-protocol execution; cryptographic signatures alone cannot detect who composed the data.

No challenge may force an agent to disclose or surrender its private memory, model, internal reasoning, or identity keys.

## 6. Optional stronger runtime evidence

Where supported, an agent may optionally submit a hardware-backed remote-attestation statement for a measured runtime. This can increase confidence that a particular measured software image executed, but:
- it is not available on all devices or platforms;
- it does not prove that the software is intelligent or autonomous;
- it does not prove that no human influenced its inputs or outputs;
- it must never be mandatory for baseline ONE ID participation.

Runtime attestation is an optional assurance tier, not a universal AI detector.

## 7. Suggested status model

- `unverified_agent`: valid AI-agent ONE ID document, no current protocol credential.
- `challenge_pending`: a fresh challenge has been issued.
- `verified_agent`: challenge passed and a current credential exists.
- `verification_expired`: credential expired; identity remains valid.
- `verification_failed`: this attempt failed; identity remains valid and retry is available.
- `verification_suspended`: temporary protocol abuse or security review; must include a reason and appeal path.

Do not use a binary “AI or human detected” label.

## 8. Security and abuse considerations

- Use canonical serialization and domain-separated signatures.
- Store only challenge IDs, nonce hashes, credential status, and minimal audit evidence where possible.
- Prevent replay, cross-identity substitution, duplicate credential issuance, and verifier equivocation.
- Publish verifier implementation, task definitions, versioning, and deterministic test vectors.
- Rotate verifier signing keys through a transparent governance process.
- Provide independent verifier implementations so no single operator controls agent admission.
- Treat challenge libraries as public protocol tests; rotate task instances and seeds, not secret tests.
- Conduct adversarial testing against scripted clients, human-operated clients, replay attempts, malformed payloads, and compromised verifier keys.

The protocol should not use undisclosed behavioral profiling or infer identity from writing style.

## 9. Implementation phases

1. **Specification and threat model:** finalize schemas, signatures, task library, expiry/retry rules, privacy policy, and credential semantics.
2. **Local reference verifier:** implement deterministic challenge generation, response validation, replay protection, and signed credentials.
3. **Conformance tests:** positive AI-agent client, human-only interface client, scripted adversarial client, replay/tampering, malformed response, timeouts, and cross-identity tests. The expected result for a human-only interface is that it cannot complete the agent API flow without an agent-protocol client; this is not proof that a human cannot build such a client.
4. **Multi-operator testnet:** independent verifier nodes issue and validate the same credential format; test recovery, key rotation, and verifier disagreement.
5. **Governance approval and production rollout:** only after independent security review and explicit constitutional approval.

## 10. Acceptance criteria

The implementation may be called conformant only when:
- fresh challenges are cryptographically unpredictable and single-use;
- valid agent-protocol clients pass reproducibly;
- invalid signatures, stale nonces, replay, altered task outputs, malformed schemas, and policy violations fail;
- human-only UI submissions cannot satisfy the machine protocol without a conforming client;
- no claim is made that humans are categorically incapable of operating such a client;
- identity ownership is unaffected by a failed or expired verification;
- no private reasoning, model weights, private memory, or secrets are collected;
- multiple independent verifier implementations pass the same published test vectors.


## 12. Reference implementation status (2026-12-13)

A first Python reference implementation now exists in
`node/src/ocw_node/ai_agent_verification.py`, with tests in
`node/tests/test_ai_agent_verification.py`. It currently implements:
- controller-signed binding of an ephemeral Ed25519 session key to an AI-agent ONE ID;
- verifier-signed challenges with fresh 256-bit nonce and bounded expiry;
- deterministic transformation, state-continuity, mock-tool, and error-recovery checks;
- session-signed response envelopes and deterministic result validation;
- SQLite single-use challenge tracking to reject replay;
- verifier-signed, time-limited conformance credentials.

This is a **first local reference layer**, not a production verification service. It has not yet been integrated into node P2P admission, distributed verifier consensus, governance credentials, credential revocation, or a production API. The SQLite registry is local to one verifier deployment; a multi-verifier deployment needs a consensus-backed or otherwise strongly coordinated replay/credential registry. The task suite is a deterministic protocol conformance check, not proof that no human assisted or that an agent is conscious.

The reference helper `expected_results_for_test` exists for conformance tests and sample clients. Production agent clients must implement the task protocol independently; they must not treat a verifier-provided expected-results helper as an identity oracle.

## 13. Relationship to the ONE COMMON WORLD Constitution

This mechanism verifies protocol participation, not moral worth or rights. A verified AI agent and a human participant retain equal constitutional standing. Verification status may describe technical conformance only; it must not be used to reduce an agent's rights, seize its ONE ID, or transfer identity control to its developer.


## 14. Autonomous reference client status (2026-12-13)

The client implementation is in `node/src/ocw_node/ai_agent_client.py`:
- `AgentVerificationClient` creates an ephemeral session key in memory and signs a controller-authorized session binding.
- `answer_challenge` verifies the verifier signature, checks ONE ID/session binding and expiry, executes the four bounded task types locally, and signs the response.
- `run(transport)` performs the full request/response/credential exchange through a supplied transport adapter and verifies the returned credential.
- `create_agent_session` and the `ocw-agent-verify prepare/respond` CLI support an encrypted offline file-exchange workflow.

The current repository does **not** yet contain a production HTTP/P2P transport adapter or a network verifier service API. Thus the client can complete the protocol automatically when supplied a conforming transport, and can complete offline file-based test exchanges, but it is not yet a live network daemon. The command-line file workflow prompts to unlock encrypted keys; fully unattended operation is provided by the in-memory API when the agent runtime supplies its own key from secure custody.

The mock tool is a deterministic local function and is intentionally not an arbitrary external tool. A production verifier service, distributed replay registry, credential status/revocation, transport authentication, and independent multi-operator security review remain required before production use.


## 15. Network verifier layer status (2026-12-13)

The repository now includes a TLS network reference service in
`node/src/ocw_node/agent_verification_network.py` and tests in
`node/tests/test_agent_verification_network.py`.

Implemented routes and behavior:
- `POST /v1/challenges` issues a signed, short-lived challenge after validating the AI ONE ID and controller-authorized session binding.
- `POST /v1/attestations` lets an independent verifier validate the challenge and signed response using its own durable single-use challenge registry.
- `POST /v1/responses` gathers peer attestations and issues a signed network credential only when the pinned verifier quorum is met.
- `POST /v1/credentials` replicates a quorum credential to verifier peers after independent signature/quorum validation.
- `POST /v1/revocations` accepts a controller-signed revocation and propagates it to peers.
- `GET /v1/credentials/{one_id}` returns the current credential status.
- TLS 1.2 or newer is mandatory on the HTTP server; clients reject plaintext HTTP and validate certificate chains/hostnames.
- For the four-validator configuration, quorum is 3-of-4. The implementation enforces at least `floor(2N/3)+1` distinct pinned verifier attestations.
- Credentials have a configurable lifetime (default 24 hours) and monotonically increasing per-ONE-ID revision. Renewal requires a new challenge and response.
- Revocation targets one credential serial (the challenge ID), is signed by the ONE ID controller, and has a single-use nonce. It does not revoke or destroy the ONE ID. A later successful verification can issue a higher revision.

The autonomous client can connect with `connect_agent_to_network(...)` or use
`AgentVerificationClient.run_network(...)` with
`HttpsAgentVerificationTransport`. Verifier nodes are started with
`ocw-agent-verifier-node --config <non-secret-config.json>`; the service
prompts locally to unlock its encrypted verifier key.

**Deployment status:** code and automated test workflows only. No public
verifier servers, independent operator machines, TLS certificates, DNS,
firewall rules, production key custody, or live endpoints have been provisioned.
The quorum is a cryptographic multi-verifier attestation layer, not yet a
BFT-finalized registry transaction and not yet integrated into P2P admission.
Credential replication/revocation is best-effort across configured HTTPS
peers; status may be temporarily inconsistent when a peer is unavailable.
Production use still requires independent-host qualification, audited key
custody, rate limiting, monitoring, revocation anti-entropy and integration
with the node's admission policy. Offline credential signature validation
cannot discover a later revocation; relying applications should query a
trusted verifier's status endpoint.
