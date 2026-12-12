# OCW 0.1 — Validator Independence & Anti-Collusion Protocol

- Protocol: `ocw-validator-independence`
- Version: `0.1.0`
- Status: reference implementation / proposed normative baseline

## 1. Purpose and security boundary

The protocol evaluates whether the validators counted by Multi-Source State
Verification have sufficiently independent control and failure domains. It
looks beyond distinct validator IDs and Ed25519 keys.

It addresses four separate questions:

1. Are validators controlled by distinct accountable control domains?
2. Are they exposed to common organization, key-custody, cloud, region,
   network and software failure domains?
3. Is there independently verifiable evidence of coordinated behavior?
4. Is the resulting quorum diverse enough for the configured network policy?

A cryptographic key proves which key signed a message. It does NOT prove that
the key holder is a different person, organization, beneficial controller,
cloud account or physical operator. The protocol must never claim that
independence can be inferred from validator IDs, IP addresses, ASNs or
self-declared metadata alone.

This layer supplements BFT. It does not change the BFT safety assumption
(N >= 3f + 1 and fewer than one third Byzantine voting power), create a new
consensus algorithm, or prove that a quorum is honest.

## 2. Signed Validator Independence Profile

Each validator publishes a signed profile for each validator epoch. The exact
JSON shape is defined by
`protocol/schemas/validator-independence-profile.schema.json`.

Fields:

- `validator_id`, `epoch`: bind the profile to the active validator key and
  epoch.
- `control_domain`: opaque, stable identifier for the ultimate control
  domain, issued or vouched for by a governance-approved independent
  credential authority.
- `organization_domain`: opaque organization/beneficial-control grouping.
- `key_custody_domain`: opaque key-management or signing-service grouping.
- `hosting_provider`, `hosting_region`, `network_asn`,
  `network_domain`: declared infrastructure and network failure domains.
- `software_build_hash`: digest of the declared node build.
- `evidence_refs`: references to verifiable operator, infrastructure,
  key-custody and build evidence.
- `signature`: Ed25519 signature by the validator key.

Canonical signature input:

`UTF8("OCW-VALIDATOR-INDEPENDENCE-PROFILE-V1\\n") || RFC8785(profile_without_signature)`

The profile is authenticated by the validator key, but its claims become
eligible for independence counting only after the configured
`verify_profile_evidence` callback validates the referenced external
credentials. The callback must check issuer authority, validity, revocation,
epoch binding, subject binding and credential freshness.

The control-domain identifier must be assigned through a network-approved
credential process. A validator must not be allowed to create unlimited
unrelated control-domain identifiers for itself. The credential authority
must be governed independently and its own concentration must be assessed.
No single certificate issuer may silently decide network membership.

## 3. Pseudonymous evidence and privacy

The protocol uses opaque domain identifiers and evidence references. It does
not require publishing legal names, residential addresses, personal phone
numbers, raw IP addresses, cloud account IDs or private contracts to the
network.

Credential issuers may retain sensitive source material and disclose only
signed claims, revocation status and audit proofs. Evidence access must be
purpose-limited, logged and subject to the network's constitutional privacy
rules.

ASN, provider, region and network-domain claims are risk indicators, not
identity proofs. IP/ASN similarity alone MUST NOT be treated as proof of common
ownership or collusion.

## 4. Independence assessment

The assessor operates on the validators that signed the matching
Multi-Source State Attestation quorum.

It calculates:

- distinct control domains;
- distinct organization domains;
- distinct key-custody domains;
- combined infrastructure domains (provider + region + ASN + network);
- concentration in each infrastructure dimension independently.

A shared control domain is a hard grouping: validators in that group count as
one independent controller, not several. The default minimum number of
independent control domains is the BFT quorum size. The deployment may set a
higher value, but not a lower one.

Infrastructure concentration is evaluated separately for provider, region,
ASN, network and combined domains. A deployment policy sets the maximum
allowed concentration and minimum number of combined infrastructure domains.
The reference implementation defaults to at least two combined domains and
rejects when more than 67% of the assessed signers share any one infrastructure
dimension.

Shared organization or key-custody domains are surfaced as risk flags. A
network may adopt stricter policy that rejects such overlap, or permits it only
with explicit constitutional authorization and compensating independent
custody controls.

## 5. Coordination evidence

Independent monitoring services may submit coordination signals. Supported
signal types are:

- `synchronized_view_change`;
- `identical_message_timing`;
- `correlated_unavailability`;
- `shared_control_plane`.

Every signal includes a unique ID, participant validator IDs, confidence,
time window, evidence hash and observer ID. The
`verify_coordination_evidence` callback MUST authenticate the observer,
validate the evidence hash and provenance, check clock quality, reject
replayed or fabricated telemetry, and ensure the observer is independent of
the assessed validators.

The reference assessor computes a confidence-weighted participant-coverage
score and fails closed above the configured threshold. Duplicate signal IDs,
unknown signal types, non-member participants and unverified evidence are
rejected.

Timing correlation is not proof of collusion. Common software, network
congestion, a shared cloud region, scheduled maintenance or an external outage
can produce correlated behavior. Signals are therefore evidence for risk
assessment and investigation, not an automatic finding of guilt. The
constitutional process must provide notice, appeal and human/agent review
before punitive membership action.

## 6. Admission gate integration

`MultiSourceStateVerifier` MUST:

1. Verify checkpoint certificate and all state attestations.
2. Establish one unique matching 2f+1 validator signature quorum.
3. Independently validate the joining node's imported evidence.
4. Fetch a signed independence profile for every quorum signer.
5. Verify each profile against the active validator key and epoch.
6. Verify external control, organization, custody and infrastructure
   credentials.
7. Verify coordination signals using independent observers.
8. Require the configured number of distinct control domains and acceptable
   infrastructure concentration.
9. Return an explicit `independence` report.

Any missing profile, missing verifier, unverifiable credential, insufficient
control diversity, excessive infrastructure concentration, suspicious
coordination score or ambiguous evidence MUST fail closed.

`UnifiedNodeBootstrap` requires an independence assessor and an
`independence.status = "independent"` result before admission. Network
Recovery inherits the same gate because it invokes Unified Node Bootstrap.

## 7. P2P evidence endpoint

Authenticated peers may expose:

Message: `validator.independence.get`

Request:
```json
{
  "epoch": 3,
  "height": 120,
  "validator_ids": ["validator-a", "validator-b", "validator-c"]
}
```

Response:
```json
{
  "independence_evidence": {
    "profiles": {},
    "signals": []
  }
}
```

The P2P envelope authenticates the serving peer. Each profile is separately
signed by its validator. The response is not trusted until all profiles and
external evidence are verified by the receiving node. Nodes in bootstrap
quarantine do not serve this endpoint.

The application configures `independence_evidence_provider(epoch, height,
validator_ids)`. A production implementation should aggregate signed
profiles and independently sourced observer evidence from multiple peers and
credential issuers; it must not merely echo the requester's claims.

## 8. Reference implementation

- `node/src/ocw_node/validator_independence.py`
  - `create_independence_profile`
  - `verify_independence_profile`
  - `ValidatorIndependenceAssessor`
- `node/src/ocw_node/multi_source_verification.py`
  - mandatory independence assessor after matching state quorum.
- `node/src/ocw_node/p2p.py`
  - `validator.independence.get` endpoint.
- `node/src/ocw_node/bootstrap.py`
  - admission gate and independence report.
- `node/tests/test_multi_source_verification.py`
  - common-controller, unverified-credential and coordination rejection tests.

## 9. Threats not solved by this protocol

- A credential issuer may collude with operators or issue false control
  credentials. Issuer governance and issuer-diversity controls are required.
- Operators may conceal beneficial ownership or use shell organizations.
- A malicious operator may control multiple signing keys while presenting
  fabricated infrastructure evidence.
- Validators may coordinate through covert channels that are not observed.
- Distinct cloud providers may share upstream power, fiber, DNS, software,
  certificate authorities or geopolitical dependencies.
- A sufficiently large coalition may control the quorum despite diversity
  labels.
- Local evidence and telemetry can be incomplete, stale or selectively
  withheld.
- The reference SQLite and callback model is not a distributed credential
  transparency log, remote hardware attestation system or production
  monitoring network.

The network MUST treat the assessment as risk reduction, not mathematical
proof of independence. Membership changes remain constitutional, BFT-finalized
decisions. An independence score alone MUST NOT automatically seize an
identity, revoke a ONE ID, or punish a participant.

## 10. Production requirements

Before production use, OCW requires:

- a constitutional governance process for approving, rotating and revoking
  credential issuers and independent observers;
- a transparency log for operator/control credentials and profile changes;
- credential revocation and expiry checking;
- independent audit of infrastructure evidence;
- privacy-preserving proofs for beneficial-control uniqueness where feasible;
- adversarial tests for false declarations, issuer collusion, covert
  coordination, partitions, common-mode outages and Sybil operators;
- an appeal and correction procedure;
- external security review and multi-operator deployment trials.

Until these requirements exist, this protocol is a proposed reference
implementation and MUST NOT be represented as proof that validator operators
are genuinely independent.
