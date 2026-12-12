# OCW 0.1 — Validator State Attestation Service

- Protocol: `ocw-validator-state-attestation-service`
- Version: `0.1.0`
- Status: reference implementation / proposed normative baseline

## 1. Purpose

The Validator State Attestation Service (VSAS) automatically derives, signs,
persists and serves the state commitments used by the Multi-Source Network
State Verification Protocol. An application must not supply commitment values
to the service. They are computed from the validator's own local stores.

VSAS does not create consensus and does not make an otherwise untrusted local
database authoritative. A joining node still requires a unique 2f+1 quorum of
matching validator attestations and must independently validate the imported
checkpoint, commit certificates, validator history, Ruleset history, Census,
Governance and Registry evidence.

## 2. Attestation statement

The signed statement is the exact Multi-Source State Attestation v0.1.0
statement. It binds:

- protocol and protocol version;
- validator ID;
- epoch and checkpoint height;
- checkpoint certificate hash;
- Registry state root;
- Ruleset history head;
- validator history head;
- Census state hash;
- Governance state hash.

Each commitment is a lowercase 64-character SHA-256 hex digest. Signatures
use Ed25519 over RFC 8785 JCS bytes with the existing domain separator
`OCW-MULTI-SOURCE-STATE-ATTESTATION-V1\n`. The P2P envelope independently
authenticates the serving peer. The validator ID is not inferred from a P2P
claim; it is fixed by the local BFT validator configuration.

## 3. Local derivation requirements

Before signing, the service MUST:

1. Load the locally archived checkpoint package for the requested
   `(epoch,height)`.
2. Verify its quorum certificate using the configured historical ValidatorSet.
3. Validate the snapshot structure and content; recompute the local Registry
   snapshot and require its state root to equal the checkpoint certificate.
4. Verify the complete hash-linked Ruleset history and resolve the Ruleset
   active at the requested checkpoint.
5. Verify the anchored validator transition chain and resolve the active
   validator set for the requested epoch.
6. Re-verify every locally stored Census certificate at or before the target
   checkpoint against its own historical checkpoint certificate. Recompute
   roster ordering, uniqueness, entry count and Merkle root.
7. Compute the Governance commitment from the shared GovernanceStore's
   deterministic state export.

Any missing store, certificate, anchor, roster, history record, or mismatch
MUST fail closed. No partial or best-effort attestation is permitted.

## 4. Anti-equivocation

The service persists a unique row for every `(epoch,height)` containing the
statement hash and exact signed attestation. A repeat request MUST return the
same signed bytes. If recomputation yields a different statement for an
occupied slot, the service MUST reject the request and MUST NOT overwrite the
original record.

The signing lock is local SQLite state. It is not rollback-resistant and does
not protect against an operator restoring an older database backup or using
the same validator key on another machine. Production deployments need
rollback-resistant storage and enforce one signing instance per validator key.

## 5. Automatic operation and P2P publication

When a BFT validator is constructed with the complete shared production
configuration, P2P automatically creates VSAS. On server start, a background
refresh loop checks the newest locally certified checkpoint in the active
epoch and persists its attestation. It never signs an uncertified BFT height.

A trusted peer requests a statement using:

```json
{
  "epoch": 3,
  "height": 120
}
```

Message type: `state.attestation.get`.

The response contains the complete signed attestation. The receiver MUST bind
the requested peer ID to exactly one validator ID, verify the Ed25519
signature and checkpoint certificate hash, and count only distinct validators
in the matching quorum. A peer response or P2P signature alone MUST NOT admit
a node.

Nodes in bootstrap quarantine do not serve state attestations. An explicit
application-supplied provider remains supported for tests and controlled
integrations, but production validators SHOULD use the automatic service.

## 6. Failure behavior

- No checkpoint package: no attestation.
- Invalid checkpoint certificate or snapshot: no attestation.
- Registry root mismatch: no attestation.
- Broken Ruleset or validator history: no attestation.
- Invalid or unverifiable Census record: no attestation.
- Incomplete shared store configuration: service initialization fails.
- Conflicting statement for an already signed checkpoint: anti-equivocation
  rejection; operator intervention and forensic review required.

The periodic refresh loop may retry on a later interval, but it does not
downgrade validation requirements or publish an error as an attestation.

## 7. Security assumptions and limitations

- Validator membership and historical ValidatorSets are still permissioned
  and rooted in operator-pinned genesis trust anchors.
- BFT safety assumes fewer than one third of the active validator voting power
  is Byzantine.
- Distinct validator keys do not prove independent owners, organizations,
  networks, cloud providers or physical hosts.
- A malicious validator operator controlling its private key and all local
  stores can sign false statements. Quorum comparison and independent
  evidence verification are still mandatory.
- Local SQLite anti-equivocation is not resistant to rollback or cloned keys.
- Governance state hash is based on the local GovernanceStore export; the
  network still needs a globally agreed treatment of unfinalized discussion
  state if such state is to be part of a cross-validator commitment.
- No remote hardware attestation, key isolation, chunked snapshot transfer,
  operator-diversity proof, or independent production security audit is
  provided.

## 8. Implementation

Reference code:
- `node/src/ocw_node/validator_attestation.py`
- `node/src/ocw_node/p2p.py`
- `node/tests/test_validator_attestation.py`

The service is integrated with `P2PNode` and the existing
`MultiSourceStateVerifier`. It is a reference implementation, not a
production security certification.
