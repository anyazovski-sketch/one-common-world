# ONE Genesis Ceremony

## Purpose

This procedure creates one canonical Genesis proposal and requires a valid
Ed25519 approval from **every** validator in the initial validator set. A
majority or BFT quorum is deliberately insufficient for the initial ceremony.

## Ceremony sequence

1. Each initial operator independently prepares and reviews the same Genesis
   fields: network ID, epoch zero, initial validator-set hash, Ruleset hash,
   and original creator ONE ID.
2. The canonical RFC 8785 proposal is generated. The validator-set hash must
   equal SHA-256(JCS(sorted validator ID -> raw public-key base64url map)).
3. Each operator verifies the proposal digest and signs it locally with its own
   validator private key. Private keys are never exported or included in artifacts.
4. The approvals are collected and sorted by validator ID. Finalization rejects
   missing, duplicate, unknown, or invalid signatures.
5. Every node independently verifies the complete certificate and compares its
   proposal digest with an operator-pinned digest before bootstrap admission.
6. Operators preserve the same certificate and digest in independently
   controlled durable stores. The artifact is later anchored by the network's
   BFT Genesis record; this offline certificate alone is not a BFT commit.

## Safety properties

- Exact all-validator unanimity; no quorum downgrade.
- Deterministic canonical bytes and digest.
- Validator keys must match the Genesis validator-set hash.
- Tampering, replay against a different pinned digest, unknown signers, and
  duplicate approvals are rejected.
- Private signing keys never leave their operator's custody.

## Important distinction

The ceremony produces a unanimous, signed pre-genesis artifact. It does not
by itself prove that four processes are independently operated, persist the
artifact across independent infrastructure, or constitute a live BFT network.
Production activation must additionally commit the Genesis trust digest in
the BFT state machine and verify it on recovery. Bootstrap now requires the
complete unanimous certificate plus the same independently pinned ceremony
digest on every production node, and checks that its Genesis fields match the
signed Genesis Trust manifest.
