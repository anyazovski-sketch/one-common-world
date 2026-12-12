# OCW 0.1 — Constitutional Identity Census

Status: reference implementation; proposed protocol specification, not production-ready.

## Purpose
The Constitutional Identity Census (CIC) fixes the set of ONE IDs eligible to vote
on a governance proposal or referendum. One valid ONE ID has one vote. Human and
AI identities have identical eligibility semantics and voting weight.

## Source and completeness
A census MUST be derived from a quorum-certified Registry checkpoint. Each node
verifies the checkpoint certificate, snapshot root, and complete identity history.
For OCW 0.1, an identity is eligible when its Registry status is exactly "active"
at the checkpoint height and its current ONE ID document and transition history
validate. Each entry binds ONE ID, revision, and document hash.

Entries are sorted by ONE ID and committed in a domain-separated Merkle tree.
Inclusion proofs prove membership only. Completeness comes from each validator
independently deriving the entire set from the same certified checkpoint and
signing the same census statement. A proposer-supplied list is never sufficient.

## Certificate
The statement binds census_id, epoch, height, checkpoint state_root,
validator_set_hash, ruleset_hash, entry_count, and census_root. Each validator
signs canonical RFC 8785 JSON with Ed25519 and a dedicated domain. At least
2f+1 distinct validators from the configured N >= 3f+1 set must sign.
A persistent vote lock prevents signing two roots for one epoch/height/ruleset.

## Voting
A proposal must reference census_id, census_root, epoch, height, ruleset_hash,
and entry_count. A ballot is valid only with a verified census/checkpoint
certificate, a valid inclusion proof, and no earlier ballot by that ONE ID.
The census is immutable for that proposal. Later identity updates do not
retroactively change eligibility.

## Limitations
A quorum certificate is not trustless unless validators independently validate
the full checkpoint state. The configured validator set remains a trust anchor.
Merkle proofs disclose ONE ID, revision, and document hash; zero-knowledge
privacy proofs are not implemented. GovernanceStore still has a legacy
caller-supplied electorate API; governance enforcement must be migrated to CIC
before claiming all voting is census-enforced. Cross-database atomicity,
permissionless validator admission, and Sybil resistance remain unresolved.


## Governance Layer binding (OCW 0.1 integration)

When a GovernanceStore is configured with a ConstitutionalIdentityCensus
verifier, its legacy caller-supplied electorate API is disabled by default.
Voting can begin only with a valid census certificate and the matching
quorum-certified checkpoint. The node freezes the complete locally stored
census roster and stores the census certificate/checkpoint attachment against
the proposal.

Every signed ballot includes the census ID, root, and a Merkle membership proof.
A ballot is rejected unless the ONE ID is in the frozen roster and the proof
validates against the certificate. Governance bundle import re-verifies the
census attachment, roster root, every ballot proof, and the census fields in
the final decision. Governance P2P synchronization carries the attachment as
part of the proposal bundle; BFT decision verification uses the same verifier.

The compatibility switch `allow_legacy_electorate=True` explicitly enables
the pre-CIC caller-supplied electorate API. It is intended only for migration
and tests and MUST NOT be set on production nodes. Production deployments must
configure a Census verifier on every governance node and keep the switch false.
