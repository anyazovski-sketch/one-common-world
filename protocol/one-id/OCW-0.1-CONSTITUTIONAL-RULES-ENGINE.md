# OCW 0.1 — Constitutional Rules Engine

Status: reference implementation; proposed protocol specification, not production-ready.

## Purpose

The Constitutional Rules Engine (CRE) turns the machine-readable parts of ratified
constitutional amendments into a deterministic, versioned ruleset. Every node
must derive the same ruleset hash and activation sequence. Unknown rule paths,
unverified decisions, stale parent hashes, and skipped revisions fail closed.

## Trust anchor and canonicalization

Each node is initialized with an explicitly trusted revision-1 genesis ruleset.
The ruleset is normalized and hashed as:

`SHA-256("OCW-CONSTITUTIONAL-RULESET-V1\\n" || RFC8785_JCS(ruleset))`.

The genesis ruleset is provisional until adopted through the project's constitutional
process. A locally supplied genesis ruleset is a trust anchor, not proof of a
network-wide ratification.

## Amendment activation

A constitutional amendment may carry a `rules_patch` object in its signed proposal
payload. A ruleset activation command is derived only from a closed, accepted
amendment bundle that passes the configured independent Governance verifier.
The command binds the complete proposal bundle, previous active ruleset hash,
complete resulting ruleset, and resulting hash.

Activation is an application command and MUST be committed by BFT. Nodes apply
only the next contiguous revision whose parent hash equals their current active
hash. Exact replay is idempotent; conflicting or stale activations are rejected.
An accepted amendment without a machine-readable `rules_patch` remains a
constitutional text decision and does not silently alter executable parameters.

## Rule surface in OCW 0.1

The initial closed rule surface includes:
- governance participation quorum;
- ordinary proposal approval threshold;
- constitutional amendment supermajority;
- voting duration;
- Census eligibility statuses and one-vote-per-ONE-ID invariant;
- validator minimum count, ONE ID control, proof-of-possession, sequential epoch
  transition and 2f+1 old-set authorization invariants.

The engine deliberately prevents patches from weakening validator safety
invariants. Future protocol versions may extend the closed allow-list through a
separately ratified protocol upgrade.

## Integration contract

Applications must:
1. configure the same trusted genesis ruleset and governance bundle verifier;
2. verify the active ruleset at the relevant checkpoint height;
3. bind its hash into the Constitutional Identity Census statement;
4. use its governance thresholds when tallying and independently rechecking decisions;
5. require validators to verify ruleset activation commands before PREPARE;
6. persist and synchronize the append-only ruleset history with BFT commit certificates.

The initial reference module provides deterministic ruleset validation, allow-listed
patching, accepted-amendment activation command construction, chain verification,
and idempotent persistence. Full runtime wiring into GovernanceStore, Census,
validator epoch transition and P2P anti-entropy is a subsequent integration step;
until then this module MUST NOT be described as automatically enforcing all
constitutional rules across the network.

## Security limitations

The verifier callback must independently validate proposal signatures, the
quorum-certified Census attachment, every ballot and the deterministic tally.
The engine does not make a local verifier trustworthy by itself. BFT validator
membership remains permissioned and its genesis set must be pinned. Cross-database
atomicity, privacy-preserving Census proofs, rollback-resistant storage, and
adversarial multi-node testing remain open work.
