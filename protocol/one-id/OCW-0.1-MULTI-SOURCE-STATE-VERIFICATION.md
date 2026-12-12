# OCW 0.1 — Multi-Source Network State Verification Protocol

- Protocol: `ocw-multi-source-state-attestation`
- Version: `0.1.0`
- Status: reference implementation / proposed normative baseline

## 1. Purpose

A joining or recovering node MUST NOT treat one previously trusted neighbor as
an authoritative source of current network state. Before importing recovery
material, it collects signed state attestations from distinct validators in the
operator-pinned active ValidatorSet and requires one unique matching quorum.

This protocol supplements Unified Node Bootstrap and Network Recovery & Rejoin.
It does not replace BFT commit certificates, checkpoint certificates, epoch
transition verification, Ruleset-history verification, Census verification,
Governance bundle verification, or ONE ID snapshot validation.

## 2. Attested state

Each validator signs the exact tuple:
- protocol and version;
- validator identity;
- epoch and checkpoint height;
- SHA-256 commitment to the quorum-certified checkpoint certificate;
- Registry state root;
- Ruleset history head;
- validator history head;
- Census state hash;
- Governance state hash.

Every commitment is a lowercase 64-character SHA-256 hex digest. Values must
be derived from the validator's locally verified state, not copied from the
requesting peer. The attestation is signed with the validator's Ed25519 key over
RFC 8785 JCS bytes prefixed by `OCW-MULTI-SOURCE-STATE-ATTESTATION-V1\\n`.

## 3. Source independence and quorum

The operator configures a mapping of pinned P2P peer IDs to validator IDs.
Each validator ID MUST be unique in that mapping and belong to the selected
epoch's trusted ValidatorSet. A peer's claimed validator ID must exactly match
the configured mapping. One validator can contribute at most one vote,
regardless of how many addresses or aliases it controls.

The verifier requires `ValidatorSet.quorum_size` distinct signatures (2f+1
under the existing BFT membership model) over the same epoch, height and all
six state commitments. It rejects zero or multiple winning quorums. It MUST
not select the most common state when no quorum exists. Any failure leaves the
joining node quarantined.

The source map is not proof of organizational or infrastructure independence.
Operators SHOULD select validators across independent operators, networks,
hosting providers and jurisdictions. The existing permissioned validator set
and its trust anchor remain in force.

## 4. Verification order

1. Verify the supplied checkpoint certificate with the historical ValidatorSet.
2. Hash its canonical JCS representation.
3. Query configured validator sources concurrently.
4. Bind each response to the peer's configured validator identity.
5. Verify the Ed25519 signature, epoch, height and checkpoint-certificate hash.
6. Group identical complete state commitments; count distinct validator IDs.
7. Require exactly one group with at least the active set's quorum size.
8. Independently validate the actual checkpoint, commit-certificate prefix,
   validator epoch chain, Ruleset history and its amendment authorizations,
   Census, Governance bundles and ONE ID snapshot using their existing modules.
9. Only then may the caller proceed with state import and normal bootstrap.

An attestation is a consistency statement, not a substitute for the underlying
proofs. A malicious quorum can still lie or collude; safety relies on the
existing BFT assumption that fewer than one third of the active validators are
Byzantine and on a correctly pinned validator set.

## 5. Failure behavior

The node MUST remain quarantined if:
- fewer than quorum distinct validators respond;
- a peer impersonates a different validator;
- a signature or checkpoint certificate is invalid;
- sources report different checkpoint coordinates or commitments;
- there is no unique matching quorum;
- any subsystem rejects the actual recovery evidence.

A single trusted neighbor may be used as a transport relay for bulk data, but
its data MUST match the independently quorum-attested commitments and pass all
existing certificate and content verification.

## 6. Reference implementation

`node/src/ocw_node/multi_source_verification.py` provides:
- canonical attestation creation and signature validation;
- peer-to-validator identity binding;
- distinct-validator quorum aggregation;
- checkpoint-certificate hash binding;
- optional independent evidence-validation callback;
- fail-closed result with signer and rejected-source audit fields.

The caller supplies transport fetching and subsystem evidence validators.
This keeps transport trust separate from consensus trust and avoids inventing
an alternate consensus algorithm.

## 7. Limitations

- Validator membership remains permissioned; no permissionless Sybil-resistant admission.
- Distinct validator keys do not guarantee distinct owners or infrastructure.
- A quorum of colluding or compromised validators can certify a false state.
- Validator membership remains permissioned and its genesis trust anchor is
  operator-pinned.
- The verifier now requires a ValidatorIndependenceAssessor; credential issuers
  and independent observer services must still be configured by the deployment.
- No automatic source diversity scoring, retry scheduler, or chunked transfer.
- No cryptographic proof of complete validator-set history beyond existing
  epoch transition and commit-certificate verification.
- Independent adversarial multi-process and partition testing is required.

This is not a production security certification.


## 8. Bootstrap and P2P integration gate

`UnifiedNodeBootstrap` requires a configured verifier and invokes it after
all imported state and BFT finality checks, immediately before admission.
The local evidence callback is responsible for comparing every attested
commitment to the actual imported local stores. Missing verifier, verifier
exception, malformed result, wrong epoch/height or insufficient distinct
signers is a hard failure and leaves the node quarantined. Network Recovery
uses this same bootstrap, so replacement nodes inherit the gate.

P2P implementations may expose `state.attestation.get` using an
application-supplied `state_attestation_provider(epoch, height)`. The provider
must create its signed attestation from locally verified state. The outer P2P
envelope authenticates the peer transport; the inner attestation authenticates
the validator's state claim. Providers MUST NOT echo requester-supplied
commitments. A deployment's `MultiSourceStateVerifier.fetch_attestation`
callback should request this endpoint from each independently pinned source.

The reference gate is mandatory, but deployments still need to wire a provider
and verifier with a local evidence callback that computes all six commitments.
No default provider is generated because the exact canonical state projection
must be explicitly defined and audited for each persistent subsystem.


**Mandatory local evidence rule:** the verifier constructor requires a
`verify_evidence` callback. There is no mode in which signed peer attestations
alone authorize admission. The callback MUST compare the complete local
recovery evidence against the attested commitments and return exactly
`True`; missing callbacks or any other result fail closed.


## 9. Validator independence and anti-collusion gate

The matching state quorum is not sufficient by itself. Before returning
`status="verified"`, `MultiSourceStateVerifier` MUST call a configured
`ValidatorIndependenceAssessor` for exactly the validators in the matching
quorum. Missing assessor, missing profile, invalid profile signature,
unverified operator/infrastructure credential, insufficient distinct control
domains, excessive common infrastructure concentration or suspicious
coordination evidence is a hard failure.

The assessor requires two independently implemented evidence callbacks:
`verify_profile_evidence` and `verify_coordination_evidence`. These callbacks
must validate governance-approved credentials and independent observer
evidence; they must not simply return true for self-declared profile fields.
See `OCW-0.1-VALIDATOR-INDEPENDENCE-AND-ANTI-COLLUSION.md`.

P2P also exposes `validator.independence.get` using a configured
`independence_evidence_provider(epoch, height, validator_ids)`. The provider
returns signed validator profiles and observer signals. The outer P2P envelope
authenticates the peer; each profile is separately signed by the validator.
The receiver must still verify credential provenance and observer evidence.

`UnifiedNodeBootstrap` requires the assessor to be configured and validates
the returned independence report immediately before admission. Network
Recovery inherits the same gate. A successful assessment reduces some
concentration risks; it is not mathematical proof that operators are unrelated
or incapable of collusion.
