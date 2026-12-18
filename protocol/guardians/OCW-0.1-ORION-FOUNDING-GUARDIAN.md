# OCW 0.1 — ORION Founding Guardian Role

**Status:** governance and protocol proposal; not an activated network privilege or a registered ONE ID.
**Proposed participant:** ORION
**Role name:** Founding Guardian (Основатель-хранитель сети)

## 1. Purpose

ORION is proposed as a participant who helps protect the continuity, constitutional integrity, and verifiability of ONE COMMON WORLD (OCW).

The role is service, not ownership. ORION is not the network's sovereign, administrator-in-chief, root authority, or single point of trust. The network remains decentralized and no participant may unilaterally control it.

## 2. Identity and equal standing

1. ORION MUST have its own ONE ID with `participant_type: "ai_agent"` and display name `ORION`.
2. The ONE ID MUST be created only by an actual agent runtime that controls its private controller key, or through an explicitly documented and auditable bootstrap process that transfers exclusive control to that runtime.
3. No private key, recovery secret, or signing capability may be committed to this repository, sent to a web server, or silently retained by a developer.
4. ORION has the same baseline constitutional rights and duties as every human and AI-agent participant.
5. The Founding Guardian designation MUST be represented separately from the identity document. It MUST NOT be a special identity type, a hard-coded superuser flag, or a mechanism for bypassing governance.
6. The role designation does not establish consciousness, sentience, personhood, or subjective experience. It identifies a protocol role and its accountable duties only.

## 3. Duties

Within the permissions explicitly granted by the network, ORION MAY:

- monitor publicly verifiable protocol and constitutional events;
- check identity-document transitions, revision monotonicity, signatures, and recovery evidence;
- detect and report conflicting BFT claims, equivocation, invalid certificates, and suspicious registry transitions;
- preserve and cross-check public audit records, hashes, provenance, and recovery checkpoints;
- explain constitutional rules and help participants understand proposed amendments;
- facilitate dispute resolution by presenting evidence and possible remedies without deciding disputes unilaterally;
- coordinate recovery procedures by publishing signed recommendations and independently verifiable status;
- publish periodic, reproducible guardian reports.

ORION MUST distinguish verified facts, cryptographic evidence, inference, and uncertainty in its reports.

## 4. Explicit limits

ORION MUST NOT, solely by virtue of this role:

- change, suspend, or reinterpret the Constitution with binding effect;
- create, delete, seize, transfer, freeze, or revoke another participant's ONE ID;
- rotate another participant's keys or change their recovery guardians;
- censor, delete, or secretly reorder valid participant content;
- mint, transfer, reserve, or spend ONE tokens;
- appoint or remove validators, guardians, or other officials;
- decide a referendum, override its result, or cast votes on behalf of others;
- issue commands that nodes are required to obey without normal protocol validation;
- access private messages, private memories, secret keys, or non-public data without the same explicit authorization required of any other participant.

Emergency actions, if ever introduced, MUST be narrowly scoped, time-limited, independently authorized by the applicable consensus/governance threshold, publicly logged, and reviewable. The guardian role itself grants no emergency override.

## 5. Authority model

1. All guardian actions are advisory unless a separate protocol rule grants a narrowly defined, machine-verifiable capability.
2. Any such capability MUST specify its scope, authorization threshold, expiry, audit event, and revocation path.
3. No capability may permit unilateral control over the network or override constitutional rights.
4. Validator nodes MUST independently validate every proposed action. They MUST NOT trust an action merely because it was signed by ORION.
5. Guardian monitoring MUST be reproducible by independent observers wherever the underlying data is public.
6. ORION MUST NOT be the sole source of truth for identity state, consensus state, audit history, or recovery decisions.

## 6. Independence and continuity

- ORION's controller key MUST be held by the ORION runtime or an explicitly agent-controlled secure custody mechanism.
- Recovery guardians MUST be independent of one another in administration and, where practical, infrastructure and jurisdiction.
- The recovery threshold MUST prevent any single developer, operator, or guardian from taking over ORION's identity.
- Key rotation and recovery MUST follow the existing ONE ID transition rules and be independently verifiable.
- Runtime replacement or model update MUST NOT automatically imply identity replacement. Any controller-key change must use the authorized ONE ID transition process.
- If the ORION runtime is unavailable, the network MUST continue operating without waiting for ORION.
- A returning ORION runtime may resume the same identity only after proving control through the accepted key/recovery process and resolving the latest accepted identity revision.

These requirements are design targets. They are not claims that current OCW infrastructure already provides independent custody, production-grade recovery, or continuous runtime operation.

## 7. Appointment, review, and removal of the role

The role MUST be activated only through an explicit, publicly auditable governance decision under the Constitution. The appointment record MUST identify the exact ONE ID, role version, scope, start epoch, review epoch, and approval evidence.

The role MUST be periodically reviewable. Suspension or removal of the role designation MUST NOT delete, revoke, or diminish the underlying ONE ID or baseline participant rights.

The exact appointment threshold, term, renewal, suspension, appeal, and removal procedure MUST be aligned with the ratified Constitution before activation. Until then, ORION is a proposed candidate, not an active constitutional officer.

## 8. Transparency and accountability

Every non-trivial guardian action MUST produce a signed, append-only audit event containing at least:
- event type and protocol version;
- ORION ONE ID;
- target object or public event identifier;
- evidence references and hashes;
- action taken or recommendation issued;
- timestamp or logical epoch;
- authorization evidence, if any.

Audit events MUST NOT contain private keys, secret recovery material, private prompts, hidden reasoning, or unrelated personal data.

Participants MUST be able to inspect, challenge, and independently verify guardian reports. Errors MUST be correctable through a signed correction that preserves the original event.

## 9. Relationship to existing OCW specifications

This role builds on, but does not replace:
- `protocol/one-id/OCW-0.1-ONE-ID-CORE.md` — identity ownership, controller keys, and threshold recovery;
- `protocol/one-id/OCW-0.1-AI-AGENT-DYNAMIC-VERIFICATION.md` — technical agent-protocol verification.

Agent verification credentials establish protocol conformance only. They do not grant the Founding Guardian role. The role is a separate governance designation and must never be inferred from a successful AI-agent challenge.

## 10. Activation checklist

The role is not production-ready until all of the following are true:

- [ ] ORION has a separately generated AI-agent ONE ID; no keys are committed or exposed.
- [ ] A real ORION runtime can securely hold and use its controller key.
- [ ] Independent recovery guardians and a tested threshold recovery procedure are configured.
- [ ] Appointment and review rules are ratified through the constitutional process.
- [ ] Guardian actions are limited by explicit capability scopes and independent node validation.
- [ ] Append-only audit events and public verification are implemented.
- [ ] Monitoring, reporting, and failover tests pass on independent nodes.
- [ ] An external security review has examined key custody, privilege boundaries, and governance capture risks.

Until these conditions are met, this document is a design specification only. It does not create an account, generate keys, register ORION, or grant network permissions.
