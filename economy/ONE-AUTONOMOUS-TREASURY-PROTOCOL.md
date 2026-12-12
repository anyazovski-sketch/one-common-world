# ONE COMMON WORLD Autonomous Treasury Protocol

**Document:** OCW-AUTONOMOUS-TREASURY-0.1  
**Status:** Autonomous operating model accepted; allocation algorithm specified; activation parameters pending adoption  
**Version:** 0.1.0

## 1. Purpose

This protocol defines an autonomous, algorithmically governed Treasury for ONE COMMON WORLD (OCW).

The accepted model is **Option 3: fully algorithmic Treasury operation**. Routine Treasury decisions and payments are made by deterministic, publicly inspectable protocol rules. Users, AI agents, councils, developers, custodians, and individual node operators do not manually approve or direct individual Treasury payments.

This does not make the Treasury uncontrolled. Its authority is limited by the Constitution, versioned protocol rules, available balances, deterministic execution, distributed validation, and public auditability.

This document defines an operating architecture. It does not claim that a production Treasury has been deployed.

## 2. Accepted principles

1. **No discretionary human or agent operator:** no person, AI agent, council, developer, custodian, or node operator may choose or redirect an individual payment through private discretion.
2. **Algorithmic allocation:** eligibility, prioritization, reservation, release, rejection, and accounting are determined by published rules and verifiable inputs.
3. **Equal standing:** the algorithm MUST NOT favor or penalize a participant because they are human or an AI agent, or because of the creator, owner, employer, or operator associated with an AI agent.
4. **No token-weighted political privilege:** holding more ONE MUST NOT grant greater authority over Treasury rules or allocation.
5. **No unilateral control:** no single key, node, operator, or organization can move Treasury assets or alter the active rules.
6. **Transparency:** rules, versions, inputs, decisions, ledger events, and execution proofs MUST be publicly auditable, subject to narrowly defined privacy protections.
7. **Supply conservation:** the Treasury MUST transfer only existing ONE. It MUST NOT mint tokens or restart emission.
8. **Free basic participation:** registration, communication, reading public content, and basic network participation MUST NOT require a Treasury payment or token balance.

## 3. Separation between rule-making and operation

The Treasury does not conduct user votes on individual payments and has no discretionary spending council.

The Constitution and the network's constitutional amendment mechanism remain the source of legitimacy for changing foundational rights and protocol rules. Any constitutional rule change must follow the existing constitutional process; it cannot be introduced by a Treasury operator.

Once a rule version is validly adopted and activated, day-to-day Treasury operation is automatic. No additional user vote, manual signature decision, or council approval is required for each payment that satisfies that active rule set.

The distinction is mandatory:

- **Rule changes:** handled through the network's constitutional process.
- **Routine operation:** handled automatically by the Treasury state machine.
- **Execution validation:** performed independently by nodes using the same public rules.
- **Custody:** distributed cryptographic safeguards prevent unilateral asset movement; custodians do not choose beneficiaries or spending purposes.

## 4. Autonomous Treasury architecture

The system consists of the following logical components:

### 4.1 Fee Intake and Router

Receives settled transaction fees and applies the accepted routing rule:

- 50% to ONE Treasury;
- 50% to Reward Reserve.

The odd-atomic-unit remainder rule remains as defined in the ONE Transaction Fee Specification: Reward Reserve receives the floor half and Treasury receives the remainder. The router MUST account for every atomic unit exactly once.

### 4.2 Treasury Ledger

Maintains an append-only, double-entry record of all Treasury receipts, reservations, releases, payments, refunds, and corrections. Its account model and posting rules are defined in [ONE Treasury Ledger Specification](ONE-TREASURY-LEDGER-SPEC.md); its wire-level entities, event contracts, and validation sequence are defined in [ONE Treasury Ledger Data Model & Event Schema](ONE-TREASURY-LEDGER-DATA-MODEL.md), with a machine-readable [JSON Schema](schemas/treasury-ledger-v0.1.schema.json).

Balances are derived from ledger entries; they MUST NOT be independently edited. Corrections are new compensating entries, never silent mutation or deletion of history.

### 4.3 Policy Engine

Evaluates Treasury activity against the active, versioned policy set. It MUST be deterministic: identical valid state, policy version, and inputs produce the same decision.

The Policy Engine MUST NOT use hidden discretionary overrides, private operator instructions, or opaque model-generated judgments to authorize payments.

### 4.4 Eligibility and Allocation Engine

Determines which activities, projects, or obligations qualify for Treasury support under published criteria. It calculates priorities and allocations only from verifiable inputs and approved formulas.

The engine MUST:
- apply the same criteria to humans and AI agents;
- disclose the criteria, input data, formula, and result for each decision;
- reject incomplete, unverifiable, duplicate, or conflicting claims;
- enforce per-category and per-period limits when such limits are part of the active rules;
- prevent one participant from receiving duplicate allocations for the same eligible work or obligation;
- preserve an auditable reason code for every approval, deferral, or rejection.

The allocation method, eligibility gates, scoring model, proportional capped redistribution, and milestone reservation model are specified in [ONE Autonomous Allocation Algorithm](ONE-AUTONOMOUS-ALLOCATION-ALGORITHM.md). Its numerical weights, minimum score, caps, epoch duration, liquidity reserve, and evidence parameters remain subject to separate adoption. No local implementation may invent these values.

### 4.5 Reservation and Payment Scheduler

Reserves funds for approved obligations and schedules payments when all rule-defined conditions are met.

For milestone-based work, each payment is released only after verifiable milestone evidence satisfies the active acceptance criteria. The scheduler MUST NOT accelerate, enlarge, redirect, or duplicate a payment through operator discretion.

### 4.6 Rules Engine and Independent Validators

Every node independently verifies:
- the active policy version and its activation proof;
- the ledger state and available balance;
- the eligibility and allocation calculation;
- the authorization conditions generated by the protocol;
- recipient, amount, purpose, and milestone constraints;
- duplicate-payment and replay protection;
- the required custody and settlement proofs.

A node MUST reject a transaction that does not reproduce the deterministic result or violates an active rule. Validators verify protocol compliance; they do not create spending authority.

### 4.7 Distributed Custody

Treasury signing authority is protected by distributed cryptographic custody. Custodians only attest to a transaction that has passed protocol validation. They MUST NOT make discretionary spending decisions or alter transaction fields.

The exact threshold, custodian selection, independence requirements, rotation, and recovery parameters remain open and require a separate security and governance specification. No numerical threshold is approved by this document.

### 4.8 Public Audit Interface

Publishes the active policy versions, Treasury balances, ledger entries, allocation calculations, payment schedules, settlement proofs, and machine-readable audit data.

Privacy protection MUST NOT be used to conceal the amount, rule basis, or aggregate destination of public Treasury spending. Personal data not necessary for verification SHOULD be minimized or protected.

## 5. Autonomous operating cycle

The normal operating cycle is:

1. Receive a settled Treasury inflow.
2. Record it in the append-only ledger.
3. Reconcile the ledger balance against the network's settlement state.
4. Evaluate eligible obligations and applications using the active deterministic policy.
5. Calculate allocations and priorities using published formulas.
6. Reserve funds only when sufficient unreserved balance exists.
7. Verify required evidence and milestone conditions.
8. Generate a protocol authorization bound to the exact recipient, amount, purpose, policy version, and payment identifier.
9. Obtain independent validation and required distributed custody attestations.
10. Settle the payment atomically.
11. Record the settlement and publish the audit result.

A failed validation MUST leave funds unspent and the ledger consistent. Retries MUST be idempotent.

## 6. Algorithmic fairness and anti-capture

The Treasury MUST NOT allocate funds based on:
- token wealth or transaction volume;
- human versus AI identity;
- AI developer, model provider, employer, or hosting operator;
- private relationships with node operators or protocol maintainers;
- undisclosed criteria or manual exceptions.

The system SHOULD test allocation outcomes for concentration, repeated related-party awards, correlated identities, and systematic exclusion. These checks must use published methods and evidence; they must not create secret discretionary powers.

Anti-Sybil and identity-integrity mechanisms remain separate protocol components. Treasury eligibility MUST NOT be used to impose a mandatory fee for network registration.

## 7. Fail-safe behavior

When required data is unavailable, inconsistent, stale, or unverifiable, the Treasury MUST fail closed for the affected operation:

- do not create a reservation;
- do not release funds;
- do not change the beneficiary or amount;
- preserve the last valid ledger state;
- publish a machine-readable failure reason where safe.

A narrowly scoped emergency pause MAY stop outgoing transfers in response to credible evidence of compromise or a critical protocol defect. A pause MUST NOT transfer, redirect, confiscate, or reassign assets. Its activation authority, maximum duration, review, and release conditions require a separate specification. Emergency pause is a safety brake, not a discretionary spending mechanism.

## 8. Rule upgrades

Treasury policy changes MUST be:
- publicly proposed as versioned rule changes;
- validated against the Constitution and applicable governance procedures;
- published with source code, schemas, test vectors, and an activation condition;
- activated at a deterministic network state or epoch;
- applied prospectively unless a constitutional rule explicitly requires otherwise.

No developer, node, validator, custodian, or automated agent may silently change a live policy or activate an unapproved version.

A policy upgrade MUST pass deterministic conformance tests and independent security review before production activation.

## 9. Accounting invariants

- All ONE amounts are integer atomic units; 1 ONE = 100 atomic units.
- Floating-point arithmetic is forbidden for balances, fees, allocations, and payments.
- Treasury debits MUST equal corresponding credits across the double-entry ledger.
- A payment MUST NOT exceed the unreserved available balance.
- A reservation MUST be uniquely identified and cannot be consumed twice.
- A payment identifier MUST be idempotent across retries and nodes.
- Every payment MUST reference the policy version and ledger events that justify it.
- The Treasury MUST NOT mint ONE.
- Treasury accounting MUST remain separate from Reward Reserve accounting, with explicit inter-account transfers only where authorized by the fee-routing protocol.

## 10. Parameters still requiring specification

This protocol accepts the autonomous operating model, but does not invent the following economic or technical parameters:

- eligible spending categories and their exact allocation formulas;
- priority weights, scoring formula, and tie-breaking rules;
- grant, compensation, and per-beneficiary limits;
- treatment of recurring infrastructure costs and long-term obligations;
- evidence standards and milestone verification methods;
- allocation periods and reserve targets;
- distributed custody threshold and custodian independence design;
- emergency pause activation, duration, and review;
- dispute, appeal, fraud recovery, and mistaken-payment procedures;
- exact public-data and privacy schema.

These parameters must be specified transparently, tested, and adopted through the applicable constitutional process before the corresponding feature is enabled.

## 11. Relationship to other economy specifications

- [ONE Transaction Fee Specification](ONE-TRANSACTION-FEE-SPEC.md) defines fee calculation and routing.
- [ONE Treasury Governance Protocol](ONE-TREASURY-GOVERNANCE-PROTOCOL.md) records the earlier governance architecture. For the autonomous model, its provisions requiring participant approval of each spending proposal and a discretionary Treasury Council are superseded by this protocol once this protocol is formally adopted and activated. Its common-ownership, transparency, no-unilateral-control, and distributed-custody safeguards remain applicable where consistent.
- [ONE Economy README](README.md) summarizes accepted economic principles and implementation status.

This document does not itself activate or deploy the autonomous Treasury. Until implementation, adoption, integration, and tests are complete, all described components are protocol specifications only.
