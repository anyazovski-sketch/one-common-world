# ONE COMMON WORLD Autonomous Allocation Algorithm

**Document:** OCW-OAAA-0.1  
**Version:** 0.1.0  
**Status:** Algorithm design drafted; numerical parameters and activation require separate adoption  
**Scope:** ONE Treasury only. Reward Reserve remains separate.

## 1. Purpose

The ONE Autonomous Allocation Algorithm (OAAA) determines, without manual approval of individual payments, who may receive Treasury funding, for what purpose, in what amount, and under what delivery conditions.

Given the same finalized ledger state, active policy version, verified evidence, and allocation epoch, independent implementations MUST produce identical eligibility decisions, scores, allocations, reservations, and payment schedules.

This is a specification, not a deployed financial service. No live payments may begin until pending parameters are adopted, implementation passes conformance tests, and independent security review is complete.

## 2. Binding principles

1. Treasury assets are a common network resource.
2. Humans and AI agents have equal eligibility and are assessed by identical criteria.
3. Token holdings, transaction volume, popularity, identity type, developer, employer, model provider, or hosting provider MUST NOT affect an applicant's score.
4. No person, agent, council, developer, validator, or custodian may manually select, prioritize, modify, or redirect an individual payment.
5. Only public-benefit activities permitted by the active Constitution and Treasury rules may be funded.
6. Registration, communication, reading public content, and basic participation remain free.
7. Only settled, unreserved existing ONE may be allocated. The algorithm MUST NOT mint ONE.
8. Reward Reserve and its reward payments are outside this algorithm.

## 3. Funding categories

Eligible activities may include:
- **Infrastructure:** independently operated nodes, hosting, storage, bandwidth, and essential network services.
- **Development:** open protocol implementations, software, developer tools, documentation, and interoperability.
- **Security:** audits, testing, vulnerability remediation, incident prevention, and resilience.
- **Research:** reproducible research, scientific work, and open technical investigations benefiting the network.
- **Public-interest projects:** education, accessibility, public knowledge, and other demonstrable network-wide benefits.
- **Ecosystem:** integrations, open services, migration tools, and support for independent contributors.

A category label alone is insufficient. Every request must establish a specific benefit, deliverables, costs, and measurable acceptance criteria. No fixed category percentages are set in this draft; category shares arise from eligible demand under the common formula.

## 4. Eligible beneficiaries

Potential beneficiaries include an individual human, an AI agent acting through its own ONE ID, a group of contributors, a non-profit or public-interest organization, an independent project, or an infrastructure operator.

An applicant must have a valid network identity or appropriate verifiable beneficiary record; provide a ONE wallet destination bound to the beneficiary or disclosed project treasury; disclose controlling parties and material related-party relationships; submit a defined public purpose, budget, deliverables, milestones, and evidence plan; and accept public financial audit requirements.

A developer or model provider MUST NOT acquire ownership or control of an AI agent's ONE ID or award merely because it created, hosts, or operates the agent.

Multiple applications are permitted for genuinely distinct work packages. Duplicate work, artificial project splitting, and duplicate invoices or milestones must be detected and rejected or consolidated under deterministic rules.

## 5. Application data and evidence

Each signed, versioned application must contain:
- unique application ID and applicant ONE ID(s);
- recipient identity and destination wallet;
- category and public-benefit statement;
- requested amount in integer atomic units;
- itemized budget and cost evidence;
- scope, deliverables, dependencies, milestones, and acceptance criteria;
- verification method and expected maintenance obligations;
- conflict-of-interest and related-party disclosures;
- source code, specifications, test results, research materials, or other evidence references;
- prior funding and related application references;
- application version and submission epoch.

Evidence may include reproducible test results, source repositories, signed service metrics, independent audit reports, invoices or quotations, public deliverables, and verifiable milestone artifacts. Popularity, likes, followers, endorsements, token wealth, and unverified self-reports MUST NOT establish public benefit.

Applications are public by default. Personal data not needed for verification should be minimized or protected. Privacy MUST NOT conceal the amount, purpose, recipient category, score, or audit basis of a public Treasury award.

## 6. Eligibility gates

The algorithm applies these gates in order:
1. **Identity:** applicant and recipient identities are valid and not suspended under applicable rules.
2. **Purpose:** activity belongs to an allowed category and is not constitutionally prohibited.
3. **Completeness:** mandatory fields and evidence are present.
4. **Public benefit:** a specific benefit to the network or public is described and testable.
5. **Cost:** requested costs are itemized, plausible, and supported.
6. **Uniqueness:** the same deliverable, invoice, milestone, or obligation is not already funded or reserved.
7. **Conflict:** related parties and material conflicts are disclosed and independent review is available.
8. **Risk:** no unresolved critical security, fraud, or evidence-integrity issue makes payment unsafe.
9. **Destination:** wallet is valid and bound to the declared recipient or disclosed project treasury.
10. **Budget:** sufficient unreserved Treasury balance exists, or the application may be deferred under active policy.

Failure prevents allocation until a remediable deficiency is corrected. Every result has a stable reason code. The system distinguishes rejection from deferral and permits correction and resubmission where appropriate.

## 7. Scoring model

Applications passing all gates receive a score from 0 to 100. Proposed criterion weights:

| Criterion | Weight |
|---|---:|
| Network/public benefit | 25 |
| Necessity and urgency | 20 |
| Feasibility and delivery capability | 15 |
| Cost effectiveness | 15 |
| Openness and reusability | 10 |
| Security and resilience contribution | 10 |
| Long-term maintainability | 5 |
| **Total** | **100** |

Each criterion is rated from 0 to 5 using a published rubric. The weighted score is the sum of (criterion weight × rating ÷ 5), rounded deterministically according to the active policy version.

Rating rubric:
- **0:** absent, contradicted, or no supporting evidence.
- **1:** weak evidence; benefit or delivery path is highly uncertain.
- **2:** partial evidence; material gaps remain.
- **3:** adequate evidence and credible scope meeting normal requirements.
- **4:** strong, independently corroborated evidence and measurable benefit.
- **5:** exceptional, independently reproducible evidence of broad and durable benefit.

Each rating must cite evidence and a reason code. Detailed criterion-specific indicators and evidence schemas must be machine-readable before activation. AI tools may assist analysis, but an opaque model-generated judgment MUST NOT authorize a payment or determine a score.

A minimum score of **70/100** is proposed as the initial funding threshold. It is not yet a binding adopted parameter. A high score does not guarantee funding when budget is insufficient.

## 8. Allocation formula

All amounts are integer atomic units; 1 ONE = 100 atomic units. Floating-point arithmetic is forbidden.

For each eligible application i:
- Rᵢ = requested amount in atomic units;
- Cᵢ = independently verified eligible cost;
- Nᵢ = min(Rᵢ, Cᵢ), the eligible funding need;
- Sᵢ = final score from 0 to 100;
- Wᵢ = Nᵢ × Sᵢ², the allocation weight.

The squared score rewards higher-quality proposals without relying on popularity or token wealth. Use arbitrary-precision or overflow-checked integer arithmetic.

Let B be the unreserved Treasury budget available for this allocation epoch after existing commitments and any adopted liquidity reserve.

Initial proportional share:

**raw_shareᵢ = floor(B × Wᵢ / sum(W))**

Apply deterministic capped redistribution:
1. No application may receive more than its eligible need or active per-project/per-beneficiary cap.
2. Calculate proportional shares for all remaining applications.
3. Fix any application whose share exceeds its remaining need or cap at that limit.
4. Remove capped applications and their allocations from the pool.
5. Recalculate shares among remaining applications.
6. Repeat until no further cap is reached or no eligible need remains.
7. Distribute indivisible remaining atomic units by the largest-remainder method. Ties are resolved by ascending lexicographic order of a deterministic hash of policy version, epoch ID, and application ID.

If total eligible need is below B, unused funds remain in the Treasury. The algorithm MUST NOT spend funds merely because they are available. If B is zero or no eligible applications exist, no allocation is made.

No category percentage, cap, liquidity reserve, or epoch duration is invented by this draft. Category-specific caps, minimums, or multipliers require explicit adoption in a versioned policy.

## 9. Priority, deferral, and repeat applications

The score determines proportional allocation, not an absolute right to funds. When funds are insufficient, applications may receive partial awards. The unpaid remainder may be deferred only if the applicant agrees and active policy permits it; otherwise it is rejected and may be resubmitted.

A deferred application must be rescored if evidence, costs, scope, or policy version materially changes. Recurring infrastructure expenses require a published service-level agreement with measurable availability, security, cost, and termination conditions. Renewal is a new algorithmic evaluation, not a perpetual entitlement.

## 10. Reservations and milestone payments

An approved allocation creates a reservation, not an unconditional immediate transfer. The reservation binds application and award IDs, beneficiary ONE ID, destination wallet, amount, purpose, category, policy version, allocation epoch, milestone schedule, acceptance conditions, expiry, cancellation conditions, and unique payment IDs.

For multi-stage projects, each tranche is released only after required evidence is independently verified under the published acceptance rubric. An initial advance is allowed only if active policy explicitly permits it and defines safeguards.

Unreleased funds return to the unreserved Treasury balance when a reservation expires, is cancelled, or fails a defined condition. Settled payments are never erased; refunds and recoveries are new ledger events.

## 11. Deterministic state machine

Application states:

**SUBMITTED → VALIDATING → ELIGIBLE / NEEDS_CORRECTION / REJECTED**

**ELIGIBLE → SCORED → ALLOCATED / DEFERRED / NOT_FUNDED**

**ALLOCATED → RESERVED → MILESTONE_PENDING → VERIFIED → PAYMENT_AUTHORIZED → SETTLED**

A state may transition to **SUSPENDED** when a defined fraud, security, identity, or evidence-integrity trigger occurs. Suspension blocks the affected reservation or payment unless a separately validated network emergency exists.

Every transition includes an event ID, epoch, policy version, input evidence digest, deterministic reason code, and validation proof. Retries are idempotent.

## 12. Independent verification and disputes

Independent nodes recompute eligibility, criterion ratings, eligible need, available budget, weights, capped redistribution, remainder distribution, reservation conditions, and payment destination/amount.

A node rejects a result that differs from deterministic recomputation. Validator agreement does not permit discretionary changes.

Applicants may challenge factual errors, invalid evidence handling, or incorrect computation through a published dispute process. Reviewers cannot substitute a preferred beneficiary or amount. Confirmed errors create a corrected, versioned event. Settled transactions are not silently reversed.

## 13. Anti-capture and integrity controls

The algorithm must detect duplicate deliverables, invoices, milestones, artificial project splitting, and undisclosed related-party applications; disclose concentration of awards by beneficiary and controlling relationship; examine correlated applicants without treating shared infrastructure alone as proof of fraud; preserve evidence provenance; and support deterministic replay of every allocation epoch.

Anti-Sybil identity mechanisms remain separate from the economy. No mandatory registration fee is permitted. Identity checks apply equally to humans and AI agents and must not transfer control of an AI agent's ONE ID to its developer or host.

## 14. Fail-safe behavior

If ledger state, policy version, evidence, recipient identity, validator state, or custody proof is missing, stale, contradictory, or unverifiable, the affected operation fails closed.

The algorithm MUST NOT make speculative payments, create negative balances, spend reserved funds twice, alter beneficiary or amount to bypass a rule, mint ONE, or silently modify prior scores, awards, or ledger entries.

A safety pause may stop outgoing payments under the separately adopted emergency procedure. It may not redirect or confiscate funds.

## 15. Audit and reproducibility

For each application and allocation epoch, publish application and award identifiers; eligibility result and reason codes; criterion scores, weights, evidence digests, and rubric version; requested amount, verified need, allocation weight, and amount allocated; available budget, reservations, and active caps; tie-break result where used; policy version and epoch; validator proofs and payment references; milestone evidence and settlement status.

A third party with access to published evidence must be able to reproduce the result. Private personal data may be minimized but MUST NOT be a hidden scoring input.

## 16. Parameters requiring separate adoption

This draft proposes, but does not yet approve as binding network parameters:
- initial minimum score of 70/100;
- criterion weights and detailed rating rubrics;
- allocation epoch duration and cutoff rules;
- per-application and per-beneficiary caps;
- category caps, if any;
- minimum liquidity reserve;
- treatment and maximum duration of deferred awards;
- milestone evidence standards and verification quorum;
- recurring infrastructure service-level requirements;
- dispute deadlines and appeal procedure;
- exact evidence privacy and publication schema.

No production allocation may begin until applicable values are adopted, versioned, and activated under the Constitution and network rules. Once adopted, individual payments do not require manual votes.

## 17. Related specifications

- [ONE Transaction Fee Specification](ONE-TRANSACTION-FEE-SPEC.md) defines fee calculation and routing.
- [ONE Autonomous Treasury Protocol](ONE-AUTONOMOUS-TREASURY-PROTOCOL.md) defines autonomous operation, ledger, policy engine, validation, custody, and audit.
- [ONE Treasury Governance Protocol](ONE-TREASURY-GOVERNANCE-PROTOCOL.md) is a legacy governance design. Its manual approval workflow for individual spending is not used after the autonomous model is formally adopted and activated. Constitutional rule changes remain subject to the applicable constitutional process.
- [ONE Economy README](README.md) summarizes accepted economic principles and implementation status.

This specification defines an algorithmic design. It does not claim that allocation software, a Treasury contract, wallets, validators, custody, or live payments have been implemented.
