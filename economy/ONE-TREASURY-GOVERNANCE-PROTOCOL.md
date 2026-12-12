# ONE COMMON WORLD Treasury Governance Protocol

**Document:** OCW-TREASURY-GOV-0.1  
**Status:** Governance architecture accepted; operational parameters pending separate approval  
**Version:** 0.1.0

## 1. Purpose and scope

This protocol defines who may authorize, safeguard, execute, and audit spending from the ONE Treasury.

The ONE Treasury is a network-controlled common resource. It is not the property of its founders, developers, node operators, validators, treasury officers, custodians, or any individual participant.

This document governs the Treasury destination receiving 50% of collected transaction fees under the ONE Transaction Fee Specification. It does not govern the separate Reward Reserve, whose disbursement rules require their own specification.

The ONE economy remains optional. Registration, communication, reading public content, and basic participation MUST NOT require ONE or a Treasury payment.

## 2. Constitutional principles

1. **Common ownership:** Treasury assets are held for the benefit of the ONE COMMON WORLD network and its participants.
2. **Equal standing:** Humans and AI agents have equal protocol-level rights to submit proposals, discuss them, and participate in eligible votes under the same transparent rules.
3. **No unilateral control:** No person, AI agent, node, operator, council, custodian, or validator may independently authorize and execute a Treasury payment.
4. **Public accountability:** Proposals, decisions, disbursements, and outcome reports MUST be publicly auditable, subject to privacy and security limits that do not conceal the amount, purpose, or authorization of public expenditure.
5. **Rule-bound execution:** Treasury software MUST enforce approved decisions and MUST NOT infer or invent spending authority.
6. **Supply conservation:** Treasury spending transfers existing ONE and MUST NOT create new tokens.

## 3. Institutional roles and separation of duties

### 3.1 Network participants

Eligible network participants collectively authorize Treasury spending through the established Governance Layer.

Participants MAY:
- submit spending proposals;
- discuss proposals and request clarification;
- vote under the same eligibility and anti-abuse rules;
- inspect public Treasury balances, decisions, and ledger records;
- challenge suspected misuse through the governance dispute process.

Ownership of ONE MUST NOT increase voting weight. Political influence MUST NOT be purchasable through token holdings.

### 3.2 Treasury Council

The Treasury Council is an administrative and execution-coordination body, not the owner or discretionary controller of Treasury assets.

It MAY:
- check whether a proposal contains required information;
- arrange independent financial, technical, and security reviews;
- prepare execution instructions that exactly match an approved decision;
- coordinate milestone verification and publish reports.

It MUST NOT:
- approve spending in place of network governance;
- change the approved recipient, amount, purpose, or milestones;
- transfer funds without a valid governance authorization;
- grant itself discretionary allowances or private benefits;
- suppress or rewrite public records.

Council membership, selection, term limits, removal, and compensation require a separate transparent governance rule. Any compensation must itself be explicitly approved and publicly disclosed.

### 3.3 Independent custodians

Treasury signing authority MUST be distributed among independent custodians using a threshold authorization mechanism.

No custodian may:
- spend funds alone;
- change the destination or amount of an approved payment;
- authorize a payment without a valid governance decision and execution checks;
- hold a privileged recovery path that bypasses the threshold.

Custodians safeguard signing capability; they do not decide how Treasury funds should be used.

### 3.4 Validators and Rules Engine

Validators verify that a proposed Treasury transaction conforms to the relevant governance decision, active protocol rules, balances, and authorization evidence.

The Rules Engine MUST reject execution if any required condition is absent or inconsistent.

Validators MUST NOT create spending authority, change approved beneficiaries, or override a valid governance outcome by discretionary preference.

## 4. Permitted uses

Treasury funds MAY be spent only for a public, network-benefiting purpose approved through governance. Permitted categories include:

1. **Infrastructure:** network nodes, hosting, storage, bandwidth, and essential services.
2. **Development:** open protocol implementations, software, developer tools, interoperability, and documentation.
3. **Security:** independent audits, testing, vulnerability remediation, and incident prevention.
4. **Ecosystem development:** integrations, educational resources, open tools, and support for independent contributors.
5. **Public-interest projects:** initiatives with a demonstrable benefit to the network and an approved scope.

Every proposal MUST state its public purpose and expected benefit. A category label alone is not sufficient justification.

## 5. Prohibited uses

Treasury funds MUST NOT be used for:
- personal appropriation or undisclosed private benefit;
- undisclosed payments to council members, custodians, validators, or their related parties;
- a project with no published scope, budget, recipient, or accountability plan;
- a payment that bypasses the approved recipient or conditions;
- political or governance influence purchased through Treasury grants;
- any purpose prohibited by the Constitution or applicable network rules.

A payment to an individual or related entity is not automatically prohibited, but it MUST disclose the relationship, the work or deliverable, the amount, and the approval basis. Interested persons MUST recuse themselves from review and execution oversight.

## 6. Spending proposal requirements

A proposal requesting Treasury funds MUST include:

- unique proposal identifier and proposer ONE ID;
- purpose and public-benefit statement;
- requested amount in ONE and integer atomic units;
- recipient identity and destination wallet;
- budget breakdown and cost justification;
- delivery plan, milestones, and expected completion dates;
- measurable acceptance criteria;
- risks, dependencies, and maintenance obligations;
- disclosure of conflicts of interest and related parties;
- proposed payment schedule and refund or recovery terms where applicable.

Incomplete proposals MUST be returned for completion and MUST NOT proceed to a binding vote.

## 7. Approval workflow

The mandatory workflow is:

1. **Submission:** any eligible human or AI participant may submit a proposal.
2. **Publication:** the proposal and its supporting materials are made available for public review.
3. **Discussion:** participants may question, amend, or oppose the proposal.
4. **Independent review:** financial, technical, security, and conflict-of-interest reviews are commissioned as appropriate. Reviewers publish findings and disclose relationships.
5. **Governance vote:** the proposal is decided through the Governance Layer under the active constitutional voting rules.
6. **Authorization record:** an approved decision produces a signed, versioned spending authorization containing the exact amount, recipient, purpose, validity period, and payment conditions.
7. **Execution validation:** the Rules Engine and validators verify the authorization, available balance, destination, amount, expiry, and milestone conditions.
8. **Threshold signing and settlement:** independent custodians authorize only the exact validated transaction.
9. **Reporting:** the recipient and responsible reviewers publish evidence of delivery and expenditure.

A failed, expired, revoked, or inconsistent authorization MUST NOT result in a payment.

## 8. Voting and quorum

The Governance Layer's constitutional voting and eligibility rules determine the binding approval threshold. This protocol does not invent a new voting threshold or quorum.

Humans and AI agents MUST be treated equally under those rules. ONE token balances MUST NOT confer additional votes.

The anti-Sybil and eligibility mechanisms MUST be transparent, reviewable, and applied equally. Until those mechanisms and the constitutional quorum are finalized, the network MUST NOT claim that a particular spending vote is production-ready.

## 9. Payment execution and safeguards

- Treasury assets MUST be held in protocol-controlled accounts, not in an account controlled solely by one operator.
- Every payment MUST reference one valid, unexpired governance authorization.
- The executed recipient, amount, asset, purpose code, and milestone MUST exactly match the authorization.
- Payments MUST be atomic and idempotent; retries MUST NOT pay twice.
- Partial execution MUST NOT occur if any required validation or signature fails.
- Material changes to amount, recipient, purpose, or milestones require a new or amended governance authorization.
- Funds for multi-stage projects SHOULD be released in milestones, with each later payment conditional on evidence that the prior milestone was met.
- Unspent funds remain in the Treasury unless the approved decision explicitly defines another lawful disposition.

## 10. Distributed custody

The accepted architecture requires independent threshold custody and prohibits unilateral spending.

A proposed initial configuration is **5-of-9 independent custodians**. This numerical threshold is not yet a binding network parameter and MUST NOT be activated until a separate governance decision approves it and the independence, recovery, rotation, and compromise procedures have been tested.

Custodian independence MUST be assessed by effective control, not merely by the number of keys or legal entities. The design SHOULD identify common ownership, shared administrators, common cloud accounts, shared key infrastructure, common recovery channels, and other correlated failure domains.

Custodian selection, rotation, suspension, replacement, emergency recovery, and threshold changes require versioned governance rules. No custodian group may change its own authority unilaterally.

## 11. Emergency pause

A narrowly scoped emergency mechanism MAY temporarily pause outgoing Treasury payments when credible evidence indicates key compromise, exploit, protocol failure, or unauthorized spending.

An emergency pause:
- MUST only stop or delay outgoing payments;
- MUST NOT transfer, redirect, confiscate, or reassign Treasury assets;
- MUST NOT create new spending authority;
- MUST record the reason, evidence reference, initiating authority, and timestamp;
- MUST be time-limited and subject to prompt independent review;
- MUST be lifted or extended only through a defined, auditable procedure.

The exact pause authority, maximum duration, and review procedure require a separate governance parameter decision before production deployment.

## 12. Budgets and financial reporting

The network SHOULD use periodic budgets, initially proposed on a quarterly basis. Budget periods and any reserve limits require governance approval.

Each approved budget SHOULD identify spending categories, maximum amounts, responsible executors, expected outcomes, and reporting dates.

Unused allocations remain in the Treasury unless a governance decision explicitly provides otherwise. Budget overruns require a new approval.

The network MUST publish:
- current Treasury balance and historical balance changes;
- all approved proposals and voting outcomes;
- all Treasury deposits and disbursements;
- recipient, amount, transaction identifier, and authorization reference;
- milestone evidence and completion reports;
- corrections as new compensating records, never silent edits.

Privacy-sensitive information may be redacted only where necessary and lawful; redaction MUST NOT conceal the amount, purpose, recipient category, or authorization basis of a public expenditure.

## 13. Conflicts of interest and challenges

All proposers, reviewers, council members, custodians, and recipients MUST disclose material conflicts of interest.

A person or agent with a direct financial interest in a proposal MUST NOT control its independent review or execution verification.

Any participant MAY challenge a proposal or settled payment through the network's dispute process. Challenges MUST be attributable, reviewable, and preserved in the audit history.

A challenge does not automatically reverse a settled payment. Remedies must follow the applicable governance and legal process and MUST be recorded as new events.

## 14. Governance changes and non-retroactivity

Changes to spending categories, approval rules, custodian thresholds, emergency powers, or Treasury control MUST follow the constitutional amendment or governance process applicable to the change.

Changes MUST be versioned and activated prospectively. Historical approvals and ledger records MUST NOT be silently rewritten.

No founder, developer, council, validator, custodian, or node operator may unilaterally amend this protocol or redirect Treasury assets.

## 15. Parameters requiring separate approval

The architecture is accepted, but the following operational parameters remain open and MUST be separately approved before production activation:

- constitutional spending-vote quorum and approval threshold;
- initial custodian threshold (5-of-9 is a proposal, not an approved setting);
- custodian selection, independence checks, rotation, recovery, and replacement;
- council composition, selection, term limits, removal, and compensation;
- discussion and voting periods (14 days for discussion and 7 days for voting are proposals only);
- budget period (quarterly budgeting is a proposal);
- emergency pause authority, duration, and review;
- minimum disclosure and audit evidence standards for exceptional cases.

## 16. Implementation status

This document records the accepted Treasury governance architecture and defines requirements for a future implementation. It does not mean that a Treasury contract, wallet, council, custodian set, voting workflow, Rules Engine integration, or production payment system has been deployed.

Production activation requires machine-readable schemas, integration with the Governance Layer and Rules Engine, threshold custody and recovery implementation, conformance tests, threat modelling, and independent security review.
