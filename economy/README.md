# ONE Economy

The ONE economy is an optional protocol module. It MUST NOT be required for registration, communication, reading public content, governance access, or basic network participation.

## Accepted principles

- Token: ONE.
- Genesis reward reserve ceiling: `10^100 ONE`; the precise genesis allocation record must be auditable.
- New token emission is stopped.
- A transaction fee MUST be strictly greater than zero.
- Accepted fee model: **combined** — a positive fixed component plus a positive percentage component.
- Collected fees redistribute existing ONE; they MUST NOT mint new tokens.
- A wallet is linked to a ONE ID.
- Accounting uses integer/fixed-point arithmetic only; floating-point arithmetic is forbidden.
- Registration MUST remain free. Anti-Sybil measures are separate and MUST NOT depend on mandatory registration fees.

## Specifications

- [ONE Transaction Fee Specification](ONE-TRANSACTION-FEE-SPEC.md)
- [OCW 0.1 Technical Specification](../docs/OCW-0.1-TECHNICAL-SPECIFICATION.md)

## Reward policy recorded by the project

- 1 ONE for each confirmed vote in each separate referendum, at most once per ONE ID per referendum.
- 100 ONE for an accepted initiative, paid to its originally registered author; co-authors are eligible only if registered at submission.
- The creator reward and its exact trigger must be specified in a separate genesis/reward decision record before implementation.

## Not yet implemented / decisions still required

This directory currently defines policy and specifications; it does not yet contain a production wallet, transaction engine, treasury, or reward engine.

Before production activation, the project must approve atomic-unit precision, exact fixed fee and percentage rate, fee-routing shares, treasury replenishment rules, genesis allocation and custody, creator reward trigger, reward payout ledger, wallet key custody/recovery, and transaction settlement integration.

No implementation may invent local network-wide economic parameters or claim production readiness without conformance tests and security review.
