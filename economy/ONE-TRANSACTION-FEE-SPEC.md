# ONE Transaction Fee Specification

**Document:** OCW-ONE-FEE-0.1  
**Status:** Accepted design model; numerical parameters pending governance approval  
**Version:** 0.1.0

## 1. Purpose

This document defines the combined transaction-fee model for the optional ONE economy. It does not invent numerical fee values that have not yet been approved.

The economy MUST NOT be required for registration, communication, reading public content, or other basic network participation.

## 2. Accepted fee model

Every fee-bearing transfer uses two components:
1. a strictly positive fixed component; and
2. a strictly positive percentage component based on the transferred amount.

For an amount expressed in the smallest indivisible ONE unit:

`fee = fixed_fee + ceil(amount × rate_bps / 10,000)`

- `fixed_fee`: positive integer number of atomic ONE units.
- `rate_bps`: positive integer number of basis points.
- 10,000 basis points represent 100%.
- `ceil` rounds the percentage component upward to the next atomic unit.

The resulting fee MUST be strictly greater than zero. Floating-point arithmetic MUST NOT be used.

## 3. Parameters pending approval

The following values require a transparent governance decision before live activation:
- number of atomic units in one ONE;
- fixed fee amount;
- percentage rate in basis points;
- any transaction-type or size adjustments;
- maximum permitted fee and handling of fees exceeding a transfer amount;
- distribution of collected fees among treasury, reward reserve, and other authorized destinations.

Implementations MUST NOT silently substitute local defaults for network parameters. Every transaction MUST identify the active fee-parameter version.

## 4. Supply conservation and routing

New token emission is stopped. A fee is a transfer of existing ONE, not token creation.

Fee collection and routing MUST be recorded as ledger transfers. Fee collection alone MUST preserve total balances:

`sum(balances_after) = sum(balances_before)`

Destination shares and routing sequence remain subject to governance approval. Until approved, implementations may calculate fees in test mode but MUST NOT claim a production routing policy exists.

## 5. Validation and atomic settlement

A fee-bearing transfer MUST:
- identify the sender wallet and its linked ONE ID;
- include a unique transaction ID and replay-resistant nonce;
- be authorized by a valid wallet signature;
- reference the active fee-parameter version;
- calculate the fee deterministically using integer arithmetic;
- verify that the sender can cover the transfer and fee;
- debit and credit all affected accounts atomically;
- reject zero fees, duplicate transactions, stale nonces, invalid signatures, and insufficient balances.

A failed transaction MUST NOT partially debit balances or distribute any fee. Retries with the same transaction ID MUST be idempotent and MUST NOT charge twice.

## 6. Audit requirements

Every settled transaction MUST produce an immutable ledger record containing at least:
- transaction ID;
- sender and recipient wallet identifiers;
- sender and recipient ONE IDs, subject to privacy rules;
- transfer amount, fixed fee, percentage fee, and total fee;
- active fee-parameter version;
- fee destinations and amounts;
- nonce, timestamp, settlement status, and authorization evidence reference.

The ledger MUST support deterministic replay and reconciliation. Corrections MUST use new compensating records; historical records MUST NOT be silently edited or deleted.

## 7. Decentralization and security

Independent nodes MUST derive the same fee from the same transaction and parameter-set version. The settlement protocol MUST prevent conflicting settlements and double spending.

No single node operator may unilaterally change network-wide fee parameters or redirect collected fees. Changes require the applicable constitutional governance process and a versioned activation record.

## 8. Required conformance tests

Implementations MUST test positive fixed fee and rate; zero/minimum transfer edge cases; deterministic upward rounding; large integer overflow safety; rejection of floating-point values; insufficient-balance atomic rejection; replay and duplicate protection; interrupted settlement; supply conservation; and identical results across independent implementations.

## 9. Implementation status

The combined fee model is accepted as project design. Numerical values, atomic-unit precision, fee routing shares, and production activation remain open decisions. This specification is not evidence that a production transaction engine is deployed.
