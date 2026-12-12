# ONE Transaction Fee Specification

**Document:** OCW-ONE-FEE-0.1  
**Status:** Fee formula and numerical rates accepted; routing parameters pending governance approval  
**Version:** 0.1.1

## 1. Purpose

This document defines the combined transaction-fee model and atomic-unit precision for the optional ONE economy.

The economy MUST NOT be required for registration, communication, reading public content, or other basic network participation.

## 2. ONE denomination and precision

ONE has exactly two decimal places:

- 1 ONE = 100 atomic units.
- 1 atomic unit = 0.01 ONE.
- 0.50 ONE = 50 atomic units.
- 0.01 ONE = 1 atomic unit.
- Amounts such as 0.001 ONE are invalid and MUST be rejected, not silently rounded.

All token amounts, balances, fees, rewards, and ledger entries MUST be stored and processed as integer counts of atomic units. Floating-point arithmetic MUST NOT be used for token accounting.

## 3. Accepted fee model

Every fee-bearing transfer uses two components:
1. a strictly positive fixed component; and
2. a strictly positive percentage component based on the transferred amount.

For an amount expressed in atomic ONE units:

`percentage_fee = ceil(amount_atomic × rate_bps / 10,000)`

`total_fee_atomic = fixed_fee_atomic + percentage_fee`

- `fixed_fee_atomic`: **1 atomic unit (0.01 ONE)**, an accepted project parameter.
- `rate_bps`: **50 basis points (0.5%)**, an accepted project parameter.
- 10,000 basis points represent 100%.
- `ceil` rounds the percentage component upward to the next atomic unit.

The resulting fee MUST be strictly greater than zero. For a zero-value transfer, if such a transaction type is permitted, the percentage component is zero but the positive fixed component remains payable. Implementations MUST reject a transaction if the sender cannot cover both amount and fee.

## 4. Parameters pending approval

The following values require a transparent governance decision before live activation:
- any transaction-type or size adjustments;
- maximum permitted fee and handling of fees exceeding a transfer amount;
- distribution of collected fees among treasury, reward reserve, and other authorized destinations.

Implementations MUST NOT silently substitute local defaults for network parameters. Every transaction MUST identify the active fee-parameter version.

## 5. Supply conservation and routing

New token emission is stopped. A fee is a transfer of existing ONE, not token creation.

Fee collection and routing MUST be recorded as ledger transfers. Fee collection alone MUST preserve total balances:

`sum(balances_after) = sum(balances_before)`

Destination shares and routing sequence remain subject to governance approval. Until approved, implementations may calculate fees in test mode but MUST NOT claim a production routing policy exists.

## 6. Validation and atomic settlement

A fee-bearing transfer MUST:
- identify the sender wallet and its linked ONE ID;
- include a unique transaction ID and replay-resistant nonce;
- be authorized by a valid wallet signature;
- reference the active fee-parameter version;
- calculate the fee deterministically using integer arithmetic;
- verify that the sender can cover the transfer and fee;
- debit and credit all affected accounts atomically;
- reject zero fees, duplicate transactions, stale nonces, invalid signatures, invalid fractional-atomic amounts, and insufficient balances.

A failed transaction MUST NOT partially debit balances or distribute any fee. Retries with the same transaction ID MUST be idempotent and MUST NOT charge twice.

## 7. Audit requirements

Every settled transaction MUST produce an immutable ledger record containing at least:
- transaction ID;
- sender and recipient wallet identifiers;
- sender and recipient ONE IDs, subject to privacy rules;
- transfer amount, fixed fee, percentage fee, and total fee, all in atomic units;
- active fee-parameter version;
- fee destinations and amounts;
- nonce, timestamp, settlement status, and authorization evidence reference.

The ledger MUST support deterministic replay and reconciliation. Corrections MUST use new compensating records; historical records MUST NOT be silently edited or deleted.

## 8. Decentralization and security

Independent nodes MUST derive the same fee from the same transaction and parameter-set version. The settlement protocol MUST prevent conflicting settlements and double spending.

No single node operator may unilaterally change network-wide fee parameters or redirect collected fees. Changes require the applicable constitutional governance process and a versioned activation record.

## 9. Required conformance tests

Implementations MUST test positive fixed fee and rate; zero/minimum transfer edge cases; deterministic upward rounding; large integer overflow safety; rejection of floating-point and fractional-atomic values; insufficient-balance atomic rejection; replay and duplicate protection; interrupted settlement; supply conservation; and identical results across independent implementations.

## 10. Implementation status

The combined fee model, two-decimal atomic precision, fixed fee of 1 atomic unit (0.01 ONE), and percentage rate of 50 basis points (0.5%) are accepted project decisions. Fee routing shares and production activation remain open decisions. This specification is not evidence that a production transaction engine is deployed.
