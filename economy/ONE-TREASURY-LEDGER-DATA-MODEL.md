# ONE COMMON WORLD Treasury Ledger Data Model & Event Schema

**Document:** OCW-TL-DM-0.1  
**Version:** 0.1.0  
**Status:** Treasury reference Ledger and wallet transfer postings implemented; complete protocol conformance and production activation pending  
**Parent:** [ONE Treasury Ledger Specification](ONE-TREASURY-LEDGER-SPEC.md)

## 1. Canonical wire rules

- Transport: UTF-8 JSON.
- Amounts: decimal strings containing non-negative integer atomic units only. JSON numeric amounts are forbidden to avoid precision loss.
- Precision: 1 ONE = 100 atomic units. `"1"` = 0.01 ONE; `"100"` = 1 ONE.
- IDs: UUIDv7 for ledger event, journal transaction, reservation, payment, and checkpoint IDs. ONE IDs and external transaction hashes retain their native protocol formats.
- Hashes: `sha256:<64 lowercase hexadecimal characters>`.
- Ordering: finalized consensus position (epoch, height, index), never client timestamps.
- History: immutable append-only events; corrections are new compensating events.
- Schema validation does not replace signature, authorization, consensus-finality, balance, or replay verification.

UUIDv7's timestamp component is not an ordering authority. Consensus position is authoritative.

## 2. Chart of accounts

Account codes and normal-balance conventions are protocol constants:

| Code | Account type | Normal balance | Meaning |
|---|---|---|---|
| `TREASURY_AVAILABLE` | Asset | Debit | Uncommitted Treasury assets |
| `TREASURY_RESERVED` | Asset | Debit | Assets committed to awards |
| `TREASURY_DISBURSEMENT_CLEARING` | Asset | Debit | Outgoing settlement bridge |
| `TREASURY_REFUND_CLEARING` | Asset | Debit | Incoming recovery bridge |
| `TREASURY_FEE_CLEARING` | Asset | Debit | Fee inflows pending reconciliation |
| `TREASURY_OPENING_EQUITY` | Equity | Credit | Genesis source/provenance |
| `TREASURY_FEE_INCOME` | Income | Credit | Settled Treasury fee receipts |
| `TREASURY_SETTLEMENT_OUTFLOW` | Expense | Debit | Settled Treasury payments |
| `TREASURY_RECOVERY_INCOME` | Income | Credit | Finalized refunds/recoveries |
| `TREASURY_CORRECTION_EQUITY` | Equity | Credit | Explicitly authorized correction counterpart only |
| `REWARD_RESERVE_AVAILABLE` | Restricted asset | Debit | Separate Reward Reserve control balance; reward payout rules remain separate |
| `NETWORK_SETTLEMENT_CLEARING` | Settlement liability | Credit | Counterpart for externally proven wallet deposits/locked ONE |
| `WALLET:<sha256(wallet_id)>` | Participant asset | Debit | Deterministic wallet subaccount; raw wallet IDs are not account strings |

No opening balance is implied or authorized by this chart. The correction account must never be used as a routine balancing plug.

Each account record contains account ID, account code, account type, normal balance, currency ONE, optional owner reference, lifecycle status, and creation consensus position. Award/project subaccounts must roll up exactly to control accounts and cannot create spendable balances.

## 3. Journal transaction

A journal transaction is the atomic accounting unit and contains:
- unique `journal_tx_id`;
- event type and schema version;
- ordered posting lines;
- source event and source component;
- related application, award, reservation, payment, or external transaction IDs;
- policy version and authorization references;
- finalized consensus position;
- idempotency key;
- previous journal hash and transaction hash;
- validation proof references.

Each posting line contains `account_id`, `side` (`DEBIT` or `CREDIT`), and positive integer-string `amount_atomic`. Zero-value lines are invalid. At least two lines are required and total debit must equal total credit.

Account normal-balance rules determine the effect on account balances. Implementations must not infer sign conventions ad hoc.

## 4. Balanced posting matrix

The following entries are balanced double-entry examples. Control-account projections and clearing-account lifecycle must be updated atomically with the journal.

| Event | Debit | Credit |
|---|---|---|
| Treasury fee finalized into clearing | TREASURY_FEE_CLEARING | TREASURY_FEE_INCOME |
| Fee clearing reconciled | TREASURY_AVAILABLE | TREASURY_FEE_CLEARING |
| Award reserved | TREASURY_RESERVED | TREASURY_AVAILABLE |
| Payment settled from reservation | TREASURY_SETTLEMENT_OUTFLOW | TREASURY_RESERVED |
| Unspent reservation released | TREASURY_AVAILABLE | TREASURY_RESERVED |
| Refund/recovery finalized | TREASURY_REFUND_CLEARING | TREASURY_RECOVERY_INCOME |
| Refund clearing reconciled | TREASURY_AVAILABLE | TREASURY_REFUND_CLEARING |
| Genesis funding recognized | TREASURY_AVAILABLE | TREASURY_OPENING_EQUITY |
| Wallet transfer | Recipient wallet + Treasury fee share + Reward Reserve share | Sender wallet |
| Wallet deposit proven by external settlement | Wallet subaccount | NETWORK_SETTLEMENT_CLEARING |
| Reward claim settled | Beneficiary wallet | REWARD_RESERVE_AVAILABLE |

The exact debit/credit effects must be represented consistently in the balance projection. For example, a credit to a debit-normal asset reduces that asset. Every event is validated against available/reserved constraints and the linked authorization/finality proofs.

A reservation is only a reclassification; it is not an outgoing payment. A payment reduces Treasury assets and records an expense. A refund is a new incoming event, not deletion or reversal of the original payment.

## 5. Event envelope

Every event contains:
- `event_id`: UUIDv7;
- `event_type`: registered versioned type;
- `schema_version`: exact schema version;
- `ledger_id`: stable ledger identifier;
- `source`: authenticated protocol component;
- `consensus_position`: epoch, height, and event index;
- `observed_at`: RFC 3339 UTC audit timestamp only;
- `idempotency_key`: stable source-scoped key;
- `correlation_id`: workflow identifier;
- `causation_id`: preceding event ID where applicable;
- `payload`: event-specific data;
- `proofs`: signatures, authorization, and finality proof references;
- `previous_event_hash`: previous event hash;
- `event_hash`: SHA-256 over canonical event bytes with this field omitted.

Registered event types:
- `treasury.fee.received.v1`
- `treasury.fee.reconciled.v1`
- `treasury.reservation.created.v1`
- `treasury.reservation.released.v1`
- `treasury.payment.authorized.v1`
- `treasury.payment.settled.v1`
- `treasury.refund.received.v1`
- `treasury.refund.reconciled.v1`
- `treasury.journal.corrected.v1`
- `treasury.checkpoint.committed.v1`
- `treasury.autonomous.reservation.created.v1`
- `economy.wallet.deposit.settled.v1`
- `economy.wallet.transfer.settled.v1`
- `economy.reward.claimed.v1`

Unknown event types and unsupported major schema versions are rejected.

## 6. Required payload bindings

**Fee received:** source transaction ID, router event ID, total fee atomic amount, Treasury share, Reward Reserve share, routing-rule version, finality proof. Both shares must sum exactly to the total fee. Treasury receives total fee minus floor(total fee / 2), preserving the approved odd-unit rule.

**Reservation created:** reservation ID, award ID, application ID, beneficiary ONE ID, destination wallet, amount, allocation epoch, OAAA policy digest, authorization proof.

**Payment authorized:** payment ID, reservation ID, award ID, milestone ID, beneficiary, destination wallet, exact tranche amount, evidence digest, validator authorization proof.

**Payment settled:** payment ID, settlement transaction ID, actual amount, destination, finality proof, authorization digest. Amount and destination must exactly match authorization.

**Reservation released:** reservation ID, release amount, deterministic reason, expiry/cancellation proof, resulting remaining amount.

**Refund received:** refund transaction ID, original payment ID, amount, parties, finality proof. Refund cannot exceed recoverable amount under the applicable award/recovery rule.

## 7. Reservation and payment state

Reservation fields: reservation ID, award ID, beneficiary ONE ID, destination wallet, original amount, settled amount, released amount, remaining amount, status, policy digest, created position, expiry condition.

Invariant:

`remaining_atomic = original_atomic - settled_atomic - released_atomic`

The result must never be negative. Reservation remaining balances must sum to the Treasury reserved control-account balance.

Payment states: `AUTHORIZED`, `SUBMITTED`, `SETTLED`, `FAILED_RETRYABLE`, `CANCELLED`. A retry uses the same payment ID and idempotency key. A settled payment cannot be executed again.

## 8. Hash and canonical serialization profile

Schema profile v0.1 selects:
- RFC 8785 JSON Canonicalization Scheme (JCS) for canonical JSON serialization;
- SHA-256 for event and journal hashes;
- UTF-8 canonical bytes;
- hash format `sha256:<lowercase-hex>`;
- event hash computed with the `event_hash` property omitted.

All monetary and potentially large integer values are strings, not JSON numbers. Any future hash or serialization migration requires a versioned protocol upgrade and explicit cross-version verification. Historical hashes must never be reinterpreted.

A checkpoint commits ledger ID, schema version, last finalized consensus position, last event ID/hash, journal transaction count, account projection digest, reservation projection digest, Merkle root over ordered journal transaction hashes, and consensus finality proof. A checkpoint cannot independently create or alter balances.

## 9. Deterministic validation order

1. Parse JSON and validate schema/version.
2. Validate identifiers and registered event type.
3. Authenticate source and signatures.
4. Validate consensus position and event-chain predecessor.
5. Check idempotency/replay status.
6. Validate policy and authorization activation.
7. Validate amount strings and atomic precision.
8. Validate event-specific business rules and recipient binding.
9. Recompute postings and verify debit equals credit.
10. Verify account availability, reservation limits, and no double spend.
11. Verify external settlement/finality proof where required.
12. Commit atomically or reject/defer with a stable reason code.

## 10. Stable reason codes

`SCHEMA_INVALID`, `SCHEMA_VERSION_UNSUPPORTED`, `IDENTIFIER_INVALID`, `SOURCE_UNAUTHORIZED`, `SIGNATURE_INVALID`, `CONSENSUS_POSITION_UNFINALIZED`, `EVENT_CHAIN_MISMATCH`, `IDEMPOTENCY_DUPLICATE`, `POLICY_NOT_ACTIVE`, `AUTHORIZATION_INVALID`, `AMOUNT_INVALID`, `ATOMIC_PRECISION_INVALID`, `JOURNAL_UNBALANCED`, `ACCOUNT_NOT_FOUND`, `ACCOUNT_FROZEN`, `INSUFFICIENT_AVAILABLE_BALANCE`, `RESERVATION_EXCEEDED`, `PAYMENT_ALREADY_SETTLED`, `SETTLEMENT_PROOF_INVALID`, `RECIPIENT_MISMATCH`, `RECONCILIATION_MISMATCH`, `DEPENDENCY_NOT_FINALIZED`, `STATE_CONFLICT`.

Machine codes are stable API values; localized messages are supplementary.

## 11. Implementation decisions still open

- exact UUIDv7 and native identifier profiles;
- account opening/genesis authorization and actual opening balances;
- event signature format and key rotation/revocation;
- settlement adapter and consensus proof format;
- Merkle tree construction and leaf ordering;
- data availability, replication, pruning, and privacy;
- exact account projection implementation and conformance vectors.

This model fixes the first wire-level profile but does not deploy a ledger or authorize live payments.


## 8. Reference implementation additions

The Python reference Ledger now uses the same durable append-only journal for
wallet subaccounts, fee routing and Treasury reservations. Wallet account IDs
are derived as `WALLET:` plus the lowercase SHA-256 digest of the wallet ID.
The Reward Reserve is a distinct restricted control account so the transfer
and its 50/50 fee split are one atomic journal event. This shared journal
boundary does not merge Reward Reserve payout authority with Treasury
allocation authority.

A finalized wallet transfer debits the sender wallet by amount plus fee and
credits the recipient wallet, `TREASURY_AVAILABLE`, and
`REWARD_RESERVE_AVAILABLE`. The Reward Reserve receives floor(total fee / 2);
Treasury receives the remainder. The transaction is double-entry balanced and
uses integer atomic units only.

Wallet deposits require an external settlement proof verifier. The
`NETWORK_SETTLEMENT_CLEARING` account is the accounting counterpart for
externally locked/settled value; the callback must verify the proof, wallet
ownership and ONE ID binding. No unverified wallet credit or token issuance
API is provided.

Autonomous allocation reservations use
`treasury.autonomous.reservation.created.v1` and require a configured,
independent authorization verifier on every validator and during journal
recovery. The gateway accepts proof from the adopted OAAA policy; it does not
calculate or invent unapproved scoring weights, thresholds, caps or epochs.


## 7. Reward claim event

`economy.reward.claimed.v1` contains a deterministic claim ID, reward type,
referendum/initiative source ID, beneficiary ONE ID and wallet, beneficiary
role, exact atomic amount, governance eligibility proof digest, identity
binding digest, authorization proof reference, and submission-time registered
co-author ONE IDs.

Only two fixed reward rules are accepted by the reference Ledger:

- `REFERENDUM_VOTE`: role `VOTER`, amount `100` atomic units (1 ONE).
- `ACCEPTED_INITIATIVE`: role `ORIGINAL_AUTHOR`, amount `10000` atomic units (100 ONE).

The Ledger requires a trusted reward eligibility verifier and a BFT event ID.
Settlement debits the restricted Reward Reserve and credits the beneficiary
wallet in one balanced journal entry. Claim-scope fingerprints prevent a
second payment for the same reward type, source ID and beneficiary ONE ID.
These fingerprints are included in snapshots and rebuilt from the journal.

If submission-time registered initiative co-authors exist, the reference
implementation rejects the claim until an adopted deterministic split rule
exists. See [ONE Reward Engine & Reward Reserve Distribution](ONE-REWARD-ENGINE-AND-DISTRIBUTION.md).
