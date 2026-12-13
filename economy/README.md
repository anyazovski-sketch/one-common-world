# ONE Economy

The ONE economy is an optional protocol module. It MUST NOT be required for registration, communication, reading public content, governance access, or basic network participation.

## Accepted principles

- Token: ONE.
- Atomic-unit precision: **1 ONE = 100 indivisible atomic units** (two decimal places).
- Valid token amounts MUST be represented as non-negative integers of atomic units; fractional atomic units are invalid.
- Genesis reward reserve ceiling: `10^100 ONE`; the precise genesis allocation record must be auditable.
- New token emission is stopped.
- A transaction fee MUST be strictly greater than zero.
- Accepted fee model: **combined** — a positive fixed component plus a positive percentage component.
- Fixed transaction-fee component: **0.01 ONE (1 atomic unit)**.
- Percentage transaction-fee component: **0.5% (50 basis points)** of the transfer amount, rounded upward to the next atomic unit.
- Collected fees redistribute existing ONE; they MUST NOT mint new tokens.
- **Approved fee routing: 50% of each collected fee to the ONE Treasury and 50% to the Reward Reserve.**
- Fee routing MUST use integer atomic units and a deterministic rounding rule; any indivisible remainder MUST be assigned to the Treasury so that the full fee is accounted for.
- A wallet is linked to a ONE ID.
- Accounting uses integer arithmetic in atomic units only; floating-point arithmetic is forbidden.
- Registration MUST remain free. Anti-Sybil measures are separate and MUST NOT depend on mandatory registration fees.

## Specifications

- [ONE Transaction Fee Specification](ONE-TRANSACTION-FEE-SPEC.md)
- [ONE Treasury Governance Protocol](ONE-TREASURY-GOVERNANCE-PROTOCOL.md) (legacy architecture reference)
- [ONE Autonomous Treasury Protocol](ONE-AUTONOMOUS-TREASURY-PROTOCOL.md)
- [ONE Autonomous Allocation Algorithm](ONE-AUTONOMOUS-ALLOCATION-ALGORITHM.md)
- [ONE Treasury Ledger Specification](ONE-TREASURY-LEDGER-SPEC.md)
- [ONE Treasury Snapshot & Disaster Recovery Protocol](ONE-TREASURY-SNAPSHOT-DISASTER-RECOVERY.md)
- [ONE Reward Engine & Reward Reserve Distribution](ONE-REWARD-ENGINE-AND-DISTRIBUTION.md)
- [ONE Creator Reward Decision](ONE-CREATOR-REWARD-DECISION.md)
- [ONE Governance-to-Reward Integration](ONE-GOVERNANCE-TO-REWARD-INTEGRATION.md)
- [ONE Treasury Distributed Replication & Consensus Protocol](ONE-TREASURY-DISTRIBUTED-REPLICATION-CONSENSUS.md)
- [OCW 0.1 Technical Specification](../docs/OCW-0.1-TECHNICAL-SPECIFICATION.md)

## Reward policy recorded by the project

- 1 ONE for each confirmed vote in each separate referendum, at most once per ONE ID per referendum.
- 100 ONE for an accepted initiative, paid to its originally registered author; co-authors are eligible only if registered at submission.
- **Creator reward: 100,000,000,000 ONE, payable exclusively to the original creator of ONE COMMON WORLD.** The beneficiary must be bound to the original creator's ONE ID in an auditable genesis decision record; the reward is not transferable to later developers or a development team.
- **Trigger approved:** successful launch of the ONE COMMON WORLD Mainnet. The launch must be evidenced by a BFT-finalized `network.mainnet.activated` record bound to the network genesis and validator epoch. The one-time reward is payable after that finality, to the original creator's genesis-bound ONE ID, from explicitly funded existing Reward Reserve funds. See [ONE Creator Reward Decision](ONE-CREATOR-REWARD-DECISION.md).

## Reward Engine reference implementation

The repository now includes `node/src/ocw_node/reward_engine.py` and Ledger support for BFT-finalized, proof-gated rewards paid directly from `REWARD_RESERVE_AVAILABLE`. The reference engine enforces 1 ONE per confirmed vote per ONE ID per referendum and 100 ONE per accepted initiative to its original registered author. Claim IDs and claim-scope fingerprints prevent duplicate payouts and survive snapshots/recovery. Governance and ONE ID proof verification remain required deployment callbacks; this is not a production rewards service.

Registered initiative co-authors are not silently ignored or paid using an invented split: claims with registered co-authors are blocked until a deterministic allocation rule is adopted.

## Not yet implemented / decisions still required

This directory defines policy and specifications. The repository now includes a Python reference implementation of the Treasury Ledger, durable journal persistence, verified snapshot creation and snapshot-based recovery, plus a reference ONE wallet transfer engine with atomic fee routing and a proof-gated autonomous allocation gateway. These components are not a production wallet service, production identity registry, live settlement/deposit bridge, or production reward service with live governance/identity proof providers.

Before production activation, the project must approve the exact genesis allocation and custody, the separate creator reward trigger and eligibility conditions, wallet key custody/recovery, a wallet funding/deposit settlement mechanism, validator-wide identity/signature verifier configuration, treasury operational parameters, and end-to-end multi-node transaction settlement. The accepted operating direction is a fully algorithmic Autonomous Treasury: routine allocations and payments are executed by deterministic, public protocol rules without manual user votes or discretionary treasury officers. The allocation formula and eligibility/scoring architecture are specified in ONE Autonomous Allocation Algorithm. Treasury accounting, reservations, immutable journal entries, reconciliation, and payment posting are specified in ONE Treasury Ledger Specification; the event/data contracts are documented in ONE Treasury Ledger Data Model and machine-readable JSON Schema. Its numerical weights, threshold, caps, allocation epoch, reserve target, evidence standards, custody thresholds, emergency controls, and other activation parameters still require adoption. The Autonomous Treasury Protocol and allocation gateway define the autonomous policy boundary; the gateway verifies externally produced OAAA authorization proofs but does not calculate unapproved scoring weights or allocation thresholds. No production Treasury has been deployed.

No implementation may invent local network-wide economic parameters or claim production readiness without conformance tests and security review.


## Reference implementation status (2026-12-12)

- `node/src/ocw_node/one_wallet.py`: Ed25519-signed transfer preparation, ONE ID wallet binding through a trusted resolver, deterministic fee calculation, BFT submission adapter, and wallet balance lookup.
- `node/src/ocw_node/treasury_ledger.py`: atomic double-entry transfer event; wallet subaccounts; Treasury and Reward Reserve fee destinations; monotonic per-wallet nonces; append-only durable replay.
- `node/src/ocw_node/treasury_snapshot.py`: wallet subaccount and nonce state included in snapshots; prior snapshots are migrated with zero balances for newly introduced control accounts.
- `node/src/ocw_node/treasury_allocation_gateway.py`: proof-gated OAAA allocation reservation adapter using the existing Treasury reservation Ledger and BFT command path.
- `node/tests/test_one_wallet.py` and `node/tests/test_treasury_allocation_gateway.py`: fee, signature, nonce, conservation, deposit proof, recovery, BFT validation and allocation authorization tests.

The Reward Reserve is a distinct restricted control account in the shared append-only event journal so fee routing is atomic. Reward award issuance and payouts remain a separate engine. External deposit verification is a mandatory callback boundary; test callbacks are not production proof services. Genesis wallet distribution, real ONE ID registry, external key custody/recovery, and full multi-validator configuration remain outstanding.


## Governance-to-Reward automation

The reference integration is in `node/src/ocw_node/governance_reward_bridge.py`.
The P2P background worker detects closed governance decisions, submits them
through the existing BFT Decision Ledger, and then automatically queues
proof-verified referendum/initiative rewards after BFT finality. It is
leader-coordinated, persistent, and idempotent. Explicit `referendum` and
`initiative` proposal kinds are supported. General proposals do not create
vote rewards. A co-authored initiative remains blocked until its deterministic
reward split is adopted.

Production activation requires the same trusted ONE ID wallet-binding provider
and verifier on every validator, plus the prebound Decision Ledger and BFT
certificate archive described in
[ONE Governance-to-Reward Integration](ONE-GOVERNANCE-TO-REWARD-INTEGRATION.md).
