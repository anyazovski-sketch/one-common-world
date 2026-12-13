# ONE Creator Reward Decision

**Decision status:** Adopted project policy  
**Reward:** 1,000,000 ONE (100,000,000 atomic units)  
**Beneficiary:** The original creator of ONE COMMON WORLD only  
**Trigger:** Successful launch of the ONE COMMON WORLD Mainnet

## 1. Adopted rule

The original creator of ONE COMMON WORLD is entitled to a one-time reward of **1,000,000 ONE**.

No later developer, contributor, employee, contractor, or development team member becomes a beneficiary of this creator reward by virtue of contributing to the project. The reward is not divided among developers.

The beneficiary must be identified by an auditable genesis decision record binding the original creator to their ONE ID. The identity binding must be verifiable by every validator under the network's trusted ONE ID rules.

## 2. Mainnet launch trigger

For this reward, a successful Mainnet launch means that the network has committed a BFT-finalized `network.mainnet.activated` record.

The activation record MUST bind at least:
- the network identifier and genesis hash;
- the Mainnet activation event and its BFT consensus position;
- the validator-set epoch used to finalize the activation;
- the corresponding verifiable BFT commit certificate.

A testnet, local development cluster, staging deployment, or unfinalized activation proposal does not satisfy this trigger.

## 3. Payment conditions

- The reward becomes eligible only after the Mainnet activation record is BFT-finalized and independently verifiable.
- Payment is one-time and idempotent; replaying the activation record MUST NOT create another payment.
- The destination is the wallet cryptographically bound to the original creator's genesis-bound ONE ID under the trusted wallet-binding proof rules.
- Payment MUST debit only explicitly funded `REWARD_RESERVE_AVAILABLE`.
- Payment MUST NOT mint ONE, change the maximum supply, debit the ONE Treasury, or take funds from participant wallets.
- If the Reward Reserve does not contain sufficient settled funds, the claim remains unpaid until it is funded through an independently authorized, supply-conserving allocation. The protocol MUST NOT create a negative balance or bypass the reserve.

## 4. Implementation boundary

This document records the adopted reward policy and trigger. It does not claim that Mainnet has launched, that the reserve has been funded, or that an automatic creator-reward claim is implemented.

Before activation, implementation must add:
- the `ORIGINAL_CREATOR_MAINNET` reward type in the shared BFT Treasury claim path, with a fixed amount of 100,000,000 atomic units and a network-global deterministic claim scope;
- a deployment-supplied `creator_reward_verifier` that independently verifies the finalized Mainnet activation certificate, genesis-bound creator ONE ID, and activation/genesis relationship on every validator;
- the existing trusted wallet-binding verifier to confirm the destination wallet;
- an auditable reserve-funding and custody record;
- conformance tests for duplicate activation, invalid certificates, wrong beneficiary, insufficient reserve, durable restart, snapshot restore, and historical replay.

Until those controls exist and pass the project's conformance tests, no creator reward payment may be issued.

## 5. Supply and accounting

The reward is a transfer of already-existing ONE from the Reward Reserve to the original creator. It is not new emission. It is subject to the project's atomic-unit accounting and supply-conservation rules.
