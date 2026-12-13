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


## Independent validator verification

The verifier is implemented in `node/src/ocw_node/creator_reward_verifier.py`
as `MainnetCreatorRewardVerifier`. It uses the local BFT certificate archive
and the validator's `EpochTransitionStore`; it verifies the genesis command
and Mainnet activation command against the locally pinned manifest. Historical
certificates are checked against the validator set for their own epoch, with
the epoch chain and old-set transition anchors verified by the store.

The manifest fields are `network_id`, `genesis_hash`,
`original_creator_one_id`, and `genesis_command_digest`. The last field is
the SHA-256 digest of the BFT-certified genesis command, not a hash of one
particular quorum-signature subset. All validators must pin the same manifest
out of band.

The BFT command schemas are:

- `network.genesis`: network ID, genesis hash, and original creator ONE ID;
  accepted only at height 0 of the configured genesis validator epoch.
- `network.mainnet.activated`: the same three bindings; accepted only after
  the genesis certificate is archived, and rejected if any activation event
  is already archived.

Both commands are archived as BFT evidence and are not applied to the ONE ID
registry. Reward eligibility is checked independently by each validator.
`GovernanceRewardBridge` creates the verifier automatically when constructed
with `certificate_store`, `epoch_store`, and `trusted_genesis`; this must be
done before Treasury journal recovery. The bridge exposes
`prepare_creator_reward()` and `submit_creator_reward(height)`.

This is implementation support, not a claim that the actual OCW Genesis or
Mainnet activation records have been created. The manifest values and the
actual network genesis certificate must be established consistently by the
network's launch process before the reward can be prepared.
