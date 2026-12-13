# ONE COMMON WORLD — Production Genesis Preparation Runbook

## Status boundary

The `ocw-genesis prepare` command creates a deterministic **unsigned proposal**.
It does not constitute a Genesis Ceremony, BFT finality, or a Mainnet launch.

## Required inputs

1. A verified human creator ONE ID revision-1 document, provisioned locally.
2. A validator public-key inventory. Validator private keys must be generated and
   retained independently by each operator, preferably in hardware-backed
   custody. Never collect validator private keys in the repository or a shared
   proposal bundle.
3. A network ID selected by the initial operators.
4. A reviewed ruleset SHA-256 hash.
5. Fault-tolerance parameter `f`; the initial set must contain at least `3f+1`
   distinct validators.

## Preparation

The tool verifies the creator's self-signature, requires a human participant
identity, checks validator IDs and Ed25519 public keys, and computes the
canonical validator-set hash, Genesis hash, and unanimous ceremony proposal
digest. The output directory is private and created without overwriting files.

## Review and ceremony

Before signatures are collected, every initial operator must independently
compare the proposal fields and hashes through an authenticated channel.
Each validator then signs the exact proposal with its own local validator
private key. Every initial validator must approve; partial approval is not a
Genesis certificate. The resulting complete certificate must be verified by
all operators, and its proposal digest must be pinned independently on every
validator.

## BFT finalization

The complete certificate is carried inside the first `network.genesis`
application command at epoch 0, height 0. Every validator checks the same
operator-pinned ceremony digest, exact validator set and fault-tolerance
parameter before participating in BFT. The Genesis finalization store and BFT
commit-certificate archive must persist the finalized record. Operators must
query each validator after restart and verify the same Genesis hash, command
digest and ceremony digest.

## Prohibited shortcuts

- Do not use the local four-process qualification keys as Mainnet validator
  identities.
- Do not use `oneid-local-creator-fixture` as the original creator identity.
- Do not let a peer supply the trust pin used to authenticate that peer.
- Do not accept a subset of initial validators as unanimous ceremony approval.
- Do not treat a GitHub Actions pass as a real Genesis ceremony or deployment.

## Outstanding production requirements

The project still needs independent validator operators and hosts, production
key custody/HSM or equivalent, out-of-band ceremony digest distribution,
independent security review, real BFT signing and finalization, durable backup
and rollback-anchor services, and post-restart verification on every operator's
node. Until those steps are completed, the network Genesis remains uncreated.
