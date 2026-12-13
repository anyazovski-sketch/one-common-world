# ONE Genesis BFT Finalization

## Purpose

This layer turns the unanimous pre-genesis ceremony certificate into the first
application command of the BFT log. The complete ceremony certificate is carried
inside the command, not referenced by an untrusted external URL.

## Canonical first command

The command is `network.genesis` at epoch `0`, height `0`. It contains:
- network ID;
- `sha256:` Genesis object hash;
- original creator ONE ID;
- complete unanimous Genesis Ceremony certificate.

The BFT value digest commits to every certificate field and every validator
approval. Every initial validator independently verifies the same pinned
ceremony digest, all Ed25519 signatures, the exact initial validator keys, and
the fault-tolerance parameter before PREPARE.

## Finalization and durable application

After a valid PREPARE/COMMIT quorum finalizes height zero:
1. the ordinary BFT commit-certificate archive stores the certificate;
2. the Genesis application store atomically records the immutable command,
   BFT epoch/height, command digest, Genesis hash, and ceremony digest;
3. duplicate delivery of the identical finalized command is idempotent;
4. a different Genesis at the singleton Genesis slot is rejected and must
   quarantine the node.

The node refuses later BFT application commands while a configured Genesis
finalization store remains empty.

## Restart and catch-up

On restart, `CommitCertificateStore.recover_after_restart` replays the
archived height-zero commit certificate through the same Genesis application
handler. A returning validator imports the missing certificate from a pinned
peer, verifies its PREPARE and COMMIT proofs against the configured initial
validator set, and only then applies the Genesis record. The Genesis record is
also independently queryable from the durable application store.

## Trust requirements

The expected ceremony proposal digest is supplied as a local operator-pinned
configuration value. It must not be learned from the peer being verified.
The complete certificate is included in the BFT command and is covered by the
BFT value hash. The initial validator set in the certificate must exactly match
the validator set configured locally for epoch zero.

## Qualification limits

The portable four-process runtime creates temporary local validator keys and a
local-only Genesis fixture, signs the ceremony with all four generated keys,
and drives the first command through the actual P2P/BFT message path. This is
software qualification on one host, not proof of four independent operators,
production key custody, HSM/KMS protection, or a deployed public Mainnet.
