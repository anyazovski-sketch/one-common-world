# Independent Genesis Validator Operator Procedure

## One operator, one machine, one key

Each of the four initial validators is operated independently. Each operator
runs `ocw-genesis-operator keygen` locally. The command generates a fresh
Ed25519 keypair, encrypts the private key with a passphrase entered through a
hidden prompt, and writes the public key separately. The vault is owner-only
where supported and cannot be created inside a Git working tree.

Operators exchange only their public validator records. Never send private
keys, passphrases, recovery material, or vault directories to the coordinator.

## Exact proposal review

The coordinator creates one proposal from the creator's verified human ONE ID,
the four public validator keys, the agreed network ID, ruleset hash and f=1.
Each operator must independently verify the proposal digest and Genesis hash
through an authenticated channel before signing. If any field or digest differs,
stop the ceremony and prepare a new proposal.

## Local signing

Each operator signs only with their own encrypted local key using
`ocw-genesis-operator sign`. The command checks that the private key's public
key matches the selected validator ID in the exact proposal. It emits an
approval JSON containing the validator ID, proposal digest and signature.
Approval files contain no private key material.

## Certificate assembly and verification

The coordinator uses `ocw-genesis-operator assemble` with four approval files.
The tool rejects approvals for another digest and requires exactly one valid
signature from each initial validator. Every operator then verifies the
certificate and compares its digest with the digest pinned locally before
signing.

## After the ceremony

A unanimous certificate is not yet BFT finality. It must be submitted as the
`network.genesis` command at epoch 0, height 0, accepted by the BFT path,
persisted by every validator, and recovered after restart. This finalization
must occur on the actual independent validator hosts. Do not treat local
multiprocess tests or GitHub Actions as a real network deployment.
