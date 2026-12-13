# ONE COMMON WORLD — Initial Mainnet Validator Decision

Status: approved by the project founder.

## Initial configuration

- Initial validator count: **4**.
- Byzantine fault-tolerance parameter: **f = 1**.
- Minimum set size: **3f + 1 = 4**.
- Genesis Ceremony approval: unanimous approval by all four initial validators.
- Each validator has a distinct Ed25519 keypair generated and retained by its own operator.
- Each validator runs on independently administered infrastructure.

## Independence requirements

The four validators must not be four processes, containers, or virtual machines
controlled by one operator on one host. For Mainnet they must be controlled by
independent operators and have separately protected signing keys, separate
administrative access, and independent recovery procedures. Geographic and
network diversity should be used where practical.

The local four-process qualification is only a software integration test. It
does not satisfy the four-independent-operator requirement.

## Genesis procedure

1. Finalize the creator's real human ONE ID and verify its signed public document.
2. Select four independent initial validator operators.
3. Each operator generates its validator keypair locally and shares only its public key.
4. Agree on the network ID, ruleset hash, validator IDs, fault-tolerance value and Genesis proposal digest.
5. Every validator independently reviews and signs the identical Genesis proposal.
6. Verify the unanimous four-signature Genesis Ceremony certificate.
7. Pin the ceremony digest out-of-band on every validator.
8. Submit the certificate in `network.genesis` at epoch 0, height 0.
9. Verify durable Genesis finalization and certificate recovery after restart on all four nodes.

## Important distinction

Unanimity is the project's Genesis Ceremony rule. It is not a claim that every
later BFT block requires all four validators to vote. Subsequent consensus
uses the protocol's configured BFT quorum and fault-tolerance rules.

No production Genesis is considered created until the four independent
validators have completed the real ceremony and verified BFT finality.
