# ONE ID Production Provisioning

## Scope

The local provisioning command creates a self-certifying human ONE ID and
encrypted local custody artifacts. It does not claim that the identity is
already registered by a live network or anchored in Mainnet Genesis.

## Command

`ocw-one-id create --directory <new-private-directory> --display-name <name>`

Defaults: three recovery guardians and a 2-of-3 threshold. The tool asks for a
separate passphrase and confirmation for the controller key and each guardian
key. Passphrases must contain at least 14 characters. The tool never prints
private keys or passphrases.

## Files

- `one-id.json`: public, self-signed ONE ID revision 1 document.
- `identity-vault.json`: public vault manifest and recovery guardian public keys.
- `encrypted-keys/controller.pk8.pem.enc`: encrypted controller private key.
- `encrypted-keys/guardian-N.pk8.pem.enc`: encrypted recovery guardian private keys.

The output directory and private key directory are owner-only where supported;
key files are created with mode 0600. The command refuses to overwrite a
non-empty directory.

## Recovery custody

A 2-of-3 threshold is meaningful only if guardian key material and its
passphrase are held by independent custodians or independent secure locations.
Keeping all three guardians and all passphrases together on one device defeats
the intended separation. The creator should keep a separate encrypted offline
backup of the controller key. Loss of the controller and insufficient guardian
approvals means the identity cannot be recovered.

## Genesis binding sequence

1. Provision the creator identity on a trusted local computer.
2. Independently verify the ONE ID document and record its exact `one_id`.
3. Configure the production Genesis manifest's `original_creator_one_id` to
   that exact identifier; remove all local fixture identifiers.
4. Generate validator keys independently on each validator host or HSM/KMS.
5. Distribute the exact Genesis proposal and validator public-key set.
6. Each initial validator independently verifies the proposal and signs it.
7. Pin the ceremony digest out-of-band on every validator.
8. Submit `network.genesis` at BFT epoch 0, height 0 and verify the durable
   finalized record on every validator after restart.

No Genesis should be signed or finalized until the creator ONE ID, validator
membership, fault-tolerance parameter, network ID, ruleset hash and operational
key custody have been reviewed and independently agreed.

## Production gaps

The current CLI uses password-encrypted PKCS#8 files and local filesystem
permissions. It is not an HSM, hardware-backed keystore, remote signing service,
distributed identity registry, external rollback anchor, or production
security audit. The existing four-process Genesis qualification is a local
simulation using generated fixture keys and a fixture creator ID. It is not a
real Genesis ceremony or public Mainnet deployment.
