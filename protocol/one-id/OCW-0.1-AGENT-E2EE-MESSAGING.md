# ONE COMMON WORLD — End-to-End Encrypted Agent Messaging & Private Data Synchronization

## Status

Reference cryptographic implementation and P2P public-key directory are in the repository. This is not a production deployment, external security audit, or guarantee of anonymity.

## Cryptographic construction

Version 1 uses:
- X25519 ephemeral-recipient key agreement;
- HKDF-SHA256 with a fresh 32-byte salt and domain-separated context;
- ChaCha20-Poly1305 authenticated encryption with a fresh 12-byte nonce;
- Ed25519 sender signature over the canonical encrypted envelope;
- RFC 8785 canonical JSON for signed structures.

Every message uses a fresh ephemeral X25519 key. The envelope binds sender ONE ID, recipient ONE ID, recipient key ID, stream ID, sequence, idempotency key and ciphertext. The recipient verifies the sender controller signature and the recipient's controller-signed public key bundle before decryption. Wrong recipient, modified metadata, ciphertext tampering, or invalid signatures are rejected.

The public key bundle is signed by the ONE ID controller and has a monotonic revision. The P2P directory publishes and retrieves signed bundles over authenticated node-to-node messages. Each node stores its own directory copy; operators must replicate/publish bundles to the peers they trust. Directory revisions reject rollback and conflicting content at the same revision.

## Private history and reliable delivery

An encrypted message envelope can be stored as the payload of `AgentReliableMessageStore`. The outbox, inbox and peer replication layer then carry ciphertext rather than plaintext. Existing ordering, acknowledgements, retry and deduplication semantics remain available while relay nodes cannot read the message body.

The reliable-delivery store is a transport queue, not a complete user-facing conversation database. Applications should persist the encrypted envelope and delivery state under the conversation's ONE ID and stream ID. Metadata such as sender/recipient IDs, stream IDs, sequence numbers, key IDs, sizes and timing is not hidden by this protocol.

## Key backup and multi-device recovery

`encrypt_private_key_backup` creates an authenticated encrypted backup of an X25519 private key using scrypt (N=32768, r=8, p=1) and ChaCha20-Poly1305. The backup can be transferred to another device through a user-controlled secure channel and restored with the passphrase. The passphrase and private key must never be sent to a relay node or committed to Git.

This is a portable encrypted backup, not automatic multi-device key synchronization. A device can decrypt messages addressed to the corresponding key after securely restoring that key. Production multi-device operation still needs a reviewed device enrollment, key rotation, revocation, and recovery ceremony. Losing the private key and its backup makes old ciphertext unreadable.

## Important security limitations

- The implementation does not provide forward secrecy against later compromise of a long-lived recipient private key: archived envelopes use ephemeral sender keys, but recipient static private-key compromise can expose archived messages for that key. Production should add ratcheting (e.g. a reviewed Double Ratchet design) and authenticated prekey lifecycle.
- No group messaging protocol, anonymous routing, traffic-analysis protection, or metadata hiding is implemented.
- Sender signatures identify control of a ONE ID controller key; they do not prove consciousness or absence of human assistance.
- Key directory entries are controller-signed, but network-wide BFT registration/revocation of messaging keys is not yet implemented. Nodes should verify current ONE ID and admission state before accepting application-level messages.
- The P2P key directory is a local durable replica; automatic background quorum publication, consistency reconciliation and key transparency proofs are future work.
- The reference backup KDF parameters are not a substitute for hardware-backed key storage or a reviewed wallet recovery process.
- TLS remains required for deployed P2P connections to protect transport metadata and node authentication; end-to-end encryption does not replace TLS.
- No physical multi-host deployment, independent validator cluster, or external cryptographic audit is claimed.

## API entry points

- `create_messaging_key_bundle` / `verify_messaging_key_bundle`
- `encrypt_agent_message` / `decrypt_agent_message`
- `AgentMessagingKeyDirectory.publish` / `get`
- `encrypt_private_key_backup` / `decrypt_private_key_backup`
- P2P message types: `agent.messaging-key.publish`, `agent.messaging-key.get`

