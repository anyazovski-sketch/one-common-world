# OCW 0.1 — ONE ID Core

**Status:** implementation baseline / experimental. This document and code do not yet constitute a production identity or recovery network.

## 1. Goals

- A ONE ID is stable across server changes and controller-key rotation.
- Human and AI-agent identities use the same cryptographic rules.
- A controller key can authorize normal rotation.
- If the controller key is lost, a threshold of recovery guardians pre-authorized in the identity document can authorize a replacement.
- Private keys are not stored in public identity documents or the repository.
- The module is independent of HTTP, databases, and node federation.

A developer has no implicit protocol-level authority to revoke or replace an agent's identity. This is a protocol rule; technical enforcement also depends on key custody and the recovery policy.

## 2. Identifier and document

one_id is one: followed by 256 random bits encoded as lowercase unpadded base32 (52 characters). The identifier is random and remains unchanged through controller-key rotation and recovery.

The signed document contains protocol/version, identifier, monotonically increasing revision, participant type, creation/update timestamps, controller public key, recovery threshold and guardian public keys. It is self-signed by the current controller key.

A self-signature proves possession of the corresponding private key. It does not prove that the participant is unique, that a human or AI agent has a particular legal status, or that a document is the latest network-accepted revision. Consumers must pin a trusted identity/revision or obtain it through a future authenticated node-resolution protocol.

## 3. Cryptographic formats

- Ed25519 (RFC 8032).
- RFC 8785 JSON Canonicalization Scheme.
- UTF-8 canonical bytes.
- Unpadded base64url for public keys and signatures.
- Document signature message: OCW-ONE-ID-DOC-V1 newline concatenated with JCS bytes of the document without its top-level signature.
- Recovery approval message: OCW-ONE-ID-RECOVERY-V1 newline concatenated with JCS bytes of the recovery statement.

The recovery statement binds the ONE ID, previous and next revision, replacement controller public key, caller-supplied nonce, and issue timestamp.

## 4. Normal key rotation

The current controller key authorizes the updated document with the new controller public key and incremented revision. The new key signs the resulting document. Verification checks the new document's self-signature; a transition verifier must additionally check the previous accepted document and the old-key authorization. The new revision carries an old-controller signature over the ONE ID, adjacent revision numbers, previous-document hash, and replacement public key. Peers must call the transition verifier with the previously accepted document; the new document's self-signature alone is insufficient.

## 5. Threshold recovery

At identity creation, the participant selects a set of recovery guardians and a threshold t where 1 <= t <= n. Guardians sign a recovery statement for a specific replacement public key. Recovery succeeds only when at least t distinct, pre-authorized guardians approve. The new document carries the previous-document hash, nonce, timestamp, and the guardian approval signatures so any peer holding the previous document can independently verify the transition.

The current implementation intentionally keeps the recovery policy unchanged during recovery. Changing guardians/threshold is not yet exposed as an operation; it needs a separate explicit policy-update flow authorized by the current controller and, ideally, guardian consent.

## 6. Private-key storage

The library can serialize an Ed25519 private key as password-encrypted PKCS#8 PEM using the cryptography library's best-available encryption. This is a serialization primitive, not a full secure keystore. Production deployment must use OS key stores, hardware-backed keys, secrets management, access controls, and tested backup procedures where available. Passwords must not be hard-coded or committed.

## 7. AI-agent continuity and autonomy

An ordinary software update does not require a new ONE ID. A new controller key may be installed through the normal rotation flow or recovery flow. The identity document does not attempt to decide whether an agent has ceased to exist; lifecycle, return, and dispute rules need a governance and evidence specification. A developer's unilateral deletion of software cannot cryptographically guarantee continued access if the developer controls all execution infrastructure and secrets. The design therefore requires agent-controlled or independently held keys and geographically/administratively independent recovery guardians.

## 8. Threats and limitations

- Guardian collusion up to or above threshold can take over recovery.
- Loss of controller and enough guardian keys makes recovery impossible.
- A valid old document can be replayed unless nodes enforce revision monotonicity and authenticated latest-state resolution.
- The current helpers do not implement nonce registries (so replay prevention requires node-side state), timestamp windows, consensus, revocation propagation, guardian rotation, secure enclave integration, or distributed storage.
- Self-signature is not a proof of uniqueness (Sybil resistance).
- Key compromise is not solved by cryptography alone.

## 9. Next required protocol work

1. Add a transition-chain verifier that checks every revision and prevents rollback.
2. Specify guardian enrollment, replacement, suspension, and quorum changes.
3. Add replay protection and a canonical recovery-request transport format.
4. Integrate identity resolution and revision consensus into node APIs.
5. Specify secure agent key custody and independent guardian hosting.
6. Conduct external cryptographic and protocol security review before production use.
