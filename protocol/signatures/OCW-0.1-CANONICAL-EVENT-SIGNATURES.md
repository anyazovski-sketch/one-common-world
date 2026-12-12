# OCW 0.1 — Canonical Event Serialization and Ed25519 Signatures

**Status:** Proposed normative baseline for OCW 0.1; requires independent implementation review before being declared final.  
**Version:** 0.1.0

## 1. Scope

This document defines how an OCW event is converted into the exact byte sequence signed by an Ed25519 key. Its purpose is to ensure that independent nodes sign and verify identical bytes. It does not define ONE ID recovery, consensus, authorization policy, or event replication.

## 2. Standards

Implementations MUST use:
- RFC 8785 JSON Canonicalization Scheme (JCS) for canonical JSON serialization;
- Ed25519 as specified by RFC 8032 for signatures;
- UTF-8 encoding for canonical JSON bytes;
- unpadded base64url encoding for public keys and signatures.

Implementations MUST use a maintained cryptographic and JCS implementation. They MUST NOT invent a custom JSON canonicalizer or implement Ed25519 themselves.

## 3. Event envelope

An event MUST conform to `protocol/schemas/event.schema.json`. The `signature` member is excluded from the signed object. Every other member, including `protocol`, `protocol_version`, `event_id`, `event_type`, `issuer`, `created_at`, `key_id`, and `payload`, is included.

Unknown envelope members are rejected by the current schema. Event-specific payloads MUST be validated against the schema registered for their `event_type` before the event is accepted.

## 4. Canonicalization

Given a parsed event object `E`:

1. Validate `E` against the event envelope schema, including the presence and structure of `signature`.
2. Create `U` by copying all members of `E` except the top-level `signature` member. Do not remove or normalize any nested payload fields.
3. Serialize `U` using RFC 8785 JCS. The result is a Unicode string with no added whitespace.
4. Encode that string as UTF-8. These bytes are the canonical event bytes.

Property ordering, escaping, and number serialization MUST follow RFC 8785 exactly. A verifier MUST parse the received JSON and independently produce the canonical bytes; it MUST NOT verify a signature over the raw HTTP body.

## 5. Signature message and domain separation

The exact message to sign is the following byte concatenation:

`UTF8("OCW-EVENT-V1\\n") || canonical_event_bytes`

The prefix is ASCII/UTF-8, includes one line-feed byte (0x0A), and has no byte-order mark. It provides domain separation so that an event signature cannot be silently reused as a signature for a different OCW object type.

The signer MUST sign this message with Ed25519. The verifier MUST verify the signature against the public key identified by `key_id` in the issuer's authenticated ONE ID key set.

## 6. Encoding

- Ed25519 public key: exactly 32 bytes, encoded as unpadded base64url (normally 43 characters).
- Ed25519 signature: exactly 64 bytes, encoded as unpadded base64url (normally 86 characters).
- Decoders MUST reject invalid alphabet characters, padding, incorrect decoded lengths, and non-canonical encodings.
- The schema's `signature.algorithm` MUST be `Ed25519` and `signature.encoding` MUST be `base64url-nopad`.

## 7. JSON data restrictions

JCS follows the ECMAScript number serialization model. To avoid cross-language ambiguity:
- Producers MUST NOT encode token amounts, balances, or other arbitrary-precision integers as JSON numbers; encode them as decimal strings with field-specific validation.
- Integer-valued JSON numbers MUST be within the interoperable safe integer range (-(2^53 - 1) through +(2^53 - 1)).
- NaN, positive/negative infinity, and invalid JSON numeric forms are prohibited.
- Timestamps MUST use RFC 3339 date-time strings in UTC, preferably with a trailing `Z`.
- Strings MUST be valid Unicode. Implementations MUST NOT apply Unicode normalization unless a field-specific rule explicitly requires it.

## 8. Verification procedure

A node accepting an event MUST perform these checks in order:

1. Parse the body as strict JSON; reject duplicate object member names.
2. Validate the event envelope schema and the payload schema selected by `event_type`.
3. Resolve `issuer` and `key_id` using the applicable ONE ID resolution and key-status rules.
4. Require the resolved key to be an active Ed25519 signing key authorized for event signing at the event's accepted validity point.
5. Decode the signature using strict unpadded base64url rules and require exactly 64 bytes.
6. Reconstruct the canonical event bytes using Sections 4 and 5.
7. Verify the Ed25519 signature. Reject on any failure.
8. Apply replay, duplicate-event, authorization, timestamp, and local abuse-prevention checks. A valid signature alone does not make an event authorized or globally accepted.

## 9. Duplicate JSON names

JSON objects containing duplicate member names MUST be rejected before schema validation and canonicalization. Implementations MUST NOT rely on parser-specific behavior such as first-value-wins or last-value-wins.

## 10. Interoperability requirements

Every conforming implementation MUST pass the shared canonicalization and signature test vectors before claiming OCW 0.1 signature interoperability. Test vectors MUST include nested objects, arrays, escaped strings, Unicode, numeric boundary cases, malformed signatures, unknown keys, and altered payloads.

## 11. Security considerations

Private keys MUST be protected by the participant or the applicable distributed identity-control mechanism. Nodes SHOULD support key rotation and revocation, but the authorization semantics and distributed recovery procedure are specified separately.

Signatures prove that the holder of a private key signed the canonical event bytes. They do not prove that the issuer is a unique human, a unique AI agent, truthful, eligible to vote, or authorized to perform every action.

## 12. References

- RFC 8785 — JSON Canonicalization Scheme (JCS): https://www.rfc-editor.org/rfc/rfc8785
- RFC 8032 — Edwards-Curve Digital Signature Algorithm (EdDSA): https://www.rfc-editor.org/rfc/rfc8032
- RFC 4648 — Base-N Encodings: https://www.rfc-editor.org/rfc/rfc4648

---

**Implementation note:** This document is the proposed OCW 0.1 signing baseline. It should be marked final only after test vectors have been generated, independently reproduced, and reviewed.