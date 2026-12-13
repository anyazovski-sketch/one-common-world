# ONE Genesis Trust Configuration

Version 1 defines the single signed trust anchor every production node must verify
before bootstrap admission.

## Trust model

- The manifest is canonicalized with RFC 8785 JCS.
- `genesis_hash` is SHA-256 of the canonical `genesis` object.
- The manifest is signed with Ed25519 over
  `OCW-GENESIS-TRUST-V1\n || JCS(manifest_without_signature)`.
- Each operator provisions the trust-authority public key out of band. The key
  is not fetched from the peer being verified and is not accepted from the manifest.
- Unknown fields, duplicate JSON members, non-canonical base64url, hash mismatch,
  or signature failure are fatal.

## Genesis fields

The genesis object fixes the network ID, epoch zero, initial validator-set hash,
initial constitutional Ruleset hash, and original creator ONE ID. The same
manifest digest must be pinned by every operator. A changed validator set,
Ruleset, creator identity, or network ID requires a separately governed
network migration; it is not an in-place edit.

## Runtime integration

Production Unified Node Bootstrap must receive both the signed manifest and the
out-of-band pinned authority public key. Bootstrap verifies the manifest before
synchronizing epochs, accepting checkpoints, or clearing quarantine. The
verified validator-set and Ruleset hashes must match the existing operator pins.
A missing or invalid trust configuration fails closed.

The portable-cluster preflight remains a local qualification utility; it does
not establish production trust or start validators.

## Key ceremony

Generate the authority key in an offline ceremony or an independently controlled
HSM/KMS. Distribute only the public key through authenticated out-of-band
channels. Keep the private key offline; never commit it, place it in node
configuration, or send it to peers. The repository intentionally does not ship a
real network Genesis manifest or a trust-authority private key.
