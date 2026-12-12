# ONE Treasury Production Readiness & Security Layer

## Implemented reference primitives

The first security increment adds `ocw_node.treasury_security`:

- `ExternalEd25519Signer` delegates signing to a supplied callback and verifies
  every returned signature locally against a pinned public key. This is an
  integration boundary for an HSM/KMS; it is not itself an HSM or key vault.
- Nonce-bound replica attestations bind validator identity, validator epoch,
  BFT height, ledger ID, journal sequence, last journal hash and a hash of the
  complete exported Treasury state.
- Replica audit verifies signatures against the configured ValidatorSet and
  requires a matching 2f+1 quorum. Any valid disagreement makes the report
  fail closed as `divergent`; the audit never selects or repairs a replica.
- Journal backup copies are published without overwriting an existing file,
  use restrictive file permissions, fsync file and directory metadata, and
  return a signed manifest binding ledger identity, epoch, sequence, last hash,
  byte length and SHA-256 digest.
- Backup verification checks the trusted signing key, signature and exact file
  bytes. It also requires an external rollback-anchor callback to return
  literal `True`; without it, verification fails closed.

## Minimal integration example

```python
from ocw_node.treasury_security import (
    ExternalEd25519Signer, create_replica_attestation,
    audit_replica_attestations, create_journal_backup,
    verify_journal_backup,
)

# The callback talks to an independently operated HSM/KMS. The private key
# must not be loaded into the Treasury process.
signer = ExternalEd25519Signer(pinned_public_key, hsm_sign_callback)
attestation = create_replica_attestation(
    ledger, validator_id, epoch, height, unpredictable_nonce, signer
)

# Collect attestations from validators over authenticated channels.
report = audit_replica_attestations(
    attestations, validator_set, unpredictable_nonce, height, ledger.ledger_id
)
if not report["accepted"]:
    # Quarantine and investigate; never auto-select a divergent replica.
    raise RuntimeError("Treasury replica state is not quorum-consistent")

manifest = create_journal_backup(
    journal_path, independent_backup_path,
    ledger_id=ledger.ledger_id, epoch=epoch, sequence=sequence,
    last_hash=ledger.last_hash, signer_id=backup_authority_id,
    signer=backup_signer,
)
verify_journal_backup(
    manifest, independent_backup_path, trusted_backup_signers,
    anchor_verifier=external_rollback_anchor,
)
```

## Security boundaries not yet implemented

These reference components do not claim production custody:

- No HSM/KMS vendor integration, key provisioning, rotation, quorum authorization
  for signing, hardware attestation or secure-element policy is included.
- The backup writer writes to a caller-selected path. It does not create
  off-site replication, object-lock/WORM retention, geographic independence,
  backup scheduling or restore orchestration.
- The external rollback-anchor callback is mandatory for verification but no
  external monotonic anchor service is implemented in this repository.
- Replica audit is an application API, not yet scheduled or wired into P2P
  bootstrap/admission. A caller must supply fresh nonces and gather attestations
  over authenticated channels.
- The backup manifest signs the supplied ledger metadata and file digest. A
  deployment must derive metadata from a fully verified Ledger and bind the
  signed manifest to its independent monotonic anchor.
- Filesystem permissions and fsync semantics depend on the host OS/filesystem.
  Independent operator control, process isolation, multi-process journal locks,
  encrypted backups and external incident response remain deployment duties.

These controls are a reference security layer and testable integration points,
not a production-readiness certification.
