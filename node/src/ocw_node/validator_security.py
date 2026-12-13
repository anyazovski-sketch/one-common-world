"""Production-oriented validator key custody and operator topology checks.

This module defines integration contracts; it does not itself provide an HSM/KMS.
Operator attestations are signed declarations, not proof of physical independence.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, Mapping, Protocol, runtime_checkable

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .consensus import ValidatorSet

OPERATOR_ATTESTATION_DOMAIN = b"OCW-VALIDATOR-OPERATOR-ATTESTATION-V1\\n"
HARDWARE_CUSTODY_BACKENDS = frozenset({"pkcs11", "cloud-kms", "hsm"})


class ValidatorSecurityError(ValueError):
    """Invalid signer or validator operational attestation."""


@runtime_checkable
class Ed25519Signer(Protocol):
    """Minimal remote/HSM signer contract consumed by BFT."""

    def public_key(self) -> Ed25519PublicKey: ...
    def sign(self, data: bytes) -> bytes: ...


class CallbackEd25519Signer:
    """Adapter for a remote signer, PKCS#11 module, or cloud KMS callback.

    The private key remains outside this process. The callback must return a
    raw Ed25519 signature for the exact bytes supplied.
    """

    def __init__(self, public_key: Ed25519PublicKey, sign_callback: Callable[[bytes], bytes],
                 key_handle_id: str, custody_backend: str):
        if not isinstance(public_key, Ed25519PublicKey):
            raise ValidatorSecurityError("external signer requires an Ed25519 public key")
        if not callable(sign_callback):
            raise ValidatorSecurityError("external signer callback must be callable")
        if not isinstance(key_handle_id, str) or not key_handle_id.strip():
            raise ValidatorSecurityError("external signer requires a non-empty key handle ID")
        if custody_backend not in HARDWARE_CUSTODY_BACKENDS:
            raise ValidatorSecurityError("external signer custody backend is not hardware-backed")
        self._public_key = public_key
        self._sign_callback = sign_callback
        self.key_handle_id = key_handle_id
        self.custody_backend = custody_backend

    def public_key(self) -> Ed25519PublicKey:
        return self._public_key

    def sign(self, data: bytes) -> bytes:
        signature = self._sign_callback(data)
        if not isinstance(signature, bytes) or len(signature) != 64:
            raise ValidatorSecurityError("external signer returned an invalid Ed25519 signature")
        try:
            self._public_key.verify(signature, data)
        except InvalidSignature as exc:
            raise ValidatorSecurityError("external signer returned a signature that does not match its public key") from exc
        return signature


@dataclass(frozen=True)
class ValidatorOperatorAttestation:
    validator_id: str
    operator_id: str
    failure_domain: str
    custody_backend: str
    key_handle_id: str


def validate_operator_topology(members: ValidatorSet,
                               attestations: Mapping[str, ValidatorOperatorAttestation],
                               trusted_operator_keys: Mapping[str, Ed25519PublicKey],
                               signatures: Mapping[str, bytes]) -> dict:
    """Verify signed operator declarations and reject shared operator/failure domains.

    This proves only that distinct trusted identities signed distinct declarations.
    It cannot prove beneficial ownership, physical location, cloud tenancy, or
    absence of common control; those require independent external audits.
    """
    if set(attestations) != set(members.validators):
        raise ValidatorSecurityError("every active validator must have exactly one operator attestation")
    operator_ids, failure_domains, key_handles = set(), set(), set()
    for validator_id, attestation in attestations.items():
        if attestation.validator_id != validator_id:
            raise ValidatorSecurityError("operator attestation validator ID mismatch")
        if not all(isinstance(v, str) and v.strip() for v in (
            attestation.operator_id, attestation.failure_domain, attestation.key_handle_id
        )):
            raise ValidatorSecurityError("operator identity, failure domain, and key handle are required")
        if attestation.operator_id in operator_ids:
            raise ValidatorSecurityError("validators share an operator identity")
        if attestation.failure_domain in failure_domains:
            raise ValidatorSecurityError("validators share a declared failure domain")
        if attestation.key_handle_id in key_handles:
            raise ValidatorSecurityError("validators share a signing key handle")
        if attestation.custody_backend not in HARDWARE_CUSTODY_BACKENDS:
            raise ValidatorSecurityError("validator key custody is not hardware-backed")
        operator_key = trusted_operator_keys.get(attestation.operator_id)
        signature = signatures.get(validator_id)
        if operator_key is None or not isinstance(signature, bytes):
            raise ValidatorSecurityError("missing trusted operator key or attestation signature")
        statement = (f"{validator_id}\\n{attestation.operator_id}\\n{attestation.failure_domain}\\n"
                     f"{attestation.custody_backend}\\n{attestation.key_handle_id}").encode()
        try:
            operator_key.verify(signature, OPERATOR_ATTESTATION_DOMAIN + statement)
        except InvalidSignature as exc:
            raise ValidatorSecurityError("invalid operator attestation signature") from exc
        operator_ids.add(attestation.operator_id)
        failure_domains.add(attestation.failure_domain)
        key_handles.add(attestation.key_handle_id)
    from .epoch_transition import validator_set_hash
    return {
        "status": "declared_topology_verified",
        "validator_count": len(attestations),
        "distinct_operator_count": len(operator_ids),
        "distinct_failure_domain_count": len(failure_domains),
        "hardware_custody_declared": True,
        "physical_independence_proven": False,
        "audit_required": True,
        "validator_set_hash": validator_set_hash(members),
    }


class EpochActivationJournal:
    """Durable two-phase marker for cross-component validator epoch activation.

    PREPARED is written before the BFT engine is switched. ACTIVE is written only
    after the engine and its certificate/checkpoint references have been rebound.
    A PREPARED row after restart is an explicit recovery obligation, never success.
    """

    def __init__(self, database: str):
        import sqlite3
        self.database = str(database)
        with sqlite3.connect(self.database) as db:
            db.execute("""CREATE TABLE IF NOT EXISTS validator_epoch_activation (
                epoch INTEGER PRIMARY KEY,
                validator_set_hash TEXT NOT NULL,
                phase TEXT NOT NULL CHECK(phase IN ('PREPARED','ACTIVE'))
            )""")

    def prepare(self, epoch: int, validator_set_hash: str) -> None:
        import sqlite3
        with sqlite3.connect(self.database, timeout=30) as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                "SELECT validator_set_hash,phase FROM validator_epoch_activation WHERE epoch=?",
                (epoch,)).fetchone()
            if row is not None and row[0] != validator_set_hash:
                raise ValidatorSecurityError("conflicting activation journal entry for validator epoch")
            if row is None:
                db.execute("INSERT INTO validator_epoch_activation VALUES(?,?, 'PREPARED')",
                           (epoch, validator_set_hash))
            db.commit()

    def mark_active(self, epoch: int, validator_set_hash: str) -> None:
        import sqlite3
        with sqlite3.connect(self.database, timeout=30) as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                "SELECT validator_set_hash,phase FROM validator_epoch_activation WHERE epoch=?",
                (epoch,)).fetchone()
            if row is None or row[0] != validator_set_hash:
                raise ValidatorSecurityError("activation cannot complete without a matching PREPARED record")
            db.execute("UPDATE validator_epoch_activation SET phase='ACTIVE' WHERE epoch=?",
                       (epoch,))
            db.commit()

    def status(self, epoch: int) -> dict | None:
        import sqlite3
        with sqlite3.connect(self.database) as db:
            row = db.execute(
                "SELECT validator_set_hash,phase FROM validator_epoch_activation WHERE epoch=?",
                (epoch,)).fetchone()
        if row is None:
            return None
        return {"epoch": epoch, "validator_set_hash": row[0], "phase": row[1]}

    def pending(self) -> dict | None:
        import sqlite3
        with sqlite3.connect(self.database) as db:
            row = db.execute(
                "SELECT epoch,validator_set_hash FROM validator_epoch_activation "
                "WHERE phase='PREPARED' ORDER BY epoch LIMIT 1"
            ).fetchone()
        if row is None:
            return None
        return {"epoch": row[0], "validator_set_hash": row[1], "phase": "PREPARED"}

    def require_no_pending(self) -> None:
        import sqlite3
        with sqlite3.connect(self.database) as db:
            row = db.execute(
                "SELECT epoch FROM validator_epoch_activation WHERE phase='PREPARED' ORDER BY epoch LIMIT 1"
            ).fetchone()
        if row is not None:
            raise ValidatorSecurityError(
                f"validator epoch {row[0]} activation is incomplete; node must remain quarantined"
            )
