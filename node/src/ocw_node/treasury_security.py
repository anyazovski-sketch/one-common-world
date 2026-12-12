"""Treasury production-readiness primitives.

This module provides verifiable replica-state attestations and signed,
content-addressed journal backups. It deliberately does not implement an HSM,
KMS, independent backup network, or rollback-resistant anchor: deployments must
supply those trust services through callbacks.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
from pathlib import Path
import tempfile
from typing import Any, Callable, Mapping

import rfc8785
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .consensus import ValidatorSet
from .crypto import raw_public_key_bytes

REPLICA_DOMAIN = b"OCW-TREASURY-REPLICA-ATTESTATION-V1\n"
BACKUP_DOMAIN = b"OCW-TREASURY-BACKUP-MANIFEST-V1\n"


class TreasurySecurityError(RuntimeError):
    """Treasury security evidence is invalid or cannot be trusted."""


def _b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64d(value: str) -> bytes:
    if not isinstance(value, str):
        raise TreasurySecurityError("SIGNATURE_ENCODING_INVALID")
    try:
        raw = base64.urlsafe_b64decode(value + "=" * ((4 - len(value) % 4) % 4))
    except (ValueError, base64.binascii.Error) as exc:
        raise TreasurySecurityError("SIGNATURE_ENCODING_INVALID") from exc
    if len(raw) != 64 or _b64e(raw) != value:
        raise TreasurySecurityError("SIGNATURE_ENCODING_INVALID")
    return raw


def _canonical(value: Any) -> bytes:
    try:
        return rfc8785.dumps(value)
    except Exception as exc:
        raise TreasurySecurityError("CANONICALIZATION_FAILED") from exc


def _nonnegative_int(value: Any, reason: str) -> int:
    if type(value) is not int or value < 0:
        raise TreasurySecurityError(reason)
    return value


class ExternalEd25519Signer:
    """Signing adapter for an external HSM/KMS service.

    The private key remains outside this process. The callback receives the
    exact message bytes and must return a raw 64-byte Ed25519 signature.
    """

    def __init__(self, public_key: Ed25519PublicKey,
                 sign_callback: Callable[[bytes], bytes]):
        if not isinstance(public_key, Ed25519PublicKey) or not callable(sign_callback):
            raise TreasurySecurityError("EXTERNAL_SIGNER_CONFIGURATION_INVALID")
        self.public_key = public_key
        self._sign_callback = sign_callback

    def sign(self, message: bytes) -> bytes:
        try:
            signature = self._sign_callback(message)
            if not isinstance(signature, bytes) or len(signature) != 64:
                raise TreasurySecurityError("EXTERNAL_SIGNER_SIGNATURE_INVALID")
            self.public_key.verify(signature, message)
            return signature
        except TreasurySecurityError:
            raise
        except Exception as exc:
            raise TreasurySecurityError("EXTERNAL_SIGNER_FAILED") from exc


def _replica_statement(ledger, validator_id: str, epoch: int, height: int,
                       nonce: str) -> dict[str, Any]:
    _nonnegative_int(epoch, "REPLICA_EPOCH_INVALID")
    _nonnegative_int(height, "REPLICA_HEIGHT_INVALID")
    if not isinstance(validator_id, str) or not validator_id:
        raise TreasurySecurityError("REPLICA_VALIDATOR_ID_INVALID")
    if not isinstance(nonce, str) or not 16 <= len(nonce) <= 256:
        raise TreasurySecurityError("REPLICA_NONCE_INVALID")
    state = ledger.export_snapshot_state()
    state_hash = "sha256:" + hashlib.sha256(_canonical(state)).hexdigest()
    return {
        "protocol": "ocw-treasury-replica-attestation",
        "protocol_version": "1.0.0",
        "ledger_id": ledger.ledger_id,
        "epoch": epoch,
        "height": height,
        "validator_id": validator_id,
        "nonce": nonce,
        "sequence": ledger._sequence_base + len(ledger.journal),
        "last_hash": ledger.last_hash,
        "state_hash": state_hash,
    }


def create_replica_attestation(ledger, validator_id: str, epoch: int, height: int,
                              nonce: str, signer: ExternalEd25519Signer) -> dict[str, Any]:
    """Sign a nonce-bound commitment to the complete derived Treasury state."""
    if not isinstance(signer, ExternalEd25519Signer):
        raise TreasurySecurityError("EXTERNAL_SIGNER_REQUIRED")
    statement = _replica_statement(ledger, validator_id, epoch, height, nonce)
    signature = signer.sign(REPLICA_DOMAIN + _canonical(statement))
    return {**statement, "signature": _b64e(signature)}


def verify_replica_attestation(attestation: Mapping[str, Any],
                               validator_set: ValidatorSet, expected_nonce: str,
                               expected_height: int, ledger_id: str) -> bool:
    required = {
        "protocol", "protocol_version", "ledger_id", "epoch", "height",
        "validator_id", "nonce", "sequence", "last_hash", "state_hash", "signature",
    }
    if not isinstance(attestation, Mapping) or set(attestation) != required:
        raise TreasurySecurityError("REPLICA_ATTESTATION_SCHEMA_INVALID")
    statement = {key: attestation[key] for key in required if key != "signature"}
    if statement["protocol"] != "ocw-treasury-replica-attestation" or statement["protocol_version"] != "1.0.0":
        raise TreasurySecurityError("REPLICA_ATTESTATION_VERSION_INVALID")
    if statement["ledger_id"] != ledger_id or statement["epoch"] != validator_set.epoch:
        raise TreasurySecurityError("REPLICA_ATTESTATION_SCOPE_MISMATCH")
    if statement["height"] != expected_height or statement["nonce"] != expected_nonce:
        raise TreasurySecurityError("REPLICA_ATTESTATION_FRESHNESS_MISMATCH")
    _nonnegative_int(statement["sequence"], "REPLICA_SEQUENCE_INVALID")
    for field in ("last_hash", "state_hash"):
        value = statement[field]
        if (not isinstance(value, str) or len(value) != 71
                or not value.startswith("sha256:")):
            raise TreasurySecurityError("REPLICA_HASH_INVALID")
        try:
            if len(bytes.fromhex(value[7:])) != 32:
                raise ValueError
        except ValueError as exc:
            raise TreasurySecurityError("REPLICA_HASH_INVALID") from exc
    validator_id = statement["validator_id"]
    public_key = validator_set.validators.get(validator_id)
    if public_key is None:
        raise TreasurySecurityError("REPLICA_SIGNER_NOT_IN_VALIDATOR_SET")
    try:
        public_key.verify(_b64d(attestation["signature"]),
                          REPLICA_DOMAIN + _canonical(statement))
    except InvalidSignature as exc:
        raise TreasurySecurityError("REPLICA_SIGNATURE_INVALID") from exc
    return True


def audit_replica_attestations(attestations: list[Mapping[str, Any]],
                               validator_set: ValidatorSet, expected_nonce: str,
                               expected_height: int, ledger_id: str) -> dict[str, Any]:
    """Require one identical, fresh, signed state from the validator quorum.

    Any valid dissenting state causes fail-closed divergence status even if a
    quorum agrees. This routine reports evidence; it never repairs or selects a
    state to install.
    """
    if not isinstance(attestations, list):
        raise TreasurySecurityError("REPLICA_ATTESTATIONS_INVALID")
    groups: dict[tuple[Any, ...], list[str]] = {}
    rejected: list[dict[str, str]] = []
    seen: set[str] = set()
    for item in attestations:
        validator_id = item.get("validator_id") if isinstance(item, Mapping) else "<malformed>"
        if not isinstance(validator_id, str) or not validator_id:
            rejected.append({"validator_id": "<malformed>", "reason": "REPLICA_VALIDATOR_ID_INVALID"})
            continue
        if validator_id in seen:
            rejected.append({"validator_id": str(validator_id), "reason": "DUPLICATE_VALIDATOR_ATTESTATION"})
            continue
        try:
            verify_replica_attestation(item, validator_set, expected_nonce,
                                       expected_height, ledger_id)
            seen.add(validator_id)
            key = (item["sequence"], item["last_hash"], item["state_hash"])
            groups.setdefault(key, []).append(validator_id)
        except TreasurySecurityError as exc:
            rejected.append({"validator_id": str(validator_id), "reason": str(exc)})
    quorum_groups = [(key, signers) for key, signers in groups.items()
                     if len(signers) >= validator_set.quorum_size]
    if len(groups) > 1:
        status = "divergent"
        accepted = False
    elif len(quorum_groups) == 1:
        status = "quorum_consistent"
        accepted = True
    else:
        status = "insufficient_quorum"
        accepted = False
    agreed = quorum_groups[0][0] if len(quorum_groups) == 1 else None
    return {
        "status": status,
        "accepted": accepted,
        "epoch": validator_set.epoch,
        "height": expected_height,
        "ledger_id": ledger_id,
        "quorum_required": validator_set.quorum_size,
        "matching_validators": sorted(quorum_groups[0][1]) if len(quorum_groups) == 1 else [],
        "state_commitment": ({"sequence": agreed[0], "last_hash": agreed[1],
                              "state_hash": agreed[2]} if agreed else None),
        "divergent_groups": [
            {"sequence": key[0], "last_hash": key[1], "state_hash": key[2],
             "validators": sorted(signers)}
            for key, signers in groups.items()
        ] if len(groups) > 1 else [],
        "rejected": rejected,
    }


def create_journal_backup(journal_path: str | os.PathLike[str],
                          destination: str | os.PathLike[str], *,
                          ledger_id: str, epoch: int, sequence: int,
                          last_hash: str, signer_id: str,
                          signer: ExternalEd25519Signer) -> dict[str, Any]:
    """Create a no-overwrite, fsynced backup and externally signed manifest."""
    _nonnegative_int(epoch, "BACKUP_EPOCH_INVALID")
    _nonnegative_int(sequence, "BACKUP_SEQUENCE_INVALID")
    if not all(isinstance(value, str) and value for value in (ledger_id, signer_id)):
        raise TreasurySecurityError("BACKUP_IDENTITY_INVALID")
    if not isinstance(last_hash, str) or len(last_hash) != 71 or not last_hash.startswith("sha256:"):
        raise TreasurySecurityError("BACKUP_LAST_HASH_INVALID")
    try:
        data = Path(journal_path).read_bytes()
    except OSError as exc:
        raise TreasurySecurityError("BACKUP_SOURCE_READ_FAILED") from exc
    if sequence == 0 and data or sequence > 0 and (not data or not data.endswith(b"\n")):
        raise TreasurySecurityError("BACKUP_JOURNAL_FORMAT_INVALID")
    unsigned = {
        "format": "ocw.treasury.backup-manifest.v1",
        "ledger_id": ledger_id,
        "epoch": epoch,
        "sequence": sequence,
        "last_hash": last_hash,
        "signer_id": signer_id,
        "size_bytes": len(data),
        "journal_sha256": "sha256:" + hashlib.sha256(data).hexdigest(),
    }
    signature = signer.sign(BACKUP_DOMAIN + _canonical(unsigned))
    manifest = {**unsigned, "signature": _b64e(signature)}
    target = Path(destination)
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=target.name + ".", suffix=".tmp",
                                     dir=str(target.parent))
    published = False
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        # Hard-link publishes the completed file atomically and refuses overwrite.
        os.link(temporary, target)
        published = True
        os.unlink(temporary)
        dir_fd = os.open(target.parent, getattr(os, "O_DIRECTORY", 0) | os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except Exception as exc:
        try:
            os.close(fd)
        except OSError:
            pass
        try:
            os.unlink(temporary)
        except OSError:
            pass
        if published:
            try:
                target.unlink()
            except OSError:
                pass
        raise TreasurySecurityError("BACKUP_WRITE_FAILED") from exc
    return manifest


def verify_journal_backup(manifest: Mapping[str, Any],
                          backup_path: str | os.PathLike[str],
                          trusted_signers: Mapping[str, Ed25519PublicKey],
                          anchor_verifier: Callable[[Mapping[str, Any]], bool] | None) -> bool:
    """Verify signer, exact bytes and external freshness anchor; fail closed."""
    required = {
        "format", "ledger_id", "epoch", "sequence", "last_hash", "signer_id",
        "size_bytes", "journal_sha256", "signature",
    }
    if not isinstance(manifest, Mapping) or set(manifest) != required:
        raise TreasurySecurityError("BACKUP_MANIFEST_SCHEMA_INVALID")
    if manifest["format"] != "ocw.treasury.backup-manifest.v1":
        raise TreasurySecurityError("BACKUP_MANIFEST_VERSION_INVALID")
    _nonnegative_int(manifest["epoch"], "BACKUP_EPOCH_INVALID")
    _nonnegative_int(manifest["sequence"], "BACKUP_SEQUENCE_INVALID")
    _nonnegative_int(manifest["size_bytes"], "BACKUP_SIZE_INVALID")
    if not all(isinstance(manifest[field], str) and manifest[field] for field in ("ledger_id", "signer_id")):
        raise TreasurySecurityError("BACKUP_IDENTITY_INVALID")
    if (not isinstance(manifest["last_hash"], str) or len(manifest["last_hash"]) != 71
            or not manifest["last_hash"].startswith("sha256:")):
        raise TreasurySecurityError("BACKUP_LAST_HASH_INVALID")
    signer = trusted_signers.get(manifest["signer_id"])
    if signer is None:
        raise TreasurySecurityError("BACKUP_SIGNER_UNTRUSTED")
    unsigned = {key: manifest[key] for key in required if key != "signature"}
    try:
        signer.verify(_b64d(manifest["signature"]),
                      BACKUP_DOMAIN + _canonical(unsigned))
    except InvalidSignature as exc:
        raise TreasurySecurityError("BACKUP_MANIFEST_SIGNATURE_INVALID") from exc
    try:
        data = Path(backup_path).read_bytes()
    except OSError as exc:
        raise TreasurySecurityError("BACKUP_READ_FAILED") from exc
    if len(data) != manifest["size_bytes"]:
        raise TreasurySecurityError("BACKUP_SIZE_MISMATCH")
    digest = "sha256:" + hashlib.sha256(data).hexdigest()
    if digest != manifest["journal_sha256"]:
        raise TreasurySecurityError("BACKUP_HASH_MISMATCH")
    if anchor_verifier is None:
        raise TreasurySecurityError("BACKUP_ROLLBACK_ANCHOR_REQUIRED")
    try:
        if anchor_verifier(manifest) is not True:
            raise TreasurySecurityError("BACKUP_ROLLBACK_ANCHOR_REJECTED")
    except TreasurySecurityError:
        raise
    except Exception as exc:
        raise TreasurySecurityError("BACKUP_ROLLBACK_ANCHOR_FAILED") from exc
    return True
