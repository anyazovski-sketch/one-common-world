"""Fail-closed Byzantine recovery by replaying a complete certified BFT history.

This reference implementation deliberately replays from BFT genesis rather
than trusting a local snapshot or damaged journal prefix. Snapshot acceleration
is deferred until a compacted-journal format with independently verifiable
prefix commitments is defined.
"""
from __future__ import annotations

import os
from pathlib import Path
import shutil
import tempfile
from typing import Any, Callable, Mapping

from ocw_node.commit_sync import verify_commit_certificate_for_members
from ocw_node.treasury_ledger import TreasuryLedger
from ocw_node.treasury_persistence import PersistenceError


class TreasuryRecoveryError(RuntimeError):
    """Certified recovery could not be completed safely."""


def _fsync_directory(path: Path) -> None:
    fd = os.open(path, getattr(os, "O_DIRECTORY", 0) | os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def recover_treasury_journal(
    journal_path: str | os.PathLike[str],
    *,
    ledger_id: str,
    certificates: list[Mapping[str, Any]],
    validator_sets: Mapping[int, Any],
    rollback_anchor_verifier: Callable[[int, int, str], bool] | None,
    recovery_id: str,
) -> dict[str, Any]:
    """Rebuild a damaged journal from a contiguous, quorum-certified BFT log.

    Every BFT certificate (including non-Treasury commands) is verified against
    its historical epoch set. Heights must be contiguous within each epoch.
    An external rollback anchor must approve the exact final epoch/height/hash.
    The original journal is copied to a no-overwrite evidence file before the
    staged, fully replayed journal is atomically published.
    """
    destination = Path(journal_path)
    if not isinstance(ledger_id, str) or not ledger_id:
        raise TreasuryRecoveryError("RECOVERY_LEDGER_ID_INVALID")
    if (not isinstance(recovery_id, str) or not recovery_id
            or any(ch not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_" for ch in recovery_id)):
        raise TreasuryRecoveryError("RECOVERY_ID_INVALID")
    if not destination.exists() or not destination.is_file():
        raise TreasuryRecoveryError("RECOVERY_SOURCE_JOURNAL_REQUIRED")
    if rollback_anchor_verifier is None or not callable(rollback_anchor_verifier):
        raise TreasuryRecoveryError("ROLLBACK_ANCHOR_VERIFIER_REQUIRED")
    if not isinstance(certificates, list) or not certificates:
        raise TreasuryRecoveryError("CERTIFIED_HISTORY_REQUIRED")

    evidence = destination.with_name(destination.name + ".evidence." + recovery_id)
    if evidence.exists():
        raise TreasuryRecoveryError("RECOVERY_EVIDENCE_ALREADY_EXISTS")

    verified: list[Mapping[str, Any]] = []
    previous_by_epoch: dict[int, int] = {}
    previous_epoch = -1
    for certificate in certificates:
        if not isinstance(certificate, Mapping):
            raise TreasuryRecoveryError("CERTIFICATE_SCHEMA_INVALID")
        epoch = certificate.get("epoch")
        height = certificate.get("height")
        if type(epoch) is not int or type(height) is not int or epoch < 0 or height < 0:
            raise TreasuryRecoveryError("CERTIFICATE_POSITION_INVALID")
        members = validator_sets.get(epoch)
        if members is None:
            raise TreasuryRecoveryError("HISTORICAL_VALIDATOR_SET_MISSING")
        try:
            verify_commit_certificate_for_members(certificate, members)
        except Exception as exc:
            raise TreasuryRecoveryError("BFT_CERTIFICATE_REJECTED") from exc
        if epoch < previous_epoch:
            raise TreasuryRecoveryError("CERTIFICATE_EPOCH_ORDER_INVALID")
        if epoch == previous_epoch:
            if height != previous_by_epoch[epoch] + 1:
                raise TreasuryRecoveryError("CERTIFIED_HISTORY_GAP_OR_REORDER")
        elif epoch != previous_epoch + 1:
            raise TreasuryRecoveryError("CERTIFIED_EPOCH_GAP")
        elif height != 0:
            raise TreasuryRecoveryError("CERTIFIED_HISTORY_GAP_OR_REORDER")
        previous_by_epoch[epoch] = height
        previous_epoch = epoch
        verified.append(certificate)

    tip = verified[-1]
    tip_epoch, tip_height, tip_hash = tip["epoch"], tip["height"], tip["value_hash"]
    try:
        anchored = rollback_anchor_verifier(tip_epoch, tip_height, tip_hash)
    except Exception as exc:
        raise TreasuryRecoveryError("ROLLBACK_ANCHOR_VERIFICATION_FAILED") from exc
    if anchored is not True:
        raise TreasuryRecoveryError("ROLLBACK_ANCHOR_REJECTED")

    destination.parent.mkdir(parents=True, exist_ok=True)
    fd, staged_name = tempfile.mkstemp(
        prefix=destination.name + ".recovery.", suffix=".staged",
        dir=str(destination.parent),
    )
    os.close(fd)
    os.unlink(staged_name)
    staged = Path(staged_name)
    try:
        rebuilt = TreasuryLedger(ledger_id=ledger_id, storage_path=staged)
        treasury_events = 0
        for certificate in verified:
            value = certificate["value"]
            if not isinstance(value, Mapping):
                raise TreasuryRecoveryError("CERTIFIED_COMMAND_SCHEMA_INVALID")
            operation = value.get("operation")
            if operation == "treasury.ledger_event":
                rebuilt.apply_consensus_command(
                    certificate["epoch"], certificate["height"],
                    value, certificate["value_hash"],
                )
                treasury_events += 1
            elif operation == "treasury.snapshot.checkpoint":
                # A checkpoint is not a ledger event. Its state commitment must
                # be validated by the BFT application before it is accepted.
                continue
        if rebuilt.verify_hash_chain() is not True or rebuilt.verify_persistence_integrity() is not True:
            raise TreasuryRecoveryError("STAGED_LEDGER_INTEGRITY_FAILED")
        state = rebuilt.export_snapshot_state()
        sequence = len(rebuilt.journal)
        final_ledger_hash = rebuilt.last_hash

        # Preserve the damaged source with exclusive creation and fsync.
        evidence_fd = os.open(evidence, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        try:
            with os.fdopen(evidence_fd, "wb") as target, destination.open("rb") as source:
                shutil.copyfileobj(source, target)
                target.flush()
                os.fsync(target.fileno())
        except Exception:
            try:
                evidence.unlink()
            except OSError:
                pass
            raise

        os.replace(staged, destination)
        _fsync_directory(destination.parent)
        # Re-open through the ordinary startup path, not the staging object's
        # in-memory state, to prove the published file is independently replayable.
        reopened = TreasuryLedger(ledger_id=ledger_id, storage_path=destination)
        if (reopened.verify_hash_chain() is not True
                or reopened.verify_persistence_integrity() is not True
                or reopened.export_snapshot_state() != state
                or len(reopened.journal) != sequence
                or reopened.last_hash != final_ledger_hash):
            raise TreasuryRecoveryError("PUBLISHED_LEDGER_REOPEN_FAILED")
        return {
            "status": "recovered",
            "ledger_id": ledger_id,
            "epoch": tip_epoch,
            "height": tip_height,
            "certificate_hash": tip_hash,
            "treasury_events": treasury_events,
            "sequence": sequence,
            "last_hash": final_ledger_hash,
            "evidence_path": str(evidence),
        }
    except TreasuryRecoveryError:
        raise
    except Exception as exc:
        raise TreasuryRecoveryError("RECOVERY_FAILED") from exc
    finally:
        try:
            staged.unlink()
        except FileNotFoundError:
            pass
