"""Snapshot-based Treasury fast recovery with certified BFT suffix replay."""
from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import tempfile
from typing import Any, Callable, Mapping

import rfc8785

from ocw_node.commit_sync import verify_commit_certificate_for_members
from ocw_node.treasury_ledger import TreasuryLedger
from ocw_node.treasury_snapshot import SnapshotError, _digest, read_snapshot
from ocw_node.treasury_recovery import TreasuryRecoveryError, _fsync_directory


def _write_exclusive_copy(source: Path, destination: Path) -> None:
    fd = os.open(destination, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    try:
        with os.fdopen(fd, "wb") as target, source.open("rb") as stream:
            shutil.copyfileobj(stream, target)
            target.flush()
            os.fsync(target.fileno())
    except Exception:
        try:
            destination.unlink()
        except OSError:
            pass
        raise


def recover_treasury_from_snapshot(
    journal_path: str | os.PathLike[str],
    snapshot_path: str | os.PathLike[str],
    *,
    ledger_id: str,
    snapshot_document: Mapping[str, Any],
    suffix_certificates: list[Mapping[str, Any]],
    validator_sets: Mapping[int, Any],
    rollback_anchor_verifier: Callable[[int, int, str], bool] | None,
    recovery_id: str,
) -> dict[str, Any]:
    """Rebuild from a quorum-certified snapshot plus a contiguous certified BFT suffix.

    The snapshot checkpoint certificate binds the exact state hash and journal
    sequence. Every subsequent BFT height is verified and replayed as needed.
    The final BFT tip is pinned by an external monotonic rollback anchor.
    Only the journal suffix after the snapshot is written to disk.
    """
    journal = Path(journal_path)
    snapshot_target = Path(snapshot_path)
    if journal.resolve() == snapshot_target.resolve():
        raise TreasuryRecoveryError("SNAPSHOT_AND_JOURNAL_PATH_MUST_DIFFER")
    if not journal.exists() or not journal.is_file():
        raise TreasuryRecoveryError("RECOVERY_SOURCE_JOURNAL_REQUIRED")
    if not snapshot_target.parent.exists():
        snapshot_target.parent.mkdir(parents=True, exist_ok=True)
    if not isinstance(ledger_id, str) or not ledger_id:
        raise TreasuryRecoveryError("RECOVERY_LEDGER_ID_INVALID")
    if (not isinstance(recovery_id, str) or not recovery_id
            or any(ch not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_" for ch in recovery_id)):
        raise TreasuryRecoveryError("RECOVERY_ID_INVALID")
    if rollback_anchor_verifier is None or not callable(rollback_anchor_verifier):
        raise TreasuryRecoveryError("ROLLBACK_ANCHOR_VERIFIER_REQUIRED")
    if not isinstance(snapshot_document, Mapping):
        raise TreasuryRecoveryError("SNAPSHOT_DOCUMENT_REQUIRED")
    if not isinstance(suffix_certificates, list):
        raise TreasuryRecoveryError("CERTIFIED_SUFFIX_REQUIRED")

    journal_evidence = journal.with_name(journal.name + ".evidence." + recovery_id)
    snapshot_evidence = snapshot_target.with_name(snapshot_target.name + ".evidence." + recovery_id)
    anchor_target = journal.with_name(journal.name + ".snapshot-anchor")
    anchor_evidence = anchor_target.with_name(anchor_target.name + ".evidence." + recovery_id)
    if journal_evidence.exists() or snapshot_evidence.exists() or anchor_evidence.exists():
        raise TreasuryRecoveryError("RECOVERY_EVIDENCE_ALREADY_EXISTS")

    # Round-trip through the strict on-disk parser; never trust a peer's object
    # shape merely because it arrived inside an authenticated P2P envelope.
    try:
        canonical_document = json.loads(rfc8785.dumps(dict(snapshot_document)).decode("utf-8"))
        checkpoint = canonical_document["certificate"]
        doc = canonical_document
        if doc.get("ledger_id") != ledger_id:
            raise SnapshotError("SNAPSHOT_LEDGER_ID_MISMATCH")
        if doc.get("state_hash") != _digest(doc["state"]):
            raise SnapshotError("SNAPSHOT_STATE_HASH_MISMATCH")
        unsigned = {key: doc[key] for key in
                    ("format", "ledger_id", "sequence", "last_hash", "state", "state_hash")}
        if doc.get("snapshot_hash") != _digest(unsigned):
            raise SnapshotError("SNAPSHOT_HASH_MISMATCH")
        if doc.get("format") != "ocw.treasury.snapshot.v1":
            raise SnapshotError("SNAPSHOT_SCHEMA_INVALID")
        if type(doc.get("sequence")) is not int or doc["sequence"] < 1:
            raise SnapshotError("SNAPSHOT_SEQUENCE_INVALID")
        if not isinstance(checkpoint, Mapping):
            raise SnapshotError("SNAPSHOT_CERTIFICATE_REQUIRED")
        checkpoint_epoch = checkpoint.get("epoch")
        checkpoint_height = checkpoint.get("height")
        if type(checkpoint_epoch) is not int or type(checkpoint_height) is not int:
            raise SnapshotError("SNAPSHOT_CERTIFICATE_POSITION_INVALID")
        members = validator_sets.get(checkpoint_epoch)
        if members is None:
            raise SnapshotError("SNAPSHOT_HISTORICAL_VALIDATOR_SET_MISSING")
        verify_commit_certificate_for_members(checkpoint, members)
        command = checkpoint.get("value")
        expected_command = {
            "operation": "treasury.snapshot.checkpoint",
            "ledger_id": ledger_id,
            "sequence": doc["sequence"],
            "last_hash": doc["last_hash"],
            "state_hash": doc["state_hash"],
            "snapshot_hash": doc["snapshot_hash"],
        }
        if command != expected_command:
            raise SnapshotError("SNAPSHOT_BFT_CHECKPOINT_BINDING_MISMATCH")
    except Exception as exc:
        raise TreasuryRecoveryError("SNAPSHOT_VERIFICATION_FAILED") from exc

    verified_suffix: list[Mapping[str, Any]] = []
    previous_epoch, previous_height = checkpoint_epoch, checkpoint_height
    for certificate in suffix_certificates:
        if not isinstance(certificate, Mapping):
            raise TreasuryRecoveryError("CERTIFICATE_SCHEMA_INVALID")
        epoch, height = certificate.get("epoch"), certificate.get("height")
        if type(epoch) is not int or type(height) is not int or epoch < 0 or height < 0:
            raise TreasuryRecoveryError("CERTIFICATE_POSITION_INVALID")
        members = validator_sets.get(epoch)
        if members is None:
            raise TreasuryRecoveryError("HISTORICAL_VALIDATOR_SET_MISSING")
        try:
            verify_commit_certificate_for_members(certificate, members)
        except Exception as exc:
            raise TreasuryRecoveryError("BFT_CERTIFICATE_REJECTED") from exc
        if epoch == previous_epoch:
            if height != previous_height + 1:
                raise TreasuryRecoveryError("CERTIFIED_SUFFIX_GAP_OR_REORDER")
        elif epoch == previous_epoch + 1:
            if height != 0:
                raise TreasuryRecoveryError("CERTIFIED_SUFFIX_EPOCH_START_INVALID")
        else:
            raise TreasuryRecoveryError("CERTIFIED_SUFFIX_EPOCH_GAP")
        previous_epoch, previous_height = epoch, height
        verified_suffix.append(certificate)

    final_epoch, final_height, final_hash = (
        (previous_epoch, previous_height, verified_suffix[-1]["value_hash"])
        if verified_suffix else
        (checkpoint_epoch, checkpoint_height, checkpoint["value_hash"])
    )
    try:
        anchored = rollback_anchor_verifier(final_epoch, final_height, final_hash)
    except Exception as exc:
        raise TreasuryRecoveryError("ROLLBACK_ANCHOR_VERIFICATION_FAILED") from exc
    if anchored is not True:
        raise TreasuryRecoveryError("ROLLBACK_ANCHOR_REJECTED")

    journal.parent.mkdir(parents=True, exist_ok=True)
    snapshot_target.parent.mkdir(parents=True, exist_ok=True)
    staged_journal_fd, staged_journal_name = tempfile.mkstemp(
        prefix=journal.name + ".fast-recovery.", suffix=".staged", dir=str(journal.parent))
    os.close(staged_journal_fd)
    staged_snapshot_fd, staged_snapshot_name = tempfile.mkstemp(
        prefix=snapshot_target.name + ".fast-recovery.", suffix=".staged",
        dir=str(snapshot_target.parent))
    os.close(staged_snapshot_fd)
    staged_anchor_fd, staged_anchor_name = tempfile.mkstemp(
        prefix=anchor_target.name + ".fast-recovery.", suffix=".staged",
        dir=str(journal.parent))
    os.close(staged_anchor_fd)
    staged_journal, staged_snapshot, staged_anchor = (
        Path(staged_journal_name), Path(staged_snapshot_name), Path(staged_anchor_name))
    anchor_manifest = {
        "format": "ocw.treasury.snapshot-anchor.v1",
        "ledger_id": ledger_id,
        "sequence": doc["sequence"],
        "last_hash": doc["last_hash"],
        "snapshot_hash": doc["snapshot_hash"],
    }
    try:
        staged_snapshot.write_bytes(rfc8785.dumps(doc))
        os.chmod(staged_snapshot, 0o600)
        staged_anchor.write_bytes(rfc8785.dumps(anchor_manifest))
        os.chmod(staged_anchor, 0o600)
        # The certificate and all bindings were verified above. This internal
        # callback prevents a second, weaker trust path in the ordinary loader.
        rebuilt = TreasuryLedger(
            ledger_id=ledger_id, storage_path=staged_journal,
            snapshot_path=staged_snapshot,
            snapshot_verifier=lambda snapshot_hash, cert:
                snapshot_hash == doc["snapshot_hash"] and cert == checkpoint,
        )
        treasury_events = 0
        for certificate in verified_suffix:
            value = certificate["value"]
            if not isinstance(value, Mapping):
                raise TreasuryRecoveryError("CERTIFIED_COMMAND_SCHEMA_INVALID")
            if value.get("operation") == "treasury.ledger_event":
                rebuilt.apply_consensus_command(
                    certificate["epoch"], certificate["height"],
                    value, certificate["value_hash"])
                treasury_events += 1
            elif value.get("operation") == "treasury.snapshot.checkpoint":
                continue
        if (rebuilt.verify_hash_chain() is not True
                or rebuilt.verify_persistence_integrity() is not True):
            raise TreasuryRecoveryError("STAGED_FAST_RECOVERY_INTEGRITY_FAILED")
        state = rebuilt.export_snapshot_state()
        sequence = rebuilt._sequence_base + len(rebuilt.journal)
        final_ledger_hash = rebuilt.last_hash

        _write_exclusive_copy(journal, journal_evidence)
        if snapshot_target.exists():
            _write_exclusive_copy(snapshot_target, snapshot_evidence)
        if anchor_target.exists():
            _write_exclusive_copy(anchor_target, anchor_evidence)
        os.replace(staged_snapshot, snapshot_target)
        _fsync_directory(snapshot_target.parent)
        os.replace(staged_journal, journal)
        _fsync_directory(journal.parent)
        # Publish the anchor manifest last. If a crash interrupts the multi-file
        # handoff, the compacted journal cannot be opened without this manifest.
        os.replace(staged_anchor, anchor_target)
        _fsync_directory(anchor_target.parent)

        reopened = TreasuryLedger(
            ledger_id=ledger_id, storage_path=journal,
            snapshot_path=snapshot_target,
            snapshot_verifier=lambda snapshot_hash, cert:
                snapshot_hash == doc["snapshot_hash"] and cert == checkpoint,
        )
        if (reopened.verify_hash_chain() is not True
                or reopened.verify_persistence_integrity() is not True
                or reopened.export_snapshot_state() != state
                or reopened._sequence_base + len(reopened.journal) != sequence
                or reopened.last_hash != final_ledger_hash):
            raise TreasuryRecoveryError("PUBLISHED_FAST_RECOVERY_REOPEN_FAILED")
        return {
            "status": "recovered",
            "mode": "snapshot_plus_certified_suffix",
            "ledger_id": ledger_id,
            "snapshot_sequence": doc["sequence"],
            "snapshot_hash": doc["snapshot_hash"],
            "snapshot_epoch": checkpoint_epoch,
            "snapshot_height": checkpoint_height,
            "final_epoch": final_epoch,
            "final_height": final_height,
            "final_bft_hash": final_hash,
            "treasury_events_replayed": treasury_events,
            "ledger_sequence": sequence,
            "ledger_last_hash": final_ledger_hash,
            "journal_suffix_records": len(reopened.journal),
            "journal_evidence_path": str(journal_evidence),
            "snapshot_evidence_path": str(snapshot_evidence) if snapshot_evidence.exists() else None,
        }
    except TreasuryRecoveryError:
        raise
    except Exception as exc:
        raise TreasuryRecoveryError("SNAPSHOT_FAST_RECOVERY_FAILED") from exc
    finally:
        for path_to_remove in (staged_journal, staged_snapshot, staged_anchor):
            try:
                path_to_remove.unlink()
            except FileNotFoundError:
                pass
