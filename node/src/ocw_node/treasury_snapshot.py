"""Verified snapshots and disaster-recovery primitives for the OCW Treasury Ledger.

A snapshot is trusted only when its certificate is accepted by an external
quorum verifier. A hash alone proves integrity, not network authority.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import tempfile
from typing import Any, Callable

import rfc8785

from ocw_node.treasury_persistence import PersistenceError


class SnapshotError(RuntimeError):
    """A Treasury snapshot is invalid or cannot be safely used."""


def _canonical(value: Any) -> bytes:
    try:
        return rfc8785.dumps(value)
    except Exception as exc:
        raise SnapshotError("SNAPSHOT_CANONICALIZATION_FAILED") from exc


def _digest(value: Any) -> str:
    from hashlib import sha256
    return "sha256:" + sha256(_canonical(value)).hexdigest()


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise SnapshotError("SNAPSHOT_DUPLICATE_JSON_KEY")
        result[key] = value
    return result


def _fsync_directory(path: Path) -> None:
    fd = os.open(path, getattr(os, "O_DIRECTORY", 0) | os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def write_snapshot(path: str | os.PathLike[str], ledger, certificate: dict[str, Any]) -> dict[str, Any]:
    """Atomically persist a snapshot of a verified in-memory ledger state."""
    if not isinstance(certificate, dict) or not certificate:
        raise SnapshotError("SNAPSHOT_CERTIFICATE_REQUIRED")
    body = {
        "format": "ocw.treasury.snapshot.v1",
        "ledger_id": ledger.ledger_id,
        "sequence": ledger._sequence_base + len(ledger._journal),
        "last_hash": ledger.last_hash,
        "state": ledger.export_snapshot_state(),
    }
    state_hash = _digest(body["state"])
    unsigned = {**body, "state_hash": state_hash}
    snapshot_hash = _digest(unsigned)
    document = {**unsigned, "snapshot_hash": snapshot_hash, "certificate": certificate}
    destination = Path(path)
    try:
        destination.parent.mkdir(parents=True, exist_ok=True)
        fd, temporary = tempfile.mkstemp(prefix=destination.name + ".", suffix=".tmp",
                                         dir=str(destination.parent))
        try:
            os.fchmod(fd, 0o600)
            encoded = _canonical(document)
            with os.fdopen(fd, "wb") as stream:
                stream.write(encoded)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, destination)
            _fsync_directory(destination.parent)
        except Exception:
            try:
                os.unlink(temporary)
            except OSError:
                pass
            raise
    except Exception as exc:
        if isinstance(exc, SnapshotError):
            raise
        raise SnapshotError("SNAPSHOT_WRITE_FAILED") from exc
    return {"ledger_id": ledger.ledger_id, "sequence": body["sequence"],
            "last_hash": body["last_hash"], "state_hash": state_hash,
            "snapshot_hash": snapshot_hash}


def read_snapshot(path: str | os.PathLike[str]) -> dict[str, Any]:
    try:
        raw = Path(path).read_bytes()
        document = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object)
    except SnapshotError:
        raise
    except Exception as exc:
        raise SnapshotError("SNAPSHOT_READ_FAILED") from exc
    if not isinstance(document, dict):
        raise SnapshotError("SNAPSHOT_SCHEMA_INVALID")
    required = {"format", "ledger_id", "sequence", "last_hash", "state",
                "state_hash", "snapshot_hash", "certificate"}
    if set(document) != required or document.get("format") != "ocw.treasury.snapshot.v1":
        raise SnapshotError("SNAPSHOT_SCHEMA_INVALID")
    if not isinstance(document["state"], dict) or not isinstance(document["certificate"], dict):
        raise SnapshotError("SNAPSHOT_SCHEMA_INVALID")
    if document["state_hash"] != _digest(document["state"]):
        raise SnapshotError("SNAPSHOT_STATE_HASH_MISMATCH")
    unsigned = {key: document[key] for key in
                ("format", "ledger_id", "sequence", "last_hash", "state", "state_hash")}
    if document["snapshot_hash"] != _digest(unsigned):
        raise SnapshotError("SNAPSHOT_HASH_MISMATCH")
    if type(document["sequence"]) is not int or document["sequence"] < 1:
        raise SnapshotError("SNAPSHOT_SEQUENCE_INVALID")
    if not isinstance(document["ledger_id"], str) or not document["ledger_id"]:
        raise SnapshotError("SNAPSHOT_LEDGER_ID_INVALID")
    if (not isinstance(document["last_hash"], str)
            or not document["last_hash"].startswith("sha256:")
            or len(document["last_hash"]) != 71):
        raise SnapshotError("SNAPSHOT_LAST_HASH_INVALID")
    return document


def verify_snapshot_certificate(document: dict[str, Any],
                                verifier: Callable[[str, dict[str, Any]], bool] | None) -> None:
    if verifier is None:
        raise SnapshotError("SNAPSHOT_QUORUM_VERIFIER_REQUIRED")
    try:
        accepted = verifier(document["snapshot_hash"], document["certificate"])
    except Exception as exc:
        raise SnapshotError("SNAPSHOT_CERTIFICATE_VERIFICATION_FAILED") from exc
    if accepted is not True:
        raise SnapshotError("SNAPSHOT_CERTIFICATE_REJECTED")


def verify_journal_prefix(records: list[dict[str, Any]], document: dict[str, Any],
                          ledger_id: str) -> None:
    """Verify every hash link up to the snapshot anchor, without replaying postings."""
    from hashlib import sha256
    sequence = document["sequence"]
    if document["ledger_id"] != ledger_id or len(records) < sequence:
        raise SnapshotError("SNAPSHOT_JOURNAL_ANCHOR_MISSING")
    previous = "sha256:" + "0" * 64
    for expected_sequence, record in enumerate(records[:sequence], start=1):
        if record.get("ledger_id") != ledger_id or record.get("sequence") != expected_sequence:
            raise SnapshotError("SNAPSHOT_JOURNAL_SEQUENCE_INVALID")
        body = {key: record[key] for key in
                ("ledger_id", "sequence", "event_id", "event_type", "source",
                 "idempotency_key", "payload", "postings")}
        body["previous_hash"] = previous
        digest = "sha256:" + sha256(_canonical(body)).hexdigest()
        if record.get("previous_hash") != previous or record.get("event_hash") != digest:
            raise SnapshotError("SNAPSHOT_JOURNAL_PREFIX_INVALID")
        previous = digest
    if previous != document["last_hash"]:
        raise SnapshotError("SNAPSHOT_JOURNAL_ANCHOR_MISMATCH")


def restore_snapshot_state(ledger, document: dict[str, Any]) -> None:
    """Restore derived state after certificate and journal-anchor verification."""
    state = document["state"]
    required = {"balances", "reservations", "payments", "idempotency", "event_ids", "consensus_positions"}
    optional = {"wallet_nonces", "wallet_transactions", "wallet_deposits", "reward_claims"}
    if not required.issubset(state) or not (set(state) - required).issubset(optional):
        raise SnapshotError("SNAPSHOT_STATE_SCHEMA_INVALID")
    try:
        from ocw_node.treasury_ledger import ACCOUNTS, WALLET_ACCOUNT, parse_atomic
        balances = state["balances"]
        if not isinstance(balances, dict):
            raise SnapshotError("SNAPSHOT_ACCOUNT_SET_INVALID")
        missing_fixed = set(ACCOUNTS) - set(balances)
        if (not missing_fixed.issubset({"REWARD_RESERVE_AVAILABLE", "NETWORK_SETTLEMENT_CLEARING"})
                or not set(ACCOUNTS).issuperset(set(balances) - {
                    key for key in balances if isinstance(key, str) and WALLET_ACCOUNT.fullmatch(key)})):
            raise SnapshotError("SNAPSHOT_ACCOUNT_SET_INVALID")
        balances = {**{key: "0" for key in missing_fixed}, **balances}
        if any(key not in ACCOUNTS and not (isinstance(key, str) and WALLET_ACCOUNT.fullmatch(key))
               for key in balances):
            raise SnapshotError("SNAPSHOT_ACCOUNT_SET_INVALID")
        parsed_balances = {key: parse_atomic(value) for key, value in balances.items()}
        if any(value < 0 for value in parsed_balances.values()):
            raise SnapshotError("SNAPSHOT_NEGATIVE_BALANCE")
        reservations = {}
        for key, value in state["reservations"].items():
            reservations[key] = {
                "payload": value["payload"], "event_id": value["event_id"],
                "original": parse_atomic(value["original"], True),
                "settled": parse_atomic(value["settled"]),
                "released": parse_atomic(value["released"]),
            }
            if reservations[key]["settled"] + reservations[key]["released"] > reservations[key]["original"]:
                raise SnapshotError("SNAPSHOT_RESERVATION_INVARIANT")
        payments = {}
        for key, value in state["payments"].items():
            item = dict(value)
            if "amount" in item:
                item["amount"] = parse_atomic(item["amount"])
            payments[key] = item
        idempotency = {}
        for item in state["idempotency"]:
            key = (item["source"], item["idempotency_key"])
            if key in idempotency:
                raise SnapshotError("SNAPSHOT_DUPLICATE_IDEMPOTENCY_KEY")
            idempotency[key] = item["fingerprint"]
        event_ids = state["event_ids"]
        if not isinstance(event_ids, dict) or any(
                not isinstance(key, str) or not key or not isinstance(value, str)
                or not value.startswith("sha256:") or len(value) != 71
                for key, value in event_ids.items()):
            raise SnapshotError("SNAPSHOT_EVENT_IDS_INVALID")
        consensus_positions = state["consensus_positions"]
        if not isinstance(consensus_positions, dict) or any(
                not isinstance(key, str) or not key.isdigit()
                or type(value) is not int or value < 0
                for key, value in consensus_positions.items()):
            raise SnapshotError("SNAPSHOT_CONSENSUS_POSITIONS_INVALID")
        wallet_nonces = state.get("wallet_nonces", {})
        if not isinstance(wallet_nonces, dict) or any(
                not isinstance(key, str) or not key or type(value) is not int or value < 1
                for key, value in wallet_nonces.items()):
            raise SnapshotError("SNAPSHOT_WALLET_NONCES_INVALID")
        wallet_transactions = state.get("wallet_transactions", {})
        wallet_deposits = state.get("wallet_deposits", {})
        for name, mapping in (("wallet_transactions", wallet_transactions),
                              ("wallet_deposits", wallet_deposits)):
            if not isinstance(mapping, dict) or any(
                    not isinstance(key, str) or not key or not isinstance(value, str)
                    or not value.startswith("sha256:") or len(value) != 71
                    for key, value in mapping.items()):
                raise SnapshotError("SNAPSHOT_WALLET_IDEMPOTENCY_STATE_INVALID")
        reward_claims = state.get("reward_claims", {})
        if not isinstance(reward_claims, dict) or any(
                not isinstance(key, str) or len(key) != 64
                or any(char not in "0123456789abcdef" for char in key)
                or not isinstance(value, str) or not value.startswith("sha256:")
                or len(value) != 71
                for key, value in reward_claims.items()):
            raise SnapshotError("SNAPSHOT_REWARD_CLAIMS_INVALID")
        if not isinstance(state["reservations"], dict) or not isinstance(state["payments"], dict):
            raise SnapshotError("SNAPSHOT_STATE_SCHEMA_INVALID")
        ledger._balances = parsed_balances
        ledger._reservations = reservations
        ledger._payments = payments
        ledger._idempotency = idempotency
        ledger._event_ids = dict(event_ids)
        ledger._wallet_nonces = dict(wallet_nonces)
        ledger._wallet_transactions = dict(wallet_transactions)
        ledger._wallet_deposits = dict(wallet_deposits)
        ledger._reward_claims = dict(reward_claims)
        ledger._consensus_positions = dict(consensus_positions)
        ledger._sequence_base = document["sequence"]
        ledger._base_hash = document["last_hash"]
        ledger._last_hash = document["last_hash"]
    except SnapshotError:
        raise
    except Exception as exc:
        raise SnapshotError("SNAPSHOT_STATE_INVALID") from exc
