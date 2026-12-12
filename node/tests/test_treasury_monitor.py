import asyncio

import pytest

from ocw_node.treasury_ledger import TreasuryLedger
from ocw_node.treasury_monitor import TreasuryIntegrityError, TreasuryIntegrityMonitor


def _ledger(tmp_path):
    ledger = TreasuryLedger(storage_path=tmp_path / "treasury.jsonl")
    ledger.fund_genesis("10000", event_id="genesis")
    return ledger


def test_monitor_starts_unverified_and_requires_successful_quorum(tmp_path):
    ledger = _ledger(tmp_path)
    monitor = TreasuryIntegrityMonitor(
        ledger, lambda: {"accepted": True, "status": "quorum_consistent", "local_match": True},
        interval_seconds=1,
    )
    assert monitor.status == "unverified"
    with pytest.raises(TreasuryIntegrityError, match="not verified"):
        monitor.require_healthy()
    report = asyncio.run(monitor.run_once())
    assert report["accepted"] is True
    assert monitor.status == "healthy"
    monitor.require_healthy()


def test_failed_audit_quarantines_then_successful_audit_recovers(tmp_path):
    ledger = _ledger(tmp_path)
    outcomes = iter([
        {"accepted": False, "status": "divergent", "local_match": False},
        {"accepted": True, "status": "quorum_consistent", "local_match": True},
    ])
    monitor = TreasuryIntegrityMonitor(ledger, lambda: next(outcomes), interval_seconds=1)
    with pytest.raises(TreasuryIntegrityError, match="divergent"):
        asyncio.run(monitor.run_once())
    assert monitor.status == "quarantined"
    with pytest.raises(TreasuryIntegrityError):
        monitor.require_healthy()
    asyncio.run(monitor.run_once())
    assert monitor.status == "healthy"
    monitor.require_healthy()


def test_local_hash_chain_failure_quarantines_before_network_audit(tmp_path):
    ledger = _ledger(tmp_path)
    called = []
    monitor = TreasuryIntegrityMonitor(
        ledger, lambda: called.append(True) or {
            "accepted": True, "status": "quorum_consistent", "local_match": True
        }, interval_seconds=1,
    )
    ledger._last_hash = "sha256:" + "f" * 64
    with pytest.raises(TreasuryIntegrityError, match="LOCAL_JOURNAL_HASH_CHAIN_INVALID"):
        asyncio.run(monitor.run_once())
    assert monitor.status == "quarantined"
    assert called == []


def test_local_state_mismatch_quarantines_even_with_validator_quorum(tmp_path):
    ledger = _ledger(tmp_path)
    monitor = TreasuryIntegrityMonitor(
        ledger, lambda: {"accepted": True, "status": "quorum_consistent", "local_match": False},
        interval_seconds=1,
    )
    with pytest.raises(TreasuryIntegrityError, match="LOCAL_LEDGER_DIFFERS"):
        asyncio.run(monitor.run_once())
    assert monitor.status == "quarantined"



def test_durable_journal_tampering_quarantines_even_if_memory_is_unchanged(tmp_path):
    ledger = _ledger(tmp_path)
    journal_path = tmp_path / "treasury.jsonl"
    journal_path.write_bytes(journal_path.read_bytes() + b'{"tampered":true}\\n')
    monitor = TreasuryIntegrityMonitor(
        ledger, lambda: {"accepted": True, "status": "quorum_consistent", "local_match": True},
        interval_seconds=1,
    )
    with pytest.raises(TreasuryIntegrityError, match="DURABLE_JOURNAL_INTEGRITY_INVALID"):
        asyncio.run(monitor.run_once())
    assert monitor.status == "quarantined"


def test_stopping_monitor_invalidates_previous_health(tmp_path):
    ledger = _ledger(tmp_path)
    monitor = TreasuryIntegrityMonitor(
        ledger, lambda: {"accepted": True, "status": "quorum_consistent", "local_match": True},
        interval_seconds=1,
    )
    asyncio.run(monitor.run_once())
    assert monitor.healthy
    monitor.invalidate()
    assert monitor.status == "quarantined"
    with pytest.raises(TreasuryIntegrityError, match="MONITOR_STOPPED"):
        monitor.require_healthy()
