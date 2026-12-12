import asyncio
import pytest
from ocw_node.treasury_ledger import TreasuryLedger
from ocw_node.treasury_snapshot import read_snapshot
from ocw_node.treasury_snapshot_scheduler import SnapshotLifecycleError, TreasurySnapshotScheduler

def make_scheduler(tmp_path, ledger, *, valid=True, distributor=None, retention=2):
    async def certify(report, height):
        return {"epoch": 0, "height": height, "value_hash": "sha256:" + "a" * 64}
    def verify(snapshot_hash, certificate):
        return valid and certificate.get("value_hash") == "sha256:" + "a" * 64
    deliveries = []
    def distribute(path, document, report):
        deliveries.append(document["snapshot_hash"])
        if distributor: distributor(path, document, report)
    scheduler = TreasurySnapshotScheduler(
        ledger, tmp_path / "treasury.snapshot.json",
        checkpoint_height_provider=lambda: 7, certify_snapshot=certify,
        certificate_verifier=verify, distributor=distribute,
        interval_seconds=60, max_age_seconds=3600,
        max_events_since_snapshot=10, retention_count=retention)
    return scheduler, deliveries

def test_create_certify_distribute(tmp_path):
    ledger = TreasuryLedger(storage_path=tmp_path / "ledger.jsonl")
    ledger.fund_genesis("100", event_id="snapshot-scheduler-genesis")
    ledger.fund_genesis("100", event_id="snapshot-scheduler-genesis")
    scheduler, deliveries = make_scheduler(tmp_path, ledger)
    result = asyncio.run(scheduler.run_once())
    assert result["status"] == "created_certified_distributed"
    assert result["checkpoint_height"] == 7 and len(deliveries) == 1
    assert read_snapshot(tmp_path / "treasury.snapshot.json")["certificate"]["height"] == 7

def test_invalid_certificate_never_published(tmp_path):
    ledger = TreasuryLedger(storage_path=tmp_path / "ledger.jsonl")
    ledger.fund_genesis("100", event_id="snapshot-scheduler-genesis")
    scheduler, _ = make_scheduler(tmp_path, ledger, valid=False)
    with pytest.raises(SnapshotLifecycleError): asyncio.run(scheduler.run_once())
    assert not (tmp_path / "treasury.snapshot.json").exists()

def test_distribution_failure_does_not_replace_current_snapshot(tmp_path):
    ledger = TreasuryLedger(storage_path=tmp_path / "ledger.jsonl")
    ledger.fund_genesis("100", event_id="snapshot-scheduler-genesis")
    scheduler, _ = make_scheduler(tmp_path, ledger, distributor=lambda *_: (_ for _ in ()).throw(RuntimeError("offline")))
    with pytest.raises(SnapshotLifecycleError): asyncio.run(scheduler.run_once())
    assert not (tmp_path / "treasury.snapshot.json").exists()

def test_freshness_check_skips_recent_snapshot(tmp_path):
    ledger = TreasuryLedger(storage_path=tmp_path / "ledger.jsonl")
    ledger.fund_genesis("100", event_id="snapshot-scheduler-genesis")
    scheduler, deliveries = make_scheduler(tmp_path, ledger)
    asyncio.run(scheduler.run_once())
    assert asyncio.run(scheduler.run_once())["status"] == "fresh"
    assert len(deliveries) == 1

def test_rotation_keeps_configured_history_count(tmp_path):
    ledger = TreasuryLedger(storage_path=tmp_path / "ledger.jsonl")
    ledger.fund_genesis("100", event_id="snapshot-scheduler-genesis")
    scheduler, _ = make_scheduler(tmp_path, ledger, retention=1)
    asyncio.run(scheduler.run_once(force=True))
    asyncio.run(scheduler.run_once(force=True))
    history = tmp_path / "treasury.snapshot.json.history"
    assert len(list(history.glob("snapshot-*.json"))) <= 1

def test_monitor_quarantine_blocks_snapshot_creation(tmp_path):
    class Monitor:
        def require_healthy(self): raise RuntimeError("quarantined")
    ledger = TreasuryLedger(storage_path=tmp_path / "ledger.jsonl")
    ledger.fund_genesis("100", event_id="snapshot-scheduler-genesis")
    scheduler, _ = make_scheduler(tmp_path, ledger)
    scheduler.integrity_monitor = Monitor()
    with pytest.raises(SnapshotLifecycleError): asyncio.run(scheduler.run_once())
    assert not (tmp_path / "treasury.snapshot.json").exists()
