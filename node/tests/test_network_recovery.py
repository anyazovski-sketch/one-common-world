import asyncio
from types import SimpleNamespace

import pytest

from ocw_node.bootstrap import UnifiedNodeBootstrap
from ocw_node.network_recovery import (
    NetworkRecoveryCoordinator,
    RecoveryError,
    RecoveryJournal,
)


class FakeNode:
    def __init__(self, *, ready=False, required=True, engine=None):
        self.bootstrap_required = required
        self.bootstrap_ready = ready
        self.bootstrap_stage = "admitted" if ready else "quarantined"
        self.consensus_engine = engine

    def _require_bootstrap_ready(self):
        if not self.bootstrap_ready:
            raise RuntimeError("quarantined")


def make_bootstrap(replacement, *, succeeds=True):
    bootstrap = object.__new__(UnifiedNodeBootstrap)

    async def run():
        if not succeeds:
            replacement.bootstrap_ready = False
            replacement.bootstrap_stage = "quarantined"
            raise RuntimeError("checkpoint verification failed")
        replacement.bootstrap_ready = True
        replacement.bootstrap_stage = "admitted"
        return SimpleNamespace(
            status="admitted", checkpoint_epoch=3, checkpoint_height=120,
            ruleset_hash="a" * 64, registry_state_root="b" * 64,
        )

    bootstrap.run = run
    return bootstrap


def test_recovery_rebuilds_separate_node_and_promotes_only_after_full_bootstrap(tmp_path):
    active = FakeNode(ready=True, required=False, engine=SimpleNamespace(admission_gate=None))
    replacement = FakeNode()
    promoted = []
    coordinator = NetworkRecoveryCoordinator(
        active, RecoveryJournal(tmp_path / "recovery.db"),
        replacement_factory=lambda: replacement,
        bootstrap_factory=lambda node: make_bootstrap(node),
        promote_replacement=lambda node: promoted.append(node),
    )

    report = asyncio.run(coordinator.recover(
        "recovery-001", "long_offline", {"last_seen_epoch": 1}
    ))

    assert report.status == "admitted"
    assert report.stages == ["replacement_create", "full_verified_bootstrap", "promotion"]
    assert promoted == [replacement]
    assert replacement.bootstrap_ready is True
    assert active.bootstrap_ready is False
    assert active.bootstrap_stage == "retired_quarantined"
    journal = coordinator.journal.get("recovery-001")
    assert journal["status"] == "admitted"
    assert [event["stage"] for event in journal["events"]][-1] == "admitted"


def test_recovery_failure_keeps_active_and_replacement_quarantined(tmp_path):
    active = FakeNode(ready=True, required=False)
    replacement = FakeNode()
    promoted = []
    coordinator = NetworkRecoveryCoordinator(
        active, RecoveryJournal(tmp_path / "recovery.db"),
        replacement_factory=lambda: replacement,
        bootstrap_factory=lambda node: make_bootstrap(node, succeeds=False),
        promote_replacement=lambda node: promoted.append(node),
    )

    with pytest.raises(RecoveryError, match="checkpoint verification failed"):
        asyncio.run(coordinator.recover("recovery-002", "history_conflict"))

    assert active.bootstrap_ready is False
    assert active.bootstrap_stage == "quarantined"
    assert replacement.bootstrap_ready is False
    assert promoted == []
    assert coordinator.journal.get("recovery-002")["status"] == "quarantined"


def test_recovery_rejects_reusing_active_node_or_non_quarantined_replacement(tmp_path):
    active = FakeNode(ready=True, required=False)
    journal = RecoveryJournal(tmp_path / "recovery.db")
    same = NetworkRecoveryCoordinator(
        active, journal, replacement_factory=lambda: active,
        bootstrap_factory=lambda node: make_bootstrap(node),
        promote_replacement=lambda node: None,
    )
    with pytest.raises(RecoveryError, match="separate replacement"):
        asyncio.run(same.recover("recovery-003", "local_data_loss"))
    assert active.bootstrap_ready is False

    active2 = FakeNode(ready=True, required=False)
    unsafe = FakeNode(ready=True, required=True)
    coordinator = NetworkRecoveryCoordinator(
        active2, journal, replacement_factory=lambda: unsafe,
        bootstrap_factory=lambda node: make_bootstrap(node),
        promote_replacement=lambda node: None,
    )
    with pytest.raises(RecoveryError, match="start quarantined"):
        asyncio.run(coordinator.recover("recovery-004", "validator_set_changed"))
    assert active2.bootstrap_ready is False


def test_recovery_requires_known_incident_and_unique_id(tmp_path):
    active = FakeNode()
    coordinator = NetworkRecoveryCoordinator(
        active, RecoveryJournal(tmp_path / "recovery.db"),
        replacement_factory=lambda: FakeNode(),
        bootstrap_factory=lambda node: make_bootstrap(node),
        promote_replacement=lambda node: None,
    )
    with pytest.raises(RecoveryError, match="unsupported recovery incident"):
        asyncio.run(coordinator.recover("recovery-005", "unknown"))
    with pytest.raises(RecoveryError, match="recovery_id"):
        asyncio.run(coordinator.recover("", "operator_requested"))



def test_replacement_is_quarantined_if_atomic_promotion_fails(tmp_path):
    active = FakeNode(ready=True, required=False)
    replacement = FakeNode()
    def fail_promotion(node):
        raise RuntimeError("service handoff failed")

    coordinator = NetworkRecoveryCoordinator(
        active, RecoveryJournal(tmp_path / "recovery.db"),
        replacement_factory=lambda: replacement,
        bootstrap_factory=lambda node: make_bootstrap(node),
        promote_replacement=fail_promotion,
    )
    with pytest.raises(RecoveryError, match="service handoff failed"):
        asyncio.run(coordinator.recover("recovery-006", "operator_requested"))
    assert active.bootstrap_ready is False
    assert replacement.bootstrap_ready is False
    assert replacement.bootstrap_stage == "quarantined"
    assert coordinator.journal.get("recovery-006")["status"] == "quarantined"
