import asyncio
import json
import sqlite3

from ocw_node.governance_lifecycle import GovernanceLifecycleScheduler


class FakeRules:
    def require_bootstrap_verified(self):
        return True

    def get_by_hash(self, rules_hash):
        assert rules_hash == "rules-hash"
        return {"rules": {"governance": {"vote_duration_seconds": 10}}}


class FakeGovernance:
    def __init__(self, tmp_path):
        self.database = str(tmp_path / "governance.sqlite")
        with sqlite3.connect(self.database) as db:
            db.execute("CREATE TABLE governance_proposals (proposal_id TEXT PRIMARY KEY, voting_started_at INTEGER)")
            db.execute("INSERT INTO governance_proposals VALUES('p1', NULL)")
        self.bundle = {
            "proposal": {"proposal_id": "p1", "created_at": 100, "kind": "referendum"},
            "state": "discussion",
            "census": {"certificate": {"statement": {"ruleset_hash": "rules-hash"}}},
        }
        self.transitions = []

    def export_proposals(self, limit=100, offset=0):
        return [self.bundle] if offset == 0 else []

    def get_proposal(self, proposal_id):
        return self.bundle

    def _connect(self):
        db = sqlite3.connect(self.database)
        db.row_factory = sqlite3.Row
        return db

    def start_voting(self, proposal_id, **kwargs):
        self.transitions.append(("start", kwargs["now"]))
        self.bundle["state"] = "voting"
        with self._connect() as db:
            db.execute("UPDATE governance_proposals SET voting_started_at=? WHERE proposal_id=?",
                       (kwargs["now"], proposal_id))

    def close_voting(self, proposal_id, now):
        self.transitions.append(("close", now))
        self.bundle["state"] = "accepted"


class FakeNode:
    def __init__(self, governance):
        self.governance_store = governance
        self.consensus_engine = type("Engine", (), {"is_validator": True})()
        self.rules_engine = FakeRules()
        self.validator_retired = False
        self.bootstrap_ready = True


def test_lifecycle_uses_deterministic_deadlines_and_advances_full_cycle(tmp_path):
    governance = FakeGovernance(tmp_path)
    scheduler = GovernanceLifecycleScheduler(
        governance, lambda proposal: {
            "discussion_duration_seconds": 5,
            "electorate_snapshot": ["oneid-a"],
        }, lambda proposal, policy: True)
    scheduler.bind(FakeNode(governance))

    assert asyncio.run(scheduler.run_once(now=104)) == 0
    assert governance.bundle["state"] == "discussion"

    assert asyncio.run(scheduler.run_once(now=105)) == 1
    assert governance.bundle["state"] == "voting"
    assert governance.transitions == [("start", 105)]

    assert asyncio.run(scheduler.run_once(now=114)) == 0
    assert governance.bundle["state"] == "voting"

    assert asyncio.run(scheduler.run_once(now=115)) == 1
    assert governance.bundle["state"] == "accepted"
    assert governance.transitions == [("start", 105), ("close", 115)]


def test_missing_discussion_duration_fails_closed_without_transition(tmp_path):
    governance = FakeGovernance(tmp_path)
    scheduler = GovernanceLifecycleScheduler(governance, lambda proposal: {}, lambda proposal, policy: True)
    scheduler.bind(FakeNode(governance))

    assert asyncio.run(scheduler.run_once(now=1000)) == 0
    assert governance.bundle["state"] == "discussion"
    assert "p1" in scheduler.last_errors
    assert "discussion_duration_seconds" in scheduler.last_errors["p1"]


def test_scheduler_requires_bft_and_rules_engine_binding(tmp_path):
    governance = FakeGovernance(tmp_path)
    scheduler = GovernanceLifecycleScheduler(governance, lambda proposal: {
        "discussion_duration_seconds": 5,
    }, lambda proposal, policy: True)
    node = FakeNode(governance)
    node.rules_engine = None
    try:
        scheduler.bind(node)
    except ValueError as exc:
        assert "BFT and Constitutional Rules Engine" in str(exc)
    else:
        raise AssertionError("scheduler accepted an unconfigured rules engine")
