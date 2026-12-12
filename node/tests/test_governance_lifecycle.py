import asyncio
import json
import sqlite3

from ocw_node.governance_lifecycle import GovernanceLifecycleScheduler
from ocw_node.bft import value_digest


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
            "ballots": [],
            "census": {"certificate": {"statement": {"ruleset_hash": "rules-hash"}}},
        }
        self.transitions = []
        self.census_manager = None
        self.allow_legacy_electorate = True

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
        self.bundle["decision"] = {"closed_at": now, "state": "accepted"}


class FakeNode:
    def __init__(self, governance):
        self.governance_store = governance
        self.consensus_engine = type("Engine", (), {"is_validator": True})()
        self.rules_engine = FakeRules()
        self.validator_retired = False
        self.bootstrap_ready = True
        self.certificate_store = type("Certificates", (), {"next_missing_height": lambda self: 7})()
        self.submitted = []

    async def submit_governance_lifecycle_transition(self, command, height):
        self.submitted.append((command, height))
        return {"submitted": True}


def test_lifecycle_submits_deterministic_transitions_for_bft_finality(tmp_path):
    governance = FakeGovernance(tmp_path)
    node = FakeNode(governance)
    scheduler = GovernanceLifecycleScheduler(
        governance, lambda proposal: {
            "discussion_duration_seconds": 5,
            "electorate_snapshot": ["oneid-a"],
        }, lambda proposal, policy: True)
    scheduler.bind(node)

    assert asyncio.run(scheduler.run_once(now=104)) == 0
    assert governance.bundle["state"] == "discussion"

    assert asyncio.run(scheduler.run_once(now=105)) == 1
    assert governance.bundle["state"] == "discussion"
    start_command, start_height = node.submitted[-1]
    assert start_height == 7
    assert start_command["transition"] == "discussion_to_voting"
    assert scheduler.apply_command(0, start_height, start_command, value_digest(start_command)) is True
    assert governance.bundle["state"] == "voting"
    assert governance.transitions == [("start", 105)]

    assert asyncio.run(scheduler.run_once(now=114)) == 0
    assert governance.bundle["state"] == "voting"

    assert asyncio.run(scheduler.run_once(now=115)) == 1
    close_command, close_height = node.submitted[-1]
    assert close_height == 7
    assert close_command["transition"] == "voting_to_closed"
    assert governance.bundle["state"] == "voting"
    assert scheduler.apply_command(0, close_height, close_command, value_digest(close_command)) is True
    assert governance.bundle["state"] == "accepted"
    assert governance.transitions == [("start", 105), ("close", 115)]
    # Recovery may replay the earlier BFT lifecycle commands after a restart.
    assert scheduler.apply_command(0, start_height, start_command, value_digest(start_command)) is False
    assert scheduler.apply_command(0, close_height, close_command, value_digest(close_command)) is False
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
