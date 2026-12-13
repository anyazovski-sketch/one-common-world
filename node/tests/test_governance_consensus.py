import sqlite3

import pytest

from ocw_node.consensus_time import ballot_set_commitment
from ocw_node.governance_consensus import GovernanceConsensusError, GovernanceConsensusIntegration


class FakeStore:
    def __init__(self, path):
        self.database = str(path)
        with sqlite3.connect(self.database) as db:
            db.execute("""CREATE TABLE governance_proposals (
                proposal_id TEXT PRIMARY KEY, proposal_json BLOB, state TEXT,
                created_at INTEGER, voting_started_at INTEGER, closed_at INTEGER, decision_json BLOB)""")
            db.execute("""CREATE TABLE governance_ballots (
                proposal_id TEXT, one_id TEXT, ballot_json BLOB, created_at INTEGER,
                PRIMARY KEY(proposal_id,one_id))""")
            db.execute("""CREATE TABLE governance_events (
                event_id TEXT PRIMARY KEY, proposal_id TEXT, event_type TEXT, event_json BLOB, created_at INTEGER)""")
            db.execute("""CREATE TABLE governance_electorate (proposal_id TEXT, one_id TEXT)""")
        self.census_manager = None
    def _verify_action(self, action):
        assert action["signature"] == "valid"
    def get_proposal(self, proposal_id):
        with sqlite3.connect(self.database) as db:
            row = db.execute("SELECT state,proposal_json FROM governance_proposals WHERE proposal_id=?",
                             (proposal_id,)).fetchone()
        if not row:
            return None
        import json
        proposal = json.loads(row[1])
        return {"proposal": proposal, "state": row[0],
                "electorate_snapshot": ["voter-1"], "ballots": []}
    def import_proposal_bundle(self, bundle):
        import json
        p = bundle["proposal"]
        with sqlite3.connect(self.database) as db:
            db.execute("INSERT OR IGNORE INTO governance_proposals VALUES(?,?,?, ?,NULL,NULL,NULL)",
                       (p["proposal_id"], json.dumps(p), "discussion", p["created_at"]))
        return True


def test_proposal_bft_anchor_uses_finalized_epoch_height_not_created_at(tmp_path):
    store = FakeStore(tmp_path / "g.sqlite")
    integration = GovernanceConsensusIntegration(
        store, {0: 0}, lambda p: {"discussion_duration_ticks": 5},
        lambda p, policy: True)
    proposal = {"protocol": "ocw-governance-proposal", "proposal_id": "p1",
                "created_at": 999999, "kind": "referendum", "signature": "valid"}
    command = integration.proposal_command(proposal)
    assert integration.validate_proposal_command(command)
    assert integration.apply_proposal_command(0, 7, command, __import__(
        "ocw_node.bft", fromlist=["value_digest"]).value_digest(command))
    with sqlite3.connect(store.database) as db:
        row = db.execute("SELECT created_tick,discussion_deadline_tick FROM governance_bft_anchors").fetchone()
    assert row == (7, 12)


def test_ballot_commitment_is_bft_set_not_local_order(tmp_path):
    store = FakeStore(tmp_path / "g.sqlite")
    integration = GovernanceConsensusIntegration(
        store, {0: 0}, lambda p: {"discussion_duration_ticks": 5},
        lambda p, policy: True)
    ballots = [{"signer_one_id": "b"}, {"signer_one_id": "a"}]
    assert ballot_set_commitment("p1", ballots) == ballot_set_commitment("p1", list(reversed(ballots)))


def test_unconfigured_epoch_fails_closed(tmp_path):
    store = FakeStore(tmp_path / "g.sqlite")
    integration = GovernanceConsensusIntegration(
        store, {0: 0}, lambda p: {"discussion_duration_ticks": 5},
        lambda p, policy: True)
    with pytest.raises(GovernanceConsensusError):
        integration.tick(1, 0)
