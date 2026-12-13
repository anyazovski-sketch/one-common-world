import sqlite3

import pytest

from ocw_node.governance_recovery import GovernanceConsensusRecovery, GovernanceRecoveryError


class FakeStore:
    def __init__(self, path):
        self.database = str(path)
        with sqlite3.connect(self.database) as db:
            db.execute("""CREATE TABLE governance_proposals (
                proposal_id TEXT PRIMARY KEY, proposal_json BLOB, state TEXT,
                created_at INTEGER, voting_started_at INTEGER, closed_at INTEGER, decision_json BLOB)""")
            db.execute("""CREATE TABLE governance_bft_anchors (
                proposal_id TEXT PRIMARY KEY, created_epoch INTEGER, created_height INTEGER,
                created_tick INTEGER, discussion_deadline_tick INTEGER, voting_epoch INTEGER,
                voting_height INTEGER, voting_tick INTEGER, voting_deadline_tick INTEGER,
                closed_epoch INTEGER, closed_height INTEGER, ballot_root TEXT, ballot_count INTEGER)""")
            db.execute("""CREATE TABLE governance_bft_ballots (
                proposal_id TEXT, one_id TEXT, ballot_json BLOB, epoch INTEGER, height INTEGER,
                command_hash TEXT, PRIMARY KEY(proposal_id,one_id))""")
    def add_proposal(self, proposal_id="p1"):
        with sqlite3.connect(self.database) as db:
            db.execute("INSERT INTO governance_proposals VALUES(?,?,?,0,NULL,NULL,NULL)",
                       (proposal_id, b'{"proposal_id":"p1"}', "discussion"))


class FakeConsensus:
    def __init__(self, store):
        self.store = store


class FakeCertificates:
    def __init__(self):
        self.engine = type("Engine", (), {"members": type("Members", (), {"epoch": 0})()})()
    def recover_after_restart(self):
        return 2
    def next_missing_height(self):
        return 0


def test_commitment_is_deterministic_and_changes_with_governance_state(tmp_path):
    store = FakeStore(tmp_path / "g.sqlite")
    store.add_proposal()
    with sqlite3.connect(store.database) as db:
        db.execute("INSERT INTO governance_bft_anchors "
                   "(proposal_id,created_epoch,created_height,created_tick,discussion_deadline_tick) "
                   "VALUES('p1',0,1,1,2)")
    recovery = GovernanceConsensusRecovery(store, FakeConsensus(store), FakeCertificates())
    first = recovery.state_commitment()
    assert recovery.state_commitment() == first
    with sqlite3.connect(store.database) as db:
        db.execute("UPDATE governance_proposals SET state='voting' WHERE proposal_id='p1'")
    assert recovery.state_commitment()["state_root"] != first["state_root"]


def test_local_recovery_replays_certificate_archive(tmp_path):
    store = FakeStore(tmp_path / "g.sqlite")
    certificates = FakeCertificates()
    recovery = GovernanceConsensusRecovery(store, FakeConsensus(store), certificates)
    assert recovery.recover_local() == 2


def test_quarantine_blocks_future_recovery(tmp_path):
    store = FakeStore(tmp_path / "g.sqlite")
    recovery = GovernanceConsensusRecovery(store, FakeConsensus(store), FakeCertificates())
    with pytest.raises(GovernanceRecoveryError, match="QUARANTINED"):
        recovery.quarantine("peer-1", "f" * 64, "conflicting state")
    with pytest.raises(GovernanceRecoveryError, match="quarantine is active"):
        recovery.recover_local()
