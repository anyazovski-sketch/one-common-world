"""BFT-certified Governance recovery and anti-entropy commitments."""
from __future__ import annotations

import hashlib
import json
import sqlite3
from typing import Any

import rfc8785

from .commit_sync import async_sync_from_peer


class GovernanceRecoveryError(ValueError):
    """Governance histories cannot be safely reconciled."""


class GovernanceConsensusRecovery:
    """Reconcile Governance state only by replaying certified BFT commands.

    Peer identity authenticates transport only. A peer's state root is a
    comparison signal, never authority to overwrite local governance state.
    """

    def __init__(self, governance_store, consensus_integration, certificate_store):
        if governance_store is None or consensus_integration is None or certificate_store is None:
            raise GovernanceRecoveryError("Governance Store, consensus integration and certificate archive are required")
        if getattr(consensus_integration, "store", None) is not governance_store:
            raise GovernanceRecoveryError("consensus integration must share the Governance Store")
        self.store = governance_store
        self.consensus = consensus_integration
        self.certificates = certificate_store
        with sqlite3.connect(self.store.database) as db:
            db.execute("""CREATE TABLE IF NOT EXISTS governance_recovery_quarantine (
                id INTEGER PRIMARY KEY AUTOINCREMENT, reason TEXT NOT NULL,
                local_root TEXT NOT NULL, peer_root TEXT NOT NULL,
                peer_id TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            )""")

    @staticmethod
    def _json(value):
        if isinstance(value, bytes):
            return json.loads(value.decode("utf-8"))
        if isinstance(value, str):
            return json.loads(value)
        return value

    def state_document(self) -> dict[str, Any]:
        with sqlite3.connect(self.store.database) as db:
            proposals = db.execute(
                "SELECT p.proposal_id,p.proposal_json,p.state,p.created_at,p.voting_started_at,p.closed_at,p.decision_json "
                "FROM governance_proposals p INNER JOIN governance_bft_anchors a "
                "ON a.proposal_id=p.proposal_id ORDER BY p.proposal_id").fetchall()
            anchors = db.execute(
                "SELECT proposal_id,created_epoch,created_height,created_tick,discussion_deadline_tick,"
                "voting_epoch,voting_height,voting_tick,voting_deadline_tick,closed_epoch,closed_height,"
                "ballot_root,ballot_count FROM governance_bft_anchors ORDER BY proposal_id").fetchall()
            ballots = db.execute(
                "SELECT proposal_id,one_id,ballot_json,epoch,height,command_hash "
                "FROM governance_bft_ballots ORDER BY proposal_id,one_id").fetchall()
        return {
            "protocol": "ocw-governance-state-commitment",
            "version": 1,
            "proposals": [
                {"proposal_id": row[0], "proposal": self._json(row[1]), "state": row[2],
                 "created_at": row[3], "voting_started_at": row[4], "closed_at": row[5],
                 "decision": self._json(row[6]) if row[6] is not None else None}
                for row in proposals
            ],
            "anchors": [
                {"proposal_id": row[0], "created_epoch": row[1], "created_height": row[2],
                 "created_tick": row[3], "discussion_deadline_tick": row[4],
                 "voting_epoch": row[5], "voting_height": row[6], "voting_tick": row[7],
                 "voting_deadline_tick": row[8], "closed_epoch": row[9], "closed_height": row[10],
                 "ballot_root": row[11], "ballot_count": row[12]}
                for row in anchors
            ],
            "certified_ballots": [
                {"proposal_id": row[0], "one_id": row[1], "ballot": self._json(row[2]),
                 "epoch": row[3], "height": row[4], "command_hash": row[5]}
                for row in ballots
            ],
        }

    def state_commitment(self) -> dict[str, Any]:
        document = self.state_document()
        root = hashlib.sha256(b"OCW-GOVERNANCE-CERTIFIED-STATE-V1\n" + rfc8785.dumps(document)).hexdigest()
        return {"protocol": document["protocol"], "version": 1, "state_root": root,
                "proposal_count": len(document["proposals"]),
                "anchor_count": len(document["anchors"]),
                "certified_ballot_count": len(document["certified_ballots"])}

    def quarantine(self, peer_id: str, peer_root: str, reason: str) -> None:
        local_root = self.state_commitment()["state_root"]
        with sqlite3.connect(self.store.database) as db:
            db.execute("INSERT INTO governance_recovery_quarantine(reason,local_root,peer_root,peer_id) "
                       "VALUES(?,?,?,?)", (str(reason)[:500], local_root, str(peer_root)[:128], str(peer_id)[:256]))
        raise GovernanceRecoveryError("GOVERNANCE_HISTORY_DIVERGENCE_QUARANTINED: " + str(reason))

    def require_not_quarantined(self) -> None:
        with sqlite3.connect(self.store.database) as db:
            row = db.execute("SELECT reason FROM governance_recovery_quarantine ORDER BY id DESC LIMIT 1").fetchone()
        if row is not None:
            raise GovernanceRecoveryError("governance recovery quarantine is active: " + row[0])

    def recover_local(self) -> int:
        """Replay the locally archived BFT certificates after process restart."""
        self.require_not_quarantined()
        return self.certificates.recover_after_restart()

    async def synchronize_from_peer(self, node, peer_id: str, host: str, port: int,
                                    limit: int = 100) -> dict[str, Any]:
        self.require_not_quarantined()
        if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= 100:
            raise GovernanceRecoveryError("sync limit must be between 1 and 100")
        remote = await node.request(peer_id, host, port, "governance.consensus.state.get", {})
        if remote.get("protocol") != "ocw-governance-state-commitment" or remote.get("version") != 1:
            raise GovernanceRecoveryError("peer returned an unsupported Governance state commitment")
        remote_epoch, remote_tip = remote.get("epoch"), remote.get("tip_height")
        if (isinstance(remote_epoch, bool) or not isinstance(remote_epoch, int) or remote_epoch < 0
                or isinstance(remote_tip, bool) or not isinstance(remote_tip, int) or remote_tip < -1
                or not isinstance(remote.get("state_root"), str) or len(remote["state_root"]) != 64):
            raise GovernanceRecoveryError("peer returned malformed Governance state coordinates")
        if remote_epoch != self.certificates.engine.members.epoch:
            raise GovernanceRecoveryError("peer is on another validator epoch; historical epoch sync is required")
        imported = 0
        while self.certificates.next_missing_height() <= remote_tip:
            start = self.certificates.next_missing_height()
            count = await async_sync_from_peer(
                self.certificates, node, peer_id, host, port, start_height=start, limit=limit)
            if count == 0 and self.certificates.next_missing_height() <= remote_tip:
                raise GovernanceRecoveryError("peer did not provide the next missing certified BFT height")
            imported += count
        local_tip = self.certificates.next_missing_height() - 1
        if local_tip < remote_tip:
            raise GovernanceRecoveryError("local certified BFT history remains behind peer tip")
        local = self.state_commitment()
        if local["state_root"] != remote["state_root"]:
            self.quarantine(peer_id, remote["state_root"], "state root differs after certified BFT replay")
        return {"status": "synchronized", "epoch": remote_epoch, "tip_height": local_tip,
                "certificates_imported": imported, "state_root": local["state_root"]}
