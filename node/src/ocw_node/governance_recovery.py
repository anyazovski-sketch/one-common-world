"""BFT-certified Governance recovery and anti-entropy commitments."""
from __future__ import annotations

import hashlib
import json
import sqlite3
from typing import Any, Mapping

from .epoch_transition import transition_hash

import rfc8785

from .commit_sync import async_sync_from_peer


class GovernanceRecoveryError(ValueError):
    """Governance histories cannot be safely reconciled."""


class GovernanceConsensusRecovery:
    """Reconcile Governance state only by replaying certified BFT commands.

    Peer identity authenticates transport only. A peer's state root is a
    comparison signal, never authority to overwrite local governance state.
    """

    def __init__(self, governance_store, consensus_integration, certificate_store, epoch_store=None):
        if governance_store is None or consensus_integration is None or certificate_store is None:
            raise GovernanceRecoveryError("Governance Store, consensus integration and certificate archive are required")
        if getattr(consensus_integration, "store", None) is not governance_store:
            raise GovernanceRecoveryError("consensus integration must share the Governance Store")
        self.store = governance_store
        self.consensus = consensus_integration
        self.certificates = certificate_store
        self.epoch_store = epoch_store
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

    async def synchronize_historical_epochs_from_peer(self, node, peer_id: str,
                                                       host: str, port: int,
                                                       limit: int = 100) -> dict[str, Any]:
        """Import authenticated epoch transitions and verify/replay prior-epoch history.

        The peer supplies bytes only. Each transition is checked against the locally
        trusted genesis set and previous transition; every old-epoch BFT certificate
        is checked against the resulting historical ValidatorSet before application.
        """
        if self.epoch_store is None:
            return {"status": "skipped", "reason": "epoch_store_not_configured",
                    "historical_epochs_recovered": 0, "certificates_imported": 0}
        if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= 100:
            raise GovernanceRecoveryError("historical sync limit must be between 1 and 100")
        try:
            response = await node.request(peer_id, host, port, "consensus.epoch.get", {})
            chain = response.get("anchored_transitions")
            if not isinstance(chain, list):
                raise GovernanceRecoveryError("peer returned malformed anchored epoch history")
            imported = 0
            for item in chain:
                if not isinstance(item, Mapping) or set(item) != {
                    "transition_certificate", "commit_certificate", "governance_bundle"
                }:
                    raise GovernanceRecoveryError("epoch history entry is incomplete")
                transition_certificate = item["transition_certificate"]
                anchor = item["commit_certificate"]
                bundle = item["governance_bundle"]
                if not isinstance(transition_certificate, Mapping) or not isinstance(anchor, Mapping):
                    raise GovernanceRecoveryError("epoch transition or BFT anchor is malformed")
                transition = transition_certificate.get("transition")
                if not isinstance(transition, Mapping):
                    raise GovernanceRecoveryError("epoch transition statement is missing")
                from_epoch, to_epoch = transition.get("from_epoch"), transition.get("to_epoch")
                old_set = self.epoch_store.validator_set_for_epoch(from_epoch)
                if bundle is not None:
                    if not isinstance(bundle, Mapping):
                        raise GovernanceRecoveryError("epoch governance authorization is malformed")
                    self.store.verify_governed_validator_transition(bundle, transition)
                elif getattr(node, "governance_store", None) is not None:
                    raise GovernanceRecoveryError("historical epoch lacks constitutional governance authorization")
                from .commit_sync import verify_commit_certificate_for_members
                verify_commit_certificate_for_members(anchor, old_set)
                if (anchor.get("epoch") != from_epoch
                        or anchor.get("height") != transition.get("activation_height", -1) - 1
                        or anchor.get("value") != {
                            "operation": "validator.epoch_transition",
                            "transition_hash": transition_hash(transition)}):
                    raise GovernanceRecoveryError("historical BFT anchor does not bind the validator transition")
                self.epoch_store.add(transition_certificate)
                self.epoch_store.record_commit_anchor(to_epoch, anchor, old_set)
                if isinstance(bundle, Mapping):
                    self.epoch_store.record_governance_authorization(to_epoch, bundle)
                imported += int(self.certificates.store_historical(anchor, old_set))
                engine = self.certificates.engine
                if to_epoch > engine.members.epoch:
                    activate = getattr(node, "activate_verified_validator_epoch", None)
                    if callable(activate):
                        activate(self.epoch_store.validator_set_for_epoch(to_epoch))
                    else:
                        engine.members = self.epoch_store.validator_set_for_epoch(to_epoch)
                        if hasattr(engine, "active"):
                            engine.active = False
                            engine.is_validator = False

            active_epoch = self.certificates.engine.members.epoch
            if self.epoch_store.latest_set.epoch != active_epoch:
                raise GovernanceRecoveryError(
                    "verified epoch chain does not reach the locally active BFT epoch")

            replayed = 0
            first_epoch = self.epoch_store.genesis_set.epoch
            for epoch in range(first_epoch, active_epoch):
                members = self.epoch_store.validator_set_for_epoch(epoch)
                start = 0
                tip = None
                while tip is None or start <= tip:
                    page = await node.request(
                        peer_id, host, port, "treasury.recovery.history.get",
                        {"epoch": epoch, "start_height": start, "limit": limit})
                    if page.get("epoch") != epoch or page.get("start_height") != start:
                        raise GovernanceRecoveryError("peer returned historical certificates for another range")
                    remote_tip = page.get("tip_height")
                    batch = page.get("certificates")
                    if (isinstance(remote_tip, bool) or not isinstance(remote_tip, int) or remote_tip < -1
                            or not isinstance(batch, list) or len(batch) > limit):
                        raise GovernanceRecoveryError("peer returned malformed historical certificate page")
                    if tip is None:
                        tip = remote_tip
                    elif tip != remote_tip:
                        raise GovernanceRecoveryError("historical epoch tip changed during synchronization")
                    if start > tip:
                        break
                    if not batch:
                        raise GovernanceRecoveryError("historical certificate history has a gap")
                    expected = start
                    for certificate in batch:
                        if not isinstance(certificate, Mapping) or certificate.get("epoch") != epoch or certificate.get("height") != expected:
                            raise GovernanceRecoveryError("historical certificates are missing, reordered, or from another epoch")
                        is_new = self.certificates.store_historical(certificate, members)
                        imported += int(is_new)
                        value = certificate.get("value")
                        if not isinstance(value, Mapping):
                            raise GovernanceRecoveryError("historical BFT command is malformed")
                        operation = value.get("operation")
                        if operation in {"governance.proposal.submit", "governance.ballot.submit",
                                         "governance.lifecycle.transition", "governance.decision",
                                         "governance.ruleset.activate", "treasury.ledger_event"}:
                            handler = self.certificates.command_handler
                            if handler is None:
                                raise GovernanceRecoveryError("historical Governance replay has no application handler")
                            handler(epoch, expected, value, certificate["value_hash"])
                            replayed += 1
                        elif operation not in {"validator.epoch_transition", "treasury.snapshot.checkpoint"}:
                            registry = self.certificates.registry
                            if registry is not None:
                                registry.apply_consensus_command(
                                    epoch, expected, value, certificate["value_hash"], historical_replay=True)
                                replayed += 1
                        expected += 1
                    if expected <= start:
                        raise GovernanceRecoveryError("historical certificate pagination made no progress")
                    start = expected
            return {"status": "synchronized", "historical_epochs_recovered": active_epoch - first_epoch,
                    "certificates_imported": imported, "commands_replayed": replayed,
                    "active_epoch": active_epoch}
        except GovernanceRecoveryError:
            raise
        except Exception as exc:
            raise GovernanceRecoveryError("historical epoch recovery failed closed: " + str(exc)) from exc

    async def synchronize_from_peer(self, node, peer_id: str, host: str, port: int,
                                    limit: int = 100, require_state_match: bool = True) -> dict[str, Any]:
        self.require_not_quarantined()
        if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= 100:
            raise GovernanceRecoveryError("sync limit must be between 1 and 100")
        historical_report = await self.synchronize_historical_epochs_from_peer(
            node, peer_id, host, port, limit=limit)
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
        if not isinstance(require_state_match, bool):
            raise GovernanceRecoveryError("require_state_match must be boolean")
        local_tip_before = self.certificates.next_missing_height() - 1
        if local_tip_before > remote_tip:
            return {"status": "already_ahead", "epoch": remote_epoch, "tip_height": local_tip_before,
                    "certificates_imported": 0, "state_root": self.state_commitment()["state_root"],
                    "state_root_verified": False}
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
        if require_state_match and local["state_root"] != remote["state_root"]:
            self.quarantine(peer_id, remote["state_root"], "state root differs after quorum-confirmed certified BFT replay")
        return {"status": "synchronized", "epoch": remote_epoch, "tip_height": local_tip,
                "certificates_imported": imported, "state_root": local["state_root"],
                "state_root_verified": bool(require_state_match),
                "historical_recovery": historical_report}


class GovernancePeerRecoveryScheduler:
    """Automatically discover lagging Governance nodes and pull certified BFT history."""

    def __init__(self, node, recovery: GovernanceConsensusRecovery,
                 interval_seconds: float = 15.0, request_timeout: float = 5.0,
                 batch_size: int = 100):
        if recovery is None or node is None:
            raise GovernanceRecoveryError("P2P node and Governance recovery are required")
        if not isinstance(interval_seconds, (int, float)) or isinstance(interval_seconds, bool) or interval_seconds < 1:
            raise GovernanceRecoveryError("peer recovery interval must be at least one second")
        if not isinstance(request_timeout, (int, float)) or isinstance(request_timeout, bool) or not 0.1 <= request_timeout <= 60:
            raise GovernanceRecoveryError("peer recovery timeout must be between 0.1 and 60 seconds")
        if isinstance(batch_size, bool) or not isinstance(batch_size, int) or not 1 <= batch_size <= 100:
            raise GovernanceRecoveryError("peer recovery batch size must be between 1 and 100")
        self.node = node
        self.recovery = recovery
        self.interval_seconds = float(interval_seconds)
        self.request_timeout = float(request_timeout)
        self.batch_size = batch_size
        self._stop = None
        self.last_report: dict[str, Any] | None = None

    async def run_once(self) -> dict[str, Any]:
        import asyncio
        from .p2p import node_id_for_key

        self.recovery.require_not_quarantined()
        engine = getattr(self.node, "consensus_engine", None)
        if engine is None:
            raise GovernanceRecoveryError("active BFT engine is required")
        members = engine.members
        peers = []
        for validator_id, address in sorted(getattr(self.node, "consensus_peers", {}).items()):
            public_key = members.validators.get(validator_id)
            if public_key is None or not isinstance(address, (tuple, list)) or len(address) != 2:
                continue
            peer_id = node_id_for_key(public_key)
            if peer_id == getattr(self.node, "node_id", None) or peer_id not in self.node.trusted_peers:
                continue
            host, port = address
            if (not isinstance(host, str) or not host
                    or isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535):
                continue
            peers.append((validator_id, peer_id, host, port))
        if not peers:
            report = {"status": "waiting_for_peers", "epoch": members.epoch,
                      "peers_checked": 0, "certificates_imported": 0}
            self.last_report = report
            return report

        async def inspect(peer):
            validator_id, peer_id, host, port = peer
            try:
                response = await self.node.request(
                    peer_id, host, port, "governance.consensus.state.get", {},
                    timeout=self.request_timeout)
                if (response.get("protocol") != "ocw-governance-state-commitment"
                        or response.get("version") != 1
                        or response.get("epoch") != members.epoch):
                    return peer, None
                tip = response.get("tip_height")
                root = response.get("state_root")
                if (isinstance(tip, bool) or not isinstance(tip, int) or tip < -1
                        or not isinstance(root, str) or len(root) != 64
                        or any(ch not in "0123456789abcdef" for ch in root)):
                    return peer, None
                return peer, {"tip_height": tip, "state_root": root}
            except Exception:
                return peer, None

        observations = await asyncio.gather(*(inspect(peer) for peer in peers))
        valid = [(peer, state) for peer, state in observations if state is not None]
        if not valid:
            report = {"status": "waiting_for_peers", "epoch": members.epoch,
                      "peers_checked": len(peers), "peers_responding": 0,
                      "certificates_imported": 0}
            self.last_report = report
            return report

        heads: dict[tuple[int, str], list[tuple]] = {}
        for peer, state in valid:
            heads.setdefault((state["tip_height"], state["state_root"]), []).append(peer)
        quorum_heads = [(head, agreeing) for head, agreeing in heads.items()
                        if len(agreeing) >= members.quorum_size]
        if len(quorum_heads) > 1:
            raise GovernanceRecoveryError("multiple conflicting Governance state heads reported by validator quorum")
        quorum_head = quorum_heads[0][0] if quorum_heads else None

        # Highest reported certified tip is only a retrieval target. The imported
        # certificate chain, not the peer's claim, is the authority.
        candidates = sorted(valid, key=lambda item: (-item[1]["tip_height"], item[0][0]))
        failures = []
        for peer, state in candidates:
            validator_id, peer_id, host, port = peer
            try:
                result = await self.recovery.synchronize_from_peer(
                    self.node, peer_id, host, port, limit=self.batch_size,
                    require_state_match=(quorum_head == (state["tip_height"], state["state_root"])))
                report = {
                    **result,
                    "peer_id": peer_id,
                    "validator_id": validator_id,
                    "peers_checked": len(peers),
                    "peers_responding": len(valid),
                    "quorum_head_confirmed": quorum_head == (state["tip_height"], state["state_root"]),
                }
                self.last_report = report
                return report
            except GovernanceRecoveryError as exc:
                if "quarantine is active" in str(exc) or "QUARANTINED" in str(exc):
                    raise
                failures.append({"peer_id": peer_id, "error": str(exc)[:200]})
            except Exception as exc:
                failures.append({"peer_id": peer_id, "error": type(exc).__name__})
        report = {"status": "retry_pending", "epoch": members.epoch,
                  "peers_checked": len(peers), "peers_responding": len(valid),
                  "certificates_imported": 0, "failures": failures}
        self.last_report = report
        return report

    async def run_forever(self) -> None:
        import asyncio
        self._stop = asyncio.Event()
        while not self._stop.is_set():
            try:
                await self.run_once()
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                self.last_report = {"status": "retry_pending", "error": str(exc)[:300]}
            try:
                await asyncio.wait_for(self._stop.wait(), timeout=self.interval_seconds)
            except asyncio.TimeoutError:
                pass

    def stop(self) -> None:
        if self._stop is not None:
            self._stop.set()
