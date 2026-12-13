"""Certified cross-epoch ONE ID history recovery.

Peer responses are untrusted transport data. Validator-set transitions are chained
from a locally trusted genesis set; epoch anchors and every historical commit
certificate are independently verified before the ONE ID registry is changed.
"""
from __future__ import annotations

from collections.abc import Mapping
from typing import Any
import hashlib

import rfc8785

from .commit_sync import verify_commit_certificate_for_members
from .epoch_transition import EpochTransitionError, transition_hash
from .distributed_one_id import DistributedOneIDError


class OneIDHistoryRecoveryError(ValueError):
    """ONE ID history could not be authenticated or replayed safely."""


class OneIDHistoryRecovery:
    def __init__(self, certificate_store, epoch_store, registry, governance_store=None):
        if certificate_store is None or epoch_store is None or registry is None:
            raise OneIDHistoryRecoveryError(
                "certificate archive, trusted epoch store and ONE ID registry are required")
        self.certificates = certificate_store
        self.epochs = epoch_store
        self.registry = registry
        self.governance = governance_store

    async def _peer_history_fingerprint(self, node, peer_id: str, host: str, port: int,
                                        limit: int) -> str:
        """Fingerprint the complete advertised epoch chain and every epoch's certificate sequence."""
        epoch_response = await node.request(peer_id, host, port, "consensus.epoch.get", {})
        packages = epoch_response.get("anchored_transitions")
        if not isinstance(packages, list) or len(packages) > 256:
            raise OneIDHistoryRecoveryError("peer returned malformed epoch chain during quorum comparison")
        first_epoch = self.epochs.genesis_set.epoch
        active_epoch = self.certificates.engine.members.epoch
        target_epoch = active_epoch
        if packages:
            last_transition = packages[-1].get("transition_certificate", {}).get("transition", {})
            advertised_epoch = last_transition.get("to_epoch")
            if (isinstance(advertised_epoch, bool) or not isinstance(advertised_epoch, int)
                    or advertised_epoch < first_epoch or advertised_epoch > first_epoch + 256):
                raise OneIDHistoryRecoveryError("peer advertised an invalid latest validator epoch")
            target_epoch = max(target_epoch, advertised_epoch)
        histories = {}
        for epoch in range(first_epoch, target_epoch + 1):
            start = 0
            tip = None
            certificates = []
            while tip is None or start <= tip:
                page = await node.request(
                    peer_id, host, port, "treasury.recovery.history.get",
                    {"epoch": epoch, "start_height": start, "limit": limit})
                if not isinstance(page, Mapping) or page.get("epoch") != epoch or page.get("start_height") != start:
                    raise OneIDHistoryRecoveryError("peer returned mismatched history coordinates")
                remote_tip = page.get("tip_height")
                batch = page.get("certificates")
                if (isinstance(remote_tip, bool) or not isinstance(remote_tip, int) or remote_tip < -1
                        or not isinstance(batch, list) or len(batch) > limit):
                    raise OneIDHistoryRecoveryError("peer returned malformed history page")
                if tip is None:
                    tip = remote_tip
                elif tip != remote_tip:
                    raise OneIDHistoryRecoveryError("peer changed history tip during quorum comparison")
                if start > tip:
                    break
                if not batch:
                    raise OneIDHistoryRecoveryError("peer omitted a certificate before its advertised tip")
                expected = start
                for certificate in batch:
                    if (not isinstance(certificate, Mapping)
                            or certificate.get("epoch") != epoch
                            or certificate.get("height") != expected):
                        raise OneIDHistoryRecoveryError("peer history contains a gap or reordered certificate")
                    certificates.append(dict(certificate))
                    expected += 1
                start = expected
            histories[str(epoch)] = {"tip_height": tip, "certificates": certificates}
        statement = {"anchored_transitions": packages, "histories": histories}
        return hashlib.sha256(rfc8785.dumps(statement)).hexdigest()

    async def synchronize_from_peers(self, node, peers, quorum: int,
                                     limit: int = 100) -> dict[str, Any]:
        """Require a quorum of pinned validators to advertise byte-identical history."""
        if isinstance(quorum, bool) or not isinstance(quorum, int) or quorum < 1:
            raise OneIDHistoryRecoveryError("history quorum must be a positive integer")
        if not isinstance(peers, (list, tuple)) or len(peers) < quorum:
            raise OneIDHistoryRecoveryError("not enough pinned peers to establish a history quorum")
        groups = {}
        failures = {}
        for peer_id, host, port in peers:
            try:
                fingerprint = await self._peer_history_fingerprint(
                    node, peer_id, host, port, limit)
                groups.setdefault(fingerprint, []).append((peer_id, host, port))
            except Exception as exc:
                failures[peer_id] = type(exc).__name__ + ": " + str(exc)[:160]
        matching = sorted(groups.values(), key=len, reverse=True)
        if not matching or len(matching[0]) < quorum:
            raise OneIDHistoryRecoveryError(
                "no matching certified ONE ID history quorum; responses=" +
                str({key: len(value) for key, value in groups.items()}) +
                "; unavailable=" + str(failures))
        if len(matching) > 1 and len(matching[0]) == len(matching[1]):
            raise OneIDHistoryRecoveryError("conflicting history groups have no unique quorum")
        peer_id, host, port = matching[0][0]
        result = await self.synchronize_from_peer(node, peer_id, host, port, limit=limit)
        result["history_quorum"] = len(matching[0])
        result["history_fingerprint"] = next(
            fingerprint for fingerprint, sources in groups.items() if sources == matching[0])
        return result

    async def synchronize_from_peer(self, node, peer_id: str, host: str, port: int,
                                    limit: int = 100) -> dict[str, Any]:
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 100:
            raise OneIDHistoryRecoveryError("history page limit must be between 1 and 100")
        try:
            response = await node.request(peer_id, host, port, "consensus.epoch.get", {})
            packages = response.get("anchored_transitions")
            if not isinstance(packages, list) or len(packages) > 256:
                raise OneIDHistoryRecoveryError("peer returned malformed or excessive epoch history")

            imported = 0
            for package in packages:
                if not isinstance(package, Mapping) or set(package) != {
                    "transition_certificate", "commit_certificate", "governance_bundle"
                }:
                    raise OneIDHistoryRecoveryError("epoch transition package is incomplete")
                transition_certificate = package["transition_certificate"]
                anchor = package["commit_certificate"]
                bundle = package["governance_bundle"]
                if not isinstance(transition_certificate, Mapping) or not isinstance(anchor, Mapping):
                    raise OneIDHistoryRecoveryError("epoch transition or anchor certificate is malformed")
                transition = transition_certificate.get("transition")
                if not isinstance(transition, Mapping):
                    raise OneIDHistoryRecoveryError("epoch transition statement is missing")
                from_epoch, to_epoch = transition.get("from_epoch"), transition.get("to_epoch")
                if (isinstance(from_epoch, bool) or not isinstance(from_epoch, int)
                        or isinstance(to_epoch, bool) or not isinstance(to_epoch, int)
                        or to_epoch != from_epoch + 1):
                    raise OneIDHistoryRecoveryError("epoch transition sequence is invalid")

                old_set = self.epochs.validator_set_for_epoch(from_epoch)
                if self.governance is not None:
                    if not isinstance(bundle, Mapping):
                        raise OneIDHistoryRecoveryError(
                            "constitutional validator transition authorization is missing")
                    self.governance.verify_governed_validator_transition(bundle, transition)
                verify_commit_certificate_for_members(anchor, old_set)
                if (anchor.get("epoch") != from_epoch
                        or anchor.get("height") != transition.get("activation_height", -1) - 1
                        or anchor.get("value") != {
                            "operation": "validator.epoch_transition",
                            "transition_hash": transition_hash(transition)}):
                    raise OneIDHistoryRecoveryError(
                        "historical BFT anchor does not bind this exact validator transition")

                self.epochs.add(transition_certificate)
                self.epochs.record_commit_anchor(to_epoch, anchor, old_set)
                if self.governance is not None:
                    self.epochs.record_governance_authorization(to_epoch, bundle)
                imported += int(self.certificates.store_historical(anchor, old_set))

                engine = self.certificates.engine
                if to_epoch > engine.members.epoch:
                    activate = getattr(node, "activate_verified_validator_epoch", None)
                    if callable(activate):
                        activate(self.epochs.validator_set_for_epoch(to_epoch))
                    else:
                        engine.members = self.epochs.validator_set_for_epoch(to_epoch)
                        if hasattr(engine, "active"):
                            engine.active = False
                            engine.is_validator = False

            active_epoch = self.certificates.engine.members.epoch
            if self.epochs.latest_set.epoch != active_epoch:
                raise OneIDHistoryRecoveryError(
                    "verified validator chain does not reach the active BFT epoch")

            replayed = 0
            first_epoch = self.epochs.genesis_set.epoch
            for epoch in range(first_epoch, active_epoch + 1):
                members = self.epochs.validator_set_for_epoch(epoch)
                start = 0
                advertised_tip = None
                while advertised_tip is None or start <= advertised_tip:
                    page = await node.request(
                        peer_id, host, port, "treasury.recovery.history.get",
                        {"epoch": epoch, "start_height": start, "limit": limit})
                    if not isinstance(page, Mapping) or page.get("epoch") != epoch or page.get("start_height") != start:
                        raise OneIDHistoryRecoveryError("peer returned history for an unexpected epoch or height")
                    tip = page.get("tip_height")
                    batch = page.get("certificates")
                    if (isinstance(tip, bool) or not isinstance(tip, int) or tip < -1
                            or not isinstance(batch, list) or len(batch) > limit):
                        raise OneIDHistoryRecoveryError("peer returned malformed historical certificate page")
                    if advertised_tip is None:
                        advertised_tip = tip
                    elif tip != advertised_tip:
                        raise OneIDHistoryRecoveryError("peer changed the historical epoch tip during sync")
                    if start > advertised_tip:
                        break
                    if not batch:
                        raise OneIDHistoryRecoveryError("historical certificate archive has a gap")
                    expected = start
                    for certificate in batch:
                        if (not isinstance(certificate, Mapping)
                                or certificate.get("epoch") != epoch
                                or certificate.get("height") != expected):
                            raise OneIDHistoryRecoveryError(
                                "historical certificates are missing, reordered or from another epoch")
                        verify_commit_certificate_for_members(certificate, members)
                        imported += int(self.certificates.store_historical(certificate, members))
                        command = certificate.get("value")
                        if not isinstance(command, Mapping):
                            raise OneIDHistoryRecoveryError("historical BFT command is malformed")
                        if command.get("operation") in {"identity.genesis", "identity.transition"}:
                            self.registry.apply_consensus_command(
                                epoch, expected, command, certificate["value_hash"],
                                historical_replay=True)
                            replayed += 1
                        expected += 1
                    if expected <= start:
                        raise OneIDHistoryRecoveryError("historical pagination made no progress")
                    start = expected

            return {
                "status": "synchronized",
                "active_epoch": active_epoch,
                "historical_epochs_recovered": active_epoch - first_epoch,
                "certificates_imported": imported,
                "identity_commands_replayed": replayed,
            }
        except OneIDHistoryRecoveryError:
            raise
        except (EpochTransitionError, DistributedOneIDError) as exc:
            raise OneIDHistoryRecoveryError("ONE ID historical recovery rejected: " + str(exc)) from exc
        except Exception as exc:
            raise OneIDHistoryRecoveryError(
                "ONE ID historical recovery failed closed: " + str(exc)) from exc
